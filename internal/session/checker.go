// Package session asks baseveo-auth who holds the session credential of a server-rendered
// application's request.
package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/baseveo/baseveo-gateway/internal/accesstoken"
	"github.com/baseveo/baseveo-go/requestid"
)

const (
	// CredentialPrefix starts every session credential, and no access token.
	CredentialPrefix = "bvs_"
	// CheckTimeout bounds a whole check: past it, the caller hears that the session cannot be
	// checked rather than wait.
	CheckTimeout = 2 * time.Second
	// maximumAnswerBytes is far above the largest claims auth can give.
	maximumAnswerBytes = 64 << 10
	checkPath          = "/internal/sessions/resolve"
)

// ErrUnavailable means that auth did not say whether the session is valid.
var ErrUnavailable = errors.New("session check unavailable")

// RefusedError is auth's refusal of a credential.
type RefusedError struct {
	// Reason is one of those of refusals.
	Reason  string
	Message string
}

func (refused *RefusedError) Error() string { return refused.Message }

// refusals are the reasons auth gives. Any other answer is not a statement about the session.
var refusals = []string{"unknown_session", "session_expired", "session_revoked", "session_replaced"}

// Checker asks auth about each credential. It keeps no answer, so that a session that ended is
// refused by the next check, on every instance of the gateway.
type Checker struct {
	address string
	secret  string
	client  *http.Client
}

// NewChecker returns a checker for the auth service at upstream. secret is what auth expects from
// the gateway.
func NewChecker(upstream *url.URL, secret string, transport http.RoundTripper) *Checker {
	return &Checker{
		address: upstream.JoinPath(checkPath).String(),
		secret:  secret,
		client: &http.Client{
			Transport: transport,
			// Auth never redirects: following one would hand the credential to another address.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Check returns the claims of the user who holds credential in application. It gives a
// *RefusedError when auth refuses the credential, and an error that wraps ErrUnavailable when auth
// did not answer in time or answered anything else, as a version without sessions does.
func (checker *Checker) Check(ctx context.Context, application, credential string) (accesstoken.Claims, error) {
	ctx, cancel := context.WithTimeout(ctx, CheckTimeout)
	defer cancel()
	claims, err := checker.ask(ctx, application, credential)
	if refused, isRefusal := errors.AsType[*RefusedError](err); isRefusal {
		return accesstoken.Claims{}, refused
	}
	if err != nil {
		return accesstoken.Claims{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return claims, nil
}

func (checker *Checker) ask(ctx context.Context, application, credential string) (accesstoken.Claims, error) {
	body, err := json.Marshal(map[string]string{"credential": credential})
	if err != nil {
		return accesstoken.Claims{}, fmt.Errorf("encode request: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, checker.address, bytes.NewReader(body))
	if err != nil {
		return accesstoken.Claims{}, fmt.Errorf("create request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Baseveo-Gateway-Secret", checker.secret)
	request.Header.Set("X-Baseveo-Internal", "gateway")
	request.Header.Set("X-Baseveo-Application", application)
	if id, _ := ctx.Value(requestIDKey{}).(string); id != "" {
		request.Header.Set(requestid.Header, id)
	}
	// A check can be repeated: this lets the transport send it again when auth had just closed the
	// idle connection. The empty value is not sent, see http.Transport.
	request.Header["Idempotency-Key"] = []string{}

	response, err := checker.client.Do(request)
	if err != nil {
		return accesstoken.Claims{}, err
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(response.Body, maximumAnswerBytes))
	if err != nil {
		return accesstoken.Claims{}, fmt.Errorf("read answer: %w", err)
	}

	switch response.StatusCode {
	case http.StatusOK:
		return readClaims(answer)
	case http.StatusUnauthorized:
		var refusal struct {
			Error   string `json:"error"`
			Reason  string `json:"reason"`
			Message string `json:"message"`
		}
		// Auth also answers 401 to a wrong gateway secret, which says nothing about the session.
		if json.Unmarshal(answer, &refusal) == nil && refusal.Error == "invalid_session" && slices.Contains(refusals, refusal.Reason) {
			return accesstoken.Claims{}, &RefusedError{Reason: refusal.Reason, Message: refusal.Message}
		}
	}
	return accesstoken.Claims{}, fmt.Errorf("auth answered %d", response.StatusCode)
}

func readClaims(answer []byte) (accesstoken.Claims, error) {
	var body struct {
		Claims accesstoken.Claims `json:"claims"`
	}
	if err := json.Unmarshal(answer, &body); err != nil {
		// The error of encoding/json can quote the claims.
		return accesstoken.Claims{}, errors.New("auth gave unreadable claims")
	}
	if body.Claims.Subject == "" || body.Claims.SessionID == "" || body.Claims.Role != accesstoken.Role {
		return accesstoken.Claims{}, errors.New("auth gave claims without a signed-in user")
	}
	return body.Claims, nil
}

type requestIDKey struct{}

// WithRequestID makes the check carry the ID of the request it is for, to find both in the logs.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}
