// Package accesstoken verifies the user access tokens issued by baseveo-auth.
package accesstoken

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"

	basetoken "github.com/baseveo/baseveo-go/accesstoken"
)

const (
	// Audience is the aud claim baseveo-auth puts in user tokens.
	Audience = basetoken.Audience
	// Role is the role granted to the holder of a valid user token.
	Role = "authenticated"
)

// ErrInvalidToken is returned for any token that is malformed, forged, expired or foreign.
var ErrInvalidToken = errors.New("invalid access token")

// ErrTokenExpired is returned for a genuine token whose lifetime is over, so that clients know
// to refresh their session rather than sign in again. It wraps ErrInvalidToken. The signature
// is checked first: a forged token never gets this error.
var ErrTokenExpired = fmt.Errorf("%w: expired", ErrInvalidToken)

// Claims are the claims of a user access token. Subject holds the user ID.
type Claims struct {
	Email     string `json:"email"`
	Role      string `json:"role"`
	SessionID string `json:"session_id"`
	// UserMetadata and AppMetadata are JSON objects (decision 0018), absent from tokens issued
	// before them. They stay raw: the gateway passes them on without reading them.
	UserMetadata json.RawMessage `json:"user_metadata"`
	AppMetadata  json.RawMessage `json:"app_metadata"`
	jwt.RegisteredClaims
	// All is every claim of the token, as signed, for services to expose to row level security
	// policies (decision 0023): a claim added later reaches them without a change here.
	All json.RawMessage `json:"-"`
}

// UnmarshalJSON reads the known claims and keeps the whole payload in All.
func (claims *Claims) UnmarshalJSON(payload []byte) error {
	// plain has the fields of Claims but not this method, so decoding it does not recurse.
	type plain Claims
	var decoded plain
	if err := json.Unmarshal(payload, &decoded); err != nil {
		return err
	}
	*claims = Claims(decoded)
	claims.All = slices.Clone(payload)
	return nil
}

// Verifier checks access tokens against the public keys of baseveo-auth (decision 0015): the
// gateway can verify tokens but holds nothing that could forge one.
type Verifier struct {
	verifier *basetoken.Verifier
}

// NewVerifier returns a verifier for tokens issued by issuer and signed with one of keys.
// now is time.Now in production.
func NewVerifier(keys []*basetoken.PublicKey, issuer string, now func() time.Time) (*Verifier, error) {
	verifier, err := basetoken.NewVerifier(keys, issuer, now)
	if err != nil {
		return nil, err
	}
	return &Verifier{verifier: verifier}, nil
}

// Verify checks the token's algorithm, key, signatures, issuer, audience, expiry and subject,
// and returns its claims.
func (verifier *Verifier) Verify(value string) (Claims, error) {
	var claims Claims
	if err := verifier.verifier.Verify(value, &claims); err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return Claims{}, fmt.Errorf("%w: %w", ErrTokenExpired, err)
		}
		return Claims{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	return claims, nil
}
