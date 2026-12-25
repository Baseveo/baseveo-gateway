package session_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-gateway/internal/session"
)

const (
	credential = "bvs_test-credential" //nolint:gosec // G101: a test fixture, not a real credential
	secret     = "auth-secret"
	goodClaims = `{"claims":{"sub":"user-1","session_id":"session-1","credential_id":"credential-1","role":"authenticated","aal":"aal1"}}`
)

func newChecker(t *testing.T, handler http.HandlerFunc) *session.Checker {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	address, err := url.Parse(server.URL)
	require.NoError(t, err)
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	return session.NewChecker(address, secret, transport)
}

func TestCheckAsksTheInternalRoute(t *testing.T) {
	var received *http.Request
	var body string
	checker := newChecker(t, func(writer http.ResponseWriter, request *http.Request) {
		content, _ := io.ReadAll(request.Body)
		received, body = request, string(content)
		_, _ = io.WriteString(writer, goodClaims)
	})

	claims, err := checker.Check(session.WithRequestID(t.Context(), "request-1"), "web", credential)

	require.NoError(t, err)
	assert.Equal(t, "user-1", claims.Subject)
	assert.JSONEq(t, `{"sub":"user-1","session_id":"session-1","credential_id":"credential-1","role":"authenticated","aal":"aal1"}`, string(claims.All))
	assert.Equal(t, http.MethodPost, received.Method)
	assert.Equal(t, "/internal/sessions/resolve", received.RequestURI, "the credential must not be in the URL")
	assert.JSONEq(t, `{"credential":"`+credential+`"}`, body)
	assert.Equal(t, "web", received.Header.Get("X-Baseveo-Application"))
	assert.Equal(t, "gateway", received.Header.Get("X-Baseveo-Internal"))
	assert.Equal(t, secret, received.Header.Get("X-Baseveo-Gateway-Secret"))
	assert.Equal(t, "request-1", received.Header.Get("X-Request-Id"))
	assert.NotContains(t, received.Header, "Idempotency-Key")
}

func TestAFunctionGetsAnAccessToken(t *testing.T) {
	var body string
	answer := goodClaims[:len(goodClaims)-1] + `,"access_token":"short-token"}`
	checker := newChecker(t, func(writer http.ResponseWriter, request *http.Request) {
		content, _ := io.ReadAll(request.Body)
		body = string(content)
		_, _ = io.WriteString(writer, answer)
	})

	claims, token, err := checker.CheckForFunction(t.Context(), "web", credential)

	require.NoError(t, err)
	assert.Equal(t, "user-1", claims.Subject)
	assert.Equal(t, "short-token", token)
	assert.JSONEq(t, `{"credential":"`+credential+`","access_token":true}`, body)

	answer = goodClaims
	_, _, err = checker.CheckForFunction(t.Context(), "web", credential)
	require.ErrorIs(t, err, session.ErrUnavailable, "a function must not take a signed-in user for a visitor")
}

func TestCheckPassesOnTheRefusalsOfAuth(t *testing.T) {
	for _, reason := range []string{"unknown_session", "session_expired", "session_revoked", "session_replaced"} {
		t.Run(reason, func(t *testing.T) {
			checker := newChecker(t, func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(writer, `{"error":"invalid_session","reason":"`+reason+`","message":"sign in"}`)
			})

			_, err := checker.Check(t.Context(), "web", credential)

			var refused *session.RefusedError
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, reason, refused.Reason)
			assert.NotErrorIs(t, err, session.ErrUnavailable)
		})
	}
}

func TestAnyOtherAnswerIsUnavailable(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "an auth without sessions", status: http.StatusNotFound, body: `{"error":"not_found"}`},
		{name: "wrong gateway secret", status: http.StatusUnauthorized, body: `{"error":"missing_identity"}`},
		{name: "unknown reason", status: http.StatusUnauthorized, body: `{"error":"invalid_session","reason":"other"}`},
		{name: "database down", status: http.StatusServiceUnavailable, body: `{"error":"session_check_unavailable"}`},
		{name: "failure", status: http.StatusInternalServerError},
		{name: "redirect", status: http.StatusFound},
		{name: "not JSON", status: http.StatusOK, body: credential},
		{name: "no claims", status: http.StatusOK, body: `{}`},
		{name: "no user", status: http.StatusOK, body: `{"claims":{"session_id":"session-1","role":"authenticated"}}`},
		{name: "another role", status: http.StatusOK, body: `{"claims":{"sub":"user-1","session_id":"session-1","role":"service_role"}}`},
		{name: "too long", status: http.StatusOK, body: `{"padding":"` + strings.Repeat("a", 70_000) + `",` + goodClaims[1:]},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			checker := newChecker(t, func(writer http.ResponseWriter, request *http.Request) {
				if test.status == http.StatusFound {
					http.Redirect(writer, request, "/elsewhere", test.status)
					return
				}
				writer.WriteHeader(test.status)
				_, _ = io.WriteString(writer, test.body)
			})

			_, err := checker.Check(t.Context(), "web", credential)

			require.ErrorIs(t, err, session.ErrUnavailable)
			assert.NotContains(t, err.Error(), credential)
		})
	}
}

func TestASlowCheckEndsInTwoSeconds(t *testing.T) {
	checker := newChecker(t, func(writer http.ResponseWriter, request *http.Request) {
		// The headers come in time, the answer never does.
		_ = http.NewResponseController(writer).Flush()
		<-request.Context().Done()
	})
	startedAt := time.Now()

	_, err := checker.Check(t.Context(), "web", credential)

	require.ErrorIs(t, err, session.ErrUnavailable)
	assert.Less(t, time.Since(startedAt), 3*time.Second)
}

// TestACheckSurvivesAConnectionThatAuthCloses closes the connection of the second check without an
// answer, as auth does with an idle connection at the moment it is used again.
func TestACheckSurvivesAConnectionThatAuthCloses(t *testing.T) {
	var received atomic.Int32
	checker := newChecker(t, func(writer http.ResponseWriter, _ *http.Request) {
		if received.Add(1) == 2 {
			connection, _, err := http.NewResponseController(writer).Hijack()
			if err == nil {
				_ = connection.Close()
			}
			return
		}
		_, _ = io.WriteString(writer, goodClaims)
	})

	_, firstErr := checker.Check(t.Context(), "web", credential)
	_, secondErr := checker.Check(t.Context(), "web", credential)

	require.NoError(t, firstErr)
	require.NoError(t, secondErr)
	assert.Equal(t, int32(3), received.Load())
}
