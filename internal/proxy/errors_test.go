package proxy_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// detailedError is the error format every service shares.
type detailedError struct {
	Error     string   `json:"error"`
	Reason    string   `json:"reason"`
	Message   string   `json:"message"`
	Parameter string   `json:"parameter"`
	Expected  []string `json:"expected"`
}

func decodeError(t *testing.T, recorder *httptest.ResponseRecorder) detailedError {
	t.Helper()
	var body detailedError
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body), recorder.Body.String())
	return body
}

func TestUnknownPathsListTheServices(t *testing.T) {
	transport := &recordingTransport{}

	recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v2/todos", map[string]string{"Apikey": anonKey}))

	assert.Equal(t, http.StatusNotFound, recorder.Code)
	assert.Equal(t, "nosniff", recorder.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, detailedError{
		Error: "not_found", Reason: "unknown_service", Message: "no service at /rest/v2/todos",
		Expected: []string{"/auth/v1", "/rest/v1", "/realtime/v1", "/storage/v1", "/meta/v1"},
	}, decodeError(t, recorder))
}

func TestAPIKeyErrorsSayWhetherTheKeyIsMissingOrUnknown(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		headers  map[string]string
		expected detailedError
	}{
		{
			name: "no key", target: "/rest/v1/todos", headers: map[string]string{},
			expected: detailedError{Error: "invalid_api_key", Reason: "missing_api_key", Message: "send the project's API key in the apikey header", Parameter: "apikey"},
		},
		{
			name: "key in the query of a header-only route", target: "/rest/v1/todos?apikey=" + anonKey, headers: map[string]string{},
			expected: detailedError{Error: "invalid_api_key", Reason: "missing_api_key", Message: "this route takes the API key in the apikey header, not in the query", Parameter: "apikey"},
		},
		{
			name: "unknown key", target: "/rest/v1/todos", headers: map[string]string{"Apikey": "guess"},
			expected: detailedError{Error: "invalid_api_key", Reason: "unknown_api_key", Message: "this API key belongs to no project here", Parameter: "apikey"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}

			recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, test.target, test.headers))

			assert.Equal(t, http.StatusUnauthorized, recorder.Code)
			assert.Equal(t, test.expected, decodeError(t, recorder))
		})
	}
}

func TestServiceRoleKeyInTheQueryIsRefusedAndNotForwarded(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		headers map[string]string
	}{
		{name: "realtime, query only", target: "/realtime/v1/websocket?apikey=" + serviceRoleKey, headers: map[string]string{}},
		{name: "realtime, anon key in the header", target: "/realtime/v1/websocket?apikey=" + serviceRoleKey, headers: map[string]string{"Apikey": anonKey}},
		{name: "header-only route, same key in the header", target: "/rest/v1/todos?apikey=" + serviceRoleKey, headers: map[string]string{"Apikey": serviceRoleKey}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}

			recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, test.target, test.headers))

			assert.Equal(t, http.StatusUnauthorized, recorder.Code)
			assert.Equal(t, detailedError{
				Error: "invalid_api_key", Reason: "key_not_allowed_in_query",
				Message: "the service_role key must not be sent in the URL, where logs record it: send it in the apikey header", Parameter: "apikey",
			}, decodeError(t, recorder))
			assert.Zero(t, transport.count())
		})
	}
}

func TestTokenErrorsSayWhetherToRefreshTheSession(t *testing.T) {
	tests := []struct {
		name           string
		token          func(t *testing.T) string
		expectedReason string
	}{
		{name: "expired", token: func(t *testing.T) string { return userToken(t, signingKey, now.Add(-time.Second)) }, expectedReason: "token_expired"},
		{name: "expired and forged", token: func(t *testing.T) string { return userToken(t, foreignKey, now.Add(-time.Second)) }, expectedReason: "invalid_token"},
		{name: "not a JWT", token: func(*testing.T) string { return "garbage" }, expectedReason: "invalid_token"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}
			headers := map[string]string{"Apikey": anonKey, "Authorization": "Bearer " + test.token(t)}

			recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", headers))

			assert.Equal(t, http.StatusUnauthorized, recorder.Code)
			body := decodeError(t, recorder)
			assert.Equal(t, "invalid_token", body.Error)
			assert.Equal(t, test.expectedReason, body.Reason)
		})
	}
}

func TestRateLimitErrorsSayWhichLimitAndWhenToRetry(t *testing.T) {
	transport := &recordingTransport{}
	gateway := newGateway(transport)
	for range strictLimit {
		serve(gateway, newRequest(t, http.MethodPost, "/auth/v1/token", map[string]string{"Apikey": anonKey}))
	}

	recorder := serve(gateway, newRequest(t, http.MethodPost, "/auth/v1/token", map[string]string{"Apikey": anonKey}))

	assert.Equal(t, http.StatusTooManyRequests, recorder.Code)
	assert.Equal(t, detailedError{
		Error: "rate_limited", Reason: "sign_in_limit", Message: "too many sign-in attempts from this address, retry in 20 seconds",
	}, decodeError(t, recorder))
}

func TestAdminRoutesSayWhichKeyTheyNeed(t *testing.T) {
	transport := &recordingTransport{}

	recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, "/meta/v1/schemas", map[string]string{"Apikey": anonKey}))

	assert.Equal(t, http.StatusForbidden, recorder.Code)
	assert.Equal(t, detailedError{
		Error: "forbidden", Reason: "role_not_allowed", Message: "this service needs the service_role key", Parameter: "apikey", Expected: []string{"service_role"},
	}, decodeError(t, recorder))
}

func TestUnavailableServicesAreNamedByTheirPath(t *testing.T) {
	transport := &recordingTransport{failure: errors.New("connection refused")}

	recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", map[string]string{"Apikey": anonKey}))

	assert.Equal(t, http.StatusServiceUnavailable, recorder.Code)
	assert.Equal(t, detailedError{Error: "service_unavailable", Message: "the service behind /rest/v1 is unavailable"}, decodeError(t, recorder))
}
