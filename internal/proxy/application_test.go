package proxy_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-gateway/internal/accesstoken"
	"github.com/baseveo/baseveo-gateway/internal/apikey"
	"github.com/baseveo/baseveo-gateway/internal/application"
	"github.com/baseveo/baseveo-gateway/internal/cors"
	"github.com/baseveo/baseveo-gateway/internal/proxy"
	"github.com/baseveo/baseveo-gateway/internal/ratelimit"
	"github.com/baseveo/baseveo-gateway/internal/session"
)

const (
	webKey     = "web-key-web-key-web-key-web-key-web-0001"
	adminKey   = "admin-key-admin-key-admin-key-admin-0001"
	credential = "bvs_a-session-credential" //nolint:gosec // G101: a test fixture, not a real credential

	visitorLimit           = 4
	applicationLimit       = 6
	applicationStrictLimit = 5
)

// fakeSessions stands in for auth's check.
type fakeSessions struct {
	claims string
	err    error
	checks []string
}

func (sessions *fakeSessions) Check(_ context.Context, applicationName, credential string) (accesstoken.Claims, error) {
	sessions.checks = append(sessions.checks, applicationName+" "+credential)
	if sessions.err != nil {
		return accesstoken.Claims{}, sessions.err
	}
	var claims accesstoken.Claims
	err := json.Unmarshal([]byte(sessions.claims), &claims)
	return claims, err
}

func (sessions *fakeSessions) CheckForFunction(ctx context.Context, applicationName, credential string) (accesstoken.Claims, string, error) {
	claims, err := sessions.Check(ctx, applicationName, credential)
	return claims, "short-token", err
}

func signedIn() *fakeSessions {
	return &fakeSessions{claims: `{"sub":"user-1","session_id":"session-1","role":"authenticated","aal":"aal2","app_metadata":{"plan":"pro"}}`}
}

func newApplicationGateway(transport *recordingTransport, sessions proxy.SessionChecker) *proxy.Handler {
	clock := func() time.Time { return now }
	return proxy.New(proxy.Dependencies{
		Routes: []proxy.Route{
			{Prefix: "/auth/v1", Upstream: upstream("auth:8001"), Secret: authSecret, StrictPaths: []string{"/auth/v1/token"}, KeylessReadPrefixes: []string{"/auth/v1/authorize"}, HiddenPrefixes: []string{"/auth/v1/internal"}, AcceptsSessions: true},
			{Prefix: "/rest/v1", Upstream: upstream("rest:8002"), Secret: restSecret, AcceptsSessions: true},
			{Prefix: "/realtime/v1", Upstream: upstream("realtime:8003"), Secret: realtimeSecret, AcceptsAPIKeyInQuery: true},
			{Prefix: "/meta/v1", Upstream: upstream("meta:8005"), Secret: metaSecret, RequiredRole: apikey.RoleServiceRole},
		},
		APIKeys:                  apikey.NewKeys(anonKey, serviceRoleKey),
		AccessTokens:             trustedKeys(clock),
		Limiter:                  ratelimit.New(visitorLimit, clock),
		StrictLimiter:            ratelimit.New(strictLimit, clock),
		Applications:             application.NewKeys([]application.Key{{Name: "web", Value: webKey}, {Name: "admin", Value: adminKey}}),
		Sessions:                 sessions,
		ApplicationLimiter:       ratelimit.New(applicationLimit, clock),
		ApplicationStrictLimiter: ratelimit.New(applicationStrictLimit, clock),
		CORS:                     cors.NewPolicy([]string{"*"}),
		Transport:                transport,
	})
}

// fromApplication gives the headers of a call by the server of web for a signed-in visitor, with
// changes; an empty value removes a header.
func fromApplication(changes map[string]string) map[string]string {
	headers := map[string]string{"Apikey": anonKey, "Baseveo-Application-Key": webKey, "Authorization": "Bearer " + credential, "Baseveo-Client-IP": "203.0.113.7"}
	for name, value := range changes {
		headers[name] = value
		if value == "" {
			delete(headers, name)
		}
	}
	return headers
}

type errorAnswer struct {
	Error  string `json:"error"`
	Reason string `json:"reason"`
}

func assertRefused(t *testing.T, recorder *httptest.ResponseRecorder, status int, expected errorAnswer) {
	t.Helper()
	assert.Equal(t, status, recorder.Code)
	var answer errorAnswer
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &answer))
	assert.Equal(t, expected, answer)
	assert.NotContains(t, recorder.Body.String(), credential)
	assert.NotContains(t, recorder.Body.String(), webKey)
}

func TestASessionReachesTheServiceAsItsUser(t *testing.T) {
	transport, sessions := &recordingTransport{}, signedIn()

	recorder := serve(newApplicationGateway(transport, sessions), newRequest(t, http.MethodGet, "/rest/v1/todos", fromApplication(map[string]string{
		"Cookie":                "__Host-baseveo-session=" + credential,
		proxy.UserIDHeader:      "user-2",
		proxy.ApplicationHeader: "admin",
		"X-Baseveo-Internal":    "gateway",
		"Connection":            proxy.ApplicationHeader + ", " + proxy.UserIDHeader + ", " + proxy.ClaimsHeader,
	})))

	require.Equal(t, http.StatusOK, recorder.Code)
	assert.Equal(t, []string{"web " + credential}, sessions.checks)
	forwarded := transport.last(t).Header
	assert.Equal(t, "authenticated", forwarded.Get(proxy.RoleHeader))
	assert.Equal(t, []string{"user-1"}, forwarded.Values(proxy.UserIDHeader))
	assert.Equal(t, []string{"web"}, forwarded.Values(proxy.ApplicationHeader))
	assert.JSONEq(t, sessions.claims, forwarded.Get(proxy.ClaimsHeader))
	assert.JSONEq(t, `{"plan":"pro"}`, forwarded.Get(proxy.AppMetadataHeader))
	for _, name := range []string{"Authorization", "Cookie", "Apikey", "Baseveo-Application-Key", "Baseveo-Client-Ip", "X-Baseveo-Internal"} {
		assert.NotContains(t, forwarded, name)
	}
}

func TestEveryRequestIsCheckedAgain(t *testing.T) {
	sessions := signedIn()
	gateway := newApplicationGateway(&recordingTransport{}, sessions)

	first := serve(gateway, newRequest(t, http.MethodGet, "/rest/v1/todos", fromApplication(nil)))
	sessions.err = &session.RefusedError{Reason: "session_revoked", Message: "sign in again"}
	second := serve(gateway, newRequest(t, http.MethodGet, "/rest/v1/todos", fromApplication(nil)))

	assert.Equal(t, http.StatusOK, first.Code)
	assertRefused(t, second, http.StatusUnauthorized, errorAnswer{Error: "invalid_session", Reason: "session_revoked"})
}

func TestAVisitorWhoIsNotSignedInIsAnon(t *testing.T) {
	for name, authorization := range map[string]string{"no token": "", "the anon key": "Bearer " + anonKey} {
		t.Run(name, func(t *testing.T) {
			transport, sessions := &recordingTransport{}, signedIn()

			serve(newApplicationGateway(transport, sessions), newRequest(t, http.MethodPost, "/auth/v1/token", fromApplication(map[string]string{"Authorization": authorization})))

			forwarded := transport.last(t).Header
			assert.Equal(t, "anon", forwarded.Get(proxy.RoleHeader))
			assert.Equal(t, "web", forwarded.Get(proxy.ApplicationHeader))
			assert.Empty(t, forwarded.Values(proxy.UserIDHeader))
			assert.Empty(t, sessions.checks)
		})
	}
}

func TestRefusedApplicationRequestsGoNowhere(t *testing.T) {
	token := userToken(t, signingKey, now.Add(time.Hour))
	tests := []struct {
		name     string
		target   string
		headers  map[string]string
		status   int
		expected errorAnswer
	}{
		{name: "session without application key", headers: map[string]string{"Baseveo-Application-Key": ""}, status: http.StatusBadRequest, expected: errorAnswer{Error: "invalid_request", Reason: "missing_application_key"}},
		{name: "unknown application key", headers: map[string]string{"Baseveo-Application-Key": "other"}, status: http.StatusUnauthorized, expected: errorAnswer{Error: "invalid_application", Reason: "unknown_application_key"}},
		{name: "unknown application key without a session", headers: map[string]string{"Baseveo-Application-Key": "other", "Authorization": ""}, status: http.StatusUnauthorized, expected: errorAnswer{Error: "invalid_application", Reason: "unknown_application_key"}},
		{name: "session with the service_role key", headers: map[string]string{"Apikey": serviceRoleKey}, status: http.StatusBadRequest, expected: errorAnswer{Error: "invalid_request", Reason: "conflicting_credentials"}},
		{name: "session on realtime", target: "/realtime/v1/websocket", status: http.StatusBadRequest, expected: errorAnswer{Error: "invalid_request", Reason: "conflicting_credentials"}},
		{name: "session on meta", target: "/meta/v1/tables", headers: map[string]string{"Apikey": serviceRoleKey}, status: http.StatusBadRequest, expected: errorAnswer{Error: "invalid_request", Reason: "conflicting_credentials"}},
		{name: "access token", headers: map[string]string{"Authorization": "Bearer " + token}, status: http.StatusUnauthorized, expected: errorAnswer{Error: "invalid_session", Reason: "unknown_session"}},
		{name: "session without Bearer", headers: map[string]string{"Authorization": credential}, status: http.StatusUnauthorized, expected: errorAnswer{Error: "invalid_session", Reason: "unknown_session"}},
		{name: "another scheme", headers: map[string]string{"Authorization": "bearer " + credential}, status: http.StatusUnauthorized, expected: errorAnswer{Error: "invalid_session", Reason: "unknown_session"}},
		{name: "empty token", headers: map[string]string{"Authorization": "Bearer "}, status: http.StatusUnauthorized, expected: errorAnswer{Error: "invalid_session", Reason: "unknown_session"}},
		{name: "address with a port", headers: map[string]string{"Baseveo-Client-IP": "203.0.113.7:80"}, status: http.StatusBadRequest, expected: errorAnswer{Error: "invalid_request", Reason: "invalid_client_ip"}},
		{name: "list of addresses", headers: map[string]string{"Baseveo-Client-IP": "203.0.113.7, 10.0.0.1"}, status: http.StatusBadRequest, expected: errorAnswer{Error: "invalid_request", Reason: "invalid_client_ip"}},
		{name: "no API key", headers: map[string]string{"Apikey": ""}, status: http.StatusUnauthorized, expected: errorAnswer{Error: "invalid_api_key", Reason: "missing_api_key"}},
		{name: "internal route", target: "/auth/v1/internal/sessions/resolve", status: http.StatusNotFound, expected: errorAnswer{Error: "not_found", Reason: "unknown_route"}},
		{name: "internal route by another path", target: "/rest/v1/../../auth/v1//internal/", status: http.StatusNotFound, expected: errorAnswer{Error: "not_found", Reason: "unknown_route"}},
		{name: "internal route, encoded", target: "/auth/v1/%69nternal/sessions/resolve", status: http.StatusNotFound, expected: errorAnswer{Error: "not_found", Reason: "unknown_route"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}
			target := test.target
			if target == "" {
				target = "/rest/v1/todos"
			}

			recorder := serve(newApplicationGateway(transport, signedIn()), newRequest(t, http.MethodGet, target, fromApplication(test.headers)))

			assertRefused(t, recorder, test.status, test.expected)
			assert.Zero(t, transport.count())
		})
	}
}

func TestASessionThatCannotBeCheckedIsNeverAnonymous(t *testing.T) {
	failures := map[string]*fakeSessions{
		"auth is down":               {err: fmt.Errorf("%w: %w", session.ErrUnavailable, errors.New("connection refused"))},
		"claims that cannot be sent": {claims: `{"sub":`},
	}
	for name, sessions := range failures {
		t.Run(name, func(t *testing.T) {
			transport := &recordingTransport{}

			recorder := serve(newApplicationGateway(transport, sessions), newRequest(t, http.MethodGet, "/rest/v1/todos", fromApplication(nil)))

			assertRefused(t, recorder, http.StatusServiceUnavailable, errorAnswer{Error: "session_check_unavailable"})
			assert.Zero(t, transport.count())
		})
	}
}

// statuses sends count requests and returns the status of each.
func statuses(t *testing.T, gateway *proxy.Handler, count int, target string, headers map[string]string) []int {
	t.Helper()
	var codes []int
	for range count {
		codes = append(codes, serve(gateway, newRequest(t, http.MethodGet, target, headers)).Code)
	}
	return codes
}

func TestEachVisitorOfAnApplicationHasALimit(t *testing.T) {
	gateway := newApplicationGateway(&recordingTransport{}, signedIn())
	require.NotContains(t, statuses(t, gateway, visitorLimit, "/rest/v1/todos", fromApplication(nil)), http.StatusTooManyRequests)

	recorder := serve(gateway, newRequest(t, http.MethodGet, "/rest/v1/todos", fromApplication(nil)))

	assertRefused(t, recorder, http.StatusTooManyRequests, errorAnswer{Error: "rate_limited", Reason: "request_limit"})
	assert.NotEmpty(t, recorder.Header().Get("Retry-After"))
	assert.Equal(t, []int{http.StatusOK}, statuses(t, gateway, 1, "/rest/v1/todos", fromApplication(map[string]string{"Baseveo-Client-IP": "203.0.113.8"})), "another visitor")
	assert.Equal(t, []int{http.StatusOK}, statuses(t, gateway, 1, "/rest/v1/todos", fromApplication(map[string]string{"Baseveo-Application-Key": adminKey})), "the same visitor of another application")
}

func TestVisitorsOfOneIPv6NetworkShareALimit(t *testing.T) {
	gateway := newApplicationGateway(&recordingTransport{}, signedIn())
	statuses(t, gateway, visitorLimit, "/rest/v1/todos", fromApplication(map[string]string{"Baseveo-Client-IP": "2001:db8::1"}))

	assert.Equal(t, []int{http.StatusTooManyRequests}, statuses(t, gateway, 1, "/rest/v1/todos", fromApplication(map[string]string{"Baseveo-Client-IP": "2001:db8::2"})))
}

func TestEachApplicationHasALimitWhateverAddressesItNames(t *testing.T) {
	tests := map[string]struct {
		target string
		limit  int
	}{
		"requests": {target: "/rest/v1/todos", limit: applicationLimit},
		"sign-ins": {target: "/auth/v1/token", limit: applicationStrictLimit},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gateway := newApplicationGateway(&recordingTransport{}, signedIn())
			for visitor := range test.limit {
				headers := fromApplication(map[string]string{"Baseveo-Client-IP": fmt.Sprintf("203.0.113.%d", visitor+1)})
				require.Equal(t, []int{http.StatusOK}, statuses(t, gateway, 1, test.target, headers))
			}

			named := serve(gateway, newRequest(t, http.MethodGet, test.target, fromApplication(map[string]string{"Baseveo-Client-IP": "203.0.113.200"})))
			unnamed := serve(gateway, newRequest(t, http.MethodGet, test.target, fromApplication(map[string]string{"Baseveo-Client-IP": ""})))

			expected := errorAnswer{Error: "rate_limited", Reason: "application_limit"}
			assertRefused(t, named, http.StatusTooManyRequests, expected)
			assertRefused(t, unnamed, http.StatusTooManyRequests, expected)
		})
	}
}

func TestOnlyAnApplicationNamesTheClientAddress(t *testing.T) {
	gateway := newApplicationGateway(&recordingTransport{}, signedIn())
	var codes []int
	for visitor := range visitorLimit + 1 {
		// A client without a key, then one that guesses keys: both count for their own address.
		codes = append(codes, statuses(t, gateway, 1, "/rest/v1/todos", map[string]string{
			"Apikey": anonKey, "Baseveo-Client-IP": fmt.Sprintf("203.0.113.%d", visitor+1),
		})...)
	}
	guess := statuses(t, gateway, 1, "/rest/v1/todos", fromApplication(map[string]string{"Baseveo-Application-Key": "guess"}))

	assert.Equal(t, http.StatusTooManyRequests, codes[visitorLimit])
	assert.Equal(t, []int{http.StatusTooManyRequests}, guess)
}

func TestBrowserClientsKeepTheirTokens(t *testing.T) {
	transport, sessions := &recordingTransport{}, signedIn()
	token := userToken(t, signingKey, now.Add(time.Hour))

	recorder := serve(newApplicationGateway(transport, sessions), newRequest(t, http.MethodGet, "/rest/v1/todos", map[string]string{"Apikey": anonKey, "Authorization": "Bearer " + token}))

	require.Equal(t, http.StatusOK, recorder.Code)
	assert.Equal(t, "user-1", transport.last(t).Header.Get(proxy.UserIDHeader))
	assert.Empty(t, transport.last(t).Header.Values(proxy.ApplicationHeader))
	assert.Empty(t, sessions.checks)
}

func TestABrowserIsNeverAllowedToSendAnApplicationKey(t *testing.T) {
	recorder := serve(newApplicationGateway(&recordingTransport{}, signedIn()), newRequest(t, http.MethodOptions, "/rest/v1/todos", map[string]string{
		"Origin": "https://app.example.com", "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "baseveo-application-key",
	}))

	assert.NotContains(t, recorder.Header().Get("Access-Control-Allow-Headers"), "Baseveo-")
}

func TestWithoutApplicationsNoKeyIsAccepted(t *testing.T) {
	transport := &recordingTransport{}

	recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", fromApplication(nil)))

	assertRefused(t, recorder, http.StatusUnauthorized, errorAnswer{Error: "invalid_application", Reason: "unknown_application_key"})
	assert.Zero(t, transport.count())
}
