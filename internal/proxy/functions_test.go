package proxy_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/baseveo/baseveo-gateway/internal/apikey"
	"github.com/baseveo/baseveo-gateway/internal/application"
	"github.com/baseveo/baseveo-gateway/internal/cors"
	"github.com/baseveo/baseveo-gateway/internal/proxy"
	"github.com/baseveo/baseveo-gateway/internal/ratelimit"
)

const (
	functionsSecret      = "functions-secret-functions-secret-01"
	deployKey            = "deploy-key-deploy-key-deploy-key-01"
	keylessLimit         = 2
	functionsLimit       = 5
	functionsStrictLimit = 4
)

func newFunctionsGateway(transport *recordingTransport, sessions proxy.SessionChecker) *proxy.Handler {
	clock := func() time.Time { return now }
	return proxy.New(proxy.Dependencies{
		Routes: []proxy.Route{
			{Prefix: "/auth/v1", Upstream: upstream("auth:8001"), Secret: authSecret, StrictPaths: []string{"/auth/v1/token"}},
			{Prefix: "/rest/v1", Upstream: upstream("rest:8002"), Secret: restSecret},
			{Prefix: "/functions/v1", Upstream: upstream("functions:8006"), Secret: functionsSecret, RunsFunctions: true, AcceptsSessions: true, AcceptsAPIKeyInQuery: true},
		},
		APIKeys:                  apikey.NewKeys(anonKey, serviceRoleKey),
		AccessTokens:             trustedKeys(clock),
		Limiter:                  ratelimit.New(visitorLimit, clock),
		StrictLimiter:            ratelimit.New(strictLimit, clock),
		Applications:             application.NewKeys([]application.Key{{Name: "web", Value: webKey}}),
		Sessions:                 sessions,
		ApplicationLimiter:       ratelimit.New(applicationLimit, clock),
		ApplicationStrictLimiter: ratelimit.New(applicationStrictLimit, clock),
		FunctionsKey:             proxy.FunctionsKey(functionsSecret),
		FunctionsLimiter:         ratelimit.New(functionsLimit, clock),
		FunctionsStrictLimiter:   ratelimit.New(functionsStrictLimit, clock),
		KeylessLimiter:           ratelimit.New(keylessLimit, clock),
		DeployKeys:               application.NewKeys([]application.Key{{Name: "ci", Value: deployKey}}),
		CORS:                     cors.NewPolicy([]string{"*"}),
		Transport:                transport,
	})
}

// The service of functions computes the same key by itself: a change here breaks it.
func TestTheKeyOfFunctionsIsTheOneTheirServiceComputes(t *testing.T) {
	assert.Equal(t, "6a72048b4e0e4ea3886ca3913e80329349ac629dfb933a0105be01d9bb06244c", proxy.FunctionsKey(functionsSecret))
	assert.Empty(t, proxy.FunctionsKey(""))
}

func TestAFunctionIsToldWhoCalls(t *testing.T) {
	token := userToken(t, signingKey, now.Add(time.Minute))
	tests := []struct {
		name          string
		headers       map[string]string
		query         string
		role, keyRole string
		userID        string
		authorization string
	}{
		{name: "a webhook, with its own authorization", headers: map[string]string{"Authorization": "Bearer of-the-provider"}, role: "anon", keyRole: "none", authorization: "Bearer of-the-provider"},
		{name: "a webhook with basic authorization", headers: map[string]string{"Authorization": "Basic dXNlcjpwYXNz"}, role: "anon", keyRole: "none", authorization: "Basic dXNlcjpwYXNz"},
		{name: "a visitor", headers: map[string]string{"Apikey": anonKey}, role: "anon", keyRole: "anon"},
		{name: "a visitor whose key is also the bearer", headers: map[string]string{"Apikey": anonKey, "Authorization": "Bearer " + anonKey}, role: "anon", keyRole: "anon"},
		{name: "a WebSocket", query: "?apikey=" + anonKey, role: "anon", keyRole: "anon"},
		{name: "a user", headers: map[string]string{"Apikey": anonKey, "Authorization": "Bearer " + token}, role: "authenticated", keyRole: "anon", userID: "user-1", authorization: "Bearer " + token},
		{name: "a server", headers: map[string]string{"Apikey": serviceRoleKey, "Authorization": "Bearer " + serviceRoleKey}, role: "service_role", keyRole: "service_role"},
		{name: "a client that names itself", headers: map[string]string{"X-Baseveo-Key-Role": "service_role", "X-Baseveo-Role": "service_role", "X-Baseveo-Function-Depth": "0", "Baseveo-Function-Depth": "0"}, role: "anon", keyRole: "none"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}

			recorder := serve(newFunctionsGateway(transport, nil), newRequest(t, http.MethodPost, "/functions/v1/hook/paid"+test.query, test.headers))

			assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
			forwarded := transport.last(t)
			assert.Equal(t, "/hook/paid", forwarded.URL.Path)
			assert.Empty(t, forwarded.URL.RawQuery)
			assert.Equal(t, test.role, forwarded.Header.Get("X-Baseveo-Role"))
			assert.Equal(t, test.keyRole, forwarded.Header.Get("X-Baseveo-Key-Role"))
			assert.Equal(t, test.userID, forwarded.Header.Get("X-Baseveo-User-Id"))
			assert.Equal(t, test.authorization, forwarded.Header.Get("Authorization"))
			assert.Empty(t, forwarded.Header.Get("Apikey"))
			assert.Empty(t, forwarded.Header.Values("X-Baseveo-Function-Depth"))
			assert.Empty(t, forwarded.Header.Values("Baseveo-Function-Depth"))
		})
	}
}

func TestADeployKeyOpensTheAdministrationOfFunctionsOnly(t *testing.T) {
	transport := &recordingTransport{}
	gateway := newFunctionsGateway(transport, nil)

	recorder := serve(gateway, newRequest(t, http.MethodPut, "/functions/v1/admin/functions/hello", map[string]string{
		"Apikey": deployKey, "Authorization": "Bearer " + deployKey, "X-Baseveo-Deploy-Key": "someone-else", "X-Baseveo-Key-Role": "service_role",
	}))

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	forwarded := transport.last(t)
	assert.Equal(t, "functions_deploy", forwarded.Header.Get("X-Baseveo-Role"))
	assert.Equal(t, "functions_deploy", forwarded.Header.Get("X-Baseveo-Key-Role"))
	assert.Equal(t, []string{"ci"}, forwarded.Header.Values("X-Baseveo-Deploy-Key"))
	assert.Empty(t, forwarded.Header.Get("Apikey"))
	assert.Empty(t, forwarded.Header.Get("Authorization"))

	for _, path := range []string{"/rest/v1/todos", "/auth/v1/admin/users", "/functions/v1/admin/../hello"} {
		recorder := serve(newFunctionsGateway(&recordingTransport{}, nil), newRequest(t, http.MethodGet, path, map[string]string{"Apikey": deployKey}))
		assert.Equal(t, http.StatusUnauthorized, recorder.Code, path)
	}
}

func TestABadCredentialNeverReachesAFunction(t *testing.T) {
	expired := userToken(t, signingKey, now.Add(-time.Minute))
	tests := []struct {
		name, path string
		headers    map[string]string
		expected   string
	}{
		{name: "unknown key", path: "/hello", headers: map[string]string{"Apikey": "unknown"}, expected: "invalid_api_key"},
		{name: "expired token", path: "/hello", headers: map[string]string{"Apikey": anonKey, "Authorization": "Bearer " + expired}, expected: "invalid_token"},
		{name: "service key without apikey", path: "/hello", headers: map[string]string{"Authorization": "Bearer " + serviceRoleKey}, expected: "invalid_api_key"},
		{name: "deploy key without apikey", path: "/hello", headers: map[string]string{"Authorization": "Bearer " + deployKey}, expected: "invalid_api_key"},
		{name: "deploy key for a call", path: "/hello", headers: map[string]string{"Apikey": deployKey}, expected: "invalid_api_key"},
		{name: "deploy key for a name like the administration", path: "/administration", headers: map[string]string{"Apikey": deployKey}, expected: "invalid_api_key"},
		{name: "deploy key in the URL", path: "/admin/functions?apikey=" + deployKey, expected: "invalid_api_key"},
		{name: "deploy key and a user", path: "/admin/functions", headers: map[string]string{"Apikey": deployKey, "Authorization": "Bearer " + expired}, expected: "invalid_token"},
		{name: "session without key", path: "/hello", headers: map[string]string{"Authorization": "Bearer " + credential}, expected: "invalid_api_key"},
		{name: "service key in the URL", path: "/hello?apikey=" + serviceRoleKey, expected: "invalid_api_key"},
		{name: "administration without key", path: "/admin/functions", expected: "invalid_api_key"},
		{name: "administration through another path", path: "/hello/../admin/functions", expected: "invalid_api_key"},
		{name: "execution without key", path: "/executions/1", expected: "invalid_api_key"},
		{name: "health without key", path: "/healthz", expected: "invalid_api_key"},
		{name: "no name", path: "/", expected: "invalid_api_key"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}

			recorder := serve(newFunctionsGateway(transport, nil), newRequest(t, http.MethodGet, "/functions/v1"+test.path, test.headers))

			assert.Equal(t, http.StatusUnauthorized, recorder.Code)
			assert.Equal(t, test.expected, decodeError(t, recorder).Error)
			assert.Zero(t, transport.count())
		})
	}
}

func TestAFunctionGetsAShortTokenInPlaceOfASession(t *testing.T) {
	transport := &recordingTransport{}

	recorder := serve(newFunctionsGateway(transport, signedIn()), newRequest(t, http.MethodPost, "/functions/v1/hello", fromApplication(nil)))

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	forwarded := transport.last(t)
	assert.Equal(t, "Bearer short-token", forwarded.Header.Get("Authorization"))
	assert.Equal(t, "user-1", forwarded.Header.Get("X-Baseveo-User-Id"))
	assert.Equal(t, "anon", forwarded.Header.Get("X-Baseveo-Key-Role"))
	assert.Empty(t, forwarded.Header.Get("Baseveo-Application-Key"))
}

func TestCallsWithoutKeyHaveTheirOwnLimit(t *testing.T) {
	gateway := newFunctionsGateway(&recordingTransport{}, nil)

	for range keylessLimit {
		assert.Equal(t, http.StatusOK, serve(gateway, newRequest(t, http.MethodPost, "/functions/v1/hook", nil)).Code)
	}
	assert.Equal(t, http.StatusTooManyRequests, serve(gateway, newRequest(t, http.MethodPost, "/functions/v1/hook", nil)).Code)
	assert.Equal(t, http.StatusOK, serve(gateway, newRequest(t, http.MethodPost, "/functions/v1/hook", map[string]string{"Apikey": anonKey})).Code)
}

func TestTheCallsOfFunctionsCountTogether(t *testing.T) {
	key := proxy.FunctionsKey(functionsSecret)
	fromFunction := map[string]string{"Apikey": anonKey, "Baseveo-Functions-Key": key, "Baseveo-Function-Depth": "3"}
	tests := []struct {
		name, path string
		headers    map[string]string
		allowed    int
	}{
		{name: "from a function", path: "/rest/v1/todos", headers: fromFunction, allowed: functionsLimit},
		{name: "sign-ins from a function", path: "/auth/v1/token", headers: fromFunction, allowed: functionsStrictLimit},
		{name: "with a wrong key", path: "/rest/v1/todos", headers: map[string]string{"Apikey": anonKey, "Baseveo-Functions-Key": key + "0", "Baseveo-Function-Depth": "3"}, allowed: visitorLimit},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}
			gateway := newFunctionsGateway(transport, nil)

			for range test.allowed {
				assert.Equal(t, http.StatusOK, serve(gateway, newRequest(t, http.MethodPost, test.path, test.headers)).Code)
			}

			assert.Equal(t, http.StatusTooManyRequests, serve(gateway, newRequest(t, http.MethodPost, test.path, test.headers)).Code)
			for name := range transport.last(t).Header {
				assert.NotContains(t, []string{"Baseveo-Functions-Key", "Baseveo-Function-Depth", "X-Baseveo-Function-Depth", "X-Baseveo-Key-Role"}, name)
			}
		})
	}
}

func TestOnlyAFunctionSaysHowDeepItsCallIs(t *testing.T) {
	key := proxy.FunctionsKey(functionsSecret)
	for claimed, expected := range map[string]string{"3": "3", "": "1", "-4": "1", "many": "1"} {
		transport := &recordingTransport{}

		serve(newFunctionsGateway(transport, nil), newRequest(t, http.MethodPost, "/functions/v1/hello", map[string]string{"Apikey": anonKey, "Baseveo-Functions-Key": key, "Baseveo-Function-Depth": claimed}))

		assert.Equal(t, expected, transport.last(t).Header.Get("X-Baseveo-Function-Depth"), claimed)
	}
}
