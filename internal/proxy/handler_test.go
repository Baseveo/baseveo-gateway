package proxy_test

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-gateway/internal/accesstoken"
	"github.com/baseveo/baseveo-gateway/internal/apikey"
	"github.com/baseveo/baseveo-gateway/internal/cors"
	"github.com/baseveo/baseveo-gateway/internal/proxy"
	"github.com/baseveo/baseveo-gateway/internal/ratelimit"
	basetoken "github.com/baseveo/baseveo-go/accesstoken"
)

const (
	anonKey        = "anon-key-anon-key-anon-key-anon-key-0001"
	serviceRoleKey = "service-key-service-key-service-key-0001"
	jwtIssuer      = "baseveo-auth"
	strictLimit    = 3
	authSecret     = "auth-secret-auth-secret-auth-secret-0001" //nolint:gosec // G101: a test fixture, not a real credential
	restSecret     = "rest-secret-rest-secret-rest-secret-0001"
	realtimeSecret = "realtime-secret-realtime-secret-00001"
	storageSecret  = "storage-secret-storage-secret-0000001"
	metaSecret     = "meta-secret-meta-secret-meta-secret-0001"
)

var now = time.Date(2026, time.December, 4, 10, 0, 0, 0, time.UTC)

// recordingTransport stands in for the services: it records what the gateway forwards.
type recordingTransport struct {
	mutex    sync.Mutex
	requests []*http.Request
	failure  error
}

func (transport *recordingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.mutex.Lock()
	defer transport.mutex.Unlock()
	if transport.failure != nil {
		return nil, transport.failure
	}
	transport.requests = append(transport.requests, request)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"upstream":"` + request.URL.Host + `"}`)),
		Request:    request,
	}, nil
}

func (transport *recordingTransport) last(t *testing.T) *http.Request {
	t.Helper()
	transport.mutex.Lock()
	defer transport.mutex.Unlock()
	require.NotEmpty(t, transport.requests, "nothing was forwarded")
	return transport.requests[len(transport.requests)-1]
}

func (transport *recordingTransport) count() int {
	transport.mutex.Lock()
	defer transport.mutex.Unlock()
	return len(transport.requests)
}

func upstream(host string) *url.URL {
	return &url.URL{Scheme: "http", Host: host}
}

func newGateway(transport *recordingTransport, allowedOrigins ...string) *proxy.Handler {
	clock := func() time.Time { return now }
	return proxy.New(proxy.Dependencies{
		Routes: []proxy.Route{
			{Prefix: "/auth/v1", Upstream: upstream("auth:8001"), Secret: authSecret, StrictPaths: []string{"/auth/v1/token", "/auth/v1/factors/{id}/verify", "/auth/v1/recovery-codes/verify"}, KeylessReadPrefixes: []string{"/auth/v1/authorize"}, KeylessFormPostPaths: []string{"/auth/v1/callback"}},
			{Prefix: "/rest/v1", Upstream: upstream("rest:8002"), Secret: restSecret},
			{Prefix: "/realtime/v1", Upstream: upstream("realtime:8003"), Secret: realtimeSecret, AcceptsAPIKeyInQuery: true},
			{Prefix: "/storage/v1", Upstream: upstream("storage:8004"), Secret: storageSecret, KeylessReadPrefixes: []string{"/storage/v1/public", "/storage/v1/sign"}, KeylessUploadPrefixes: []string{"/storage/v1/upload/sign"}},
			{Prefix: "/meta/v1", Upstream: upstream("meta:8005"), Secret: metaSecret, RequiredRole: apikey.RoleServiceRole},
		},
		APIKeys:       apikey.NewKeys(anonKey, serviceRoleKey),
		AccessTokens:  trustedKeys(clock),
		Limiter:       ratelimit.New(1000, clock),
		StrictLimiter: ratelimit.New(strictLimit, clock),
		CORS:          cors.NewPolicy(allowedOrigins),
		Transport:     transport,
	})
}

// signingKey and foreignKey are fixed keys: the gateway trusts the first only.
var (
	signingKey = generatedKey(1)
	foreignKey = generatedKey(2)
)

func generatedKey(seed byte) *basetoken.PrivateKey {
	key, err := basetoken.GenerateKey(rand.NewChaCha8([32]byte{seed}))
	if err != nil {
		panic(err)
	}
	return key
}

// trustedKeys verifies tokens against signingKey only.
func trustedKeys(clock func() time.Time) *accesstoken.Verifier {
	verifier, err := accesstoken.NewVerifier([]*basetoken.PublicKey{signingKey.Public()}, jwtIssuer, clock)
	if err != nil {
		panic(err)
	}
	return verifier
}

func newRequest(t *testing.T, method, target string, headers map[string]string) *http.Request {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), method, target, nil)
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	return request
}

func serve(gateway *proxy.Handler, request *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	gateway.ServeHTTP(recorder, request)
	return recorder
}

func userToken(t *testing.T, key *basetoken.PrivateKey, expiresAt time.Time) string {
	t.Helper()
	return userTokenWith(t, key, expiresAt, jwt.MapClaims{})
}

// userTokenWith signs a user token with extra claims, such as metadata.
func userTokenWith(t *testing.T, key *basetoken.PrivateKey, expiresAt time.Time, extra jwt.MapClaims) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub": "user-1", "session_id": "session-1", "role": "authenticated",
		"iss": jwtIssuer, "aud": accesstoken.Audience, "exp": expiresAt.Unix(),
	}
	maps.Copy(claims, extra)
	token, err := basetoken.Sign(claims, key)
	require.NoError(t, err)
	return token
}

func TestTheMetadataOfAUserTokenReachesTheService(t *testing.T) {
	transport := &recordingTransport{}
	token := userTokenWith(t, signingKey, now.Add(time.Hour), jwt.MapClaims{
		"user_metadata": map[string]any{"name": "Zoé"},
		"app_metadata":  map[string]any{"plan": "pro", "providers": []string{"email"}},
	})

	serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", map[string]string{"Apikey": anonKey, "Authorization": "Bearer " + token}))

	forwarded := transport.last(t)
	assert.JSONEq(t, `{"name":"Zoé"}`, forwarded.Header.Get(proxy.UserMetadataHeader))
	assert.JSONEq(t, `{"plan":"pro","providers":["email"]}`, forwarded.Header.Get(proxy.AppMetadataHeader))
}

func TestEveryClaimOfAUserTokenReachesTheService(t *testing.T) {
	transport := &recordingTransport{}
	token := userTokenWith(t, signingKey, now.Add(time.Hour), jwt.MapClaims{
		"aal": "aal2", "is_anonymous": false, "amr": []map[string]any{{"method": "totp", "timestamp": 1}},
	})

	serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", map[string]string{"Apikey": anonKey, "Authorization": "Bearer " + token}))

	forwarded := transport.last(t)
	assert.JSONEq(t, `{
		"sub": "user-1", "session_id": "session-1", "role": "authenticated", "iss": "`+jwtIssuer+`",
		"aud": "`+accesstoken.Audience+`", "exp": `+strconv.FormatInt(now.Add(time.Hour).Unix(), 10)+`,
		"aal": "aal2", "is_anonymous": false, "amr": [{"method": "totp", "timestamp": 1}]
	}`, forwarded.Header.Get(proxy.ClaimsHeader))
}

func TestAClaimsHeaderSentByAClientNeverReachesTheService(t *testing.T) {
	transport := &recordingTransport{}

	serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", map[string]string{
		"Apikey": anonKey, proxy.ClaimsHeader: `{"aal":"aal2"}`,
	}))

	assert.Empty(t, transport.last(t).Header.Values(proxy.ClaimsHeader))
}

func TestMetadataHeadersSentByAClientNeverReachTheService(t *testing.T) {
	transport := &recordingTransport{}

	serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", map[string]string{
		"Apikey": anonKey, proxy.AppMetadataHeader: `{"role":"admin"}`, proxy.UserMetadataHeader: `{"name":"Mallory"}`,
	}))

	forwarded := transport.last(t)
	assert.Empty(t, forwarded.Header.Values(proxy.AppMetadataHeader))
	assert.Empty(t, forwarded.Header.Values(proxy.UserMetadataHeader))
}

func TestATokenFromBeforeMetadataSendsNoMetadataHeader(t *testing.T) {
	transport := &recordingTransport{}

	serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", map[string]string{
		"Apikey": anonKey, "Authorization": "Bearer " + userToken(t, signingKey, now.Add(time.Hour)),
	}))

	forwarded := transport.last(t)
	assert.Empty(t, forwarded.Header.Values(proxy.AppMetadataHeader))
	assert.Empty(t, forwarded.Header.Values(proxy.UserMetadataHeader))
}

func TestRoutesEachPrefixToItsServiceWithoutThePrefix(t *testing.T) {
	tests := []struct {
		name         string
		target       string
		expectedHost string
		expectedURI  string
	}{
		{name: "auth", target: "/auth/v1/token?grant_type=password", expectedHost: "auth:8001", expectedURI: "/token?grant_type=password"},
		{name: "rest", target: "/rest/v1/todos?select=id", expectedHost: "rest:8002", expectedURI: "/todos?select=id"},
		{name: "prefix alone", target: "/rest/v1", expectedHost: "rest:8002", expectedURI: "/"},
		{name: "dot segments", target: "/rest/v1/./todos", expectedHost: "rest:8002", expectedURI: "/todos"},
		// Each service's health probe, with its version, is published under its prefix.
		{name: "auth health probe", target: "/auth/v1/healthz", expectedHost: "auth:8001", expectedURI: "/healthz"},
		{name: "realtime health probe", target: "/realtime/v1/healthz", expectedHost: "realtime:8003", expectedURI: "/healthz"},
		{name: "storage health probe", target: "/storage/v1/healthz", expectedHost: "storage:8004", expectedURI: "/healthz"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}
			request := newRequest(t, http.MethodGet, test.target, map[string]string{"Apikey": anonKey})

			recorder := serve(newGateway(transport), request)

			assert.Equal(t, http.StatusOK, recorder.Code)
			forwarded := transport.last(t)
			assert.Equal(t, test.expectedHost, forwarded.URL.Host)
			assert.Equal(t, test.expectedURI, forwarded.URL.RequestURI())
		})
	}
}

func TestSendsEachServiceItsOwnSecret(t *testing.T) {
	tests := []struct {
		name           string
		target         string
		headers        map[string]string
		expectedSecret string
	}{
		{name: "auth", target: "/auth/v1/user", headers: map[string]string{"Apikey": anonKey}, expectedSecret: authSecret},
		{name: "rest", target: "/rest/v1/todos", headers: map[string]string{"Apikey": anonKey}, expectedSecret: restSecret},
		{name: "realtime", target: "/realtime/v1/websocket?apikey=" + anonKey, expectedSecret: realtimeSecret},
		{name: "keyless public read", target: "/storage/v1/public/logos/a.png", expectedSecret: storageSecret},
		{name: "meta", target: "/meta/v1/schemas", headers: map[string]string{"Apikey": serviceRoleKey}, expectedSecret: metaSecret},
		{name: "client sends another service's secret", target: "/rest/v1/todos", headers: map[string]string{"Apikey": anonKey, "X-Baseveo-Gateway-Secret": metaSecret}, expectedSecret: restSecret},
		{name: "client asks to drop the secret as a hop-by-hop header", target: "/rest/v1/todos", headers: map[string]string{"Apikey": anonKey, "Connection": "X-Baseveo-Gateway-Secret"}, expectedSecret: restSecret},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}
			request := newRequest(t, http.MethodGet, test.target, test.headers)

			serve(newGateway(transport), request)

			assert.Equal(t, []string{test.expectedSecret}, transport.last(t).Header.Values("X-Baseveo-Gateway-Secret"))
		})
	}
}

func TestRejectsUnknownPaths(t *testing.T) {
	tests := []struct {
		name   string
		target string
	}{
		{name: "no service", target: "/admin/v1/users"},
		{name: "prefix lookalike", target: "/rest/v10/todos"},
		{name: "escaping a route", target: "/rest/v1/../../admin"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}
			request := newRequest(t, http.MethodGet, test.target, map[string]string{"Apikey": anonKey})

			recorder := serve(newGateway(transport), request)

			assert.Equal(t, http.StatusNotFound, recorder.Code)
			assert.Zero(t, transport.count())
		})
	}
}

func TestRejectsMissingOrUnknownAPIKeys(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		headers map[string]string
	}{
		{name: "no key", target: "/rest/v1/todos", headers: map[string]string{}},
		{name: "unknown key", target: "/rest/v1/todos", headers: map[string]string{"Apikey": "guess"}},
		{name: "key in query on a header-only route", target: "/rest/v1/todos?apikey=" + anonKey, headers: map[string]string{}},
		{name: "key only as bearer", target: "/rest/v1/todos", headers: map[string]string{"Authorization": "Bearer " + anonKey}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}

			recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, test.target, test.headers))

			assert.Equal(t, http.StatusUnauthorized, recorder.Code)
			assert.Contains(t, recorder.Body.String(), "invalid_api_key")
			assert.Zero(t, transport.count())
		})
	}
}

func TestTellsServicesWhoTheCallerIs(t *testing.T) {
	tests := []struct {
		name           string
		headers        func(t *testing.T) map[string]string
		expectedRole   string
		expectedUserID string
	}{
		{
			name: "anonymous client",
			headers: func(*testing.T) map[string]string {
				return map[string]string{"Apikey": anonKey, "Authorization": "Bearer " + anonKey}
			},
			expectedRole: "anon",
		},
		{
			name:         "trusted server",
			headers:      func(*testing.T) map[string]string { return map[string]string{"Apikey": serviceRoleKey} },
			expectedRole: "service_role",
		},
		{
			name: "signed-in user",
			headers: func(t *testing.T) map[string]string {
				return map[string]string{"Apikey": anonKey, "Authorization": "Bearer " + userToken(t, signingKey, now.Add(time.Hour))}
			},
			expectedRole:   "authenticated",
			expectedUserID: "user-1",
		},
		{
			name: "client forging identity headers",
			headers: func(*testing.T) map[string]string {
				return map[string]string{"Apikey": anonKey, proxy.RoleHeader: "service_role", proxy.UserIDHeader: "admin"}
			},
			expectedRole: "anon",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}

			serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", test.headers(t)))

			forwarded := transport.last(t)
			assert.Equal(t, test.expectedRole, forwarded.Header.Get(proxy.RoleHeader))
			assert.Equal(t, test.expectedUserID, forwarded.Header.Get(proxy.UserIDHeader))
			assert.Empty(t, forwarded.Header.Get("Apikey"))
		})
	}
}

func TestRejectsInvalidUserTokens(t *testing.T) {
	tests := []struct {
		name  string
		token func(t *testing.T) string
	}{
		{name: "expired", token: func(t *testing.T) string { return userToken(t, signingKey, now.Add(-time.Second)) }},
		{name: "signed with an untrusted key", token: func(t *testing.T) string {
			return userToken(t, foreignKey, now.Add(time.Hour))
		}},
		{name: "not a JWT", token: func(*testing.T) string { return "garbage" }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}
			headers := map[string]string{"Apikey": anonKey, "Authorization": "Bearer " + test.token(t)}

			recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", headers))

			assert.Equal(t, http.StatusUnauthorized, recorder.Code)
			assert.Equal(t, `Bearer error="invalid_token"`, recorder.Header().Get("WWW-Authenticate"))
			assert.Zero(t, transport.count())
		})
	}
}

func TestRealtimeAcceptsTheAPIKeyInTheQueryAndDoesNotForwardIt(t *testing.T) {
	transport := &recordingTransport{}
	request := newRequest(t, http.MethodGet, "/realtime/v1/websocket?apikey="+anonKey+"&vsn=1", map[string]string{})

	recorder := serve(newGateway(transport), request)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.Equal(t, "/websocket?vsn=1", transport.last(t).URL.RequestURI())
}

func TestRealtimeAcceptsTheServiceRoleKeyInTheHeader(t *testing.T) {
	transport := &recordingTransport{}
	request := newRequest(t, http.MethodGet, "/realtime/v1/websocket?vsn=1", map[string]string{"Apikey": serviceRoleKey})

	recorder := serve(newGateway(transport), request)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.Equal(t, "service_role", transport.last(t).Header.Get("X-Baseveo-Role"))
}

func TestStrictPathsAreLimitedSooner(t *testing.T) {
	transport := &recordingTransport{}
	gateway := newGateway(transport)
	for range strictLimit {
		serve(gateway, newRequest(t, http.MethodPost, "/auth/v1/token", map[string]string{"Apikey": anonKey}))
	}

	limited := serve(gateway, newRequest(t, http.MethodPost, "/auth/v1/token", map[string]string{"Apikey": anonKey}))
	dodging := serve(gateway, newRequest(t, http.MethodPost, "/auth/v1/./token", map[string]string{"Apikey": anonKey}))
	otherPath := serve(gateway, newRequest(t, http.MethodGet, "/auth/v1/user", map[string]string{"Apikey": anonKey}))

	assert.Equal(t, http.StatusTooManyRequests, limited.Code)
	assert.Equal(t, "20", limited.Header().Get("Retry-After"))
	assert.Equal(t, http.StatusTooManyRequests, dodging.Code)
	assert.Equal(t, http.StatusOK, otherPath.Code)
}

func TestStrictPathPatternsMatchOneSegmentPerWildcard(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		limited bool
	}{
		{name: "factor verification", path: "/auth/v1/factors/0b6f0c2e-1d0a-4a51-9d6c-1f3e6a2b7c10/verify", limited: true},
		{name: "factor verification through a dot segment", path: "/auth/v1/factors/abc/./verify", limited: true},
		{name: "exact strict path", path: "/auth/v1/recovery-codes/verify", limited: true},
		{name: "two segments in place of one", path: "/auth/v1/factors/abc/def/verify", limited: false},
		{name: "empty segment in place of one", path: "/auth/v1/factors//verify", limited: false},
		{name: "path that only starts like a strict one", path: "/auth/v1/factors/abc/verify/more", limited: false},
		{name: "enrolment", path: "/auth/v1/factors", limited: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gateway := newGateway(&recordingTransport{})
			for range strictLimit {
				serve(gateway, newRequest(t, http.MethodPost, test.path, map[string]string{"Apikey": anonKey}))
			}

			recorder := serve(gateway, newRequest(t, http.MethodPost, test.path, map[string]string{"Apikey": anonKey}))

			assert.Equal(t, test.limited, recorder.Code == http.StatusTooManyRequests, recorder.Body.String())
		})
	}
}

func TestReportsAnUnavailableServiceAsBadGateway(t *testing.T) {
	transport := &recordingTransport{failure: errors.New("connection refused")}

	recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", map[string]string{"Apikey": anonKey}))

	assert.Equal(t, http.StatusBadGateway, recorder.Code)
	assert.Contains(t, recorder.Body.String(), "upstream_unavailable")
}

func TestAnswersPreflightRequestsWithoutAnAPIKey(t *testing.T) {
	transport := &recordingTransport{}
	headers := map[string]string{"Origin": "https://app.example.com", "Access-Control-Request-Method": "POST"}

	recorder := serve(newGateway(transport, "https://app.example.com"), newRequest(t, http.MethodOptions, "/rest/v1/todos", headers))

	assert.Equal(t, http.StatusNoContent, recorder.Code)
	assert.Equal(t, "https://app.example.com", recorder.Header().Get("Access-Control-Allow-Origin"))
	assert.Zero(t, transport.count())
}

func TestPublicFilesCanBeReadWithoutAnAPIKey(t *testing.T) {
	tests := []struct {
		name   string
		method string
	}{
		{name: "get", method: http.MethodGet},
		{name: "head", method: http.MethodHead},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}
			request := newRequest(t, test.method, "/storage/v1/public/logos/logo.png", map[string]string{
				"Authorization":  "Bearer not-checked-here",
				"X-Baseveo-Role": "service_role",
			})

			recorder := serve(newGateway(transport), request)

			assert.Equal(t, http.StatusOK, recorder.Code)
			forwarded := transport.last(t)
			assert.Equal(t, "/public/logos/logo.png", forwarded.URL.Path)
			assert.Equal(t, "anon", forwarded.Header.Get(proxy.RoleHeader))
			assert.Empty(t, forwarded.Header.Get("Authorization"))
		})
	}
}

func TestSignedURLsWorkWithoutAnAPIKey(t *testing.T) {
	tests := []struct {
		name         string
		method       string
		target       string
		expectedPath string
	}{
		{name: "signed download", method: http.MethodGet, target: "/storage/v1/sign/avatars/me.png?token=t", expectedPath: "/sign/avatars/me.png"},
		{name: "signed upload", method: http.MethodPut, target: "/storage/v1/upload/sign/avatars/me.png?token=t", expectedPath: "/upload/sign/avatars/me.png"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}
			request := newRequest(t, test.method, test.target, map[string]string{"Authorization": "Bearer not-checked-here"})

			recorder := serve(newGateway(transport), request)

			assert.Equal(t, http.StatusOK, recorder.Code)
			forwarded := transport.last(t)
			assert.Equal(t, test.expectedPath, forwarded.URL.Path)
			assert.Equal(t, "t", forwarded.URL.Query().Get("token"))
			assert.Equal(t, "anon", forwarded.Header.Get(proxy.RoleHeader))
			assert.Empty(t, forwarded.Header.Get("Authorization"))
		})
	}
}

func TestOAuthRedirectsReachAuthWithoutAnAPIKey(t *testing.T) {
	transport := &recordingTransport{}

	recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, "/auth/v1/authorize?provider=github", nil))

	assert.Equal(t, http.StatusOK, recorder.Code)
	forwarded := transport.last(t)
	assert.Equal(t, "/authorize", forwarded.URL.Path)
	assert.Equal(t, "anon", forwarded.Header.Get(proxy.RoleHeader))
}

func TestAppleFormPostReachesTheCallbackWithoutAnAPIKey(t *testing.T) {
	transport := &recordingTransport{}

	recorder := serve(newGateway(transport), newRequest(t, http.MethodPost, "/auth/v1/callback", nil))

	assert.Equal(t, http.StatusOK, recorder.Code)
	forwarded := transport.last(t)
	assert.Equal(t, http.MethodPost, forwarded.Method)
	assert.Equal(t, "/callback", forwarded.URL.Path)
	assert.Equal(t, "anon", forwarded.Header.Get(proxy.RoleHeader))
}

func TestKeylessAccessStopsAtPublicReads(t *testing.T) {
	tests := []struct {
		name   string
		method string
		target string
	}{
		{name: "upload to a public path", method: http.MethodPost, target: "/storage/v1/public/logos/logo.png"},
		{name: "delete on a public path", method: http.MethodDelete, target: "/storage/v1/public/logos/logo.png"},
		{name: "private object", method: http.MethodGet, target: "/storage/v1/object/avatars/me.png"},
		{name: "escaping the public path", method: http.MethodGet, target: "/storage/v1/public/../object/avatars/me.png"},
		{name: "public path lookalike", method: http.MethodGet, target: "/storage/v1/publicity/x.png"},
		{name: "keyless path lookalike", method: http.MethodGet, target: "/auth/v1/authorized"},
		{name: "POST below the form POST path", method: http.MethodPost, target: "/auth/v1/callback/more"},
		{name: "POST to another auth path", method: http.MethodPost, target: "/auth/v1/authorize"},
		{name: "PUT on the form POST path", method: http.MethodPut, target: "/auth/v1/callback"},
		{name: "creating a signed URL", method: http.MethodPost, target: "/storage/v1/sign/avatars/me.png"},
		{name: "upload on a read path", method: http.MethodPut, target: "/storage/v1/sign/avatars/me.png"},
		{name: "read on an upload path", method: http.MethodGet, target: "/storage/v1/upload/sign/avatars/me.png"},
		{name: "creating a signed upload", method: http.MethodPost, target: "/storage/v1/upload/sign/avatars/me.png"},
		{name: "upload on a public path", method: http.MethodPut, target: "/storage/v1/public/logos/logo.png"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}

			recorder := serve(newGateway(transport), newRequest(t, test.method, test.target, nil))

			assert.Equal(t, http.StatusUnauthorized, recorder.Code)
			assert.Zero(t, transport.count())
		})
	}
}

func TestAdminRoutesLetOnlyTheServiceRoleThrough(t *testing.T) {
	tests := []struct {
		name         string
		headers      func(t *testing.T) map[string]string
		expectedCode int
	}{
		{
			name:         "service role key",
			headers:      func(*testing.T) map[string]string { return map[string]string{"Apikey": serviceRoleKey} },
			expectedCode: http.StatusOK,
		},
		{
			name:         "anon key",
			headers:      func(*testing.T) map[string]string { return map[string]string{"Apikey": anonKey} },
			expectedCode: http.StatusForbidden,
		},
		{
			name: "service role key with a user token",
			headers: func(t *testing.T) map[string]string {
				return map[string]string{"Apikey": serviceRoleKey, "Authorization": "Bearer " + userToken(t, signingKey, now.Add(time.Hour))}
			},
			expectedCode: http.StatusForbidden,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &recordingTransport{}

			recorder := serve(newGateway(transport), newRequest(t, http.MethodPost, "/meta/v1/query", test.headers(t)))

			assert.Equal(t, test.expectedCode, recorder.Code)
			if test.expectedCode == http.StatusForbidden {
				assert.Contains(t, recorder.Body.String(), "forbidden")
				assert.Zero(t, transport.count())
			}
		})
	}
}

// keyRecorder is a rate limiter that allows everything and records the client keys it counts.
type keyRecorder struct {
	keys []string
}

func (recorder *keyRecorder) Allow(key string) (bool, time.Duration) {
	recorder.keys = append(recorder.keys, key)
	return true, 0
}

func TestRateLimitCountsTheClientBehindATrustedProxy(t *testing.T) {
	trustedProxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}
	tests := []struct {
		name         string
		remoteAddr   string
		forwardedFor []string
		expectedKey  string
	}{
		{name: "direct client", remoteAddr: "203.0.113.5:4242", expectedKey: "203.0.113.5"},
		{name: "forged header from an untrusted peer", remoteAddr: "203.0.113.5:4242", forwardedFor: []string{"198.51.100.1"}, expectedKey: "203.0.113.5"},
		{name: "trusted proxy", remoteAddr: "10.0.0.2:4242", forwardedFor: []string{"198.51.100.1"}, expectedKey: "198.51.100.1"},
		{name: "forged entry left of the proxy's", remoteAddr: "10.0.0.2:4242", forwardedFor: []string{"192.0.2.66, 198.51.100.1"}, expectedKey: "198.51.100.1"},
		{name: "chain of trusted proxies", remoteAddr: "10.0.0.2:4242", forwardedFor: []string{"192.0.2.66, 198.51.100.1, 10.0.0.9"}, expectedKey: "198.51.100.1"},
		{name: "one header line per proxy", remoteAddr: "10.0.0.2:4242", forwardedFor: []string{"192.0.2.66", "198.51.100.1", "10.0.0.9"}, expectedKey: "198.51.100.1"},
		{name: "entry with a port", remoteAddr: "10.0.0.2:4242", forwardedFor: []string{"198.51.100.1:5555"}, expectedKey: "198.51.100.1"},
		{name: "IPv6 client", remoteAddr: "[fd00::2]:4242", forwardedFor: []string{"2001:db8::7"}, expectedKey: "2001:db8::/64"},
		{name: "direct IPv6 client", remoteAddr: "[2001:db8:0:1:aaaa:bbbb:cccc:dddd]:4242", expectedKey: "2001:db8:0:1::/64"},
		{name: "direct IPv4-mapped client", remoteAddr: "[::ffff:203.0.113.5]:4242", expectedKey: "203.0.113.5"},
		{name: "IPv4-mapped client", remoteAddr: "10.0.0.2:4242", forwardedFor: []string{"::ffff:198.51.100.1"}, expectedKey: "198.51.100.1"},
		{name: "trusted proxy without header", remoteAddr: "10.0.0.2:4242", expectedKey: "10.0.0.2"},
		{name: "only trusted entries", remoteAddr: "10.0.0.2:4242", forwardedFor: []string{"10.0.0.8, 10.0.0.9"}, expectedKey: "10.0.0.8"},
		{name: "unreadable entry stops the walk", remoteAddr: "10.0.0.2:4242", forwardedFor: []string{"198.51.100.1, unknown"}, expectedKey: "10.0.0.2"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			limiter := &keyRecorder{}
			gateway := proxy.New(proxy.Dependencies{
				Routes:         []proxy.Route{{Prefix: "/rest/v1", Upstream: upstream("rest:8002"), Secret: restSecret}},
				APIKeys:        apikey.NewKeys(anonKey, serviceRoleKey),
				Limiter:        limiter,
				StrictLimiter:  limiter,
				CORS:           cors.NewPolicy(nil),
				TrustedProxies: trustedProxies,
				Transport:      &recordingTransport{},
			})
			request := newRequest(t, http.MethodGet, "/rest/v1/todos", map[string]string{"Apikey": anonKey})
			request.RemoteAddr = test.remoteAddr
			for _, line := range test.forwardedFor {
				request.Header.Add("X-Forwarded-For", line)
			}

			recorder := serve(gateway, request)

			assert.Equal(t, http.StatusOK, recorder.Code)
			assert.Equal(t, []string{test.expectedKey}, limiter.keys)
		})
	}
}

func TestTwoIPv6AddressesOfOneSlash64ShareALimit(t *testing.T) {
	gateway := newGateway(&recordingTransport{})
	for host := range strictLimit {
		request := newRequest(t, http.MethodPost, "/auth/v1/token", map[string]string{"Apikey": anonKey})
		request.RemoteAddr = fmt.Sprintf("[2001:db8:1:2::%x]:4242", host+1)
		serve(gateway, request)
	}
	sameNetwork := newRequest(t, http.MethodPost, "/auth/v1/token", map[string]string{"Apikey": anonKey})
	sameNetwork.RemoteAddr = "[2001:db8:1:2:ffff:ffff:ffff:ffff]:4242"
	otherNetwork := newRequest(t, http.MethodPost, "/auth/v1/token", map[string]string{"Apikey": anonKey})
	otherNetwork.RemoteAddr = "[2001:db8:1:3::1]:4242"

	limited := serve(gateway, sameNetwork)
	allowed := serve(gateway, otherNetwork)

	assert.Equal(t, http.StatusTooManyRequests, limited.Code)
	assert.Equal(t, http.StatusOK, allowed.Code)
}

func TestTheIPv6PrefixOfTheRateLimitIsConfigurable(t *testing.T) {
	tests := []struct {
		bits        int
		expectedKey string
	}{
		{bits: 48, expectedKey: "2001:db8:1::/48"},
		{bits: 128, expectedKey: "2001:db8:1:2::7/128"},
	}
	for _, test := range tests {
		t.Run(strconv.Itoa(test.bits), func(t *testing.T) {
			limiter := &keyRecorder{}
			gateway := proxy.New(proxy.Dependencies{
				Routes:                  []proxy.Route{{Prefix: "/rest/v1", Upstream: upstream("rest:8002"), Secret: restSecret}},
				APIKeys:                 apikey.NewKeys(anonKey, serviceRoleKey),
				Limiter:                 limiter,
				StrictLimiter:           limiter,
				CORS:                    cors.NewPolicy(nil),
				IPv6RateLimitPrefixBits: test.bits,
				Transport:               &recordingTransport{},
			})
			request := newRequest(t, http.MethodGet, "/rest/v1/todos", map[string]string{"Apikey": anonKey})
			request.RemoteAddr = "[2001:db8:1:2::7]:4242"

			serve(gateway, request)

			assert.Equal(t, []string{test.expectedKey}, limiter.keys)
		})
	}
}

func TestWithoutTrustedProxiesTheHeaderIsIgnored(t *testing.T) {
	transport := &recordingTransport{}
	gateway := newGateway(transport)
	for range strictLimit {
		request := newRequest(t, http.MethodPost, "/auth/v1/token", map[string]string{"Apikey": anonKey})
		serve(gateway, request)
	}

	request := newRequest(t, http.MethodPost, "/auth/v1/token", map[string]string{"Apikey": anonKey, "X-Forwarded-For": "198.51.100.1"})
	recorder := serve(gateway, request)

	assert.Equal(t, http.StatusTooManyRequests, recorder.Code)
}

// bodyReadingTransport reads the whole request body before answering, as a service does, and
// waits delay before it answers. Like the real transport, it gives up when the request is
// cancelled.
type bodyReadingTransport struct {
	delay time.Duration
}

func (transport bodyReadingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		if _, err := io.ReadAll(request.Body); err != nil {
			return nil, err
		}
	}
	select {
	case <-time.After(transport.delay):
	case <-request.Context().Done():
		return nil, request.Context().Err()
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: request}, nil
}

// startTimedGateway serves the rest route over a real loopback connection, which read
// deadlines need, with the given body read timeout.
func startTimedGateway(t *testing.T, bodyReadTimeout, upstreamDelay time.Duration) string {
	t.Helper()
	clock := func() time.Time { return now }
	server := httptest.NewServer(proxy.New(proxy.Dependencies{
		Routes:        []proxy.Route{{Prefix: "/rest/v1", Upstream: upstream("rest:8002"), Secret: restSecret, BodyReadTimeout: bodyReadTimeout}},
		APIKeys:       apikey.NewKeys(anonKey, serviceRoleKey),
		AccessTokens:  trustedKeys(clock),
		Limiter:       ratelimit.New(1000, clock),
		StrictLimiter: ratelimit.New(strictLimit, clock),
		Transport:     bodyReadingTransport{delay: upstreamDelay},
	}))
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

func TestABodySentTooSlowlyIsRefusedWithRequestTimeout(t *testing.T) {
	address := startTimedGateway(t, 100*time.Millisecond, 0)
	connection, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", address)
	require.NoError(t, err)
	t.Cleanup(func() { _ = connection.Close() })

	// Announce ten bytes and send two: the client stalls in the middle of its body.
	_, err = io.WriteString(connection, "POST /rest/v1/rpc/echo HTTP/1.1\r\nHost: gateway\r\nApikey: "+anonKey+"\r\nContent-Length: 10\r\n\r\nab")
	require.NoError(t, err)
	require.NoError(t, connection.SetReadDeadline(time.Now().Add(5*time.Second)))
	response, err := http.ReadResponse(bufio.NewReader(connection), nil)

	require.NoError(t, err)
	t.Cleanup(func() { _ = response.Body.Close() })
	assert.Equal(t, http.StatusRequestTimeout, response.StatusCode)
	var body detailedError
	require.NoError(t, json.NewDecoder(response.Body).Decode(&body))
	assert.Equal(t, "request_timeout", body.Error)
	assert.Equal(t, "body_too_slow", body.Reason)
}

func TestASlowAnswerAfterACompleteBodyIsNotCutOff(t *testing.T) {
	address := startTimedGateway(t, 100*time.Millisecond, 300*time.Millisecond)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+address+"/rest/v1/rpc/echo", strings.NewReader(`{"text":"hello"}`))
	require.NoError(t, err)
	request.Header.Set("Apikey", anonKey)

	response, err := http.DefaultClient.Do(request)

	require.NoError(t, err)
	t.Cleanup(func() { _ = response.Body.Close() })
	assert.Equal(t, http.StatusOK, response.StatusCode)
}
