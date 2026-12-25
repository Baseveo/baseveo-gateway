package cors_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/baseveo/baseveo-gateway/internal/cors"
)

func request(t *testing.T, method, origin string, preflight bool) *http.Request {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), method, "/rest/v1/todos", nil)
	if origin != "" {
		request.Header.Set("Origin", origin)
	}
	if preflight {
		request.Header.Set("Access-Control-Request-Method", http.MethodPost)
	}
	return request
}

func TestAnswersPreflightFromAnAllowedOrigin(t *testing.T) {
	policy := cors.NewPolicy([]string{"https://app.example.com"})
	recorder := httptest.NewRecorder()

	handled := policy.Apply(recorder, request(t, http.MethodOptions, "https://app.example.com", true))

	assert.True(t, handled)
	assert.Equal(t, http.StatusNoContent, recorder.Code)
	assert.Equal(t, "https://app.example.com", recorder.Header().Get("Access-Control-Allow-Origin"))
	assert.Contains(t, recorder.Header().Get("Access-Control-Allow-Headers"), "Apikey")
}

func TestBrowsersMayDescribeTheFilesTheyUpload(t *testing.T) {
	policy := cors.NewPolicy([]string{"https://app.example.com"})
	recorder := httptest.NewRecorder()

	policy.Apply(recorder, request(t, http.MethodOptions, "https://app.example.com", true))

	allowed := recorder.Header().Get("Access-Control-Allow-Headers")
	assert.Contains(t, allowed, "Cache-Control")
	assert.Contains(t, allowed, "X-Metadata")
}

func TestBrowsersMayAskToReplaceAnUploadedFile(t *testing.T) {
	policy := cors.NewPolicy([]string{"https://app.example.com"})
	recorder := httptest.NewRecorder()

	policy.Apply(recorder, request(t, http.MethodOptions, "https://app.example.com", true))

	assert.Contains(t, recorder.Header().Get("Access-Control-Allow-Headers"), "X-Upsert")
}

func TestBrowsersMayChooseTheSchemaOfARestRequest(t *testing.T) {
	policy := cors.NewPolicy([]string{"https://app.example.com"})
	recorder := httptest.NewRecorder()

	policy.Apply(recorder, request(t, http.MethodOptions, "https://app.example.com", true))

	allowed := recorder.Header().Get("Access-Control-Allow-Headers")
	assert.Contains(t, allowed, "Accept-Profile")
	assert.Contains(t, allowed, "Content-Profile")
	assert.Contains(t, recorder.Header().Get("Access-Control-Expose-Headers"), "Content-Profile")
}

func TestAnApplicationAddsItsOwnHeaders(t *testing.T) {
	policy := cors.NewPolicy([]string{"https://app.example.com"}, "X-Idempotency-Key")
	recorder := httptest.NewRecorder()

	policy.Apply(recorder, request(t, http.MethodOptions, "https://app.example.com", true))

	allowed := recorder.Header().Get("Access-Control-Allow-Headers")
	assert.Contains(t, allowed, "Apikey")
	assert.Contains(t, allowed, "X-Idempotency-Key")
	assert.Contains(t, recorder.Header().Get("Access-Control-Expose-Headers"), "Baseveo-Function-Version")
}

func TestAnswersPreflightFromARefusedOriginWithoutCORSHeaders(t *testing.T) {
	policy := cors.NewPolicy([]string{"https://app.example.com"})
	recorder := httptest.NewRecorder()

	handled := policy.Apply(recorder, request(t, http.MethodOptions, "https://evil.example.com", true))

	assert.True(t, handled)
	assert.Empty(t, recorder.Header().Get("Access-Control-Allow-Origin"))
}

func TestLetsOrdinaryRequestsThroughWithCORSHeaders(t *testing.T) {
	tests := []struct {
		name                string
		allowedOrigins      []string
		origin              string
		expectedAllowOrigin string
	}{
		{name: "listed origin", allowedOrigins: []string{"https://app.example.com"}, origin: "https://app.example.com", expectedAllowOrigin: "https://app.example.com"},
		{name: "any origin allowed", allowedOrigins: []string{"*"}, origin: "https://other.example.com", expectedAllowOrigin: "https://other.example.com"},
		{name: "unlisted origin", allowedOrigins: []string{"https://app.example.com"}, origin: "https://evil.example.com", expectedAllowOrigin: ""},
		{name: "no origin, as from a server", allowedOrigins: []string{"*"}, origin: "", expectedAllowOrigin: ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()

			handled := cors.NewPolicy(test.allowedOrigins).Apply(recorder, request(t, http.MethodGet, test.origin, false))

			assert.False(t, handled)
			assert.Equal(t, test.expectedAllowOrigin, recorder.Header().Get("Access-Control-Allow-Origin"))
			assert.Equal(t, "Origin", recorder.Header().Get("Vary"))
		})
	}
}
