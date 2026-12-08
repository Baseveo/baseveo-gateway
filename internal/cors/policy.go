// Package cors lets browser apps on allowed origins call the gateway.
package cors

import (
	"net/http"
	"slices"
)

const (
	allowedMethods = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
	// Cache-Control and X-Metadata describe an uploaded file (storage, decision 0019), and
	// X-Upsert lets an upload replace an existing one. Accept-Profile and Content-Profile choose
	// the schema of a rest request (decision 0021).
	allowedHeaders = "Authorization, Apikey, Content-Type, Prefer, Range, Cache-Control, X-Metadata, X-Upsert, Accept-Profile, Content-Profile"
	// X-Request-Id is proxy.RequestIDHeader: a browser app needs it to report a failure.
	// Content-Profile names the schema rest served.
	exposedHeaders = "Content-Range, Content-Profile, Retry-After, X-Request-Id"
	// preflightMaxAge lets browsers reuse a preflight answer for ten minutes.
	preflightMaxAge = "600"
)

// Policy decides which origins may call the gateway from a browser.
type Policy struct {
	allowAnyOrigin bool
	origins        []string
}

// NewPolicy allows the listed origins; "*" allows any origin. An empty list allows none.
func NewPolicy(origins []string) Policy {
	return Policy{allowAnyOrigin: slices.Contains(origins, "*"), origins: origins}
}

// Apply adds the CORS headers for an allowed origin. It answers preflight requests itself and
// then returns true, meaning the request is fully handled.
func (policy Policy) Apply(writer http.ResponseWriter, request *http.Request) bool {
	origin := request.Header.Get("Origin")
	isPreflight := request.Method == http.MethodOptions &&
		origin != "" && request.Header.Get("Access-Control-Request-Method") != ""

	// Responses differ by origin, so shared caches must not mix them up.
	writer.Header().Add("Vary", "Origin")
	if origin != "" && policy.allows(origin) {
		writer.Header().Set("Access-Control-Allow-Origin", origin)
		writer.Header().Set("Access-Control-Expose-Headers", exposedHeaders)
		if isPreflight {
			writer.Header().Set("Access-Control-Allow-Methods", allowedMethods)
			writer.Header().Set("Access-Control-Allow-Headers", allowedHeaders)
			writer.Header().Set("Access-Control-Max-Age", preflightMaxAge)
		}
	}

	if isPreflight {
		// A preflight from a refused origin gets no CORS headers, so the browser blocks the call.
		writer.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}

func (policy Policy) allows(origin string) bool {
	return policy.allowAnyOrigin || slices.Contains(policy.origins, origin)
}
