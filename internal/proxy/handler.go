// Package proxy is the gateway pipeline: it routes each request to a service after checking
// its API key, rate limit and access token, and tells the service who the caller is.
package proxy

import (
	"encoding/json"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/baseveo/baseveo-gateway/internal/accesstoken"
	"github.com/baseveo/baseveo-gateway/internal/apikey"
	"github.com/baseveo/baseveo-gateway/internal/cors"
)

// Headers the gateway sets for services. Any value sent by a client is removed first, so
// services can trust them as long as only the gateway can reach them.
const (
	RoleHeader   = "X-Baseveo-Role"
	UserIDHeader = "X-Baseveo-User-Id"
	// SecretHeader carries the route's Secret, which shows the service the request comes
	// from the gateway (baseveo-go/gatewayauth).
	SecretHeader         = "X-Baseveo-Gateway-Secret" //nolint:gosec // G101: the name of a header, not a credential
	identityHeaderPrefix = "X-Baseveo-"
)

// Route sends every request under Prefix to Upstream, without the prefix.
type Route struct {
	Prefix   string
	Upstream *url.URL
	// Secret is sent to the service with every request; the service refuses requests without it.
	Secret string
	// AcceptsAPIKeyInQuery is for WebSocket clients: browsers cannot set headers on the handshake.
	AcceptsAPIKeyInQuery bool
	// StrictPaths are full paths, prefix included, limited by the strict limiter instead of the
	// general one, for endpoints attackers hammer such as password sign-in.
	StrictPaths []string
	// KeylessReadPrefixes are full paths, prefix included, at or under which GET and HEAD
	// requests need no API key, for links, <img> tags and browser redirects that cannot send
	// headers. Such reads always run as anon.
	KeylessReadPrefixes []string
	// RequiredRole, when set, is the only caller role let through, for admin services such as
	// meta. A user token turns the caller into authenticated, so it is refused there too.
	RequiredRole string
}

// RateLimiter decides whether a client may send one more request.
type RateLimiter interface {
	Allow(key string) (bool, time.Duration)
}

// AccessTokenVerifier checks user access tokens.
type AccessTokenVerifier interface {
	Verify(value string) (accesstoken.Claims, error)
}

// Dependencies are the collaborators of a Handler.
type Dependencies struct {
	Routes        []Route
	APIKeys       apikey.Keys
	AccessTokens  AccessTokenVerifier
	Limiter       RateLimiter
	StrictLimiter RateLimiter
	CORS          cors.Policy
	// Transport sends requests to the services; nil means http.DefaultTransport.
	Transport http.RoundTripper
}

// Handler is the gateway's HTTP entry point.
type Handler struct {
	dependencies Dependencies
	routes       []compiledRoute
}

type compiledRoute struct {
	Route
	proxy *httputil.ReverseProxy
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// New builds the gateway handler.
func New(dependencies Dependencies) *Handler {
	handler := &Handler{dependencies: dependencies}
	for _, route := range dependencies.Routes {
		handler.routes = append(handler.routes, compiledRoute{Route: route, proxy: newReverseProxy(route, dependencies.Transport)})
	}
	return handler
}

// ServeHTTP runs the pipeline. The order matters: rate limiting comes before key checks so
// that guessing keys is limited too.
func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if handler.dependencies.CORS.Apply(writer, request) {
		return
	}

	// Clean the path before matching, so "/auth/v1/./token" cannot dodge the strict limit and
	// "/auth/v1/../rest/v1" cannot reach a service through another one's route.
	cleanPath := path.Clean("/" + request.URL.Path)
	route, found := handler.match(cleanPath)
	if !found {
		writeError(writer, http.StatusNotFound, "not_found", "no service at this path")
		return
	}

	limiter := handler.dependencies.Limiter
	if route.isStrict(cleanPath) {
		limiter = handler.dependencies.StrictLimiter
	}
	if allowed, retryAfter := limiter.Allow(clientIP(request)); !allowed {
		writer.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retryAfter.Seconds()))))
		writeError(writer, http.StatusTooManyRequests, "rate_limited", "too many requests, retry later")
		return
	}

	presentedKey := request.Header.Get("Apikey")
	if presentedKey == "" && route.AcceptsAPIKeyInQuery {
		presentedKey = request.URL.Query().Get("apikey")
	}
	var callerRole, callerUserID string
	if presentedKey == "" && route.allowsKeylessRead(request.Method, cleanPath) {
		// No token is checked or forwarded: the read runs as anon whatever the request carries.
		callerRole = apikey.RoleAnon
		request.Header.Del("Authorization")
	} else {
		role, valid := handler.dependencies.APIKeys.Identify(presentedKey)
		if !valid {
			writeError(writer, http.StatusUnauthorized, "invalid_api_key", "missing or invalid apikey")
			return
		}
		callerRole = role

		// Clients that are not signed in send their API key as bearer token; only other values
		// are user tokens to verify.
		if bearer, present := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer "); present && bearer != presentedKey {
			claims, err := handler.dependencies.AccessTokens.Verify(bearer)
			if err != nil {
				writer.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				writeError(writer, http.StatusUnauthorized, "invalid_token", "invalid or expired access token")
				return
			}
			callerRole, callerUserID = accesstoken.Role, claims.Subject
		}
	}

	if route.RequiredRole != "" && callerRole != route.RequiredRole {
		writeError(writer, http.StatusForbidden, "forbidden", "this service needs the "+route.RequiredRole+" key")
		return
	}

	// Drop every identity header the client sent before setting the verified ones.
	for name := range request.Header {
		if strings.HasPrefix(name, identityHeaderPrefix) {
			request.Header.Del(name)
		}
	}
	request.Header.Set(RoleHeader, callerRole)
	if callerUserID != "" {
		request.Header.Set(UserIDHeader, callerUserID)
	}

	request.URL.Path = cleanPath
	request.URL.RawPath = ""
	route.proxy.ServeHTTP(writer, request)
}

func (handler *Handler) match(cleanPath string) (compiledRoute, bool) {
	for _, route := range handler.routes {
		if cleanPath == route.Prefix || strings.HasPrefix(cleanPath, route.Prefix+"/") {
			return route, true
		}
	}
	return compiledRoute{}, false
}

func (route compiledRoute) isStrict(cleanPath string) bool {
	for _, strictPath := range route.StrictPaths {
		if cleanPath == strictPath {
			return true
		}
	}
	return false
}

func (route compiledRoute) allowsKeylessRead(method, cleanPath string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	for _, prefix := range route.KeylessReadPrefixes {
		if cleanPath == prefix || strings.HasPrefix(cleanPath, prefix+"/") {
			return true
		}
	}
	return false
}

func newReverseProxy(route Route, transport http.RoundTripper) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(proxyRequest *httputil.ProxyRequest) {
			outgoingPath := strings.TrimPrefix(proxyRequest.In.URL.Path, route.Prefix)
			if outgoingPath == "" {
				outgoingPath = "/"
			}
			proxyRequest.Out.URL.Path = outgoingPath
			proxyRequest.Out.URL.RawPath = ""
			if route.AcceptsAPIKeyInQuery {
				query := proxyRequest.Out.URL.Query()
				if query.Has("apikey") {
					query.Del("apikey")
					proxyRequest.Out.URL.RawQuery = query.Encode()
				}
			}
			proxyRequest.SetURL(route.Upstream)
			proxyRequest.SetXForwarded()
			// Services learn the caller from the identity headers, never from the raw key.
			proxyRequest.Out.Header.Del("Apikey")
			// Set on the outgoing request, after the hop-by-hop headers are removed, so that a
			// client naming it in Connection cannot strip it.
			proxyRequest.Out.Header.Set(SecretHeader, route.Secret)
		},
		ErrorHandler: func(writer http.ResponseWriter, request *http.Request, err error) {
			slog.ErrorContext(request.Context(), "upstream request failed", "upstream", route.Upstream.Host, "path", request.URL.Path, "error", err)
			writeError(writer, http.StatusBadGateway, "upstream_unavailable", "the service is unavailable")
		},
	}
}

// clientIP uses the TCP peer address only: X-Forwarded-For is set by the client and could be
// forged to dodge the rate limit.
func clientIP(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		return request.RemoteAddr
	}
	return host
}

func writeError(writer http.ResponseWriter, status int, code, message string) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	if err := json.NewEncoder(writer).Encode(errorResponse{Error: code, Message: message}); err != nil {
		slog.Warn("error response not written", "error", err)
	}
}
