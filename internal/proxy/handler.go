// Package proxy is the gateway pipeline: it routes each request to a service after checking
// its API key, rate limit and access token, and tells the service who the caller is.
package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/baseveo/baseveo-gateway/internal/accesstoken"
	"github.com/baseveo/baseveo-gateway/internal/apikey"
	"github.com/baseveo/baseveo-gateway/internal/application"
	"github.com/baseveo/baseveo-gateway/internal/cors"
	"github.com/baseveo/baseveo-gateway/internal/session"
	"github.com/baseveo/baseveo-go/httperror"
	"github.com/baseveo/baseveo-go/requestid"
)

// Headers the gateway sets for services. Any value sent by a client is removed first, so
// services can trust them as long as only the gateway can reach them.
const (
	RoleHeader   = "X-Baseveo-Role"
	UserIDHeader = "X-Baseveo-User-Id"
	// UserMetadataHeader and AppMetadataHeader carry the metadata objects of a user's token, in
	// compact JSON, for row level security policies.
	UserMetadataHeader = "X-Baseveo-User-Metadata"
	AppMetadataHeader  = "X-Baseveo-App-Metadata"
	// ClaimsHeader carries every claim of a user's token, in compact JSON, for baseveo.jwt(),
	// baseveo.aal() and baseveo.is_anonymous() in policies.
	ClaimsHeader = "X-Baseveo-Claims"
	// ApplicationHeader names the server-rendered application whose server sent the request, known
	// by its key. Auth then answers sign-ins with a session credential instead of tokens.
	ApplicationHeader = "X-Baseveo-Application"
	// SecretHeader carries the route's Secret, which shows the service the request comes
	// from the gateway (baseveo-go/gatewayauth).
	SecretHeader         = "X-Baseveo-Gateway-Secret" //nolint:gosec // G101: the name of a header, not a credential
	identityHeaderPrefix = "X-Baseveo-"
	// RequestIDHeader names each request, in the response for the client and in the request for
	// the service, so that one ID finds the request in every log. The gateway always chooses
	// it: a client could otherwise make two requests look like one, or write into the logs.
	RequestIDHeader = requestid.Header
)

// Route sends every request under Prefix to Upstream, without the prefix.
type Route struct {
	Prefix string
	// Disabled is for a service that this installation chose not to run: its requests get 404
	// service_disabled and go nowhere, so that they are not mistaken for an outage.
	Disabled bool
	Upstream *url.URL
	// Secret is sent to the service with every request; the service refuses requests without it.
	Secret string
	// AcceptsAPIKeyInQuery is for WebSocket clients: browsers cannot set headers on the handshake.
	// Only the anon key is accepted there.
	AcceptsAPIKeyInQuery bool
	// StrictPaths are full paths, prefix included, limited by the strict limiter instead of the
	// general one, for endpoints attackers hammer such as password sign-in. A segment written
	// {name} stands for any one non-empty segment, as in /auth/v1/factors/{id}/verify.
	StrictPaths []string
	// KeylessReadPrefixes are full paths, prefix included, at or under which GET and HEAD
	// requests need no API key, for links, <img> tags and browser redirects that cannot send
	// headers. Such reads always run as anon.
	KeylessReadPrefixes []string
	// KeylessUploadPrefixes are full paths, prefix included, at or under which PUT requests need
	// no API key, for uploads that carry their own permission, such as a signed upload URL. They
	// run as anon too.
	KeylessUploadPrefixes []string
	// KeylessFormPostPaths are full paths, prefix included, where POST requests need no API key:
	// exactly these paths, nothing below them. They are for OAuth providers that send the browser
	// back with a form POST, such as Apple. They run as anon too.
	KeylessFormPostPaths []string
	// RequiredRole, when set, is the only caller role let through, for admin services such as
	// meta. A user token turns the caller into authenticated, so it is refused there too.
	RequiredRole string
	// HiddenPrefixes are full paths, prefix included, that the service keeps for the gateway's own
	// calls: they do not exist for clients.
	HiddenPrefixes []string
	// AcceptsSessions is for services that take the session credential of a server-rendered
	// application.
	AcceptsSessions bool
	// RunsFunctions is for the service of edge functions. A call needs no API key: the service
	// applies the access rule of the function, and gets KeyRoleHeader for that. The function acts as
	// its caller, so the user's access token stays in Authorization, and a session becomes one.
	RunsFunctions bool
	// BodyReadTimeout is how long a client may take to send its request body, counted from the
	// start of the request; a client that is slower gets 408 instead of holding a connection
	// open. Zero means no limit. Requests without a body, WebSocket handshakes included, get no
	// deadline, so a connection taken over for a WebSocket never carries one.
	BodyReadTimeout time.Duration
}

// RateLimiter decides whether a client may send one more request.
type RateLimiter interface {
	Allow(key string) (bool, time.Duration)
}

// AccessTokenVerifier checks user access tokens.
type AccessTokenVerifier interface {
	Verify(value string) (accesstoken.Claims, error)
}

// SessionChecker asks auth who holds a session credential, see session.Checker.
type SessionChecker interface {
	Check(ctx context.Context, application, credential string) (accesstoken.Claims, error)
	// CheckForFunction also gives a short access token of the user.
	CheckForFunction(ctx context.Context, application, credential string) (accesstoken.Claims, string, error)
}

// Dependencies are the collaborators of a Handler.
type Dependencies struct {
	Routes        []Route
	APIKeys       apikey.Keys
	AccessTokens  AccessTokenVerifier
	Limiter       RateLimiter
	StrictLimiter RateLimiter
	// Applications are the servers that act for the users of their pages. Without any, Sessions,
	// ApplicationLimiter and ApplicationStrictLimiter are not used.
	Applications application.Keys
	Sessions     SessionChecker
	// ApplicationLimiter and ApplicationStrictLimiter bound each application as a whole, on top of
	// the limits of its visitors.
	ApplicationLimiter       RateLimiter
	ApplicationStrictLimiter RateLimiter
	// FunctionsKey marks the calls that edge functions make, see FunctionsKey. Empty without
	// functions: the two limiters below, which count these calls, are not used then.
	FunctionsKey           string
	FunctionsLimiter       RateLimiter
	FunctionsStrictLimiter RateLimiter
	// DeployKeys let a CI deploy functions without the service_role key.
	DeployKeys application.Keys
	// KeylessLimiter bounds the calls of functions without API key, for each client address, so
	// that they do not use up the limit of the application's own requests.
	KeylessLimiter RateLimiter
	CORS           cors.Policy
	// TrustedProxies are the reverse proxies in front of the gateway. A request from one of them
	// is counted against the client address it gives in X-Forwarded-For; any other request is
	// counted against its TCP peer address, whatever headers it carries.
	TrustedProxies []netip.Prefix
	// IPv6RateLimitPrefixBits is the length of the network an IPv6 client is counted by: one
	// subscriber usually holds a whole /64, so counting single addresses would not bound them.
	// Zero means DefaultIPv6RateLimitPrefixBits. IPv4 clients are counted by address.
	IPv6RateLimitPrefixBits int
	// Transport sends requests to the services; nil means http.DefaultTransport. NewTransport
	// makes one that does not wait for ever.
	Transport http.RoundTripper
}

// DefaultIPv6RateLimitPrefixBits counts an IPv6 client by its /64, the usual assignment of one
// subscriber.
const DefaultIPv6RateLimitPrefixBits = 64

// Handler is the gateway's HTTP entry point.
type Handler struct {
	dependencies Dependencies
	routes       []compiledRoute
}

type compiledRoute struct {
	Route
	proxy *httputil.ReverseProxy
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
	// Set first, so that every answer carries it, the gateway's own errors included.
	requestID := rand.Text()
	writer.Header().Set(RequestIDHeader, requestID)
	request.Header.Set(RequestIDHeader, requestID)

	if handler.dependencies.CORS.Apply(writer, request) {
		return
	}

	// Clean the path before matching, so "/auth/v1/./token" cannot dodge the strict limit and
	// "/auth/v1/../rest/v1" cannot reach a service through another one's route.
	cleanPath := path.Clean("/" + request.URL.Path)
	route, found := handler.match(cleanPath)
	if !found {
		httperror.Write(writer, http.StatusNotFound, httperror.Response{
			Error: "not_found", Reason: "unknown_service", Message: "no service at " + cleanPath, Expected: handler.prefixes(),
		})
		return
	}

	// Before anything else about the service: these routes do not exist for clients.
	if underAny(cleanPath, route.HiddenPrefixes) {
		httperror.Write(writer, http.StatusNotFound, httperror.Response{Error: "not_found", Reason: "unknown_route", Message: "no route at " + cleanPath})
		return
	}

	if route.Disabled {
		httperror.Write(writer, http.StatusNotFound, httperror.Response{
			Error: "service_disabled", Message: "the service behind " + route.Prefix + " is not enabled here", Expected: handler.prefixes(),
		})
		return
	}

	limitBodyReadTime(writer, request, route.BodyReadTimeout)

	functionDepth, calledByFunction := handler.fromFunction(request)
	keylessCall := route.isKeylessCall(cleanPath) && request.Header.Get("Apikey") == "" && !request.URL.Query().Has("apikey")
	perClient := handler.dependencies.Limiter
	if keylessCall {
		perClient = handler.dependencies.KeylessLimiter
	}
	applicationName, answered := handler.limit(writer, request, perClient, route.isStrict(cleanPath), calledByFunction)
	if answered {
		return
	}

	// Proxy and CDN access logs record URLs, so the service_role key, which
	// bypasses row-level security, is refused in the query on every route, even when a header
	// carries a key too. Only the public anon key may travel there.
	if role, valid := handler.dependencies.APIKeys.Identify(request.URL.Query().Get("apikey")); valid && role == apikey.RoleServiceRole {
		httperror.Write(writer, http.StatusUnauthorized, httperror.Response{
			Error: "invalid_api_key", Reason: "key_not_allowed_in_query", Parameter: "apikey",
			Message: "the service_role key must not be sent in the URL, where logs record it: send it in the apikey header",
		})
		return
	}

	presentedKey := request.Header.Get("Apikey")
	if presentedKey == "" && route.AcceptsAPIKeyInQuery {
		presentedKey = request.URL.Query().Get("apikey")
	}
	var callerRole, callerUserID, deployKey string
	var callerMetadata map[string]string
	keyRole := keyRoleNone
	if keylessCall {
		if !handler.acceptKeylessCall(writer, request) {
			return
		}
		callerRole = apikey.RoleAnon
	} else if presentedKey == "" && route.allowsKeyless(request.Method, cleanPath) {
		// No token is checked or forwarded: the request runs as anon whatever it carries.
		callerRole = apikey.RoleAnon
		request.Header.Del("Authorization")
	} else {
		role, valid := handler.dependencies.APIKeys.Identify(presentedKey)
		if !valid {
			if deployKey, valid = handler.identifyDeployKey(route.Route, request, cleanPath); valid {
				role = roleDeploy
			}
		}
		if !valid {
			httperror.Write(writer, http.StatusUnauthorized, apiKeyError(request, presentedKey))
			return
		}
		callerRole, keyRole = role, role

		// Clients that are not signed in send their API key as bearer token; only other values
		// are user tokens to verify.
		authorization := request.Header.Get("Authorization")
		bearer, present := strings.CutPrefix(authorization, "Bearer ")
		if !present && applicationName != "" && authorization != "" {
			// An application that sends a session badly must hear it, not get the answer of a
			// visitor who is not signed in.
			bearer, present = "", true
		}
		switch {
		case !present:
		case bearer == presentedKey:
			if route.RunsFunctions {
				// It can be the service_role key, which a function never gets from a caller.
				request.Header.Del("Authorization")
			}
		case applicationName != "" || strings.HasPrefix(bearer, session.CredentialPrefix):
			claims, checked := handler.checkSession(writer, request, route.Route, applicationName, callerRole, bearer)
			if !checked {
				return
			}
			callerRole, callerUserID, callerMetadata = accesstoken.Role, claims.userID, claims.headers
		default:
			claims, err := handler.dependencies.AccessTokens.Verify(bearer)
			if err != nil {
				// token_expired tells the client that refreshing its session will help.
				reason := "invalid_token"
				if errors.Is(err, accesstoken.ErrTokenExpired) {
					reason = "token_expired"
				}
				writer.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				httperror.Write(writer, http.StatusUnauthorized, httperror.Response{Error: "invalid_token", Reason: reason, Message: "invalid or expired access token"})
				return
			}
			metadata, err := metadataHeaders(claims)
			if err != nil {
				httperror.Write(writer, http.StatusUnauthorized, httperror.Response{Error: "invalid_token", Reason: "invalid_token", Message: "invalid or expired access token"})
				return
			}
			callerRole, callerUserID, callerMetadata = accesstoken.Role, claims.Subject, metadata
		}
	}

	if route.RequiredRole != "" && callerRole != route.RequiredRole {
		httperror.Write(writer, http.StatusForbidden, httperror.Response{
			Error: "forbidden", Reason: "role_not_allowed", Message: "this service needs the " + route.RequiredRole + " key",
			Parameter: "apikey", Expected: []string{route.RequiredRole},
		})
		return
	}

	// Drop every identity header the client sent before setting the verified ones.
	for name := range request.Header {
		if strings.HasPrefix(name, identityHeaderPrefix) {
			request.Header.Del(name)
		}
	}
	request.Header.Set(RoleHeader, callerRole)
	if route.RunsFunctions {
		request.Header.Set(KeyRoleHeader, keyRole)
		if deployKey != "" {
			request.Header.Set(DeployKeyHeader, deployKey)
		}
		if calledByFunction {
			request.Header.Set(FunctionDepthHeader, strconv.Itoa(functionDepth))
		}
	}
	if applicationName != "" {
		request.Header.Set(ApplicationHeader, applicationName)
	}
	if callerUserID != "" {
		request.Header.Set(UserIDHeader, callerUserID)
	}
	for name, value := range callerMetadata {
		request.Header.Set(name, value)
	}

	request.URL.Path = cleanPath
	request.URL.RawPath = ""
	route.proxy.ServeHTTP(writer, request)
}

// metadataHeaders gives the metadata and claims headers of a user's token, compacted so that no
// line break of the JSON can reach a header. A token without metadata gives no metadata header.
func metadataHeaders(claims accesstoken.Claims) (map[string]string, error) {
	headers := map[string]string{}
	values := map[string]json.RawMessage{UserMetadataHeader: claims.UserMetadata, AppMetadataHeader: claims.AppMetadata, ClaimsHeader: claims.All}
	for name, value := range values {
		if len(value) == 0 || string(value) == "null" {
			continue
		}
		var compacted bytes.Buffer
		if err := json.Compact(&compacted, value); err != nil {
			return nil, fmt.Errorf("compact %s: %w", name, err)
		}
		headers[name] = compacted.String()
	}
	return headers, nil
}

// apiKeyError says whether the key is missing, sent where this route does not read it, or
// unknown. None of these reveals a key.
func apiKeyError(request *http.Request, presentedKey string) httperror.Response {
	response := httperror.Response{Error: "invalid_api_key", Reason: "missing_api_key", Parameter: "apikey"}
	switch {
	case presentedKey != "":
		response.Reason, response.Message = "unknown_api_key", "this API key belongs to no project here"
	case request.URL.Query().Has("apikey"):
		response.Message = "this route takes the API key in the apikey header, not in the query"
	default:
		response.Message = "send the project's API key in the apikey header"
	}
	return response
}

// prefixes lists the public path of each enabled service, in route order.
func (handler *Handler) prefixes() []string {
	prefixes := make([]string, 0, len(handler.routes))
	for _, route := range handler.routes {
		if !route.Disabled {
			prefixes = append(prefixes, route.Prefix)
		}
	}
	return prefixes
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
		if matchesPattern(cleanPath, strictPath) {
			return true
		}
	}
	return false
}

// matchesPattern reports whether cleanPath has the segments of pattern, where a {name} segment
// matches any one non-empty segment.
func matchesPattern(cleanPath, pattern string) bool {
	pathSegments := strings.Split(cleanPath, "/")
	patternSegments := strings.Split(pattern, "/")
	if len(pathSegments) != len(patternSegments) {
		return false
	}
	for index, patternSegment := range patternSegments {
		isWildcard := strings.HasPrefix(patternSegment, "{") && strings.HasSuffix(patternSegment, "}")
		if isWildcard && pathSegments[index] != "" {
			continue
		}
		if pathSegments[index] != patternSegment {
			return false
		}
	}
	return true
}

func (route compiledRoute) allowsKeyless(method, cleanPath string) bool {
	switch method {
	case http.MethodGet, http.MethodHead:
		return underAny(cleanPath, route.KeylessReadPrefixes)
	case http.MethodPut:
		return underAny(cleanPath, route.KeylessUploadPrefixes)
	case http.MethodPost:
		return slices.Contains(route.KeylessFormPostPaths, cleanPath)
	default:
		return false
	}
}

// underAny reports whether cleanPath is one of prefixes or below one of them.
func underAny(cleanPath string, prefixes []string) bool {
	for _, prefix := range prefixes {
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
			// Services learn the caller from the identity headers, never from the raw key. No service
			// reads a cookie, and an application's holds the session.
			proxyRequest.Out.Header.Del("Apikey")
			proxyRequest.Out.Header.Del("Cookie")
			// Set again, after the hop-by-hop headers are removed: a client naming one in Connection
			// could otherwise hide from the service that the request has a user or an application.
			for name, values := range proxyRequest.In.Header {
				if strings.HasPrefix(name, identityHeaderPrefix) {
					proxyRequest.Out.Header[name] = values
				}
			}
			// Set on the outgoing request, after the hop-by-hop headers are removed, so that a
			// client naming it in Connection cannot strip it.
			proxyRequest.Out.Header.Set(SecretHeader, route.Secret)
			// For the same reason, copied from the incoming request rather than left to pass.
			proxyRequest.Out.Header.Set(RequestIDHeader, proxyRequest.In.Header.Get(RequestIDHeader))
		},
		ModifyResponse: func(response *http.Response) error {
			// The gateway's ID is already in the answer; a service's own would make two.
			response.Header.Del(RequestIDHeader)
			return nil
		},
		ErrorHandler: func(writer http.ResponseWriter, request *http.Request, err error) {
			if body, wrapped := request.Body.(*clientBody); wrapped && errors.Is(body.readError(), os.ErrDeadlineExceeded) {
				httperror.Write(writer, http.StatusRequestTimeout, httperror.Response{
					Error: "request_timeout", Reason: "body_too_slow", Message: "the request body did not arrive in the time allowed on " + route.Prefix,
				})
				return
			}
			status, answer := http.StatusServiceUnavailable, httperror.Response{Error: "service_unavailable", Message: "the service behind " + route.Prefix + " is unavailable"}
			if tookTooLong(err) {
				status, answer = http.StatusGatewayTimeout, httperror.Response{Error: "gateway_timeout", Message: "the service behind " + route.Prefix + " did not answer in time"}
			}
			slog.ErrorContext(request.Context(), "upstream request failed", "request_id", request.Header.Get(RequestIDHeader),
				"upstream", route.Upstream.Host, "path", request.URL.Path, "answer", answer.Error, "error", err)
			httperror.Write(writer, status, answer)
		},
	}
}
