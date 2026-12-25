package proxy

import (
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/baseveo/baseveo-gateway/internal/accesstoken"
	"github.com/baseveo/baseveo-gateway/internal/apikey"
	"github.com/baseveo/baseveo-gateway/internal/session"
	"github.com/baseveo/baseveo-go/httperror"
)

// The server of a server-rendered application calls the gateway for its visitors. Its key names
// it, and lets it say which visitor each request is for.
const (
	applicationKeyHeader = "Baseveo-Application-Key"
	clientIPHeader       = "Baseveo-Client-Ip"
)

// limit counts the request, and answers it when it is over a limit or its application key is
// wrong. It returns the name of the
// application, empty for any other client, and whether it answered the request. The headers it reads never go further.
//
// The request of an application counts for the visitor it names and for the application. Any
// other counts for its client address, a wrong application key included, so that guessing one is
// limited too.
//
// The calls of edge functions all come from one address: they count together, apart from everyone's.
func (handler *Handler) limit(writer http.ResponseWriter, request *http.Request, perClient RateLimiter, strict, calledByFunction bool) (applicationName string, answered bool) {
	key, visitor := request.Header.Get(applicationKeyHeader), request.Header.Get(clientIPHeader)
	request.Header.Del(applicationKeyHeader)
	request.Header.Del(clientIPHeader)

	perApplication, forFunctions, reason, attempts := handler.dependencies.ApplicationLimiter, handler.dependencies.FunctionsLimiter, "request_limit", "requests"
	if strict {
		perClient, perApplication, forFunctions, reason, attempts = handler.dependencies.StrictLimiter, handler.dependencies.ApplicationStrictLimiter, handler.dependencies.FunctionsStrictLimiter, "sign_in_limit", "sign-in attempts"
	}

	name, known := "", false
	if key != "" {
		name, known = handler.dependencies.Applications.Identify(key)
	}
	if !known && calledByFunction && key == "" {
		if allowed, retryAfter := forFunctions.Allow(functionsClient); !allowed {
			writeRateLimited(writer, "functions_limit", "too many "+attempts+" from the functions of this project", retryAfter)
			return "", true
		}
		return "", false
	}
	if !known {
		if allowed, retryAfter := perClient.Allow(handler.clientKey(request)); !allowed {
			writeRateLimited(writer, reason, "too many "+attempts+" from this address", retryAfter)
			return "", true
		}
		if key != "" {
			httperror.Write(writer, http.StatusUnauthorized, httperror.Response{
				Error: "invalid_application", Reason: "unknown_application_key", Message: "this application key belongs to no application here",
			})
			return "", true
		}
		return "", false
	}

	if visitor != "" {
		address, err := netip.ParseAddr(strings.TrimSpace(visitor))
		if err != nil {
			httperror.Write(writer, http.StatusBadRequest, httperror.Response{
				Error: "invalid_request", Reason: "invalid_client_ip", Message: "Baseveo-Client-IP must be one IP address, without a port",
			})
			return "", true
		}
		// Counted apart from the same address calling the gateway itself: an application can
		// name any address, and must not be able to use up the limit of someone else's client.
		if allowed, retryAfter := perClient.Allow(name + " " + handler.addressKey(normalize(address))); !allowed {
			writeRateLimited(writer, reason, "too many "+attempts+" from this visitor", retryAfter)
			return "", true
		}
	}
	if allowed, retryAfter := perApplication.Allow(name); !allowed {
		writeRateLimited(writer, "application_limit", "too many "+attempts+" from this application", retryAfter)
		return "", true
	}
	return name, false
}

func writeRateLimited(writer http.ResponseWriter, reason, problem string, retryAfter time.Duration) {
	seconds := strconv.Itoa(int(math.Ceil(retryAfter.Seconds())))
	writer.Header().Set("Retry-After", seconds)
	httperror.Write(writer, http.StatusTooManyRequests, httperror.Response{
		Error: "rate_limited", Reason: reason, Message: problem + ", retry in " + seconds + " seconds",
	})
}

// sessionUser is the user of a session, as services are told.
type sessionUser struct {
	userID  string
	headers map[string]string
}

// checkSession has auth check the credential of a request, and removes it from the request. When
// it reports false, it answered the request: nothing is ever forwarded as anon instead.
func (handler *Handler) checkSession(writer http.ResponseWriter, request *http.Request, route Route, applicationName, role, credential string) (sessionUser, bool) {
	request.Header.Del("Authorization")
	refusal := httperror.Response{Error: "invalid_request"}
	switch {
	case applicationName == "":
		refusal.Reason, refusal.Message = "missing_application_key", "a session needs the key of its application in the Baseveo-Application-Key header"
	case role == apikey.RoleServiceRole:
		refusal.Reason, refusal.Message = "conflicting_credentials", "send a session with the anon key: the service_role key would ignore the user's rights"
	case !route.AcceptsSessions:
		refusal.Reason, refusal.Message = "conflicting_credentials", "the service behind "+route.Prefix+" does not take a session"
	}
	if refusal.Reason != "" {
		httperror.Write(writer, http.StatusBadRequest, refusal)
		return sessionUser{}, false
	}

	if !strings.HasPrefix(credential, session.CredentialPrefix) {
		httperror.Write(writer, http.StatusUnauthorized, httperror.Response{
			Error: "invalid_session", Reason: "unknown_session", Message: "this is not a session: sign in again",
		})
		return sessionUser{}, false
	}

	requestID := request.Header.Get(RequestIDHeader)
	startedAt := time.Now()
	checking := session.WithRequestID(request.Context(), requestID)
	var claims accesstoken.Claims
	var err error
	if route.RunsFunctions {
		var token string
		claims, token, err = handler.dependencies.Sessions.CheckForFunction(checking, applicationName, credential)
		if err == nil {
			request.Header.Set("Authorization", "Bearer "+token)
		}
	} else {
		claims, err = handler.dependencies.Sessions.Check(checking, applicationName, credential)
	}
	if refused, isRefusal := errors.AsType[*session.RefusedError](err); isRefusal {
		httperror.Write(writer, http.StatusUnauthorized, httperror.Response{Error: "invalid_session", Reason: refused.Reason, Message: refused.Message})
		return sessionUser{}, false
	}
	var headers map[string]string
	if err == nil {
		headers, err = metadataHeaders(claims)
	}
	if err != nil {
		slog.ErrorContext(request.Context(), "session check failed", "request_id", requestID, "application", applicationName,
			"duration", time.Since(startedAt), "error", err)
		httperror.Write(writer, http.StatusServiceUnavailable, httperror.Response{
			Error: "session_check_unavailable", Message: "the session cannot be checked for now: keep it and try again",
		})
		return sessionUser{}, false
	}
	return sessionUser{userID: claims.Subject, headers: headers}, true
}
