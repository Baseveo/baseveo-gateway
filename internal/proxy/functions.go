package proxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"

	"github.com/baseveo/baseveo-gateway/internal/session"
	"github.com/baseveo/baseveo-go/httperror"
)

// Edge functions reach the API through this gateway like any client, but all from the address of
// their service. The service marks their calls with a key, which a function cannot read.
const (
	functionsKeyHeader  = "Baseveo-Functions-Key"
	functionDepthHeader = "Baseveo-Function-Depth"

	// KeyRoleHeader tells the service of functions which API key came with a call, or keyRoleNone:
	// the access rule of the function decides, not the gateway.
	KeyRoleHeader = "X-Baseveo-Key-Role"
	keyRoleNone   = "none"
	// roleDeploy is the role of a deploy key. It exists for the service of functions only.
	roleDeploy = "functions_deploy"
	// DeployKeyHeader tells the service the name of the deploy key, for its log.
	DeployKeyHeader = "X-Baseveo-Deploy-Key"
	// FunctionDepthHeader counts the functions that called each other to get here.
	FunctionDepthHeader = "X-Baseveo-Function-Depth"
)

// functionsClient is what the calls of functions count for, all together.
const functionsClient = "functions"

// FunctionsKey gives the key of the calls that functions make. The service of functions computes
// the same from the secret the two share. It is empty without functions.
func FunctionsKey(serviceSecret string) string {
	if serviceSecret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(serviceSecret))
	mac.Write([]byte("baseveo calls from functions"))
	return hex.EncodeToString(mac.Sum(nil))
}

// fromFunction tells whether an edge function sends the request, and how many of them called each
// other to get here. It removes what tells so: only a function's own depth is ever believed.
func (handler *Handler) fromFunction(request *http.Request) (depth int, known bool) {
	key, claimed := request.Header.Get(functionsKeyHeader), request.Header.Get(functionDepthHeader)
	request.Header.Del(functionsKeyHeader)
	request.Header.Del(functionDepthHeader)
	expected := handler.dependencies.FunctionsKey
	if expected == "" || subtle.ConstantTimeCompare([]byte(key), []byte(expected)) != 1 {
		return 0, false
	}
	// The service always sends a number: without one, the call counts as the first of a chain.
	depth, err := strconv.Atoi(claimed)
	if err != nil || depth < 1 {
		depth = 1
	}
	return depth, true
}

// serviceSegments are what the service of functions keeps under its prefix for itself. They need an
// API key, unlike a function that anyone may call.
var serviceSegments = map[string]bool{"": true, "admin": true, "executions": true, "healthz": true, "readyz": true}

// isKeylessCall tells whether a request without API key goes to a function. Whether that function
// accepts it is for its service to say, which knows the version it is about to run.
func (route Route) isKeylessCall(cleanPath string) bool {
	if !route.RunsFunctions {
		return false
	}
	name, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(cleanPath, route.Prefix), "/"), "/")
	return !serviceSegments[name]
}

// identifyDeployKey gives the name of the deploy key that request holds. A deploy key opens the
// administration of functions only, whose service says what it may do there. It is read from the
// header only: the logs of proxies hold the URL.
func (handler *Handler) identifyDeployKey(route Route, request *http.Request, cleanPath string) (string, bool) {
	if !route.RunsFunctions || !underAny(cleanPath, []string{route.Prefix + "/admin"}) {
		return "", false
	}
	return handler.dependencies.DeployKeys.Identify(request.Header.Get("Apikey"))
}

// acceptKeylessCall leaves the Authorization header of a call without API key as it is: a webhook
// may sign its calls there. It answers, and reports false, when the header holds a credential of
// this project, which must not reach a function.
func (handler *Handler) acceptKeylessCall(writer http.ResponseWriter, request *http.Request) bool {
	_, value, _ := strings.Cut(request.Header.Get("Authorization"), " ")
	value = strings.TrimSpace(value)
	_, isKey := handler.dependencies.APIKeys.Identify(value)
	_, isDeployKey := handler.dependencies.DeployKeys.Identify(value)
	if !isKey && !isDeployKey && !strings.HasPrefix(value, session.CredentialPrefix) {
		return true
	}
	httperror.Write(writer, http.StatusUnauthorized, httperror.Response{
		Error: "invalid_api_key", Reason: "missing_api_key", Parameter: "apikey",
		Message: "a credential of this project needs its API key next to it, in the apikey header",
	})
	return false
}
