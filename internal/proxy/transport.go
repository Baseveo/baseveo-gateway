package proxy

import (
	"errors"
	"net"
	"net/http"
	"time"
)

// connectTimeout bounds the connection to a service, which is on the same network: a host that
// does not answer at all is as good as down.
const connectTimeout = 5 * time.Second

// NewTransport sends requests to the services, and gives up on one that has the whole request
// and does not start its answer within responseTimeout. An answer that has started, a long
// download or a WebSocket included, is never cut off.
func NewTransport(responseTimeout time.Duration) *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: connectTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   connectTimeout,
		ResponseHeaderTimeout: responseTimeout,
		ForceAttemptHTTP2:     true,
		// Each service is one host. The default of 2 idle connections for each would open and close
		// one for nearly every request under load.
		MaxIdleConns:          500,
		MaxIdleConnsPerHost:   100,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

// tookTooLong tells a service that took the request and did not answer it in time from one that
// could not be reached: only the first may have done what it was asked.
func tookTooLong(err error) bool {
	if operation, ok := errors.AsType[*net.OpError](err); ok && operation.Op == "dial" {
		return false
	}
	timeout, ok := errors.AsType[net.Error](err)
	return ok && timeout.Timeout()
}
