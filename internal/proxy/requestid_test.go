package proxy_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-gateway/internal/proxy"
)

func TestEveryForwardedRequestGetsAnIDTheResponseRepeats(t *testing.T) {
	transport := &recordingTransport{}

	recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", map[string]string{"Apikey": anonKey}))

	id := recorder.Header().Get(proxy.RequestIDHeader)
	assert.Regexp(t, `^[A-Z2-7]{26}$`, id)
	assert.Equal(t, id, transport.last(t).Header.Get(proxy.RequestIDHeader))
}

func TestTheClientCannotChooseTheRequestID(t *testing.T) {
	transport := &recordingTransport{}
	headers := map[string]string{"Apikey": anonKey, proxy.RequestIDHeader: "forged\nline"}

	recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", headers))

	forwarded := transport.last(t).Header.Values(proxy.RequestIDHeader)
	require.Len(t, forwarded, 1)
	assert.NotEqual(t, "forged\nline", forwarded[0])
	assert.Equal(t, forwarded[0], recorder.Header().Get(proxy.RequestIDHeader))
}

func TestTheClientCannotStripTheRequestIDThroughConnection(t *testing.T) {
	transport := &recordingTransport{}
	headers := map[string]string{"Apikey": anonKey, "Connection": proxy.RequestIDHeader}

	recorder := serve(newGateway(transport), newRequest(t, http.MethodGet, "/rest/v1/todos", headers))

	assert.Equal(t, recorder.Header().Get(proxy.RequestIDHeader), transport.last(t).Header.Get(proxy.RequestIDHeader))
}

func TestTheGatewaysOwnErrorsCarryTheRequestID(t *testing.T) {
	tests := []struct {
		name      string
		transport *recordingTransport
		target    string
		headers   map[string]string
	}{
		{name: "unknown service", transport: &recordingTransport{}, target: "/nope", headers: map[string]string{}},
		{name: "missing key", transport: &recordingTransport{}, target: "/rest/v1/todos", headers: map[string]string{}},
		{name: "service down", transport: &recordingTransport{failure: errors.New("refused")}, target: "/rest/v1/todos", headers: map[string]string{"Apikey": anonKey}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := serve(newGateway(test.transport), newRequest(t, http.MethodGet, test.target, test.headers))

			assert.GreaterOrEqual(t, recorder.Code, 400)
			assert.Regexp(t, `^[A-Z2-7]{26}$`, recorder.Header().Get(proxy.RequestIDHeader))
		})
	}
}

func TestEachRequestGetsItsOwnID(t *testing.T) {
	transport := &recordingTransport{}
	gateway := newGateway(transport)

	first := serve(gateway, newRequest(t, http.MethodGet, "/rest/v1/todos", map[string]string{"Apikey": anonKey}))
	second := serve(gateway, newRequest(t, http.MethodGet, "/rest/v1/todos", map[string]string{"Apikey": anonKey}))

	assert.NotEqual(t, first.Header().Get(proxy.RequestIDHeader), second.Header().Get(proxy.RequestIDHeader))
}

func TestBrowsersMayReadTheRequestID(t *testing.T) {
	transport := &recordingTransport{}
	headers := map[string]string{"Apikey": anonKey, "Origin": "https://app.example"}

	recorder := serve(newGateway(transport, "https://app.example"), newRequest(t, http.MethodGet, "/rest/v1/todos", headers))

	assert.Contains(t, recorder.Header().Get("Access-Control-Expose-Headers"), proxy.RequestIDHeader)
}
