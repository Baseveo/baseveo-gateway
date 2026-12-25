package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-gateway/internal/apikey"
	"github.com/baseveo/baseveo-gateway/internal/config"
	"github.com/baseveo/baseveo-gateway/internal/proxy"
	"github.com/baseveo/baseveo-gateway/internal/ratelimit"
)

const (
	anonKey        = "anon-key-anon-key-anon-key-anon-key-0001"
	serviceRoleKey = "service-key-service-key-service-key-0001"
)

// startGateway serves the routes of profile over the loopback, every service being upstream.
func startGateway(t *testing.T, profile config.Profile, upstream string, timeout time.Duration) string {
	t.Helper()
	address, err := url.Parse(upstream)
	require.NoError(t, err)
	transport := proxy.NewTransport(timeout)
	t.Cleanup(transport.CloseIdleConnections)
	server := httptest.NewServer(proxy.New(proxy.Dependencies{
		Routes: routes(config.Config{
			Profile:         profile,
			Upstreams:       config.Upstreams{Auth: address, Rest: address, Realtime: address, Storage: address, Meta: address, Functions: address},
			BodyReadTimeout: 200 * time.Millisecond, StorageBodyReadTimeout: 200 * time.Millisecond,
		}),
		APIKeys:        apikey.NewKeys(anonKey, serviceRoleKey),
		Limiter:        ratelimit.New(1000, time.Now),
		StrictLimiter:  ratelimit.New(1000, time.Now),
		KeylessLimiter: ratelimit.New(1000, time.Now),
		Transport:      transport,
	}))
	t.Cleanup(server.Close)
	return server.URL
}

type answer struct {
	Error    string   `json:"error"`
	Expected []string `json:"expected"`
}

func get(t *testing.T, address, key string) (int, answer) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	require.NoError(t, err)
	if key != "" {
		request.Header.Set("Apikey", key)
	}
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	var body answer
	require.NoError(t, json.NewDecoder(response.Body).Decode(&body))
	return response.StatusCode, body
}

func TestEachProfileForwardsToItsServicesOnly(t *testing.T) {
	every := []string{"/auth/v1", "/rest/v1", "/realtime/v1", "/storage/v1", "/meta/v1"}
	tests := map[config.Profile]int{config.ProfileAuth: 1, config.ProfileAPI: 2, config.ProfileBackend: 4, config.ProfileFull: 5}

	for profile, count := range tests {
		t.Run(string(profile), func(t *testing.T) {
			var received atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				received.Add(1)
				_, _ = io.WriteString(writer, "{}")
			}))
			t.Cleanup(upstream.Close)
			gateway := startGateway(t, profile, upstream.URL, 5*time.Second)

			for index, prefix := range every {
				before := received.Load()
				status, body := get(t, gateway+prefix+"/readyz", serviceRoleKey)
				if index < count {
					assert.Equal(t, http.StatusOK, status, prefix)
					assert.Equal(t, before+1, received.Load(), prefix)
					continue
				}
				assert.Equal(t, http.StatusNotFound, status, prefix)
				assert.Equal(t, answer{Error: "service_disabled", Expected: every[:count]}, body, prefix)
				assert.Equal(t, before, received.Load(), prefix)
			}
		})
	}
}

func TestAKeylessPathOfADisabledServiceGoesNowhere(t *testing.T) {
	gateway := startGateway(t, config.ProfileAuth, "http://127.0.0.1:1", time.Second)

	status, body := get(t, gateway+"/storage/v1/public/avatars/a.png", "")

	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "service_disabled", body.Error)
}

func TestAServiceThatRefusesConnectionsIsUnavailable(t *testing.T) {
	stopped := httptest.NewServer(http.NotFoundHandler())
	stopped.Close()
	gateway := startGateway(t, config.ProfileFull, stopped.URL, 5*time.Second)

	status, body := get(t, gateway+"/rest/v1/todos", anonKey)

	assert.Equal(t, http.StatusServiceUnavailable, status)
	assert.Equal(t, "service_unavailable", body.Error)
}

func TestAServiceThatNeverAnswersTimesOutAndIsLetGo(t *testing.T) {
	released := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		<-request.Context().Done()
		close(released)
	}))
	t.Cleanup(silent.Close)
	gateway := startGateway(t, config.ProfileFull, silent.URL, 100*time.Millisecond)

	status, body := get(t, gateway+"/rest/v1/todos", anonKey)

	assert.Equal(t, http.StatusGatewayTimeout, status)
	assert.Equal(t, "gateway_timeout", body.Error)
	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection to the service is still open")
	}
}

func TestAClientTooSlowIsNotTakenForAServiceTooSlow(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		_, _ = io.Copy(io.Discard, request.Body)
	}))
	t.Cleanup(upstream.Close)
	gateway := startGateway(t, config.ProfileFull, upstream.URL, 50*time.Millisecond)
	connection, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(gateway, "http://"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = connection.Close() })

	_, err = io.WriteString(connection, "POST /rest/v1/todos HTTP/1.1\r\nHost: gateway\r\nApikey: "+anonKey+"\r\nContent-Length: 10\r\n\r\nab")
	require.NoError(t, err)
	require.NoError(t, connection.SetReadDeadline(time.Now().Add(5*time.Second)))
	response, err := http.ReadResponse(bufio.NewReader(connection), nil)

	require.NoError(t, err)
	t.Cleanup(func() { _ = response.Body.Close() })
	assert.Equal(t, http.StatusRequestTimeout, response.StatusCode)
}

func TestAnAnswerThatHasStartedIsNeverCutOff(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(writer, `{"error":`)
		_ = http.NewResponseController(writer).Flush()
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(writer, `"none"}`)
	}))
	t.Cleanup(upstream.Close)
	gateway := startGateway(t, config.ProfileFull, upstream.URL, 100*time.Millisecond)

	status, body := get(t, gateway+"/storage/v1/public/a/large.json", "")

	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "none", body.Error)
}

func TestAWebSocketOutlivesTheTimeoutOfTheAnswer(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		connection, buffered, err := http.NewResponseController(writer).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_, _ = io.WriteString(connection, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		line, _ := buffered.ReadString('\n')
		_, _ = io.WriteString(connection, line)
	}))
	t.Cleanup(upstream.Close)
	gateway := startGateway(t, config.ProfileFull, upstream.URL, 100*time.Millisecond)
	connection, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(gateway, "http://"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = connection.Close() })
	require.NoError(t, connection.SetReadDeadline(time.Now().Add(5*time.Second)))
	reader := bufio.NewReader(connection)

	_, err = io.WriteString(connection, "GET /realtime/v1/websocket HTTP/1.1\r\nHost: gateway\r\nApikey: "+anonKey+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	require.NoError(t, err)
	response, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = response.Body.Close() })
	require.Equal(t, http.StatusSwitchingProtocols, response.StatusCode)
	time.Sleep(300 * time.Millisecond)
	_, err = io.WriteString(connection, "still here\n")
	require.NoError(t, err)
	line, err := reader.ReadString('\n')

	require.NoError(t, err)
	assert.Equal(t, "still here\n", line)
}

func TestTheServicesThatTakeASession(t *testing.T) {
	var accepting []string
	for _, route := range routes(config.Config{Profile: config.ProfileFull}) {
		if route.AcceptsSessions {
			accepting = append(accepting, route.Prefix)
		}
	}

	assert.Equal(t, []string{"/auth/v1", "/rest/v1", "/storage/v1", "/functions/v1"}, accepting)
}

func TestTheInternalRoutesOfAuthDoNotExistForClients(t *testing.T) {
	gateway := startGateway(t, config.ProfileFull, "http://127.0.0.1:1", time.Second)

	status, body := get(t, gateway+"/auth/v1/internal/sessions/resolve", serviceRoleKey)

	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "not_found", body.Error)
}
