package config_test

import (
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-gateway/internal/config"
	basetoken "github.com/baseveo/baseveo-go/accesstoken"
)

// publicKey is a fixed key, so every test reads the same value.
var publicKey = generatedPublicKey(1)

func generatedPublicKey(seed byte) string {
	key, err := basetoken.GenerateKey(rand.NewChaCha8([32]byte{seed}))
	if err != nil {
		panic(err)
	}
	return key.Public().Encode()
}

var requiredValues = map[string]string{ //nolint:gosec // test fixtures, not real credentials
	"JWT_PUBLIC_KEYS":         publicKey,
	"ANON_KEY":                "anon-key-anon-key-anon-key-anon-key-01",
	"SERVICE_ROLE_KEY":        "service-key-service-key-service-key-01",
	"AUTH_SERVICE_SECRET":     "auth-secret-auth-secret-auth-secret-01",
	"REST_SERVICE_SECRET":     "rest-secret-rest-secret-rest-secret-01",
	"REALTIME_SERVICE_SECRET": "realtime-secret-realtime-secret-0001",
	"STORAGE_SERVICE_SECRET":  "storage-secret-storage-secret-000001",
	"META_SERVICE_SECRET":     "meta-secret-meta-secret-meta-secret-01",
}

func environment(overrides map[string]string) func(string) (string, bool) {
	values := maps.Clone(requiredValues)
	maps.Copy(values, overrides)
	return func(name string) (string, bool) {
		value, found := values[name]
		return value, found
	}
}

func TestLoadAppliesDefaults(t *testing.T) {
	settings, err := config.Load(environment(nil))

	require.NoError(t, err)
	assert.Equal(t, "8000", settings.Port)
	assert.Equal(t, "http://auth:8001", settings.Upstreams.Auth.String())
	assert.Equal(t, "http://storage:8004", settings.Upstreams.Storage.String())
	assert.Equal(t, "http://meta:8005", settings.Upstreams.Meta.String())
	assert.Equal(t, "baseveo-auth", settings.JWTIssuer)
	assert.Equal(t, 600, settings.RateLimitPerMinute)
	assert.Equal(t, 30, settings.AuthRateLimitPerMinute)
	assert.Empty(t, settings.CORSAllowedOrigins)
	assert.Empty(t, settings.ApplicationKeys)
	assert.Equal(t, 60000, settings.ApplicationRateLimitPerMinute)
	assert.Equal(t, 600, settings.ApplicationAuthRateLimitPerMinute)
	assert.Empty(t, settings.TrustedProxies)
	assert.Equal(t, 64, settings.IPv6RateLimitPrefixBits)
	assert.Equal(t, 30*time.Second, settings.BodyReadTimeout)
	assert.Equal(t, time.Hour, settings.StorageBodyReadTimeout)
	assert.Equal(t, 3*time.Minute, settings.UpstreamTimeout)
	assert.Equal(t, config.ProfileFull, settings.Profile)
	assert.Equal(t, config.ServiceSecrets{
		Auth:     requiredValues["AUTH_SERVICE_SECRET"],
		Rest:     requiredValues["REST_SERVICE_SECRET"],
		Realtime: requiredValues["REALTIME_SERVICE_SECRET"],
		Storage:  requiredValues["STORAGE_SERVICE_SECRET"],
		Meta:     requiredValues["META_SERVICE_SECRET"],
	}, settings.ServiceSecrets)
}

func TestLoadAsksOnlyForTheSecretsOfTheProfile(t *testing.T) {
	names := map[config.Service]string{
		config.Auth: "AUTH_SERVICE_SECRET", config.Rest: "REST_SERVICE_SECRET", config.Realtime: "REALTIME_SERVICE_SECRET",
		config.Storage: "STORAGE_SERVICE_SECRET", config.Meta: "META_SERVICE_SECRET",
	}
	tests := map[config.Profile][]config.Service{
		config.ProfileAuth:    {config.Auth},
		config.ProfileAPI:     {config.Auth, config.Rest},
		config.ProfileBackend: {config.Auth, config.Rest, config.Realtime, config.Storage},
		config.ProfileFull:    {config.Auth, config.Rest, config.Realtime, config.Storage, config.Meta},
	}

	for profile, enabled := range tests {
		t.Run(string(profile), func(t *testing.T) {
			without := func(absent func(config.Service) bool) map[string]string {
				overrides := map[string]string{"BASEVEO_PROFILE": string(profile)}
				for service, name := range names {
					if absent(service) {
						overrides[name] = ""
					}
				}
				return overrides
			}

			_, err := config.Load(environment(without(func(service config.Service) bool { return !slices.Contains(enabled, service) })))
			require.NoError(t, err)

			for _, required := range enabled {
				_, err := config.Load(environment(without(func(service config.Service) bool { return service == required })))
				require.ErrorContains(t, err, names[required]+" must be at least 32 bytes")
			}
		})
	}
}

func TestLoadIgnoresTheSettingsOfAServiceLeftOut(t *testing.T) {
	settings, err := config.Load(environment(map[string]string{
		"BASEVEO_PROFILE": "auth", "REST_SERVICE_SECRET": requiredValues["AUTH_SERVICE_SECRET"], "META_URL": "not a URL",
	}))

	require.NoError(t, err)
	assert.Equal(t, config.ServiceSecrets{Auth: requiredValues["AUTH_SERVICE_SECRET"]}, settings.ServiceSecrets)
	assert.Nil(t, settings.Upstreams.Rest)
}

func TestLoadReadsTheIPv6PrefixOfTheRateLimit(t *testing.T) {
	settings, err := config.Load(environment(map[string]string{"RATE_LIMIT_IPV6_PREFIX": "56"}))

	require.NoError(t, err)
	assert.Equal(t, 56, settings.IPv6RateLimitPrefixBits)
}

func TestLoadReadsTheBodyReadTimeouts(t *testing.T) {
	settings, err := config.Load(environment(map[string]string{"BODY_READ_TIMEOUT": "10s", "STORAGE_BODY_READ_TIMEOUT": "3h"}))

	require.NoError(t, err)
	assert.Equal(t, 10*time.Second, settings.BodyReadTimeout)
	assert.Equal(t, 3*time.Hour, settings.StorageBodyReadTimeout)
}

func TestLoadReadsCORSOriginsAsAList(t *testing.T) {
	settings, err := config.Load(environment(map[string]string{"CORS_ALLOWED_ORIGINS": " http://localhost:5173 , https://app.example.com,"}))

	require.NoError(t, err)
	assert.Equal(t, []string{"http://localhost:5173", "https://app.example.com"}, settings.CORSAllowedOrigins)
}

func TestLoadReadsTrustedProxiesAsRangesOrAddresses(t *testing.T) {
	settings, err := config.Load(environment(map[string]string{"TRUSTED_PROXIES": " 10.1.2.3/8 , 192.0.2.7, fd00::/8,2001:db8::1"}))

	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.0.2.7/32"),
		netip.MustParsePrefix("fd00::/8"),
		netip.MustParsePrefix("2001:db8::1/128"),
	}, settings.TrustedProxies)
}

func TestLoadReportsEveryProblem(t *testing.T) {
	tests := []struct {
		name            string
		overrides       map[string]string
		expectedProblem string
	}{
		{name: "missing public keys", overrides: map[string]string{"JWT_PUBLIC_KEYS": ""}, expectedProblem: "JWT_PUBLIC_KEYS: key 1: invalid access token key"},
		{name: "malformed public keys", overrides: map[string]string{"JWT_PUBLIC_KEYS": publicKey + ",not-a-key"}, expectedProblem: "JWT_PUBLIC_KEYS: key 2: invalid access token key"},
		{name: "missing anon key", overrides: map[string]string{"ANON_KEY": ""}, expectedProblem: "ANON_KEY must be at least 32 bytes"},
		{name: "missing service secret", overrides: map[string]string{"META_SERVICE_SECRET": ""}, expectedProblem: "META_SERVICE_SECRET must be at least 32 bytes"},
		{name: "example anon key", overrides: map[string]string{"ANON_KEY": "change-me-to-a-public-key-of-at-least-32-bytes"}, expectedProblem: "ANON_KEY is an example value: generate one with openssl rand -base64 48"},
		{name: "example service secret in capitals", overrides: map[string]string{"AUTH_SERVICE_SECRET": "CHANGE-ME-to-the-auth-service-secret-32-bytes"}, expectedProblem: "AUTH_SERVICE_SECRET is an example value"},
		{name: "short service secret", overrides: map[string]string{"REST_SERVICE_SECRET": "short"}, expectedProblem: "REST_SERVICE_SECRET must be at least 32 bytes"},
		{name: "two services with one secret", overrides: map[string]string{"REST_SERVICE_SECRET": requiredValues["META_SERVICE_SECRET"]}, expectedProblem: "REST_SERVICE_SECRET and META_SERVICE_SECRET must differ"},
		{name: "service secret equal to an API key", overrides: map[string]string{"STORAGE_SERVICE_SECRET": requiredValues["ANON_KEY"]}, expectedProblem: "STORAGE_SERVICE_SECRET and ANON_KEY must differ"},
		{name: "same key twice", overrides: map[string]string{"SERVICE_ROLE_KEY": requiredValues["ANON_KEY"]}, expectedProblem: "must differ"},
		{name: "upstream without scheme", overrides: map[string]string{"REST_URL": "rest:8002"}, expectedProblem: "REST_URL must be an http or https URL"},
		{name: "non-numeric limit", overrides: map[string]string{"RATE_LIMIT_PER_MINUTE": "lots"}, expectedProblem: "RATE_LIMIT_PER_MINUTE"},
		{name: "malformed trusted proxy", overrides: map[string]string{"TRUSTED_PROXIES": "10.0.0.0/8,proxy.internal"}, expectedProblem: `TRUSTED_PROXIES: "proxy.internal" is neither an IP address nor a CIDR range`},
		{name: "trusted proxy with a zone", overrides: map[string]string{"TRUSTED_PROXIES": "fe80::1%eth0"}, expectedProblem: "TRUSTED_PROXIES"},
		{name: "IPv6 prefix longer than an address", overrides: map[string]string{"RATE_LIMIT_IPV6_PREFIX": "129"}, expectedProblem: "RATE_LIMIT_IPV6_PREFIX must be between 1 and 128"},
		{name: "body read timeout without a unit", overrides: map[string]string{"BODY_READ_TIMEOUT": "30"}, expectedProblem: "BODY_READ_TIMEOUT"},
		{name: "zero storage body read timeout", overrides: map[string]string{"STORAGE_BODY_READ_TIMEOUT": "0s"}, expectedProblem: "STORAGE_BODY_READ_TIMEOUT must be positive"},
		{name: "unknown profile", overrides: map[string]string{"BASEVEO_PROFILE": "Auth"}, expectedProblem: `BASEVEO_PROFILE: "Auth" is not a profile, use one of auth, api, backend, full`},
		{name: "unknown profile and a missing secret", overrides: map[string]string{"BASEVEO_PROFILE": "none", "META_SERVICE_SECRET": ""}, expectedProblem: "META_SERVICE_SECRET must be at least 32 bytes"},
		{name: "shared secret in a small profile", overrides: map[string]string{"BASEVEO_PROFILE": "api", "REST_SERVICE_SECRET": requiredValues["AUTH_SERVICE_SECRET"]}, expectedProblem: "AUTH_SERVICE_SECRET and REST_SERVICE_SECRET must differ"},
		{name: "zero upstream timeout", overrides: map[string]string{"UPSTREAM_TIMEOUT": "0s"}, expectedProblem: "UPSTREAM_TIMEOUT must be positive"},
		{name: "zero limit", overrides: map[string]string{"AUTH_RATE_LIMIT_PER_MINUTE": "0"}, expectedProblem: "AUTH_RATE_LIMIT_PER_MINUTE must be positive"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := config.Load(environment(test.overrides))

			require.ErrorContains(t, err, test.expectedProblem)
		})
	}
}

func TestLoadReadsEveryListedPublicKey(t *testing.T) {
	settings, err := config.Load(environment(map[string]string{"JWT_PUBLIC_KEYS": publicKey + "," + generatedPublicKey(2)}))

	require.NoError(t, err)
	require.Len(t, settings.JWTPublicKeys, 2)
	assert.Equal(t, publicKey, settings.JWTPublicKeys[0].Encode())
	assert.Equal(t, generatedPublicKey(2), settings.JWTPublicKeys[1].Encode())
}
