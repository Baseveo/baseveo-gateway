package config_test

import (
	"maps"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-gateway/internal/config"
)

var requiredValues = map[string]string{ //nolint:gosec // test fixtures, not real credentials
	"JWT_SECRET":       "jwt-secret-jwt-secret-jwt-secret-0001",
	"ANON_KEY":         "anon-key-anon-key-anon-key-anon-key-01",
	"SERVICE_ROLE_KEY": "service-key-service-key-service-key-01",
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
}

func TestLoadReadsCORSOriginsAsAList(t *testing.T) {
	settings, err := config.Load(environment(map[string]string{"CORS_ALLOWED_ORIGINS": " http://localhost:5173 , https://app.example.com,"}))

	require.NoError(t, err)
	assert.Equal(t, []string{"http://localhost:5173", "https://app.example.com"}, settings.CORSAllowedOrigins)
}

func TestLoadReportsEveryProblem(t *testing.T) {
	tests := []struct {
		name            string
		overrides       map[string]string
		expectedProblem string
	}{
		{name: "short JWT secret", overrides: map[string]string{"JWT_SECRET": "short"}, expectedProblem: "JWT_SECRET must be at least 32 bytes"},
		{name: "missing anon key", overrides: map[string]string{"ANON_KEY": ""}, expectedProblem: "ANON_KEY must be at least 32 bytes"},
		{name: "same key twice", overrides: map[string]string{"SERVICE_ROLE_KEY": requiredValues["ANON_KEY"]}, expectedProblem: "must differ"},
		{name: "upstream without scheme", overrides: map[string]string{"REST_URL": "rest:8002"}, expectedProblem: "REST_URL must be an http or https URL"},
		{name: "non-numeric limit", overrides: map[string]string{"RATE_LIMIT_PER_MINUTE": "lots"}, expectedProblem: "RATE_LIMIT_PER_MINUTE"},
		{name: "zero limit", overrides: map[string]string{"AUTH_RATE_LIMIT_PER_MINUTE": "0"}, expectedProblem: "AUTH_RATE_LIMIT_PER_MINUTE must be positive"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := config.Load(environment(test.overrides))

			require.ErrorContains(t, err, test.expectedProblem)
		})
	}
}
