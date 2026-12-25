package config_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-gateway/internal/application"
	"github.com/baseveo/baseveo-gateway/internal/config"
)

const functionsSecret = "functions-secret-functions-secret-01"

func TestFunctionsAreOffWithoutTheirSecret(t *testing.T) {
	settings, err := config.Load(environment(map[string]string{"FUNCTIONS_URL": "not an address"}))

	require.NoError(t, err)
	assert.Nil(t, settings.Upstreams.Functions)
	assert.Empty(t, settings.ServiceSecrets.Functions)
	assert.Equal(t, 60000, settings.FunctionsRateLimitPerMinute)
	assert.Equal(t, 600, settings.FunctionsAuthRateLimitPerMinute)
	assert.Equal(t, 600, settings.KeylessRateLimitPerMinute)
}

func TestTheirSecretTurnsFunctionsOnInEveryProfile(t *testing.T) {
	for _, profile := range []string{"auth", "api", "backend", "full"} {
		settings, err := config.Load(environment(map[string]string{"BASEVEO_PROFILE": profile, "FUNCTIONS_SERVICE_SECRET": functionsSecret}))

		require.NoError(t, err, profile)
		assert.Equal(t, "http://functions:8006", settings.Upstreams.Functions.String())
		assert.Equal(t, functionsSecret, settings.ServiceSecrets.Functions)
	}
}

func TestLoadRefusesAWrongSecretOfFunctions(t *testing.T) {
	for value, expected := range map[string]string{
		"short": "FUNCTIONS_SERVICE_SECRET must be at least 32 bytes",
		"change-me-change-me-change-me-change-me": "FUNCTIONS_SERVICE_SECRET is an example value",
		requiredValues["AUTH_SERVICE_SECRET"]:     "must differ",
	} {
		_, err := config.Load(environment(map[string]string{"FUNCTIONS_SERVICE_SECRET": value}))

		require.ErrorContains(t, err, expected)
	}
}

func TestLoadReadsTheDeployKeysWhenFunctionsAreOn(t *testing.T) {
	value := "ci:" + firstApplicationKey + ",ci:" + secondApplicationKey
	settings, err := config.Load(environment(map[string]string{"FUNCTIONS_SERVICE_SECRET": functionsSecret, "FUNCTIONS_DEPLOY_KEYS": value}))
	require.NoError(t, err)
	assert.Equal(t, []application.Key{{Name: "ci", Value: firstApplicationKey}, {Name: "ci", Value: secondApplicationKey}}, settings.DeployKeys)

	settings, err = config.Load(environment(map[string]string{"FUNCTIONS_DEPLOY_KEYS": value}))
	require.NoError(t, err)
	assert.Empty(t, settings.DeployKeys)

	for value, expected := range map[string]string{
		firstApplicationKey: "FUNCTIONS_DEPLOY_KEYS: item 1 must be written name:key",
		"ci:short":          "the key of ci in FUNCTIONS_DEPLOY_KEYS must be at least 32 bytes",
		"ci:" + requiredValues["SERVICE_ROLE_KEY"]: "must differ",
	} {
		_, err := config.Load(environment(map[string]string{"FUNCTIONS_SERVICE_SECRET": functionsSecret, "FUNCTIONS_DEPLOY_KEYS": value}))
		require.ErrorContains(t, err, expected)
		assert.NotContains(t, err.Error(), firstApplicationKey)
	}
}

func TestAnApplicationCanAllowItsOwnHeaders(t *testing.T) {
	settings, err := config.Load(environment(map[string]string{"CORS_ALLOWED_HEADERS": "X-Idempotency-Key, X-Client"}))
	require.NoError(t, err)
	assert.Equal(t, []string{"X-Idempotency-Key", "X-Client"}, settings.CORSAllowedHeaders)

	for _, name := range []string{"Baseveo-Application-Key", "x-baseveo-role", "two words", "*"} {
		_, err := config.Load(environment(map[string]string{"CORS_ALLOWED_HEADERS": name}))
		require.ErrorContains(t, err, "CORS_ALLOWED_HEADERS", name)
	}
}
