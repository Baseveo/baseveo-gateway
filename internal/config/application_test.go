package config_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-gateway/internal/application"
	"github.com/baseveo/baseveo-gateway/internal/config"
)

const (
	firstApplicationKey  = "first-application-key-first-application"
	secondApplicationKey = "second:application-key-second:application"
	thirdApplicationKey  = "third-application-key-third-application"
)

func TestLoadReadsTheApplications(t *testing.T) {
	settings, err := config.Load(environment(map[string]string{
		"SSR_APPLICATION_KEYS":                       "web:" + firstApplicationKey + ", web:" + secondApplicationKey + ",admin-2:" + thirdApplicationKey,
		"SSR_APPLICATION_RATE_LIMIT_PER_MINUTE":      "120",
		"SSR_APPLICATION_AUTH_RATE_LIMIT_PER_MINUTE": "12",
	}))

	require.NoError(t, err)
	assert.Equal(t, []application.Key{
		{Name: "web", Value: firstApplicationKey}, {Name: "web", Value: secondApplicationKey}, {Name: "admin-2", Value: thirdApplicationKey},
	}, settings.ApplicationKeys)
	assert.Equal(t, 120, settings.ApplicationRateLimitPerMinute)
	assert.Equal(t, 12, settings.ApplicationAuthRateLimitPerMinute)
}

func TestLoadRefusesWrongApplicationKeys(t *testing.T) {
	tests := []struct {
		name, value, expected string
	}{
		{name: "no name", value: firstApplicationKey, expected: "item 1 must be written name:key"},
		{name: "empty name", value: ":" + firstApplicationKey, expected: "item 1 must be written name:key"},
		{name: "capitals", value: "Web:" + firstApplicationKey, expected: "item 1 must be written name:key"},
		{name: "line break in a name", value: "we\nb:" + firstApplicationKey, expected: "item 1 must be written name:key"},
		{name: "short key", value: "web:short", expected: "the key of web in SSR_APPLICATION_KEYS must be at least 32 bytes"},
		{name: "example", value: "web:change-me-change-me-change-me-change-me", expected: "the key of web in SSR_APPLICATION_KEYS is an example value"},
		{name: "same key twice", value: "web:" + firstApplicationKey + ",admin:" + firstApplicationKey, expected: "must differ"},
		{name: "the anon key", value: "web:" + requiredValues["ANON_KEY"], expected: "must differ"},
		{name: "a service secret", value: "web:" + requiredValues["AUTH_SERVICE_SECRET"], expected: "must differ"},
		{name: "three keys", value: "web:" + firstApplicationKey + ",web:" + secondApplicationKey + ",web:" + thirdApplicationKey, expected: "web has more than 2 keys"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := config.Load(environment(map[string]string{"SSR_APPLICATION_KEYS": test.value}))

			require.ErrorContains(t, err, test.expected)
			assert.NotContains(t, err.Error(), firstApplicationKey)
		})
	}
}
