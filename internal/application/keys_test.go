package application_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/baseveo/baseveo-gateway/internal/application"
)

func TestIdentify(t *testing.T) {
	keys := application.NewKeys([]application.Key{{Name: "web", Value: "old web key"}, {Name: "web", Value: "new web key"}, {Name: "admin", Value: "admin key"}})
	tests := []struct {
		name, presented, expected string
	}{
		{name: "first key", presented: "old web key", expected: "web"},
		{name: "key that replaces it", presented: "new web key", expected: "web"},
		{name: "other application", presented: "admin key", expected: "admin"},
		{name: "unknown", presented: "another key"},
		{name: "start of a key", presented: "old web"},
		{name: "name of an application", presented: "web"},
		{name: "empty", presented: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			name, found := keys.Identify(test.presented)

			assert.Equal(t, test.expected, name)
			assert.Equal(t, test.expected != "", found)
		})
	}
}

func TestWithoutKeysNoApplicationIsRecognized(t *testing.T) {
	_, found := application.NewKeys(nil).Identify("")

	assert.False(t, found)
}
