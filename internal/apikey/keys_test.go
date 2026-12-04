package apikey_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/baseveo/baseveo-gateway/internal/apikey"
)

func TestIdentifyRecognisesProjectKeys(t *testing.T) {
	keys := apikey.NewKeys("anon-key", "service-key")
	tests := []struct {
		name          string
		presented     string
		expectedRole  string
		expectedValid bool
	}{
		{name: "anon key", presented: "anon-key", expectedRole: apikey.RoleAnon, expectedValid: true},
		{name: "service role key", presented: "service-key", expectedRole: apikey.RoleServiceRole, expectedValid: true},
		{name: "unknown key", presented: "anon-key-2", expectedRole: "", expectedValid: false},
		{name: "empty key", presented: "", expectedRole: "", expectedValid: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			role, valid := keys.Identify(test.presented)

			assert.Equal(t, test.expectedRole, role)
			assert.Equal(t, test.expectedValid, valid)
		})
	}
}
