package accesstoken_test

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-gateway/internal/accesstoken"
)

const (
	secret = "test-secret-of-at-least-thirty-two-bytes"
	issuer = "baseveo-auth"
)

var now = time.Date(2026, time.December, 4, 10, 0, 0, 0, time.UTC)

func validClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"sub": "user-1", "email": "alice@example.com", "session_id": "session-1", "role": "authenticated",
		"iss": issuer, "aud": accesstoken.Audience, "exp": now.Add(time.Hour).Unix(),
	}
}

func sign(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(secret))
	require.NoError(t, err)
	return token
}

func newVerifier() *accesstoken.Verifier {
	return accesstoken.NewVerifier([]byte(secret), issuer, func() time.Time { return now })
}

func TestVerifyReturnsTheClaimsOfAValidToken(t *testing.T) {
	token := sign(t, validClaims())

	claims, err := newVerifier().Verify(token)

	require.NoError(t, err)
	assert.Equal(t, "user-1", claims.Subject)
	assert.Equal(t, "alice@example.com", claims.Email)
	assert.Equal(t, "session-1", claims.SessionID)
}

func TestVerifyRejectsTokensWithWrongClaims(t *testing.T) {
	tests := []struct {
		name  string
		claim string
		value any
	}{
		{name: "other issuer", claim: "iss", value: "someone-else"},
		{name: "other audience", claim: "aud", value: "service"},
		{name: "expired", claim: "exp", value: now.Unix()},
		{name: "no subject", claim: "sub", value: ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			claims := validClaims()
			claims[test.claim] = test.value

			_, err := newVerifier().Verify(sign(t, claims))

			require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
		})
	}
}

func TestVerifyRejectsTokensWithoutExpiry(t *testing.T) {
	claims := validClaims()
	delete(claims, "exp")

	_, err := newVerifier().Verify(sign(t, claims))

	require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
}

func TestVerifyRejectsUnsignedTokens(t *testing.T) {
	unsigned, err := jwt.NewWithClaims(jwt.SigningMethodNone, validClaims()).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	_, err = newVerifier().Verify(unsigned)

	require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
}
