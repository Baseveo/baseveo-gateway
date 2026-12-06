package accesstoken_test

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-gateway/internal/accesstoken"
	basetoken "github.com/baseveo/baseveo-go/accesstoken"
)

const issuer = "baseveo-auth"

var now = time.Date(2026, time.December, 4, 10, 0, 0, 0, time.UTC)

// signingKey derives a key from seed, so tests get the same key every run.
func signingKey(t *testing.T, seed byte) *basetoken.PrivateKey {
	t.Helper()
	key, err := basetoken.GenerateKey(rand.NewChaCha8([32]byte{seed}))
	require.NoError(t, err)
	return key
}

func validClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"sub": "user-1", "email": "alice@example.com", "session_id": "session-1", "role": "authenticated",
		"iss": issuer, "aud": accesstoken.Audience, "exp": now.Add(time.Hour).Unix(),
	}
}

func sign(t *testing.T, claims jwt.MapClaims, key *basetoken.PrivateKey) string {
	t.Helper()
	token, err := basetoken.Sign(claims, key)
	require.NoError(t, err)
	return token
}

func newVerifier(t *testing.T, keys ...*basetoken.PrivateKey) *accesstoken.Verifier {
	t.Helper()
	publicKeys := make([]*basetoken.PublicKey, 0, len(keys))
	for _, key := range keys {
		publicKeys = append(publicKeys, key.Public())
	}
	verifier, err := accesstoken.NewVerifier(publicKeys, issuer, func() time.Time { return now })
	require.NoError(t, err)
	return verifier
}

func TestVerifyReturnsTheClaimsOfAValidToken(t *testing.T) {
	key := signingKey(t, 1)
	token := sign(t, validClaims(), key)

	claims, err := newVerifier(t, key).Verify(token)

	require.NoError(t, err)
	assert.Equal(t, "user-1", claims.Subject)
	assert.Equal(t, "alice@example.com", claims.Email)
	assert.Equal(t, "session-1", claims.SessionID)
}

func TestVerifyAcceptsATokenSignedWithAnyListedKey(t *testing.T) {
	previousKey := signingKey(t, 1)
	currentKey := signingKey(t, 2)
	token := sign(t, validClaims(), previousKey)

	_, err := newVerifier(t, currentKey, previousKey).Verify(token)

	require.NoError(t, err)
}

func TestVerifyRejectsATokenSignedWithAnUnlistedKey(t *testing.T) {
	token := sign(t, validClaims(), signingKey(t, 2))

	_, err := newVerifier(t, signingKey(t, 1)).Verify(token)

	require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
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
	key := signingKey(t, 1)

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			claims := validClaims()
			claims[test.claim] = test.value

			_, err := newVerifier(t, key).Verify(sign(t, claims, key))

			require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
		})
	}
}

func TestVerifyRejectsTokensWithoutExpiry(t *testing.T) {
	key := signingKey(t, 1)
	claims := validClaims()
	delete(claims, "exp")

	_, err := newVerifier(t, key).Verify(sign(t, claims, key))

	require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
}

// Tokens of the shared-secret era must stop working the moment the hybrid signature ships.
func TestVerifyRejectsHS256Tokens(t *testing.T) {
	legacy, err := jwt.NewWithClaims(jwt.SigningMethodHS256, validClaims()).SignedString([]byte("test-secret-of-at-least-thirty-two-bytes"))
	require.NoError(t, err)

	_, err = newVerifier(t, signingKey(t, 1)).Verify(legacy)

	require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
}

func TestVerifyRejectsUnsignedTokens(t *testing.T) {
	unsigned, err := jwt.NewWithClaims(jwt.SigningMethodNone, validClaims()).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	_, err = newVerifier(t, signingKey(t, 1)).Verify(unsigned)

	require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
}

func TestNewVerifierNeedsAPublicKey(t *testing.T) {
	_, err := accesstoken.NewVerifier(nil, issuer, time.Now)

	require.ErrorIs(t, err, basetoken.ErrInvalidKey)
}
