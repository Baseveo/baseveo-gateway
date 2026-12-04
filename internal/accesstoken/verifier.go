// Package accesstoken verifies the user access tokens issued by baseveo-auth.
package accesstoken

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// Audience is the aud claim baseveo-auth puts in user tokens.
	Audience = "authenticated"
	// Role is the role granted to the holder of a valid user token.
	Role = "authenticated"
)

// ErrInvalidToken is returned for any token that is malformed, forged, expired or foreign.
var ErrInvalidToken = errors.New("invalid access token")

// Claims are the claims of a user access token. Subject holds the user ID.
type Claims struct {
	Email     string `json:"email"`
	Role      string `json:"role"`
	SessionID string `json:"session_id"`
	jwt.RegisteredClaims
}

// Verifier checks access tokens with the secret shared with baseveo-auth.
type Verifier struct {
	secret []byte
	issuer string
	now    func() time.Time
}

// NewVerifier returns a verifier for tokens issued by issuer. now is time.Now in production.
func NewVerifier(secret []byte, issuer string, now func() time.Time) *Verifier {
	return &Verifier{secret: secret, issuer: issuer, now: now}
}

// Verify checks the token's signature, algorithm, issuer, audience and expiry, and returns its claims.
func (verifier *Verifier) Verify(value string) (Claims, error) {
	var claims Claims
	_, err := jwt.ParseWithClaims(value, &claims,
		func(*jwt.Token) (any, error) { return verifier.secret, nil },
		// Pinning the algorithm blocks "alg: none" and algorithm-confusion attacks.
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(verifier.issuer),
		jwt.WithAudience(Audience),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(verifier.now),
	)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	if claims.Subject == "" {
		return Claims{}, fmt.Errorf("%w: missing subject", ErrInvalidToken)
	}
	return claims, nil
}
