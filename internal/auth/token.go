package auth

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Issuer is the JWT issuer claim of tokens minted by this service.
const Issuer = "service-registry"

// ErrInvalidToken is returned for any token that fails validation, with no
// detail about why: the caller gets a 401 either way.
var ErrInvalidToken = errors.New("invalid or expired token")

// TokenIssuer mints and validates admin session tokens.
type TokenIssuer struct {
	secret []byte
	ttl    time.Duration
	now    func() time.Time
}

// NewTokenIssuer builds a token issuer.
func NewTokenIssuer(secret []byte, ttl time.Duration) *TokenIssuer {
	return &TokenIssuer{secret: secret, ttl: ttl, now: func() time.Time { return time.Now().UTC() }}
}

// Session describes an authenticated admin.
type Session struct {
	// ID is the unique token identifier, so a logout can revoke this token
	// and only this one.
	ID        string
	Username  string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// Issue returns a signed token for username and the session it represents.
func (t *TokenIssuer) Issue(username string) (string, Session, error) {
	now := t.now()
	id, err := newTokenID()
	if err != nil {
		return "", Session{}, err
	}
	session := Session{ID: id, Username: username, IssuedAt: now, ExpiresAt: now.Add(t.ttl)}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		ID:        id,
		Issuer:    Issuer,
		Subject:   username,
		IssuedAt:  jwt.NewNumericDate(session.IssuedAt),
		ExpiresAt: jwt.NewNumericDate(session.ExpiresAt),
	})
	signed, err := token.SignedString(t.secret)
	if err != nil {
		return "", Session{}, fmt.Errorf("sign token: %w", err)
	}
	return signed, session, nil
}

// Verify validates a token and returns the session it carries. Only HS256 is
// accepted, which closes the algorithm-confusion door.
func (t *TokenIssuer) Verify(raw string) (Session, error) {
	claims := &jwt.RegisteredClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(Issuer),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(t.now),
	)
	token, err := parser.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) {
		return t.secret, nil
	})
	if err != nil || !token.Valid {
		return Session{}, ErrInvalidToken
	}
	if claims.Subject == "" || claims.ID == "" || claims.ExpiresAt == nil {
		return Session{}, ErrInvalidToken
	}
	return Session{
		ID:        claims.ID,
		Username:  claims.Subject,
		IssuedAt:  claims.IssuedAt.Time.UTC(),
		ExpiresAt: claims.ExpiresAt.Time.UTC(),
	}, nil
}

// TTL is the lifetime of the tokens this issuer mints.
func (t *TokenIssuer) TTL() time.Duration { return t.ttl }

func newTokenID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate token id: %w", err)
	}
	return hex.EncodeToString(raw), nil
}
