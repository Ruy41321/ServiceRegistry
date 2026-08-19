package auth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("hash = %q, want a PHC Argon2id string", hash)
	}

	ok, err := VerifyPassword(hash, "correct horse battery staple")
	if err != nil {
		t.Fatalf("VerifyPassword: %v", err)
	}
	if !ok {
		t.Error("the correct password was rejected")
	}
}

func TestVerifyPasswordRejectsWrongPassword(t *testing.T) {
	hash, err := HashPassword("s3cret")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	ok, err := VerifyPassword(hash, "s3cre7")
	if err != nil {
		t.Fatalf("VerifyPassword: %v", err)
	}
	if ok {
		t.Error("a wrong password was accepted")
	}
}

func TestHashPasswordUsesAFreshSalt(t *testing.T) {
	a, _ := HashPassword("same")
	b, _ := HashPassword("same")
	if a == b {
		t.Error("two hashes of the same password are identical: the salt is not random")
	}
}

func TestVerifyPasswordRejectsMalformedHashes(t *testing.T) {
	for _, encoded := range []string{
		"",
		"plaintext",
		"$2y$10$abcdefghijklmnopqrstuv",
		"$argon2id$v=19$m=65536,t=3,p=2$onlyfourparts",
		"$argon2id$v=99$m=65536,t=3,p=2$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=0,t=0,p=0$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=2$!!!$aGFzaA",
	} {
		ok, err := VerifyPassword(encoded, "whatever")
		if ok {
			t.Errorf("malformed hash %q was accepted", encoded)
		}
		if err == nil {
			t.Errorf("malformed hash %q did not report an error", encoded)
		}
	}
}

func TestHashPasswordRejectsEmptyPassword(t *testing.T) {
	if _, err := HashPassword(""); err == nil {
		t.Error("expected an error for an empty password")
	}
}

func TestTokenRoundTrip(t *testing.T) {
	issuer := NewTokenIssuer([]byte(strings.Repeat("k", 32)), 30*time.Minute)

	token, session, err := issuer.Issue("admin")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if session.Username != "admin" {
		t.Errorf("Username = %q", session.Username)
	}

	got, err := issuer.Verify(token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Username != "admin" {
		t.Errorf("Username = %q", got.Username)
	}
	if !got.ExpiresAt.After(got.IssuedAt) {
		t.Error("ExpiresAt is not after IssuedAt")
	}
}

func TestVerifyRejectsExpiredToken(t *testing.T) {
	issuer := NewTokenIssuer([]byte(strings.Repeat("k", 32)), time.Minute)
	past := time.Now().UTC().Add(-2 * time.Hour)
	issuer.now = func() time.Time { return past }

	token, _, err := issuer.Issue("admin")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	fresh := NewTokenIssuer([]byte(strings.Repeat("k", 32)), time.Minute)
	if _, err := fresh.Verify(token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("Verify error = %v, want ErrInvalidToken", err)
	}
}

func TestVerifyRejectsTokenSignedWithAnotherSecret(t *testing.T) {
	mine := NewTokenIssuer([]byte(strings.Repeat("a", 32)), time.Minute)
	theirs := NewTokenIssuer([]byte(strings.Repeat("b", 32)), time.Minute)

	token, _, err := theirs.Issue("admin")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := mine.Verify(token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("Verify error = %v, want ErrInvalidToken", err)
	}
}

func TestVerifyRejectsUnsignedToken(t *testing.T) {
	issuer := NewTokenIssuer([]byte(strings.Repeat("k", 32)), time.Minute)

	unsigned := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.RegisteredClaims{
		Issuer:    Issuer,
		Subject:   "admin",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	})
	raw, err := unsigned.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("sign none: %v", err)
	}
	if _, err := issuer.Verify(raw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("Verify error = %v, want ErrInvalidToken: alg=none must never be accepted", err)
	}
}

func TestVerifyRejectsGarbage(t *testing.T) {
	issuer := NewTokenIssuer([]byte(strings.Repeat("k", 32)), time.Minute)
	for _, raw := range []string{"", "abc", "a.b.c", "Bearer token"} {
		if _, err := issuer.Verify(raw); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("Verify(%q) error = %v, want ErrInvalidToken", raw, err)
		}
	}
}

func TestConstantTimeEquals(t *testing.T) {
	if !ConstantTimeEquals("admin", "admin") {
		t.Error("equal strings reported different")
	}
	if ConstantTimeEquals("admin", "Admin") {
		t.Error("different strings reported equal")
	}
}
