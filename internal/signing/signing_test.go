package signing

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
)

func newTestSigner(t *testing.T) *Signer {
	t.Helper()
	seed, err := GenerateSeed()
	if err != nil {
		t.Fatalf("GenerateSeed: %v", err)
	}
	s, err := NewSigner(seed)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return s
}

func TestNewSignerRejectsWrongSeedLength(t *testing.T) {
	if _, err := NewSigner(make([]byte, 16)); err == nil {
		t.Fatal("expected an error for a 16-byte seed")
	}
}

func TestSignerIsDeterministicForASeed(t *testing.T) {
	seed := make([]byte, SeedSize)
	a, err := NewSigner(seed)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	b, err := NewSigner(seed)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	if a.PublicKeyBase64() != b.PublicKeyBase64() {
		t.Error("the same seed produced different public keys")
	}
	if a.KeyID() != b.KeyID() {
		t.Error("the same seed produced different key ids")
	}
}

func TestEnvelopeRoundTrip(t *testing.T) {
	s := newTestSigner(t)
	type doc struct {
		Key     string `json:"key"`
		BaseURL string `json:"baseUrl"`
	}
	want := doc{Key: "game-launcher-api", BaseURL: "https://api.example.com/api/v1/"}

	env, err := s.Envelope(want)
	if err != nil {
		t.Fatalf("Envelope: %v", err)
	}
	if env.KeyID != s.KeyID() {
		t.Errorf("KeyID = %q, want %q", env.KeyID, s.KeyID())
	}

	payload, err := Verify(s.PublicKey(), env)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	var got doc
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got != want {
		t.Errorf("payload = %+v, want %+v", got, want)
	}
}

func TestVerifyRejectsTamperedPayload(t *testing.T) {
	s := newTestSigner(t)
	env, err := s.Envelope(map[string]string{"baseUrl": "https://good.example.com/"})
	if err != nil {
		t.Fatalf("Envelope: %v", err)
	}

	raw, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	raw[len(raw)-3] ^= 0x01
	env.Payload = base64.RawURLEncoding.EncodeToString(raw)

	if _, err := Verify(s.PublicKey(), env); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("Verify error = %v, want ErrBadSignature", err)
	}
}

func TestVerifyRejectsSignatureFromAnotherKey(t *testing.T) {
	honest := newTestSigner(t)
	attacker := newTestSigner(t)

	env, err := attacker.Envelope(map[string]string{"baseUrl": "https://evil.example.com/"})
	if err != nil {
		t.Fatalf("Envelope: %v", err)
	}
	if _, err := Verify(honest.PublicKey(), env); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("Verify error = %v, want ErrBadSignature", err)
	}
}

func TestVerifyRejectsMalformedEncoding(t *testing.T) {
	s := newTestSigner(t)
	env, err := s.Envelope(map[string]string{"a": "b"})
	if err != nil {
		t.Fatalf("Envelope: %v", err)
	}

	bad := env
	bad.Payload = "not base64!!"
	if _, err := Verify(s.PublicKey(), bad); err == nil {
		t.Error("expected an error for a malformed payload encoding")
	}

	bad = env
	bad.Signature = "not base64!!"
	if _, err := Verify(s.PublicKey(), bad); err == nil {
		t.Error("expected an error for a malformed signature encoding")
	}
}

func TestParsePublicKey(t *testing.T) {
	s := newTestSigner(t)
	pub, err := ParsePublicKey(s.PublicKeyBase64())
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	if KeyID(pub) != s.KeyID() {
		t.Error("round-tripped public key has a different key id")
	}

	if _, err := ParsePublicKey("###"); err == nil {
		t.Error("expected an error for invalid base64")
	}
	if _, err := ParsePublicKey(base64.StdEncoding.EncodeToString(make([]byte, 8))); err == nil {
		t.Error("expected an error for a short public key")
	}
}
