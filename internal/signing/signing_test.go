package signing

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
)

func newTestSigner(t *testing.T) *Signer {
	t.Helper()
	der, err := GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	s, err := NewSigner(der)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return s
}

func TestNewSignerRejectsGarbage(t *testing.T) {
	if _, err := NewSigner([]byte("not a key")); err == nil {
		t.Fatal("expected an error for a non-DER key")
	}
}

// The launcher verifies with a key it imported from base64 DER
// SubjectPublicKeyInfo, so that is the form this test pins.
func TestPublicKeyIsBase64SubjectPublicKeyInfo(t *testing.T) {
	s := newTestSigner(t)

	der, err := base64.StdEncoding.DecodeString(s.PublicKeyBase64())
	if err != nil {
		t.Fatalf("public key is not base64: %v", err)
	}
	if _, err := ParsePublicKey(der); err != nil {
		t.Fatalf("public key is not a usable SubjectPublicKeyInfo: %v", err)
	}
	if KeyID(der) != s.KeyID() {
		t.Error("key id does not follow from the published key")
	}
}

func TestSignerIsStableForAKey(t *testing.T) {
	der, err := GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	a, err := NewSigner(der)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	b, err := NewSigner(der)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	if a.PublicKeyBase64() != b.PublicKeyBase64() || a.KeyID() != b.KeyID() {
		t.Error("the same private key produced a different public key or id")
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
	if env.Algorithm != Algorithm {
		t.Errorf("Algorithm = %q, want %q", env.Algorithm, Algorithm)
	}

	payload, err := Verify(s.PublicKeyDER(), env)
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

	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	raw[len(raw)-3] ^= 0x01
	env.Payload = base64.StdEncoding.EncodeToString(raw)

	if _, err := Verify(s.PublicKeyDER(), env); !errors.Is(err, ErrBadSignature) {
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
	if _, err := Verify(honest.PublicKeyDER(), env); !errors.Is(err, ErrBadSignature) {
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
	if _, err := Verify(s.PublicKeyDER(), bad); err == nil {
		t.Error("expected an error for a malformed payload encoding")
	}

	bad = env
	bad.Signature = "not base64!!"
	if _, err := Verify(s.PublicKeyDER(), bad); err == nil {
		t.Error("expected an error for a malformed signature encoding")
	}

	bad = env
	bad.Signature = base64.StdEncoding.EncodeToString([]byte("not a DER signature"))
	if _, err := Verify(s.PublicKeyDER(), bad); !errors.Is(err, ErrBadSignature) {
		t.Errorf("Verify error = %v, want ErrBadSignature", err)
	}
}

func TestParsePublicKeyBase64(t *testing.T) {
	s := newTestSigner(t)
	if _, err := ParsePublicKeyBase64(s.PublicKeyBase64()); err != nil {
		t.Fatalf("ParsePublicKeyBase64: %v", err)
	}
	if _, err := ParsePublicKeyBase64("###"); err == nil {
		t.Error("expected an error for invalid base64")
	}
	if _, err := ParsePublicKeyBase64(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Error("expected an error for a key that is not DER")
	}
}

// A launcher checks the signature this repository produces, so the DER shape
// openssl and .NET expect is part of the contract rather than an implementation
// detail: an ASN.1 SEQUENCE of two INTEGERs.
func TestSignatureIsAnAsn1DerSequence(t *testing.T) {
	s := newTestSigner(t)
	signature, err := s.Sign([]byte("payload"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(signature) < 8 || signature[0] != 0x30 {
		t.Fatalf("signature does not start with an ASN.1 SEQUENCE tag: %x", signature)
	}
	if int(signature[1]) != len(signature)-2 {
		t.Errorf("declared length %d does not match the %d bytes that follow",
			signature[1], len(signature)-2)
	}
}
