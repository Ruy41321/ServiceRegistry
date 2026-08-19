// Package signing produces the signed envelopes returned by the public API.
//
// Clients cannot authenticate the registry the way they authenticate the
// backend: they contact it precisely because they do not yet know where
// anything lives. An Ed25519 signature over the response lets a launcher that
// embeds the public key reject an answer that did not come from the real
// registry, which is what stops a spoofed registry from pointing every client
// at a hostile backend.
//
// The payload travels as a base64url string rather than a nested JSON object
// on purpose: the client verifies the exact bytes it received, so there is no
// canonicalisation problem and no need for both sides to serialise JSON
// identically.
package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// SeedSize is the length in bytes of an Ed25519 seed.
const SeedSize = ed25519.SeedSize

// Envelope is the wire format of every signed response.
type Envelope struct {
	// Payload is the base64url (unpadded) encoding of the JSON payload.
	Payload string `json:"payload"`
	// Signature is the base64url (unpadded) Ed25519 signature over the
	// decoded payload bytes.
	Signature string `json:"signature"`
	// KeyID identifies the signing key, so a client can tell a rotation
	// apart from a forgery.
	KeyID string `json:"keyId"`
}

// Signer signs payloads with a single Ed25519 key.
type Signer struct {
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	keyID string
}

// GenerateSeed returns a new random Ed25519 seed.
func GenerateSeed() ([]byte, error) {
	seed := make([]byte, SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("generate seed: %w", err)
	}
	return seed, nil
}

// NewSigner builds a Signer from a 32-byte Ed25519 seed.
func NewSigner(seed []byte) (*Signer, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("signing seed must be %d bytes, got %d", SeedSize, len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &Signer{priv: priv, pub: pub, keyID: KeyID(pub)}, nil
}

// PublicKey returns the public half of the signing key.
func (s *Signer) PublicKey() ed25519.PublicKey { return s.pub }

// PublicKeyBase64 returns the public key in the form a client embeds.
func (s *Signer) PublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(s.pub)
}

// KeyID returns the identifier of this signing key.
func (s *Signer) KeyID() string { return s.keyID }

// Sign returns the raw signature over payload.
func (s *Signer) Sign(payload []byte) []byte { return ed25519.Sign(s.priv, payload) }

// Envelope marshals v to JSON and returns the signed envelope for it.
func (s *Signer) Envelope(v any) (Envelope, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return Envelope{}, fmt.Errorf("marshal payload: %w", err)
	}
	return Envelope{
		Payload:   base64.RawURLEncoding.EncodeToString(payload),
		Signature: base64.RawURLEncoding.EncodeToString(s.Sign(payload)),
		KeyID:     s.keyID,
	}, nil
}

// KeyID derives the identifier of a public key: the first eight bytes of its
// SHA-256 digest, in hexadecimal.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// Verify reports whether an envelope was signed by pub, and returns the
// decoded payload bytes when it was. It mirrors what a client does, and exists
// so the behaviour is covered by tests on this side too.
func Verify(pub ed25519.PublicKey, env Envelope) ([]byte, error) {
	payload, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(env.Signature)
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	if !ed25519.Verify(pub, payload, sig) {
		return nil, ErrBadSignature
	}
	return payload, nil
}

// ErrBadSignature is returned when a signature does not match the payload.
var ErrBadSignature = fmt.Errorf("signature does not match payload")

// ParsePublicKey decodes a base64 (standard encoding) Ed25519 public key.
func ParsePublicKey(encoded string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}
