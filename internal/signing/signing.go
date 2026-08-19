// Package signing produces the signed envelopes returned by the public API.
//
// Clients cannot authenticate the registry the way they authenticate the
// backend: they contact it precisely because they do not yet know where
// anything lives. A signature over the response lets a client that embeds the
// public key reject an answer that did not come from the real registry, which
// is what stops a spoofed registry from pointing every client at a hostile
// backend.
//
// The algorithm is ECDSA over P-256 with SHA-256, and it is pinned rather than
// announced in the response: an algorithm the client reads out of the message
// is an algorithm an attacker gets to choose. P-256 rather than the more modern
// Ed25519 because the client that has to verify this is a .NET launcher, and
// ECDsa is in the .NET base class library while Ed25519 is not — the same
// reason the launcher's release signing already uses it.
//
// The payload travels as a base64 string rather than a nested JSON object on
// purpose: the client verifies the exact bytes it received, so there is no
// canonicalisation problem and no need for both sides to serialise JSON
// identically. Standard base64, padded, because that is what every client's
// built-in decoder takes without help.
package signing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Envelope is the wire format of every signed response.
type Envelope struct {
	// Payload is the base64 encoding of the JSON payload.
	Payload string `json:"payload"`
	// Signature is the base64 ASN.1 DER ECDSA signature over the decoded
	// payload bytes — the shape .NET calls Rfc3279DerSequence and openssl
	// produces by default.
	Signature string `json:"signature"`
	// KeyID identifies the signing key, so a client can tell a rotation
	// apart from a forgery.
	KeyID string `json:"keyId"`
	// Algorithm names the pinned scheme. It is informational: a client must
	// verify with the algorithm it was built for, never with this one.
	Algorithm string `json:"algorithm"`
}

// Algorithm is the pinned signature scheme, as it appears on the wire.
const Algorithm = "ecdsa-p256-sha256"

// ErrBadSignature is returned when a signature does not match the payload.
var ErrBadSignature = errors.New("signature does not match payload")

// Signer signs payloads with a single P-256 key.
type Signer struct {
	priv      *ecdsa.PrivateKey
	publicDER []byte
	keyID     string
}

// GeneratePrivateKey returns a new P-256 private key as PKCS#8 DER.
func GeneratePrivateKey() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	return der, nil
}

// NewSigner builds a Signer from a PKCS#8 DER private key. Anything that is not
// an ECDSA key on P-256 is refused here rather than producing signatures no
// client can check.
func NewSigner(pkcs8DER []byte) (*Signer, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(pkcs8DER)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("signing key must be an ECDSA key, got %T", parsed)
	}
	if key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("signing key must be on P-256, got %s", key.Curve.Params().Name)
	}

	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	return &Signer{priv: key, publicDER: publicDER, keyID: KeyID(publicDER)}, nil
}

// PublicKeyDER returns the public key as SubjectPublicKeyInfo DER.
func (s *Signer) PublicKeyDER() []byte { return s.publicDER }

// PublicKeyBase64 returns the public key in the form a client embeds: the
// base64 DER SubjectPublicKeyInfo that .NET's ImportSubjectPublicKeyInfo and
// openssl both read.
func (s *Signer) PublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(s.publicDER)
}

// KeyID returns the identifier of this signing key.
func (s *Signer) KeyID() string { return s.keyID }

// Sign returns the ASN.1 DER signature over payload.
func (s *Signer) Sign(payload []byte) ([]byte, error) {
	digest := sha256.Sum256(payload)
	signature, err := ecdsa.SignASN1(rand.Reader, s.priv, digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign payload: %w", err)
	}
	return signature, nil
}

// Envelope marshals v to JSON and returns the signed envelope for it.
func (s *Signer) Envelope(v any) (Envelope, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return Envelope{}, fmt.Errorf("marshal payload: %w", err)
	}
	signature, err := s.Sign(payload)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(signature),
		KeyID:     s.keyID,
		Algorithm: Algorithm,
	}, nil
}

// KeyID derives the identifier of a public key: the first eight bytes of the
// SHA-256 digest of its DER encoding, in hexadecimal.
func KeyID(publicDER []byte) string {
	sum := sha256.Sum256(publicDER)
	return hex.EncodeToString(sum[:8])
}

// Verify reports whether an envelope was signed by the given public key, and
// returns the decoded payload bytes when it was. It mirrors what a client does,
// and exists so that behaviour is covered by tests on this side too.
func Verify(publicDER []byte, env Envelope) ([]byte, error) {
	key, err := ParsePublicKey(publicDER)
	if err != nil {
		return nil, err
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	signature, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}

	digest := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(key, digest[:], signature) {
		return nil, ErrBadSignature
	}
	return payload, nil
}

// ParsePublicKey decodes a SubjectPublicKeyInfo DER P-256 public key.
func ParsePublicKey(publicDER []byte) (*ecdsa.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(publicDER)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key must be an ECDSA key, got %T", parsed)
	}
	if key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("public key must be on P-256, got %s", key.Curve.Params().Name)
	}
	return key, nil
}

// ParsePublicKeyBase64 decodes a base64 DER SubjectPublicKeyInfo public key.
func ParsePublicKeyBase64(encoded string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	return ParsePublicKey(der)
}
