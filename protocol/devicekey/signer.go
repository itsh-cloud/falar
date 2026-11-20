package devicekey

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
)

const signKeyInfo = "falar-device-sign-v1"

// Signer holds a device's Ed25519 signing key.
type Signer struct {
	priv ed25519.PrivateKey
	id   ID
}

// NewSigner derives the device signing key from seed.
func NewSigner(seed Seed) *Signer {
	k, err := hkdf.Key(sha256.New, seed[:], nil, signKeyInfo, ed25519.SeedSize)
	if err != nil {
		// hkdf.Key fails only for oversize output or, in FIPS 140-only mode,
		// secrets under 112 bits; neither applies to a fixed 32-byte seed.
		panic("devicekey: " + err.Error())
	}
	priv := ed25519.NewKeyFromSeed(k)
	return &Signer{priv: priv, id: IDFromSignKey(priv.Public().(ed25519.PublicKey))}
}

func (s *Signer) ID() ID {
	return s.id
}

// PublicKey returns a copy of the public key.
func (s *Signer) PublicKey() ed25519.PublicKey {
	return s.priv.Public().(ed25519.PublicKey)
}

// Sign signs domain || 0x00 || msg.
func (s *Signer) Sign(domain string, msg []byte) []byte {
	return ed25519.Sign(s.priv, withDomain(domain, msg))
}

// Verify reports whether sig is pub's signature of domain || 0x00 || msg.
// Malformed key or signature lengths return false.
func Verify(pub ed25519.PublicKey, domain string, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, withDomain(domain, msg), sig)
}

// withDomain returns domain || 0x00 || msg, the input to every signature and
// hash this package computes.
func withDomain(domain string, msg []byte) []byte {
	b := make([]byte, 0, len(domain)+1+len(msg))
	b = append(b, domain...)
	b = append(b, 0)
	return append(b, msg...)
}
