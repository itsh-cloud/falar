package devicekey

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"

	"falar.dev/falar/protocol/internal/wire"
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
	return ed25519.Sign(s.priv, wire.Domain(domain, msg))
}

// Verify reports whether sig is pub's signature of domain || 0x00 || msg.
// It returns false for a key that fails ValidSignKey, under which
// crypto/ed25519 accepts forgeries, for a signature of the wrong length, and
// for an R of small order.
func Verify(pub ed25519.PublicKey, domain string, msg, sig []byte) bool {
	if !ValidSignKey(pub) || len(sig) != ed25519.SignatureSize || isSmallOrder([32]byte(sig[:32])) {
		return false
	}
	return ed25519.Verify(pub, wire.Domain(domain, msg), sig)
}
