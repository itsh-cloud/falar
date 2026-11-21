package devicekey

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"

	"falar.dev/falar/protocol/internal/wire"
)

const encKeyHashDomain = "falar-enc-key-hash-v1"

// EncHash commits to an encryption public key: SHA-256(domain || 0x00 ||
// key). Its text form is lowercase hex.
type EncHash [32]byte

// KeyID names an encryption key in envelopes: the first 8 bytes of its
// EncHash. Its text form is lowercase hex.
type KeyID [8]byte

// EncPublic is a serialized MLKEM768X25519 public key. It encodes to JSON as
// base64 and must pass HPKE before use.
type EncPublic []byte

func (p EncPublic) Hash() EncHash {
	return sha256.Sum256(wire.Domain(encKeyHashDomain, p))
}

func (p EncPublic) KeyID() KeyID {
	h := p.Hash()
	return KeyID(h[:8])
}

var errX25519 = errors.New("devicekey: X25519 half is non-canonical or of low order")

// x25519Probe is a fixed scalar for the low-order check; clamping makes
// every scalar a multiple of 8, so any one of them maps a low-order point to
// zero. It is made on first use because X25519 fails in FIPS 140-only mode,
// which must not stop the package from loading.
var x25519Probe = sync.OnceValues(func() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x42}, 32))
})

// HPKE parses p as an MLKEM768X25519 public key. The KEM checks the ML-KEM
// half only, so the X25519 half (the last 32 bytes) must also be a
// canonical u-coordinate, below 2^255 - 19 with the top bit clear, and not
// of low order.
func (p EncPublic) HPKE() (hpke.PublicKey, error) {
	pub, err := hpke.MLKEM768X25519().NewPublicKey(p)
	if err != nil {
		return nil, err
	}
	if err := checkX25519(p[len(p)-32:]); err != nil {
		return nil, err
	}
	return pub, nil
}

func checkX25519(u []byte) error {
	if u[31]&0x80 != 0 {
		return errX25519
	}
	// With the top bit clear, u >= p only for 2^255 - 19 to 2^255 - 1.
	if u[31] == 0x7f && u[0] >= 0xed && bytes.Count(u[1:31], []byte{0xff}) == 30 {
		return errX25519
	}
	probe, err := x25519Probe()
	if err != nil {
		return fmt.Errorf("devicekey: X25519 check: %w", err)
	}
	pub, err := ecdh.X25519().NewPublicKey(u)
	if err != nil {
		return errX25519
	}
	if _, err := probe.ECDH(pub); err != nil {
		return errX25519
	}
	return nil
}

// EncKey is a device encryption key pair. It is random and replaced on
// rotation, never derived from the seed.
type EncKey struct {
	priv hpke.PrivateKey
}

func GenerateEncKey() (*EncKey, error) {
	priv, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("devicekey: generate encryption key: %w", err)
	}
	return &EncKey{priv: priv}, nil
}

// ParseEncKey parses the private key form Bytes returns.
func ParseEncKey(b []byte) (*EncKey, error) {
	priv, err := hpke.MLKEM768X25519().NewPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("devicekey: parse encryption key: %w", err)
	}
	return &EncKey{priv: priv}, nil
}

// Bytes returns a copy of the private key in its serialized form.
func (k *EncKey) Bytes() ([]byte, error) {
	b, err := k.priv.Bytes()
	if err != nil {
		return nil, err
	}
	return bytes.Clone(b), nil
}

func (k *EncKey) Public() EncPublic {
	return EncPublic(k.priv.PublicKey().Bytes())
}

func (k *EncKey) HPKE() hpke.PrivateKey {
	return k.priv
}

func (h EncHash) MarshalText() ([]byte, error) {
	return wire.MarshalHex(h[:])
}

func (h *EncHash) UnmarshalText(text []byte) error {
	return wire.UnmarshalHex(h[:], text, "devicekey: invalid encryption key hash text")
}

func (id KeyID) MarshalText() ([]byte, error) {
	return wire.MarshalHex(id[:])
}

func (id *KeyID) UnmarshalText(text []byte) error {
	return wire.UnmarshalHex(id[:], text, "devicekey: invalid key ID text")
}
