package devicekey

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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
	return sha256.Sum256(withDomain(encKeyHashDomain, p))
}

func (p EncPublic) KeyID() KeyID {
	h := p.Hash()
	return KeyID(h[:8])
}

// HPKE parses p as an MLKEM768X25519 public key.
func (p EncPublic) HPKE() (hpke.PublicKey, error) {
	return hpke.MLKEM768X25519().NewPublicKey(p)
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
	return []byte(hex.EncodeToString(h[:])), nil
}

func (h *EncHash) UnmarshalText(text []byte) error {
	return unmarshalHex(h[:], text, "encryption key hash")
}

func (id KeyID) MarshalText() ([]byte, error) {
	return []byte(hex.EncodeToString(id[:])), nil
}

func (id *KeyID) UnmarshalText(text []byte) error {
	return unmarshalHex(id[:], text, "key ID")
}

// unmarshalHex fills dst from text, which must be exactly len(dst) bytes of
// lowercase hex. dst is left unchanged on error.
func unmarshalHex(dst, text []byte, what string) error {
	b, err := hex.DecodeString(string(text))
	if err != nil || len(b) != len(dst) || hex.EncodeToString(b) != string(text) {
		return errors.New("devicekey: invalid " + what + " text")
	}
	copy(dst, b)
	return nil
}
