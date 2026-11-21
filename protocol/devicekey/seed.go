// Package devicekey defines device identities, signing and encryption keys,
// and the recovery string encoding of a device seed.
package devicekey

import (
	"crypto/rand"

	"falar.dev/falar/protocol/internal/wire"
)

// SeedSize is the length of a device seed in bytes.
const SeedSize = 32

// Seed is the secret a device's signing key derives from. Its text form is
// standard base64.
type Seed [SeedSize]byte

// NewSeed returns a random seed.
func NewSeed() (Seed, error) {
	var s Seed
	_, err := rand.Read(s[:])
	return s, err
}

func (s Seed) MarshalText() ([]byte, error) {
	return wire.MarshalBase64(s[:])
}

func (s *Seed) UnmarshalText(text []byte) error {
	return wire.UnmarshalBase64(s[:], text, "devicekey: invalid seed text")
}
