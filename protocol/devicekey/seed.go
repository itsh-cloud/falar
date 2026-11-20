// Package devicekey defines device identities, signing and encryption keys,
// and the recovery string encoding of a device seed.
package devicekey

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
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
	return []byte(base64.StdEncoding.EncodeToString(s[:])), nil
}

func (s *Seed) UnmarshalText(text []byte) error {
	b, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil || len(b) != SeedSize || base64.StdEncoding.EncodeToString(b) != string(text) {
		return errors.New("devicekey: invalid seed text")
	}
	copy(s[:], b)
	return nil
}
