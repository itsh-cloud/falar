package devicekey

import (
	"errors"

	"falar.dev/falar/protocol/internal/b32"
)

var (
	ErrRecoveryFormat   = errors.New("devicekey: malformed recovery string")
	ErrRecoveryChecksum = errors.New("devicekey: recovery string checksum mismatch")
)

const (
	recoveryHRP         = "falar"
	recoveryDataSymbols = 52 // 256 seed bits and 4 zero pad bits
	recoverySymbols     = recoveryDataSymbols + b32.ChecksumSymbols
)

// RecoveryString encodes s as 52 data symbols and a 6-symbol bech32m
// checksum over the human-readable part "falar", displayed in Crockford
// base32 in dash-separated groups of 5.
func (s Seed) RecoveryString() string {
	data := b32.Symbols(s[:])
	sum := b32.Checksum(recoveryHRP, data)
	return b32.Format(append(data, sum[:]...))
}

// ParseRecoveryString decodes a recovery string as a person may type it:
// case, dashes and whitespace are ignored, and I and L read as 1, O as 0.
// A wrong symbol count, a symbol outside the alphabet or nonzero pad bits
// return ErrRecoveryFormat; a checksum mismatch returns ErrRecoveryChecksum.
func ParseRecoveryString(s string) (Seed, error) {
	syms, err := b32.Parse(s, recoverySymbols)
	if err != nil {
		return Seed{}, ErrRecoveryFormat
	}
	if !b32.Verify(recoveryHRP, syms) {
		return Seed{}, ErrRecoveryChecksum
	}
	b, ok := b32.Bytes(syms[:recoveryDataSymbols], SeedSize)
	if !ok {
		return Seed{}, ErrRecoveryFormat
	}
	return Seed(b), nil
}
