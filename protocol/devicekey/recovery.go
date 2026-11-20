package devicekey

import (
	"errors"
	"strings"
	"unicode"
)

var (
	ErrRecoveryFormat   = errors.New("devicekey: malformed recovery string")
	ErrRecoveryChecksum = errors.New("devicekey: recovery string checksum mismatch")
)

const (
	recoveryAlphabet     = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32
	recoveryHRP          = "falar"
	recoveryDataSymbols  = 52 // 256 seed bits and 4 zero pad bits
	recoveryCheckSymbols = 6
	recoverySymbols      = recoveryDataSymbols + recoveryCheckSymbols
	recoveryGroup        = 5

	bech32mConst = 0x2bc830a3
)

// RecoveryString encodes s as 52 data symbols and a 6-symbol bech32m
// checksum over the human-readable part "falar", displayed in Crockford
// base32 in dash-separated groups of 5.
func (s Seed) RecoveryString() string {
	data := seedSymbols(s)
	sum := bech32mChecksum(recoveryHRP, data[:])
	var b strings.Builder
	for i, v := range append(data[:], sum[:]...) {
		if i > 0 && i%recoveryGroup == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(recoveryAlphabet[v])
	}
	return b.String()
}

// ParseRecoveryString decodes a recovery string as a person may type it:
// case, dashes and whitespace are ignored, and I and L read as 1, O as 0.
// A wrong symbol count, a symbol outside the alphabet or nonzero pad bits
// return ErrRecoveryFormat; a checksum mismatch returns ErrRecoveryChecksum.
func ParseRecoveryString(s string) (Seed, error) {
	syms := make([]byte, 0, recoverySymbols)
	for _, r := range s {
		if r == '-' || unicode.IsSpace(r) {
			continue
		}
		// ASCII-only case folding: strings.ToUpper would map non-ASCII
		// letters such as U+0131 onto alphabet symbols.
		if 'a' <= r && r <= 'z' {
			r -= 'a' - 'A'
		}
		switch r {
		case 'I', 'L':
			r = '1'
		case 'O':
			r = '0'
		}
		v := strings.IndexRune(recoveryAlphabet, r)
		if v < 0 || len(syms) == recoverySymbols {
			return Seed{}, ErrRecoveryFormat
		}
		syms = append(syms, byte(v))
	}
	if len(syms) != recoverySymbols {
		return Seed{}, ErrRecoveryFormat
	}
	if !bech32mVerify(recoveryHRP, syms) {
		return Seed{}, ErrRecoveryChecksum
	}
	seed, ok := symbolsSeed([recoveryDataSymbols]byte(syms[:recoveryDataSymbols]))
	if !ok {
		return Seed{}, ErrRecoveryFormat
	}
	return seed, nil
}

// seedSymbols splits s into 5-bit symbols, most significant bit first.
func seedSymbols(s Seed) [recoveryDataSymbols]byte {
	var out [recoveryDataSymbols]byte
	var acc uint32
	bits, n := 0, 0
	for _, x := range s {
		acc = acc<<8 | uint32(x)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[n] = byte(acc>>bits) & 31
			n++
		}
	}
	out[n] = byte(acc<<(5-bits)) & 31
	return out
}

// symbolsSeed reverses seedSymbols and reports whether the pad bits are zero.
func symbolsSeed(syms [recoveryDataSymbols]byte) (Seed, bool) {
	var s Seed
	var acc uint32
	bits, n := 0, 0
	for _, v := range syms {
		acc = acc<<5 | uint32(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			s[n] = byte(acc >> bits)
			n++
		}
	}
	return s, acc&(1<<bits-1) == 0
}

// bech32mPolymod is the BIP-350 checksum polynomial.
func bech32mPolymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i, g := range gen {
			if (top>>i)&1 == 1 {
				chk ^= g
			}
		}
	}
	return chk
}

func hrpExpand(hrp string) []byte {
	out := make([]byte, 0, 2*len(hrp)+1)
	for i := range len(hrp) {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := range len(hrp) {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32mChecksum(hrp string, data []byte) [recoveryCheckSymbols]byte {
	values := append(append(hrpExpand(hrp), data...), make([]byte, recoveryCheckSymbols)...)
	pm := bech32mPolymod(values) ^ bech32mConst
	var out [recoveryCheckSymbols]byte
	for i := range out {
		out[i] = byte(pm>>(5*(recoveryCheckSymbols-1-i))) & 31
	}
	return out
}

// bech32mVerify reports whether data ends in a valid checksum.
func bech32mVerify(hrp string, data []byte) bool {
	return bech32mPolymod(append(hrpExpand(hrp), data...)) == bech32mConst
}
