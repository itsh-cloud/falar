// Package b32 is the symbol layer of the recovery and invite strings
// (docs/protocol.md sections 4.4 and 16.3): 5-bit symbols, the bech32m
// checksum of BIP-350, and their display in Crockford base32.
package b32

import (
	"errors"
	"strings"
	"unicode"
)

// Alphabet is Crockford base32: symbol value i is its ith character.
const Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

const (
	// ChecksumSymbols is the length of the bech32m checksum.
	ChecksumSymbols = 6
	group           = 5
	bech32mConst    = 0x2bc830a3
)

// ErrFormat is a character outside the alphabet or a wrong symbol count.
var ErrFormat = errors.New("b32: malformed string")

// Symbols splits b into 5-bit symbols, most significant bit first, padding
// the last one with zero bits.
func Symbols(b []byte) []byte {
	out := make([]byte, 0, (len(b)*8+4)/5)
	var acc uint32
	bits := 0
	for _, x := range b {
		acc = acc<<8 | uint32(x)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, byte(acc>>bits)&31)
		}
	}
	if bits > 0 {
		out = append(out, byte(acc<<(5-bits))&31)
	}
	return out
}

// Bytes reverses Symbols for n bytes. It reports false when syms is not
// exactly the symbol count of n bytes, holds a value above 31, or its pad
// bits are not zero.
func Bytes(syms []byte, n int) ([]byte, bool) {
	if len(syms) != (n*8+4)/5 {
		return nil, false
	}
	out := make([]byte, 0, n)
	var acc uint32
	bits := 0
	for _, v := range syms {
		if v > 31 {
			return nil, false
		}
		acc = acc<<5 | uint32(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	return out, acc&(1<<bits-1) == 0
}

// polymod is the BIP-350 checksum polynomial.
func polymod(values []byte) uint32 {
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

// Checksum is the bech32m checksum of data under the human-readable part hrp.
func Checksum(hrp string, data []byte) [ChecksumSymbols]byte {
	values := append(append(hrpExpand(hrp), data...), make([]byte, ChecksumSymbols)...)
	pm := polymod(values) ^ bech32mConst
	var out [ChecksumSymbols]byte
	for i := range out {
		out[i] = byte(pm>>(5*(ChecksumSymbols-1-i))) & 31
	}
	return out
}

// Verify reports whether syms ends in a valid checksum under hrp.
func Verify(hrp string, syms []byte) bool {
	return polymod(append(hrpExpand(hrp), syms...)) == bech32mConst
}

// Format writes syms in Alphabet, in groups of 5 joined by -.
func Format(syms []byte) string {
	var b strings.Builder
	for i, v := range syms {
		if i > 0 && i%group == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(Alphabet[v&31])
	}
	return b.String()
}

// Parse reads exactly want symbols as a person may type them: - and
// whitespace are ignored, ASCII letters fold to uppercase, and I and L read
// as 1, O as 0. Anything else is ErrFormat.
func Parse(s string, want int) ([]byte, error) {
	syms := make([]byte, 0, want)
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
		v := strings.IndexRune(Alphabet, r)
		if v < 0 || len(syms) == want {
			return nil, ErrFormat
		}
		syms = append(syms, byte(v))
	}
	if len(syms) != want {
		return nil, ErrFormat
	}
	return syms, nil
}
