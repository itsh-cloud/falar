package b32

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"strings"
	"testing"
)

// TestSymbolsMatchBase32 checks Symbols against RFC 4648 base32 written in
// Alphabet, which packs bits the same way.
func TestSymbolsMatchBase32(t *testing.T) {
	enc := base32.NewEncoding(Alphabet).WithPadding(base32.NoPadding)
	for n := range 90 {
		b := make([]byte, n)
		rand.Read(b)
		syms := Symbols(b)
		var got strings.Builder
		for _, v := range syms {
			got.WriteByte(Alphabet[v])
		}
		if got.String() != enc.EncodeToString(b) {
			t.Fatalf("%d bytes: %s, base32 %s", n, got.String(), enc.EncodeToString(b))
		}
		back, ok := Bytes(syms, n)
		if !ok || !bytes.Equal(back, b) {
			t.Fatalf("%d bytes: Bytes = %x, %v", n, back, ok)
		}
	}
}

func TestBytesRefuses(t *testing.T) {
	syms := Symbols(bytes.Repeat([]byte{0xff}, 81))
	if len(syms) != 130 {
		t.Fatalf("%d symbols", len(syms))
	}
	if _, ok := Bytes(syms, 81); !ok {
		t.Fatal("valid symbols refused")
	}
	for name, s := range map[string][]byte{
		"short":     syms[:129],
		"long":      append(bytes.Clone(syms), 0),
		"pad bits":  append(bytes.Clone(syms[:129]), 31),
		"over 31":   append(bytes.Clone(syms[:129]), 32),
		"wrong len": syms[:10],
	} {
		if _, ok := Bytes(s, 81); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFormatParse(t *testing.T) {
	syms := Symbols(bytes.Repeat([]byte{0x5a}, 20))
	s := Format(syms)
	if strings.Count(s, "-") != (len(syms)-1)/5 {
		t.Fatalf("groups in %q", s)
	}
	for _, v := range []string{s, strings.ToLower(s), strings.ReplaceAll(s, "-", " \n"), strings.ReplaceAll(strings.ReplaceAll(s, "0", "o"), "1", "l")} {
		got, err := Parse(v, len(syms))
		if err != nil || !bytes.Equal(got, syms) {
			t.Fatalf("Parse(%q) = %v, %v", v, got, err)
		}
	}
	for _, bad := range []string{"", s + "0", s[:len(s)-1], "U" + s[1:], "\u0131" + s[1:]} {
		if _, err := Parse(bad, len(syms)); !errors.Is(err, ErrFormat) {
			t.Errorf("Parse(%q) = %v, want ErrFormat", bad, err)
		}
	}
}

// TestBech32mVectors checks the checksum core against BIP-350's valid
// bech32m strings and rejects a BIP-173 bech32 string.
func TestBech32mVectors(t *testing.T) {
	const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	decode := func(s string) (string, []byte) {
		sep := strings.LastIndexByte(s, '1')
		var data []byte
		for _, c := range s[sep+1:] {
			data = append(data, byte(strings.IndexRune(charset, c)))
		}
		return s[:sep], data
	}
	for _, v := range []string{
		"a1lqfn3a",
		"abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
		"split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
		"?1v759aa",
	} {
		hrp, data := decode(v)
		if !Verify(hrp, data) {
			t.Errorf("BIP-350 vector %q rejected", v)
		}
		sum := Checksum(hrp, data[:len(data)-6])
		if string(sum[:]) != string(data[len(data)-6:]) {
			t.Errorf("checksum of %q = %v, want %v", v, sum, data[len(data)-6:])
		}
	}
	if hrp, data := decode("a12uel5l"); Verify(hrp, data) {
		t.Error("bech32 (not bech32m) string accepted")
	}
}
