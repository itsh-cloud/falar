// Package wire builds the byte strings of docs/protocol.md section 1 and
// encodes the fixed-size values of section 3.2. Each Unmarshal accepts only
// the text its Marshal produces and leaves dst unchanged on error.
package wire

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

// Domain returns domain || 0x00 || parts...
func Domain(domain string, parts ...[]byte) []byte {
	n := len(domain) + 1
	for _, p := range parts {
		n += len(p)
	}
	b := make([]byte, 0, n)
	b = append(b, domain...)
	b = append(b, 0)
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

// LengthPrefixed returns u32(len(f)) || f for each field in turn.
func LengthPrefixed(fields ...[]byte) []byte {
	n := 0
	for _, f := range fields {
		n += 4 + len(f)
	}
	b := make([]byte, 0, n)
	for _, f := range fields {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

func MarshalHex(b []byte) ([]byte, error) {
	return []byte(hex.EncodeToString(b)), nil
}

// UnmarshalHex fills dst from exactly len(dst) bytes of lowercase hex, or
// returns errors.New(msg).
func UnmarshalHex(dst, text []byte, msg string) error {
	b, err := hex.DecodeString(string(text))
	if err != nil || len(b) != len(dst) || hex.EncodeToString(b) != string(text) {
		return errors.New(msg)
	}
	copy(dst, b)
	return nil
}

func MarshalBase64(b []byte) ([]byte, error) {
	return []byte(base64.StdEncoding.EncodeToString(b)), nil
}

// UnmarshalBase64 fills dst from exactly len(dst) bytes of standard base64,
// or returns errors.New(msg).
func UnmarshalBase64(dst, text []byte, msg string) error {
	b, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil || len(b) != len(dst) || base64.StdEncoding.EncodeToString(b) != string(text) {
		return errors.New(msg)
	}
	copy(dst, b)
	return nil
}
