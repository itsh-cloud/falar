// Package names checks the names and identifiers that appear in signed
// protocol structures. Neither admits a character that json.Marshal
// escapes (control characters, '"', '\\', '<', '>', '&', U+2028 and U+2029),
// so a structure holding them encodes to the same bytes under any encoder
// that follows docs/protocol.md section 3.1.
package names

//go:generate go run gen.go

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxLen is the longest name or token in bytes.
const MaxLen = 64

var (
	ErrBadName  = errors.New("names: invalid name")
	ErrBadToken = errors.New("names: invalid token")
)

// Excluded reports whether r has General_Category Cc, Cf, Zl, Zp, Co or Cs
// in Unicode 17.0.0. The set is frozen in tables.go, so validity does not
// change with the toolchain's Unicode version; code points unassigned in
// 17.0.0 are never excluded.
func Excluded(r rune) bool {
	return unicode.Is(excluded, r)
}

// ValidName checks a device or recovery name: 1 to MaxLen bytes of valid
// UTF-8 with no Excluded character and none of '"', '\\', '<', '>' and '&'.
func ValidName(s string) error {
	if len(s) < 1 || len(s) > MaxLen || !utf8.ValidString(s) {
		return ErrBadName
	}
	for _, r := range s {
		if Excluded(r) || strings.ContainsRune(`"\<>&`, r) {
			return ErrBadName
		}
	}
	return nil
}

// ValidToken checks an identifier: 1 to MaxLen bytes of A to Z, a to z, 0
// to 9, '_' and '-'.
func ValidToken(s string) error {
	if len(s) < 1 || len(s) > MaxLen {
		return ErrBadToken
	}
	for i := range len(s) {
		if !tokenByte(s[i]) {
			return ErrBadToken
		}
	}
	return nil
}

// tokenByte reports whether c may appear in a token.
func tokenByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '-'
}
