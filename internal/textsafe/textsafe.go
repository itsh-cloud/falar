// Package textsafe makes text from others safe to show.
package textsafe

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxMarks is how many combining marks may follow one base character;
// more can stack text over the lines around it.
const maxMarks = 2

// Quote is Escape in quotation marks, for a name in prose.
func Quote(s string) string { return `"` + Escape(s) + `"` }

// Escape makes a string from a peer or the relay safe to print: control
// and format characters, line and paragraph separators, invalid UTF-8 and
// combining marks beyond maxMarks per base character are written as
// \u{...}.
func Escape(s string) string {
	var b strings.Builder
	marks := 0
	for i, w := 0, 0; i < len(s); i += w {
		r, size := utf8.DecodeRuneInString(s[i:])
		w = size
		switch {
		case r == utf8.RuneError && size <= 1:
			b.WriteString(`\u{fffd}`)
			marks = 0
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp):
			fmt.Fprintf(&b, `\u{%x}`, r)
			marks = 0
		case unicode.In(r, unicode.Mn, unicode.Me):
			marks++
			if marks > maxMarks {
				fmt.Fprintf(&b, `\u{%x}`, r)
			} else {
				b.WriteRune(r)
			}
		default:
			b.WriteRune(r)
			marks = 0
		}
	}
	return b.String()
}
