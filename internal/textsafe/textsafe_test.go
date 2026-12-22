package textsafe_test

import (
	"testing"

	"falar.dev/falar/internal/textsafe"
)

func TestEscape(t *testing.T) {
	for in, want := range map[string]string{
		"a\u2028b":            `a\u{2028}b`,
		"a\u2029b":            `a\u{2029}b`,
		"x\ny":                `x\u{a}y`,
		"\u202eevil":          `\u{202e}evil`,
		"e\u0301\u0301\u0301": "e\u0301\u0301" + `\u{301}`,
		"/home/a\nb":          `/home/a\u{a}b`,
		"\xff":                `\u{fffd}`,
		"ok":                  "ok",
	} {
		if got := textsafe.Escape(in); got != want {
			t.Errorf("Escape(%q) = %q, want %q", in, got, want)
		}
	}
}
