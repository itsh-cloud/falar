package names

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestValidName(t *testing.T) {
	for _, s := range []string{
		"laptop", "a", "Küche Ölmühle", "書斎のパソコン", "🙂 phone", "x y", "'", strings.Repeat("a", MaxLen), strings.Repeat("ü", MaxLen/2),
	} {
		if err := ValidName(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for name, s := range map[string]string{
		"empty":         "",
		"65 bytes":      strings.Repeat("a", MaxLen+1),
		"65 bytes utf8": strings.Repeat("ü", MaxLen/2) + "a",
		"invalid utf8":  "a\xffb",
		"surrogate":     "a\xed\xa0\x80b",
		"ESC":           "a\x1b[31mb",
		"CR":            "a\rb",
		"NUL":           "a\x00b",
		"DEL":           "a\x7fb",
		"C1 control":    "a\u0085b",
		"U+202E":        "a\u202eb",
		"zero width":    "a\u200bb",
		"BOM":           "\ufeffa",
		"U+2028":        "a\u2028b",
		"U+2029":        "a\u2029b",
		"U+E000":        "a\ue000b",
		"plane 15 PUA":  "a\U000F0000b",
		"quote":         `a"b`,
		"backslash":     `a\b`,
		"less":          "a<b",
		"greater":       "a>b",
		"ampersand":     "a&b",
	} {
		if err := ValidName(s); !errors.Is(err, ErrBadName) {
			t.Errorf("%s: got %v, want ErrBadName", name, err)
		}
	}
}

func TestValidToken(t *testing.T) {
	for _, s := range []string{"a", "acct-1", "session_B-2", strings.Repeat("Z", MaxLen)} {
		if err := ValidToken(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", strings.Repeat("a", MaxLen+1), "a b", "a.b", "a/b", "ä", "a\x00", "a\n", `a"`, "a<"} {
		if err := ValidToken(s); !errors.Is(err, ErrBadToken) {
			t.Errorf("%q: got %v, want ErrBadToken", s, err)
		}
	}
}

// TestCanonicalCharsetStable fails if json.Marshal starts escaping a
// character that a name or token may hold: the signed structures depend on
// their encoding being the raw characters between quotes.
func TestCanonicalCharsetStable(t *testing.T) {
	check := func(s string) {
		b, err := json.Marshal(s)
		if err != nil || string(b) != `"`+s+`"` {
			t.Errorf("json.Marshal(%+q) = %s, %v", s, b, err)
		}
	}
	allowed := 0
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if s := string(r); utf8.ValidRune(r) && ValidName(s) == nil {
			allowed++
			check(s)
		}
	}
	if allowed < 900_000 {
		t.Errorf("only %d characters allowed in names", allowed)
	}
	for c := range 256 {
		if s := string(rune(c)); c < utf8.RuneSelf && ValidToken(s) == nil {
			check(s)
		}
	}
}

// TestValidNameFrozenTable checks code points whose category differs
// between Unicode versions against the frozen 17.0.0 set: U+0890 became Cf
// in 14.0, and U+2065 and U+E0080 are unassigned in 17.0.0.
func TestValidNameFrozenTable(t *testing.T) {
	if err := ValidName("a\u0890b"); !errors.Is(err, ErrBadName) {
		t.Errorf("U+0890: got %v, want ErrBadName", err)
	}
	for _, s := range []string{"a\u2065b", "a\U000E0080b"} {
		if err := ValidName(s); err != nil {
			t.Errorf("%+q: %v", s, err)
		}
	}
}

// TestFrozenTableMatchesUnicode compares tables.go with the toolchain's
// tables. They must match exactly under Unicode 17.0.0; under another
// version the differences are only logged, since the frozen set is the rule.
func TestFrozenTableMatchesUnicode(t *testing.T) {
	report := t.Logf
	if unicode.Version == "17.0.0" {
		report = t.Errorf
	}
	diffs := 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		live := unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cs)
		if frozen := Excluded(r); frozen != live {
			diffs++
			if diffs <= 20 {
				report("%U: frozen %v, unicode %s %v", r, frozen, unicode.Version, live)
			}
		}
	}
	if diffs > 0 {
		report("%d code points differ from unicode %s", diffs, unicode.Version)
	}
}
