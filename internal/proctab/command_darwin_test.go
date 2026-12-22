package proctab

import (
	"slices"
	"testing"
)

func TestParseArgs(t *testing.T) {
	for in, want := range map[string][]string{
		"\x03\x00\x00\x00/x/claude\x00\x00\x00claude\x00--settings\x00{}\x00HOME=/x\x00": {"claude", "--settings", "{}"},
		"\x02\x00\x00\x00/x/claude\x00claude\x00\x00HOME=/x\x00":                         {"claude", ""},
		"\x02\x00\x00\x00/x/claude\x00claude\x00":                                        nil,
		"\x00\x00\x00\x00/x/claude\x00":                                                  nil,
		"\x01":                                                                           nil,
	} {
		got, ok := parseArgs([]byte(in))
		if ok != (want != nil) || ok && !slices.Equal(got, want) {
			t.Errorf("parseArgs(%q) = %q, %v, want %q", in, got, ok, want)
		}
	}
}
