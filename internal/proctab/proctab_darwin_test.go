package proctab

import "testing"

func TestArgv0(t *testing.T) {
	for in, want := range map[string]string{
		"\x02\x00\x00\x00/x/versions/2.1.5\x00\x00\x00\x00/x/bin/claude\x00--resume\x00": "/x/bin/claude",
		"\x01\x00\x00\x00/bin/sh\x00\x00-sh\x00":                                         "-sh",
		"\x01\x00\x00\x00/bin/sh":                                                        "",
		"\x01":                                                                           "",
	} {
		if got := argv0([]byte(in)); got != want {
			t.Errorf("argv0(%q) = %q, want %q", in, got, want)
		}
	}
}
