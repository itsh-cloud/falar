package cli

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
)

var (
	sgr      = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	markerAt = regexp.MustCompile(`(?m)^(?:✓|!|✗|\?) `)
	boxed    = regexp.MustCompile(`(?m)^((?:New r|R)ecovery string:)\n╭─+╮\n│ (\S+) │\n╰─+╯$`)
)

// unstyled is styled output as it reads plain: without SGR sequences,
// with the recovery string box back on its label's line, without markers.
func unstyled(s string) string {
	s = sgr.ReplaceAllString(s, "")
	s = boxed.ReplaceAllString(s, "$1 $2")
	return markerAt.ReplaceAllString(s, "")
}

// falarSGR are the SGR sequences styles writes.
func falarSGR() map[string]bool {
	set := map[string]bool{}
	for _, st := range roleStyles {
		for _, seq := range sgr.FindAllString(st.Render("a b"), -1) {
			set[seq] = true
		}
	}
	for _, seq := range sgr.FindAllString(secretBox.Render("a"), -1) {
		set[seq] = true
	}
	return set
}

// checkNoRawControls fails when out holds an escape sequence other than
// falar's own SGR, or any other control or format character but a newline
// and the isolates approve puts around a device name.
func checkNoRawControls(t *testing.T, what, out string) {
	t.Helper()
	own := falarSGR()
	for _, seq := range sgr.FindAllString(out, -1) {
		if !own[seq] {
			t.Errorf("%s: SGR %q is not falar's:\n%q", what, seq, out)
		}
	}
	rest := sgr.ReplaceAllString(out, "")
	if !utf8.ValidString(rest) {
		t.Errorf("%s: invalid UTF-8:\n%q", what, rest)
	}
	if i := strings.IndexFunc(rest, func(r rune) bool {
		return r != '\n' && r != '\u2068' && r != '\u2069' && escape(string(r)) != string(r)
	}); i >= 0 {
		t.Errorf("%s: raw control at %d:\n%q", what, i, rest)
	}
}

func helpers(s styles) map[string]func(string) string {
	return map[string]func(string) string{
		"ok": s.ok, "warn": s.warn, "bad": s.bad, "ask": s.ask,
		"hi": s.hi, "dim": s.dim, "head": s.head, "link": s.link,
	}
}

func TestStylesPlain(t *testing.T) {
	const text = "Device \"a\\u{1b}\" was added.\nsecond line"
	var plain styles
	for name, f := range helpers(plain) {
		if got := f(text); got != text {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := plain.secret("Recovery string:", "ABCD-EFGH"); got != "Recovery string: ABCD-EFGH" {
		t.Errorf("secret: %q", got)
	}
	if got := stateCell(linkStates, daemon.LinkActive).render(plain); got != daemon.LinkActive {
		t.Errorf("state: %q", got)
	}
}

func TestStylesStyled(t *testing.T) {
	on := styles{on: true}
	const text = `Link "\u{1b}x" was set up.`
	for name, want := range map[string]struct{ sgr, marker string }{
		"ok":   {"\x1b[32m", "✓ "},
		"warn": {"\x1b[33m", "! "},
		"bad":  {"\x1b[31m", "✗ "},
		"ask":  {"\x1b[36m", "? "},
		"hi":   {"\x1b[1m", ""},
		"dim":  {"\x1b[2m", ""},
		"head": {"\x1b[1m", ""},
		"link": {"\x1b[4", ""},
	} {
		got := helpers(on)[name](text)
		if !strings.Contains(got, want.sgr) || sgr.ReplaceAllString(got, "") != want.marker+text {
			t.Errorf("%s: %q", name, got)
		}
	}
	// A helper escapes raw text itself before styling it.
	for name, f := range helpers(on) {
		got := sgr.ReplaceAllString(f("a\x1b]52;c;aGk=\x07b"), "")
		if strings.Contains(got, "\x1b") || !strings.Contains(got, `a\u{1b}]52;c;aGk=\u{7}b`) {
			t.Errorf("%s with raw text: %q", name, got)
		}
	}
	if got := on.secret("Recovery string:", "a\x1bb"); strings.Contains(sgr.ReplaceAllString(got, ""), "\x1b") {
		t.Errorf("secret with raw text: %q", got)
	}
	// Each line is styled on its own, so no style runs across a newline
	// and empty lines stay empty.
	got := on.dim("a\n\nb")
	if got != "\x1b[2ma\x1b[m\n\n\x1b[2mb\x1b[m" {
		t.Errorf("lines: %q", got)
	}
	if got := stateCell(sessionStates, api.StatusIdle).render(on); got != on.dim(api.StatusIdle) {
		t.Errorf("idle: %q", got)
	}
	if got := stateCell(sessionStates, "unknown").render(on); got != "unknown" {
		t.Errorf("unknown state: %q", got)
	}
	if got := stateCell(sessionStates, "x\x1b]52;c;aGk=\x07").render(on); got != `x\u{1b}]52;c;aGk=\u{7}` {
		t.Errorf("unknown state with raw text: %q", got)
	}
	// A line feed stays a line break; everything else in each line is
	// escaped.
	if got := sgr.ReplaceAllString(on.ok("a\x1b[2J\nb\x07"), ""); got != "✓ a\\u{1b}[2J\nb\\u{7}" {
		t.Errorf("line feed: %q", got)
	}
	box := on.secret("Recovery string:", "ABCD-EFGH")
	if !strings.Contains(box, "╭") || !strings.Contains(box, "│ \x1b[1mABCD-EFGH\x1b[m │") || unstyled(box) != "Recovery string: ABCD-EFGH" {
		t.Errorf("secret:\n%s", box)
	}
}

func TestDetectStylesNotATerminal(t *testing.T) {
	for _, tc := range []struct {
		env  map[string]string
		want bool
	}{
		{nil, false},
		{map[string]string{"TERM": "xterm-256color", "COLORTERM": "truecolor"}, false},
		{map[string]string{"CLICOLOR": "1"}, false},
		{map[string]string{"CLICOLOR_FORCE": "1"}, true},
		{map[string]string{"CLICOLOR_FORCE": "1", "TERM": "dumb"}, true},
		{map[string]string{"CLICOLOR_FORCE": "1", "NO_COLOR": "1"}, false},
	} {
		if got := detectStyles(&bytes.Buffer{}, func(k string) string { return tc.env[k] }); got.on != tc.want {
			t.Errorf("env %v: styled %v", tc.env, got.on)
		}
	}
	if detectStyles(&bytes.Buffer{}, nil).on {
		t.Error("styled without an environment")
	}
}
