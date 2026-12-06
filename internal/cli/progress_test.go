package cli

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestProgressPlain(t *testing.T) {
	out := &syncBuf{}
	c := &CLI{Out: out, Getenv: func(string) string { return "" }}
	p := c.waiting("Waiting for GitHub")
	p.set("Logging in")
	p.end("Logged in.")
	c.waiting("Waiting again").end("")
	if got, want := out.String(), "Waiting for GitHub.\nLogged in.\nWaiting again.\n"; got != want {
		t.Fatalf("output %q, want %q", got, want)
	}
}

// spinLine is one drawing of the spinner with its text.
var spinLine = regexp.MustCompile("\r\x1b\\[36m[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]\x1b\\[m \x1b\\[2m([^\x1b]*)\x1b\\[m\x1b\\[K")

func TestProgressSpinner(t *testing.T) {
	out := &syncBuf{}
	on := true
	c := &CLI{Out: out, Getenv: func(k string) string {
		if k == "CLICOLOR_FORCE" {
			return "1"
		}
		return ""
	}, outSpin: &on}
	drawn := func(text string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(spinnerTick / 4) {
			n := 0
			for _, m := range spinLine.FindAllStringSubmatch(out.String(), -1) {
				if m[1] == text {
					n++
				}
			}
			if n >= 2 {
				return
			}
		}
		t.Fatalf("%q was not drawn twice:\n%q", text, out.String())
	}
	p := c.waiting("Waiting for GitHub")
	drawn("Waiting for GitHub")
	p.set("Logging in")
	drawn("Logging in")
	p.end("Logged in.")
	got := out.String()
	time.Sleep(3 * spinnerTick)
	if out.String() != got {
		t.Fatalf("the spinner drew after end:\n%q", out.String())
	}
	const tail = "\r\x1b[2K\x1b[32m✓ Logged in.\x1b[m\n"
	if !strings.HasSuffix(got, tail) || spinLine.ReplaceAllString(strings.TrimSuffix(got, tail), "") != "" {
		t.Fatalf("output %q", got)
	}
}

func TestSpinnerNeedsTerminal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	force := func(k string) string {
		if k == "CLICOLOR_FORCE" {
			return "1"
		}
		return ""
	}
	for name, c := range map[string]*CLI{
		"buffer": {Out: &syncBuf{}, Getenv: force},
		"pipe":   {Out: w, Getenv: force},
	} {
		if !c.outStyles().on || c.spinner() {
			t.Errorf("%s: styled %v, spinner %v", name, c.outStyles().on, c.spinner())
		}
	}
}

func TestFitSpinnerText(t *testing.T) {
	for _, c := range []struct {
		width int
		want  string
	}{
		{0, "Waiting for GitHub"},
		{21, "Waiting for GitHub"},
		{20, "Waiting for GitHub"[:16] + "…"},
		{10, "Waitin…"},
		{3, "…"},
	} {
		if got := fit("Waiting for GitHub", c.width); got != c.want {
			t.Errorf("width %d: %q, want %q", c.width, got, c.want)
		}
	}
}
