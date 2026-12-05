package cli

import (
	"bufio"
	"bytes"
	"os"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// openPTY returns the terminal side of a new pseudo-terminal.
func openPTY(t *testing.T) *os.File {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	t.Cleanup(func() { _ = ptmx.Close() })
	if err := unix.IoctlSetPointerInt(int(ptmx.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetUint32(int(ptmx.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	pts, err := os.OpenFile("/dev/pts/"+strconv.Itoa(int(n)), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pts.Close() })
	return pts
}

func TestDetectStylesTerminal(t *testing.T) {
	pts := openPTY(t)
	for _, tc := range []struct {
		env  map[string]string
		want bool
	}{
		{map[string]string{"TERM": "xterm-256color"}, true},
		{map[string]string{"TERM": "xterm-256color", "NO_COLOR": "1"}, false},
		{map[string]string{"TERM": "dumb"}, false},
		{nil, false},
		{map[string]string{"TERM": "dumb", "CLICOLOR_FORCE": "1"}, true},
	} {
		if got := detectStyles(pts, func(k string) string { return tc.env[k] }); got.on != tc.want {
			t.Errorf("env %v: styled %v", tc.env, got.on)
		}
	}
}

func TestStylesPerStream(t *testing.T) {
	env := map[string]string{"TERM": "xterm-256color"}
	getenv := func(k string) string { return env[k] }

	c := &CLI{Out: openPTY(t), Err: &bytes.Buffer{}, Getenv: getenv,
		Terminal: func() (terminal, error) { return &fakeTerm{}, nil }}
	term, err := c.terminal()
	if err != nil {
		t.Fatal(err)
	}
	if !c.outStyles().on || c.errStyles().on || termStyles(term).on {
		t.Errorf("output on a terminal: out %v, err %v, terminal %v", c.outStyles().on, c.errStyles().on, termStyles(term).on)
	}

	pts := openPTY(t)
	c = &CLI{Out: &bytes.Buffer{}, Err: openPTY(t), Getenv: getenv,
		Terminal: func() (terminal, error) { return &tty{f: pts, r: bufio.NewReader(pts)}, nil }}
	if term, err = c.terminal(); err != nil {
		t.Fatal(err)
	}
	if c.outStyles().on || !c.errStyles().on || !termStyles(term).on {
		t.Errorf("output to a file: out %v, err %v, terminal %v", c.outStyles().on, c.errStyles().on, termStyles(term).on)
	}
}
