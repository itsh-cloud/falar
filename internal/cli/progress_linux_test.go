package cli

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestSpinnerOnTerminal(t *testing.T) {
	pts := openPTY(t)
	if err := unix.IoctlSetWinsize(int(pts.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 30}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		env  map[string]string
		want bool
	}{
		{map[string]string{"TERM": "xterm-256color"}, true},
		{map[string]string{"TERM": "xterm-256color", "NO_COLOR": "1"}, false},
		{map[string]string{"TERM": "dumb"}, false},
	} {
		c := &CLI{Out: pts, Getenv: func(k string) string { return tc.env[k] }}
		if got := c.spinner(); got != tc.want {
			t.Errorf("env %v: spinner %v", tc.env, got)
		}
	}
	if w := (&CLI{Out: pts}).outWidth(); w != 30 {
		t.Errorf("width %d", w)
	}
}
