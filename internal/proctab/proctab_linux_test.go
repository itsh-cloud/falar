package proctab

import "testing"

func TestParseStat(t *testing.T) {
	rest := " S 41 40 40 34817 40 4194304 1 2 3 4 5 6 7 8 20 0 1 0 987654 1 2 3\n"
	got, err := parseStat(42, []byte("42 (a) b (claude) x)"+rest))
	if want := (Proc{PID: 42, PPID: 41, Name: "a) b (claude) x", Start: 987654, TTY: 34817}); err != nil || got != want {
		t.Fatalf("parseStat = %+v, %v, want %+v", got, err, want)
	}
	for _, bad := range []string{"", "42 (sh", "42 (sh) S 41 40", "42 (sh) S x" + rest[4:]} {
		if _, err := parseStat(42, []byte(bad)); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}
