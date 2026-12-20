package daemon

import "testing"

func TestPlural(t *testing.T) {
	if got := plural(1, "line", "lines") + " " + isAre(1) + " " + wasWere(uint64(1)); got != "1 line is was" {
		t.Errorf("one: %q", got)
	}
	if got := plural(uint64(3), "line", "lines") + " " + isAre(uint64(3)) + " " + wasWere(0); got != "3 lines are were" {
		t.Errorf("many: %q", got)
	}
}
