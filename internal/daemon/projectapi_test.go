package daemon

import (
	"strings"
	"testing"
)

// TestProjectOpKinds: every project kind has its words and a code of its
// own letter, and waits when its dialog is closed.
func TestProjectOpKinds(t *testing.T) {
	for _, kind := range []string{OpProjectInvite, OpProjectRedeem, OpProjectAccept, OpProjectAdd, OpProjectScope, OpProjectEnd} {
		if OpTitle(kind) == "" || opNouns[kind] == "" {
			t.Errorf("%s has no words", kind)
		}
		code := newOpCode(kind)
		if got, err := ParseOpCode(strings.ToLower(code)); err != nil || got != code || !strings.HasPrefix(code, "P-") {
			t.Errorf("%s has the code %s: %s, %v", kind, code, got, err)
		}
		if !OpWaitsAfterCancel(kind) {
			t.Errorf("%s does not wait after a closed dialog", kind)
		}
	}
}
