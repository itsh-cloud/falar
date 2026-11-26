package mcpserver

import (
	"strings"
	"testing"

	"falar.dev/falar/internal/daemon"
)

func TestStopTextsNameRejoin(t *testing.T) {
	texts := alarms(daemon.Stops{Genesis: true, Fork: true, Self: true})
	if len(texts) != 3 {
		t.Fatalf("alarms %q", texts)
	}
	for _, s := range texts {
		if strings.Contains(s, "falar ") || !strings.Contains(s, "Ask the user") {
			t.Fatalf("alarm %q names a command or does not ask the user", s)
		}
	}
}
