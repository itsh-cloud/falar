package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
)

func TestSessionsGolden(t *testing.T) {
	h := newHarness(t, nil)
	h.daemon = &fakeDaemon{peers: fixturePeers()}
	for name, args := range map[string][]string{"sessions": {"sessions"}, "sessions-all": {"sessions", "--all"}} {
		code, out, errOut := h.runSplit(nil, args...)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit %d, %s", name, code, errOut)
		}
		checkGolden(t, name, out)
	}
	h.daemon.peers = nil
	_, out, _ := h.runSplit(nil, "sessions")
	checkGolden(t, "sessions-empty", out)

	h.daemon.peers = []daemon.Peer{{ID: "9f00aa11bb22cc33dd44ee55ff667788", Name: "desk/old", Status: api.StatusOffline}}
	if _, out, _ := h.runSplit(nil, "sessions"); out != "No active or idle sessions.\n1 offline session hidden; falar sessions --all shows it\n" {
		t.Fatalf("all hidden:\n%s", out)
	}
	// An older daemon sends no last contact.
	h.daemon.peers = []daemon.Peer{{ID: "9f00aa11bb22cc33dd44ee55ff667788", Name: "desk/old", Status: api.StatusIdle, Harness: "codex"}}
	if _, out, _ := h.runSplit(nil, "sessions"); out != "ID        NAME      STATUS  HARNESS  LAST SEEN\n9f00aa11  desk/old  idle    codex    -\n" {
		t.Fatalf("no last contact:\n%s", out)
	}
}

func TestSessionsJSON(t *testing.T) {
	h := newHarness(t, nil)
	h.env["CLICOLOR_FORCE"] = "1"
	h.daemon = &fakeDaemon{peers: fixturePeers()}
	code, out, errOut := h.runSplit(nil, "sessions", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, %s", code, errOut)
	}
	checkJSON(t, out)
	checkGolden(t, "sessions.json", out)
	var doc struct {
		Sessions []struct {
			LastSeenAt *string `json:"last_seen_at"`
		} `json:"sessions"`
		HiddenOffline int `json:"hidden_offline"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Sessions) != 5 || doc.HiddenOffline != 2 {
		t.Fatalf("%v: %+v", err, doc)
	}
	h.daemon.peers = []daemon.Peer{{ID: "s1", Status: api.StatusIdle}}
	_, out, _ = h.runSplit(nil, "sessions", "--json", "--all")
	if !strings.Contains(out, `"last_seen_at": null`) || !strings.Contains(out, `"hidden_offline": 0`) {
		t.Fatalf("older daemon:\n%s", out)
	}
}

// checkJSON fails unless out is exactly one JSON document without styling.
func checkJSON(t *testing.T, out string) {
	t.Helper()
	if strings.Contains(out, "\x1b") {
		t.Fatalf("styled JSON:\n%q", out)
	}
	dec := json.NewDecoder(strings.NewReader(out))
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if _, ok := v.(map[string]any); !ok {
		t.Fatalf("not an object:\n%s", out)
	}
	if dec.More() {
		t.Fatalf("more than one document:\n%s", out)
	}
}
