package cli

import (
	"encoding/json"
	"slices"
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

func TestSessionsEnd(t *testing.T) {
	const id = "08ef09e766867516fb06839466484667"
	line := "Session \"laptop/api\" (08ef09e7), claude-code in /w/api\n"
	ask := "End session \"laptop/api\" (08ef09e7)? [y/N] "
	newH := func() *harness {
		h := newHarness(t, nil)
		h.daemon = &fakeDaemon{st: fixtureStatus()}
		return h
	}
	for _, arg := range []string{"laptop/api", id, "08ef"} {
		h := newH()
		h.term.answer("y")
		code, out := h.run(nil, "sessions", "end", arg)
		if code != 0 || out != "" || !slices.Equal(h.admin.ended, []string{id}) ||
			h.term.output() != line+ask+"Session \"laptop/api\" (08ef09e7) ended.\n" {
			t.Fatalf("%s: exit %d, ended %v:\n%s\nterminal:\n%s", arg, code, h.admin.ended, out, h.term.output())
		}
	}

	// The default answer is no, and a line typed before the question or on
	// standard input does not answer it.
	h := newH()
	h.term.typeahead = []string{"y"}
	code, out := h.run(strings.NewReader("y\n"), "sessions", "end", "laptop/api")
	if code != 1 || len(h.admin.ended) != 0 || !strings.Contains(out, "nothing was changed") || h.term.output() != line+ask {
		t.Fatalf("a no: exit %d, ended %v:\n%s", code, h.admin.ended, out)
	}
	h = newH()
	h.noTerm = true
	if code, out := h.run(nil, "sessions", "end", "laptop/api"); code != 1 || !strings.Contains(out, daemon.TextRefused) || h.daemon.calls != 0 {
		t.Fatalf("no terminal: exit %d:\n%s", code, out)
	}
	h = newH()
	if code, out := h.run(nil, "sessions", "end", "laptop/other"); code != 1 || !strings.Contains(out, "no live session") || h.term.output() != "" {
		t.Fatalf("an unknown name: exit %d:\n%s", code, out)
	}
	// Two sessions of one name are never told apart by order.
	if code, out := h.run(nil, "sessions", "end", "laptop/web"); code != 1 || !strings.Contains(out, "Give the ID instead.") || len(h.admin.ended) != 0 {
		t.Fatalf("an ambiguous name: exit %d:\n%s", code, out)
	}
	for _, args := range [][]string{{"sessions", "x"}, {"sessions", "end"}, {"sessions", "end", "a", "b"}} {
		if code, _ := h.run(nil, args...); code != 2 {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
}

func TestSessionsAllowAsking(t *testing.T) {
	for _, arg := range []string{"dev/proj", "s1"} {
		h := linkHarness(t)
		code, out := h.run(nil, "sessions", "allow-asking", arg)
		if code != 0 || out != "" || !slices.Equal(h.admin.asking, []string{"s1"}) || h.admin.terminalChecks != 1 ||
			h.term.output() != "Session \"dev/proj\" (s1) may prepare operations for you to confirm again.\n" {
			t.Fatalf("%s: exit %d, allowed %v:\n%s\nterminal:\n%s", arg, code, h.admin.asking, out, h.term.output())
		}
	}
	h := linkHarness(t)
	h.noTerm = true
	if code, out := h.run(nil, "sessions", "allow-asking", "s1"); code != 1 || !strings.Contains(out, errNoTerminal.Error()) || len(h.admin.asking) != 0 {
		t.Fatalf("no terminal: exit %d:\n%s", code, out)
	}
	h = linkHarness(t)
	if code, out := h.run(nil, "sessions", "allow-asking", "dev/other"); code != 1 || !strings.Contains(out, "no live session") || len(h.admin.asking) != 0 {
		t.Fatalf("an unknown name: exit %d:\n%s", code, out)
	}
}
