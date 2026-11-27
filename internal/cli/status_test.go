package cli

import (
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
)

func TestStatusSessions(t *testing.T) {
	h := newHarness(t, nil)
	now := time.Now()
	h.daemon = &fakeDaemon{st: daemon.Status{State: daemon.StateRunning, Version: Version, Sessions: []daemon.LocalSessionInfo{
		{ID: "s1", Name: "alpha/api", Harness: "claude-code", Status: "active", HookSeen: now.Add(-2*time.Minute - 5*time.Second), Wake: daemon.WakeInbox},
		{ID: "s2", Name: "alpha/web", Harness: "codex", Status: "idle", HookSeen: now.Add(-3 * time.Hour), Wake: daemon.WakeCodexQueue},
		{ID: "s3", Name: "alpha/x", Harness: "claude-code", Status: "idle", HookSeen: now.Add(-10 * time.Second), Wake: daemon.WakePaused},
		{ID: "s4", Name: "alpha/y", Harness: "claude-code", Status: "active", Wake: daemon.WakeBypass},
		{ID: "s5", Name: "alpha/z", Harness: "codex", Status: "active", Wake: daemon.WakeNone},
		{ID: "s6", Name: "alpha/\x1b[2Jo", Harness: "other", Status: "active", Wake: "later\x07"},
	}}}
	code, out := h.run(nil, "status")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	want := `Sessions on this device:
s1 "alpha/api" claude-code, active, hooks seen 2m ago, wake: inbox notice (Claude Code may hold or refuse it per its crossSessionInbound setting)
s2 "alpha/web" codex, idle, hooks seen 3h ago, wake: codex queue
s3 "alpha/x" claude-code, idle, hooks seen 10s ago, wake: paused after 5 wakes in a row; it resumes when the user next prompts
s4 "alpha/y" claude-code, active, hooks: not seen (run falar setup), wake: off for sessions in bypass mode (wake_bypass_sessions in config.json)
s5 "alpha/z" codex, active, hooks: not seen (run falar setup, then choose Review hooks in Codex), wake: none
s6 "alpha/\\u{1b}[2Jo" other, active, hooks: none, wake: later\u{7}
`
	if !strings.HasSuffix(out, want) || strings.Contains(out, "restart it") {
		t.Fatalf("output:\n%s\nwant it to end with:\n%s", out, want)
	}

	for v, line := range map[string]string{
		"0.9.0": "the running falar daemon is version 0.9.0; restart it by running falar setup again\n",
		"":      "an older falar daemon is running; restart it by running falar setup again\n",
	} {
		h.daemon.st.Version = v
		if code, out := h.run(nil, "status"); code != 0 || !strings.Contains(out, line) {
			t.Fatalf("version %q: exit %d:\n%s", v, code, out)
		}
	}
}

func TestStatusSelfStopLinks(t *testing.T) {
	h := newHarness(t, nil)
	h.daemon = &fakeDaemon{st: daemon.Status{State: daemon.StateRunning, Version: Version, Stops: daemon.Stops{Self: true}}}
	base := "ALARM: a chain link signed with this device's key is not in its own record, so its key may be in someone else's hands; " +
		"pair this device again as a new device with falar login --rejoin, which revokes its old ID"
	if code, out := h.run(nil, "status"); code != 0 || !strings.Contains(out, base+". Messages are paused.\n") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	h.daemon.st.Links = 2
	want := base + "; its link keys sit in the same key store, so also end its links with falar link revoke. Messages are paused.\n"
	if code, out := h.run(nil, "status"); code != 0 || !strings.Contains(out, want) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}
