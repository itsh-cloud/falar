package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/devicekey"
)

// fixtureStatus is a running daemon with warnings and local sessions in
// each wake mode.
func fixtureStatus() daemon.Status {
	return daemon.Status{State: daemon.StateRunning, Version: Version, DeviceID: laptopID, DeviceName: "laptop",
		Account: "4330bb14c2a94e1f8d6b0a7e5c3f2d19", Transport: "ws", Connected: true, ChainSeq: 4, Links: 1,
		Warnings: []daemon.Warning{
			{Kind: "peer", Subject: "desk", Count: 3, FirstAt: testNow.Add(-5 * time.Hour), LastAt: testNow.Add(-2 * time.Hour),
				Detail: "device desk sent an envelope that could not be read"},
			{Kind: "relay", Subject: "relay", Count: 1, FirstAt: time.Date(2026, 12, 18, 9, 12, 0, 0, time.UTC),
				LastAt: time.Date(2026, 12, 18, 9, 12, 0, 0, time.UTC), Detail: "2 invalid session records from the relay were ignored"},
		},
		MoreWarnings: 6,
		Sessions: []daemon.LocalSessionInfo{
			{ID: "08ef09e766867516fb06839466484667", Name: "laptop/api", Harness: "claude-code", Status: "active",
				HookSeen: testNow.Add(-time.Minute), Wake: daemon.WakeInbox, Dir: "/w/api"},
			{ID: "11bf56bd0f1e2d3c4b5a69788796a5b4", Name: "laptop/web", Harness: "codex", Status: "idle",
				HookSeen: testNow.Add(-3 * time.Hour), Wake: daemon.WakeCodexQueue, Dir: "/w/web"},
			{ID: "ac397e40c1d2e3f405162738495a6b7c", Name: "laptop/web", Harness: "claude-code", Status: "idle",
				HookSeen: testNow.Add(-time.Hour), Wake: daemon.WakeBypass, Dir: "/w/clients/web"},
			{ID: "dacf84ce0b6e4f6a8c2d1e9f7a3b5c40", Name: "laptop/tools", Harness: "claude-code", Status: "idle",
				HookSeen: testNow.Add(-10 * time.Second), Wake: daemon.WakePaused},
		},
	}
}

func TestStatusGolden(t *testing.T) {
	h := newHarness(t, nil)
	h.daemon = &fakeDaemon{st: fixtureStatus()}
	run := func(name string) {
		t.Helper()
		code, out, errOut := h.runSplit(nil, "status")
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit %d, %s", name, code, errOut)
		}
		checkGolden(t, name, out)
	}
	run("status")

	h.daemon.st.Stops = daemon.Stops{Fork: true, Self: true, Relay: "the relay serves link 12 with another hash",
		Claims: map[devicekey.ID]string{phoneID: "its advertised head cannot be verified", deskID: "its head is not in the chain"}}
	h.daemon.st.Warnings, h.daemon.st.MoreWarnings, h.daemon.st.Sessions = nil, 0, nil
	run("status-alarms")

	h.daemon.st = daemon.Status{State: daemon.StateNotSetUp, Version: Version}
	run("status-not-set-up")

	h.daemon.st = fixtureStatus()
	h.daemon.st.Version = "v0.0.9"
	h.daemon.st.Sessions = h.daemon.st.Sessions[:2]
	run("status-mismatch")
	h.daemon.st.Version = ""
	if _, out, _ := h.runSplit(nil, "status"); !strings.Contains(out, "\nVersion      dev; an older daemon is running: run falar setup to restart it\n") {
		t.Fatalf("older daemon:\n%s", out)
	}
}

func TestStatusJSON(t *testing.T) {
	h := newHarness(t, nil)
	h.env["CLICOLOR_FORCE"] = "1"
	h.daemon = &fakeDaemon{st: fixtureStatus()}
	h.daemon.st.Stops.Claims = map[devicekey.ID]string{phoneID: "its advertised head cannot be verified"}
	code, out, errOut := h.runSplit(nil, "status", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, %s", code, errOut)
	}
	checkJSON(t, out)
	checkGolden(t, "status.json", out)

	h.daemon.st = daemon.Status{State: daemon.StateNotSetUp, Version: Version}
	_, out, _ = h.runSplit(nil, "status", "--json")
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"chain_seq", "relay", "device", "account_id", "open_links", "unread"} {
		if v, ok := doc[k]; !ok || v != nil {
			t.Errorf("not set up: %s is %v, want null", k, v)
		}
	}
	if doc["state"] != "not_set_up" {
		t.Errorf("state %v", doc["state"])
	}
}

func TestStatusNotWoken(t *testing.T) {
	h := newHarness(t, nil)
	h.daemon = &fakeDaemon{st: daemon.Status{State: daemon.StateRunning, Version: Version, Sessions: []daemon.LocalSessionInfo{
		{ID: "s1", Name: "alpha/api", Harness: "claude-code", Status: "active", HookSeen: testNow, Wake: daemon.WakeInbox, Dir: "/w/api"},
		{ID: "s2", Name: "alpha/web", Harness: "codex", Status: "idle", HookSeen: testNow, Wake: daemon.WakeCodexQueue, Dir: "/w/web"},
		{ID: "s3", Name: "alpha/x", Harness: "claude-code", Status: "idle", HookSeen: testNow, Wake: daemon.WakePaused},
		{ID: "s4", Name: "alpha/y", Harness: "claude-code", Status: "active", Wake: daemon.WakeNone},
		{ID: "s5", Name: "alpha/z", Harness: "codex", Status: "active", Wake: daemon.WakeNone},
		{ID: "s6", Name: "alpha/\x1b[2Jo", Harness: "other", Status: "active", Wake: "later\x07"},
		{ID: "s7", Name: "alpha/m", Harness: "claude-code", Status: "idle", HookSeen: testNow, Wake: daemon.WakeNone},
		{ID: "s8", Name: "alpha/n", Harness: "codex", Status: "idle", HookSeen: testNow, Wake: daemon.WakeNone},
		{ID: "s9", Name: "alpha/o", Harness: "other", Status: "idle", Wake: daemon.WakeNone},
	}}}
	code, out := h.run(nil, "status")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if !strings.Contains(out, "\nSessions     9 on this device: 4 active, 5 idle; 7 are not woken when idle\n") {
		t.Fatalf("no summary:\n%s", out)
	}
	want := "\n" +
		"Not woken when idle\n" +
		"ID  NAME              REASON\n" +
		"s3  alpha/x           paused after 5 wakes in a row, until the user prompts\n" +
		"s4  alpha/y           hooks not seen: run falar setup, then restart the session\n" +
		"s5  alpha/z           hooks not seen: run falar setup, then choose Review hooks in Codex\n" +
		"s6  alpha/\\u{1b}[2Jo  later\\u{7}\n" +
		"s7  alpha/m           falar's MCP server is not connected\n" +
		"s8  alpha/n           Codex has not reported its session ID yet\n" +
		"s9  alpha/o           its harness runs no falar hooks\n" +
		"\n" +
		"Claude Code may hold or refuse a wake under its crossSessionInbound setting.\n"
	if !strings.HasSuffix(out, want) {
		t.Fatalf("output:\n%s\nwant it to end with:\n%s", out, want)
	}
	// The footnote shows only when a Claude Code session wakes by inbox.
	h.daemon.st.Sessions = h.daemon.st.Sessions[1:]
	if _, out := h.run(nil, "status"); strings.Contains(out, "crossSessionInbound") {
		t.Fatalf("footnote without an inbox session:\n%s", out)
	}
}

func TestStatusSelfStopLinks(t *testing.T) {
	h := newHarness(t, nil)
	h.daemon = &fakeDaemon{st: daemon.Status{State: daemon.StateRunning, Version: Version, Stops: daemon.Stops{Self: true}}}
	base := "  - A chain link signed with this device's key is not in its own record, so its key may be in someone else's hands. " +
		"Pair this device again as a new device with falar login --rejoin, which revokes its old ID."
	if code, out := h.run(nil, "status"); code != 0 || !strings.Contains(out, "\nAlarms: messages are paused\n"+base+"\n") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	h.daemon.st.Links = 2
	want := base + " Its link keys sit in the same key store, so also end its links with falar link revoke.\n"
	if code, out := h.run(nil, "status"); code != 0 || !strings.Contains(out, want) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}
