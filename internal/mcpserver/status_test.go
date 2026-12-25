package mcpserver

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/protocol/devicekey"
)

var (
	selfID = devicekey.ID{1}
	betaID = devicekey.ID{2}
	goneID = devicekey.ID{3}
	lastAt = time.Date(2026, 11, 21, 12, 0, 5, 0, time.UTC)
	names  = deviceNames{selfID: "alpha", betaID: "beta"}
	beta   = `evice "beta" (` + betaID.String()[:8] + `)`
)

func TestStopTextsNameRejoin(t *testing.T) {
	texts := alarms(daemon.Status{Links: 1, Stops: daemon.Stops{Genesis: true, Fork: true, Self: true}}, names)
	if len(texts) != 3 || !strings.Contains(texts[2], "end its links") {
		t.Fatalf("alarms %q", texts)
	}
	for _, s := range texts {
		if strings.Contains(s, "falar ") || !strings.Contains(s, "Ask the user") {
			t.Fatalf("alarm %q names a command or does not ask the user", s)
		}
	}
}

// TestPausedMachine: every tool answers at once with what the user can do.
func TestPausedMachine(t *testing.T) {
	const want = "This machine is paused, because the account has more machines than its plan allows: no messages can be sent or received on it. " +
		"Messages sent to it wait on the relay for up to 7 days. Ask your user to run falar plan in a terminal, which shows the paused machines and what to do."
	st := daemon.Status{State: daemon.StatePaused}
	refused := &daemonclient.Error{Status: 409, Text: daemon.StatePaused}
	f := &fakeDaemon{status: &st, sendErr: refused, peersErr: refused, readErr: refused, prepareErr: refused}
	cs := connect(t, f)
	for name, args := range map[string]map[string]any{
		"falar_send":      {"to": "x", "text": "y"},
		"falar_send_file": {"to": "x", "paths": []string{"/srv/a.txt"}},
		"falar_sessions":  nil,
		"falar_read":      nil,
		"falar_wait":      nil,
		toolLinkChange:    {"action": "invite", "label": "x"},
		toolDeviceChange:  {"action": "approve"},
	} {
		if res := callTool(t, cs, name, args, nil); !res.IsError || toolText(res) != want {
			t.Errorf("%s: %q", name, toolText(res))
		}
	}
	for name, args := range map[string]map[string]any{"falar_links": nil, "falar_sent": nil, "falar_rename": {"name": "x"}} {
		var out struct {
			Notice string `json:"notice"`
		}
		if callTool(t, cs, name, args, &out); out.Notice != want {
			t.Errorf("%s: notice %q", name, out.Notice)
		}
	}
	var out statusOut
	if callTool(t, cs, "falar_status", nil, &out); out.State != "paused" || out.Detail != want {
		t.Errorf("status %q, %q", out.State, out.Detail)
	}
	// What is on this machine already is still handed out.
	f.readErr, f.inbox = nil, []daemon.InMessage{{ID: "m1", Text: "earlier"}}
	var read readOut
	if callTool(t, cs, "falar_read", nil, &read); len(read.Messages) != 1 {
		t.Errorf("read %+v", read)
	}
}

func TestStatusState(t *testing.T) {
	for _, c := range []struct {
		st            daemon.Status
		state, detail string
	}{
		{daemon.Status{State: daemon.StateRunning, Connected: true}, "running", "connected to the relay."},
		{daemon.Status{State: daemon.StateRunning}, "running", "not connected to the relay."},
		{daemon.Status{State: daemon.StateNotSetUp}, "not_set_up", "Ask the user to run falar login in a terminal."},
		{daemon.Status{State: daemon.StateTokenRevoked}, "token_refused", "Ask the user to run falar login in a terminal."},
		{daemon.Status{State: "resting"}, "unknown", "The falar daemon reports: Resting."},
	} {
		var out statusOut
		callTool(t, connect(t, &fakeDaemon{status: &c.st}), "falar_status", nil, &out)
		if out.State != c.state || !strings.Contains(out.Detail, c.detail) || strings.Contains(out.Detail, "paused") {
			t.Errorf("%q: state %q, detail %q", c.st.State, out.State, out.Detail)
		}
	}
}

func TestStatusTellsOfAnUpdate(t *testing.T) {
	for latest, want := range map[string]string{
		"":       "",
		"v0.4.0": "falar v0.4.0 is available, this machine runs v0.3.0. Tell your user. Run falar upgrade only when they ask you to.",
	} {
		var out statusOut
		callTool(t, connect(t, &fakeDaemon{status: &daemon.Status{State: daemon.StateRunning, Version: "v0.3.0", LatestVersion: latest}}), "falar_status", nil, &out)
		if out.Update != want {
			t.Errorf("latest %q: update %q", latest, out.Update)
		}
	}
}

func TestStatusAlarms(t *testing.T) {
	claims := map[devicekey.ID]string{goneID: "advertised a chain head the relay does not serve", betaID: "advertised a chain head that conflicts with the verified chain"}
	st := daemon.Status{State: daemon.StateRunning, Connected: true, DeviceID: selfID, DeviceName: "alpha",
		Stops: daemon.Stops{Fork: true, Relay: "the relay serves no link at the pinned position", Claims: claims}}
	f := &fakeDaemon{status: &st}
	cs := connect(t, f)
	var first statusOut
	res := callTool(t, cs, "falar_status", nil, &first)
	if n := strings.Count(toolText(res), "Messages are paused."); n != 1 || !strings.Contains(first.Detail, "Messages are paused.") {
		t.Fatalf("the pause is told %d times: %s", n, toolText(res))
	}
	if len(first.Alarms) != 4 {
		t.Fatalf("alarms %q", first.Alarms)
	}
	noJargon(t, first.Alarms)
	if !strings.HasPrefix(first.Alarms[2], "D"+beta) || !strings.HasPrefix(first.Alarms[3], "Device "+goneID.String()[:8]+" ") {
		t.Fatalf("claims %q", first.Alarms[2:])
	}
	for range 20 {
		var again statusOut
		callTool(t, cs, "falar_status", nil, &again)
		if !slices.Equal(again.Alarms, first.Alarms) {
			t.Fatalf("the order changed: %q, then %q", first.Alarms, again.Alarms)
		}
	}
	// Without the session list the devices keep their short IDs.
	f.peersErr = errors.New("no relay")
	var bare statusOut
	callTool(t, cs, "falar_status", nil, &bare)
	if len(bare.Alarms) != 4 || !strings.HasPrefix(bare.Alarms[2], "Device "+betaID.String()[:8]+" ") {
		t.Fatalf("alarms %q", bare.Alarms)
	}
}

var jargon = regexp.MustCompile(`\bseq\b|chain|envelope|\d{4}-\d\d-\d\dT|\b[a-z2-7]{26}\b|\b1 \w+s\b`)

func noJargon(t *testing.T, texts []string) {
	t.Helper()
	for _, s := range texts {
		if m := jargon.FindString(s); m != "" {
			t.Errorf("%q in %q", m, s)
		}
	}
}

func TestWarningTexts(t *testing.T) {
	b, me := betaID.String(), selfID.String()
	for _, c := range []struct{ kind, subject, detail, want string }{
		{"counter_gap", b, "1 message from device " + b + " may be missing", "1 message from d" + beta + " may be missing."},
		{"link_gap", "l1", `link "acme": 1 messages from the other side may be missing`, `Link "acme": 1 message from the other side may be missing.`},
		{"send_refused", b, "a queued message to device " + b + " was refused: the queue is full", "A queued message to d" + beta + " was refused: the queue is full."},
		{"other", "x", "since 2026-11-20T10:00:00+02:00 on " + b, "Since 2026-11-20 09:00 +01:00 on " + b[:8] + "."},
		{"enroll_link", b, "enroll link at seq 7 signed by " + b, "D" + beta + " added an enrollment key"},
		{"silent_peer", b, "device " + b + " has sent nothing that shows its own change at chain position 4", "D" + beta + " changed the device list"},
		{"isolated", me, "no other device has confirmed this device's change at chain position 9", "This device may be cut off"},
		{"held_link", "9", "the link at seq 9 has been held back", "A change to the device list is dated in the future"},
		{"refused_link_accepted", "9", "the relay refused this device's link at seq 9 and then accepted it", "The relay refused a change"},
		{"key_squatted", goneID.String(), "device x signed a link", "Device " + goneID.String()[:8] + " holds or used"},
		{"rejoin_kept", b, "its old state was kept in /data/old; delete it once nothing in it is needed", "Files from before"},
	} {
		got := warningText(daemon.Warning{Kind: c.kind, Subject: c.subject, Detail: c.detail}, names)
		if !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %q, want %q", c.kind, got, c.want)
		}
		noJargon(t, []string{got})
	}
	for kind := range warningTexts {
		got := warningText(daemon.Warning{Kind: kind, Subject: b, Detail: "raw"}, names)
		if strings.Contains(got, "%") || strings.HasPrefix(got, "Raw") || !strings.HasSuffix(got, ".") {
			t.Errorf("%s: %q", kind, got)
		}
		noJargon(t, []string{got})
	}
}

func TestWarningsOrderAndCounts(t *testing.T) {
	st := daemon.Status{MoreWarnings: 1, Warnings: []daemon.Warning{
		{Kind: "a", Detail: "oldest", Count: 1, LastAt: lastAt.Add(-time.Hour)},
		{Kind: "c", Detail: "second", Count: 3, LastAt: lastAt},
		{Kind: "b", Detail: "first", Count: 1, LastAt: lastAt},
	}}
	want := []string{"First. (once, 2026-11-21 13:00 +01:00)", "Second. (3 times, last 2026-11-21 13:00 +01:00)", "Oldest. (once, 2026-11-21 12:00 +01:00)",
		"1 more warning is not shown."}
	if got := warnings(st, names); !slices.Equal(got, want) {
		t.Fatalf("warnings %q, want %q", got, want)
	}
}
