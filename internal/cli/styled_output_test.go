package cli

import (
	"context"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

var localPort = regexp.MustCompile(`127\.0\.0\.1:\d+`)

// hostile holds a screen clear, an OSC 52 clipboard write ended by BEL, a
// blink SGR, a right-to-left override, a line feed, a carriage return, a
// C1 CSI and an invalid byte.
const hostile = "x\x1b[2J\x1b]52;c;aGk=\x07\x1b[5my\u202e\n\r\u009b\xff"

var splitTail = regexp.MustCompile(`(?m)^\\u\{d\}`)

func TestStyledOutputEscapesHostileText(t *testing.T) {
	want := escape(hostile)
	if !strings.Contains(want, `\u{1b}]52;c;aGk=\u{7}`) || escape(want) != want {
		t.Fatalf("escape %q", want)
	}
	h := newHarness(t, nil)
	h.env["CLICOLOR_FORCE"] = "1"
	at := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	h.admin.devices = []daemon.DeviceInfo{{ID: devicekey.ID{1}, Name: hostile, Kind: hostile, AddedAt: at, KeySince: at, Self: true}}
	h.admin.pairings = []api.PairingSummary{{ID: "p1", JoinerDevice: devicekey.ID{2}, State: api.PairingCommitted, CreatedAt: at}}
	h.admin.approving = daemon.Approving{SAS: hostile, JoinerName: hostile, JoinerID: devicekey.ID{2}}
	h.daemon = &fakeDaemon{
		st: daemon.Status{State: hostile, DeviceName: hostile, Account: hostile, Stops: daemon.Stops{Relay: hostile},
			Warnings: []daemon.Warning{{Detail: hostile, Count: 2, LastAt: at}},
			Sessions: []daemon.LocalSessionInfo{{ID: hostile, Name: hostile, Harness: hostile, Status: hostile, Wake: hostile}}},
		peers: []daemon.Peer{{ID: hostile, Name: hostile, Machine: hostile, Status: hostile, Harness: hostile}},
	}
	h.admin.links = []daemon.LinkInfo{
		{ID: hostile, Label: hostile, State: hostile, Session: hostile, Fingerprint: hostile, Holder: hostile, Ended: hostile},
		{ID: hostile, Label: hostile, State: daemon.LinkActive, Session: hostile},
	}
	h.admin.projects = []daemon.ProjectInfo{
		{ID: hostile, Label: hostile, State: hostile, Ended: hostile, CardFolder: hostile},
		{ID: "p2", Label: hostile, State: daemon.ProjectActive, Folder: hostile, Problem: hostile,
			Machines:    []daemon.ProjectMachine{{Member: hostile, Name: hostile}},
			OwnSessions: []daemon.ProjectOwnSession{{ID: hostile, Name: hostile, Status: hostile, Hidden: true}},
			Sessions:    []daemon.ProjectSession{{ID: hostile, Name: hostile, Status: hostile, Since: at}}},
	}
	h.admin.rotations = []daemon.RotationInfo{{Seq: 3, Time: at}}
	h.admin.activity = daemon.ActivityReport{SentSince: at, Days: []daemon.ActivityDay{{Day: at, SignedTo: 1, Incomplete: true}}}
	h.daemon.st.Sessions = append(h.daemon.st.Sessions, daemon.LocalSessionInfo{ID: hostile, Name: hostile, Harness: hostile, Wake: daemon.WakePaused})
	dev := devicekey.ID{1}.String()
	for _, args := range [][]string{{"devices"}, {"devices", "approve"}, {"sessions"}, {"status"}, {"link", "list"}, {"link", "show", hostile},
		{"project"}, {"project", "show", "p2"}, {"project", "remove", hostile, "--project", "p2"}, {"project", "end", "p2"},
		{"devices", "show", dev}, {"devices", "rotations", dev}, {"devices", "activity", dev}} {
		_, out := h.run(nil, args...)
		out += h.term.output()
		checkNoRawControls(t, strings.Join(args, " "), out)
		if !strings.Contains(out, want) || !strings.Contains(out, "\x1b[") {
			t.Errorf("%s: not styled or not escaped:\n%q", args, out)
		}
		// A value that lost its escape is split at its line feed, which
		// puts the escaped rest, from the carriage return on, at the start
		// of a line.
		if splitTail.MatchString(sgr.ReplaceAllString(out, "")) {
			t.Errorf("%s: a hostile value is split:\n%q", args, out)
		}
	}
	h.daemon.err = errors.New("relay said " + hostile)
	if code, out := h.run(nil, "status"); code != 1 || !strings.HasPrefix(out, "\x1b[31m✗ falar: ") {
		t.Errorf("error: exit %d, %q", code, out)
	} else {
		checkNoRawControls(t, "error", out)
	}

	// The relay's limits text and terms URL, on the controlling terminal.
	term := &fakeTerm{}
	term.answer("y", "n")
	cfg := api.Config{TermsBy: "Example Operator", BetaLimits: hostile, TermsVersion: "beta-1", TermsURL: "https://falar.dev/terms/beta-1" + hostile}
	if _, err := (&CLI{}).askTerms(context.Background(), styledTerm{terminal: term, st: styles{on: true}}, cfg, limitsDeclined); err != nil {
		t.Fatal(err)
	}
	checkNoRawControls(t, "terms", term.output())
	if first, _, _ := strings.Cut(hostile, "\n"); !strings.Contains(term.output(), escape(first)+"\n") {
		t.Errorf("limits text not escaped:\n%q", term.output())
	}
}

func TestStyledTableAligned(t *testing.T) {
	at := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	fill := func(h *harness) {
		h.admin.devices = []daemon.DeviceInfo{
			{ID: devicekey.ID{1}, Name: "laptop", Kind: "device", Self: true, AddedAt: at, KeySince: at, Rotations: 2},
			{ID: devicekey.ID{2}, Name: "desk", Kind: "device", AddedAt: at, KeySince: at, Rotations: 1,
				SeenAt: at.Add(time.Hour), Seq: 7, MissingRevokes: []uint64{9}},
			{ID: devicekey.ID{3}, Name: "phone", Kind: "device", AddedAt: at, KeySince: at},
		}
		h.daemon = &fakeDaemon{
			peers: []daemon.Peer{
				{ID: "s1", Name: "a", Machine: "m", Status: api.StatusActive, Harness: "codex", Self: true},
				{ID: "s2", Name: "b", Machine: "m", Status: api.StatusIdle, Harness: "claude-code"},
			},
			st: fixtureStatus(),
		}
		h.daemon.st.Warnings = append(h.daemon.st.Warnings, daemon.Warning{Detail: "日本語 warning", Count: 2, LastAt: at})
		h.daemon.st.Stops = daemon.Stops{Fork: true}
		h.admin.links = []daemon.LinkInfo{
			{ID: "l1", Label: "x", State: daemon.LinkActive, Session: "a", Fingerprint: "f"},
			{ID: "l2", Label: "y", State: daemon.LinkInvited, Session: "b", ExpiresAt: at},
		}
		h.admin.projects = fixtureProjects()
		h.admin.pairings = fixturePairings()
		h.admin.rotations = []daemon.RotationInfo{{Seq: 3, Time: at}, {Seq: 12, Time: at, NotAccepted: true}}
		h.admin.activity = daemon.ActivityReport{SentSince: at, Days: []daemon.ActivityDay{{Day: at, SignedTo: 1, Incomplete: true}}}
	}
	dev := devicekey.ID{1}.String()
	for _, args := range [][]string{{"devices"}, {"sessions"}, {"link", "list"}, {"link", "show", "x"}, {"status"}, {"project", "list", "--all"}, {"project", "show", "mara"},
		{"devices", "show", "desk"}, {"devices", "rotations", dev}, {"devices", "activity", "desk"}} {
		p, s, _, _ := styledRun(t, func() *harness { return newHarness(t, nil) }, fill, "", args...)
		if !strings.Contains(s, "\x1b[") {
			t.Fatalf("%s is not styled:\n%s", args, s)
		}
		pl, sl := strings.Split(p, "\n"), strings.Split(unstyled(s), "\n")
		if len(pl) != len(sl) {
			t.Fatalf("%s: %d lines, plain %d", args, len(sl), len(pl))
		}
		for i := range pl {
			if sl[i] != pl[i] {
				t.Errorf("%s line %d:\n%q\nplain:\n%q", args, i, sl[i], pl[i])
			}
		}
	}
}

// styledRun runs args on a plain and on a forced-styled harness that
// newH makes, and returns both outputs and both terminals' outputs.
func styledRun(t *testing.T, newH func() *harness, prepare func(*harness), stdin string, args ...string) (plain, styled, termPlain, termStyled string) {
	t.Helper()
	run := func(force bool) (string, string) {
		h := newH()
		if force {
			h.env["CLICOLOR_FORCE"] = "1"
		}
		if prepare != nil {
			prepare(h)
		}
		code, out := h.run(strings.NewReader(stdin), args...)
		if code != 0 {
			t.Fatalf("styled %v: exit %d:\n%s\nterminal:\n%s", force, code, out, h.term.output())
		}
		return out, h.term.output()
	}
	plain, termPlain = run(false)
	styled, termStyled = run(true)
	if strings.Contains(plain+termPlain, "\x1b") {
		t.Fatalf("plain output holds escape codes:\n%q\n%q", plain, termPlain)
	}
	return plain, styled, termPlain, termStyled
}

func checkHas(t *testing.T, what, out string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(out, p) {
			t.Errorf("%s lacks %q:\n%q", what, p, out)
		}
	}
}

func TestStyledDevices(t *testing.T) {
	at := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	plain, styled, _, _ := styledRun(t, func() *harness { return newHarness(t, nil) }, func(h *harness) {
		h.admin.devices = []daemon.DeviceInfo{
			{ID: devicekey.ID{1}, Name: "laptop", Kind: "device", Self: true, AddedAt: at, KeySince: at, Rotations: 2},
			{ID: devicekey.ID{2}, Name: "desk", Kind: "device", AddedAt: at, KeySince: at, MissingRevokes: []uint64{9}},
		}
		for i := range 2 {
			h.admin.pairings = append(h.admin.pairings, api.PairingSummary{ID: "p", JoinerDevice: devicekey.ID{byte(i + 5)},
				State: api.PairingCommitted, CreatedAt: at})
		}
	}, "", "devices")
	if got := unstyled(styled); got != plain {
		t.Fatalf("styled output reads:\n%s\nplain:\n%s", got, plain)
	}
	checkHas(t, "devices", styled,
		"\x1b[1mID\x1b[m",
		"\x1b[1m"+shortID(devicekey.ID{1}.String())+"\x1b[m",
		"\x1b[33mnever\x1b[m",
		"\x1b[31mmissed a removal\x1b[m",
		"\x1b[31m\"desk\" has not shown a device removal",
		"\x1b[1mWaiting for approval\x1b[m",
		"\x1b[33m! Several devices are waiting.")
}

func TestStyledSetup(t *testing.T) {
	var dirs []string
	newH := func() *harness {
		h := newSetupHarness(t)
		dirs = append(dirs, filepath.Dir(h.dirs.Data), h.env["HOME"])
		return h
	}
	plain, styled, _, _ := styledRun(t, newH, nil, "", "setup")
	// Both runs' temporary directories differ.
	plain = strings.NewReplacer(dirs[0], dirs[2], dirs[1], dirs[3]).Replace(plain)
	if got := unstyled(styled); got != plain {
		t.Fatalf("styled output reads:\n%s\nplain:\n%s", got, plain)
	}
	hook := "\n  '/opt/falar/bin/falar' hook "
	if xdgDirs {
		hook = "\n  /usr/bin/env "
	}
	checkHas(t, "setup", styled,
		"\x1b[32m✓ Claude Code: installed the falar plugin.\x1b[m",
		"\x1b[33m! Restart running Claude Code sessions",
		"\x1b[33m! Codex support is experimental.",
		hook,
		"\x1b[1mFor other MCP clients, add this server to their configuration:\x1b[m\n\x1b[2m{\x1b[m")
}

func TestStyledLoginGitHubTerms(t *testing.T) {
	newH := func() *harness {
		r, _ := termsRelay(t)
		h := newHarness(t, r)
		h.term.answer("y", "y")
		return h
	}
	plain, styled, termPlain, termStyled := styledRun(t, newH, nil, "\n", "login", "--name", "laptop")
	ports := func(s string) string { return localPort.ReplaceAllString(s, "127.0.0.1:PORT") }
	if got := unstyled(styled); ports(got) != ports(plain) {
		t.Fatalf("styled output reads:\n%s\nplain:\n%s", got, plain)
	}
	if len(boxed.FindAllString(sgr.ReplaceAllString(termStyled, ""), -1)) != 1 {
		t.Fatalf("no recovery string box:\n%s", termStyled)
	}
	recovery := func(s string) string { return recoveryLine.ReplaceAllString(s, "Recovery string: RECOVERY") }
	if got := unstyled(termStyled); recovery(ports(got)) != recovery(ports(termPlain)) {
		t.Fatalf("styled terminal reads:\n%s\nplain:\n%s", got, termPlain)
	}
	checkHas(t, "login", styled,
		"enter the code \x1b[1mWDJB-MJHT\x1b[m",
		"open \x1b[4;4mh\x1b[m",
		"\x1b[m\n\x1b[2mWaiting for you to enter the code on GitHub.\x1b[m\n\x1b[32m✓ Logged in with GitHub.\x1b[m\n",
		"\x1b[32m✓ You agreed to the terms, version beta-1: ",
		"\x1b[32m✓ This device is set up as \"laptop\".\x1b[m")
	checkHas(t, "terminal", termStyled,
		"\x1b[36m?\x1b[m \x1b[1mDo you accept these limits?\x1b[m [y/N] ",
		"version \x1b[1mbeta-1\x1b[m:",
		"\x1b[36m?\x1b[m \x1b[1mDo you agree to the terms?\x1b[m [y/N/t] ",
		"\x1b[33m! Write down the account's recovery string",
		"\x1b[1mRecovery string:\x1b[m\n╭",
		"\x1b[36m?\x1b[m \x1b[1mPress Enter once it is written down. \x1b[m")
}
