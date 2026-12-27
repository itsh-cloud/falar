package cli

import (
	"net/http"
	"strings"
	"testing"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
)

// terminalCommands are the commands only the user may confirm, each with a
// harness it would work in.
func terminalCommands(t *testing.T) map[string]*harness {
	withdrawing := withdrawHarness(t, "ada@example.org")
	ending := newHarness(t, nil)
	ending.daemon = &fakeDaemon{st: fixtureStatus()}
	return map[string]*harness{
		"sessions end laptop/api":              ending,
		"link invite s1":                       linkHarness(t),
		"link redeem s1":                       linkHarness(t),
		"link accept acme":                     linkHarness(t),
		"link scope acme --wake on":            linkHarness(t),
		"link revoke acme":                     linkHarness(t),
		"sessions allow-asking dev/proj":       linkHarness(t),
		"confirm L-K7Q2":                       opHarness(t, daemon.OpLinkInvite),
		"confirm":                              opHarness(t, daemon.OpLinkInvite),
		"confirm P-K7Q2":                       projectOpHarness(t, daemon.OpProjectInvite),
		"project invite":                       projectHarness(t),
		"project redeem":                       projectHarness(t),
		"project accept mara":                  projectHarness(t),
		"project add shop-api":                 projectHarness(t),
		"project scope mara --wake on":         projectHarness(t),
		"project remove desk":                  projectHarness(t),
		"project hide dev/proj":                projectHarness(t),
		"project unhide dev/proj":              projectHarness(t),
		"project keep mara":                    projectHarness(t),
		"project end mara":                     projectHarness(t),
		"withdraw":                             withdrawing,
		"devices approve " + waitingA.String(): devicesHarness(t),
		"devices revoke desk":                  devicesHarness(t),
		"devices keep desk":                    keepHarness(t, overPlan()),
		"devices keep --reset":                 keepHarness(t, overPlan()),
		"plan upgrade":                         planHarness(t, freePlan()),
		"plan manage":                          planHarness(t, proPlan()),
	}
}

// untouched fails unless the refused command asked and changed nothing.
func untouched(t *testing.T, cmd string, h *harness) {
	t.Helper()
	a := h.admin
	if len(a.linkReqs)+len(a.withdrawals)+len(a.approved)+len(a.confirmed)+len(a.revoked)+len(a.ended)+a.accountReads+
		a.opReads+a.plans+len(a.checkouts)+a.portals+len(a.choices)+len(a.confirms)+len(a.declines)+len(a.asking)+len(a.projectReqs)+a.projectReads != 0 {
		t.Errorf("%s: requests reached the daemon: %+v", cmd, a)
	}
	if h.term.lines+h.term.secrets != 0 || h.term.output() != "" {
		t.Errorf("%s: the terminal was used:\n%s", cmd, h.term.output())
	}
}

func TestTerminalCommandsRefused(t *testing.T) {
	for cmd, h := range terminalCommands(t) {
		h.admin.terminalErr = &daemonclient.Error{Status: http.StatusForbidden, Text: daemon.TextRefused}
		h.term.answer("y", "y", "y", "y", "y")
		code, out := h.run(strings.NewReader("y\ny\n"), strings.Fields(cmd)...)
		if code != 1 || out != "falar: "+daemon.TextRefused+"\n" {
			t.Errorf("%s: exit %d:\n%s", cmd, code, out)
		}
		if h.admin.terminalChecks != 1 {
			t.Errorf("%s: %d terminal checks", cmd, h.admin.terminalChecks)
		}
		untouched(t, cmd, h)
	}
}

// TestProjectCommandsAreRefused: a new falar project command is listed
// above, or it only reads.
func TestProjectCommandsAreRefused(t *testing.T) {
	listed := terminalCommands(t)
	for _, cmd := range commands {
		if !strings.HasPrefix(cmd.path, "project ") || cmd.path == "project list" || cmd.path == "project show" {
			continue
		}
		found := false
		for line := range listed {
			found = found || line == cmd.path || strings.HasPrefix(line, cmd.path+" ")
		}
		if !found {
			t.Errorf("falar %s is not in terminalCommands", cmd.path)
		}
	}
}

func TestOldDaemonRefuses(t *testing.T) {
	for cmd, h := range terminalCommands(t) {
		h.admin.terminalErr = daemonclient.ErrOldDaemon
		h.term.answer("y", "y", "y", "y", "y")
		code, _ := h.run(nil, strings.Fields(cmd)...)
		if code != 1 || len(h.admin.projectReqs)+h.admin.projectReads+len(h.admin.linkReqs)+len(h.admin.withdrawals)+len(h.admin.approved)+len(h.admin.revoked)+len(h.admin.ended)+h.admin.opReads+len(h.admin.asking) != 0 || h.term.lines != 0 {
			t.Errorf("%s: exit %d, %d questions, %+v", cmd, code, h.term.lines, h.admin)
		}
	}
	h := linkHarness(t)
	h.admin.terminalErr = daemonclient.ErrOldDaemon
	if _, out := h.run(nil, "link", "invite", "s1"); !strings.Contains(out, "older than this command; restart it by running falar setup again") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestDaemonSpawnDetaches(t *testing.T) {
	h := newHarness(t, nil)
	if code, out := h.run(nil, "daemon", "--spawn"); code != 0 || out != "" || h.spawns != 1 {
		t.Fatalf("exit %d, %d spawns:\n%s", code, h.spawns, out)
	}
	if code, _ := h.run(nil, "daemon", "x"); code != 2 || h.spawns != 1 {
		t.Fatalf("falar daemon x: exit %d, %d spawns", code, h.spawns)
	}
}
