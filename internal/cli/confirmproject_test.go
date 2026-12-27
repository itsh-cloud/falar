package cli

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
)

// projectOpHarness has one operation of kind waiting under P-K7Q2.
func projectOpHarness(t *testing.T, kind string) *harness {
	t.Helper()
	h := projectHarness(t)
	v := daemon.OpView{ID: opID, Code: "P-K7Q2", Kind: kind, SessionName: "dev/proj", SessionDir: "/w/clients/proj", Harness: "claude-code",
		PreparedAt: testNow, ExpiresAt: testNow.Add(10 * time.Minute), Digest: "d1"}
	switch kind {
	case daemon.OpProjectInvite, daemon.OpProjectRedeem:
		v.Chosen = []daemon.OpFact{{Label: "Label your agent proposed", Value: "to beta"}}
		v.Proposed.Label = "to beta"
	case daemon.OpProjectAdd:
		v.Proposed.Project, v.Proposed.Label = shopID, "shop-api"
		v.Facts = []daemon.OpFact{{Label: daemon.FactProjectID, Value: shopID}}
	case daemon.OpProjectAccept:
		v.Proposed.Project = "hooli"
		v.Facts = []daemon.OpFact{{Label: daemon.FactProjectID, Value: hooliID}}
	default:
		v.Proposed = daemon.OpParams{Project: "mara", Files: new(true), Wake: new(true)}
		v.Facts = []daemon.OpFact{{Label: daemon.FactProjectID, Value: maraID}}
	}
	switch kind {
	case daemon.OpProjectInvite, daemon.OpProjectRedeem, daemon.OpProjectAdd:
		v.Folders, v.Proposed.Folder = shopFolders, daemon.ProjectOneFolder
	case daemon.OpProjectScope:
		v.Facts = append(v.Facts, []daemon.OpFact{{Label: daemon.FactFilesNow, Value: "no"}, {Label: daemon.FactWakeNow, Value: "on"}}...)
	}
	h.admin.ops = []daemon.OpView{v}
	return h
}

// checkProjectOp confirms an operation of kind with answers and a yes, and
// again with a no. shown is the terminal after the head up to the last
// question, and done what follows the yes.
func checkProjectOp(t *testing.T, kind, head string, answers []string, shown string, r daemon.OpConfirm, res daemon.OpResult, done string) {
	t.Helper()
	r.Digest = "d1"
	h := projectOpHarness(t, kind)
	h.admin.opResult = res
	h.term.answer(append(slices.Clone(answers), "y")...)
	code, out := h.run(nil, "confirm", "p-k7q2")
	if want := head + shown + done; code != 0 || out != "" || h.term.output() != want {
		t.Fatalf("exit %d:\n%s\nterminal:\n%s\nwant\n%s", code, out, h.term.output(), want)
	}
	if !reflect.DeepEqual(h.admin.confirms, []opAnswer{{opID, r}}) || len(h.admin.declines)+len(h.admin.projectReqs) != 0 {
		t.Fatalf("confirms %+v, want %+v, declines %v, requests %+v", h.admin.confirms, r, h.admin.declines, h.admin.projectReqs)
	}
	h = projectOpHarness(t, kind)
	h.term.answer(answers...)
	code, out = h.run(nil, "confirm", "P-K7Q2")
	if code != 1 || out != "falar: nothing was changed\n" || h.term.output() != head+shown {
		t.Fatalf("no: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	if len(h.admin.confirms) != 0 || !slices.Equal(h.admin.declines, []string{opID}) {
		t.Fatalf("no: confirms %+v, declines %v", h.admin.confirms, h.admin.declines)
	}
}

const (
	proposedFolder = "Which folder is the project?\n" +
		"  1  /w/shop-api, the whole repository with all its worktrees\n" +
		"  2  /w/shop-api/web, only this folder (proposed by your agent)\n" +
		"Type its number (Enter changes nothing): "
	projectLabelP = "Label for this project, shown to your agents (Enter for the proposed label): "
)

func maraResult() daemon.OpResult {
	return daemon.OpResult{Project: &daemon.ProjectInfo{ID: maraID, Label: "mara", State: daemon.ProjectActive, Wake: true}}
}

func TestConfirmProjectInvite(t *testing.T) {
	checkProjectOp(t, daemon.OpProjectInvite, opHead("Create a project invite", labelLine), []string{"1", ""},
		proposedFolder+projectLabelP+theySeeLine+"They need falar 1.1.0 or later. An older one says that the invite is mistyped.\n"+
			"Create a one-time invite to this project? [y/N] ",
		daemon.OpConfirm{Label: "to beta", Folder: &shopFolders[0]},
		daemon.OpResult{ProjectInvite: &daemon.ProjectInvite{Invite: "FALAR-PROJECT-INVITE", ExpiresAt: linkExpires}},
		"Invite for project \"to beta\", valid until 2026-12-04 10:00. Send it to the other person; it works once:\n\nFALAR-PROJECT-INVITE\n\n"+
			"They run falar project redeem in their folder of the project. Then run falar project accept 'to beta'.\n")
}

func TestConfirmProjectRedeem(t *testing.T) {
	res := maraResult()
	res.Project.State, res.Project.Fingerprint = daemon.ProjectRedeemed, linkFP
	checkProjectOp(t, daemon.OpProjectRedeem, opHead("Redeem a project invite", labelLine), []string{"2", "FALAR-PROJECT-INVITE", "mine", "", "y"},
		proposedFolder+pasteWarning+"\nPaste the invite: "+projectLabelP+askProjectFiles+askProjectWake+theySeeLine+
			"Link this folder with the project the invite is for? [y/N] ",
		daemon.OpConfirm{Invite: "FALAR-PROJECT-INVITE", Label: "mine", Wake: true, Folder: &shopFolders[1]}, res,
		"Project \"mara\" (3f9a6c12) is redeemed; files in no, wake on.\nThe project link is active once the other person accepts it.\n"+readOut)
}

func TestConfirmProjectAccept(t *testing.T) {
	checkProjectOp(t, daemon.OpProjectAccept, opHead("Accept a project link", "Project ID: "+hooliID+"\n"), []string{linkFP, "y", ""},
		"Ask the person you sent the invite to for the fingerprint their terminal showed when they redeemed it, "+
			"over a second channel such as a call, not the one the invite went through. If they have none, "+
			"or were told the invite was already used, do not accept: someone else redeemed it.\n"+
			"Type the fingerprint they read out: "+askProjectFiles+askProjectWake+"Accept the project link? [y/N] ",
		daemon.OpConfirm{Fingerprint: linkFP, Files: true}, maraResult(), projectState)
}

func TestConfirmProjectAdd(t *testing.T) {
	checkProjectOp(t, daemon.OpProjectAdd, opHead("Add this machine to a project", "Project ID: "+shopID+"\n"), []string{"2", "", "", "y"},
		proposedFolder+"The folder of project \"shop-api\" is named \"shop-api\" on your other machine, and \"web\" here.\n"+
			"Label for this project on this machine, shown to your agents (Enter for \"shop-api\"): "+
			askProjectFiles+askProjectWake+theySeeLine+"Add this machine to project \"shop-api\"? [y/N] ",
		daemon.OpConfirm{Wake: true, Folder: &shopFolders[1]}, daemon.OpResult{Project: &daemon.ProjectInfo{ID: shopID, State: daemon.ProjectJoining}},
		"This machine joins by itself in a moment, through \"desk\".\nfalar project shows when it is in.\n")
}

func TestConfirmProjectScope(t *testing.T) {
	checkProjectOp(t, daemon.OpProjectScope, opHead("Change what a project may do on this machine", "Project ID: "+maraID+"\n", "Files in now: no\n", "Wake now: on\n"), nil,
		"Files from the other person: off, will be on\nMessages wake sessions here: on, stays on\nChange project \"mara\" on this machine? [y/N] ",
		daemon.OpConfirm{Files: true, Wake: true}, maraResult(), projectState)
}

func TestConfirmProjectEnd(t *testing.T) {
	checkProjectOp(t, daemon.OpProjectEnd, opHead("End a project link", "Project ID: "+maraID+"\n"), nil,
		"This project has 2 unread messages on this machine; ending it deletes them.\nEnd project link \"mara\" for both of you, on all machines? [y/N] ",
		daemon.OpConfirm{}, maraResult(), "Project link \"mara\" (3f9a6c12) ended.\n")
}

func TestConfirmProjectErrors(t *testing.T) {
	h := projectOpHarness(t, daemon.OpProjectInvite)
	h.admin.ops[0].Folders = nil
	h.term.answer("1", "", "y")
	if code, out := h.run(nil, "confirm", "P-K7Q2"); code != 1 || h.term.lines != 0 || !strings.Contains(out, "named no folder") || len(h.admin.confirms)+len(h.admin.declines) != 0 {
		t.Errorf("no folder: exit %d:\n%s", code, out)
	}
	h = projectOpHarness(t, daemon.OpProjectScope)
	h.admin.ops[0].Facts = h.admin.ops[0].Facts[:1] // the ID
	h.term.answer("y")
	if code, out := h.run(nil, "confirm", "P-K7Q2"); code != 1 || h.term.lines != 0 || !strings.Contains(out, "did not say what the change does") || len(h.admin.confirms) != 0 {
		t.Errorf("no facts: exit %d:\n%s", code, out)
	}
	h = projectOpHarness(t, daemon.OpProjectEnd)
	h.admin.projects = nil
	h.term.answer("y")
	if code, out := h.run(nil, "confirm", "P-K7Q2"); code != 1 || h.term.lines != 0 || !strings.Contains(out, "no project matches") || len(h.admin.confirms) != 0 {
		t.Errorf("a project that is gone: exit %d:\n%s", code, out)
	}
	h = projectOpHarness(t, daemon.OpProjectEnd)
	h.term.answer("y")
	if code, out := h.run(nil, "confirm", "P-K7Q2"); code != 1 || !strings.Contains(out, "did not say what became of the operation; falar project shows the projects") {
		t.Errorf("no outcome: exit %d:\n%s", code, out)
	}
}

// TestConfirmProjectUsesTheID: the label of the proposal may have moved to
// another project since.
func TestConfirmProjectUsesTheID(t *testing.T) {
	h := projectOpHarness(t, daemon.OpProjectEnd)
	h.admin.ops[0].Proposed.Project = "globex"
	if h.run(nil, "confirm", "P-K7Q2"); !strings.Contains(h.term.output(), "End project link \"mara\"") {
		t.Errorf("terminal:\n%s", h.term.output())
	}
	h = projectOpHarness(t, daemon.OpProjectEnd)
	h.admin.ops[0].Facts = nil
	h.term.answer("y")
	if code, out := h.run(nil, "confirm", "P-K7Q2"); code != 1 || h.term.lines != 0 || !strings.Contains(out, "did not say which project this is about") {
		t.Errorf("no ID: exit %d:\n%s", code, out)
	}
}

func TestConfirmStopWaiting(t *testing.T) {
	h := projectOpHarness(t, daemon.OpProjectEnd)
	h.admin.projects[0].State = daemon.ProjectJoining
	h.admin.projects[0].Unread = 0
	h.admin.ops[0].Facts = append(h.admin.ops[0].Facts, daemon.OpFact{Label: daemon.FactJoining, Value: "waits"})
	h.admin.opResult = daemon.OpResult{Project: &daemon.ProjectInfo{ID: maraID, Label: "mara", State: daemon.ProjectEnded}}
	h.term.answer("y")
	code, out := h.run(nil, "confirm", "P-K7Q2")
	want := opHead("Stop waiting to join a project", "Project ID: "+maraID+"\n", "This machine: waits\n") + stopWaiting
	if code != 0 || out != "" || h.term.output() != want {
		t.Errorf("exit %d:\n%s\nterminal:\n%s\nwant\n%s", code, out, h.term.output(), want)
	}
}

func TestConfirmAddWithATakenLabel(t *testing.T) {
	h := projectOpHarness(t, daemon.OpProjectAdd)
	h.admin.ops[0].Proposed.Label = "" // as the daemon does then
	h.term.answer("1", "", "", "", "y")
	if code, out := h.run(nil, "confirm", "P-K7Q2"); code != 1 || !strings.Contains(out, "needs a label on this machine") ||
		len(h.admin.confirms)+len(h.admin.declines) != 0 || strings.Contains(h.term.output(), "(Enter for") {
		t.Errorf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
}
