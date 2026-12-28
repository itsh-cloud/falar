package cli

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/protocol/project"
	"falar.dev/falar/protocol/xlink"
)

// fakeProjects is the part of fakeAdmin for projects. projectReqs records
// what changes something, in order, and projectReads counts the reads.
type fakeProjects struct {
	projects      []daemon.ProjectInfo
	folders       []daemon.ProjectFolder
	folderDirs    []string
	projectReqs   []any
	projectReads  int
	projectInvite daemon.ProjectInvite
	projectInfo   daemon.ProjectInfo
	projectErr    error
	// projectFP and inviteAgain are what the terminal shows again.
	projectFP   string
	inviteAgain daemon.ProjectInvite
}

// projectStep is a request about one project or session.
type projectStep struct {
	step, id string
	body     any
}

func (f *fakeProjects) step(step, id string, body any) (daemon.ProjectInfo, error) {
	f.projectReqs = append(f.projectReqs, projectStep{step, id, body})
	return f.projectInfo, f.projectErr
}

func (f *fakeProjects) Projects(context.Context) ([]daemon.ProjectInfo, error) {
	f.projectReads++
	return f.projects, nil
}
func (f *fakeProjects) ProjectFolders(_ context.Context, dir string) ([]daemon.ProjectFolder, error) {
	f.projectReads++
	f.folderDirs = append(f.folderDirs, dir)
	return f.folders, nil
}
func (f *fakeProjects) ProjectInvite(_ context.Context, r daemon.ProjectInviteReq) (daemon.ProjectInvite, error) {
	f.projectReqs = append(f.projectReqs, r)
	return f.projectInvite, f.projectErr
}
func (f *fakeProjects) ProjectInviteAgain(context.Context, string) (daemon.ProjectInvite, error) {
	f.projectReads++
	return f.inviteAgain, nil
}
func (f *fakeProjects) ProjectRedeem(_ context.Context, r daemon.ProjectRedeemReq) (daemon.ProjectInfo, error) {
	f.projectReqs = append(f.projectReqs, r)
	return f.projectInfo, f.projectErr
}
func (f *fakeProjects) ProjectFingerprint(context.Context, string) (daemon.ProjectFingerprint, error) {
	f.projectReads++
	return daemon.ProjectFingerprint{Fingerprint: f.projectFP}, nil
}
func (f *fakeProjects) ProjectAccept(_ context.Context, id string, r daemon.ProjectAcceptReq) (daemon.ProjectInfo, error) {
	return f.step("accept", id, r)
}
func (f *fakeProjects) ProjectAdd(_ context.Context, r daemon.ProjectAddReq) (daemon.ProjectInfo, error) {
	f.projectReqs = append(f.projectReqs, r)
	return f.projectInfo, f.projectErr
}
func (f *fakeProjects) ProjectScope(_ context.Context, id string, s daemon.ProjectScope) (daemon.ProjectInfo, error) {
	return f.step("scope", id, s)
}
func (f *fakeProjects) ProjectRemove(_ context.Context, id, machine string, ends bool) (daemon.ProjectInfo, error) {
	return f.step("remove", id, daemon.ProjectRemoveReq{Machine: machine, Ends: ends})
}
func (f *fakeProjects) ProjectKeep(_ context.Context, id string) (daemon.ProjectInfo, error) {
	return f.step("keep", id, nil)
}
func (f *fakeProjects) ProjectEnd(_ context.Context, id string, waiting bool) (daemon.ProjectInfo, error) {
	return f.step("end", id, daemon.ProjectEndReq{Waiting: waiting})
}
func (f *fakeProjects) HideFromProjects(_ context.Context, session string) error {
	_, err := f.step("hide", session, nil)
	return err
}
func (f *fakeProjects) ShowInProjects(_ context.Context, session string) error {
	_, err := f.step("unhide", session, nil)
	return err
}

const (
	maraID     = "3f9a6c1207b84d5e9a0b1c2d3e4f5a6b"
	acmeID     = "63f29d04eb1a6c85d7f3a4b5c6d7e8f9"
	hooliID    = "7403ae15fc2b7d96e804b5c6d7e8f90a"
	shopID     = "9625c0371e4d9fb80a26d7e8f90a1b2c"
	deskMember = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"

	theySeeLine = "The other person will see the names of your sessions in this folder (a session is named after its folder unless your agent renames it), whether each one is working, idle or away and since when, " +
		"whether a message can wake it, and how many of your machines take part.\n"
	askProjectFiles = "Accept files over this project on this machine? [y/N] "
	askProjectWake  = "Let messages over this project wake idle sessions on this machine? [y/N] "
	whichFolder     = "Which folder is the project?\n" +
		"  1  /w/shop-api, the whole repository with all its worktrees\n" +
		"  2  /w/shop-api/web, only this folder\n" +
		"Type its number (Enter changes nothing): "
	labelPrompt  = "Label for this project, shown to your agents: "
	projectState = "Project \"mara\" (3f9a6c12) is active; files in no, wake on.\n"
)

var shopFolders = []daemon.ProjectFolder{
	{Choice: daemon.ProjectWholeRepository, Folder: "/w/shop-api"}, {Choice: daemon.ProjectOneFolder, Folder: "/w/shop-api/web"},
}

// projectHarness runs in a folder of a repository, with a live session
// dev/proj and the projects of the golden files.
func projectHarness(t *testing.T) *harness {
	t.Helper()
	h := linkHarness(t)
	h.admin.projects = fixtureProjects()
	h.admin.folders = shopFolders
	h.admin.projectInfo = daemon.ProjectInfo{ID: maraID, Label: "mara", State: daemon.ProjectActive, Wake: true}
	h.admin.projectInvite = daemon.ProjectInvite{ID: maraID, Invite: "FALAR-PROJECT-INVITE", ExpiresAt: linkExpires}
	return h
}

// here is the current folder as the system names it.
func here(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err == nil {
		wd, err = filepath.EvalSymlinks(wd)
	}
	if err != nil {
		t.Fatal(err)
	}
	return wd
}

func wantRequests(t *testing.T, h *harness, want ...any) {
	t.Helper()
	if !reflect.DeepEqual(h.admin.projectReqs, want) {
		t.Fatalf("requests %+v\nwant %+v", h.admin.projectReqs, want)
	}
}

func TestProjectNeedsTerminal(t *testing.T) {
	for cmd := range terminalCommands(t) {
		if !strings.HasPrefix(cmd, "project ") {
			continue
		}
		h := projectHarness(t)
		h.noTerm = true
		if code, out := h.run(strings.NewReader("y\ny\n"), strings.Fields(cmd)...); code != 1 || out != "falar: "+daemon.TextRefused+"\n" {
			t.Errorf("%s: exit %d:\n%s", cmd, code, out)
		}
		untouched(t, cmd, h)
	}
}

func TestProjectInvite(t *testing.T) {
	h := projectHarness(t)
	h.term.answer("1", "mara", "y")
	code, out := h.run(nil, "project", "invite")
	if code != 0 || out != "" {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	checkGolden(t, "project-invite", h.term.output())
	place := daemon.ProjectPlace{Dir: here(t), ProjectFolder: shopFolders[0]}
	wantRequests(t, h, daemon.ProjectInviteReq{Place: place, Label: "mara"})

	// Outside a repository there is one folder and nothing to choose.
	h = projectHarness(t)
	h.admin.folders = shopFolders[1:]
	h.term.answer("mara", "y")
	if code, out := h.run(nil, "project", "invite"); code != 0 || !strings.HasPrefix(h.term.output(), "Project folder: /w/shop-api/web, only this folder\n"+labelPrompt) {
		t.Fatalf("one folder: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	place.ProjectFolder = shopFolders[1]
	wantRequests(t, h, daemon.ProjectInviteReq{Place: place, Label: "mara"})
}

// TestProjectPromptsDefaultToNo: a step whose questions are answered with
// Enter, or by what was typed before them, changes nothing.
func TestProjectPromptsDefaultToNo(t *testing.T) {
	for cmd, answers := range map[string][]string{
		"project invite":                     {"1", "mara", ""},
		"project redeem":                     {"1", "FALAR", "mara", "y", "y", ""},
		"project accept hooli":               {linkFP, "y", "y", ""},
		"project add shop-api":               {"1", "", "y", "y", ""},
		"project scope mara --wake on":       {""},
		"project remove desk --project mara": {""},
		"project unhide dev/proj":            {""},
		"project keep mara":                  {""},
		"project end mara":                   {""},
	} {
		h := projectHarness(t)
		h.term.answer(answers...)
		h.term.typeahead = []string{"y"}
		code, out := h.run(nil, strings.Fields(cmd)...)
		if code != 1 || out != "falar: nothing was changed\n" || len(h.admin.projectReqs) != 0 || !strings.HasSuffix(h.term.output(), " [y/N] ") {
			t.Errorf("%s: exit %d, %+v:\n%s\nterminal:\n%s", cmd, code, h.admin.projectReqs, out, h.term.output())
		}
	}
	for _, answer := range []string{"", "0", "3", "y"} {
		h := projectHarness(t)
		h.term.answer(answer, "mara", "y")
		if code, out := h.run(nil, "project", "invite"); code != 1 || !strings.HasSuffix(out, "nothing was changed\n") ||
			h.term.lines != 1 || len(h.admin.projectReqs) != 0 {
			t.Errorf("folder %q: exit %d, %+v:\n%s", answer, code, h.admin.projectReqs, out)
		}
	}
	h := projectHarness(t)
	h.term.answer("1", "FALAR", "mara", "", "", "y")
	if code, _ := h.run(nil, "project", "redeem"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if r := h.admin.projectReqs[0].(daemon.ProjectRedeemReq); r.Files || r.Wake {
		t.Errorf("files and wake are on without a yes: %+v", r)
	}
}

func TestProjectRedeem(t *testing.T) {
	h := projectHarness(t)
	h.admin.projectInfo = daemon.ProjectInfo{ID: maraID, Label: "ada", Side: 1, State: daemon.ProjectRedeemed, Files: true, Fingerprint: linkFP}
	h.term.answer("2", " FALAR-PROJECT-INVITE ", "ada", "y", "", "y")
	code, out := h.run(nil, "project", "redeem")
	want := whichFolder + "Paste the invite: " + labelPrompt + askProjectFiles + askProjectWake + theySeeLine +
		"Link this folder with the project the invite is for? [y/N] " +
		"Project \"ada\" (3f9a6c12) is redeemed; files in yes, wake off.\n" +
		"The project link is active once the other person accepts it.\n" + readOut
	if code != 0 || out != "" || h.term.output() != want {
		t.Fatalf("exit %d:\n%s\nterminal:\n%s\nwant\n%s", code, out, h.term.output(), want)
	}
	wantRequests(t, h, daemon.ProjectRedeemReq{Place: daemon.ProjectPlace{Dir: here(t), ProjectFolder: shopFolders[1]},
		Invite: "FALAR-PROJECT-INVITE", Label: "ada", Files: true})

	h = projectHarness(t)
	h.admin.projectInfo.Side, h.admin.projectInfo.State = 1, daemon.ProjectRedeeming
	h.term.answer("1", "FALAR", "mara", "", "", "y")
	if code, _ := h.run(nil, "project", "redeem"); code != 0 || !strings.HasSuffix(h.term.output(), "They need its fingerprint: falar project show mara shows it.\n") {
		t.Fatalf("without a fingerprint: exit %d:\n%s", code, h.term.output())
	}
}

// testInvites are a valid invite to a session link and one to a project.
func testInvites() (link, proj string) {
	sign := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	return xlink.Invite{Link: xlink.ID{1}, Sign: sign, Secret: xlink.Secret{2}}.String(),
		project.Invite{Project: project.ID{1}, Sign: sign, Secret: project.Secret{2}}.String()
}

// TestInviteOfTheOtherKind: each redeem command names the other one, and
// never repeats the invite.
func TestInviteOfTheOtherKind(t *testing.T) {
	link, proj := testInvites()
	const (
		isProject = "falar: this invite links a whole project, not a single session: run falar project redeem in the project's folder; nothing was changed\n"
		isLink    = "falar: this invite links a single session, not a project: run falar link redeem SESSION; nothing was changed\n"
	)
	for name, tc := range map[string]struct {
		h       *harness
		cmd     string
		answers []string
		want    string
	}{
		"link redeem":     {projectHarness(t), "link redeem dev/proj", []string{proj}, isProject},
		"project redeem":  {projectHarness(t), "project redeem", []string{"1", link}, isLink},
		"confirm link":    {opHarness(t, daemon.OpLinkRedeem), "confirm L-K7Q2", []string{proj}, isProject},
		"confirm project": {projectOpHarness(t, daemon.OpProjectRedeem), "confirm P-K7Q2", []string{"1", link}, isLink},
	} {
		tc.h.term.answer(append(tc.answers, "x", "y", "y", "y")...)
		code, out := tc.h.run(nil, strings.Fields(tc.cmd)...)
		a := tc.h.admin
		if code != 1 || out != tc.want || len(a.linkReqs)+len(a.projectReqs)+len(a.confirms)+len(a.declines) != 0 {
			t.Errorf("%s: exit %d:\n%s", name, code, out)
		}
	}
	// The right kind goes through.
	h := projectHarness(t)
	h.term.answer("1", proj, "mara", "", "", "y")
	if code, out := h.run(nil, "project", "redeem"); code != 0 || len(h.admin.projectReqs) != 1 {
		t.Errorf("a project's invite: exit %d:\n%s", code, out)
	}
	h = linkHarness(t)
	h.term.answer(link, "acme", "", "", "y")
	if code, out := h.run(nil, "link", "redeem", "s1"); code != 0 || len(h.admin.linkReqs) != 1 {
		t.Errorf("a link's invite: exit %d:\n%s", code, out)
	}
}

func TestProjectAccept(t *testing.T) {
	accepted := projectStep{"accept", hooliID, daemon.ProjectAcceptReq{Fingerprint: linkFP, Wake: true}}
	for _, args := range [][]string{{"project", "accept"}, {"project", "accept", "hooli"}, {"project", "accept", "7403"}} {
		h := projectHarness(t)
		h.term.answer(strings.ToLower(strings.ReplaceAll(linkFP, "-", " ")), "", "y", "y")
		code, out := h.run(nil, args...)
		got := h.term.output()
		if code != 0 || out != "" || !strings.HasPrefix(got, "Project \"hooli\", folder /home/ada/hooli\nAsk the person you sent the invite to") ||
			!strings.HasSuffix(got, "Type the fingerprint they read out: "+askProjectFiles+askProjectWake+"Accept the project link? [y/N] "+projectState) {
			t.Fatalf("%v: exit %d:\n%s\nterminal:\n%s", args, code, out, got)
		}
		wantRequests(t, h, accepted)
	}

	// With several waiting the person chooses.
	h := projectHarness(t)
	h.admin.projects[3].State = daemon.ProjectRedeemed
	h.term.answer("2", linkFP, "", "y", "y")
	if code, out := h.run(nil, "project", "accept"); code != 0 || !strings.HasPrefix(h.term.output(),
		"Which project do you want to accept?\n  1  acme (63f29d04)\n  2  hooli (7403ae15)\nType its number (Enter changes nothing): Project \"hooli\"") {
		t.Fatalf("several: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	wantRequests(t, h, accepted)

	// piper was redeemed here, so the other person accepts it.
	for arg, want := range map[string]string{"piper": `project "piper" is not waiting for you to accept it`, "acme": "is not waiting", "nobody": "no project matches"} {
		h := projectHarness(t)
		if code, out := h.run(nil, "project", "accept", arg); code != 1 || !strings.Contains(out, want) || h.term.lines != 0 {
			t.Errorf("%s: exit %d:\n%s", arg, code, out)
		}
	}
	h = projectHarness(t)
	h.admin.projects = h.admin.projects[:1]
	if code, out := h.run(nil, "project", "accept"); code != 1 || out != "falar: no project waits for you to accept it; falar project shows your projects\n" {
		t.Errorf("none: exit %d:\n%s", code, out)
	}
	h = projectHarness(t)
	h.admin.projectErr = &daemonclient.Error{Status: http.StatusConflict, Text: daemon.TextFingerprintMismatch}
	h.term.answer(linkFP, "", "", "y")
	if code, out := h.run(nil, "project", "accept"); code != 1 || out != "falar: "+daemon.TextFingerprintMismatch+"\n" {
		t.Errorf("another fingerprint: exit %d:\n%s", code, out)
	}
	h = projectHarness(t)
	h.term.answer("ABCDE", "y", "y", "y")
	if code, out := h.run(nil, "project", "accept"); code != 1 || !strings.Contains(out, "that is not a fingerprint") || len(h.admin.projectReqs) != 0 {
		t.Errorf("a mistyped fingerprint: exit %d:\n%s", code, out)
	}
}

func TestProjectAdd(t *testing.T) {
	place := daemon.ProjectPlace{Dir: here(t), ProjectFolder: shopFolders[0]}
	h := projectHarness(t)
	h.admin.projectInfo = daemon.ProjectInfo{ID: shopID, State: daemon.ProjectJoining}
	h.term.answer("1", "", "y", "", "y")
	if code, out := h.run(nil, "project", "add"); code != 0 || out != "" {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	checkGolden(t, "project-add", h.term.output())
	wantRequests(t, h, daemon.ProjectAddReq{Project: shopID, Place: place, Files: true})

	// With several the person chooses; none of their machines is online.
	h = projectHarness(t)
	h.admin.projects[6].Machines[0].Online = false
	h.admin.projects = append(h.admin.projects, daemon.ProjectInfo{ID: "c958f36a4170c2eb3d59", State: daemon.ProjectAvailable})
	h.admin.projectInfo = daemon.ProjectInfo{ID: shopID, State: daemon.ProjectJoining}
	h.term.answer("1", "2", "web", "", "", "y")
	if code, out := h.run(nil, "project", "add"); code != 0 || out != "" {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	checkGolden(t, "project-add-choose", h.term.output())
	place.ProjectFolder = shopFolders[1]
	wantRequests(t, h, daemon.ProjectAddReq{Project: shopID, Place: place, Label: "web"})

	for arg, want := range map[string]string{
		"mara": `this machine is already in project "mara"`, "a736": "this machine already waits to join project a736d148", "b847": `project "umbrella" has ended`,
	} {
		h := projectHarness(t)
		if code, out := h.run(nil, "project", "add", arg); code != 1 || !strings.Contains(out, want) || h.term.lines != 0 {
			t.Errorf("%s: exit %d:\n%s", arg, code, out)
		}
	}
}

func TestProjectScope(t *testing.T) {
	h := projectHarness(t)
	h.term.answer("y")
	if code, _ := h.run(nil, "project", "scope", "mara", "--files", "on"); code != 0 ||
		h.term.output() != "Change project \"mara\" on this machine: files on? [y/N] "+projectState {
		t.Fatalf("exit %d:\n%s", code, h.term.output())
	}
	wantRequests(t, h, projectStep{"scope", maraID, daemon.ProjectScope{Files: true, Wake: true}}) // the wake stays
	h = projectHarness(t)
	if code, out := h.run(nil, "project", "scope", "shop-api", "--files", "on"); code != 1 || !strings.Contains(out, "this machine is not in project \"shop-api\"") {
		t.Errorf("not in it: exit %d:\n%s", code, out)
	}
	for _, args := range [][]string{{"mara"}, {"mara", "--wake", "yes"}, {"--wake", "on"}} {
		if code, _ := projectHarness(t).run(nil, append([]string{"project", "scope"}, args...)...); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

func TestProjectRemove(t *testing.T) {
	const lost = "If \"desk\" is lost or stolen, remove it from your account with falar devices revoke desk. " +
		"As long as it is in the account, it can join this project again.\n"
	for _, arg := range []string{"desk", deskID.String(), deskMember} {
		h := projectHarness(t)
		h.term.answer("y")
		code, out := h.run(nil, "project", "remove", arg, "--project", "mara")
		if want := lost + "Remove \"desk\" from project \"mara\"? [y/N] \"desk\" was removed from project \"mara\".\n"; code != 0 || out != "" || h.term.output() != want {
			t.Fatalf("%s: exit %d:\n%s\nterminal:\n%s", arg, code, out, h.term.output())
		}
		wantRequests(t, h, projectStep{"remove", maraID, daemon.ProjectRemoveReq{Machine: deskMember}})
	}
	// Without the project it takes the only one, and never picks one of
	// several.
	h := projectHarness(t)
	h.term.answer("y")
	if code, _ := h.run(nil, "project", "remove", "old desk"); code != 0 || !strings.Contains(h.term.output(), "falar devices revoke 'old desk'.") {
		t.Fatalf("exit %d:\n%s", code, h.term.output())
	}
	wantRequests(t, h, projectStep{"remove", maraID, daemon.ProjectRemoveReq{Machine: "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4"}})
	h = projectHarness(t)
	h.term.answer("y")
	if code, out := h.run(nil, "project", "remove", "desk"); code != 1 || out != "falar: \"desk\" is in 2 projects:\n  mara\n  globex\nName one with --project.\n" || len(h.admin.projectReqs) != 0 {
		t.Errorf("several: exit %d, %+v:\n%s", code, h.admin.projectReqs, out)
	}
	// Its unread messages go with this machine, not with another one.
	h = projectHarness(t)
	h.term.answer("y")
	if code, _ := h.run(nil, "project", "remove", "laptop", "--project", "mara"); code != 0 || !strings.HasPrefix(h.term.output(),
		"This project has 2 unread messages on this machine; removing this machine deletes them.\nRemove this machine from project \"mara\"? ") {
		t.Errorf("this machine: exit %d:\n%s", code, h.term.output())
	}
	h = projectHarness(t)
	h.admin.projects[2].Unread = 4
	h.term.answer("y")
	if code, _ := h.run(nil, "project", "remove", "laptop", "--project", "initech"); code != 0 || h.term.output() !=
		"It is your only machine in the project, so the project link ends for both of you.\n"+
			"This project has 4 unread messages on this machine; removing this machine deletes them.\nRemove this machine from project \"initech\"? [y/N] Project link \"initech\" (52e18cf3) ended.\n" {
		t.Errorf("the only one: exit %d:\n%s", code, h.term.output())
	}
	if s, ok := h.admin.projectReqs[0].(projectStep); !ok || s.body != any(daemon.ProjectRemoveReq{Machine: s.body.(daemon.ProjectRemoveReq).Machine, Ends: true}) {
		t.Errorf("the only one: %+v", h.admin.projectReqs)
	}
	for _, args := range [][]string{{"nobody"}, {"desk", "--project", "shop-api"}} {
		h := projectHarness(t)
		h.term.answer("y")
		if code, _ := h.run(nil, append([]string{"project", "remove"}, args...)...); code != 1 || h.term.lines != 0 || len(h.admin.projectReqs) != 0 {
			t.Errorf("%v: exit %d, %+v", args, code, h.admin.projectReqs)
		}
	}
}

// TestProjectRemovePending: a remove the relay has not taken is not called done.
func TestProjectRemovePending(t *testing.T) {
	h := projectHarness(t)
	h.admin.projectInfo.RemovePending = true
	h.term.answer("y")
	code, _ := h.run(nil, "project", "remove", "desk", "--project", "mara")
	if out := h.term.output(); code != 0 || strings.Contains(out, "was removed") || !strings.Contains(out, "The relay has not confirmed yet that \"desk\" is out of project \"mara\".") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestProjectHideUnhide(t *testing.T) {
	h := projectHarness(t)
	if code, _ := h.run(nil, "project", "hide", "dev/proj"); code != 0 || h.term.output() !=
		"Session \"dev/proj\" is hidden from all your projects. It neither gets nor sends project messages.\nfalar project unhide dev/proj undoes it.\n" {
		t.Fatalf("exit %d:\n%s", code, h.term.output())
	}
	h.term.answer("y")
	if code, _ := h.run(nil, "project", "unhide", "s1"); code != 0 || h.term.output() !=
		"Let session dev/proj in /w/clients/proj take part in its projects again? The other person can then see it and write to it. [y/N] "+
			"Session \"dev/proj\" takes part in its projects again.\n" {
		t.Fatalf("exit %d:\n%s", code, h.term.output())
	}
	wantRequests(t, h, projectStep{"hide", "s1", nil}, projectStep{"unhide", "s1", nil})
	if code, out := h.run(nil, "project", "hide", "nobody"); code != 1 || !strings.Contains(out, "no live session") {
		t.Errorf("exit %d:\n%s", code, out)
	}
}

func TestProjectKeepEnd(t *testing.T) {
	h := projectHarness(t)
	h.term.answer("y")
	if code, _ := h.run(nil, "project", "keep", "shop-api"); code != 0 || !strings.HasSuffix(h.term.output(), "Keep project \"shop-api\" first? [y/N] "+
		"Your choice was saved. falar project shows which projects are active.\n") {
		t.Fatalf("exit %d:\n%s", code, h.term.output())
	}
	h.term.answer("y")
	if code, _ := h.run(nil, "project", "end", "mara"); code != 0 || h.term.output() !=
		"This project has 2 unread messages on this machine; ending it deletes them.\n"+
			"End project link \"mara\" for both of you, on all machines? [y/N] Project link \"mara\" (3f9a6c12) ended.\n" {
		t.Fatalf("exit %d:\n%s", code, h.term.output())
	}
	wantRequests(t, h, projectStep{"keep", shopID, nil}, projectStep{"end", maraID, daemon.ProjectEndReq{}})
	for _, cmd := range []string{"project end shop-api", "project end b847", "project keep b847"} {
		h := projectHarness(t)
		h.term.answer("y")
		if code, out := h.run(nil, strings.Fields(cmd)...); code != 1 || h.term.lines != 0 || len(h.admin.projectReqs) != 0 {
			t.Errorf("%s: exit %d:\n%s", cmd, code, out)
		}
	}
}

const stopWaiting = "Stop waiting to join project \"mara\"? It goes on without this machine. [y/N] " +
	"This machine no longer waits to join project \"mara\", which goes on without it.\n"

// TestProjectStopWaiting: while this machine only waits to join, an end
// ends the wait, and never the project the person did not mean.
func TestProjectStopWaiting(t *testing.T) {
	setup := func() *harness {
		h := projectHarness(t)
		h.admin.projects[0].State, h.admin.projects[0].Unread = daemon.ProjectJoining, 0
		h.term.answer("y")
		return h
	}
	h := setup()
	if code, out := h.run(nil, "project", "end", "mara"); code != 0 || out != "" || h.term.output() != stopWaiting {
		t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	wantRequests(t, h, projectStep{"end", maraID, daemon.ProjectEndReq{Waiting: true}})

	h = setup()
	h.admin.projectErr = &daemonclient.Error{Status: http.StatusConflict, Text: daemon.TextProjectJoined}
	if code, out := h.run(nil, "project", "end", "mara"); code != 1 || out != "falar: "+daemon.TextProjectJoined+"\n" || strings.Contains(h.term.output(), "no longer waits") {
		t.Fatalf("joined meanwhile: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
}

// TestProjectRevokedMachine: a revoked machine has no name, so it is said
// what it is.
func TestProjectRevokedMachine(t *testing.T) {
	const member = "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4"
	setup := func() *harness {
		h := projectHarness(t)
		h.admin.projects = h.admin.projects[:1]
		m := &h.admin.projects[0].Machines[2]
		m.Name, m.Revoked = "", true
		h.term.answer("y")
		return h
	}
	for _, cmd := range []string{"project", "project show mara"} {
		if code, out := setup().run(nil, strings.Fields(cmd)...); code != 0 || !strings.Contains(out, "desk (online), a revoked machine, being removed\n") {
			t.Errorf("%s: exit %d:\n%s", cmd, code, out)
		}
	}
	if _, out := setup().run(nil, "project", "show", "mara", "--json"); strings.Contains(out, "revoked") {
		t.Errorf("a new field:\n%s", out)
	}
	h := setup()
	if code, out := h.run(nil, "project", "remove", member); code != 0 || !strings.HasPrefix(h.term.output(), "Remove \"revoked machine c4c4c4c4\" from project \"mara\"? [y/N] ") {
		t.Errorf("remove: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
}

// TestProjectUnprovenMachine: the name of a machine without a proof is the
// relay's word, so it removes nothing.
func TestProjectUnprovenMachine(t *testing.T) {
	setup := func() *harness {
		h := projectHarness(t)
		h.admin.projects = h.admin.projects[:1]
		h.admin.projects[0].Machines[1].Unproven = true
		h.term.answer("y")
		return h
	}
	for _, arg := range []string{"desk", deskID.String(), deskID.String()[:8]} {
		h := setup()
		want := fmt.Sprintf("falar: falar has no proof yet that this is %q; name it by its ID: %s\n", arg, deskMember)
		if code, out := h.run(nil, "project", "remove", arg); code != 1 || out != want || h.term.lines != 0 || len(h.admin.projectReqs) != 0 {
			t.Errorf("%s: exit %d, %+v:\n%s", arg, code, h.admin.projectReqs, out)
		}
	}
	h := setup()
	want := "falar has no proof yet which of your machines this is. Only the relay says that it is \"desk\".\n" +
		"Remove \"machine b2b2b2b2\" from project \"mara\"? [y/N] \"machine b2b2b2b2\" was removed from project \"mara\".\n"
	if code, out := h.run(nil, "project", "remove", deskMember); code != 0 || h.term.output() != want {
		t.Errorf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	wantRequests(t, h, projectStep{"remove", maraID, daemon.ProjectRemoveReq{Machine: deskMember}})
	if _, out := setup().run(nil, "project"); !strings.Contains(out, "desk (ID "+deskMember+", and only the relay says so far which machine it is)") {
		t.Errorf("list:\n%s", out)
	}
	if _, out := setup().run(nil, "project", "show", "mara", "--json"); strings.Count(out, "\"unproven\": true") != 1 {
		t.Errorf("JSON:\n%s", out)
	}
	// Revoked while this machine was off: the relay names no device for it.
	gone := func() *harness {
		h := setup()
		m := h.admin.projects[0].Machines[1]
		h.admin.projects[0].Machines[1] = daemon.ProjectMachine{Member: m.Member, Unproven: true}
		return h
	}
	if _, out := gone().run(nil, "project"); !strings.Contains(out, "machine b2b2b2b2 (ID "+deskMember+", which the relay no longer knows, probably since it was revoked)") {
		t.Errorf("list:\n%s", out)
	}
	h = gone()
	want = "falar has no proof yet which of your machines this is. The relay no longer knows it, probably since it was revoked.\n" +
		"Remove \"machine b2b2b2b2\" from project \"mara\"? [y/N] \"machine b2b2b2b2\" was removed from project \"mara\".\n"
	if code, out := h.run(nil, "project", "remove", deskMember); code != 0 || h.term.output() != want {
		t.Errorf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
}

// TestProjectElsewhere: a project another machine is setting up is finished
// there, and no command here takes it.
func TestProjectElsewhere(t *testing.T) {
	const finish = "falar: project d0a6147f is being set up on another of your machines; finish it there\n"
	for _, cmd := range []string{"accept d0a6", "add d0a6", "scope d0a6 --wake on", "end d0a6"} {
		h := projectHarness(t)
		h.term.answer("y", "y", "y", "y")
		if code, out := h.run(nil, strings.Fields("project "+cmd)...); code != 1 || out != finish || h.term.lines != 0 || len(h.admin.projectReqs) != 0 {
			t.Errorf("%s: exit %d, %+v:\n%s", cmd, code, h.admin.projectReqs, out)
		}
	}
	h := projectHarness(t)
	h.admin.projects = h.admin.projects[9:]
	for _, cmd := range []string{"accept", "add"} {
		if code, out := h.run(nil, "project", cmd); code != 1 || h.term.lines != 0 || !strings.Contains(out, "falar project shows your projects") {
			t.Errorf("%s without a project: exit %d:\n%s", cmd, code, out)
		}
	}
	if _, out := h.run(nil, "project"); !strings.Contains(out, "State    being set up on another of your machines, finish it there\n") {
		t.Errorf("list:\n%s", out)
	}
}

// TestProjectShowsPauseWhereNotIn: a paused project is one also for a
// machine that is not in it.
func TestProjectShowsPauseWhereNotIn(t *testing.T) {
	for paused, want := range map[string]string{daemon.ProjectPausedOwn: "your account has more project links than its plan allows", daemon.ProjectPausedOther: "the other person's account has more project links than its plan allows"} {
		h := projectHarness(t)
		h.admin.projects = h.admin.projects[6:7]
		h.admin.projects[0].Paused = paused
		if _, out := h.run(nil, "project"); !strings.Contains(out, want) || !strings.Contains(out, "falar project add shop-api") {
			t.Errorf("%s:\n%s", paused, out)
		}
	}
}

// TestProjectAddOffersNoTakenLabel: Enter would only be refused.
func TestProjectAddOffersNoTakenLabel(t *testing.T) {
	for _, state := range []string{daemon.ProjectActive, daemon.ProjectEnded, daemon.ProjectElsewhere} {
		taken := state == daemon.ProjectActive
		h := projectHarness(t)
		h.admin.projects[0].Label, h.admin.projects[0].State = "shop-api", state
		h.admin.projectInfo = daemon.ProjectInfo{ID: shopID, State: daemon.ProjectJoining}
		h.term.answer("1", "", "", "", "y")
		code, out := h.run(nil, "project", "add", shopID)
		if taken != (code == 1 && strings.Contains(out, "needs a label on this machine")) || taken == strings.Contains(h.term.output(), "(Enter for \"shop-api\")") ||
			taken != (len(h.admin.projectReqs) == 0) || taken != strings.Contains(h.term.output(), "Another project here has the label \"shop-api\"") {
			t.Errorf("%s: exit %d, %+v:\n%s\nterminal:\n%s", state, code, h.admin.projectReqs, out, h.term.output())
		}
	}
}

func TestProjectList(t *testing.T) {
	h := projectHarness(t)
	for name, args := range map[string][]string{
		"project": {"project"}, "project-all": {"project", "list", "--all"}, "project-show": {"project", "show", "mara"},
		"project-show-ended": {"project", "show", "b847"}, "project.json": {"project", "--json"},
	} {
		code, out, errOut := h.runSplit(nil, args...)
		if code != 0 || errOut != "" || h.term.output() != "" {
			t.Fatalf("%s: exit %d, %s\nterminal:\n%s", name, code, errOut, h.term.output())
		}
		if strings.HasSuffix(name, "json") {
			checkJSON(t, out)
		}
		if strings.Contains(out, linkFP) {
			t.Errorf("%s shows a fingerprint:\n%s", name, out)
		}
		checkGolden(t, name, out)
	}
	h.admin.projects = h.admin.projects[8:9]
	if _, out := h.run(nil, "project"); out != "No projects that have not ended.\n1 ended project hidden; falar project list --all shows it\n" {
		t.Errorf("only ended ones:\n%s", out)
	}
	h.admin.projects = nil
	if _, out := h.run(nil, "project"); out != "No projects.\nfalar project invite, run in a project's folder, links it with another person's.\n" {
		t.Errorf("none:\n%s", out)
	}
	if code, out := h.run(nil, "project", "--json"); code != 0 || !strings.Contains(out, `"projects": []`) {
		t.Errorf("none, json: exit %d:\n%s", code, out)
	}
}

// TestProjectShowSecrets: the invite and the fingerprint reach the terminal
// only, and only while someone needs them.
func TestProjectShowSecrets(t *testing.T) {
	const invite = "FALAR-PROJECT-INVITE"
	setup := func() *harness {
		h := projectHarness(t)
		h.admin.inviteAgain = h.admin.projectInvite
		h.admin.projectFP = linkFP
		for i := range h.admin.projects {
			h.admin.projects[i].Fingerprint = linkFP // even if the daemon said it
		}
		return h
	}
	for arg, row := range map[string]string{"acme": "Invite", "piper": "Fingerprint"} {
		shown := map[string]string{"acme": "Invite for project \"acme\", valid until 2026-12-04 10:00. Send it to the other person; it works once:\n\n" + invite + "\n\n",
			"piper": readOut}[arg]
		h := setup()
		code, out := h.run(nil, "project", "show", arg)
		if code != 0 || h.term.output() != shown || strings.Contains(out, invite) || strings.Contains(out, linkFP) ||
			!strings.Contains(out, "\n"+row) || !strings.Contains(out, "  shown above, on your terminal only\n") {
			t.Errorf("%s: exit %d:\n%s\nterminal:\n%s", arg, code, out, h.term.output())
		}
		for name, refuse := range map[string]func(*harness){
			"no terminal": func(h *harness) { h.noTerm = true },
			"refused": func(h *harness) {
				h.admin.terminalErr = &daemonclient.Error{Status: http.StatusForbidden, Text: daemon.TextRefused}
			},
		} {
			h := setup()
			refuse(h)
			if code, out := h.run(nil, "project", "show", arg); code != 0 || h.term.output() != "" || h.admin.projectReads != 1 ||
				!strings.Contains(out, "  shown only to you: run falar project show in a terminal of your own\n") {
				t.Errorf("%s, %s: exit %d:\n%s\nterminal:\n%s", arg, name, code, out, h.term.output())
			}
		}
		h = setup()
		if code, out := h.run(nil, "project", "show", arg, "--json"); code != 0 || h.term.output() != "" || strings.Contains(out, invite) || strings.Contains(out, linkFP) {
			t.Errorf("%s, json: exit %d:\n%s", arg, code, out)
		}
	}
	for _, args := range [][]string{{"show", "mara"}, {"show", "hooli"}, {"list", "--all"}, {"list", "--json"}} {
		h := setup()
		if _, out := h.run(nil, append([]string{"project"}, args...)...); h.term.output() != "" || strings.Contains(out, linkFP) || strings.Contains(out, invite) {
			t.Errorf("%v:\n%s\nterminal:\n%s", args, out, h.term.output())
		}
	}
}

// TestProjectUsesSystemFolder: $PWD may name the folder in another way.
func TestProjectUsesSystemFolder(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	t.Chdir(link) // sets PWD too
	if wd, err := os.Getwd(); err != nil || wd != link {
		t.Fatalf("os.Getwd gives %q, %v, so this proves nothing", wd, err)
	}
	for _, cmd := range []string{"project invite", "project redeem", "project add shop-api"} {
		h := projectHarness(t)
		h.run(nil, strings.Fields(cmd)...)
		if !slices.Equal(h.admin.folderDirs, []string{dir}) {
			t.Errorf("%s asked for %q, want %q", cmd, h.admin.folderDirs, dir)
		}
	}
}

// TestProjectEscapes: no name, label or folder writes a line of its own on
// the terminal.
func TestProjectEscapes(t *testing.T) {
	for _, tc := range []struct {
		cmd     string
		answers []string
	}{
		{"project invite", []string{hostile, "y"}},
		{"project redeem", []string{"FALAR", "x", "", "", "y"}},
		{"project accept 7403", []string{linkFP, "", "", "y"}},
		{"project add 9625", []string{"x", "", "", "y"}},
		{"project scope 3f9a --wake on", []string{"y"}},
		{"project remove " + deskMember + " --project 3f9a", []string{"y"}},
		{"project hide s1", nil},
		{"project unhide s1", []string{"y"}},
		{"project keep 3f9a", []string{"y"}},
		{"project end 3f9a", []string{"y"}},
	} {
		h := projectHarness(t)
		a := h.admin
		a.folders = []daemon.ProjectFolder{{Choice: daemon.ProjectOneFolder, Folder: "/w/" + hostile}}
		a.sessions[0].Name, a.sessions[0].Dir = hostile, hostile
		for i := range a.projects {
			p := &a.projects[i]
			p.Label, p.Folder, p.CardFolder = hostile, hostile, hostile
			for j := range p.Machines {
				p.Machines[j].Name = hostile
			}
		}
		a.projectInfo = daemon.ProjectInfo{ID: maraID, Label: hostile, State: hostile, Fingerprint: hostile}
		a.projectInvite.Invite = hostile
		h.term.answer(tc.answers...)
		if code, out := h.run(nil, strings.Fields(tc.cmd)...); code != 0 {
			t.Errorf("%s: exit %d:\n%s", tc.cmd, code, out)
		}
		got := h.term.output()
		checkNoRawControls(t, tc.cmd, got)
		if splitTail.MatchString(got) || !strings.Contains(got, `\u{1b}`) {
			t.Errorf("%s: a hostile value is split or missing:\n%q", tc.cmd, got)
		}
	}
}
