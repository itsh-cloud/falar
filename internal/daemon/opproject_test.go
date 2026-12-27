package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
)

const (
	opProjectID   = "0123456789abcdef0123456789abcdef"
	opAvailableID = "fedcba9876543210fedcba9876543210"
)

var opFolders2 = []ProjectFolder{{ProjectWholeRepository, "/w/shop"}, {ProjectOneFolder, "/w/shop/api"}}

// fakeProjectOps keeps projects for prepared operations and records which
// handler ran with what.
type fakeProjectOps struct {
	mu      sync.Mutex
	list    []ProjectInfo
	folders []ProjectFolder
	listErr error
	dirErr  error
	runErr  error
	ran     []any
}

func (f *fakeProjectOps) adminProjects(context.Context) ([]ProjectInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.list), f.listErr
}

func (f *fakeProjectOps) projectFolders(context.Context, ProjectFolderReq) (ProjectFolders, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return ProjectFolders{slices.Clone(f.folders)}, f.dirErr
}

func (f *fakeProjectOps) run(what ...any) (ProjectInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ran = append(f.ran, what...)
	return ProjectInfo{Label: "ran"}, f.runErr
}

func (f *fakeProjectOps) inviteProject(_ context.Context, r ProjectInviteReq) (ProjectInvite, error) {
	_, err := f.run(r)
	return ProjectInvite{ID: "new", Invite: "the invite"}, err
}

func (f *fakeProjectOps) redeemProject(_ context.Context, r ProjectRedeemReq) (ProjectInfo, error) {
	return f.run(r)
}

func (f *fakeProjectOps) addProject(_ context.Context, r ProjectAddReq) (ProjectInfo, error) {
	return f.run(r)
}

func (f *fakeProjectOps) acceptProject(_ context.Context, id string, r ProjectAcceptReq) (ProjectInfo, error) {
	return f.run(id, r)
}

func (f *fakeProjectOps) scopeProject(_ context.Context, id string, r ProjectScope) (ProjectInfo, error) {
	return f.run(id, r)
}

func (f *fakeProjectOps) endOrStopWaiting(_ context.Context, id string, r ProjectEndReq) (ProjectInfo, error) {
	return f.run(id, r)
}

// newOpProjects is a node with a session in the redeemed project "beta" and
// another project of the account, "laptop", that this machine can join.
func newOpProjects(t *testing.T) (*node, string, *fakeProjectOps, *testClock) {
	t.Helper()
	clock, f := &testClock{}, &fakeProjectOps{folders: slices.Clone(opFolders2)}
	n := newNetWith(t, func(c *config) { opConfig(clock)(c); c.opProjects = f }, "alpha").nodes[0]
	s := opSession(t, n)
	f.list = []ProjectInfo{
		{ID: opProjectID, Label: "beta", State: ProjectRedeemed, Folder: "/w/shop", Choice: ProjectWholeRepository, ExpiresAt: clock.now().Add(time.Hour),
			Unread: 3, OtherMachines: 2, Machines: []ProjectMachine{{Member: "m"}}, OwnSessions: []ProjectOwnSession{{ID: s}}},
		{ID: opAvailableID, Label: "laptop", CardFolder: "tools", State: ProjectAvailable, Machines: []ProjectMachine{{}, {}}},
	}
	return n, s, f, clock
}

// projectParams prepares an operation of each project kind.
var projectParams = map[string]OpParams{
	OpProjectInvite: {Label: "gamma"},
	OpProjectRedeem: {Label: "gamma", Files: new(true)},
	OpProjectAccept: {Project: "beta"},
	OpProjectAdd:    {Project: "laptop"},
	OpProjectScope:  {Project: "beta", Wake: new(true)},
	OpProjectEnd:    {Project: "beta"},
}

func dropOp(t *testing.T, n *node, id string) {
	t.Helper()
	if err := n.d.store.DeleteOp(id); err != nil {
		t.Fatal(err)
	}
}

// forgetOps gives a session its hourly budget back.
func forgetOps(t *testing.T, n *node) {
	t.Helper()
	if err := n.d.store.PruneOpRecords(time.Unix(0, 0), n.d.nowSecond().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareProjectKinds(t *testing.T) {
	n, s, f, _ := newOpProjects(t)
	all := OpParams{Label: "gamma", Project: "beta", Folder: ProjectOneFolder, Files: new(true), Wake: new(true), Link: "x", Device: "x"}
	add := all
	add.Project = "laptop"
	for _, c := range []struct {
		kind         string
		params, want OpParams
	}{
		{OpProjectInvite, all, OpParams{Label: "gamma", Folder: ProjectOneFolder}},
		{OpProjectInvite, OpParams{Label: "gamma"}, OpParams{Label: "gamma"}},
		{OpProjectRedeem, all, OpParams{Label: "gamma", Folder: ProjectOneFolder, Files: new(true), Wake: new(true)}},
		{OpProjectRedeem, OpParams{Label: "gamma"}, OpParams{Label: "gamma", Files: new(false), Wake: new(false)}},
		{OpProjectAccept, all, OpParams{Project: "beta"}},
		{OpProjectAdd, add, OpParams{Label: "laptop", Project: opAvailableID, Folder: ProjectOneFolder, Files: new(true), Wake: new(true)}},
		{OpProjectAdd, OpParams{Project: opAvailableID}, OpParams{Label: "laptop", Project: opAvailableID, Files: new(false), Wake: new(false)}},
		{OpProjectScope, OpParams{Project: "beta", Wake: new(true)}, OpParams{Project: "beta", Files: new(false), Wake: new(true)}},
		{OpProjectEnd, all, OpParams{Project: "beta"}},
	} {
		op := mustPrepare(t, n, s, c.kind, c.params)
		o, ok := storedOp(t, n, op.ID)
		if got, err := opParams(o); !ok || err != nil || !reflect.DeepEqual(got, c.want) || !strings.HasPrefix(op.Code, "P-") {
			t.Errorf("%s: code %s, parameters %s, %v", c.kind, op.Code, o.Params, err)
		}
		dropOp(t, n, op.ID)
		forgetOps(t, n)
	}
	f.folders = opFolders2[:1]
	op := mustPrepare(t, n, s, OpProjectInvite, OpParams{Label: "gamma"})
	if v := mustView(t, n, op.ID); v.Proposed.Folder != ProjectWholeRepository {
		t.Errorf("the only folder is not proposed: %+v", v.Proposed)
	}
	if len(f.ran) != 0 {
		t.Errorf("a prepare ran %+v", f.ran)
	}
}

func TestPrepareProjectChecks(t *testing.T) {
	n, s, f, clock := newOpProjects(t)
	other := opSession(t, n)
	noDir := opSession(t, n)
	st := n.stored(noDir)
	st.Dir = ""
	if err := n.d.store.UpsertSession(st); err != nil {
		t.Fatal(err)
	}
	try := func(what, session, kind string, p OpParams, status int, text string) {
		t.Helper()
		_, err := prepare(n, session, kind, p)
		refusedWith(t, what, err, status, text)
	}
	for _, kind := range []string{OpProjectInvite, OpProjectRedeem} {
		try(kind+" with a used label", s, kind, OpParams{Label: "beta"}, http.StatusConflict, `a project labelled "beta" exists already`)
		try(kind+" with a label like an ID", s, kind, OpParams{Label: opProjectID}, http.StatusBadRequest, "invalid label")
		try(kind+" with an odd label", s, kind, OpParams{Label: "a\nb"}, http.StatusBadRequest, "a proposed label has")
		try(kind+" with a folder there is not", s, kind, OpParams{Label: "x", Folder: "/etc"}, http.StatusBadRequest, "is not one this session's directory can have")
		try(kind+" without a directory", noDir, kind, OpParams{Label: "x"}, http.StatusConflict, "has not reported its directory yet")
	}
	// Only a session in the project, and it learns nothing of others.
	for _, kind := range []string{OpProjectAccept, OpProjectScope, OpProjectEnd} {
		for _, label := range []string{"beta", "laptop", "nobody", ""} {
			try(kind+" from another session", other, kind, OpParams{Project: label}, http.StatusNotFound, fmt.Sprintf("no project %q that this session takes part in", label))
		}
		try(kind+" by ID", s, kind, OpParams{Project: opProjectID}, http.StatusNotFound, "takes part in")
		f.list[0].OwnSessions[0].Hidden = true
		try(kind+" from a hidden session", s, kind, OpParams{Project: "beta"}, http.StatusNotFound, "takes part in")
		f.list[0].OwnSessions[0].Hidden = false
	}
	for _, ref := range []string{"beta", opProjectID, "nobody", ""} {
		try("add of "+ref, s, OpProjectAdd, OpParams{Project: ref}, http.StatusNotFound, "that this machine can join")
	}
	f.list = append(f.list, ProjectInfo{ID: "2", Label: "laptop", State: ProjectAvailable})
	try("add of one of two", s, OpProjectAdd, OpParams{Project: "laptop"}, http.StatusConflict, "2 projects are labelled")
	try("scope of files before it is active", s, OpProjectScope, OpParams{Project: "beta", Files: new(true)}, http.StatusConflict, "is not active yet")
	try("an unknown kind", s, "project_remove", OpParams{Project: "beta"}, http.StatusBadRequest, "unknown kind")

	f.list[0].Side = 1
	try("accept on the redeemer's side", s, OpProjectAccept, OpParams{Project: "beta"}, http.StatusConflict, "is not waiting for an acceptance")
	f.list[0].Side = 0
	clock.add(2 * time.Hour)
	try("accept of an expired invite", s, OpProjectAccept, OpParams{Project: "beta"}, http.StatusConflict, "expired before it was accepted")
	f.dirErr = userErr(http.StatusConflict, "the home folder cannot be a project")
	try("invite in a refused folder", s, OpProjectInvite, OpParams{Label: "x"}, http.StatusConflict, "the home folder cannot be a project")

	setStop(t, n, true)
	for kind, p := range projectParams {
		if _, err := prepare(n, s, kind, p); errors.Is(err, errStopped) == (kind == OpProjectEnd) {
			t.Errorf("%s in a stop: %v", kind, err)
		}
	}
	setStop(t, n, false)
	if ops, err := n.d.store.Ops(); err != nil || len(ops) != 1 { // the end
		t.Fatalf("refused prepares left %+v %v", ops, err)
	}
}

// TestProjectOpsKeepTheGuards: who may prepare, how much may wait, how often
// a session may ask, the wait after a no and the stop hold for project
// operations, together with every other kind.
func TestProjectOpsKeepTheGuards(t *testing.T) {
	for kind, p := range projectParams {
		n, s, _, clock := newOpProjects(t)
		_, err := n.d.prepareOp(bg, strayPeer, OpPrepare{Session: s, Kind: kind, Params: p})
		refusedWith(t, kind+" from another process", err, http.StatusForbidden, "does not come from the session's falar server")

		for range maxSessionOps - 1 {
			mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"})
		}
		op := mustPrepare(t, n, s, kind, p)
		_, err = prepare(n, s, kind, p)
		refusedWith(t, "a fourth that waits", err, http.StatusTooManyRequests, "3 operations waiting")
		if _, err := n.d.declineOp(bg, opPeer, op.ID, OpDecline{Cancel: true}); err != nil {
			t.Fatal(err)
		}
		if _, ok := storedOp(t, n, op.ID); !ok {
			t.Errorf("%s: a closed dialog ended it", kind)
		}
		if _, err := n.d.declineOp(bg, opPeer, op.ID, OpDecline{}); err != nil {
			t.Fatal(err)
		}
		_, err = prepare(n, s, kind, p)
		refusedWith(t, kind+" after a decline", err, http.StatusTooManyRequests, "the user declined a "+opNouns[kind])
		clock.add(opCooldown + time.Second)
		for range 2 {
			dropOp(t, n, mustPrepare(t, n, s, kind, p).ID)
		}
		_, err = prepare(n, s, kind, p)
		refusedWith(t, kind+", a sixth in an hour", err, http.StatusTooManyRequests, "prepared 5 operations")
		if err := n.d.store.SetOpStop(s, true, n.d.nowSecond()); err != nil {
			t.Fatal(err)
		}
		_, err = prepare(n, s, kind, p)
		refusedWith(t, kind+" after a stop", err, http.StatusForbidden, "The user turned off preparing operations")
	}
}

func TestProjectOpViews(t *testing.T) {
	n, s, _, _ := newOpProjects(t)
	label := []OpFact{{"Label your agent proposed", "gamma"}}
	inIt := []OpFact{{"Project", "beta"}, {"Project ID", opProjectID}, {"Folder", "/w/shop"}, {"Covers", "the whole repository, in all its worktrees"}}
	for _, c := range []struct {
		kind          string
		params        OpParams
		facts, chosen []OpFact
		folders       []ProjectFolder
	}{
		{OpProjectInvite, OpParams{Label: "gamma", Folder: ProjectOneFolder}, []OpFact{{"Folder your agent proposed", "only this folder and what is below it"}}, label, opFolders2},
		{OpProjectRedeem, OpParams{Label: "gamma", Files: new(true)}, []OpFact{{"Files in your agent proposed", "yes"}, {"Wake your agent proposed", "off"}}, label, opFolders2},
		{OpProjectAccept, OpParams{Project: "beta"}, inIt, []OpFact{}, nil},
		{OpProjectAdd, OpParams{Project: "laptop"}, []OpFact{{"Project", "laptop"}, {"Project ID", opAvailableID}, {"Its folder on another machine of yours", "tools"},
			{"Machines of yours in it", "2"}, {"Files in your agent proposed", "no"}, {"Wake your agent proposed", "off"}}, []OpFact{}, opFolders2},
		{OpProjectScope, OpParams{Project: "beta", Wake: new(true)}, append(slices.Clone(inIt), OpFact{"Files in now", "no"}, OpFact{"Wake now", "off"},
			OpFact{"Files in your agent proposed", "no"}, OpFact{"Wake your agent proposed", "on"}), []OpFact{}, nil},
		{OpProjectEnd, OpParams{Project: "beta"}, append(slices.Clone(inIt), OpFact{"Machines of yours in it", "1"}, OpFact{"Machines of the other person", "2"},
			OpFact{"Unread messages ending it deletes", "3"}), []OpFact{}, nil},
	} {
		op := mustPrepare(t, n, s, c.kind, c.params)
		v := mustView(t, n, op.Code)
		if !slices.Equal(v.Facts, c.facts) || !slices.Equal(v.Chosen, c.chosen) || !slices.Equal(v.Folders, c.folders) || v.SessionDir == "" || v.Digest == "" {
			t.Errorf("%s: %+v", c.kind, v)
		}
		dropOp(t, n, op.ID)
		forgetOps(t, n)
	}
}

// TestEndWhileJoiningSaysSo: the end of a wait is not shown as the end of
// the project.
func TestEndWhileJoiningSaysSo(t *testing.T) {
	n, s, f, _ := newOpProjects(t)
	f.list[0].State = ProjectJoining
	v := mustView(t, n, mustPrepare(t, n, s, OpProjectEnd, projectParams[OpProjectEnd]).ID)
	if v.Fact(FactJoining) == "" || v.Fact(FactUnread) != "" || v.Title() != "Stop waiting to join a project" {
		t.Errorf("joining: %q, %+v", v.Title(), v.Facts)
	}
	f.list[0].State = ProjectActive
	forgetOps(t, n)
	v = mustView(t, n, mustPrepare(t, n, s, OpProjectEnd, projectParams[OpProjectEnd]).ID)
	if v.Fact(FactJoining) != "" || v.Title() != OpTitle(OpProjectEnd) {
		t.Errorf("active: %q, %+v", v.Title(), v.Facts)
	}
}

// TestConfirmStopsWaiting: a yes to giving up a join does that and nothing
// else, on the terminal and in a dialog, and once the machine was let in it
// ends nothing.
func TestConfirmStopsWaiting(t *testing.T) {
	n, s, f, _ := newOpProjects(t)
	for _, dialog := range []bool{false, true} {
		for _, joined := range []bool{false, true} {
			forgetOps(t, n)
			f.ran, f.list[0].State = nil, ProjectJoining
			op := mustPrepare(t, n, s, OpProjectEnd, projectParams[OpProjectEnd])
			r := OpConfirm{Digest: mustView(t, n, op.ID).Digest, Dialog: dialog}
			peer := strayPeer
			if dialog {
				peer = opPeer
			}
			if joined {
				f.list[0].State = ProjectActive
				if _, err := n.d.confirmOp(bg, peer, op.ID, r); !errors.Is(err, errOpChanged) || len(f.ran) != 0 {
					t.Errorf("dialog %v, joined meanwhile: %v, ran %+v", dialog, err, f.ran)
				}
				continue
			}
			if _, err := n.d.confirmOp(bg, peer, op.ID, r); err != nil || !reflect.DeepEqual(f.ran, []any{opProjectID, ProjectEndReq{Waiting: true}}) {
				t.Errorf("dialog %v: %v, ran %+v", dialog, err, f.ran)
			}
		}
	}
}

// TestLabelOfAProjectElsewhereIsFree: a project another machine is setting
// up takes no label here.
func TestLabelOfAProjectElsewhereIsFree(t *testing.T) {
	n, s, f, _ := newOpProjects(t)
	f.list = append(f.list, ProjectInfo{ID: "2", Label: "gamma", State: ProjectElsewhere})
	mustPrepare(t, n, s, OpProjectInvite, projectParams[OpProjectInvite])
}

func TestConfirmRunsTheProjectHandler(t *testing.T) {
	n, s, f, _ := newOpProjects(t)
	dir := n.stored(s).Dir
	place := ProjectPlace{Dir: dir, ProjectFolder: opFolders2[1]}
	folder := &opFolders2[1]
	for kind, c := range map[string]struct {
		r    OpConfirm
		want []any
	}{
		OpProjectInvite: {OpConfirm{Label: "mine", Folder: folder}, []any{ProjectInviteReq{Place: place, Label: "mine"}}},
		OpProjectRedeem: {OpConfirm{Invite: "i", Wake: true, Folder: folder}, []any{ProjectRedeemReq{Place: place, Invite: "i", Label: "gamma", Wake: true}}},
		OpProjectAccept: {OpConfirm{Fingerprint: "f", Files: true}, []any{opProjectID, ProjectAcceptReq{Fingerprint: "f", Files: true}}},
		OpProjectAdd:    {OpConfirm{Folder: folder}, []any{ProjectAddReq{Project: opAvailableID, Place: place, Label: "laptop"}}},
		OpProjectScope:  {OpConfirm{Wake: true}, []any{opProjectID, ProjectScope{Wake: true}}},
		OpProjectEnd:    {OpConfirm{}, []any{opProjectID, ProjectEndReq{}}},
	} {
		f.ran = nil
		op := mustPrepare(t, n, s, kind, projectParams[kind])
		res, err := confirm(t, n, op, c.r)
		if err != nil || !reflect.DeepEqual(f.ran, c.want) {
			t.Errorf("%s: %v, ran %+v, want %+v", kind, err, f.ran, c.want)
		}
		if kind == OpProjectInvite && (res.ProjectInvite == nil || res.ProjectInvite.Invite != "the invite") || kind != OpProjectInvite && (res.Project == nil || res.Project.Label != "ran") {
			t.Errorf("%s: result %+v", kind, res)
		}
		if _, err := n.d.confirmOp(bg, strayPeer, op.ID, c.r); !errors.Is(err, errNoOp) || len(f.ran) != len(c.want) {
			t.Errorf("%s: a second confirmation: %v, ran %+v", kind, err, f.ran)
		}
		if events, err := n.d.store.OpEvents(s, time.Unix(0, 0)); err != nil || slices.ContainsFunc(events, func(e store.OpEvent) bool { return e.Event == store.OpPrepared }) {
			t.Errorf("%s: what ran still counts: %+v %v", kind, events, err)
		}
	}

	// A dialog's answer comes from the session's own falar mcp only, and gets
	// no invite back.
	op := mustPrepare(t, n, s, OpProjectInvite, projectParams[OpProjectInvite])
	r := OpConfirm{Digest: mustView(t, n, op.ID).Digest, Dialog: true, Folder: folder}
	_, err := n.d.confirmOp(bg, strayPeer, op.ID, r)
	refusedWith(t, "a dialog answer from another process", err, http.StatusForbidden, "does not come from the session's falar server")
	if _, err := n.d.confirmOp(context.WithValue(bg, ownMCPKey{}, true), opPeer, op.ID, OpConfirm{Digest: r.Digest, Folder: folder}); err == nil {
		t.Error("a falar mcp confirmed without a dialog")
	}
	if res, err := n.d.confirmOp(bg, opPeer, op.ID, r); err != nil || res.ProjectInvite == nil || res.ProjectInvite.Invite != "" {
		t.Errorf("a dialog's answer: %+v %v", res, err)
	}

	// A refusal must not read like an operation that waits.
	f.runErr = userErr(http.StatusNotFound, "no project")
	_, err = confirm(t, n, mustPrepare(t, n, s, OpProjectEnd, projectParams[OpProjectEnd]), OpConfirm{})
	refusedWith(t, "a handler that finds nothing", err, http.StatusConflict, "no project")
}

// TestProjectAnswerOtherThanShown: a folder that was not offered, a missing
// one and a scope that is not the proposal run nothing and use nothing up.
func TestProjectAnswerOtherThanShown(t *testing.T) {
	n, s, f, _ := newOpProjects(t)
	for _, kind := range []string{OpProjectInvite, OpProjectRedeem, OpProjectAdd} {
		op := mustPrepare(t, n, s, kind, projectParams[kind])
		for _, folder := range []*ProjectFolder{nil, {}, {ProjectOneFolder, "/w"}, {ProjectWholeRepository, "/w/shop/api"}} {
			if _, err := confirm(t, n, op, OpConfirm{Folder: folder}); !errors.Is(err, errOpNotShown) {
				t.Errorf("%s with the folder %+v: %v", kind, folder, err)
			}
		}
		if _, ok := storedOp(t, n, op.ID); !ok {
			t.Errorf("%s: used up", kind)
		}
		dropOp(t, n, op.ID)
	}
	op := mustPrepare(t, n, s, OpProjectScope, projectParams[OpProjectScope])
	for _, r := range []OpConfirm{{}, {Files: true}, {Files: true, Wake: true}} {
		if _, err := confirm(t, n, op, r); !errors.Is(err, errOpNotShown) {
			t.Errorf("scope %+v: %v", r, err)
		}
	}
	dropOp(t, n, op.ID)
	f.list[1].Label = "beta" // taken here by another project
	op = mustPrepare(t, n, s, OpProjectAdd, OpParams{Project: opAvailableID})
	_, err := confirm(t, n, op, OpConfirm{Folder: &opFolders2[0]})
	refusedWith(t, "add without a label", err, http.StatusBadRequest, "needs a label")
	if len(f.ran) != 0 {
		t.Fatalf("ran %+v", f.ran)
	}
}

// TestProjectFactsCheckedAgain: whatever the user decides on is read again,
// for the view and at the confirmation, and a change drops the operation.
func TestProjectFactsCheckedAgain(t *testing.T) {
	inProject := []string{OpProjectAccept, OpProjectScope, OpProjectEnd}
	setUp := []string{OpProjectInvite, OpProjectRedeem, OpProjectAdd}
	for what, c := range map[string]struct {
		kinds  []string
		change func(f *fakeProjectOps)
	}{
		"another project of the label": {inProject, func(f *fakeProjectOps) { f.list[0].ID = opAvailableID }},
		"the label":                    {inProject, func(f *fakeProjectOps) { f.list[0].Label = "x" }},
		"the state":                    {inProject, func(f *fakeProjectOps) { f.list[0].State = ProjectActive }},
		"the side":                     {inProject, func(f *fakeProjectOps) { f.list[0].Side = 1 }},
		"the folder":                   {inProject, func(f *fakeProjectOps) { f.list[0].Folder = "/w" }},
		"the choice":                   {inProject, func(f *fakeProjectOps) { f.list[0].Choice = ProjectOneFolder }},
		"files":                        {inProject, func(f *fakeProjectOps) { f.list[0].Files = true }},
		"wake":                         {inProject, func(f *fakeProjectOps) { f.list[0].Wake = true }},
		"the session left":             {inProject, func(f *fakeProjectOps) { f.list[0].OwnSessions = nil }},
		"the session was hidden": {inProject, func(f *fakeProjectOps) {
			f.list[0].OwnSessions = []ProjectOwnSession{{ID: f.list[0].OwnSessions[0].ID, Hidden: true}}
		}},
		"a folder":                  {setUp, func(f *fakeProjectOps) { f.folders[0].Folder = "/w" }},
		"one folder less":           {setUp, func(f *fakeProjectOps) { f.folders = f.folders[1:] }},
		"a refused folder":          {setUp, func(f *fakeProjectOps) { f.dirErr = userErr(http.StatusConflict, "refused") }},
		"it is no longer available": {setUp[2:], func(f *fakeProjectOps) { f.list[1].State = ProjectJoining }},
		"the card's label":          {setUp[2:], func(f *fakeProjectOps) { f.list[1].Label = "x" }},
		"the card's folder":         {setUp[2:], func(f *fakeProjectOps) { f.list[1].CardFolder = "x" }},
	} {
		n, s, f, _ := newOpProjects(t)
		list, folders := slices.Clone(f.list), slices.Clone(f.folders)
		for _, kind := range c.kinds {
			for _, atView := range []bool{true, false} {
				f.list, f.folders, f.dirErr = slices.Clone(list), slices.Clone(folders), nil
				op := mustPrepare(t, n, s, kind, projectParams[kind])
				digest := mustView(t, n, op.ID).Digest
				c.change(f)
				var err error
				if atView {
					_, err = n.d.opView(bg, op.ID)
				} else {
					_, err = n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Wake: true, Folder: &opFolders2[0]})
				}
				if _, ok := storedOp(t, n, op.ID); !errors.Is(err, errOpChanged) || ok || len(f.ran) != 0 {
					t.Errorf("%s, %s, at the view %v: %v, still there %v, ran %+v", what, kind, atView, err, ok, f.ran)
				}
				forgetOps(t, n)
			}
		}
	}

	n, s, f, _ := newOpProjects(t)
	op := mustPrepare(t, n, s, OpProjectEnd, projectParams[OpProjectEnd])
	digest := mustView(t, n, op.ID).Digest
	f.list[0].Unread = 9
	if v := mustView(t, n, op.ID); v.Digest != digest || v.Fact(FactUnread) != "9" {
		t.Errorf("another count of unread messages: %+v", v)
	}
	f.listErr = userErr(http.StatusServiceUnavailable, "not now")
	if _, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest}); !isUnread(err) || len(f.ran) != 0 {
		t.Errorf("without the projects: %v, ran %+v", err, f.ran)
	}
	if w, err := n.d.opWaits(bg, opPeer, op.ID, OpWaitingReq{Session: s}); err != nil || !w.Waiting {
		t.Errorf("an operation whose facts are unknown now: %+v %v", w, err)
	}
	_, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: "x"})
	if err == nil {
		t.Error("another digest was taken")
	}
	f.listErr = nil
	_, err = n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: "x"})
	refusedWith(t, "another digest", err, http.StatusConflict, "the facts shown are not this operation's")
}

// TestProjectOpExpires: a project operation waits no longer than any other.
func TestProjectOpExpires(t *testing.T) {
	n, s, f, clock := newOpProjects(t)
	op := mustPrepare(t, n, s, OpProjectEnd, projectParams[OpProjectEnd])
	digest := mustView(t, n, op.ID).Digest
	clock.add(opLife + time.Second)
	if _, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest}); !errors.Is(err, errNoOp) || len(f.ran) != 0 {
		t.Fatalf("an expired operation: %v, ran %+v", err, f.ran)
	}
}

// TestOtherDigestsStay: an operation of another kind that was prepared by an
// earlier release keeps its digest.
func TestOtherDigestsStay(t *testing.T) {
	f := opFacts{session: store.Session{ID: "s", Name: "n", Dir: "/d"}, link: store.Link{ID: "l", Label: "x"}}
	if f.digest(OpLinkScope) != "1ce73b3216cec6f9a49d709a276793973e506863a2b44323b61963b3e94b51e6" {
		t.Errorf("digest %s", f.digest(OpLinkScope))
	}
}
