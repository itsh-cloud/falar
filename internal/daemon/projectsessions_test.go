package daemon

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/projdir"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/project"
)

// session registers a session of n in sub, a folder below the project's.
func (pn *projNet) session(n *node, sub string) LocalSession {
	pn.t.Helper()
	return n.register(mkdirIn(pn.t, pn.dir(n), sub))
}

// sees waits until n lists exactly the sessions want of the other side that
// are not away.
func (pn *projNet) sees(n *node, want ...string) []ProjectSession {
	pn.t.Helper()
	slices.Sort(want)
	var out []ProjectSession
	eventually(pn.t, n.name+" to see "+strings.Join(want, ", "), func() bool {
		out = nil
		var names []string
		for _, s := range pn.info(n).Sessions {
			if s.Status != project.StatusOffline {
				out, names = append(out, s), append(names, s.Name)
			}
		}
		slices.Sort(names)
		return slices.Equal(names, want)
	})
	return out
}

func TestSessionJoinsByFolder(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	pn.session(nb, "one")
	pn.session(nb, "two/three")
	nb.register(t.TempDir())
	pn.sees(na, "one", "three")
}

func TestSessionInWorktreeJoins(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	pn := newProjNet(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	repo := pn.dir(nb)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	git("commit", "-q", "--allow-empty", "-m", "x")
	wt := filepath.Join(resolveDir(t.TempDir()), "elsewhere")
	git("worktree", "add", "-q", "-b", "side", wt)
	pn.setUpIn(ProjectPlace{Dir: repo, ProjectFolder: ProjectFolder{Choice: ProjectWholeRepository, Folder: repo}}, false, false)
	nb.register(wt)
	pn.sees(na, "elsewhere")
	if err := os.RemoveAll(wt); err != nil {
		t.Fatal(err)
	}
	pn.sees(na)
	if got := pn.info(nb).Problem; !strings.Contains(got, "elsewhere") {
		t.Fatalf("problem %q", got)
	}
}

func TestInnermostProjectWins(t *testing.T) {
	root := func(repo, rel, dir string) projdir.Root { return projdir.Root{Repo: repo, Rel: rel, Dir: dir} }
	for _, c := range []struct {
		a, b projdir.Root
		want bool
	}{
		{root("/a/r/.git", "", ""), root("", "", "/a/r/deep/longer/path"), true},
		{root("", "", "/a/r/deep/longer/path"), root("/a/r/.git", "", ""), false},
		{root("/a/.git", "x/y", ""), root("/a/.git", "x", ""), true},
		{root("/a/.git", "x", ""), root("/a/.git", "", ""), true},
		{root("", "", "/a/b"), root("", "", "/a"), true},
		{root("", "", "/a"), root("", "", "/a"), false},
	} {
		if got := inner(c.a, c.b); got != c.want {
			t.Errorf("inner(%+v, %+v) = %v", c.a, c.b, got)
		}
	}
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	nb := pn.b.nodes[0]
	in, out := pn.session(nb, "sub"), pn.session(nb, "other")
	pn.sees(pn.a.nodes[0], "sub", "other")
	inner := filepath.Join(pn.dir(nb), "sub")
	if _, err := nb.d.inviteProject(bg, ProjectInviteReq{Label: "inner",
		Place: ProjectPlace{Dir: inner, ProjectFolder: ProjectFolder{Choice: ProjectOneFolder, Folder: inner}}}); err != nil {
		t.Fatal(err)
	}
	pn.sees(pn.a.nodes[0], "other")
	for s, want := range map[string]string{in.ID: "inner", out.ID: "to a"} {
		ps, err := nb.d.sessionProjects(bg, SessionProjectsReq{Session: s})
		if err != nil || len(ps) != 1 || ps[0].Label != want {
			t.Fatalf("%+v %v, want %s", ps, err, want)
		}
	}
}

func TestMovedRepositoryLeaves(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	s := pn.session(nb, "sub")
	pn.sees(na, "sub")
	dir := pn.dir(nb)
	if err := os.Rename(dir, dir+"-moved"); err != nil {
		t.Fatal(err)
	}
	pn.sees(na)
	if got := pn.info(nb).Problem; !strings.Contains(got, "gone or was moved") {
		t.Fatalf("problem %q", got)
	}
	if _, err := nb.d.send(bg, SendReq{FromSession: s.ID, Project: "to a", To: ProjectToAll, Text: "x"}); err == nil {
		t.Fatal("sent from a session that left")
	}
	if err := os.Rename(dir+"-moved", dir); err != nil {
		t.Fatal(err)
	}
	pn.sees(na, "sub")
}

func TestHiddenSessionNeitherSendsNorGets(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	target := pn.sees(na, "to")[0]
	if _, err := na.d.send(bg, SendReq{FromSession: from.ID, Project: "to b", To: target.ID, Text: "before"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the message", func() bool { return pn.unread(nb, to) == 1 })
	if _, err := nb.d.hideSession(bg, ProjectSessionReq{Session: to.ID}); err != nil {
		t.Fatal(err)
	}
	pn.sees(na)
	if n := pn.unread(nb, to); n != 0 {
		t.Fatalf("a hidden session gets %d messages", n)
	}
	if _, err := nb.d.send(bg, SendReq{FromSession: to.ID, Project: "to a", To: ProjectToAll, Text: "x"}); userText(err) != textHiddenSession {
		t.Fatal(err)
	}
	ps, err := nb.d.sessionProjects(bg, SessionProjectsReq{Session: to.ID})
	if err != nil || len(ps) != 1 || !ps[0].Hidden || len(ps[0].Sessions) != 0 {
		t.Fatalf("%+v %v", ps, err)
	}
	if own := pn.info(nb).OwnSessions; len(own) != 1 || !own[0].Hidden {
		t.Fatalf("%+v", own)
	}
	if _, err := nb.d.showSession(bg, ProjectSessionReq{Session: "to"}); err != nil {
		t.Fatal(err)
	}
	if again := pn.sees(na, "to")[0]; again.ID != target.ID {
		t.Fatal("the session came back as another")
	}
	if n := pn.unread(nb, to); n != 1 {
		t.Fatalf("%d messages after it was shown again", n)
	}
}

// hidden returns the sessions of n that are hidden from projects, sorted.
func (n *node) hidden() []string {
	n.t.Helper()
	h, err := n.d.store.HiddenSessions()
	if err != nil {
		n.t.Fatal(err)
	}
	return slices.Sorted(maps.Keys(h))
}

func (n *node) hide(id string) {
	n.t.Helper()
	if _, err := n.d.hideSession(bg, ProjectSessionReq{Session: id}); err != nil {
		n.t.Fatal(err)
	}
}

// TestHiddenConversationStaysHidden: a conversation the user hid goes on in
// the session of another process, and one a hidden session left is resumed.
func TestHiddenConversationStaysHidden(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	first := n.hook(claudeStart(5301, "c-e", "startup"))
	n.hide(first.ID)
	n.hook(claudeEnd(5301, "c-e", "other"))

	taken := n.hook(claudeStart(5302, "c-l", "startup"))
	if slices.Contains(n.hidden(), taken.ID) {
		t.Fatal("a new conversation starts hidden")
	}
	n.hook(claudeEnd(5302, "c-l", "resume"))
	if got := n.hook(claudeStart(5302, "c-e", "resume")); got.ID != taken.ID || !slices.Contains(n.hidden(), got.ID) {
		t.Fatalf("session %s goes on with the hidden conversation, hidden are %v", got.ID, n.hidden())
	}

	n.hook(claudeEnd(5302, "c-e", "clear"))
	n.hook(claudeStart(5302, "c-m", "clear"))
	n.hook(claudeEnd(5302, "c-m", "other"))
	again := n.hook(claudeStart(5303, "c-e", "resume"))
	if !slices.Contains(n.hidden(), again.ID) {
		t.Fatal("the conversation came back after its session had gone on with another")
	}

	if _, err := n.d.showSession(bg, ProjectSessionReq{Session: again.ID}); err != nil {
		t.Fatal(err)
	}
	n.hook(claudeEnd(5303, "c-e", "other"))
	if shown := n.hook(claudeStart(5304, "c-e", "resume")); slices.Contains(n.hidden(), shown.ID) {
		t.Fatal("the conversation is hidden again after the user undid it")
	}
}

// TestHiddenConversationOutlivesItsSession: the hidden session went on with
// another conversation, so none has the first one when it is resumed.
func TestHiddenConversationOutlivesItsSession(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	s := n.hook(claudeStart(5311, "c-1", "startup"))
	n.hide(s.ID)
	n.hook(claudeEnd(5311, "c-1", "clear"))
	n.hook(claudeStart(5311, "c-2", "clear"))
	n.hook(claudeEnd(5311, "c-2", "other"))
	got := n.hook(claudeStart(5312, "c-1", "resume"))
	if got.ID == s.ID || !slices.Contains(n.hidden(), got.ID) {
		t.Fatalf("session %s has the hidden conversation, hidden are %v", got.ID, n.hidden())
	}
}

// TestHideCoversOpenCopies: the conversation is open in two processes at once.
func TestHideCoversOpenCopies(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	a := n.hook(claudeStart(5321, "c-e", "startup"))
	b := n.hook(claudeStart(5322, "c-e", "resume"))
	if a.ID == b.ID {
		t.Fatal("both processes have one session")
	}
	want := []string{a.ID, b.ID}
	slices.Sort(want)
	n.hide(a.ID)
	if h := n.hidden(); !slices.Equal(h, want) {
		t.Fatalf("hidden are %v, want %v", h, want)
	}
	if _, err := n.d.showSession(bg, ProjectSessionReq{Session: b.ID}); err != nil {
		t.Fatal(err)
	}
	if h := n.hidden(); len(h) != 0 {
		t.Fatalf("hidden are %v after the user undid it", h)
	}
}

// TestHideTakesTheSessionShown: another session has the ID of the one the
// user names as its name.
func TestHideTakesTheSessionShown(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	ids := []string{n.register(t.TempDir()).ID, n.register(t.TempDir()).ID}
	slices.Sort(ids)
	liar, meant := n.stored(ids[0]), ids[1]
	liar.Name = n.d.deviceName() + "/" + meant
	if err := n.d.store.UpsertSession(liar); err != nil {
		t.Fatal(err)
	}
	if _, err := n.d.adminHideSession(bg, ProjectSessionReq{Session: meant}); err != nil {
		t.Fatal(err)
	}
	if h := n.hidden(); !slices.Equal(h, []string{meant}) {
		t.Fatalf("hidden are %v, want %s", h, meant)
	}
	n.hide(liar.ID)
	if _, err := n.d.showSession(bg, ProjectSessionReq{Session: meant}); err != nil {
		t.Fatal(err)
	}
	if h := n.hidden(); !slices.Equal(h, []string{liar.ID}) {
		t.Fatalf("hidden are %v, want %s", h, liar.ID)
	}
	if _, err := n.d.rename(bg, RenameReq{Session: liar.ID, Name: meant}); userText(err) == "" {
		t.Fatal("a session took the ID of another as its name")
	}
}

// TestFolderThatBecameSymlink: the folder a session runs in is replaced by a
// link into the project.
func TestFolderThatBecameSymlink(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	nb := pn.b.nodes[0]
	dir := mkdirIn(t, t.TempDir(), "elsewhere")
	nb.register(dir)
	in := pn.session(nb, "in")
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pn.dir(nb), dir); err != nil {
		t.Fatal(err)
	}
	if own := pn.info(nb).OwnSessions; len(own) != 1 || own[0].ID != in.ID {
		t.Fatalf("%+v", own)
	}
}

// TestAgentCannotUnhide: the socket agents use has a way to hide a session
// and none to undo it.
func TestAgentCannotUnhide(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	s := n.register(t.TempDir())
	sock, _ := serveNode(t, n, nil)
	if code, msg := call(t, sock, http.MethodPost, PathProjectHide, ProjectSessionReq{Session: s.ID}, nil); code != http.StatusOK {
		t.Fatalf("hide: %d %s", code, msg)
	}
	for _, path := range []string{PathProjectShow, PathProjects + "/unhide", PathProjects + "/x/" + ProjectStepScope} {
		if code, _ := call(t, sock, http.MethodPost, path, ProjectSessionReq{Session: s.ID}, nil); code != http.StatusNotFound {
			t.Errorf("%s on daemon.sock: %d", path, code)
		}
	}
	if hidden, err := n.d.store.HiddenSessions(); err != nil || !hidden[s.ID] {
		t.Fatalf("%v %v", hidden, err)
	}
}

func TestListNeverNamesMachineOrFolder(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"betabox"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	ls := pn.session(nb, "sub")
	bare := pn.session(nb, "bare")
	s, _, err := nb.d.store.Session(bare.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.Name = "betabox/" + s.ID[:8] // the name of last resort
	if err := nb.d.store.UpsertSession(s); err != nil {
		t.Fatal(err)
	}
	pn.sees(na, "sub", "session")
	b, err := json.Marshal(pn.members(na)[pn.self(nb)].Sessions)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"betabox", pn.dir(nb), filepath.Base(filepath.Dir(pn.dir(nb))), ls.ID, bare.ID, bare.ID[:8]} {
		if strings.Contains(string(b), secret) {
			t.Errorf("the list has %q: %s", secret, b)
		}
	}
}

func TestSameNamesAreNumbered(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "delta"})
	na := pn.a.nodes[0]
	nb, nd := pn.b.nodes[0], pn.b.nodes[1]
	pn.session(nd, "atlas")
	pn.session(nb, "atlas")
	got := pn.sees(na, "atlas", "atlas (2)")
	rows := pn.members(na)
	for _, s := range got {
		want := nb
		if s.Name == "atlas (2)" {
			want = nd // it joined later
		}
		if rows[pn.self(want)].Sessions[0].ID != s.ID {
			t.Fatalf("%s is not on %s", s.Name, want.name)
		}
	}
	// A session that is really called so keeps its name.
	pn.session(nb, "atlas (2)")
	pn.sees(na, "atlas", "atlas (2)", "atlas (3)")
}

// TestNewSessionIsListedAtOnce: before any call of a tool, and again after a
// restart of the daemon.
func TestNewSessionIsListedAtOnce(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	old, err := nb.d.register(bg, Register{HarnessPID: 71, Harness: "claude-code", Workdir: mkdirIn(t, pn.dir(nb), "old"), MCPPID: 72})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nb.d.register(bg, Register{HarnessPID: 73, Harness: "claude-code", Workdir: mkdirIn(t, pn.dir(nb), "new"), MCPPID: 74, Projects: true}); err != nil {
		t.Fatal(err)
	}
	id := pn.sees(na, "new")[0].ID
	if own := pn.info(nb).OwnSessions; len(own) != 2 || !own[slices.IndexFunc(own, func(o ProjectOwnSession) bool { return o.ID == old.ID })].Restart {
		t.Fatalf("%+v", own)
	}
	lists := len(pn.ps.headers(project.KindSessions, pn.self(na)))
	nb.restart()
	eventually(t, "a list after the restart", func() bool { return len(pn.ps.headers(project.KindSessions, pn.self(na))) > lists })
	if got := pn.sees(na, "new")[0].ID; got != id {
		t.Fatal("another ID after a restart")
	}
}

func mkdirIn(t *testing.T, dir, sub string) string {
	t.Helper()
	d := filepath.Join(dir, sub)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestListsAreRare: an unchanged list is not sent again, and a change waits
// for the gap.
func TestListsAreRare(t *testing.T) {
	pn := projectOf(t, func(c *config) { c.projectListGap = 700 * time.Millisecond }, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	start := time.Now()
	before := len(pn.ps.headers(project.KindSessions, pn.self(na)))
	for i := range 5 {
		pn.session(nb, "s"+string(rune('a'+i)))
		time.Sleep(50 * time.Millisecond)
	}
	pn.sees(na, "sa", "sb", "sc", "sd", "se")
	time.Sleep(300 * time.Millisecond)
	if n, most := len(pn.ps.headers(project.KindSessions, pn.self(na)))-before, int(time.Since(start)/(700*time.Millisecond))+1; n > most {
		t.Fatalf("%d lists, at most %d", n, most)
	}
}

// TestOldListIsIgnored: a list the relay serves again, or for another
// machine, changes nothing.
func TestOldListIsIgnored(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "delta"})
	na, nb, nd := pn.a.nodes[0], pn.b.nodes[0], pn.b.nodes[1]
	pn.session(nb, "one")
	pn.sees(na, "one")
	pair := [2]project.MemberID{pn.self(nb), pn.self(na)}
	var old project.Envelope
	pn.ps.set(func() { old = pn.ps.all[pn.id].sessions[pair] })
	pn.session(nb, "two")
	pn.sees(na, "one", "two")
	pn.ps.set(func() { pn.ps.all[pn.id].sessions[pair] = old })
	if err := na.d.fetchSessionList(bg, pn.id, pn.self(nb)); err != nil {
		t.Fatal(err)
	}
	pn.sees(na, "one", "two")
	if !pn.statements(na).accepts(0, pn.self(nb)) {
		t.Fatal("the relay had an honest machine blocked")
	}
	pn.ps.set(func() { pn.ps.all[pn.id].sessions[[2]project.MemberID{pn.self(nd), pn.self(na)}] = old })
	if err := na.d.fetchSessionList(bg, pn.id, pn.self(nd)); err != nil {
		t.Fatal(err)
	}
	if n := len(pn.members(na)[pn.self(nd)].Sessions); n != 0 {
		t.Fatalf("delta has %d sessions of beta", n)
	}
}

const (
	stepState = "GET GET " + api.PathProjects + "/{id}"
	stepList  = "GET GET " + api.PathProjects + "/{id}/sessions/{member}"
)

// failing has the relay fail step for n while fail says so.
func (pn *projNet) failing(n *node, step string, ans linkAnswer, fail func() bool) {
	pn.ps.set(func() {
		pn.ps.hook = func(s string, dev devicekey.ID) *linkAnswer {
			if s == step && dev == n.id && fail() {
				return &ans
			}
			return nil
		}
	})
}

func TestSessionListReadAgain(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	var asked atomic.Int32
	pn.failing(na, stepList, linkAnswer{code: api.CodeUnavailable}, func() bool { return asked.Add(1) <= 3 })
	pn.session(nb, "one")
	pn.sees(na, "one")
}

// TestSessionListOfNewMachine: the event of a list comes before the add of
// its machine is known, and none follows.
func TestSessionListOfNewMachine(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha"}, []string{"beta", "delta"})
	pn.setUp(true, true)
	na, nd := pn.a.nodes[0], pn.b.nodes[1]
	pn.settled()
	var held atomic.Bool
	held.Store(true)
	pn.failing(na, stepState, linkAnswer{code: api.CodeUnavailable}, held.Load)
	pn.session(nd, "d1")
	pn.join(nd)
	// Its list for alpha is there and asked for, and alpha knows no delta.
	eventually(t, "the list", func() bool { return len(pn.ps.headers(project.KindSessions, pn.self(na))) > 1 })
	na.d.fetchListed(bg, pn.id+"/"+pn.self(nd).String())
	held.Store(false)
	pn.sees(na, "d1")
}

func TestSessionListsAfterStop(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	eventually(t, "quiet", func() bool { return pn.quietFor(300 * time.Millisecond) })
	setStop(t, na, true)
	pn.session(nb, "one")
	eventually(t, "quiet in the stop", func() bool { return pn.quietFor(300 * time.Millisecond) })
	pn.sees(na)
	setStop(t, na, false)
	na.d.requestChainSync()
	pn.sees(na, "one")
}

// TestMaintenanceReadsSessionLists: an event the relay lost costs one round.
func TestMaintenanceReadsSessionLists(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	pn.quiet(true)
	had := len(pn.ps.headers(project.KindSessions, pn.self(na)))
	pn.session(nb, "one")
	eventually(t, "the list", func() bool { return len(pn.ps.headers(project.KindSessions, pn.self(na))) > had })
	na.d.maintenance(bg)
	pn.sees(na, "one")
}

func TestListsOfWaitingMessagesFirst(t *testing.T) {
	d := newNet(t, "alpha").nodes[0].d
	if err := d.store.PutProjectSent(store.ProjectSent{ID: "m", Project: "p5", FromSession: "s", FromSID: "f", FromName: "n", How: project.HowSession, Name: "x",
		Text: "hi", CreatedAt: d.nowSecond(), Copies: []store.ProjectCopy{{ID: "m", Member: project.MemberID{1}}}}); err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for i := range 20 {
		keys[fmt.Sprintf("p%d/m", i)] = true
	}
	if got := d.nextList(keys); got != "p5/m" {
		t.Fatal(got)
	}
}

// TestProjectSyncOnPolling: a poll that finds nothing sends no event at all.
func TestProjectSyncOnPolling(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	pn.b.tweak = func(c *config) { c.transports = []relay.Transport{relay.TransportPoll} }
	nb.restart()
	eventually(t, "a connection", nb.d.connected)
	pn.session(nb, "one")
	pn.sees(na, "one")
}

// TestResumedCodexTakesPart: a Codex session whose falar mcp was from before
// projects is resumed, and its next falar mcp starts only with its first call.
func TestResumedCodexTakesPart(t *testing.T) {
	var gone atomic.Bool
	pn := projectOf(t, func(c *config) { c.pidAlive = func(pid int) bool { return pid != 6000 && pid != 6001 || !gone.Load() } },
		[]string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	x := pn.codex(nb, "x", thread1)
	if _, err := nb.d.register(bg, Register{HarnessPID: 6000, Harness: api.HarnessCodex, HarnessSessionID: thread1,
		Workdir: filepath.Join(pn.dir(nb), "x"), MCPPID: 6001}); err != nil {
		t.Fatal(err)
	}
	if own := pn.info(nb).OwnSessions; len(own) != 1 || !own[0].Restart {
		t.Fatalf("%+v", own)
	}
	gone.Store(true)
	nb.d.checkSessions(bg)
	e := codexEvent(HookSessionStart, thread1)
	e.HarnessPID, e.Source, e.Workdir = 7000, "resume", filepath.Join(pn.dir(nb), "x")
	if s := nb.hook(e); s.ID != x.falar {
		t.Fatalf("%+v", s)
	}
	pn.sees(na, "x")
}

// TestHiddenThenEndedIsNotListed: a session hidden and ended between two lists
// is not in the next one as away.
func TestHiddenThenEndedIsNotListed(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	nb := pn.b.nodes[0]
	s := pn.session(nb, "to")
	pn.sees(pn.a.nodes[0], "to")
	nb.d.projMu.Lock() // holds up the list loop, for which the session is open
	defer nb.d.projMu.Unlock()
	p, snap := pn.stored(nb), nb.d.projectSnapshot()
	snap.hidden, snap.live = map[string]bool{s.ID: true}, nil
	for range 2 { // the second time without the mark, which goes when the session cannot come back
		if list, err := nb.d.updateOwnSessions(p, snap); err != nil || len(list) != 0 {
			t.Fatalf("listed %+v %v", list, err)
		}
		snap.hidden = nil
	}
}
