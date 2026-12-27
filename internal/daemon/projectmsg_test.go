package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/project"
)

// asking is the context of a request of a falar mcp that knows projects.
var asking = context.WithValue(bg, projectsKey{}, true)

func (pn *projNet) unread(n *node, s LocalSession) int {
	pn.t.Helper()
	res, err := n.d.unread(asking, UnreadReq{Session: s.ID})
	if err != nil {
		pn.t.Fatal(err)
	}
	return res.Unread
}

func (pn *projNet) read(n *node, session string) []InMessage {
	pn.t.Helper()
	res, err := n.d.read(asking, ReadReq{Session: session})
	if err != nil {
		pn.t.Fatal(err)
	}
	return res.Messages
}

// gets waits for one message of session and reads it.
func (pn *projNet) gets(n *node, s LocalSession, text string) InMessage {
	pn.t.Helper()
	eventually(pn.t, s.Name+" to get "+text, func() bool { return pn.unread(n, s) > 0 })
	ms := pn.read(n, s.ID)
	if len(ms) != 1 || ms[0].Text != text {
		pn.t.Fatalf("got %+v, want %q", ms, text)
	}
	return ms[0]
}

func (pn *projNet) label(n *node) string { return pn.stored(n).Label }

func (pn *projNet) send(n *node, s LocalSession, to, text string, files ...string) SendRes {
	pn.t.Helper()
	res, err := n.d.send(bg, SendReq{FromSession: s.ID, Project: pn.label(n), To: to, Text: text, Files: files})
	if err != nil {
		pn.t.Fatal(err)
	}
	return res
}

func (pn *projNet) refused(n *node, s LocalSession, to, text string, files ...string) string {
	pn.t.Helper()
	before := len(pn.sentBy(n, s))
	res, err := n.d.send(bg, SendReq{FromSession: s.ID, Project: pn.label(n), To: to, Text: text, Files: files})
	if err == nil {
		pn.t.Fatalf("sent to %q: %+v", to, res)
	}
	if after := len(pn.sentBy(n, s)); after != before {
		pn.t.Fatalf("a refused send left a message")
	}
	return userText(err)
}

func (pn *projNet) sentBy(n *node, s LocalSession) []SentMessage {
	pn.t.Helper()
	res, err := n.d.sent(asking, SentReq{Session: s.ID, Limit: 100})
	if err != nil {
		pn.t.Fatal(err)
	}
	return res.Messages
}

func (pn *projNet) record(n *node, s LocalSession, id string) SentMessage {
	pn.t.Helper()
	res, err := n.d.sent(asking, SentReq{Session: s.ID, ID: id})
	if err != nil || len(res.Messages) != 1 {
		pn.t.Fatalf("%+v %v", res, err)
	}
	return res.Messages[0]
}

func TestProjectMessage(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	pn.sees(nb, "from")
	res := pn.send(na, from, "to", "hello")
	if res.Status != SendSent || !slices.Equal(res.SentTo, []string{"to"}) {
		t.Fatalf("%+v", res)
	}
	m := pn.gets(nb, to, "hello")
	if m.Project != "to a" || m.How != ProjectHowSession || m.Others != 0 || m.FromSessionName != "from" || m.FromMachine != "" || m.FromSession == from.ID {
		t.Fatalf("%+v", m)
	}
	eventually(t, "the read acknowledgement", func() bool { return pn.record(na, from, res.ID).Status == string(store.SignedRead) })
	back := pn.send(nb, to, m.FromSession, "answer")
	pn.gets(na, from, "answer")
	eventually(t, "the record of the answer", func() bool { return pn.record(nb, to, back.ID).Read == 1 })
	if got := pn.refused(na, from, "to", "hello"); !strings.HasPrefix(got, "duplicate message") {
		t.Fatal(got)
	}
	if got := pn.refused(na, from, "nobody", "hello"); !strings.Contains(got, `no session "nobody"`) {
		t.Fatal(got)
	}
	for _, r := range []SendReq{{To: "to", Link: "x"}, {}} {
		r.FromSession, r.Project, r.Text = from.ID, "to b", "x"
		if _, err := na.d.send(bg, r); err == nil {
			t.Fatalf("%+v was sent", r)
		}
	}
	outside := na.register(t.TempDir())
	if got := pn.refused(na, outside, "to", "x"); got != userText(errNotInProject("to b")) {
		t.Fatal(got)
	}
}

func TestAllIsASnapshot(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "delta"})
	na, nb, nd := pn.a.nodes[0], pn.b.nodes[0], pn.b.nodes[1]
	from := pn.session(na, "from")
	b1, b2, d1 := pn.session(nb, "b1"), pn.session(nb, "b2"), pn.session(nd, "d1")
	pn.sees(na, "b1", "b2", "d1")
	res := pn.send(na, from, ProjectToAll, "hello")
	if len(res.SentTo) != 3 {
		t.Fatalf("%+v", res)
	}
	late := pn.session(nb, "late")
	pn.sees(na, "b1", "b2", "d1", "late")
	for _, x := range []struct {
		n *node
		s LocalSession
	}{{nb, b1}, {nb, b2}, {nd, d1}} {
		if m := pn.gets(x.n, x.s, "hello"); m.How != ProjectHowAll || m.Others != 2 {
			t.Fatalf("%+v", m)
		}
	}
	if n := pn.unread(nb, late); n != 0 {
		t.Fatalf("a session opened later has %d messages", n)
	}
	// Two envelopes, one message.
	if n := len(pn.ps.headers(project.KindText, pn.self(nb))) + len(pn.ps.headers(project.KindText, pn.self(nd))); n != 2 {
		t.Fatalf("%d envelopes", n)
	}
	eventually(t, "all reads", func() bool { return pn.record(na, from, res.ID).Read == 3 })
	if ms := pn.sentBy(na, from); len(ms) != 1 || ms[0].ID != res.ID || ms[0].How != ProjectHowAll {
		t.Fatalf("%+v", ms)
	}
}

// TestAcksNameSessions: a read acknowledgement counts for the session that
// read, not for the others that have the same message.
func TestAcksNameSessions(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, b1 := pn.session(na, "from"), pn.session(nb, "b1")
	pn.session(nb, "b2")
	pn.sees(na, "b1", "b2")
	res := pn.send(na, from, ProjectToAll, "hello")
	pn.gets(nb, b1, "hello")
	eventually(t, "one read", func() bool { return pn.record(na, from, res.ID).Read > 0 })
	m := pn.record(na, from, res.ID)
	if m.Delivered != 2 || m.Read != 1 || m.Status != string(store.SignedDelivered) || !m.ReadAt.IsZero() {
		t.Fatalf("%+v", m)
	}
	sent, _, err := na.d.store.ProjectSentByID(res.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sent.Copies[0].Sessions {
		if (s.Name == "b1") == s.ReadAt.IsZero() {
			t.Fatalf("%+v", s)
		}
	}
}

func at(min int) time.Time { return time.Date(2026, 12, 27, 10, min, 0, 0, time.UTC) }

func freeList(infos ...listedSession) []listedSession {
	for i := range infos {
		infos[i].member, infos[i].name, infos[i].usable, infos[i].counter = project.MemberID{byte(i)}, infos[i].info.Name, true, 1
	}
	return infos
}

func listedAs(name, status string, since int, wake bool) listedSession {
	return listedSession{info: project.SessionInfo{ID: strings.Repeat(name[:1], 32), Name: name, Status: status, Since: at(since), CanWake: wake}}
}

func pickFree(t *testing.T, d *daemon, files bool, list []listedSession) string {
	t.Helper()
	how, out, err := d.projectRecipients(store.Project{ID: "p"}, ProjectToFree, list, files)
	if err != nil {
		return userText(err)
	}
	if how != project.HowFree || len(out) != 1 {
		t.Fatalf("%s %+v", how, out)
	}
	d.projPicked["p/"+out[0].info.ID] = out[0].counter
	return out[0].name
}

func freeDaemon() *daemon { return &daemon{projPicked: map[string]uint64{}} }

func TestFreePicksLongestIdleThatCanWake(t *testing.T) {
	d := freeDaemon()
	list := freeList(listedAs("a", project.StatusIdle, 5, true), listedAs("b", project.StatusIdle, 1, false), listedAs("c", project.StatusIdle, 3, true),
		listedAs("d", project.StatusActive, 0, false), listedAs("e", project.StatusOffline, 0, false))
	for _, want := range []string{"c", "a", "d"} { // one picked is not idle any more
		if got := pickFree(t, d, false, list); got != want {
			t.Fatalf("picked %s, want %s", got, want)
		}
	}
	for i := range list { // its machine told again who is idle
		list[i].counter = 2
	}
	if got := pickFree(t, d, false, list); got != "c" {
		t.Fatalf("picked %s from a new list", got)
	}
	list[0].files = true
	if got := pickFree(t, freeDaemon(), true, list); got != "a" {
		t.Fatalf("picked %s for files", got)
	}
	list[2].usable = false
	if got := pickFree(t, freeDaemon(), false, list); got != "a" {
		t.Fatalf("picked %s whose machine's key is too old", got)
	}
}

func TestFreePrefersWorkingOverSleeping(t *testing.T) {
	list := freeList(listedAs("a", project.StatusIdle, 1, false), listedAs("b", project.StatusActive, 5, false))
	if got := pickFree(t, freeDaemon(), false, list); got != "b" {
		t.Fatalf("picked %s", got)
	}
}

func TestFreePicksWorkingThatCanWakeFirst(t *testing.T) {
	d := freeDaemon()
	list := freeList(listedAs("a", project.StatusActive, 0, false), listedAs("b", project.StatusActive, 4, true), listedAs("c", project.StatusActive, 2, true),
		listedAs("d", project.StatusIdle, 6, true), listedAs("e", project.StatusActive, 1, false), listedAs("f", project.StatusIdle, 0, false))
	// Then again one that can be woken, before the two that may fall asleep.
	for _, want := range []string{"d", "c", "b", "c"} {
		if got := pickFree(t, d, false, list); got != want {
			t.Fatalf("picked %s, want %s", got, want)
		}
	}
	list = slices.DeleteFunc(list, func(l listedSession) bool { return l.info.Status == project.StatusActive && l.info.CanWake })
	for _, want := range []string{"a", "e", "a"} { // d was picked, so it may be in its gap by now
		if got := pickFree(t, d, false, list); got != want {
			t.Fatalf("picked %s, want %s without the ones that can be woken", got, want)
		}
	}
}

// TestFreeSkipsSessionInItsGap: a session that works because it was woken
// cannot be woken again right after its turn, and the list says so while the
// turn still runs. A message to free goes to one that can.
func TestFreeSkipsSessionInItsGap(t *testing.T) {
	rig, pn := wakeProject(t)
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from := pn.session(na, "from")
	woken := pn.codex(nb, "woken", thread1)
	woken.send(HookUserPromptSubmit)
	lists := func(name, status string, wake bool) {
		t.Helper()
		eventually(t, fmt.Sprintf("%s to be %s, can wake %v", name, status, wake), func() bool {
			return slices.ContainsFunc(pn.info(na).Sessions, func(s ProjectSession) bool { return s.Name == name && s.Status == status && s.CanWake == wake })
		})
	}
	lists("woken", project.StatusActive, true) // its user started this turn
	woken.idle()
	lists("woken", project.StatusIdle, true)
	pn.send(na, from, "woken", "a short task")
	eventually(t, "the wake", func() bool { return rig.runCount() == 1 })
	woken.noticeTurn()
	lists("woken", project.StatusActive, false)
	pn.read(nb, woken.falar)
	rig.clk.add(time.Second) // later, so that it is not the one that works longest
	working := pn.codex(nb, "working", thread2)
	working.send(HookUserPromptSubmit)
	lists("working", project.StatusActive, true)
	pn.send(na, from, ProjectToFree, "for the one at work")
	eventually(t, "the message", func() bool { return pn.unread(nb, LocalSession{ID: working.falar}) == 1 })
	rig.clk.add(firstWakeGap)
	lists("woken", project.StatusActive, true)
}

func TestFreeWithNobodySendsNothing(t *testing.T) {
	list := freeList(listedAs("a", project.StatusIdle, 1, false), listedAs("b", project.StatusOffline, 5, true))
	if got := pickFree(t, freeDaemon(), false, list); got != textNobodyFree {
		t.Fatal(got)
	}
	busy := freeList(listedAs("a", project.StatusActive, 1, false))
	if got := pickFree(t, freeDaemon(), true, busy); got != textProjectNoFiles {
		t.Fatal(got)
	}
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na := pn.a.nodes[0]
	from := pn.session(na, "from")
	if got := pn.refused(na, from, ProjectToFree, "x"); got != textNobodyFree {
		t.Fatal(got)
	}
	if got := pn.refused(na, from, ProjectToAll, "x"); got != textNobodyThere {
		t.Fatal(got)
	}
	if n := len(pn.ps.headers(project.KindText, pn.self(pn.b.nodes[0]))); n != 0 {
		t.Fatalf("%d messages", n)
	}
}

func TestNameFindsOpenSessionOnAnyMachine(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "delta"})
	na, nb, nd := pn.a.nodes[0], pn.b.nodes[0], pn.b.nodes[1]
	from, old := pn.session(na, "from"), pn.session(nb, "lead")
	pn.sees(na, "lead")
	if _, err := nb.d.endSession(bg, old.ID); err != nil {
		t.Fatal(err)
	}
	pn.sees(na)
	now := pn.session(nd, "lead")
	pn.sees(na, "lead")
	pn.send(na, from, "lead", "hello")
	pn.gets(nd, now, "hello")
}

// TestEndedNameWaitsAndIsTakenOver: what was sent to a session that ended
// goes to the next one of its name on that machine, and to no other.
func TestEndedNameWaitsAndIsTakenOver(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, old := pn.session(na, "from"), pn.session(nb, "lead")
	pn.sees(na, "lead")
	if _, err := nb.d.endSession(bg, old.ID); err != nil {
		t.Fatal(err)
	}
	pn.sees(na)
	if ss := pn.info(na).Sessions; len(ss) != 1 || ss[0].Status != project.StatusOffline {
		t.Fatalf("%+v", ss)
	}
	res := pn.send(na, from, "lead", "hello")
	eventually(t, "the delivery", func() bool { return pn.record(na, from, res.ID).Delivered == 1 })
	other := pn.session(nb, "other")
	pn.sees(na, "other")
	if n := pn.unread(nb, other); n != 0 {
		t.Fatalf("another session has %d messages", n)
	}
	next := pn.session(nb, "deeper/lead")
	pn.gets(nb, next, "hello")
	eventually(t, "the read", func() bool { return pn.record(na, from, res.ID).Read == 1 })
}

func (pn *projNet) codex(n *node, sub, thread string) *testSession {
	pn.t.Helper()
	h := &testSession{n: n, harness: api.HarnessCodex, pid: 6000, id: thread}
	start := codexEvent(HookSessionStart, thread)
	start.Source, start.Workdir = "startup", mkdirIn(pn.t, pn.dir(n), sub)
	h.falar = n.hook(start).ID
	return h
}

func TestAllNeverWakes(t *testing.T) {
	rig, pn := wakeProject(t)
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from := pn.session(na, "from")
	x := pn.codex(nb, "x", thread1)
	x.send(HookUserPromptSubmit)
	x.idle()
	pn.sees(na, "x")
	pn.send(na, from, ProjectToAll, "one")
	s := LocalSession{ID: x.falar}
	eventually(t, "the message", func() bool { return pn.unread(nb, s) == 1 })
	nb.d.checkWake(x.falar)
	if tn := x.turn(); tn.outstanding || tn.streak != 0 || rig.runCount() != 0 {
		t.Fatalf("a message to all woke: %+v", tn)
	}
	eventually(t, "x to be free", func() bool { ss := pn.info(na).Sessions; return len(ss) == 1 && ss[0].CanWake })
	pn.send(na, from, ProjectToFree, "two")
	eventually(t, "a wake", func() bool { return rig.runCount() == 1 })
	// Not for a machine that allows no waking.
	if _, err := nb.d.scopeProject(bg, pn.id, ProjectScope{Files: true}); err != nil {
		t.Fatal(err)
	}
	x.noticeTurn()
	pn.read(nb, x.falar)
	x.idle()
	rig.clk.add(maxWakeGap)
	eventually(t, "x not to be woken any more", func() bool { ss := pn.info(na).Sessions; return len(ss) == 1 && !ss[0].CanWake })
	pn.send(na, from, "x", "three")
	eventually(t, "the message", func() bool { return pn.unread(nb, s) == 1 })
	nb.d.checkWake(x.falar)
	if tn := x.turn(); tn.outstanding || rig.runCount() != 1 {
		t.Fatalf("woken without the machine's leave: %+v", tn)
	}
}

// TestProjectMessageHoldsACodexStop: a message by name keeps a Codex turn
// going as one of the own account does, and one to all does not.
func TestProjectMessageHoldsACodexStop(t *testing.T) {
	_, pn := wakeProject(t)
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from := pn.session(na, "from")
	x := pn.codex(nb, "x", thread1)
	x.send(HookUserPromptSubmit)
	pn.sees(na, "x")
	s := LocalSession{ID: x.falar}
	pn.send(na, from, ProjectToAll, "one")
	eventually(t, "the message to all", func() bool { return pn.unread(nb, s) == 1 })
	if got := x.send(HookStop); got.Block {
		t.Fatalf("a message to all held the stop: %+v", got)
	}
	x.send(HookUserPromptSubmit)
	pn.send(na, from, "x", "two")
	eventually(t, "the message by name", func() bool { return pn.unread(nb, s) == 2 })
	if got := x.send(HookStop); !got.Block {
		t.Fatalf("a message by name did not hold the stop: %+v", got)
	}
}

// wakeProject is a project whose machines record the wakes of Codex.
func wakeProject(t *testing.T) (*wakeRig, *projNet) {
	t.Helper()
	var rigged config
	_, rig := wakeNet(t, false, func(c *config) { rigged = *c }, "unused")
	return rig, projectOf(t, func(c *config) {
		c.now, c.afterFunc, c.codexQueue = rigged.now, rigged.afterFunc, rigged.codexQueue
	}, []string{"alpha"}, []string{"beta"})
}

// TestWakeBudgetHoldsAcrossProjects: whatever the messages come over, five
// wakes in a row are all.
func TestWakeBudgetHoldsAcrossProjects(t *testing.T) {
	rig, pn := wakeProject(t)
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from := pn.session(na, "from")
	x := pn.codex(nb, "x", thread1)
	own := nb.register("/w/own")
	pn.sees(na, "x")
	x.send(HookUserPromptSubmit)
	x.idle()
	for i := range maxWakeStreak + 2 {
		if i%2 == 0 {
			pn.send(na, from, "x", fmt.Sprintf("message %d", i))
		} else {
			nb.d.dropPeers()
			if _, err := nb.d.send(bg, SendReq{FromSession: own.ID, To: x.falar, Text: fmt.Sprintf("message %d", i)}); err != nil {
				t.Fatal(err)
			}
		}
		eventually(t, "the message", func() bool { return pn.unread(nb, LocalSession{ID: x.falar}) == 1 })
		want := min(i+1, maxWakeStreak)
		eventually(t, fmt.Sprintf("wake %d", want), func() bool { nb.d.checkWake(x.falar); return rig.runCount() >= want })
		if n := rig.runCount(); n != want {
			t.Fatalf("%d wakes after %d messages", n, i+1)
		}
		if i < maxWakeStreak {
			x.noticeTurn()
		}
		pn.read(nb, x.falar)
		x.idle()
		rig.clk.add(maxWakeGap)
	}
	eventually(t, "x to be out of reach", func() bool { ss := pn.info(na).Sessions; return len(ss) == 1 && !ss[0].CanWake })
	if got := pn.refused(na, from, ProjectToFree, "x"); got != textNobodyFree {
		t.Fatal(got)
	}
}

// TestProjectRowsReachHooks: a waiting project message reaches the hooks
// under this side's label for the project and never as one of the own account.
func TestProjectRowsReachHooks(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	pn.send(na, from, "to", "hello")
	eventually(t, "the message", func() bool { return pn.unread(nb, to) == 1 })
	hs, err := nb.d.unreadHeaders(to.ID)
	if err != nil || len(hs) != 1 {
		t.Fatalf("%+v %v", hs, err)
	}
	h := hs[0]
	if h.project != nb.d.projectLabel(pn.id) || h.project == pn.id || h.how != ProjectHowSession || h.session+h.machine+h.name+h.link != "" || h.ownAccount() {
		t.Fatalf("%+v", h)
	}
	if _, err := nb.d.adminHideSession(bg, ProjectSessionReq{Session: to.ID}); err != nil {
		t.Fatal(err)
	}
	if hs, err := nb.d.unreadHeaders(to.ID); err != nil || len(hs) != 0 {
		t.Fatalf("hidden: %+v %v", hs, err)
	}
}

// TestOldMCPLosesNothing: what a falar mcp of an earlier release asks for
// holds, counts and acknowledges no project message.
func TestOldMCPLosesNothing(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from := pn.session(na, "from")
	dir := mkdirIn(t, pn.dir(nb), "to")
	reg := Register{HarnessPID: 81, Harness: "claude-code", Workdir: dir, MCPPID: 82, Projects: true}
	to, err := nb.d.register(bg, reg)
	if err != nil {
		t.Fatal(err)
	}
	pn.sees(na, "to")
	res := pn.send(na, from, "to", "hello")
	eventually(t, "the message", func() bool { return pn.unread(nb, to) == 1 })
	// A second falar mcp of the session, of the earlier release.
	if r, err := nb.d.read(bg, ReadReq{Session: to.ID}); err != nil || len(r.Messages) != 0 || r.Unread != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	reg.Projects = false
	if _, err := nb.d.register(bg, reg); err != nil {
		t.Fatal(err)
	}
	own := nb.register("/w/own")
	nb.d.dropPeers()
	if _, err := nb.d.send(bg, SendReq{FromSession: own.ID, To: to.ID, Text: "from home"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the own message", func() bool { return nb.unread(to.ID) == 1 })
	if u, err := nb.d.unread(bg, UnreadReq{Session: to.ID}); err != nil || u.Unread != 1 {
		t.Fatalf("%+v %v", u, err)
	}
	for _, ctx := range []context.Context{bg, asking} { // even a call that asks, for a session that does not take part
		r, err := nb.d.read(ctx, ReadReq{Session: to.ID})
		if err != nil || slices.ContainsFunc(r.Messages, func(m InMessage) bool { return m.Project != "" }) || r.Unread != 0 {
			t.Fatalf("%+v %v", r, err)
		}
	}
	if hs, err := nb.d.unreadHeaders(to.ID); err != nil || len(hs) != 0 {
		t.Fatalf("%+v %v", hs, err)
	}
	time.Sleep(200 * time.Millisecond)
	if m := pn.record(na, from, res.ID); m.Read != 0 || m.Delivered != 1 {
		t.Fatalf("%+v", m)
	}
	reg.Projects = true
	if _, err := nb.d.register(bg, reg); err != nil {
		t.Fatal(err)
	}
	pn.gets(nb, to, "hello")
}

func TestProjectFiles(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "delta"})
	na, nb, nd := pn.a.nodes[0], pn.b.nodes[0], pn.b.nodes[1]
	from, b1, b2 := pn.session(na, "from"), pn.session(nb, "b1"), pn.session(nb, "b2")
	d1 := pn.session(nd, "d1")
	pn.sees(na, "b1", "b2", "d1")
	if _, err := nd.d.scopeProject(bg, pn.id, ProjectScope{Wake: true}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "delta to take no files", func() bool { return !pn.members(na)[pn.self(nd)].Files })
	f := writeFile(t, t.TempDir(), "notes.txt", []byte("the content"))
	if got := pn.refused(na, from, "d1", "x", f); got != textProjectNoFiles {
		t.Fatal(got)
	}
	res := pn.send(na, from, ProjectToAll, "with a file", f)
	if len(res.SentTo) != 2 {
		t.Fatalf("%+v", res)
	}
	for _, s := range []LocalSession{b1, b2} {
		m := pn.gets(nb, s, "with a file")
		if len(m.Files) != 1 || filepath.Base(filepath.Dir(m.Files[0].Path)) != "project-"+pn.id {
			t.Fatalf("%+v", m)
		}
		if b, err := os.ReadFile(m.Files[0].Path); err != nil || string(b) != "the content" {
			t.Fatalf("%q %v", b, err)
		}
	}
	if n := pn.unread(nd, d1); n != 0 {
		t.Fatalf("delta has %d", n)
	}
	entries, err := os.ReadDir(na.dirs.Spool())
	if err != nil || len(entries) != 0 {
		t.Fatalf("the spool holds %v %v", entries, err)
	}
	eventually(t, "the blobs to go", func() bool {
		n := -1
		pn.ps.set(func() { n = len(pn.ps.blobs) })
		return n == 0
	})
}

// TestProjectPausedRefuses: every message of a paused project is refused
// with a reason, also one that waited, and the first one after it is sealed
// to a fresh key.
func TestProjectPausedRefuses(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	keyB := pn.members(na)[pn.self(nb)].Enc.KeyID()
	pause := func(a, b string) {
		var p *fakeProject
		pn.ps.set(func() {
			p = pn.ps.all[pn.id]
			p.paused = [2]string{a, b}
			pn.ps.quiet = true
		})
	}
	pause(api.PausedOther, api.PausedOwn) // no event tells of it yet
	if got := pn.refusedLate(na, from, "to", "one"); got != textPausedOther {
		t.Fatal(got)
	}
	pn.ps.set(func() { pn.ps.quiet = false; pn.ps.changed(pn.ps.all[pn.id]) })
	eventually(t, "both to know of the pause", func() bool {
		return pn.info(na).Paused == ProjectPausedOther && pn.info(nb).Paused == ProjectPausedOwn && pn.info(na).State == ProjectPaused
	})
	if got := pn.refused(na, from, "to", "two"); got != textPausedOther {
		t.Fatal(got)
	}
	pause("", "")
	pn.ps.set(func() { pn.ps.quiet = false; pn.ps.changed(pn.ps.all[pn.id]) })
	eventually(t, "the project to go on", func() bool { return pn.info(na).State == ProjectActive && pn.info(nb).State == ProjectActive })
	eventually(t, "a fresh key", func() bool { return pn.members(na)[pn.self(nb)].Enc.KeyID() != keyB })
	pn.send(na, from, "to", "three")
	pn.gets(nb, to, "three")
	for _, m := range pn.sentBy(na, from) {
		if m.Status == string(store.SignedRefused) && m.Error == "" {
			t.Fatalf("refused without a reason: %+v", m)
		}
	}
}

// refusedLate is refused for a send the relay refuses, which leaves a record.
func (pn *projNet) refusedLate(n *node, s LocalSession, to, text string) string {
	pn.t.Helper()
	_, err := n.d.send(bg, SendReq{FromSession: s.ID, Project: pn.label(n), To: to, Text: text})
	return userText(err)
}

// TestStaleKeyHoldsOnlyItsMachine: two machines change their keys while a
// third is off; what is for the third waits, the rest goes.
func TestStaleKeyHoldsOnlyItsMachine(t *testing.T) {
	clk := &testClock{}
	pn := projectOf(t, withClock(clk), []string{"alpha"}, []string{"beta", "delta"})
	na, nb, nd := pn.a.nodes[0], pn.b.nodes[0], pn.b.nodes[1]
	from, b1, d1 := pn.session(na, "from"), pn.session(nb, "b1"), pn.session(nd, "d1")
	pn.sees(na, "b1", "d1")
	idD := pn.self(nd)
	nd.stop()
	clk.add(linkMaxKeyAge + time.Hour)
	for _, n := range []*node{na, nb} {
		n.d.rotationTick(bg)
	}
	eventually(t, "beta's new key", func() bool { return clk.now().Sub(pn.members(na)[pn.self(nb)].KeySince) < time.Hour })
	res := pn.send(na, from, "d1", "for delta")
	if res.Status != SendHeld {
		t.Fatalf("%+v", res)
	}
	pn.send(na, from, "b1", "for beta")
	pn.gets(nb, b1, "for beta")
	if n := len(pn.ps.headers(project.KindText, idD)); n != 0 {
		t.Fatal("sealed to an old key")
	}
	nd.start()
	nd.d.rotationTick(bg)
	pn.gets(nd, d1, "for delta")
}

// TestBlockOnlyThatMachine: a machine that uses its counters twice is blocked
// by everyone on the other side, both people hear of it, and the project goes
// on.
func TestBlockOnlyThatMachine(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta", "delta"})
	na, ng, nb, nd := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0], pn.b.nodes[1]
	from, bad := pn.session(na, "from"), pn.session(nd, "bad")
	good := pn.session(nb, "good")
	pn.sees(nd, "from")
	pn.sees(na, "bad", "good")
	pn.send(nd, bad, "from", "one")
	pn.gets(na, from, "one")
	pn.reuseCounters(nd, na)
	pn.send(nd, bad, "from", "two")
	eventually(t, "alpha's alarm", func() bool { return len(na.warnings(warnProjectMisbehaved)) == 1 })
	if n := pn.unread(na, from); n != 0 {
		t.Fatalf("the conflicting message was taken: %d", n)
	}
	if d := na.warnings(warnProjectMisbehaved)[0].Detail; !strings.Contains(d, "machine 2") || strings.Contains(d, "delta") {
		t.Fatalf("alarm %q", d)
	}
	eventually(t, "gamma to block it too", func() bool { return !pn.statements(ng).accepts(0, pn.self(nd)) })
	for _, n := range []*node{ng, nb, nd} {
		eventually(t, n.name+"'s alarm", func() bool { return len(n.warnings(warnProjectBlocked)) == 1 })
	}
	if d := nb.warnings(warnProjectBlocked)[0].Detail; !strings.Contains(d, "machine delta") {
		t.Fatalf("beta's alarm %q", d)
	}
	pn.sees(na, "good")
	pn.send(na, from, "good", "still here")
	pn.gets(nb, good, "still here")
	pn.send(nb, good, "from", "me too")
	pn.gets(na, from, "me too")
}

// reuseCounters puts n's counters for messages to the machine to back, as a
// restored copy of its data does.
func (pn *projNet) reuseCounters(n, to *node) {
	pn.t.Helper()
	db := openRaw(pn.t, n)
	if _, err := db.Exec("UPDATE project_counters SET last = last - 1 WHERE project_id = ? AND member = ? AND dir = 'out' AND lane = 'text'",
		pn.id, pn.self(to).String()); err != nil {
		pn.t.Fatal(err)
	}
}

func TestBlockAlarmsBothSides(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "delta"})
	na, nd := pn.a.nodes[0], pn.b.nodes[1]
	na.d.projMu.Lock()
	na.d.blockForRules(pn.stored(na), pn.self(nd))
	na.d.projMu.Unlock()
	eventually(t, "both to hear of it", func() bool {
		return len(na.warnings(warnProjectMisbehaved)) == 1 && len(nd.warnings(warnProjectBlocked)) == 1 && len(pn.b.nodes[0].warnings(warnProjectBlocked)) == 1
	})
	if d := nd.warnings(warnProjectBlocked)[0].Detail; !strings.Contains(d, "this machine") {
		t.Fatal(d)
	}
}

func TestBlockingTheOnlyMachineEnds(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	na.d.projMu.Lock()
	na.d.blockForRules(pn.stored(na), pn.self(nb))
	na.d.projMu.Unlock()
	if p := pn.state(na, store.ProjectEnded); p.EndReason != endMisbehaved {
		t.Fatalf("%+v", p)
	}
	if p := pn.state(nb, store.ProjectEnded); p.EndReason != endPeerMisbehaved {
		t.Fatalf("%+v", p)
	}
}

func mustID(t *testing.T) string {
	t.Helper()
	id, err := envelope.NewID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestMachinePauseKeepsMessages: what is sent to a machine its own plan
// pauses waits, and it announces a fresh key before anything of its own.
func TestMachinePauseKeepsMessages(t *testing.T) {
	pn := projectOf(t, fastPause, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	pn.sees(nb, "from")
	old := pn.members(na)[pn.self(nb)].Enc.KeyID()
	time.Sleep(1100 * time.Millisecond) // a new key is newer by whole seconds
	nb.pause()
	res := pn.send(na, from, "to", "for later")
	if _, err := nb.d.send(bg, SendReq{FromSession: to.ID, Project: "to a", To: "from", Text: "x"}); !isPausedErr(err) {
		t.Fatal(err)
	}
	if m := pn.record(na, from, res.ID); m.Delivered != 0 {
		t.Fatalf("%+v", m)
	}
	pn.b.relay.pause(nb.id, false)
	pn.gets(nb, to, "for later")
	eventually(t, "a fresh key", func() bool { return pn.members(na)[pn.self(nb)].Enc.KeyID() != old })
	pn.send(nb, to, "from", "back")
	pn.gets(na, from, "back")
	keys, _ := nb.d.currentProjectKeys().Get(pn.id)
	if k, err := keys.Current(); err != nil || k.Public().KeyID() == old {
		t.Fatal("the key is the old one")
	}
}

// TestRefusedSendSyncsTheProject: the relay lost the project, as after the
// other account's deletion, and no event tells of it. The first send that is
// refused finds out.
func TestRefusedSendSyncsTheProject(t *testing.T) {
	for _, what := range []string{"text", "files"} {
		t.Run(what, func(t *testing.T) {
			pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
			na := pn.a.nodes[0]
			from := pn.session(na, "from")
			pn.session(pn.b.nodes[0], "to")
			pn.sees(na, "to")
			// With nothing under way, only the send can notice.
			eventually(t, "quiet", func() bool { return pn.quietFor(300 * time.Millisecond) })
			pn.ps.set(func() { delete(pn.ps.all, pn.id) })
			var files []string
			if what == "files" {
				files = []string{writeFile(t, t.TempDir(), "f.txt", []byte("x"))}
			}
			res, err := na.d.send(bg, SendReq{FromSession: from.ID, Project: "to b", To: "to", Text: "hello", Files: files})
			if (err == nil) != (what == "files") {
				t.Fatalf("%+v %v", res, err)
			}
			if p := pn.state(na, store.ProjectEnded); p.EndReason != endMissing {
				t.Fatalf("%+v", p)
			}
			if len(na.warnings(warnProjectEndedRelay)) != 1 {
				t.Fatal("nobody is told")
			}
			if ms := pn.sentBy(na, from); len(ms) != 1 || ms[0].Error == "" {
				t.Fatalf("%+v", ms)
			}
		})
	}
}

// quietFor reports whether no request about a project came for d.
func (pn *projNet) quietFor(d time.Duration) bool {
	total := func() (n int) {
		pn.ps.set(func() {
			for _, c := range pn.ps.posts {
				n += c
			}
		})
		return n
	}
	before := total()
	time.Sleep(d)
	return total() == before
}

// TestRefusalsDoNotLoop: a relay that refuses every request about a project
// but shows it as active is not asked again and again.
func TestRefusalsDoNotLoop(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from := pn.session(na, "from")
	pn.session(nb, "to")
	pn.sees(na, "to")
	eventually(t, "quiet", func() bool { return pn.quietFor(300 * time.Millisecond) })
	reads, state := 0, "GET GET "+api.PathProjects+"/{id}"
	pn.ps.set(func() {
		pn.ps.quiet = true
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			switch {
			case dev != na.id:
			case step == state:
				pn.ps.set(func() { reads++ })
			case !strings.HasPrefix(step, "GET"):
				return &linkAnswer{code: api.CodeForbidden}
			}
			return nil
		}
	})
	pn.session(na, "more") // changes the list, which is tried at every gap
	pn.refusedLate(na, from, "to", "hello")
	if _, err := na.d.scopeProject(bg, pn.id, ProjectScope{Wake: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := na.d.keepProject(bg, pn.id); err == nil {
		t.Fatal("kept")
	}
	time.Sleep(time.Second)
	n := 0
	pn.ps.set(func() { n = reads })
	if n == 0 || n > 8 {
		t.Fatalf("the state was read %d times", n)
	}
	time.Sleep(500 * time.Millisecond)
	pn.ps.set(func() { n = reads - n })
	if n != 0 {
		t.Fatalf("read %d more times without a cause", n)
	}
}

// TestRefusedProjectSendCanBeRepeated: a message nobody got is no duplicate.
func TestRefusedProjectSendCanBeRepeated(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	var asked atomic.Int32
	pn.failing(na, api.ProjectStepMessages, linkAnswer{code: api.CodeRateLimited, retryAfter: 1}, func() bool { return asked.Add(1) == 1 })
	pn.refusedLate(na, from, "to", "hello")
	pn.send(na, from, "to", "hello")
	eventually(t, "the message", func() bool { return pn.unread(nb, to) == 1 })
	if got := pn.refused(na, from, "to", "hello"); !strings.Contains(got, "duplicate") {
		t.Fatal(got)
	}
}

// TestNewMessageIsPostedOnce: while the request posts a message, the loop
// leaves it alone.
func TestNewMessageIsPostedOnce(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	var posts atomic.Int32
	pn.failing(na, api.ProjectStepMessages, linkAnswer{}, func() bool {
		if posts.Add(1) == 1 {
			for range 10 { // the loop runs every 20 ms
				wakeUp(na.d.projWake)
				time.Sleep(20 * time.Millisecond)
			}
		}
		return false
	})
	if res := pn.send(na, from, "to", "hello"); res.Status != SendSent {
		t.Fatalf("%+v", res)
	}
	eventually(t, "the message", func() bool { return pn.unread(nb, to) == 1 })
	if n := posts.Load(); n != 1 {
		t.Fatalf("posted %d times", n)
	}
}

// TestProjectSendFromRevokedMachine: a machine whose token the relay refuses
// is told so, and does not post again.
func TestProjectSendFromRevokedMachine(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	ng, nb := pn.a.nodes[1], pn.b.nodes[0]
	from := pn.session(ng, "from")
	pn.session(nb, "to")
	pn.sees(ng, "to")
	var asked atomic.Int32
	pn.failing(ng, api.ProjectStepMessages, linkAnswer{code: api.CodeUnauthorized}, func() bool { asked.Add(1); return true })
	pn.refusedLate(ng, from, "to", "one") // the relay says so first
	if ms := pn.sentBy(ng, from); asked.Load() != 1 || len(ms) != 1 || ms[0].Status != string(store.SignedRefused) {
		t.Fatalf("%d posts, %+v", asked.Load(), ms)
	}
	ng.d.markRevoked()
	if got := pn.refused(ng, from, "to", "two"); got != StateTokenRevoked {
		t.Fatal(got)
	}
}
