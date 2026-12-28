package daemon

import (
	"crypto/ed25519"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/internal/projdir"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/project"
)

// projNet is two accounts whose first machines set up a project: a invites,
// b redeems. Every machine has a folder for it.
type projNet struct {
	t    *testing.T
	a, b *testNet
	ps   *fakeProjects
	id   string
	dirs map[*node]string
	// seeds are the signing seeds of the machines, kept past the end of a
	// membership for tests that act as a removed one.
	seeds map[*node]devicekey.Seed
	// suffix keeps the labels of a second project apart.
	suffix string
}

func newProjNet(t *testing.T, tweak func(*config), as, bs []string) *projNet {
	t.Helper()
	pn := &projNet{t: t, a: newNetWith(t, tweak, as...), b: newNetWith(t, tweak, bs...), dirs: map[*node]string{}, seeds: map[*node]devicekey.Seed{}}
	shareProjects(pn.a, pn.b)
	pn.ps = pn.a.relay.projectSet()
	return pn
}

// projectOf returns a net whose project is active on the first machine of
// each side, and joined by all the others.
func projectOf(t *testing.T, tweak func(*config), as, bs []string) *projNet {
	t.Helper()
	pn := newProjNet(t, tweak, as, bs)
	pn.setUp(true, true)
	for _, n := range append(slices.Clone(pn.a.nodes[1:]), pn.b.nodes[1:]...) {
		pn.join(n)
	}
	pn.settled()
	for _, n := range pn.nodes() {
		sl, _ := n.d.currentProjectKeys().Get(pn.id)
		pn.seeds[n] = sl.Seed
	}
	return pn
}

func (pn *projNet) dir(n *node) string {
	pn.t.Helper()
	if pn.dirs[n] == "" {
		pn.dirs[n] = filepath.Join(resolveDir(pn.t.TempDir()), "work")
		if err := paths.EnsureDir(pn.dirs[n]); err != nil {
			pn.t.Fatal(err)
		}
	}
	return pn.dirs[n]
}

func (pn *projNet) place(n *node) ProjectPlace {
	return ProjectPlace{Dir: pn.dir(n), ProjectFolder: ProjectFolder{Choice: ProjectOneFolder, Folder: pn.dir(n)}}
}

func (pn *projNet) setUp(files, wake bool) {
	pn.t.Helper()
	pn.setUpIn(pn.place(pn.b.nodes[0]), files, wake)
}

// setUpIn is setUp with the place of b's folder.
func (pn *projNet) setUpIn(place ProjectPlace, files, wake bool) {
	pn.t.Helper()
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	inv, err := na.d.inviteProject(bg, ProjectInviteReq{Place: pn.place(na), Label: "to b" + pn.suffix})
	if err != nil {
		pn.t.Fatal(err)
	}
	pn.id = inv.ID
	info, err := nb.d.redeemProject(bg, ProjectRedeemReq{Place: place, Invite: inv.Invite, Label: "to a" + pn.suffix, Files: files, Wake: wake})
	if err != nil {
		pn.t.Fatal(err)
	}
	pn.state(na, store.ProjectRedeemed)
	if _, err := na.d.acceptProject(bg, inv.ID, ProjectAcceptReq{Fingerprint: info.Fingerprint, Files: files, Wake: wake}); err != nil {
		pn.t.Fatal(err)
	}
	pn.state(na, store.ProjectActive)
	pn.state(nb, store.ProjectActive)
}

func (pn *projNet) state(n *node, state string) store.Project {
	pn.t.Helper()
	var p store.Project
	eventually(pn.t, n.name+" to have the project "+state, func() bool {
		p = pn.stored(n)
		return p.State == state
	})
	return p
}

func (pn *projNet) stored(n *node) store.Project {
	pn.t.Helper()
	p, _, err := n.d.store.Project(pn.id)
	if err != nil {
		pn.t.Fatal(err)
	}
	return p
}

// join has the machine n join the project of its account.
func (pn *projNet) join(n *node) {
	pn.t.Helper()
	pn.add(n)
	pn.state(n, store.ProjectActive)
}

func (pn *projNet) add(n *node) ProjectInfo {
	pn.t.Helper()
	var info ProjectInfo
	eventually(pn.t, n.name+" to have a card", func() bool {
		var err error
		info, err = n.d.addProject(bg, ProjectAddReq{Project: pn.id, Place: pn.place(n), Files: true, Wake: true})
		if err != nil && userText(err) != TextNoProjectCard {
			pn.t.Fatal(err)
		}
		return err == nil
	})
	return info
}

func (pn *projNet) nodes() []*node { return append(slices.Clone(pn.a.nodes), pn.b.nodes...) }

func (pn *projNet) statements(n *node) *projectStatements {
	pn.t.Helper()
	st, err := n.d.projectState(pn.stored(n))
	if err != nil {
		pn.t.Fatal(err)
	}
	return st
}

func (pn *projNet) members(n *node) map[project.MemberID]store.ProjectMember {
	pn.t.Helper()
	rows, err := n.d.store.ProjectMembers(pn.id)
	if err != nil {
		pn.t.Fatal(err)
	}
	return rows
}

// settled waits until all machines the project is active on are (settledOf).
func (pn *projNet) settled() {
	pn.t.Helper()
	eventually(pn.t, "the machines to agree", func() bool { return pn.agree(pn.active()) })
}

// settledOf waits until each of ns knows what the relay has, owes it nothing,
// counts the same machines in and can seal to every one of the other side. Two
// machines of a side that both added a third one know more than that until they
// are told, so their views can differ.
func (pn *projNet) settledOf(ns ...*node) {
	pn.t.Helper()
	eventually(pn.t, "the machines to agree", func() bool { return pn.agree(ns) })
}

func (pn *projNet) agree(ns []*node) bool {
	pn.t.Helper()
	var there [2][]project.Record
	pn.ps.set(func() {
		for side, recs := range pn.ps.all[pn.id].recs {
			there[side] = slices.Clone(recs)
		}
	})
	for _, n := range ns {
		p, st := pn.stored(n), pn.statements(n)
		for side, recs := range there {
			if slices.ContainsFunc(recs, func(r project.Record) bool {
				return !slices.ContainsFunc(st.recs[side], func(o project.Record) bool { return sameRecord(&o, r) })
			}) {
				return false
			}
			first := pn.statements(ns[0]).sets[side].Live
			if !maps.EqualFunc(st.sets[side].Live, first, func(a, b ed25519.PublicKey) bool { return a.Equal(b) }) {
				return false
			}
		}
		if slices.ContainsFunc(st.stored, func(s store.ProjectStatement) bool { return s.Unposted }) || !n.d.knownNow(pn.id) || p.Pending != nil {
			return false
		}
		rows := pn.members(n)
		for _, id := range st.accepted(p.Side) {
			if rows[id].Enc == nil {
				return false
			}
		}
	}
	return true
}

func (pn *projNet) self(n *node) project.MemberID { return pn.stored(n).Self() }

func (pn *projNet) info(n *node) ProjectInfo {
	pn.t.Helper()
	info, err := n.d.projectInfoByID(pn.id)
	if err != nil {
		pn.t.Fatal(err)
	}
	return info
}

func (tn *testNet) node(name string) *node {
	return tn.nodes[slices.IndexFunc(tn.nodes, func(n *node) bool { return n.name == name })]
}

// addNode adds a device to the running account.
func (tn *testNet) addNode(name string) *node {
	tn.t.Helper()
	n := newNodeKeys(tn.t, name)
	st := tn.relay.chainState()
	first := tn.nodes[0]
	l, err := chain.Append(st, first.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: n.signer.PublicKey(), Enc: n.enc.Public(), Name: name, Kind: chain.KindDevice}}, first.d.now())
	if err != nil {
		tn.t.Fatal(err)
	}
	tn.own(l)
	n.net, n.dirs = tn, testDirs(tn.t)
	n.token, n.dbPath = tn.relay.addToken(n.id), n.dirs.StateDB()
	tn.relay.mu.Lock()
	links := slices.Clone(tn.relay.links)
	tn.relay.mu.Unlock()
	s, err := store.Open(n.dbPath)
	if err != nil {
		tn.t.Fatal(err)
	}
	if err := s.AppendLinks(0, links, pinOf(links)); err != nil {
		tn.t.Fatal(err)
	}
	_ = s.Close()
	tn.nodes = append(tn.nodes, n)
	n.start()
	return n
}

// own appends l, which the first device signed, as if its daemon had.
func (tn *testNet) own(l chain.Link) {
	tn.t.Helper()
	s, err := store.Open(tn.nodes[0].dbPath) // its daemon may be off
	if err != nil {
		tn.t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	b, err := l.Body()
	if err == nil {
		err = s.RecordOwnLink(b.Seq, l)
	}
	if err == nil {
		err = s.SetOwnLinkStatus(l.Hash(), store.OwnAccepted)
	}
	if err != nil {
		tn.t.Fatal(err)
	}
	tn.relay.appendLink(l, true)
}

// revoke has the first device revoke n.
func (tn *testNet) revoke(n *node) {
	tn.t.Helper()
	by := tn.nodes[0]
	if by == n {
		by = tn.nodes[1]
	}
	l, err := chain.Append(tn.relay.chainState(), by.signer, chain.Body{Type: chain.TypeRevoke, Target: &n.id}, by.d.now())
	if err != nil {
		tn.t.Fatal(err)
	}
	tn.own(l)
}

func TestProjectSetup(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	inv, err := na.d.inviteProject(bg, ProjectInviteReq{Place: pn.place(na), Label: "to b"})
	if err != nil {
		t.Fatal(err)
	}
	pn.id = inv.ID
	if again, err := na.d.projectInvite(bg, "to b"); err != nil || again.Invite != inv.Invite {
		t.Fatalf("the invite again: %+v %v", again, err)
	}
	if _, err := na.d.redeemProject(bg, ProjectRedeemReq{Place: pn.place(na), Invite: inv.Invite, Label: "x"}); userText(err) != textInviteOwn {
		t.Fatalf("own invite: %v", err)
	}
	other := pn.place(nb)
	other.Folder = "/elsewhere"
	if _, err := nb.d.redeemProject(bg, ProjectRedeemReq{Place: other, Invite: inv.Invite, Label: "x"}); err == nil || !strings.Contains(err.Error(), "folder changed") {
		t.Fatalf("another folder than the one shown: %v", err)
	}
	info, err := nb.d.redeemProject(bg, ProjectRedeemReq{Place: pn.place(nb), Invite: inv.Invite, Label: "to a"})
	if err != nil || info.Fingerprint == "" || info.State != ProjectRedeemed {
		t.Fatalf("%+v %v", info, err)
	}
	pn.state(na, store.ProjectRedeemed)
	if len(na.warnings(warnProjectPending)) != 1 {
		t.Fatal("nobody is told to accept")
	}
	p := pn.stored(na)
	wrong := project.Fingerprint(p.PID(), p.Roots[1], p.Roots[0], project.Secret{})
	if _, err := na.d.acceptProject(bg, pn.id, ProjectAcceptReq{Fingerprint: wrong, Files: true}); userText(err) != TextFingerprintMismatch {
		t.Fatalf("accepted with a wrong fingerprint: %v", err)
	}
	if p := pn.stored(na); p.State != store.ProjectRedeemed || p.FilesIn || p.Pending != nil {
		t.Fatalf("%+v", p)
	}
	if _, err := na.d.acceptProject(bg, "to b", ProjectAcceptReq{Fingerprint: info.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	pn.state(nb, store.ProjectActive)
	pn.settled()
	if len(na.warnings(warnProjectPending)) != 0 {
		t.Fatal("the note to accept is still there")
	}
	for _, n := range pn.nodes() {
		if p := pn.stored(n); p.FilesIn || p.Wake {
			t.Fatalf("%s lets in what nobody allowed: %+v", n.name, p)
		}
	}
	if _, err := nb.d.endOrStopWaiting(bg, "to a", ProjectEndReq{}); err != nil {
		t.Fatal(err)
	}
	if p := pn.state(na, store.ProjectEnded); p.EndReason != endPeer {
		t.Fatalf("ended as %q", p.EndReason)
	}
	eventually(t, "the keys to go", func() bool { _, ok := na.d.currentProjectKeys().Get(pn.id); return !ok })
}

func TestProjectWithOldRelay(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha"}, []string{"beta"})
	n := pn.a.nodes[0]
	pn.ps.set(func() { pn.ps.old = true })
	if _, err := n.d.inviteProject(bg, ProjectInviteReq{Place: pn.place(n), Label: "x"}); userText(err) != textNoProjectRelay {
		t.Fatal(err)
	}
	if ps, err := n.d.store.Projects(); err != nil || len(ps) != 0 || len(n.d.currentProjectKeys().Links) != 0 {
		t.Fatalf("left behind: %+v %v", ps, err)
	}
	pn.ps.set(func() { pn.ps.old = false })
	pn.setUp(false, false)
	// A relay that goes back to a release without projects ends none.
	pn.ps.set(func() { pn.ps.old = true })
	_ = n.d.syncProject(bg, pn.id)
	if p := pn.stored(n); p.State != store.ProjectActive {
		t.Fatalf("ended: %+v", p)
	}
}

// TestJoinNeedsCardFromOwnChain: what the relay lists alone lets no machine
// join, and a card only from an active device of the own chain.
func TestJoinNeedsCardFromOwnChain(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	pn.setUp(false, false)
	na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	eventually(t, "a card for gamma", func() bool {
		have := false
		pn.ps.set(func() { have = pn.ps.all[pn.id].cards[ng.id].sealed != nil })
		return have
	})
	p := pn.stored(na)
	forge := func(from *devicekey.Signer, claim devicekey.ID) {
		c, err := project.SealCard(from, ng.enc.Public(), project.Card{Project: p.PID(), Side: 0, Label: "to b", Roots: [2][]byte{p.Roots[0], p.Roots[1]}, Folder: "work", Time: na.d.nowSecond()})
		if err != nil {
			t.Fatal(err)
		}
		pn.ps.set(func() { pn.ps.quiet = true; pn.ps.all[pn.id].cards[ng.id] = fakeCard{claim, c} })
	}
	join := func() string {
		_, err := ng.d.addProject(bg, ProjectAddReq{Project: pn.id, Place: pn.place(ng)})
		return userText(err)
	}
	stranger := newSigner(t)
	forge(stranger, stranger.ID())
	if got := join(); got != TextNoProjectCard {
		t.Fatalf("a stranger's card: %q", got)
	}
	forge(stranger, na.id)
	if got := join(); got != TextNoProjectCard {
		t.Fatalf("a stranger's card under a device's name: %q", got)
	}
	forge(nb.signer, nb.id)
	if got := join(); got != TextNoProjectCard {
		t.Fatalf("a card of the other account: %q", got)
	}
	pn.ps.set(func() { pn.ps.all[pn.id].cards[ng.id] = fakeCard{} })
	if got := join(); got != TextNoProjectCard {
		t.Fatalf("without a card: %q", got)
	}
	forge(na.signer, na.id)
	pn.ps.set(func() { pn.ps.quiet = false })
	if got := join(); got != "" {
		t.Fatalf("with a card: %q", got)
	}
	pn.state(ng, store.ProjectActive)
}

// TestForgedJoinIsNotAdded: the relay can present no join of its own, and no
// device's join as another's.
func TestForgedJoinIsNotAdded(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	pn.setUp(false, false)
	na, ng := pn.a.nodes[0], pn.a.nodes[1]
	key := newSigner(t)
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := project.SignJoin(key, project.Join{Project: pn.stored(na).PID(), Side: 0, EncHash: enc.Public().Hash(), Time: na.d.nowSecond()})
	if err != nil {
		t.Fatal(err)
	}
	for name, signer := range map[string]*devicekey.Signer{"nobody": newSigner(t), "another device": na.signer, "the other account": pn.b.nodes[0].signer} {
		sig, err := project.SignJoinDevice(signer, rec)
		if err != nil {
			t.Fatal(err)
		}
		pn.ps.set(func() {
			pn.ps.all[pn.id].joins = []api.ProjectOpenJoin{{Device: ng.id, Join: rec, Enc: enc.Public(), DeviceSig: sig}}
		})
		if err := na.d.syncProject(bg, pn.id); err != nil {
			t.Fatal(err)
		}
		if n := len(pn.statements(na).recs[0]); n != 0 {
			t.Fatalf("a join signed by %s was added", name)
		}
	}
	pn.ps.set(func() { pn.ps.all[pn.id].joins = nil })
	pn.join(ng)
}

func TestAnyMemberSignsAdd(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha", "gamma", "delta"}, []string{"beta"})
	pn.setUp(false, false)
	ng, nd := pn.a.node("gamma"), pn.a.node("delta")
	pn.join(ng)
	pn.settled()
	eventually(t, "a card for delta", func() bool {
		have := false
		pn.ps.set(func() { have = pn.ps.all[pn.id].cards[nd.id].sealed != nil })
		return have
	})
	pn.a.nodes[0].stop()
	pn.join(nd)
	st := pn.statements(nd)
	i := slices.IndexFunc(st.stored, func(s store.ProjectStatement) bool {
		b, _ := project.PeekStatement(s.Record)
		return b.Member == pn.self(nd)
	})
	if b, _ := project.PeekStatement(st.stored[i].Record); b.By != pn.self(ng) {
		t.Fatalf("added by %v", b.By)
	}
}

func TestJoinWaitsWhenNobodyIsOn(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	pn.setUp(false, false)
	na, ng := pn.a.nodes[0], pn.a.nodes[1]
	eventually(t, "a card for gamma", func() bool {
		have := false
		pn.ps.set(func() { have = pn.ps.all[pn.id].cards[ng.id].sealed != nil })
		return have
	})
	na.stop()
	if info := pn.add(ng); info.State != ProjectJoining {
		t.Fatalf("%+v", info)
	}
	ng.restart()
	time.Sleep(200 * time.Millisecond)
	if p := pn.stored(ng); p.State != store.ProjectJoining {
		t.Fatalf("joined without anybody: %+v", p)
	}
	na.start()
	pn.state(ng, store.ProjectActive)
}

func TestCardsReachNewDevices(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha"}, []string{"beta"})
	pn.setUp(false, false)
	n := pn.a.addNode("gamma")
	pn.join(n)
	if info := pn.info(n); info.Label != "to b" || len(info.Machines) != 2 || info.OtherMachines != 1 {
		t.Fatalf("%+v", info)
	}
}

// TestCardFollowsDeviceKey: a machine added three weeks ago, whose key
// changed since, can still open a card.
func TestCardFollowsDeviceKey(t *testing.T) {
	clk := &testClock{}
	pn := newProjNet(t, withClock(clk), []string{"alpha", "gamma"}, []string{"beta"})
	for _, tn := range []*testNet{pn.a, pn.b} {
		tn.relay.setClock(clk.now)
	}
	pn.setUp(false, false)
	ng := pn.a.node("gamma")
	first := ng.storedKeys()
	for range 3 {
		clk.add(7*24*time.Hour + time.Hour)
		ng.d.rotationTick(bg)
	}
	cur := ng.storedKeys()
	k1, _ := first.Current()
	k2, _ := cur.Current()
	if k1.Public().KeyID() == k2.Public().KeyID() {
		t.Fatal("the key did not change")
	}
	eventually(t, "a card for the new key", func() bool {
		var c fakeCard
		pn.ps.set(func() { c = pn.ps.all[pn.id].cards[ng.id] })
		return len(c.sealed) > 9 && string(c.sealed[1:9]) == string(func() []byte { id := k2.Public().KeyID(); return id[:] }())
	})
	pn.join(ng)
}

// TestTwoMembersSignOneJoin: two machines add the same key. Both adds stay,
// and once messages went back and forth every machine knows both.
func TestTwoMembersSignOneJoin(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma", "delta"}, []string{"beta"})
	na, ng, nb := pn.a.nodes[0], pn.a.node("gamma"), pn.b.nodes[0]
	n := pn.a.addNode("epsilon")
	pn.join(n)
	pn.settled()
	id := pn.self(n)
	// Whoever was not first adds the key as well, if it did not by itself.
	for _, m := range []*node{na, ng} {
		if slices.ContainsFunc(pn.adds(m, 0, id), func(r project.Record) bool { b, _ := project.PeekStatement(r); return b.By == pn.self(m) }) {
			continue
		}
		p := pn.stored(m)
		add, err := project.SignStatement(pn.signer(m), project.Statement{Project: p.PID(), Side: 0, Kind: project.KindAdd,
			Sign: pn.statements(m).signers[0][id], Time: m.d.nowSecond()})
		if err != nil {
			t.Fatal(err)
		}
		m.d.projMu.Lock()
		err = m.d.changeStatements(pn.id, 0, store.StatementChange{Add: []project.Record{add}, Unposted: true})
		m.d.projMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if err := m.d.syncProject(bg, pn.id); err != nil {
			t.Fatal(err)
		}
	}
	pn.talk()
	pn.sameViews(pn.nodes()...)
	for _, m := range pn.nodes() {
		if n := len(pn.adds(m, 0, id)); n < 2 {
			t.Fatalf("%s knows %d adds", m.name, n)
		}
		if w := m.warnings(warnProjectFlood); len(w) != 0 || !slices.ContainsFunc(pn.statements(m).order[0], func(o project.MemberID) bool { return o == id }) {
			t.Fatalf("%s: %+v", m.name, w)
		}
	}
	if pn.statements(nb).sets[0].Live[id] == nil {
		t.Fatal("beta does not take the machine")
	}
}

// TestNoSealWithoutAnnouncement: a relay that shows another key for a member
// gets nothing sealed to it.
func TestNoSealWithoutAnnouncement(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	evil, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	pn.ps.set(func() {
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			for i := range st.Sides {
				for j := range st.Sides[i].Members {
					if dev == na.id && st.Sides[i].Side == 1 {
						st.Sides[i].Members[j].Enc, st.Sides[i].Members[j].Announce = evil.Public(), nil
					}
				}
			}
		}
	})
	pn.setUp(false, false)
	eventually(t, "alpha to know the project", func() bool { return na.d.knownNow(pn.id) })
	na.d.projMu.Lock()
	_, _, _, ok, err := na.d.sealableTo(pn.id, pn.self(nb))
	na.d.projMu.Unlock()
	if ok || err != nil {
		t.Fatalf("sealable without an announcement: %v", err)
	}
	// With the announcement but the other key it is no better.
	pn.ps.set(func() {
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			for i := range st.Sides {
				for j := range st.Sides[i].Members {
					if dev == na.id && st.Sides[i].Side == 1 {
						st.Sides[i].Members[j].Enc = evil.Public()
					}
				}
			}
		}
	})
	eventually(t, "the alarm", func() bool {
		if err := na.d.syncProject(bg, pn.id); err != nil {
			t.Fatal(err)
		}
		return len(na.warnings(warnProjectKeyMismatch)) > 0
	})
	if row := pn.members(na)[pn.self(nb)]; row.Enc != nil {
		t.Fatalf("took %x", row.Enc)
	}
	if got := pn.ps.headers(project.KindSessions, pn.self(nb)); len(got) != 0 {
		t.Fatalf("sealed %+v", got)
	}
	pn.ps.set(func() { pn.ps.tweak = nil })
	if err := na.d.syncProject(bg, pn.id); err != nil {
		t.Fatal(err)
	}
	if row := pn.members(na)[pn.self(nb)]; row.Enc == nil {
		t.Fatal("the honest key was not taken")
	}
}

func TestProjectKeyRotation(t *testing.T) {
	clk := &testClock{}
	pn := projectOf(t, withClock(clk), []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	before := pn.members(nb)[pn.self(na)]
	clk.add(linkRotateEvery + time.Minute)
	na.d.rotationTick(bg)
	eventually(t, "beta to have the new key", func() bool {
		row := pn.members(nb)[pn.self(na)]
		return row.Seq > before.Seq && row.Enc.KeyID() != before.Enc.KeyID()
	})
	// Both keys open for as long as something sealed to the old one can come.
	keys, _ := na.d.currentProjectKeys().Get(pn.id)
	if _, ok := keys.Lookup(before.Enc.KeyID()); !ok {
		t.Fatal("the old key is gone at once")
	}
	clk.add(keyRetention + linkMaxKeyAge)
	na.d.pruneProjectKeys()
	keys, _ = na.d.currentProjectKeys().Get(pn.id)
	if _, ok := keys.Lookup(before.Enc.KeyID()); ok {
		t.Fatal("the old key is kept for good")
	}
}

func TestProjectFolderProblem(t *testing.T) {
	if got := folderProblem(projdir.Root{Dir: "/nowhere/at/all"}); !strings.Contains(got, "gone or was moved") {
		t.Fatal(got)
	}
	if got := folderProblem(projdir.Root{Dir: resolveDir(t.TempDir())}); got != "" {
		t.Fatal(got)
	}
}
