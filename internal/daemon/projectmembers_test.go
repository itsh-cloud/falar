package daemon

import (
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/project"
)

func openRaw(t *testing.T, n *node) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", n.dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// removes returns who signed a remove of the member id, as n knows it.
func (pn *projNet) removes(n *node, side project.Side, id project.MemberID) []project.MemberID {
	pn.t.Helper()
	var out []project.MemberID
	for _, r := range pn.statements(n).recs[side] {
		if s, err := project.PeekStatement(r); err == nil && s.Kind == project.KindRemove && s.Member == id {
			out = append(out, s.By)
		}
	}
	return out
}

func (pn *projNet) quiet(q bool) { pn.ps.set(func() { pn.ps.quiet = q }) }

func TestRemoveMachine(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "nobody"}); err == nil {
		t.Fatal("removed nobody")
	}
	gone := pn.self(ng)
	info, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "gamma"})
	if err != nil || len(info.Machines) != 1 {
		t.Fatalf("%+v %v", info, err)
	}
	if p := pn.state(ng, store.ProjectEnded); p.EndReason != endRemoved {
		t.Fatalf("%+v", p)
	}
	eventually(t, "beta to know", func() bool { return !pn.statements(nb).accepts(1, gone) })
	// It can come back, as another member.
	pn.join(ng)
	if pn.self(ng) == gone {
		t.Fatal("with the same key")
	}
}

func TestRemovingTheOnlyMachineEnds(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	info, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "alpha", Ends: true})
	if err != nil || info.State != ProjectEnded || info.Ended != projectEndTexts[endRevoked] {
		t.Fatalf("%+v %v", info, err)
	}
	if p := pn.state(nb, store.ProjectEnded); p.EndReason != endPeer {
		t.Fatalf("%+v", p)
	}
}

// TestRemoveDoesWhatWasConfirmed: a machine joined, or was removed, after the
// question and before the answer, and no event told of it.
func TestRemoveDoesWhatWasConfirmed(t *testing.T) {
	for name, ends := range map[string]bool{"another machine joined": true, "the other machine left": false} {
		t.Run(name, func(t *testing.T) {
			pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
			na, ng := pn.a.nodes[0], pn.a.nodes[1]
			if !ends {
				na.stop()
				if _, err := ng.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "alpha"}); err != nil {
					t.Fatal(err)
				}
				na = ng
			}
			before := pn.stored(na)
			_, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: na.name, Ends: ends})
			if userText(err) != TextProjectRemoveChanged {
				t.Fatal(err)
			}
			if p := pn.stored(na); p.State != store.ProjectActive || p.Self() != before.Self() || len(pn.removes(na, 0, p.Self())) != 0 {
				t.Fatalf("something changed: %+v", p)
			}
			if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: na.name, Ends: !ends}); err != nil {
				t.Fatal(err)
			}
			pn.state(na, store.ProjectEnded)
		})
	}
}

// TestRemoveReadsMachinesFirst: the check rests on the statements the relay
// has now, not on those this machine last saw.
func TestRemoveReadsMachinesFirst(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	pn.setUp(true, true)
	na, ng := pn.a.nodes[0], pn.a.nodes[1]
	pn.join(ng)
	pn.settled()
	idG := pn.self(ng)
	pn.quiet(true) // alpha hears of nothing from here on
	if _, err := ng.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "gamma"}); err != nil {
		t.Fatal(err)
	}
	if pn.statements(na).sets[0].Live[idG] == nil {
		t.Skip("alpha knows already")
	}
	if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "alpha"}); userText(err) != TextProjectRemoveChanged {
		t.Fatal(err)
	}
}

// TestNeverSealsToRemoved: a machine that was away reads the statements
// before it seals or posts anything, and a remove it hears of anywhere stops
// what was on its way.
func TestNeverSealsToRemoved(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "delta"})
	na, nb, nd := pn.a.nodes[0], pn.b.nodes[0], pn.b.nodes[1]
	from, d1 := pn.session(na, "from"), pn.session(nd, "d1")
	pn.sees(na, "d1")
	_ = d1
	gone := pn.self(nd)

	// Sealed and queued, then the connection breaks.
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			if step == api.ProjectStepMessages && dev == na.id {
				return &linkAnswer{down: true}
			}
			return nil
		}
	})
	res := pn.send(na, from, "d1", "one")
	if !res.Queued {
		t.Fatalf("%+v", res)
	}
	na.stop()
	if _, err := nb.d.removeFromProject(bg, "to a", ProjectRemoveReq{Machine: "delta"}); err != nil {
		t.Fatal(err)
	}
	// The relay still lists the machine as a member, and tells of the
	// remove only in the statements.
	pn.ps.set(func() {
		pn.ps.hook = nil
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			for i := range st.Sides {
				if dev == na.id && st.Sides[i].Side == 1 {
					st.Sides[i].Members = append(st.Sides[i].Members, api.ProjectMember{ID: gone, Online: true})
				}
			}
		}
	})
	na.start()
	eventually(t, "the message to fail", func() bool { return pn.record(na, from, res.ID).Error != "" })
	if m := pn.record(na, from, res.ID); m.Status != string(store.SignedFailed) {
		t.Fatalf("%+v", m)
	}
	if got := pn.ps.headers(project.KindText, gone); len(got) != 0 {
		t.Fatalf("a removed machine was sent %+v", got)
	}
}

// TestSealWaitsForStatements: while the relay does not answer with the
// statements, nothing is sealed.
func TestSealWaitsForStatements(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	state := "GET GET " + api.PathProjects + "/{id}"
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			if step == state && dev == na.id {
				return &linkAnswer{code: api.CodeUnavailable}
			}
			return nil
		}
	})
	// One is sealed and queued before the connection goes, one is new.
	pn.ps.set(func() {
		hook := pn.ps.hook
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			if step == api.ProjectStepMessages && dev == na.id {
				return &linkAnswer{down: true}
			}
			return hook(step, dev)
		}
	})
	if res := pn.send(na, from, "to", "queued"); res.Status != SendQueued {
		t.Fatalf("%+v", res)
	}
	na.stop()
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			if step == state && dev == na.id {
				return &linkAnswer{code: api.CodeUnavailable}
			}
			return nil
		}
	})
	na.start()
	before := len(pn.ps.headers(project.KindText, pn.self(nb))) + len(pn.ps.headers(project.KindSessions, pn.self(nb)))
	res := pn.send(na, from, "to", "hello")
	if res.Status != SendHeld {
		t.Fatalf("%+v", res)
	}
	time.Sleep(300 * time.Millisecond)
	if n := len(pn.ps.headers(project.KindText, pn.self(nb))) + len(pn.ps.headers(project.KindSessions, pn.self(nb))); n != before {
		t.Fatal("sealed on statements of an earlier connection")
	}
	pn.ps.set(func() { pn.ps.hook = nil })
	na.d.syncProjectsSoon()
	eventually(t, "both messages", func() bool { return pn.unread(nb, to) == 2 })
	if ms := pn.read(nb, to.ID); ms[0].Text != "queued" || ms[1].Text != "hello" {
		t.Fatalf("%+v", ms)
	}
}

// TestRemoveCoversMachinesAlreadyOut: whoever removes a machine signs a
// remove of its own for every one that is out already, all stored before the
// first is sent.
func TestRemoveCoversMachinesAlreadyOut(t *testing.T) {
	for _, how := range []string{"command", "revocation", "broken connection"} {
		t.Run(how, func(t *testing.T) {
			pn := projectOf(t, nil, []string{"alpha", "gamma", "delta"}, []string{"beta"})
			na, ng, nd := pn.a.nodes[0], pn.a.nodes[1], pn.a.nodes[2]
			idA, idG, idD := pn.self(na), pn.self(ng), pn.self(nd)
			// gamma removes delta, and alpha does not hear of it.
			na.stop()
			if _, err := ng.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "delta"}); err != nil {
				t.Fatal(err)
			}
			if how == "broken connection" {
				posts := 0
				pn.ps.set(func() {
					pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
						if step == api.ProjectStepStatements && dev == na.id {
							if posts++; posts > 1 && posts < 6 {
								return &linkAnswer{down: true}
							}
						}
						return nil
					}
				})
			}
			na.start()
			if how == "revocation" {
				pn.a.revoke(ng)
			} else {
				if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "gamma"}); err != nil {
					t.Fatal(err)
				}
			}
			eventually(t, "alpha's removes to be stored", func() bool {
				return slices.Contains(pn.removes(na, 0, idG), idA) && slices.Contains(pn.removes(na, 0, idD), idA)
			})
			eventually(t, "the relay to have them", func() bool {
				if how == "broken connection" {
					na.d.projSyncs.add(pn.id)
				}
				return !slices.ContainsFunc(pn.statements(na).stored, func(s store.ProjectStatement) bool { return s.Unposted })
			})
			nb := pn.b.nodes[0]
			eventually(t, "beta to have them", func() bool {
				return slices.Contains(pn.removes(nb, 0, idG), idA) && slices.Contains(pn.removes(nb, 0, idD), idA)
			})
		})
	}
}

// beforeJoin is a project set up between alpha and beta, with nothing under
// way and gamma able to join.
func beforeJoin(t *testing.T) (pn *projNet, na, ng *node) {
	t.Helper()
	pn = newProjNet(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	pn.setUp(true, true)
	na, ng = pn.a.nodes[0], pn.a.nodes[1]
	eventually(t, "a card for gamma", func() bool {
		have := false
		pn.ps.set(func() { have = pn.ps.all[pn.id].cards[ng.id].sealed != nil })
		return have
	})
	eventually(t, "quiet", func() bool { return pn.quietFor(300 * time.Millisecond) })
	return pn, na, ng
}

// TestJoinOutlivesFailedSync: a machine that joins gets in soon although the
// syncs that would bring it further fail and no other event follows.
func TestJoinOutlivesFailedSync(t *testing.T) {
	for _, tc := range []struct {
		name   string
		joiner bool
		step   string
		when   func(*fakeProject) bool
		ans    linkAnswer
	}{
		{"joiner reads", true, "/projects/{id}", func(p *fakeProject) bool { return len(p.recs[0]) > 0 }, linkAnswer{code: api.CodeUnavailable}},
		{"member reads", false, "/projects/{id}", func(p *fakeProject) bool { return len(p.joins) > 0 }, linkAnswer{code: api.CodeInternal}},
		{"member adds", false, api.ProjectStepStatements, func(*fakeProject) bool { return true }, linkAnswer{down: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pn, na, ng := beforeJoin(t)
			dev := na.id
			if tc.joiner {
				dev = ng.id
			}
			var asked atomic.Int32
			pn.ps.set(func() {
				pn.ps.hook = func(step string, by devicekey.ID) *linkAnswer {
					due := false
					pn.ps.set(func() { due = tc.when(pn.ps.all[pn.id]) })
					if by != dev || !strings.HasSuffix(step, tc.step) || !due || asked.Add(1) > 3 {
						return nil
					}
					return &tc.ans
				}
			})
			pn.join(ng)
			if n := asked.Load(); n <= 3 {
				t.Fatalf("only %d requests", n)
			}
		})
	}
}

// TestJoinDuringStop: a member in a stop adds nobody, and does so once the
// stop is over, although the chain is still the same.
func TestJoinDuringStop(t *testing.T) {
	pn, na, ng := beforeJoin(t)
	setStop(t, na, true)
	pn.add(ng)
	eventually(t, "quiet in the stop", func() bool { return pn.quietFor(300 * time.Millisecond) })
	if p := pn.stored(ng); p.State != store.ProjectJoining {
		t.Fatalf("gamma is %s", p.State)
	}
	setStop(t, na, false)
	na.d.requestChainSync()
	pn.state(ng, store.ProjectActive)
}

// TestDroppedMachineLeavesNoSpool: the spooled files of a message that waits
// only for a machine that is removed go with it.
func TestDroppedMachineLeavesNoSpool(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "delta"})
	na, nb, nd := pn.a.nodes[0], pn.b.nodes[0], pn.b.nodes[1]
	from := pn.session(na, "from")
	pn.session(nd, "to")
	pn.sees(na, "to")
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			if dev == na.id && strings.Contains(step, "/blobs/") {
				return &linkAnswer{code: api.CodeUnavailable}
			}
			return nil
		}
	})
	res := pn.send(na, from, "to", "with a file", writeFile(t, t.TempDir(), "f.txt", []byte("x")))
	if names := dirNames(t, na.dirs.Spool()); len(names) != 1 {
		t.Fatalf("the spool holds %v", names)
	}
	if _, err := nb.d.removeFromProject(bg, "to a", ProjectRemoveReq{Machine: "delta"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the message to fail", func() bool { return pn.record(na, from, res.ID).Error != "" })
	eventually(t, "the spool to be empty", func() bool { return len(dirNames(t, na.dirs.Spool())) == 0 })
}

// TestAutomaticRemoveFetchesFirst: two machines sign removes after a
// revocation while one of them lacks an add the revoked one signed; the
// machine it added stays.
func TestAutomaticRemoveFetchesFirst(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha", "gamma", "delta", "epsilon"}, []string{"beta"})
	pn.setUp(true, true)
	na, ng, nd, ne := pn.a.nodes[0], pn.a.nodes[1], pn.a.nodes[2], pn.a.nodes[3]
	pn.join(ng)
	pn.join(nd)
	pn.settled()
	eventually(t, "a card for epsilon", func() bool {
		have := false
		pn.ps.set(func() { have = pn.ps.all[pn.id].cards[ne.id].sealed != nil })
		return have
	})
	// gamma adds epsilon while the others are off.
	na.stop()
	nd.stop()
	pn.join(ne)
	ng.stop()
	pn.a.revoke(ng)
	idG, idE := pn.stoppedSelf(ng), pn.self(ne)
	na.start()
	nd.start()
	for _, n := range []*node{na, nd, ne} {
		eventually(t, n.name+" to have removed gamma", func() bool { return slices.Contains(pn.removes(n, 0, idG), pn.self(n)) })
	}
	pn.settledOf(na, nd, ne, pn.b.nodes[0])
	for _, n := range []*node{na, nd, ne} {
		if pn.statements(n).sets[0].Live[idE] == nil {
			t.Fatalf("%s lost epsilon", n.name)
		}
	}
}

// stoppedSelf is self of a node that is stopped.
func (pn *projNet) stoppedSelf(n *node) project.MemberID {
	pn.t.Helper()
	s, err := store.Open(n.dbPath)
	if err != nil {
		pn.t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	p, _, err := s.Project(pn.id)
	if err != nil {
		pn.t.Fatal(err)
	}
	return p.Self()
}

// sameViews waits until ns know the same statements. Two machines of a side
// that both added a third one do only once messages went back and forth, so
// where that can be, settledOf is the one to use.
func (pn *projNet) sameViews(ns ...*node) {
	pn.t.Helper()
	eventually(pn.t, "the same views", func() bool {
		for _, n := range ns {
			if string(pn.statements(n).view) != string(pn.statements(ns[0]).view) {
				return false
			}
		}
		return true
	})
}

// TestStatementsFromALyingRelay: whatever order a relay serves statements
// in, how often, and what it leaves out for a while, a machine that is out
// stays out and all end up the same.
func TestStatementsFromALyingRelay(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "gamma", "delta"})
	na, nb, ng := pn.a.nodes[0], pn.b.nodes[0], pn.b.nodes[1]
	idG := pn.self(ng)
	if _, err := nb.d.removeFromProject(bg, "to a", ProjectRemoveReq{Machine: "gamma"}); err != nil {
		t.Fatal(err)
	}
	// delta covers the remove with one of its own.
	eventually(t, "alpha to know both removes", func() bool { return len(pn.removes(na, 1, idG)) == 2 })
	stranger := newSigner(t)
	p := pn.stored(na)
	forged, err := project.SignStatement(stranger, project.Statement{Project: p.PID(), Side: 1, Kind: project.KindAdd, Sign: newSigner(t).PublicKey(), Time: na.d.nowSecond()})
	if err != nil {
		t.Fatal(err)
	}
	view := string(pn.statements(na).view)
	for name, change := range map[string]func([]project.Record) []project.Record{
		"withholds":    func(rs []project.Record) []project.Record { return nil },
		"only adds":    func(rs []project.Record) []project.Record { return rs[:1] },
		"reorders":     func(rs []project.Record) []project.Record { slices.Reverse(rs); return rs },
		"repeats":      func(rs []project.Record) []project.Record { return append(slices.Clone(rs), rs...) },
		"makes one up": func(rs []project.Record) []project.Record { return append(rs, forged) },
		"breaks one": func(rs []project.Record) []project.Record {
			rs[0].Sig = make([]byte, ed25519.SignatureSize)
			return rs
		},
	} {
		pn.ps.set(func() {
			pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
				for i := range st.Sides {
					if dev == na.id && st.Sides[i].Side == 1 && len(st.Sides[i].Statements) > 0 {
						st.Sides[i].Statements = change(slices.Clone(st.Sides[i].Statements))
					}
				}
			}
		})
		if err := na.d.syncProject(bg, pn.id); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if st := pn.statements(na); st.accepts(0, idG) || string(st.view) != view {
			t.Errorf("%s: the statements changed", name)
		}
	}
	// Swapped sides mean nothing.
	pn.ps.set(func() {
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			if dev == na.id && len(st.Sides) == 2 {
				st.Sides[0].Statements, st.Sides[1].Statements = st.Sides[1].Statements, st.Sides[0].Statements
			}
		}
	})
	if err := na.d.syncProject(bg, pn.id); err != nil {
		t.Fatal(err)
	}
	if st := pn.statements(na); string(st.view) != view {
		t.Error("swapped sides changed the statements")
	}
}

// TestNoticesApplyBeforeText: a message brings the remove of the machine
// that would get the answer, from a relay that keeps it back.
func TestNoticesApplyBeforeText(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "delta"})
	na, nb, nd := pn.a.nodes[0], pn.b.nodes[0], pn.b.nodes[1]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	pn.sees(nb, "from")
	idD := pn.self(nd)
	hidden := pn.statements(na)
	pn.ps.set(func() {
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			for i := range st.Sides {
				if dev == na.id && st.Sides[i].Side == 1 {
					st.Sides[i].Statements = slices.Clone(hidden.recs[1])
				}
			}
		}
	})
	if _, err := nb.d.removeFromProject(bg, "to a", ProjectRemoveReq{Machine: "delta"}); err != nil {
		t.Fatal(err)
	}
	if err := na.d.syncProject(bg, pn.id); err != nil {
		t.Fatal(err)
	}
	if !pn.statements(na).accepts(0, idD) {
		t.Fatal("alpha knows already")
	}
	pn.send(nb, to, "from", "delta is gone")
	eventually(t, "the message", func() bool { return pn.unread(na, from) == 1 })
	if pn.statements(na).accepts(0, idD) {
		t.Fatal("the text was there before the remove it carried")
	}
	pn.gets(na, from, "delta is gone")
	// Equal views again: the next message carries nothing.
	pn.send(na, from, "to", "thanks")
	pn.gets(nb, to, "thanks")
	rows := pn.members(nb)
	if tell := projectNotices(pn.stored(nb), pn.statements(nb), rows[pn.self(na)], nb.d.now(), randomPick); len(tell.first) != 0 {
		t.Fatalf("still tells %d statements", len(tell.first))
	}
}

// TestNoticesSignNothingUnfetched: a remove that came with a message is
// covered by one of this machine's own only after the statements were read,
// since that one keeps nothing this machine has not seen.
func TestNoticesSignNothingUnfetched(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma", "delta"}, []string{"beta"})
	na, ng, nd := pn.a.nodes[0], pn.a.nodes[1], pn.a.nodes[2]
	idA, idG, idD := pn.self(na), pn.self(ng), pn.self(nd)
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			if dev == na.id {
				return &linkAnswer{code: api.CodeUnavailable}
			}
			return nil
		}
	})
	if _, err := ng.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "delta"}); err != nil {
		t.Fatal(err)
	}
	na.d.projMu.Lock()
	goes, err := na.d.takeNotices(pn.stored(na), pn.statements(ng).recs[0])
	na.d.projMu.Unlock()
	if err != nil || !goes {
		t.Fatal(goes, err)
	}
	if by := pn.removes(na, 0, idD); len(by) != 1 || by[0] == idA {
		t.Fatalf("removes by %v", by)
	}
	// Whoever removes a machine now covers that remove in the same step.
	na.d.projMu.Lock()
	err = na.d.signRemovals(pn.stored(na), idG)
	na.d.projMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(pn.removes(na, 0, idG), idA) || !slices.Contains(pn.removes(na, 0, idD), idA) {
		t.Fatal("a remove was signed without the one of the machine that is out already")
	}
}

// TestRemovedSenderIsNotRead: a message that itself proves its sender out is
// dropped.
func TestRemovedSenderIsNotRead(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "delta"})
	na, nb, nd := pn.a.nodes[0], pn.b.nodes[0], pn.b.nodes[1]
	from := pn.session(na, "from")
	pn.sees(nd, "from")
	hidden := pn.statements(na)
	pn.ps.set(func() {
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			for i := range st.Sides {
				if dev == na.id && st.Sides[i].Side == 1 {
					st.Sides[i].Statements = slices.Clone(hidden.recs[1])
				}
			}
		}
	})
	p := pn.stored(nd)
	if _, err := nb.d.removeFromProject(bg, "to a", ProjectRemoveReq{Machine: "delta"}); err != nil {
		t.Fatal(err)
	}
	remove := pn.statements(nb).recs[1]
	signer := devicekey.NewSigner(pn.seeds[nd])
	e, err := project.Seal(signer, pn.keyOf(na), project.Header{ID: mustID(t), Project: p.PID(), Kind: project.KindText, To: pn.self(na), Counter: 9, SentAt: na.d.nowSecond()},
		project.Message{From: project.Session{ID: mustID(t), Name: "x"}, To: project.Address{How: project.HowSession, Sessions: []string{mustID(t)}, Name: "from"},
			Text: "from beyond", View: make([]byte, 32), Notices: remove})
	if err != nil {
		t.Fatal(err)
	}
	if !na.d.receiveProject(bg, pn.id, e) {
		t.Fatal("not consumed")
	}
	if n := pn.unread(na, from); n != 0 {
		t.Fatalf("%d messages of a removed machine", n)
	}
	if pn.statements(na).accepts(0, p.Self()) {
		t.Fatal("the remove was not taken")
	}
}

func (pn *projNet) keyOf(n *node) devicekey.EncPublic {
	pn.t.Helper()
	sl, _ := n.d.currentProjectKeys().Get(pn.id)
	k, err := sl.Current()
	if err != nil {
		pn.t.Fatal(err)
	}
	return k.Public()
}

// TestNoticePartsProveThemselves: however many removes there are, each part
// fits an envelope, and one who takes the parts in order ends up with all.
func TestNoticePartsProveThemselves(t *testing.T) {
	id, err := project.NewID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	root := newSigner(t)
	other := newSigner(t)
	var recs []project.Record
	sign := func(by *devicekey.Signer, s project.Statement) project.StatementID {
		s.Project, s.Side, s.Time = id, 1, now
		r, err := project.SignStatement(by, s)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
		return project.StatementIDOf(r)
	}
	// A chain of machines, each added by the one before, and removes of the
	// first by all of them.
	chain := []*devicekey.Signer{root}
	for range 40 {
		n := newSigner(t)
		sign(chain[len(chain)-1], project.Statement{Kind: project.KindAdd, Sign: n.PublicKey()})
		chain = append(chain, n)
	}
	for _, by := range chain[2:] {
		sign(by, project.Statement{Kind: project.KindRemove, Member: project.MemberIDOf(chain[1].PublicKey())})
	}
	p := store.Project{ID: id.String(), Roots: [2]ed25519.PublicKey{other.PublicKey(), root.PublicKey()}}
	st := &projectStatements{recs: [2][]project.Record{nil, recs}}
	st.ledgers[1] = project.NewLedger(root.PublicKey(), id, 1, recs, nil)
	for i, r := range recs {
		st.stored = append(st.stored, store.ProjectStatement{Seq: int64(i + 1), ID: project.StatementIDOf(r), Side: 1, Record: r})
		b, err := project.PeekStatement(r)
		if err != nil {
			t.Fatal(err)
		}
		st.bodies = append(st.bodies, b)
	}
	var have []project.Record
	tell := projectNotices(p, st, store.ProjectMember{}, now, func(int) int { return 0 })
	parts := append([][]project.Record{tell.first}, tell.rest...)
	for i, part := range parts {
		size := 0
		for _, r := range part {
			size += recordSize(r)
		}
		if len(part) > project.MaxNotices || size > noticeLimit {
			t.Fatalf("part %d has %d records, %d bytes", i, len(part), size)
		}
		// Each part proves itself, or starts a path the ones before began.
		have = project.Valid(root.PublicKey(), id, 1, append(slices.Clone(have), part...))
		for _, r := range part {
			if !slices.ContainsFunc(have, func(h project.Record) bool { return sameRecord(&h, r) }) {
				t.Fatalf("part %d of %d holds a statement nobody can check", i, len(parts))
			}
		}
	}
	if len(parts) < 2 || len(have) != len(recs) {
		t.Fatalf("%d parts, %d of %d records", len(parts), len(have), len(recs))
	}
}

// TestFloodBlocks: a machine that signs more removes of one member than an
// honest one ever does is blocked by the other side and removed by its own.
func TestFloodBlocks(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "delta"})
	na, nb, nd := pn.a.nodes[0], pn.b.nodes[0], pn.b.nodes[1]
	idD := pn.self(nd)
	signer := devicekey.NewSigner(pn.seeds[nd])
	p := pn.stored(nd)
	stranger := project.MemberIDOf(newSigner(t).PublicKey())
	var flood []project.Record
	for i := range project.MaxRepeats + 4 {
		r, err := project.SignStatement(signer, project.Statement{Project: p.PID(), Side: 1, Kind: project.KindRemove, Member: stranger, Time: nd.d.nowSecond().Add(time.Duration(-i) * time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		flood = append(flood, r)
	}
	pn.ps.set(func() {
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			for i := range st.Sides {
				if dev != nd.id && st.Sides[i].Side == 1 {
					st.Sides[i].Statements = append(slices.Clone(st.Sides[i].Statements), flood...)
				}
			}
		}
	})
	for _, n := range []*node{na, nb} {
		if err := n.d.syncProject(bg, pn.id); err != nil {
			t.Fatal(err)
		}
		if len(n.warnings(warnProjectFlood)) != 1 {
			t.Fatalf("%s raised no alarm", n.name)
		}
	}
	if pn.statements(na).accepts(0, idD) || pn.statements(nb).sets[1].Live[idD] != nil {
		t.Fatal("the machine is still in")
	}
	if pn.stored(na).State != store.ProjectActive {
		t.Fatal("the project ended")
	}
	pn.state(nd, store.ProjectEnded)
}

// TestTooManyMachinesEnds: more machines on a side than it can ever have.
func TestTooManyMachinesEnds(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	signer := devicekey.NewSigner(pn.seeds[nb])
	p := pn.stored(nb)
	var adds []project.Record
	for range project.MaxAdded + 1 {
		r, err := project.SignStatement(signer, project.Statement{Project: p.PID(), Side: 1, Kind: project.KindAdd, Sign: newSigner(t).PublicKey(), Time: nb.d.nowSecond()})
		if err != nil {
			t.Fatal(err)
		}
		adds = append(adds, r)
	}
	pn.ps.set(func() {
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			for i := range st.Sides {
				if dev == na.id && st.Sides[i].Side == 1 {
					st.Sides[i].Statements = adds
				}
			}
		}
	})
	if err := na.d.syncProject(bg, pn.id); err != nil {
		t.Fatal(err)
	}
	if p := pn.stored(na); p.State != store.ProjectEnded || p.EndReason != endTooMany || len(na.warnings(warnProjectFlood)) != 1 {
		t.Fatalf("%+v", p)
	}
	if n := len(pn.statements(na).recs[1]); n > 1 {
		t.Fatalf("%d statements were stored", n)
	}
}

// TestStateReadUnderManyAsks: the loops ask more often than the state may be
// read, and each ask must not put the next read off.
func TestStateReadUnderManyAsks(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	na.stop()
	var down atomic.Bool
	var reads atomic.Int32
	down.Store(true)
	pn.failing(na, stepState, linkAnswer{code: api.CodeUnavailable}, func() bool { reads.Add(1); return down.Load() })
	pn.a.tweak = func(c *config) {
		c.tick, c.retryBase = 50*time.Millisecond, 300*time.Millisecond
		c.afterFunc = func(time.Duration, func()) {} // a sync is not made again on its own
	}
	na.start()
	eventually(t, "a read", func() bool { return reads.Load() > 0 })
	pn.send(na, from, "to", "hello")
	time.Sleep(200 * time.Millisecond) // for the loops to ask
	down.Store(false)
	eventually(t, "the message", func() bool { return pn.unread(nb, to) == 1 })
}

// TestRefusedRemoveIsKept: the relay refuses a remove, and the read that
// would show why fails. The remove still reaches it.
func TestRefusedRemoveIsKept(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng := pn.a.nodes[0], pn.a.nodes[1]
	idA, idG := pn.self(na), pn.self(ng)
	var refused, failed atomic.Bool
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			switch {
			case dev != na.id:
			case step == api.ProjectStepStatements && !refused.Swap(true):
				return &linkAnswer{code: api.CodeConflict}
			case step == stepState && refused.Load() && !failed.Swap(true):
				return &linkAnswer{code: api.CodeUnavailable}
			}
			return nil
		}
	})
	if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "gamma"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the relay to have the remove", func() bool {
		have := false
		pn.ps.set(func() {
			have = slices.ContainsFunc(pn.ps.all[pn.id].recs[0], func(r project.Record) bool {
				s, err := project.PeekStatement(r)
				return err == nil && s.Kind == project.KindRemove && s.Member == idG && s.By == idA
			})
		})
		return have
	})
}

// tweakOwn has the relay change what it says of the member id to the other
// machines of its account.
func (pn *projNet) tweakOwn(id project.MemberID, change func(*api.ProjectMember)) {
	pn.ps.set(func() {
		pn.ps.tweak = func(_ devicekey.ID, st *api.ProjectState) {
			for _, s := range st.Sides {
				for i := range s.Members {
					if s.Side == st.Side && s.Members[i].ID == id {
						change(&s.Members[i])
					}
				}
			}
		}
	})
}

// TestRevokedMemberHidden: the relay says something else of the device of a
// member than that device signed, or nothing. Once the device is revoked, the
// member goes all the same, and nobody else.
func TestRevokedMemberHidden(t *testing.T) {
	for name, change := range map[string]func(*api.ProjectMember){
		"another device": nil,
		"no proof":       func(m *api.ProjectMember) { m.Join, m.DeviceSig = nil, nil },
		"a broken proof": func(m *api.ProjectMember) { m.DeviceSig = make([]byte, 64) },
	} {
		t.Run(name, func(t *testing.T) {
			var clk testClock
			pn := newProjNet(t, withClock(&clk), []string{"alpha", "gamma", "delta", "epsilon"}, []string{"beta"})
			for _, tn := range []*testNet{pn.a, pn.b} {
				tn.relay.setClock(clk.now)
			}
			pn.setUp(true, true)
			na, ng, nd, ne := pn.a.nodes[0], pn.a.nodes[1], pn.a.nodes[2], pn.a.nodes[3]
			idA := pn.self(na)
			pn.tweakOwn(idA, func(m *api.ProjectMember) {
				m.Device = nd.id
				if change != nil {
					change(m)
				}
			})
			pn.join(ng)
			pn.join(nd)
			pn.settled()
			watch := []*node{ng, nd}
			none := func(when string) {
				t.Helper()
				for _, n := range watch {
					if err := n.d.syncProject(bg, pn.id); err != nil {
						t.Fatal(err)
					}
					if got := pn.removes(n, 0, idA); len(got) != 0 {
						t.Fatalf("%s: removed by %v", when, got)
					}
				}
			}
			gone := func(when string) {
				t.Helper()
				for _, n := range watch {
					n.d.projSyncs.add(pn.id)
					eventually(t, n.name+" to have removed alpha "+when, func() bool { return slices.Contains(pn.removes(n, 0, idA), pn.self(n)) })
					if len(pn.removes(n, 0, pn.self(ng)))+len(pn.removes(n, 0, pn.self(nd))) != 0 {
						t.Fatalf("%s knows a remove of a machine nobody revoked", n.name)
					}
				}
			}
			clk.add(proofWait + time.Minute)
			none("without a revocation")
			if change == nil {
				pn.a.revoke(na)
				gone("at once")
				return
			}
			pn.a.revoke(ne) // any revocation counts, also one the member has nothing to do with
			gone("once its time is up")
		})
	}
}

// TestUnprovenMemberHasTime: with a revocation in the chain, a member without
// a proof stays for proofWait from when it was first known here, over a
// restart, and whether the chain can be read or not.
func TestUnprovenMemberHasTime(t *testing.T) {
	var clk testClock
	pn := newProjNet(t, withClock(&clk), []string{"alpha", "gamma", "delta"}, []string{"beta"})
	na, ng, nd := pn.a.nodes[0], pn.a.nodes[1], pn.a.nodes[2]
	pn.a.revoke(nd)
	pn.setUp(true, true)
	idA := pn.self(na)
	pn.tweakOwn(idA, func(m *api.ProjectMember) { m.DeviceSig = make([]byte, 64) })
	pn.join(ng)
	since := pn.members(ng)[idA].LiveSince
	if since.IsZero() {
		t.Fatal("no time")
	}
	stays := func(when string) {
		t.Helper()
		if err := ng.d.syncProject(bg, pn.id); err != nil {
			t.Fatal(err)
		}
		if got := pn.removes(ng, 0, idA); len(got) != 0 {
			t.Fatalf("%s: removed by %v", when, got)
		}
	}
	// What the project itself says of its times is the relay's or a peer's word.
	p := pn.stored(ng)
	p.ExpiresAt, p.CreatedAt = p.ExpiresAt.Add(-1000*time.Hour), p.CreatedAt.Add(-1000*time.Hour)
	if _, err := openRaw(t, ng).Exec("UPDATE projects SET expires_at = ?, created_at = ?", p.ExpiresAt.Unix(), p.CreatedAt.Unix()); err != nil {
		t.Fatal(err)
	}
	stays("at once")
	clk.add(proofWait - time.Minute)
	stays("a minute before")
	ng.restart()
	pn.state(ng, store.ProjectActive)
	stays("after a restart")
	if got := pn.members(ng)[idA].LiveSince; !got.Equal(since) {
		t.Fatalf("the time starts again: %v, was %v", got, since)
	}
	pn.a.relay.mu.Lock()
	pn.a.relay.rawBody = map[string][]byte{api.PathChain: []byte("{")} // every chain sync fails
	pn.a.relay.mu.Unlock()
	clk.add(2 * time.Minute)
	ng.d.projSyncs.add(pn.id)
	eventually(t, "gamma to have removed alpha", func() bool { return slices.Contains(pn.removes(ng, 0, idA), pn.self(ng)) })
}

// addKey has by add the key of nobody's machine to the first side, and the
// relay serve that member without a proof.
func (pn *projNet) addKey(by, of *devicekey.Signer) project.MemberID {
	pn.t.Helper()
	p := pn.stored(pn.a.nodes[0])
	rec, err := project.SignStatement(by, project.Statement{Project: p.PID(), Side: 0, Kind: project.KindAdd, Sign: of.PublicKey(), Time: pn.a.nodes[0].d.nowSecond()})
	if err != nil {
		pn.t.Fatal(err)
	}
	id := project.MemberIDOf(of.PublicKey())
	pn.ps.set(func() {
		fp := pn.ps.all[pn.id]
		fp.recs[0] = append(fp.recs[0], rec)
		if !slices.ContainsFunc(fp.members, func(m *fakeMember) bool { return m.id == id }) {
			fp.members = append(fp.members, &fakeMember{id: id, sign: of.PublicKey(), dev: newSigner(pn.t).ID(), relay: pn.a.relay, enc: fp.members[0].enc})
		}
	})
	return id
}

func (pn *projNet) signer(n *node) *devicekey.Signer {
	pn.t.Helper()
	s, err := n.d.projectSigner(pn.id)
	if err != nil {
		pn.t.Fatal(err)
	}
	return s
}

// TestProofWaitIsInherited: a member without a proof adds another one shortly
// before its time is up, which gives neither of them more. Who has a proof
// stays, whoever added it.
func TestProofWaitIsInherited(t *testing.T) {
	var clk testClock
	pn := newProjNet(t, withClock(&clk), []string{"alpha", "gamma", "delta"}, []string{"beta"})
	for _, tn := range []*testNet{pn.a, pn.b} {
		tn.relay.setClock(clk.now)
	}
	na, ng, nd := pn.a.nodes[0], pn.a.nodes[1], pn.a.nodes[2]
	pn.a.revoke(nd)
	pn.setUp(true, true)
	pn.join(ng)
	pn.settled()
	idG, gamma := pn.self(ng), pn.signer(ng)
	ng.stop()
	live := func() map[project.MemberID]ed25519.PublicKey {
		if err := na.d.syncProject(bg, pn.id); err != nil {
			t.Fatal(err)
		}
		return pn.statements(na).sets[0].Live
	}
	first, second := newSigner(t), newSigner(t)
	id1 := pn.addKey(pn.signer(na), first)
	pn.addKey(first, gamma)
	if live()[id1] == nil {
		t.Fatal("removed at once")
	}
	clk.add(proofWait - time.Minute)
	id2 := pn.addKey(first, second)
	pn.addKey(second, first) // a circle gains nothing either
	if l := live(); l[id1] == nil || l[id2] == nil {
		t.Fatal("removed a minute before")
	}
	clk.add(time.Minute + time.Second)
	if l := live(); l[id1] != nil || l[id2] != nil || l[idG] == nil {
		t.Fatalf("live: first %v, second %v, gamma %v", l[id1] != nil, l[id2] != nil, l[idG] != nil)
	}
}

// TestRevokedAdderTakesUnprovenAlong: what a revoked machine added goes with it
// at once when it has no proof of its own.
func TestRevokedAdderTakesUnprovenAlong(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng := pn.a.nodes[0], pn.a.nodes[1]
	idG, gamma := pn.self(ng), pn.signer(ng)
	id := pn.addKey(gamma, newSigner(t))
	na.d.projSyncs.add(pn.id)
	eventually(t, "alpha to know it", func() bool { return pn.statements(na).sets[0].Live[id] != nil })
	ng.stop()
	pn.a.revoke(ng)
	eventually(t, "both to be gone", func() bool {
		l := pn.statements(na).sets[0].Live
		return l[idG] == nil && l[id] == nil
	})
}

// TestRevokedMachineIsNamedAsSuch: until a member signs its removal, a revoked
// machine is listed as one, and not one the chain does not have yet.
func TestRevokedMachineIsNamedAsSuch(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng := pn.a.nodes[0], pn.a.nodes[1]
	named := func(id devicekey.ID) ProjectMachine {
		return na.d.knownInfo(knownProject{ID: "p", State: api.ProjectActive, Machines: []ProjectMachine{{Device: id}}}).Machines[0]
	}
	if m := named(ng.id); m.Name != "gamma" || m.Revoked {
		t.Fatalf("%+v", m)
	}
	ng.stop()
	pn.a.revoke(ng)
	eventually(t, "alpha to know the revocation", func() bool { return named(ng.id).Name == "" })
	for id, want := range map[devicekey.ID]bool{ng.id: true, devicekey.IDFromSignKey(newSigner(t).PublicKey()): false, {}: false} {
		if m := named(id); m.Name != "" || m.Revoked != want {
			t.Errorf("%+v, want revoked %v", m, want)
		}
	}
}

// TestRemoveOnlyWhatIsProven: a relay that swaps two devices and leaves the
// proofs out has nobody remove the wrong machine by its name.
func TestRemoveOnlyWhatIsProven(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha", "gamma", "delta"}, []string{"beta"})
	pn.setUp(true, true)
	na, ng, nd := pn.a.nodes[0], pn.a.nodes[1], pn.a.nodes[2]
	pn.join(ng)
	idA, idG := pn.self(na), pn.self(ng)
	pn.ps.set(func() {
		pn.ps.tweak = func(to devicekey.ID, st *api.ProjectState) {
			for _, s := range st.Sides {
				for i := range s.Members {
					m := &s.Members[i]
					if other := map[project.MemberID]devicekey.ID{idA: ng.id, idG: na.id}[m.ID]; to == nd.id && other != (devicekey.ID{}) {
						m.Device, m.Join, m.DeviceSig = other, nil, nil
					}
				}
			}
		}
	})
	pn.join(nd)
	eventually(t, "delta to list all three", func() bool { return len(pn.info(nd).Machines) == 3 })
	for _, m := range pn.info(nd).Machines {
		if m.Unproven == m.Self {
			t.Errorf("%+v", m)
		}
	}
	for _, ref := range []string{"gamma", ng.id.String()} {
		_, err := nd.d.removeFromProject(bg, pn.id, ProjectRemoveReq{Machine: ref})
		if want := TextUnprovenMachine(ref, []string{idA.String()}); userText(err) != want {
			t.Errorf("%s: %v, want %q", ref, err, want)
		}
	}
	if len(pn.removes(nd, 0, idA))+len(pn.removes(nd, 0, idG)) != 0 {
		t.Fatal("removed one")
	}
	if _, err := nd.d.removeFromProject(bg, pn.id, ProjectRemoveReq{Machine: idG.String()}); err != nil {
		t.Fatal(err)
	}
	if len(pn.removes(nd, 0, idG)) != 1 || len(pn.removes(nd, 0, idA)) != 0 {
		t.Fatal("not gamma alone")
	}
	pn.state(ng, store.ProjectEnded)
}

// TestConfirmGivesUpTheJoin runs the real handler behind a prepared end.
func TestConfirmGivesUpTheJoin(t *testing.T) {
	var clk testClock
	pn := newProjNet(t, opConfig(&clk), []string{"alpha", "gamma"}, []string{"beta"})
	for _, tn := range []*testNet{pn.a, pn.b} {
		tn.relay.setClock(clk.now)
	}
	pn.setUp(true, true)
	na, ng := pn.a.nodes[0], pn.a.nodes[1]
	eventually(t, "a card for gamma", func() bool {
		have := false
		pn.ps.set(func() { have = pn.ps.all[pn.id].cards[ng.id].sealed != nil })
		return have
	})
	na.stop()
	pn.add(ng)
	eventually(t, "the join", func() bool { return pn.openJoins() == 1 })
	s := pn.session(ng, "one")
	ownedBy(t, ng, s.ID, opPeer.PID, opPeerStart)
	op := mustPrepare(t, ng, s.ID, OpProjectEnd, OpParams{Project: pn.label(ng)})
	res, err := ng.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: mustView(t, ng, op.ID).Digest})
	if err != nil || res.Project == nil || res.Project.Ended != projectEndTexts[endLeft] {
		t.Fatalf("%+v %v", res, err)
	}
	eventually(t, "the join to be gone", func() bool { return pn.openJoins() == 0 })
	na.start()
	pn.state(na, store.ProjectActive) // it goes on
}

// TestProofTimeInTheFuture: a start from before the clock was set back counts
// as now.
func TestProofTimeInTheFuture(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, idG := pn.a.nodes[0], pn.self(pn.a.nodes[1])
	if _, err := openRaw(t, na).Exec("UPDATE project_members SET live_since = live_since + 1000000"); err != nil {
		t.Fatal(err)
	}
	if err := na.d.syncProject(bg, pn.id); err != nil {
		t.Fatal(err)
	}
	if got := pn.members(na)[idG].LiveSince; got.After(na.d.now()) || got.IsZero() {
		t.Fatal(got)
	}
}

// TestNoCardBeforeProof: a machine that joins judges the first one by its
// proof, so nobody can join before the relay has it. A rate limit there is
// waited out.
func TestNoCardBeforeProof(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na := pn.a.nodes[0]
	var open atomic.Bool
	var asked atomic.Int32
	pn.failing(na, api.ProjectStepJoin, linkAnswer{code: api.CodeRateLimited, retryAfter: 1}, func() bool { asked.Add(1); return !open.Load() })
	pn.setUp(true, true)
	eventually(t, "the proof to be refused twice", func() bool { return asked.Load() >= 2 })
	cards := func() (n int) {
		pn.ps.set(func() {
			for _, c := range pn.ps.all[pn.id].cards {
				if c.from == na.id {
					n++
				}
			}
		})
		return n
	}
	if n := cards(); n != 0 {
		t.Fatalf("%d cards before the proof", n)
	}
	open.Store(true)
	eventually(t, "a card", func() bool { return cards() > 0 })
}

// TestJoinChecksTheOffer: a machine that joins takes nothing of a state whose
// offer the inviter did not sign.
func TestJoinChecksTheOffer(t *testing.T) {
	pn, _, ng := beforeJoin(t)
	pn.ps.set(func() {
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			if dev == ng.id && st.Offer != nil {
				o := *st.Offer
				o.Sig = make([]byte, len(o.Sig))
				st.Offer = &o
			}
		}
	})
	pn.add(ng)
	eventually(t, "the add", func() bool {
		have := false
		pn.ps.set(func() { have = len(pn.ps.all[pn.id].recs[0]) > 0 })
		return have
	})
	if err := ng.d.syncProject(bg, pn.id); !errors.Is(err, errOfferUnverified) {
		t.Fatal(err)
	}
	if p := pn.stored(ng); p.State != store.ProjectJoining || len(pn.statements(ng).stored) != 0 {
		t.Fatalf("%+v", p)
	}
	pn.ps.set(func() { pn.ps.tweak = nil })
	pn.state(ng, store.ProjectActive)
}

// TestAddedAndRevokedWhileAway: a machine finds one in the project that was
// added and revoked while it was off, and that the relay names no device of.
func TestAddedAndRevokedWhileAway(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha", "gamma", "delta"}, []string{"beta"})
	pn.setUp(true, true)
	na, ng, nd := pn.a.nodes[0], pn.a.nodes[1], pn.a.nodes[2]
	pn.join(ng)
	pn.settled()
	eventually(t, "a card for delta", func() bool {
		have := false
		pn.ps.set(func() { have = pn.ps.all[pn.id].cards[nd.id].sealed != nil })
		return have
	})
	na.stop()
	pn.join(nd)
	idD := pn.self(nd)
	ng.stop()
	pn.tweakOwn(idD, func(m *api.ProjectMember) { m.Device = devicekey.ID{} })
	pn.a.revoke(nd)
	// The first read alpha gets once it knows of the revocation has to do.
	var d atomic.Pointer[daemon]
	var reads atomic.Int32
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			if step != stepState || dev != na.id {
				return nil
			}
			if d := d.Load(); d != nil {
				if _, active := d.chain.State().Device(nd.id); !active && reads.Add(1) == 1 {
					return nil
				}
			}
			return &linkAnswer{code: api.CodeUnavailable}
		}
	})
	na.start()
	d.Store(na.d)
	eventually(t, "alpha to have removed delta", func() bool { return slices.Contains(pn.removes(na, 0, idD), pn.self(na)) })
}

// openJoins counts the open joins the relay has.
func (pn *projNet) openJoins() (n int) {
	pn.ps.set(func() { n = len(pn.ps.all[pn.id].joins) })
	return n
}

// TestGivingUpAJoin: a machine that stops waiting takes its join back, however
// often the relay fails, and nobody adds it later.
func TestGivingUpAJoin(t *testing.T) {
	pn, na, ng := beforeJoin(t)
	na.stop()
	pn.add(ng)
	eventually(t, "the join", func() bool { return pn.openJoins() == 1 })
	var asked atomic.Int32
	pn.failing(ng, "DELETE DELETE "+api.PathProjects+"/{id}/join", linkAnswer{code: api.CodeUnavailable}, func() bool { return asked.Add(1) <= 3 })
	info, err := ng.d.endOrStopWaiting(bg, pn.id, ProjectEndReq{Waiting: true})
	if err != nil || info.State != ProjectEnded || info.Ended != projectEndTexts[endLeft] {
		t.Fatalf("%+v %v", info, err)
	}
	if _, ok := ng.d.currentProjectKeys().Get(pn.id); !ok {
		t.Fatal("the keys went before the relay answered")
	}
	eventually(t, "the join to be gone", func() bool { return pn.openJoins() == 0 })
	eventually(t, "the keys to be gone", func() bool { _, ok := ng.d.currentProjectKeys().Get(pn.id); return !ok })
	na.start()
	eventually(t, "quiet", func() bool { return pn.quietFor(300 * time.Millisecond) })
	if n := len(pn.statements(na).sets[0].Live); n != 1 {
		t.Fatalf("%d machines", n)
	}
	pn.join(ng) // and it can join again
}

// TestGivingUpAJoinTooLate: a member added the machine before it took its join
// back, and it has not heard of it. It removes itself.
func TestGivingUpAJoinTooLate(t *testing.T) {
	pn, na, ng := beforeJoin(t)
	pn.failing(ng, stepState, linkAnswer{code: api.CodeUnavailable}, func() bool { return pn.stored(ng).State == store.ProjectJoining })
	pn.add(ng)
	idG := pn.self(ng)
	eventually(t, "alpha to have added gamma", func() bool { return pn.statements(na).sets[0].Live[idG] != nil })
	if _, err := ng.d.endOrStopWaiting(bg, pn.id, ProjectEndReq{Waiting: true}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "alpha to know that gamma left", func() bool { return slices.Contains(pn.removes(na, 0, idG), idG) })
	if p := pn.stored(na); p.State != store.ProjectActive {
		t.Fatalf("%+v", p)
	}
}

// TestEndDoesWhatWasConfirmed: a machine that was let in between the question
// and the request does not end the project by giving up, and one that waits
// does not give up by ending it.
func TestEndDoesWhatWasConfirmed(t *testing.T) {
	pn, na, ng := beforeJoin(t)
	na.stop()
	pn.add(ng)
	if _, err := ng.d.endOrStopWaiting(bg, pn.id, ProjectEndReq{}); userText(err) != TextProjectWaiting || pn.stored(ng).State != store.ProjectJoining {
		t.Fatalf("%v, %+v", err, pn.stored(ng))
	}
	na.start()
	pn.state(ng, store.ProjectActive)
	if _, err := ng.d.endOrStopWaiting(bg, pn.id, ProjectEndReq{Waiting: true}); userText(err) != TextProjectJoined || pn.stored(ng).State != store.ProjectActive {
		t.Fatalf("%v, %+v", err, pn.stored(ng))
	}
	if _, err := ng.d.endOrStopWaiting(bg, pn.id, ProjectEndReq{}); err != nil {
		t.Fatal(err)
	}
	pn.state(na, store.ProjectEnded)
}

// TestAddAgainWhileLeaving: the machine joins again before the relay has
// answered that it gave up the first time.
func TestAddAgainWhileLeaving(t *testing.T) {
	leave := "DELETE DELETE " + api.PathProjects + "/{id}/join"
	setup := func(t *testing.T, added bool) (pn *projNet, na, ng *node, answer *atomic.Bool) {
		pn, na, ng = beforeJoin(t)
		answer = &atomic.Bool{}
		pn.ps.set(func() {
			pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
				if dev == ng.id && !answer.Load() && (step == leave || step == stepState) {
					return &linkAnswer{code: api.CodeUnavailable}
				}
				return nil
			}
		})
		if !added {
			na.stop()
		}
		pn.add(ng)
		if added {
			eventually(t, "alpha to have added gamma", func() bool { return len(pn.statements(na).sets[0].Live) == 2 })
		}
		if _, err := ng.d.endOrStopWaiting(bg, pn.id, ProjectEndReq{Waiting: true}); err != nil {
			t.Fatal(err)
		}
		return pn, na, ng, answer
	}
	again := func(pn *projNet, ng *node) error {
		_, err := ng.d.addProject(bg, ProjectAddReq{Project: pn.id, Place: pn.place(ng), Files: true, Wake: true})
		return err
	}
	t.Run("204", func(t *testing.T) {
		pn, na, ng, answer := setup(t, false)
		first := pn.stored(ng).Self()
		answer.Store(true)
		if err := again(pn, ng); err != nil {
			t.Fatal(err)
		}
		na.start()
		if p := pn.state(ng, store.ProjectActive); p.Self() == first {
			t.Fatal("joined with the old key")
		}
	})
	t.Run("conflict", func(t *testing.T) {
		pn, na, ng, answer := setup(t, true)
		first := pn.stored(ng).Self()
		answer.Store(true)
		if err := again(pn, ng); err != nil {
			t.Fatal(err)
		}
		pn.state(ng, store.ProjectActive)
		eventually(t, "the first membership to end", func() bool { return slices.Contains(pn.removes(na, 0, first), first) })
	})
	t.Run("unavailable", func(t *testing.T) {
		pn, _, ng, answer := setup(t, true)
		first := pn.stored(ng).Self()
		for range 2 {
			if err := again(pn, ng); err == nil {
				t.Fatal("added with a leave still pending")
			}
			sl, ok := ng.d.currentProjectKeys().Get(pn.id)
			if !ok || project.MemberIDOf(devicekey.NewSigner(sl.Seed).PublicKey()) != first {
				t.Fatal("the old keys are gone")
			}
		}
		answer.Store(true)
		if err := again(pn, ng); err != nil {
			t.Fatal(err)
		}
		pn.state(ng, store.ProjectActive)
	})
}

// TestProjectSetUpElsewhere: another machine of the account sees a project that
// is not active yet, and cannot do anything with it.
func TestProjectSetUpElsewhere(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng := pn.a.nodes[0], pn.a.nodes[1]
	inv, err := na.d.inviteProject(bg, ProjectInviteReq{Place: pn.place(na), Label: "to b"})
	if err != nil {
		t.Fatal(err)
	}
	pn.id = inv.ID
	if err := ng.d.syncKnownProjects(bg); err != nil {
		t.Fatal(err)
	}
	if ps, err := ng.d.adminProjects(bg); err != nil || len(ps) != 1 || ps[0].ID != inv.ID || ps[0].State != ProjectElsewhere {
		t.Fatalf("%+v %v", ps, err)
	}
	_, scope := ng.d.scopeProject(bg, inv.ID, ProjectScope{})
	_, end := ng.d.endOrStopWaiting(bg, inv.ID, ProjectEndReq{})
	_, accept := ng.d.acceptProject(bg, inv.ID, ProjectAcceptReq{Fingerprint: "x"})
	_, show := ng.d.projectInvite(bg, inv.ID)
	_, print := ng.d.projectFingerprint(bg, inv.ID)
	_, add := ng.d.addProject(bg, ProjectAddReq{Project: inv.ID, Place: pn.place(ng)})
	for what, err := range map[string]error{"scope": scope, "end": end, "accept": accept, "show": show, "fingerprint": print, "add": add} {
		if userText(err) != textElsewhere {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// TestJoinOutlivesRelayTrouble: a relay that has trouble with a join has not
// refused it.
func TestJoinOutlivesRelayTrouble(t *testing.T) {
	pn, _, ng := beforeJoin(t)
	var asked atomic.Int32
	pn.failing(ng, api.ProjectStepJoin, linkAnswer{code: api.CodeUnavailable}, func() bool { return asked.Add(1) <= 2 })
	pn.join(ng)
}

// TestRelayWithoutProjects: a relay that went back to an earlier release
// answers not_found for all of projects. Nothing owed to it counts as settled.
func TestRelayWithoutProjects(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	idG := pn.self(pn.a.nodes[1])
	old := func(on bool) { pn.ps.set(func() { pn.ps.old = on }) }
	pn.failing(na, api.ProjectStepStatements, linkAnswer{down: true}, func() bool { return true })
	if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "gamma"}); err != nil {
		t.Fatal(err)
	}
	old(true)
	pn.ps.set(func() { pn.ps.hook = nil })
	if err := na.d.syncProject(bg, pn.id); err == nil {
		t.Fatal("synced")
	}
	if !slices.ContainsFunc(pn.statements(na).stored, func(s store.ProjectStatement) bool { return s.Unposted }) {
		t.Fatal("the remove counts as posted")
	}
	if _, err := na.d.endOrStopWaiting(bg, "to b", ProjectEndReq{}); err != nil {
		t.Fatal(err)
	}
	if p := pn.stored(na); p.Pending == nil {
		t.Fatal("the end counts as posted")
	}
	old(false)
	if err := na.d.syncProject(bg, pn.id); err != nil {
		t.Fatal(err)
	}
	pn.state(nb, store.ProjectEnded)
	if len(pn.removes(na, 0, idG)) == 0 {
		t.Fatal("the remove is gone")
	}
}

// TestLoneNotFoundSettlesNothing: one request is answered with not_found while
// the relay lists the project.
func TestLoneNotFoundSettlesNothing(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, idG := pn.a.nodes[0], pn.self(pn.a.nodes[1])
	var steps [2]atomic.Int32
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			for i, s := range []string{api.ProjectStepStatements, api.ProjectStepEnd} {
				if step == s && dev == na.id && steps[i].Add(1) == 1 {
					return &linkAnswer{code: api.CodeNotFound}
				}
			}
			return nil
		}
	})
	if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "gamma"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "beta to have the remove", func() bool { return len(pn.removes(pn.b.nodes[0], 0, idG)) == 1 })
	if _, err := na.d.endOrStopWaiting(bg, "to b", ProjectEndReq{}); err != nil {
		t.Fatal(err)
	}
	pn.state(pn.b.nodes[0], store.ProjectEnded)
}

func TestRedeemWithoutProjectRelay(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	inv, err := na.d.inviteProject(bg, ProjectInviteReq{Place: pn.place(na), Label: "to b"})
	if err != nil {
		t.Fatal(err)
	}
	pn.ps.set(func() { pn.ps.old = true })
	if _, err := nb.d.redeemProject(bg, ProjectRedeemReq{Place: pn.place(nb), Invite: inv.Invite, Label: "to a"}); userText(err) != textNoProjectRelay {
		t.Fatal(err)
	}
}

// TestOneListForManyEvents: events of projects this machine is not in lead to
// a few reads of the account's list, not one each.
func TestOneListForManyEvents(t *testing.T) {
	pn, _, ng := beforeJoin(t)
	var lists atomic.Int32
	pn.failing(ng, "GET GET "+api.PathProjects, linkAnswer{}, func() bool { lists.Add(1); return false })
	for i := range 20 {
		ng.d.projSyncs.add(fmt.Sprintf("p%d", i))
	}
	eventually(t, "a read", func() bool { return lists.Load() > 0 })
	eventually(t, "quiet", func() bool { return pn.quietFor(300 * time.Millisecond) })
	if n := lists.Load(); n > 5 {
		t.Fatalf("%d reads of the list", n)
	}
}
