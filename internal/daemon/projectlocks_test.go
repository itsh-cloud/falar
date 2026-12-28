package daemon

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/project"
)

// second sets up another project between the same two machines.
func (pn *projNet) second() *projNet {
	pn.t.Helper()
	q := *pn
	q.dirs, q.id, q.suffix = map[*node]string{}, "", " 2"
	q.setUp(true, true)
	q.settledOf(q.a.nodes[0], q.b.nodes[0])
	return &q
}

// hang has the relay answer nothing to step of n about pn until the returned
// func runs, and reports through held whether a request waits.
func (pn *projNet) hang(n *node, step string) (held *atomic.Int32, release func()) {
	held = &atomic.Int32{}
	open := make(chan struct{})
	id := pn.id
	pn.ps.set(func() {
		pn.ps.hang = func(s string, dev devicekey.ID, of string) {
			if s == step && dev == n.id && of == id {
				held.Add(1)
				<-open
			}
		}
	})
	release = sync.OnceFunc(func() {
		pn.ps.set(func() { pn.ps.hang = nil })
		close(open)
	})
	pn.t.Cleanup(release)
	return held, release
}

// soon fails when cond takes longer than a request of a sync may.
func soon(t *testing.T, what string, cond func() bool) {
	t.Helper()
	const limit = 5 * time.Second
	for start := time.Now(); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > limit {
			t.Fatalf("%s took longer than %v", what, limit)
		}
	}
}

// TestHangingRequestHoldsUpNothingElse: the relay does not answer one request
// about one project. Messages over it and over others, those of the own
// account and the end of the project take their normal time.
func TestHangingRequestHoldsUpNothingElse(t *testing.T) {
	for name, step := range map[string]string{"state": stepState, "cards": api.ProjectStepCards, "statements": api.ProjectStepStatements} {
		t.Run(name, func(t *testing.T) {
			pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
			q := pn.second()
			na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
			from, to := pn.session(na, "from"), pn.session(nb, "to")
			from2, to2 := q.session(na, "from2"), q.session(nb, "to2")
			own := ng.register("/w/own")
			pn.sees(na, "to")
			pn.sees(nb, "from")
			q.sees(na, "to2")

			held, _ := pn.hang(na, step)
			switch step {
			case api.ProjectStepCards:
				if _, err := openRaw(t, na).Exec("DELETE FROM project_cards"); err != nil {
					t.Fatal(err)
				}
			case api.ProjectStepStatements:
				go func() { _, _ = na.d.removeFromProject(bg, pn.id, ProjectRemoveReq{Machine: "gamma"}) }()
			}
			na.d.projSyncs.add(pn.id)
			eventually(t, "a request to hang", func() bool { return held.Load() > 0 })

			q.send(na, from2, "to2", "over the other")
			soon(t, "a send over another project", func() bool { return q.unread(nb, to2) == 1 })
			pn.send(na, from, "to", "over this one")
			soon(t, "a send over the same project", func() bool { return pn.unread(nb, to) == 1 })
			pn.send(nb, to, "from", "back")
			soon(t, "a message received over it", func() bool { return pn.unread(na, from) == 1 })
			before := na.unread(from.ID)
			ng.d.dropPeers()
			if _, err := ng.d.send(bg, SendReq{FromSession: own.ID, To: from.ID, Text: "from home"}); err != nil {
				t.Fatal(err)
			}
			soon(t, "a message of the own account", func() bool { return na.unread(from.ID) > before })
			q.session(na, "another")
			soon(t, "a session list of another project", func() bool {
				return slices.ContainsFunc(q.info(nb).Sessions, func(s ProjectSession) bool { return s.Name == "another" })
			})
			start := time.Now()
			info, err := na.d.endOrStopWaiting(bg, pn.id, ProjectEndReq{})
			if err != nil || info.State != ProjectEnded || time.Since(start) > 5*time.Second {
				t.Fatalf("%+v %v after %v", info, err, time.Since(start))
			}
		})
	}
}

// TestEndDuringAccept: the user ends a project while the relay has not
// answered its acceptance. The answer does not bring the project back.
func TestEndDuringAccept(t *testing.T) {
	pn := newProjNet(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	inv, err := na.d.inviteProject(bg, ProjectInviteReq{Place: pn.place(na), Label: "to b"})
	if err != nil {
		t.Fatal(err)
	}
	pn.id = inv.ID
	info, err := nb.d.redeemProject(bg, ProjectRedeemReq{Place: pn.place(nb), Invite: inv.Invite, Label: "to a"})
	if err != nil {
		t.Fatal(err)
	}
	pn.state(na, store.ProjectRedeemed)
	held, release := pn.hang(na, api.ProjectStepAccept)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = na.d.acceptProject(bg, inv.ID, ProjectAcceptReq{Fingerprint: info.Fingerprint})
	}()
	eventually(t, "the acceptance", func() bool { return held.Load() > 0 })
	if _, err := na.d.endOrStopWaiting(bg, inv.ID, ProjectEndReq{}); err != nil {
		t.Fatal(err)
	}
	release()
	<-done
	if p := pn.stored(na); p.State != store.ProjectEnded || p.EndReason != endRevoked {
		t.Fatalf("%+v", p)
	}
	pn.state(nb, store.ProjectEnded)
}

// refusing has the relay refuse every statement of n, and with it the state read
// that follows, until open is set.
func (pn *projNet) refusing(n *node, open *atomic.Bool) {
	var failRead atomic.Bool
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			switch {
			case dev != n.id || open.Load():
			case step == api.ProjectStepStatements:
				failRead.Store(true)
				return &linkAnswer{code: api.CodeConflict}
			case step == stepState && failRead.CompareAndSwap(true, false):
				return &linkAnswer{code: api.CodeUnavailable}
			}
			return nil
		}
	})
}

// TestLeaveSettlesRemovesFirst: a machine leaves while the relay does not have
// the remove it signed before. It keeps its keys until the relay does.
func TestLeaveSettlesRemovesFirst(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma", "delta"}, []string{"beta"})
	na, ng := pn.a.nodes[0], pn.a.nodes[1]
	idA, idD := pn.self(na), pn.self(pn.a.nodes[2])
	pn.a.nodes[2].stop()
	var open atomic.Bool
	pn.refusing(na, &open)
	if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "delta"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "alpha to leave", func() bool {
		_, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "alpha"})
		return err == nil
	})
	if p := pn.stored(na); p.State != store.ProjectEnded || p.EndReason != endLeft {
		t.Fatalf("%+v", p)
	}
	na.restart() // which cleans the keys
	if _, ok := na.d.currentProjectKeys().Get(pn.id); !ok {
		t.Fatal("the keys went before the relay had the removes")
	}
	if _, err := na.d.addProject(bg, ProjectAddReq{Project: pn.id, Place: pn.place(na)}); err == nil {
		t.Fatal("added again with a remove open")
	}
	open.Store(true)
	na.d.projSyncs.add(pn.id)
	eventually(t, "both to be out", func() bool {
		return slices.Contains(pn.removes(ng, 0, idD), idA) && slices.Contains(pn.removes(ng, 0, idA), idA)
	})
	eventually(t, "the keys to go", func() bool { _, ok := na.d.currentProjectKeys().Get(pn.id); return !ok })
	if w := na.warnings(warnProjectNotRemoved); len(w) != 0 {
		t.Fatalf("%+v", w)
	}
}

// TestRemovedBeforeItsRemove: another machine removes this one before the relay
// has the remove it signed, so only the user can still see to that.
func TestRemovedBeforeItsRemove(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma", "delta"}, []string{"beta"})
	na, ng := pn.a.nodes[0], pn.a.nodes[1]
	idD := pn.self(pn.a.nodes[2])
	pn.a.nodes[2].stop()
	number := pn.statements(na).number(0, idD)
	var open atomic.Bool
	pn.refusing(na, &open)
	if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "delta"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ng.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "alpha"}); err != nil {
		t.Fatal(err)
	}
	open.Store(true)
	na.d.projSyncs.add(pn.id)
	pn.state(na, store.ProjectEnded)
	eventually(t, "the warning", func() bool { return len(na.warnings(warnProjectNotRemoved)) == 1 })
	if d := na.warnings(warnProjectNotRemoved)[0].Detail; !strings.Contains(d, fmt.Sprintf("machine %d of yours", number)) || !strings.Contains(d, "falar project remove "+idD.String()+" --project "+pn.id) {
		t.Fatal(d)
	}
	eventually(t, "the keys to go", func() bool { _, ok := na.d.currentProjectKeys().Get(pn.id); return !ok })
	if owed, err := na.d.owedStatements(pn.id); err != nil || len(owed) != 0 {
		t.Fatalf("%d statements owed, %v", len(owed), err)
	}
}

// TestRemoveSignsOnCompleteStatements: a message brings a statement while the
// read a remove rests on is under way, so its answer may lack what the message
// told. The remove is signed on a new one.
func TestRemoveSignsOnCompleteStatements(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta", "delta"})
	na, ng, nb, nd := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0], pn.b.nodes[1]
	p := pn.stored(nb)
	rem := project.Removals(p.Roots[p.Side], p.PID(), p.Side, pn.statements(nb).recs[p.Side], p.Self(), pn.self(nd))[0]
	rec, err := project.SignStatement(devicekey.NewSigner(pn.seeds[nb]), project.Statement{Project: p.PID(), Side: p.Side, Kind: project.KindRemove,
		Member: rem.Member, Keep: rem.Keep, Time: nb.d.nowSecond()})
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "quiet", func() bool { return pn.quietFor(300 * time.Millisecond) })
	idG := pn.self(ng)
	var reads atomic.Int32
	pn.ps.set(func() {
		pn.ps.tweak = func(dev devicekey.ID, _ *api.ProjectState) {
			if dev != na.id || reads.Add(1) != 1 {
				return
			}
			if len(pn.removes(na, 0, idG)) != 0 {
				t.Error("signed before the read")
			}
			if _, err := na.d.mergeStatements(pn.stored(na), 1, []project.Record{rec}); err != nil {
				t.Error(err)
			}
		}
	})
	if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "gamma"}); err != nil {
		t.Fatal(err)
	}
	if n := reads.Load(); n < 2 || len(pn.removes(na, 0, idG)) == 0 {
		t.Fatalf("%d reads, removes %v", n, pn.removes(na, 0, idG))
	}
}

// waitLimit ends the test run when the test hangs. Loops under projMu hold up
// its clean-up as well, so failing the test is not enough. What it is for never
// ends, so the limit leaves room for a slow machine.
func waitLimit(t *testing.T) {
	t.Helper()
	name := t.Name()
	timer := time.AfterFunc(3*time.Minute, func() { panic(name + " hangs") })
	t.Cleanup(func() { timer.Stop() })
}

// TestWaitStartsEnds: no answers about the members keep it going.
func TestWaitStartsEnds(t *testing.T) {
	waitLimit(t)
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na := pn.a.nodes[0]
	id := pn.addKey(pn.signer(na), newSigner(t))
	if err := na.d.syncProject(bg, pn.id); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	starts := waitStarts(pn.statements(na).recs[0], []project.MemberID{id}, func(of project.MemberID) (time.Time, bool) {
		at = at.Add(time.Second)
		return at, of != id
	})
	if starts[id].IsZero() {
		t.Fatal("no start")
	}
}

// TestJoinAfterRemovedMachine: a machine was added, revoked and removed before
// another one joins.
func TestJoinAfterRemovedMachine(t *testing.T) {
	waitLimit(t)
	pn := newProjNet(t, nil, []string{"alpha", "gamma", "delta"}, []string{"beta"})
	na, ng, nd := pn.a.nodes[0], pn.a.nodes[1], pn.a.nodes[2]
	pn.setUp(true, true)
	pn.join(ng)
	pn.settled()
	idG := pn.self(ng)
	ng.stop()
	pn.a.revoke(ng)
	eventually(t, "alpha to have removed gamma", func() bool { return len(pn.removes(na, 0, idG)) > 0 })
	eventually(t, "the relay to have the remove", func() bool {
		owed, err := na.d.owedStatements(pn.id)
		return err == nil && len(owed) == 0
	})
	// The fake keeps one card for each machine, and delta's may be gamma's.
	if _, err := openRaw(t, na).Exec("DELETE FROM project_cards"); err != nil {
		t.Fatal(err)
	}
	na.d.projSyncs.add(pn.id)
	pn.join(nd)
}

// TestCleanKeysSparesNewOnes: the clean-up runs while a machine that joins
// again has its new keys, but not its row yet.
func TestCleanKeysSparesNewOnes(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na := pn.a.nodes[0]
	if _, err := na.d.endOrStopWaiting(bg, pn.id, ProjectEndReq{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the end to be posted", func() bool { return pn.stored(na).Pending == nil })
	na.d.projMu.Lock()
	signer, enc, err := na.d.newProjectKeys(pn.id, nil, na.d.nowSecond())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); na.d.cleanProjectKeys() }()
	time.Sleep(100 * time.Millisecond)
	p := pn.stored(na)
	p.State, p.EndReason, p.OwnSign = store.ProjectJoining, "", signer.PublicKey()
	err = na.d.store.PutProject(p, enc.Public().KeyID())
	na.d.projMu.Unlock()
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := na.d.currentProjectKeys().Get(pn.id); !ok {
		t.Fatal("the new keys are gone")
	}
}

// TestLeavingEndsAtOnce: the project has ended here for the reason the user
// gave before the relay answers, so nothing else can end it for another.
func TestLeavingEndsAtOnce(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na := pn.a.nodes[0]
	held, release := pn.hang(na, api.ProjectStepStatements)
	done := make(chan error, 1)
	go func() {
		_, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "alpha"})
		done <- err
	}()
	eventually(t, "the remove to be posted", func() bool { return held.Load() > 0 })
	if p := pn.stored(na); p.State != store.ProjectEnded || p.EndReason != endLeft {
		t.Fatalf("%+v", p)
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if w := na.warnings(warnProjectRemoved); len(w) != 0 {
		t.Fatalf("%+v", w)
	}
	eventually(t, "the keys to go", func() bool { _, ok := na.d.currentProjectKeys().Get(pn.id); return !ok })
}

// TestGivingUpStoppedHalfway: the daemon stopped after it stored that the join
// goes back, and before it stored the end.
func TestGivingUpStoppedHalfway(t *testing.T) {
	pn, na, ng := beforeJoin(t)
	na.stop()
	pn.add(ng)
	eventually(t, "the join", func() bool { return pn.openJoins() == 1 })
	ng.d.projMu.Lock()
	p := pn.stored(ng)
	p.Pending = projectRequest{Step: stepLeave}.encode()
	err := ng.d.store.UpdateProject(p, devicekey.KeyID{})
	ng.d.projMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	ng.restart()
	if p := pn.state(ng, store.ProjectEnded); p.EndReason != endLeft {
		t.Fatalf("%+v", p)
	}
	eventually(t, "the join and the keys to go", func() bool {
		_, ok := ng.d.currentProjectKeys().Get(pn.id)
		return !ok && pn.openJoins() == 0 && pn.stored(ng).Pending == nil
	})
}

// TestAnnouncementWaitsOutLimit: a message waits for a new key whose
// announcement the relay takes only later.
func TestAnnouncementWaitsOutLimit(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from := pn.session(na, "from")
	pn.session(nb, "to")
	pn.sees(na, "to")
	var asked atomic.Int32
	pn.failing(na, api.ProjectStepAnnounce, linkAnswer{code: api.CodeRateLimited, retryAfter: 3600}, func() bool { asked.Add(1); return true })
	na.d.projMu.Lock()
	p := pn.stored(na)
	p.FreshKey = true
	err := na.d.store.UpdateProject(p, devicekey.KeyID{})
	na.d.projMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	pn.send(na, from, "to", "hello")
	eventually(t, "the announcement", func() bool { return asked.Load() > 0 })
	time.Sleep(2 * time.Second)
	if n := asked.Load(); n > 4 {
		t.Fatalf("announced %d times", n)
	}
}

// TestStrangerOutlivesRelayTrouble: the first message of a machine that joined
// a moment ago comes while the relay cannot serve the state.
func TestStrangerOutlivesRelayTrouble(t *testing.T) {
	pn := newProjNet(t, func(c *config) { c.waitRetry = time.Second }, []string{"alpha"}, []string{"beta", "delta"})
	pn.setUp(true, true)
	na, nd := pn.a.nodes[0], pn.b.nodes[1]
	from := pn.session(na, "from")
	pn.sees(pn.b.nodes[0], "from")
	var open atomic.Bool
	pn.failing(na, stepState, linkAnswer{code: api.CodeUnavailable}, func() bool { return !open.Load() })
	pn.join(nd)
	pn.forge(nd, na, project.KindText, pn.textTo(na, from, "hello"))
	time.Sleep(500 * time.Millisecond)
	if n := pn.unread(na, from); n != 0 {
		t.Fatalf("%d messages of a machine nobody added", n)
	}
	open.Store(true)
	eventually(t, "the message", func() bool { return pn.unread(na, from) == 1 })
}

// strangers has five messages of delta, which alpha does not know, and one of
// the own account behind them on the way to alpha. alpha has read the state no
// more since deaf was called.
func strangers(t *testing.T, waitRetry time.Duration, deaf func(pn *projNet, na *node)) (pn *projNet, na *node, from LocalSession) {
	t.Helper()
	pn = newProjNet(t, func(c *config) { c.waitRetry = waitRetry }, []string{"alpha", "gamma"}, []string{"beta", "delta"})
	pn.setUp(true, true)
	na, ng, nd := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[1]
	from, own := pn.session(na, "from"), ng.register("/w/own")
	pn.sees(pn.b.nodes[0], "from")
	ng.knows(from.ID)
	deaf(pn, na)
	pn.join(nd)
	for range 5 {
		pn.forge(nd, na, project.KindText, pn.textTo(na, from, "hello"))
	}
	if _, err := ng.d.send(bg, SendReq{FromSession: own.ID, To: from.ID, Text: "from home"}); err != nil {
		t.Fatal(err)
	}
	return pn, na, from
}

// TestStrangerHoldsUpOwnMessagesBriefly: the state cannot be read, so the
// messages of a machine not known here are dropped in the end, and those of
// the own account behind them arrive.
func TestStrangerHoldsUpOwnMessagesBriefly(t *testing.T) {
	for name, ans := range map[string]linkAnswer{
		"refused": {code: api.CodeRateLimited}, "retry_after": {code: api.CodeRateLimited, retryAfter: 3600}, "no answer": {down: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pn, na, from := strangers(t, 100*time.Millisecond, func(pn *projNet, na *node) {
				pn.failing(na, stepState, ans, func() bool { return true })
			})
			within(t, 10*time.Second, "the message of the own account", func() bool { return na.unread(from.ID) == 1 })
			if len(na.warnings(warnProjectBadEnvelope)) == 0 || pn.unread(na, from) != 1 {
				t.Fatalf("%d messages, warnings %+v", pn.unread(na, from), na.warnings(warnProjectBadEnvelope))
			}
		})
	}
}

// TestStrangerReadsAreFew: each read of the state takes all the time a request
// may. Once the stream has stopped twice, no message costs another read.
func TestStrangerReadsAreFew(t *testing.T) {
	t.Parallel()
	var held *atomic.Int32
	_, na, from := strangers(t, 100*time.Millisecond, func(pn *projNet, na *node) { held, _ = pn.hang(na, stepState) })
	within(t, 3*projectRequestLimit, "the message of the own account", func() bool { return na.unread(from.ID) == 1 })
	// Two within the stream, and the syncs' one after the other meanwhile.
	if n := held.Load(); n > 6 {
		t.Fatalf("%d reads", n)
	}
}

// TestStrangerSurvivesCuts: the network breaks again and again while the first
// message of a new machine is there. These stops do not count.
func TestStrangerSurvivesCuts(t *testing.T) {
	t.Parallel()
	pn := newProjNet(t, func(c *config) { c.waitRetry = 100 * time.Millisecond }, []string{"alpha"}, []string{"beta", "delta"})
	pn.setUp(true, true)
	na, nd := pn.a.nodes[0], pn.b.nodes[1]
	from := pn.session(na, "from")
	pn.sees(pn.b.nodes[0], "from")
	var up atomic.Bool
	pn.failing(na, stepState, linkAnswer{down: true}, func() bool {
		if up.Load() {
			return false
		}
		go pn.a.relay.srv.CloseClientConnections()
		time.Sleep(50 * time.Millisecond)
		return true
	})
	pn.join(nd)
	pn.forge(nd, na, project.KindText, pn.textTo(na, from, "hello"))
	time.Sleep(15 * time.Second)
	up.Store(true)
	eventually(t, "the message", func() bool { return pn.unread(na, from) == 1 })
}

// TestStopEndsAfterFailedChainSync: the chain sync that has the stream start
// again fails, and no event asks for another one.
func TestStopEndsAfterFailedChainSync(t *testing.T) {
	t.Parallel()
	pn := newProjNet(t, func(c *config) { c.waitRetry = 100 * time.Millisecond }, []string{"alpha"}, []string{"beta", "delta"})
	pn.setUp(true, true)
	na, nd := pn.a.nodes[0], pn.b.nodes[1]
	from := pn.session(na, "from")
	pn.sees(pn.b.nodes[0], "from")
	var open atomic.Bool
	pn.failing(na, stepState, linkAnswer{code: api.CodeUnavailable}, func() bool { return !open.Load() })
	pn.join(nd)
	text := pn.textTo(na, from, "hello")
	fails := func(n int) (was int) {
		pn.a.relay.mu.Lock()
		defer pn.a.relay.mu.Unlock()
		was, pn.a.relay.chainFails = pn.a.relay.chainFails, n
		return was
	}
	fails(1000)
	pn.forge(nd, na, project.KindText, text)
	eventually(t, "a failed chain sync after the stop", func() bool {
		na.d.mu.Lock()
		skipping := na.d.skipping
		na.d.mu.Unlock()
		n := fails(1000)
		return skipping && n < 1000
	})
	open.Store(true)
	fails(0)
	within(t, 10*time.Second, "the message", func() bool { return pn.unread(na, from) == 1 })
}

// TestSendToMachineTheRelayLacks: the refusal says what is wrong.
func TestSendToMachineTheRelayLacks(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na := pn.a.nodes[0]
	from := pn.session(na, "from")
	pn.session(pn.b.nodes[0], "to")
	pn.sees(na, "to")
	pn.failing(na, api.ProjectStepMessages, linkAnswer{code: api.CodeNotFound}, func() bool { return true })
	if got := pn.refusedLate(na, from, "to", "hello"); !strings.Contains(got, textMachineGone) {
		t.Fatal(got)
	}
}
