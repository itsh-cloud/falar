package daemon

import (
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

const (
	stepPutList = "PUT PUT " + api.PathProjects + "/{id}/sessions/{member}"
	stepPutBlob = "POST POST " + api.PathProjects + "/{id}/blobs/{member}"
	stepGetBlob = "GET GET " + api.PathProjects + "/{id}/blobs/{blob}"
)

// net returns the account's net of n.
func (pn *projNet) net(n *node) *testNet {
	if slices.Contains(pn.a.nodes, n) {
		return pn.a
	}
	return pn.b
}

// restartWith restarts n with tweak on top of its config.
func (pn *projNet) restartWith(n *node, tweak func(*config)) {
	pn.t.Helper()
	tn := pn.net(n)
	before := tn.tweak
	tn.tweak = func(c *config) {
		if before != nil {
			before(c)
		}
		tweak(c)
	}
	n.restart()
	tn.tweak = before
}

// TestProjectReconnectReleases is TestReconnectReleases for what waits in a
// project: without a retry_after it is tried on the reconnect, and with one
// it waits on.
func TestProjectReconnectReleases(t *testing.T) {
	type wait struct {
		by    func(pn *projNet) *node // who waits
		step  string
		down  bool                                                        // no answer instead of a refusal
		tweak func(*config)                                               // of that machine
		start func(pn *projNet, from, to LocalSession) (done func() bool) // makes something wait
	}
	alpha := func(pn *projNet) *node { return pn.a.nodes[0] }
	beta := func(pn *projNet) *node { return pn.b.nodes[0] }
	file := func(pn *projNet, from, to LocalSession) func() bool {
		pn.send(alpha(pn), from, "to", "a file", writeFile(pn.t, pn.t.TempDir(), "f.txt", []byte("f")))
		return func() bool { return pn.unread(beta(pn), to) == 1 }
	}
	for name, w := range map[string]wait{
		"messages": {by: alpha, step: api.ProjectStepMessages, start: func(pn *projNet, from, to LocalSession) func() bool {
			for _, s := range []string{"one", "two", "three"} {
				pn.send(alpha(pn), from, "to", s)
			}
			return func() bool {
				if pn.unread(beta(pn), to) != 3 {
					return false
				}
				if got := texts(pn.read(beta(pn), to.ID)); !slices.Equal(got, []string{"one", "two", "three"}) {
					pn.t.Errorf("order %q", got)
				}
				return true
			}
		}},
		"acknowledgements": {by: beta, step: api.ProjectStepMessages, down: true, start: func(pn *projNet, from, to LocalSession) func() bool {
			id := pn.send(alpha(pn), from, "to", "hello").ID
			pn.gets(beta(pn), to, "hello")
			return func() bool { return pn.record(alpha(pn), from, id).Status == string(store.SignedRead) }
		}},
		"uploads":   {by: alpha, step: stepPutBlob, start: file},
		"downloads": {by: beta, step: stepGetBlob, start: file},
		"session lists": {by: beta, step: stepPutList, tweak: func(c *config) { c.projectListGap = time.Hour },
			start: func(pn *projNet, _, _ LocalSession) func() bool {
				pn.session(beta(pn), "new") // the list that waits lacks it or not
				return func() bool {
					return slices.ContainsFunc(pn.info(alpha(pn)).Sessions, func(s ProjectSession) bool { return s.Name == "new" })
				}
			}},
		"project steps": {by: alpha, step: api.ProjectStepEnd, start: func(pn *projNet, _, _ LocalSession) func() bool {
			if _, err := alpha(pn).d.endOrStopWaiting(bg, pn.id, ProjectEndReq{}); err != nil {
				pn.t.Fatal(err)
			}
			return func() bool { return pn.stored(beta(pn)).State == store.ProjectEnded }
		}},
		"state reads": {by: alpha, step: stepState, start: func(pn *projNet, _, _ LocalSession) func() bool {
			d := alpha(pn).d
			before, _ := d.projectConn()
			d.projSyncs.add(pn.id)
			return func() bool { conn, _ := d.projectConn(); return conn != before && d.knownNow(pn.id) }
		}},
		"list reads": {by: alpha, step: stepList, start: func(pn *projNet, _, _ LocalSession) func() bool {
			pn.session(beta(pn), "new")
			return func() bool {
				return slices.ContainsFunc(pn.info(alpha(pn)).Sessions, func(s ProjectSession) bool { return s.Name == "new" })
			}
		}},
	} {
		for _, retryAfter := range []int{0, 3600} {
			t.Run(fmt.Sprintf("%s/retry_after %d", name, retryAfter), func(t *testing.T) {
				t.Parallel()
				pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
				from, to := pn.session(alpha(pn), "from"), pn.session(beta(pn), "to")
				pn.sees(alpha(pn), "to")
				pn.sees(beta(pn), "from")
				n := w.by(pn)
				ans := linkAnswer{code: api.CodeUnavailable, retryAfter: retryAfter}
				if w.down && retryAfter == 0 {
					ans = linkAnswer{down: true}
				}
				refuse := func(r *refusals) { pn.failing(n, w.step, ans, r.refused) }
				var r refusals
				if w.tweak != nil {
					refuse(&r)
				}
				pn.restartWith(n, func(c *config) {
					slowRetries(c)
					if w.tweak != nil {
						w.tweak(c)
					}
				})
				eventually(t, "a sync after the restart", func() bool { return n.d.knownNow(pn.id) })
				if w.tweak == nil {
					eventually(t, "quiet", func() bool { return pn.quietFor(300 * time.Millisecond) })
					refuse(&r)
				}
				done := w.start(pn, from, to)
				eventually(t, "a refusal", func() bool { return r.tries.Load() > 0 })
				var tries int64
				eventually(t, "the wait", func() bool {
					last := tries
					tries = r.tries.Load()
					time.Sleep(300 * time.Millisecond)
					return last == tries
				})
				if done() {
					t.Fatal("nothing waits")
				}
				r.open.Store(true)
				reconnect(t, pn.net(n), n)
				if retryAfter == 0 {
					within(t, fileRetryBase/2, "what waited", done)
					return
				}
				time.Sleep(1500 * time.Millisecond) // past the gap of the syncs
				if got := r.tries.Load(); got != tries {
					t.Fatalf("%d tries, want none before retry_after", got-tries)
				}
			})
		}
	}
}

// TestProjectReconnectSparesCutFile is TestReconnectSparesCutTransfer for the
// files of a project.
func TestProjectReconnectSparesCutFile(t *testing.T) {
	for _, name := range []string{"upload", "download"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var clk testClock
			pn := projectOf(t, withClock(&clk), []string{"alpha"}, []string{"beta"})
			na, nb := pn.a.nodes[0], pn.b.nodes[0]
			from := pn.session(na, "from")
			pn.session(nb, "to")
			pn.sees(na, "to")
			n, step := na, stepPutBlob
			if name == "download" {
				n, step = nb, stepGetBlob
			}
			var tries atomic.Int64
			pn.ps.set(func() {
				pn.ps.hook = func(s string, dev devicekey.ID) *linkAnswer {
					if s == step && dev == n.id {
						clk.add(2 * fileRetryBase)
						pn.ps.set(func() { pn.ps.cut = tries.Add(1) == 1 })
					}
					return nil
				}
			})
			pn.send(na, from, "to", "a file", writeFile(t, t.TempDir(), "f.txt", make([]byte, 1000)))
			eventually(t, "the transfer", func() bool { return tries.Load() > 0 })
			time.Sleep(time.Second) // several passes of the loop
			if got := tries.Load(); got != 1 {
				t.Fatalf("%d transfers before the reconnect, want the second one to wait", got)
			}
			reconnect(t, pn.net(n), n)
			time.Sleep(time.Second)
			if got := tries.Load(); got != 1 {
				t.Fatalf("%d transfers, want the second one to wait", got)
			}
		})
	}
}

// TestNewConnectionSyncsOnce: the sync of a new connection takes the place of
// the retry that waited, and none follows it.
func TestNewConnectionSyncsOnce(t *testing.T) {
	t.Parallel()
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na := pn.a.nodes[0]
	pn.restartWith(na, func(c *config) { c.retryBase, c.releaseSpread = time.Minute, time.Hour })
	eventually(t, "a sync after the restart", func() bool { return na.d.knownNow(pn.id) })
	eventually(t, "quiet", func() bool { return pn.quietFor(300 * time.Millisecond) })
	var r refusals
	pn.failing(na, stepState, linkAnswer{code: api.CodeUnavailable}, r.refused)
	na.d.projSyncs.add(pn.id)
	eventually(t, "a failed read", func() bool { return r.tries.Load() > 0 })
	eventually(t, "quiet", func() bool { return pn.quietFor(1200 * time.Millisecond) })
	tries := r.tries.Load()
	r.open.Store(true)
	before, _ := na.d.projectConn()
	pn.a.relay.srv.CloseClientConnections()
	eventually(t, "a sync", func() bool { conn, _ := na.d.projectConn(); return conn != before && na.d.knownNow(pn.id) })
	time.Sleep(1500 * time.Millisecond) // past the gap of the syncs
	na.d.projStateMu.Lock()
	waits := na.d.projRetries[pn.id].pending
	na.d.projStateMu.Unlock()
	if waits {
		t.Fatal("the retry still waits, and would sync once more")
	}
	// The connection and the ready event each ask, for what changed between them.
	if got := r.tries.Load() - tries; got < 1 || got > 2 {
		t.Fatalf("%d reads for one connection", got)
	}
}

// TestSyncBackoffStartsAgain: how long the network was away does not set how
// long a sync that fails on the new connection waits.
func TestSyncBackoffStartsAgain(t *testing.T) {
	t.Parallel()
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na := pn.a.nodes[0]
	pn.restartWith(na, func(c *config) { c.retryBase, c.releaseSpread = time.Second, time.Millisecond })
	eventually(t, "a sync after the restart", func() bool { return na.d.knownNow(pn.id) })
	eventually(t, "quiet", func() bool { return pn.quietFor(300 * time.Millisecond) })
	d := na.d
	d.projStateMu.Lock()
	d.projRetries[pn.id] = projectRetry{delay: maintainEvery}
	d.projStateMu.Unlock()
	var reads atomic.Int64
	pn.failing(na, stepState, linkAnswer{code: api.CodeUnavailable}, func() bool { return reads.Add(1) <= 3 })
	reconnect(t, pn.a, na)
	eventually(t, "a sync", func() bool { return d.knownNow(pn.id) })
}

// TestStepWaitHoldsNoMessage: the relay asked to wait with one step. On a new
// connection the step waits on, and messages go out.
func TestStepWaitHoldsNoMessage(t *testing.T) {
	t.Parallel()
	pn := projectOf(t, func(c *config) { c.releaseSpread = time.Millisecond }, []string{"alpha", "gamma"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	eventually(t, "quiet", func() bool { return pn.quietFor(300 * time.Millisecond) })
	var r refusals
	pn.failing(na, api.ProjectStepCards, linkAnswer{code: api.CodeRateLimited, retryAfter: 3600}, r.refused)
	if _, err := openRaw(t, na).Exec("DELETE FROM project_cards"); err != nil {
		t.Fatal(err)
	}
	na.d.projSyncs.add(pn.id)
	eventually(t, "the refused cards", func() bool { return na.d.relayWait(pn.id+" cards") > 0 })
	tries := r.tries.Load()
	reconnect(t, pn.a, na)
	pn.send(na, from, "to", "hello")
	pn.gets(nb, to, "hello")
	time.Sleep(time.Second)
	if got := r.tries.Load(); got != tries {
		t.Fatalf("%d tries, want none before retry_after", got-tries)
	}
}

// TestProjectSendWithinInlineHold: a post the relay does not answer gives up
// before the loop may post the row.
func TestProjectSendWithinInlineHold(t *testing.T) {
	t.Parallel()
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	held, release := pn.hang(na, api.ProjectStepMessages)
	began := time.Now()
	res := pn.send(na, from, "to", "hello")
	if took := time.Since(began); took >= inlineHold-time.Second || res.Status != SendQueued {
		t.Fatalf("%+v after %v, the loop may post the row after %v", res, took, inlineHold)
	}
	if n := held.Load(); n > 2 {
		t.Fatalf("%d posts", n)
	}
	release()
	pn.gets(nb, to, "hello")
}

// TestProjectFlappingNetwork is TestFlappingNetwork over a project, with both
// sides on such a network.
func TestProjectFlappingNetwork(t *testing.T) {
	t.Parallel()
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	var gates []*gate
	for _, n := range pn.nodes() {
		g := newGate(t, pn.net(n).relay.srv.Listener.Addr().String())
		gates = append(gates, g)
		pn.restartWith(n, func(c *config) {
			rc, err := relay.New("http://"+g.Addr().String(), c.creds.DeviceToken, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.relay, c.releaseSpread = rc, 100*time.Millisecond
		})
	}
	eventually(t, "both streams", func() bool { return na.d.knownNow(pn.id) && nb.d.knownNow(pn.id) })
	var want []string
	for i := range 20 {
		gates[0].set(i%2 == 1)
		gates[1].set(i%3 == 1)
		for j := range 3 {
			want = append(want, fmt.Sprintf("message %d.%d", i, j))
			pn.send(na, from, "to", want[len(want)-1])
			time.Sleep(50 * time.Millisecond)
		}
	}
	for _, g := range gates {
		g.set(false)
	}
	var got []string
	for end := time.Now().Add(60 * time.Second); len(got) < len(want); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d of %d messages after a minute", len(got), len(want))
		}
		if pn.unread(nb, to) > 0 {
			got = append(got, texts(pn.read(nb, to.ID))...)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if n := pn.unread(nb, to); n != 0 {
		t.Fatalf("%d messages too many", n)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
	if ws := nb.warnings(warnProjectGap); len(ws) != 0 {
		t.Fatalf("counter gaps: %+v", ws)
	}
}

// TestMaintenanceHeedsRetryAfter: the maintenance run does not read a project
// the relay asked to wait with, nor does a sync that waited for the lock of the
// one that was told so.
func TestMaintenanceHeedsRetryAfter(t *testing.T) {
	t.Parallel()
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na := pn.a.nodes[0]
	var r refusals
	pn.failing(na, stepState, linkAnswer{code: api.CodeUnavailable, retryAfter: 3600}, r.refused)
	na.d.projSyncs.add(pn.id)
	eventually(t, "the refusal", func() bool { return na.d.relayWait(pn.id+requestRead) > 0 })
	tries := r.tries.Load()
	na.d.maintenance(bg)
	if got := r.tries.Load(); got != tries {
		t.Fatalf("%d reads, want none before retry_after", got-tries)
	}

	na.d.projStateMu.Lock()
	clear(na.d.projAsked)
	na.d.projStateMu.Unlock()
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() { _ = na.d.syncProject(bg, pn.id) })
	}
	wg.Wait()
	if got := r.tries.Load(); got != tries+1 {
		t.Fatalf("%d reads by three syncs at once, want one", got-tries)
	}
}

// TestRefusedRequestHoldsNoOther: the relay asked to wait an hour with one kind
// of request. What the person asks for then needs another one, and reaches the
// other side at once.
func TestRefusedRequestHoldsNoOther(t *testing.T) {
	limit := linkAnswer{code: api.CodeRateLimited, retryAfter: 3600}
	refuse := func(pn *projNet, n *node, step, kind string) {
		pn.t.Helper()
		pn.failing(n, step, limit, func() bool { return true })
		n.d.projSyncs.add(pn.id)
		eventually(pn.t, "the refusal", func() bool { return n.d.relayWait(pn.id+kind) > 0 })
	}
	end := func(pn *projNet) {
		pn.t.Helper()
		if _, err := pn.a.nodes[0].d.endOrStopWaiting(bg, pn.id, ProjectEndReq{}); err != nil {
			pn.t.Fatal(err)
		}
		within(pn.t, 10*time.Second, "the other side to have it ended", func() bool { return pn.stored(pn.b.nodes[0]).State == store.ProjectEnded })
	}
	t.Run("end after a read", func(t *testing.T) {
		t.Parallel()
		pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
		refuse(pn, pn.a.nodes[0], stepState, requestRead)
		end(pn)
	})
	t.Run("end after an announcement", func(t *testing.T) {
		t.Parallel()
		pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
		na := pn.a.nodes[0]
		na.d.projMu.Lock()
		p := pn.stored(na)
		p.FreshKey = true
		err := na.d.store.UpdateProject(p, devicekey.KeyID{})
		na.d.projMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		refuse(pn, na, api.ProjectStepAnnounce, " "+api.ProjectStepAnnounce)
		end(pn)
	})
	t.Run("leave after a read", func(t *testing.T) {
		t.Parallel()
		pn, na, ng := beforeJoin(t)
		na.stop()
		pn.add(ng)
		eventually(t, "the join", func() bool { return pn.openJoins() == 1 })
		refuse(pn, ng, stepState, requestRead)
		if _, err := ng.d.endOrStopWaiting(bg, pn.id, ProjectEndReq{Waiting: true}); err != nil {
			t.Fatal(err)
		}
		within(t, 10*time.Second, "the join to go", func() bool { return pn.openJoins() == 0 })
	})
	t.Run("leave after a join", func(t *testing.T) {
		t.Parallel()
		pn, na, ng := beforeJoin(t)
		na.stop()
		pn.add(ng)
		eventually(t, "the join", func() bool { return pn.openJoins() == 1 })
		refuse(pn, ng, api.ProjectStepJoin, " "+api.ProjectStepJoin)
		// The way back is a DELETE, which the relay counts apart.
		pn.ps.set(func() { pn.ps.hook = nil })
		if _, err := ng.d.endOrStopWaiting(bg, pn.id, ProjectEndReq{Waiting: true}); err != nil {
			t.Fatal(err)
		}
		within(t, 10*time.Second, "the join to go", func() bool { return pn.openJoins() == 0 })
	})
	t.Run("remove after a read", func(t *testing.T) {
		t.Parallel()
		pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
		na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
		id := pn.self(ng)
		ng.stop()
		eventually(t, "quiet", func() bool { return pn.quietFor(300 * time.Millisecond) })
		var posts atomic.Int32 // the sync's own first try fails as well
		pn.ps.set(func() {
			pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
				switch {
				case dev != na.id:
				case step == api.ProjectStepStatements && posts.Add(1) <= 2:
					return &linkAnswer{code: api.CodeUnavailable}
				case step == stepState && posts.Load() > 0:
					return &limit
				}
				return nil
			}
		})
		if _, err := na.d.removeFromProject(bg, pn.id, ProjectRemoveReq{Machine: "gamma"}); err != nil {
			t.Fatal(err)
		}
		within(t, 10*time.Second, "beta to hear of it", func() bool { return len(pn.removes(nb, 0, id)) > 0 })
	})
}
