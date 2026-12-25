package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
)

// servedPaused reports whether the relay serves r of a paused device.
func servedPaused(r *http.Request) bool {
	p, get := r.URL.Path, r.Method == http.MethodGet
	switch {
	case p == api.PathChain, p == api.PathAccount, p == api.PathWithdraw, strings.HasPrefix(p, api.PathKeys),
		strings.HasPrefix(p, api.PathPlan):
		return true
	case strings.HasPrefix(p, api.PathPairings):
		return get
	case strings.HasPrefix(p, api.PathLinks):
		return get && !strings.HasSuffix(p, "/offer") && !strings.Contains(p, "/blobs") ||
			strings.HasSuffix(p, "/"+api.LinkStepEnd)
	}
	return false
}

// refusesPaused answers r of dev as the relay does while dev is paused, and
// reports whether it did.
func (f *fakeRelay) refusesPaused(w http.ResponseWriter, r *http.Request, dev devicekey.ID) bool {
	f.mu.Lock()
	no := f.paused[dev] && !servedPaused(r)
	if no {
		f.refused[r.Method+" "+r.URL.Path]++
	}
	f.mu.Unlock()
	if no {
		writeRelayError(w, api.CodeDevicePaused, 0)
	}
	return no
}

// pause pauses dev, which ends its stream, or ends its pause.
func (f *fakeRelay) pause(dev devicekey.ID, on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paused[dev] = on
	f.bump()
}

// refusals counts the refused requests of paused devices, without the tries
// for the stream.
func (f *fakeRelay) refusals() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for route, k := range f.refused {
		if route != "GET "+api.PathEvents {
			n += k
		}
	}
	return n
}

func fastPause(cfg *config) { cfg.pauseRetry = 30 * time.Millisecond }

func (n *node) pause() {
	n.t.Helper()
	n.net.relay.pause(n.id, true)
	eventually(n.t, "the pause", func() bool { return n.d.status().State == StatePaused })
}

func (n *node) resume() {
	n.t.Helper()
	n.net.relay.pause(n.id, false)
	n.d.checkPause()
	eventually(n.t, "the end of the pause", func() bool { st := n.d.status(); return st.State == StateRunning && st.Connected })
}

func isPausedErr(err error) bool {
	var ue *userError
	return errors.As(err, &ue) && ue.text == StatePaused
}

const resumedLine = "this machine is no longer paused"

func TestPauseAndResume(t *testing.T) {
	for _, tr := range []relay.Transport{relay.TransportSSE, relay.TransportPoll} {
		t.Run(string(tr), func(t *testing.T) {
			tn := newNetWith(t, func(cfg *config) { fastPause(cfg); cfg.transports = []relay.Transport{tr} }, "alpha", "beta")
			a, b := tn.nodes[0], tn.nodes[1]
			sa, sb := a.register("/w"), b.register("/w")
			eventually(t, "the connection", func() bool { return a.d.status().Connected })
			if _, err := b.d.send(bg, SendReq{FromSession: sb.ID, To: sa.ID, Text: "before"}); err != nil {
				t.Fatal(err)
			}
			eventually(t, "the message", func() bool { return a.unread(sa.ID) == 1 })
			a.pause()
			if st := a.d.status(); st.Connected || st.Transport != "" {
				t.Errorf("status %+v", st)
			}
			sends := tn.relay.sendCount()

			// What is here already can be read, then each call answers at once.
			start := time.Now()
			if res, err := a.d.wait(bg, WaitReq{Session: sa.ID, Seconds: 50}); err != nil || len(res.Messages) != 1 {
				t.Fatalf("wait with a message: %+v %v", res, err)
			}
			file := writeFile(t, t.TempDir(), "a.txt", []byte("a"))
			for name, f := range map[string]func() error{
				"wait": func() error { _, err := a.d.wait(bg, WaitReq{Session: sa.ID, Seconds: 50}); return err },
				"read": func() error { _, err := a.d.read(bg, ReadReq{Session: sa.ID}); return err },
				"list": func() error { _, err := a.d.activePeers(bg); return err },
				"send": func() error {
					_, err := a.d.send(bg, SendReq{FromSession: sa.ID, To: sb.ID, Text: "during"})
					return err
				},
				"send files": func() error {
					_, err := a.d.send(bg, SendReq{FromSession: sa.ID, To: sb.ID, Files: []string{file}})
					return err
				},
				"send over a link": func() error {
					_, err := a.d.send(bg, SendReq{FromSession: sa.ID, Link: "x", Text: "during"})
					return err
				},
			} {
				if err := f(); !isPausedErr(err) {
					t.Errorf("%s: %v", name, err)
				}
			}
			if d := time.Since(start); d > 20*time.Second {
				t.Errorf("the calls took %s", d)
			}

			// The others can still send to it.
			if _, err := b.d.send(bg, SendReq{FromSession: sb.ID, To: sa.ID, Text: "meanwhile"}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond) // several tries for the stream
			a.resume()
			if m := readOne(t, a, sa.ID); m.Text != "meanwhile" {
				t.Errorf("message %+v", m)
			}
			if _, err := a.d.send(bg, SendReq{FromSession: sa.ID, To: sb.ID, Text: "after"}); err != nil {
				t.Fatal(err)
			}
			if m := readOne(t, b, sb.ID); m.Text != "after" {
				t.Errorf("the other side got %+v, nothing refused may be sent later", m)
			}
			if n := tn.relay.sendCount(); n != sends+2 {
				t.Errorf("%d messages were posted, want 2", n-sends)
			}
			log := a.log.String()
			if n, m := strings.Count(log, StatePaused), strings.Count(log, resumedLine); n != 1 || m != 1 {
				t.Errorf("%d lines for the begin and %d for the end:\n%s", n, m, log)
			}
		})
	}
}

// A wait that runs when the pause begins ends with it.
func TestPauseEndsWait(t *testing.T) {
	tn := newNetWith(t, fastPause, "alpha")
	a := tn.nodes[0]
	s := a.register("/w")
	eventually(t, "the connection", func() bool { return a.d.status().Connected })
	done := make(chan error, 1)
	go func() { _, err := a.d.wait(bg, WaitReq{Session: s.ID, Seconds: 50}); done <- err }()
	a.pause()
	select {
	case err := <-done:
		if !isPausedErr(err) {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the wait went on")
	}
}

// The first refusal may come to a send, before the stream has ended: the
// message is taken back, and the same text can be sent once the pause is
// over.
func TestPauseRefusesOwnPost(t *testing.T) {
	tn := newNetWith(t, fastPause, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	var held bool
	tn.relay.mu.Lock()
	tn.relay.sendHook = func(devicekey.ID, envelope.Envelope) *sendAnswer {
		if held {
			return nil
		}
		held = true
		tn.relay.pause(a.id, true)
		return &sendAnswer{code: api.CodeDevicePaused}
	}
	tn.relay.mu.Unlock()
	r := SendReq{FromSession: sa.ID, To: sb.ID, Text: "hello"}
	if _, err := a.d.send(bg, r); !isPausedErr(err) {
		t.Fatalf("send: %v", err)
	}
	if st := a.d.status().State; st != StatePaused {
		t.Fatalf("state %q", st)
	}
	if out, err := a.d.store.DueOut(time.Now().Add(time.Hour)); err != nil || len(out) != 0 {
		t.Fatalf("queued %+v %v", out, err)
	}
	a.resume()
	if res, err := a.d.send(bg, r); err != nil || res.Status != SendSent {
		t.Fatalf("send after the pause: %+v %v", res, err)
	}
	if m := readOne(t, b, sb.ID); m.Text != "hello" {
		t.Fatalf("message %+v", m)
	}
	if ws := b.warnings(warnCounterGap); len(ws) != 0 {
		t.Fatalf("warnings %+v", ws)
	}
}

// A message that waits when the pause begins is sent after it, without a
// try or a warning in between.
func TestPauseKeepsQueue(t *testing.T) {
	tn := newNetWith(t, fastPause, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	setHook := func(h func(devicekey.ID, envelope.Envelope) *sendAnswer) {
		tn.relay.mu.Lock()
		tn.relay.sendHook = h
		tn.relay.mu.Unlock()
	}
	setHook(func(devicekey.ID, envelope.Envelope) *sendAnswer { return &sendAnswer{code: api.CodeInternal} })
	res, err := a.d.send(bg, SendReq{FromSession: sa.ID, To: sb.ID, Text: "queued"})
	if err != nil || res.Status != SendQueued {
		t.Fatalf("send: %+v %v", res, err)
	}
	a.pause()
	setHook(nil)
	refused := tn.relay.refusals()
	time.Sleep(300 * time.Millisecond) // many ticks of the sender
	if n := tn.relay.refusals(); n != refused {
		t.Errorf("%d requests were tried during the pause", n-refused)
	}
	if st := sentRow(t, a, sa.ID, res.ID).Status; st != string(store.SignedQueued) {
		t.Errorf("status %q", st)
	}
	a.resume()
	if m := readOne(t, b, sb.ID); m.Text != "queued" {
		t.Fatalf("message %+v", m)
	}
	if ws := a.warnings(warnSendRefused); len(ws) != 0 {
		t.Errorf("warnings %+v", ws)
	}
}

// The two hours for an upload and a download do not count a pause.
func TestPauseHoldsFiles(t *testing.T) {
	clock := &testClock{}
	tn := newNetWith(t, func(cfg *config) { fastPause(cfg); withClock(clock)(cfg) }, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	eventually(t, "the connections", func() bool { return a.d.status().Connected && b.d.status().Connected })
	down := func() *sendAnswer { return &sendAnswer{code: api.CodeUnavailable} }
	uploads := 0
	tn.relay.blobs.setHooks(func() *sendAnswer { // the first file is taken, the second is not
		if uploads++; uploads > 1 {
			return down()
		}
		return nil
	}, func(b []byte) ([]byte, *sendAnswer) { return b, down() })
	dir := t.TempDir()
	res := sendFiles(t, a, sa.ID, sb.ID, "two", writeFile(t, dir, "1.txt", []byte("one")), writeFile(t, dir, "2.txt", []byte("two")))
	eventually(t, "the first upload", func() bool { return tn.relay.blobs.count() == 1 })
	a.pause()
	clock.add(3 * time.Hour)
	tn.relay.blobs.setHooks(nil, func(b []byte) ([]byte, *sendAnswer) { return b, down() })
	time.Sleep(200 * time.Millisecond)
	if row := sentRow(t, a, sa.ID, res.ID); row.Error != "" {
		t.Fatalf("during the pause: %+v", row)
	}
	a.resume()
	eventually(t, "the files sent", func() bool { return len(dirNames(t, a.dirs.Spool())) == 0 })
	if row := sentRow(t, a, sa.ID, res.ID); row.Error != "" {
		t.Fatalf("after the pause: %+v", row)
	}
	// The first file is uploaded again: the relay may have deleted it.
	if n := tn.relay.blobs.startedCount(); n != 3 {
		t.Errorf("%d uploads, want 3", n)
	}

	eventually(t, "a try of the download", func() bool { return tn.relay.blobs.getCount() > 0 })
	b.pause()
	clock.add(3 * time.Hour)
	tn.relay.blobs.setHooks(nil, nil)
	time.Sleep(200 * time.Millisecond)
	b.resume()
	if m := readOne(t, b, sb.ID); len(m.Files) != 2 || m.Files[0].Error != "" || m.Files[1].Error != "" {
		t.Fatalf("received %+v", m)
	}
}

// A send with files that a pause held for longer than a message lives fails
// with the reason and is not sent.
func TestPauseOutlivesFiles(t *testing.T) {
	clock := &testClock{}
	tn := newNetWith(t, func(cfg *config) { fastPause(cfg); withClock(clock)(cfg) }, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	tn.relay.blobs.setHooks(func() *sendAnswer { return &sendAnswer{code: api.CodeUnavailable} }, nil)
	res := sendFiles(t, a, sa.ID, sb.ID, "late", writeFile(t, t.TempDir(), "1.txt", []byte("one")))
	a.pause()
	clock.add(envelope.Freshness)
	tn.relay.blobs.setHooks(nil, nil)
	sends := tn.relay.sendCount()
	a.resume()
	eventually(t, "the failure", func() bool { return strings.Contains(sentRow(t, a, sa.ID, res.ID).Error, "within 7 days") })
	waitSpoolEmpty(t, a)
	if n := tn.relay.sendCount(); n != sends {
		t.Errorf("%d messages were sent", n-sends)
	}
}

// Nothing in the background asks the relay for what it refuses, or fills the
// log, while the device is paused; key rotation goes on.
func TestPausedBackground(t *testing.T) {
	tn := newNetWith(t, fastPause, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, gone, sb := a.register("/w"), a.register("/x"), b.register("/w")
	eventually(t, "the connection", func() bool { return a.d.status().Connected })
	eventually(t, "the sessions", func() bool {
		_, ok1 := tn.relay.session(sa.ID)
		_, ok2 := tn.relay.session(gone.ID)
		return ok1 && ok2
	})
	if _, err := b.d.send(bg, SendReq{FromSession: sb.ID, To: sa.ID, Text: "hi"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the message", func() bool { return a.unread(sa.ID) == 1 })
	eventually(t, "its acknowledgement", func() bool {
		pending, err := a.d.store.ControlPending(b.id)
		return err == nil && !pending && tn.relay.controlCount(a.id) > 0
	})
	a.pause()
	time.Sleep(100 * time.Millisecond) // requests under way when it began
	refused, log := tn.relay.refusals(), a.log.String()

	if _, err := a.d.read(bg, ReadReq{Session: sa.ID}); err != nil { // queues an acknowledgement
		t.Fatal(err)
	}
	if _, err := a.d.endSession(bg, gone.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.d.rename(bg, RenameReq{Session: sa.ID, Name: "new"}); err != nil {
		t.Fatal(err)
	}
	head, _ := tn.head()
	if err := a.d.rotate(bg); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	for range 3 {
		a.d.maintenance(bg)
		a.d.checkSessions(bg)
		a.d.rotationTick(bg)
		if err := a.d.announce(bg); err != nil {
			t.Fatal(err)
		}
		a.d.flushAcks(bg)
		a.d.flushLinkAcks(bg)
	}
	time.Sleep(300 * time.Millisecond)
	if now, _ := tn.head(); now != head+1 {
		t.Errorf("the rotation is not in the chain: %d, was %d", now, head)
	}
	if n := tn.relay.refusals(); n != refused {
		t.Errorf("%d refused requests during the pause: %v", n-refused, tn.relay.refused)
	}
	if more := strings.TrimPrefix(a.log.String(), log); strings.Contains(more, "level="+slog.LevelWarn.String()) || strings.Contains(more, "level="+slog.LevelError.String()) {
		t.Errorf("the log grew by:\n%s", more)
	}

	// Acknowledgements wait unsealed: a sealed one would grow stale.
	if pending, err := a.d.store.ControlPending(b.id); err != nil || pending {
		t.Errorf("a control envelope waits: %v %v", pending, err)
	}

	a.resume()
	eventually(t, "the sessions as they are now", func() bool {
		s, _ := tn.relay.session(sa.ID)
		g, _ := tn.relay.session(gone.ID)
		return s.Name == "alpha/new" && g.Status == api.StatusOffline
	})
	eventually(t, "the announcement and the acknowledgement", func() bool {
		peers, err := b.d.peersByID()
		return err == nil && peers[a.id].Seq == head+1 && tn.relay.controlCount(a.id) > 0
	})
}

// The clocks that find a relay dropping messages stand still in a pause.
func TestPauseStopsReachableClock(t *testing.T) {
	tn := newNetWith(t, fastPause, "alpha", "beta")
	a := tn.nodes[0]
	eventually(t, "the connection", func() bool { return a.d.status().Connected })
	now := time.Now()
	reach := func() time.Duration {
		now = now.Add(a.d.cfg.detectEvery)
		a.d.tickAt(now, true)
		c, err := a.d.store.Clocks()
		if err != nil {
			t.Fatal(err)
		}
		return c.Reachable
	}
	reach()
	was := reach()
	if was == 0 {
		t.Fatal("the clock does not run")
	}
	a.pause()
	if c := reach(); c != was {
		t.Errorf("the clock went from %s to %s in a pause", was, c)
	}
	a.resume()
	if c := reach(); c == was {
		t.Error("the clock does not run after the pause")
	}
}

// unconfirmedNet is a net whose alpha has an own link that beta never
// confirms, with uptime ticks an hour apart. confirm ends that.
func unconfirmedNet(t *testing.T) (a *node, clk *testClock, confirm func()) {
	t.Helper()
	clk = &testClock{}
	tn := detectNet(t, clk, time.Hour, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	eventually(t, "the connection", func() bool { return a.d.status().Connected })
	return a, clk, func() {
		send(t, b, sb.ID, sa.ID, "here")
		eventually(t, "the message", func() bool { return a.unread(sa.ID) == 1 })
	}
}

func isolated(n *node) bool { return len(n.warnings(warnIsolated)) == 1 }

// shortPause runs one tick inside a pause that begins right before it and
// ends right after it.
func shortPause(a *node, clk *testClock) {
	a.t.Helper()
	clk.add(a.d.cfg.detectEvery)
	a.pause()
	a.d.tickAt(clk.now(), true)
	a.resume()
}

// A relay that pauses a device for a moment every few hours cannot keep
// the isolation warning away.
func TestShortPausesKeepIsolationClock(t *testing.T) {
	a, clk, _ := unconfirmedNet(t)
	a.d.tickAt(clk.now(), true)
	for h := time.Duration(0); h < 24; h += 4 {
		if isolated(a) {
			t.Fatalf("warned after %d hours", h)
		}
		tick(a, clk, 3*time.Hour)
		shortPause(a, clk)
	}
	tick(a, clk, time.Hour)
	if !isolated(a) {
		t.Fatal("no warning after 24 hours of running time")
	}
}

// A pause that begins right before a tick and ends right after it stops
// neither clock.
func TestShortPauseCountsInFull(t *testing.T) {
	a, clk, _ := unconfirmedNet(t)
	tick(a, clk, time.Hour)
	was, since := clocks(t, a), metaOf(t, a, store.MetaIsolationSince)
	if since == "" {
		t.Fatal("the isolation clock does not run")
	}
	shortPause(a, clk)
	if c := clocks(t, a); c.Reachable-was.Reachable != time.Hour || c.Process-was.Process != time.Hour {
		t.Errorf("clocks %+v, were %+v", c, was)
	}
	if v := metaOf(t, a, store.MetaIsolationSince); v != since {
		t.Errorf("the isolation clock was moved from %s to %q", since, v)
	}
}

// A warning that is up stays through a pause; only a confirmation clears it.
func TestPauseKeepsIsolationWarning(t *testing.T) {
	a, clk, confirm := unconfirmedNet(t)
	tick(a, clk, 25*time.Hour)
	if !isolated(a) {
		t.Fatal("no warning")
	}
	a.pause()
	tick(a, clk, 5*time.Hour)
	if !isolated(a) {
		t.Fatal("the pause cleared the warning")
	}
	a.resume()
	tick(a, clk, time.Hour)
	if !isolated(a) {
		t.Fatal("the end of the pause cleared the warning")
	}
	confirm()
	tick(a, clk, 0)
	if isolated(a) || metaOf(t, a, store.MetaIsolationSince) != "" {
		t.Fatal("the confirmation did not clear the warning")
	}
}

// The isolation clock stands still in a long pause: what ran before it
// counts afterwards, and the pause does not.
func TestLongPauseHoldsIsolationClock(t *testing.T) {
	a, clk, _ := unconfirmedNet(t)
	tick(a, clk, 5*time.Hour)
	a.pause()
	tick(a, clk, 48*time.Hour) // the first of these steps began before the pause
	a.resume()
	tick(a, clk, 17*time.Hour)
	if isolated(a) {
		t.Fatal("warned after 23 hours of running time")
	}
	tick(a, clk, 2*time.Hour)
	if !isolated(a) {
		t.Fatal("the time before the pause does not count")
	}
}

// Setup steps the relay refuses are refused at once and leave nothing
// behind; revoking a device or a link and the plan stay possible.
func TestPausedSetup(t *testing.T) {
	p := newLinkPair(t, fastPause)
	id := p.active(false, false)
	p.na.pause()
	d := p.na.d
	accept := func(f func() error) {
		t.Helper()
		if err := f(); !isPausedErr(err) {
			t.Errorf("%v", err)
		}
	}
	accept(func() error {
		_, err := d.inviteLink(bg, LinkInviteReq{Session: p.sa.ID, Dir: sessDir(p.na, p.sa.ID), Label: "another"})
		return err
	})
	accept(func() error { _, err := d.redeemLink(bg, LinkRedeemReq{Session: p.sa.ID, Invite: "x"}); return err })
	accept(func() error { _, err := d.scopeLink(bg, id, LinkScope{}); return err })
	accept(func() error { _, err := d.approve(bg, randomHex(16)); return err })
	accept(func() error { _, err := d.pickPairing(bg, ""); return err })
	for _, kind := range []string{OpLinkInvite, OpLinkRedeem, OpLinkAccept, OpLinkScope} {
		accept(func() error {
			_, err := d.checkOp(store.Session{ID: p.sa.ID}, kind, OpParams{Label: "x", Link: id}, time.Now())
			return err
		})
	}
	if links, err := d.store.XLinks(); err != nil || len(links) != 1 {
		t.Fatalf("links %+v %v", links, err)
	}
	if err := d.syncLinks(bg); err != nil || storedLink(t, p.na, id).State != store.LinkActive {
		t.Fatalf("the link did not outlive a sync: %v", err)
	}
	if _, err := d.revokeLink(bg, id); err != nil {
		t.Fatal(err)
	}
	waitLinkState(t, p.nb, id, store.LinkEnded)
	if l, _ := p.na.net.relay.linkSet().state(id); l.State != api.LinkEnded {
		t.Errorf("the relay has the link as %q", l.State)
	}
}

// A link message whose own post is refused is taken back. The stream then
// shows that the device is not paused after all.
func TestPausedLinkSend(t *testing.T) {
	p := newLinkPair(t, fastPause)
	p.active(false, false)
	xl := p.na.net.relay.linkSet()
	xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step == api.LinkStepMessages {
			return &linkAnswer{code: api.CodeDevicePaused}
		}
		return nil
	})
	if _, err := p.send(p.na, p.sa, "to beta", "hello"); !isPausedErr(err) {
		t.Fatalf("send: %v", err)
	}
	xl.setHook(nil)
	if out, err := p.na.d.store.DueLinkOut(time.Now().Add(time.Hour)); err != nil || len(out) != 0 {
		t.Fatalf("queued %+v %v", out, err)
	}
	p.na.resume()
	if res, err := p.send(p.na, p.sa, "to beta", "hello"); err != nil || res.Status != SendSent {
		t.Fatalf("send after the pause: %+v %v", res, err)
	}
	eventually(t, "the message", func() bool { return p.nb.unread(p.sb.ID) == 1 })
}

// A relay that takes the stream and answers other requests with
// device_paused does not set the pace: the second time the daemon waits, and
// a short pause uploads nothing again.
func TestPauseFlaps(t *testing.T) {
	tn := newNet(t, "alpha", "beta") // with the real pauseRetry
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	eventually(t, "the connection", func() bool { return a.d.status().Connected })
	n := 0
	tn.relay.blobs.setHooks(func() *sendAnswer { // takes the first file only
		if n++; n > 1 {
			return &sendAnswer{code: api.CodeDevicePaused}
		}
		return nil
	}, nil)
	dir := t.TempDir()
	sendFiles(t, a, sa.ID, sb.ID, "two", writeFile(t, dir, "1.txt", []byte("one")), writeFile(t, dir, "2.txt", []byte("two")))
	eventually(t, "the second pause", func() bool { return strings.Count(a.log.String(), StatePaused) >= 2 })
	time.Sleep(time.Second)
	if n := strings.Count(a.log.String(), StatePaused); n != 2 {
		t.Errorf("%d pauses", n)
	}
	if n := tn.relay.blobs.startedCount(); n != 1 {
		t.Errorf("%d uploads were taken, want the first file once", n)
	}
}

// A restart in a pause starts paused, without a second line about it, and
// ends the pause by itself.
func TestPauseOverRestart(t *testing.T) {
	tn := newNetWith(t, fastPause, "alpha")
	a := tn.nodes[0]
	eventually(t, "the connection", func() bool { return a.d.status().Connected })
	a.pause()
	a.stop()
	a.start()
	if st := a.d.status().State; st != StatePaused {
		t.Fatalf("state %q", st)
	}
	time.Sleep(100 * time.Millisecond)
	a.resume()
	if log := a.log.String(); strings.Count(log, StatePaused) != 1 || strings.Count(log, resumedLine) != 1 {
		t.Errorf("log:\n%s", log)
	}
	if v := metaOf(t, a, metaPausedSince); v != "" {
		t.Errorf("the pause is still stored: %s", v)
	}
}

// What can end the pause on this machine has it ask at once, not after a
// minute.
func TestPauseChecks(t *testing.T) {
	tn := newNetWith(t, func(cfg *config) { cfg.pauseRetry = time.Hour }, "alpha", "beta")
	a := tn.nodes[0]
	_, admin := serveNode(t, a, nil)
	eventually(t, "the connection", func() bool { return a.d.status().Connected })
	plan := freeRelayPlan()
	plan.KeepMax = 2
	tn.relay.setPlan(plan, "", "")
	for name, f := range map[string]func() (int, string){
		"the choice": func() (int, string) {
			return call(t, admin, http.MethodPost, PathPlanMachines, api.PlanMachines{Keep: []devicekey.ID{a.id}}, nil)
		},
		"a read of the plan": func() (int, string) { return call(t, admin, http.MethodGet, PathPlan, nil, nil) },
		"a revoke": func() (int, string) {
			_, err := a.d.revoke(context.Background(), tn.nodes[1].id)
			if err != nil {
				return 0, err.Error()
			}
			return http.StatusOK, ""
		},
	} {
		a.pause()
		tn.relay.pause(a.id, false)
		if code, msg := f(); code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, code, msg)
		}
		eventually(t, "the end of the pause after "+name, func() bool { return a.d.status().State == StateRunning })
	}
}

func TestPlanMachinesRoute(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	_, admin := serveNode(t, a, nil)
	post := func(keep []devicekey.ID) (int, string) {
		return call(t, admin, http.MethodPost, PathPlanMachines, api.PlanMachines{Keep: keep}, nil)
	}
	if code, msg := post(nil); code != http.StatusNotFound || msg != TextNoChoice {
		t.Errorf("a relay without the route: %d %q", code, msg)
	}
	tn.relay.setPlan(freeRelayPlan(), "", "")
	for _, keep := range [][]devicekey.ID{{tn.nodes[1].id, a.id}, nil} {
		if code, msg := post(keep); code != http.StatusOK {
			t.Fatalf("%v: %d %s", keep, code, msg)
		}
	}
	tn.relay.mu.Lock()
	got := tn.relay.choices
	tn.relay.mu.Unlock()
	if len(got) != 2 || !slices.Equal(got[0].Keep, []devicekey.ID{tn.nodes[1].id, a.id}) || got[1].Keep == nil || len(got[1].Keep) != 0 {
		t.Errorf("the relay got %+v", got)
	}
	for code, want := range map[string]int{api.CodeNotFound: 404, api.CodeBadRequest: 400, api.CodeRateLimited: 429, api.CodeUnavailable: 502} {
		tn.relay.setPlan(freeRelayPlan(), code, "")
		if got, msg := post(nil); got != want || msg == TextNoChoice {
			t.Errorf("%s: %d %q", code, got, msg)
		}
	}
}
