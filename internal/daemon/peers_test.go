package daemon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
)

// detectNet builds a net on the test clock clk whose uptime ticks are every
// apart, 0 meaning the default.
func detectNet(t *testing.T, clk *testClock, every time.Duration, names ...string) *testNet {
	t.Helper()
	tn := newNetWith(t, func(c *config) { c.now, c.detectEvery = clk.now, every }, names...)
	tn.relay.setClock(clk.now)
	return tn
}

// tick runs n's uptime ticks over total, moving clk one cfg.detectEvery
// per tick, with an answer from the relay at every tick.
func tick(n *node, clk *testClock, total time.Duration) {
	tickWith(n, clk, total, func(int) bool { return true })
}

// tickWith is tick with the relay answering at tick i when answered(i).
func tickWith(n *node, clk *testClock, total time.Duration, answered func(int) bool) {
	every := n.d.cfg.detectEvery
	n.d.tickAt(clk.now(), answered(0))
	for i := 1; time.Duration(i)*every <= total; i++ {
		clk.add(every)
		n.d.tickAt(clk.now(), answered(i))
	}
}

func peerOf(t *testing.T, n *node, id devicekey.ID) store.Peer {
	t.Helper()
	ps, err := n.d.store.Peers()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if p.Device == id {
			return p
		}
	}
	return store.Peer{}
}

func clocks(t *testing.T, n *node) store.Clocks {
	t.Helper()
	c, err := n.d.store.Clocks()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func metaOf(t *testing.T, n *node, key string) string {
	t.Helper()
	v, _, err := n.d.store.GetMeta(key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// dropFrom has the relay accept and drop every envelope from to that
// passes the filter, in both lanes, while on is set.
func dropFrom(t *testing.T, tn *testNet, from, to *node, on *atomic.Bool) {
	t.Helper()
	hook := func(dev devicekey.ID, e envelope.Envelope) *sendAnswer {
		if on.Load() && dev == from.id && headerOf(t, e).ToDevice == to.id {
			return &sendAnswer{drop: true}
		}
		return nil
	}
	tn.relay.setControlHook(hook)
	tn.relay.setSendHook(hook)
}

func isolationReasons(t *testing.T, n *node) []string {
	t.Helper()
	st := n.d.chain.State()
	byID, err := n.d.peersByID()
	if err != nil {
		t.Fatal(err)
	}
	r, _, complete := n.d.isolationReasons(n.d.now(), st, n.d.otherDevices(st), byID)
	if !complete {
		t.Fatal("an isolation input could not be read")
	}
	return r
}

func refusal(t *testing.T, n *node) (store.TokenRefusal, bool) {
	t.Helper()
	r, ok, err := n.d.store.TokenRefused()
	if err != nil {
		t.Fatal(err)
	}
	return r, ok
}

func hasReason(reasons []string, part string) bool {
	return slices.ContainsFunc(reasons, func(r string) bool { return strings.Contains(r, part) })
}

func TestAnnounceAfterAccept(t *testing.T) {
	tn := newNet(t, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	for range 3 {
		if err := a.d.rotate(bg); err != nil {
			t.Fatal(err)
		}
	}
	seq, _ := tn.head()
	for _, n := range []*node{b, c} {
		eventually(t, "the announcement at "+n.name, func() bool {
			return len(entries(t, n, a, store.DirAccepted, store.FormAnnouncement)) == 1
		})
	}
	time.Sleep(2*announceDelay + 500*time.Millisecond)
	for _, n := range []*node{b, c} {
		if es := entries(t, n, a, store.DirAccepted, store.FormAnnouncement); len(es) != 1 {
			t.Fatalf("%s accepted %d announcements", n.name, len(es))
		}
		if p := peerOf(t, n, a.id); p.Seq != seq {
			t.Fatalf("%s took position %d from the announcement, want %d", n.name, p.Seq, seq)
		}
	}
	for _, n := range []*node{b, c} {
		if p := peerOf(t, a, n.id); p.AnnouncedSeq != seq {
			t.Fatalf("announced to %s up to %d, want %d", n.name, p.AnnouncedSeq, seq)
		}
	}
}

func TestAnnounceAfterSyncSettled(t *testing.T) {
	tn := newNet(t, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	var lose atomic.Bool
	lose.Store(true)
	tn.relay.setAppendHook(func() *sendAnswer {
		if lose.Swap(false) {
			return &sendAnswer{code: api.CodeUnavailable, store: true}
		}
		return nil
	})
	if _, err := a.d.revoke(bg, c.id); !errors.Is(err, ErrPending) {
		t.Fatalf("revoke: %v, want a lost answer", err)
	}
	if v := metaOf(t, a, store.MetaAnnounceSeq); v != "" {
		t.Fatalf("announce_seq %q before the revoke settled", v)
	}
	if err := a.d.chain.Sync(bg); err != nil {
		t.Fatal(err)
	}
	seq, _ := tn.head()
	if v := metaOf(t, a, store.MetaAnnounceSeq); v != strconv.FormatUint(seq, 10) {
		t.Fatalf("announce_seq %q, want %d", v, seq)
	}
	eventually(t, "the announcement", func() bool { return len(entries(t, b, a, store.DirAccepted, store.FormAnnouncement)) == 1 })
}

func TestAnnounceSurvivesRestart(t *testing.T) {
	tn := newNetWith(t, func(c *config) { c.announceDelay = time.Hour }, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	if err := a.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	seq, _ := tn.head()
	if v := metaOf(t, a, store.MetaAnnounceSeq); v != strconv.FormatUint(seq, 10) {
		t.Fatalf("announce_seq %q, want %d", v, seq)
	}
	time.Sleep(300 * time.Millisecond)
	if n := len(entries(t, b, a, store.DirAccepted, store.FormAnnouncement)); n != 0 {
		t.Fatalf("%d announcements before the delay", n)
	}
	tn.tweak = nil
	a.restart()
	eventually(t, "the announcement after the restart", func() bool {
		return len(entries(t, b, a, store.DirAccepted, store.FormAnnouncement)) == 1
	})
	a.restart()
	time.Sleep(time.Second)
	if n := len(entries(t, b, a, store.DirAccepted, store.FormAnnouncement)); n != 1 {
		t.Fatalf("%d announcements after a second restart", n)
	}
}

func TestStopAnnouncesRevokeOnly(t *testing.T) {
	tn := newNet(t, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	sa := a.register("/w")
	seq, _ := tn.head()
	ahead, err := chain.Append(tn.relay.chainState(), b.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: newEnc(t), Name: "delta", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.inject(a.id, b.seal(a, randomHex(16), sa.ID, 1, "claims ahead", seq+1, ahead.Hash()))
	eventually(t, "a claim stop", func() bool { return a.d.chain.Stops().Claims[b.id] != "" })

	// An accepted add waits for the stop to clear.
	if err := a.d.store.SetMeta(store.MetaAnnounceSeq, "1"); err != nil {
		t.Fatal(err)
	}
	if err := a.d.announce(bg); err != nil {
		t.Fatal(err)
	}
	if controlPending(t, a, b.id) || peerOf(t, a, b.id).HasAnnounced {
		t.Fatal("an add was announced in a stop")
	}

	if _, err := a.d.revoke(bg, c.id); err != nil {
		t.Fatal(err)
	}
	rev, _ := tn.head()
	eventually(t, "the revoke announced", func() bool {
		return len(entries(t, b, a, store.DirAccepted, store.FormAnnouncement)) == 1
	})
	if p := peerOf(t, a, b.id); p.AnnouncedSeq != rev {
		t.Fatalf("announced to beta up to %d, want %d", p.AnnouncedSeq, rev)
	}
}

func TestPeerConfirmation(t *testing.T) {
	tn := newNet(t, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	sa := a.register("/w")
	var dropAcks atomic.Bool
	dropAcks.Store(true)
	tn.relay.setControlHook(func(dev devicekey.ID, _ envelope.Envelope) *sendAnswer {
		if dropAcks.Load() && dev != a.id {
			return &sendAnswer{drop: true}
		}
		return nil
	})
	for range 3 {
		if err := a.d.rotate(bg); err != nil {
			t.Fatal(err)
		}
	}
	seq, head := tn.head()
	if seq != 5 {
		t.Fatalf("chain at %d, want 5", seq)
	}
	const unconfirmed = "no other device has confirmed this device's change at chain position 5"
	if r := isolationReasons(t, a); !hasReason(r, unconfirmed) {
		t.Fatalf("reasons %q", r)
	}

	// Positions of the recovery entry and of this device confirm nothing.
	var recovery devicekey.ID
	for _, e := range a.d.chain.State().Devices() {
		if e.Kind == chain.KindRecovery {
			recovery = e.ID
		}
	}
	for _, id := range []devicekey.ID{recovery, a.id} {
		if _, err := a.d.store.NotePeer(store.PeerPos{Device: id, Seq: 6, SeenAt: time.Now().UTC().Truncate(time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	if r := isolationReasons(t, a); !hasReason(r, unconfirmed) {
		t.Fatalf("confirmed by the recovery entry or this device: %q", r)
	}

	// Equal at 5.
	tn.relay.inject(a.id, b.seal(a, randomHex(16), sa.ID, 1, "at 5", seq, head))
	eventually(t, "beta's position", func() bool { return peerOf(t, a, b.id).Seq == 5 })
	if r := isolationReasons(t, a); hasReason(r, "confirmed") {
		t.Fatalf("still unconfirmed: %q", r)
	}

	// Ahead at 6, with the link verified by a sync.
	l, err := chain.Append(tn.relay.chainState(), c.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: newEnc(t), Name: "delta", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(l, false)
	tn.relay.inject(a.id, b.seal(a, randomHex(16), sa.ID, 2, "at 6", seq+1, l.Hash()))
	eventually(t, "beta at 6", func() bool { p := peerOf(t, a, b.id); return p.Seq == 6 && p.Head == l.Hash() })
	if a.d.chain.State().Seq() != 6 || a.d.chain.Stops().Any() {
		t.Fatalf("chain at %d, stops %+v", a.d.chain.State().Seq(), a.d.chain.Stops())
	}
}

func TestIsolationUnconfirmed(t *testing.T) {
	clk := &testClock{}
	tn := detectNet(t, clk, time.Hour, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	tick(a, clk, 23*time.Hour)
	if ws := a.warnings(warnIsolated); len(ws) != 0 {
		t.Fatalf("warned after 23 hours: %+v", ws)
	}
	tick(a, clk, 2*time.Hour)
	ws := a.warnings(warnIsolated)
	if len(ws) != 1 || ws[0].Subject != a.id.String() {
		t.Fatalf("warnings %+v", ws)
	}
	for _, part := range []string{
		"no other device has confirmed this device's change at chain position 1",
		"Device " + b.id.String() + " has not been heard from",
		"This device last reached the relay at ",
		"falar devices rotations " + a.id.String(),
		"falar devices activity " + a.id.String() + " --entries",
		"falar devices activity compare",
	} {
		if !strings.Contains(ws[0].Detail, part) {
			t.Fatalf("detail lacks %q: %s", part, ws[0].Detail)
		}
	}
	sa, sb := a.register("/w"), b.register("/w")
	send(t, b, sb.ID, sa.ID, "here")
	eventually(t, "the message", func() bool { return a.unread(sa.ID) == 1 })
	tick(a, clk, 0)
	if ws := a.warnings(warnIsolated); len(ws) != 0 {
		t.Fatalf("not cleared on confirmation: %+v", ws)
	}
	if v := metaOf(t, a, store.MetaIsolationSince); v != "" {
		t.Fatalf("isolation_since %q after the condition ended", v)
	}

	solo := detectNet(t, clk, time.Hour, "solo").nodes[0]
	tick(solo, clk, 25*time.Hour)
	if ws := solo.warnings(warnIsolated); len(ws) != 0 {
		t.Fatalf("warned without peers: %+v", ws)
	}
}

func TestIsolationBaselineAfterUpgrade(t *testing.T) {
	clk := &testClock{}
	tn := detectNet(t, clk, time.Hour, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	// alpha's own links at 0 and 1 were accepted before the upgrade.
	if err := a.d.store.SetMeta(store.MetaConfirmFromSeq, "1"); err != nil {
		t.Fatal(err)
	}
	tick(a, clk, 25*time.Hour)
	if ws := a.warnings(warnIsolated); len(ws) != 0 {
		t.Fatalf("own links from before the upgrade counted as unconfirmed: %+v", ws)
	}
	var on atomic.Bool
	on.Store(true)
	dropFrom(t, tn, b, a, &on)
	if err := a.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	tick(a, clk, 23*time.Hour)
	if ws := a.warnings(warnIsolated); len(ws) != 0 {
		t.Fatalf("warned early: %+v", ws)
	}
	tick(a, clk, 2*time.Hour)
	ws := a.warnings(warnIsolated)
	if len(ws) != 1 || !strings.Contains(ws[0].Detail, "no other device has confirmed this device's change at chain position 2") {
		t.Fatalf("isolated %+v", ws)
	}
}

func TestIsolationStuckAppend(t *testing.T) {
	clk := &testClock{}
	tn := detectNet(t, clk, time.Hour, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	sa, sb := a.register("/w"), b.register("/w")
	send(t, b, sb.ID, sa.ID, "confirms")
	eventually(t, "beta's position", func() bool { return peerOf(t, a, b.id).HasPos })
	tn.relay.setAppendHook(func() *sendAnswer { return &sendAnswer{code: api.CodeUnavailable} })
	if _, err := a.d.revoke(bg, c.id); !errors.Is(err, ErrPending) {
		t.Fatalf("revoke: %v", err)
	}
	tick(a, clk, 23*time.Hour)
	if ws := a.warnings(warnIsolated); len(ws) != 0 {
		t.Fatalf("warned early: %+v", ws)
	}
	tick(a, clk, 2*time.Hour)
	ws := a.warnings(warnIsolated)
	if len(ws) != 1 || !strings.Contains(ws[0].Detail, "the relay has not confirmed this device's change at chain position 3") {
		t.Fatalf("warnings %+v", ws)
	}
}

func TestIsolationKeyUploadRefused(t *testing.T) {
	clk := &testClock{}
	tn := detectNet(t, clk, time.Hour, "alpha", "beta")
	b := tn.nodes[1]
	tn.relay.setKeyHooks(func() *sendAnswer { return &sendAnswer{code: api.CodeForbidden} }, nil)
	before, _ := b.d.chain.State().Device(b.id)
	clk.add(rotateEvery + time.Minute)
	b.d.rotationTick(bg)
	if e, _ := b.d.chain.State().Device(b.id); e.EncHash != before.EncHash {
		t.Fatal("rotated although the key upload was refused")
	}
	tick(b, clk, 23*time.Hour)
	if ws := b.warnings(warnIsolated); len(ws) != 0 {
		t.Fatalf("warned early: %+v", ws)
	}
	tick(b, clk, 2*time.Hour)
	ws := b.warnings(warnIsolated)
	if len(ws) != 1 || !strings.Contains(ws[0].Detail, "this device's key rotation has been due since") {
		t.Fatalf("warnings %+v", ws)
	}
}

func TestIsolationClockUptimeOnly(t *testing.T) {
	clk := &testClock{}
	tn := detectNet(t, clk, time.Hour, "alpha", "beta")
	a := tn.nodes[0]
	tick(a, clk, 20*time.Hour)
	a.stop()
	clk.add(72 * time.Hour)
	a.start()
	tick(a, clk, 3*time.Hour)
	if ws := a.warnings(warnIsolated); len(ws) != 0 {
		t.Fatalf("warned after 23 hours of uptime: %+v", ws)
	}
	if c := clocks(t, a); c.Process != 23*time.Hour {
		t.Fatalf("process uptime %v, want 23h", c.Process)
	}
	tick(a, clk, 2*time.Hour)
	if ws := a.warnings(warnIsolated); len(ws) != 1 {
		t.Fatalf("warnings %+v", ws)
	}
}

func TestIsolationTokenRefused(t *testing.T) {
	clk := &testClock{}
	tn := detectNet(t, clk, time.Hour, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	send(t, b, sb.ID, sa.ID, "confirms")
	eventually(t, "beta's position", func() bool { return peerOf(t, a, b.id).HasPos })
	tn.relay.revokeToken(a.id)
	tn.relay.srv.CloseClientConnections()
	eventually(t, "the token refused", func() bool { return a.d.status().State == StateTokenRevoked })
	if _, ok := a.d.chain.State().Device(a.id); !ok {
		t.Fatal("the pinned chain no longer lists this device")
	}
	tick(a, clk, 25*time.Hour)
	ws := a.warnings(warnIsolated)
	if len(ws) != 1 || !strings.Contains(ws[0].Detail, "the relay refused this device's token") || !strings.Contains(ws[0].Detail, copyNote) {
		t.Fatalf("warnings %+v", ws)
	}
}

// gated holds the requests of the device it names while its gate is
// closed.
type gated struct {
	base http.RoundTripper
	dev  devicekey.ID
	gate *atomic.Pointer[gateOf]
}

type gateOf struct {
	dev  devicekey.ID
	open chan struct{}
}

func (g gated) RoundTrip(r *http.Request) (*http.Response, error) {
	if c := g.gate.Load(); c != nil && c.dev == g.dev {
		select {
		case <-c.open:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	return g.base.RoundTrip(r)
}

func TestIsolationTokenRefusedAcrossRestart(t *testing.T) {
	clk := &testClock{}
	var gate atomic.Pointer[gateOf]
	tn := newNetWith(t, func(c *config) {
		c.now, c.detectEvery = clk.now, time.Hour
		rc, err := relay.New(c.creds.Relay, c.creds.DeviceToken, &http.Client{Transport: gated{base: &http.Transport{}, dev: c.creds.DeviceID, gate: &gate}})
		if err != nil {
			t.Fatal(err)
		}
		c.relay = rc
	}, "alpha", "beta")
	tn.relay.setClock(clk.now)
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	send(t, b, sb.ID, sa.ID, "confirms")
	eventually(t, "beta's position", func() bool { return peerOf(t, a, b.id).HasPos })
	tn.relay.revokeToken(a.id)
	tn.relay.srv.CloseClientConnections()
	eventually(t, "the token refused", func() bool { return a.d.status().State == StateTokenRevoked })
	tick(a, clk, 23*time.Hour)
	if ws := a.warnings(warnIsolated); len(ws) != 0 {
		t.Fatalf("warned after 23 hours: %+v", ws)
	}

	// The restarted daemon's first tick runs before the relay refuses its
	// token again.
	held := &gateOf{dev: a.id, open: make(chan struct{})}
	gate.Store(held)
	a.restart()
	a.d.tickAt(clk.now(), true)
	gate.Store(nil)
	close(held.open)
	eventually(t, "the token refused again", func() bool { return a.d.status().State == StateTokenRevoked })
	tick(a, clk, 2*time.Hour)
	ws := a.warnings(warnIsolated)
	if len(ws) != 1 || !strings.Contains(ws[0].Detail, "the relay refused this device's token") {
		t.Fatalf("warnings %+v", ws)
	}

	a.token = tn.relay.addToken(a.id)
	a.restart()
	eventually(t, "the mark cleared", func() bool { return metaOf(t, a, store.MetaTokenRefused) == "" })
	if r := isolationReasons(t, a); hasReason(r, "refused this device's token") {
		t.Fatalf("reasons %q", r)
	}
}

func TestIsolationTokenTakenBackByRelay(t *testing.T) {
	clk := &testClock{}
	tn := detectNet(t, clk, time.Hour, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	send(t, b, sb.ID, sa.ID, "confirms")
	eventually(t, "beta's position", func() bool { return peerOf(t, a, b.id).HasPos })
	tn.relay.revokeToken(a.id)
	tn.relay.srv.CloseClientConnections()
	eventually(t, "the token refused", func() bool { return a.d.status().State == StateTokenRevoked })
	if r, ok := refusal(t, a); !ok || r.Mark != store.TokenMark(a.token) {
		t.Fatalf("mark %q", r.Mark)
	}
	tick(a, clk, 23*time.Hour)

	// The relay accepts the refused token for one sync after a restart,
	// then refuses it again.
	tn.relay.restoreToken(a.token, a.id)
	a.restart()
	if err := a.d.syncChain(bg); err != nil {
		t.Fatal(err)
	}
	a.d.tickAt(clk.now(), true)
	tn.relay.revokeToken(a.id)
	tn.relay.srv.CloseClientConnections()
	eventually(t, "the token refused again", func() bool { return a.d.status().State == StateTokenRevoked })
	tick(a, clk, 2*time.Hour)
	ws := a.warnings(warnIsolated)
	if len(ws) != 1 || !strings.Contains(ws[0].Detail, "the relay refused this device's token") {
		t.Fatalf("warnings %+v", ws)
	}

	a.token = tn.relay.addToken(a.id)
	a.restart()
	eventually(t, "the mark cleared", func() bool { return metaOf(t, a, store.MetaTokenRefused) == "" })
	if r := isolationReasons(t, a); hasReason(r, "refused this device's token") {
		t.Fatalf("reasons %q", r)
	}
}

func TestIsolationTokenAcceptedAgainUntilLogin(t *testing.T) {
	clk := &testClock{}
	tn := detectNet(t, clk, time.Hour, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	send(t, b, sb.ID, sa.ID, "confirms")
	eventually(t, "beta's position", func() bool { return peerOf(t, a, b.id).HasPos })
	before := clk.now().Truncate(time.Second)
	tn.relay.revokeToken(a.id)
	tn.relay.srv.CloseClientConnections()
	eventually(t, "the token refused", func() bool { return a.d.status().State == StateTokenRevoked })
	refused, ok := refusal(t, a)
	if !ok || refused.Mark != store.TokenMark(a.token) || refused.At.Before(before) || refused.At.After(clk.now()) {
		t.Fatalf("refusal %+v %v, refused after %v", refused, ok, before)
	}

	// The relay accepts the refused token again and the device runs
	// normally, but the condition holds until a new token syncs.
	tn.relay.restoreToken(a.token, a.id)
	a.restart()
	if err := a.d.syncChain(bg); err != nil {
		t.Fatal(err)
	}
	tick(a, clk, 25*time.Hour)
	if s := a.d.status().State; s == StateTokenRevoked {
		t.Fatalf("state %s", s)
	}
	want := "the relay refused this device's token at " + refused.At.Format(time.RFC3339) +
		" although the device list shows the device as active (run falar login to replace the token)"
	if r := isolationReasons(t, a); !slices.Contains(r, want) {
		t.Fatalf("reasons %q", r)
	}
	if ws := a.warnings(warnIsolated); len(ws) != 1 || !strings.Contains(ws[0].Detail, want) {
		t.Fatalf("warnings %+v", ws)
	}

	a.token = tn.relay.addToken(a.id)
	a.restart()
	if err := a.d.syncChain(bg); err != nil {
		t.Fatal(err)
	}
	if _, ok := refusal(t, a); ok {
		t.Fatal("the mark is kept after a sync with a new token")
	}
	tick(a, clk, time.Hour)
	if ws := a.warnings(warnIsolated); len(ws) != 0 {
		t.Fatalf("warnings %+v", ws)
	}
}

func TestIsolationOldTokenMark(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	if err := a.d.syncChain(bg); err != nil {
		t.Fatal(err)
	}
	if err := a.d.store.SetMeta(store.MetaTokenRefused, "1"); err != nil {
		t.Fatal(err)
	}
	want := "the relay refused this device's token although the device list shows the device as active (run falar login to replace the token)"
	if r := isolationReasons(t, a); !slices.Contains(r, want) {
		t.Fatalf("reasons %q", r)
	}
	a.restart()
	if err := a.d.syncChain(bg); err != nil {
		t.Fatal(err)
	}
	if _, ok := refusal(t, a); ok {
		t.Fatal("the old mark is kept after a successful sync")
	}
}

func TestIsolationBareTokenMark(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	for _, c := range []struct {
		token string
		kept  bool
	}{{a.token, true}, {"fdt_other", false}} {
		if err := a.d.store.SetMeta(store.MetaTokenRefused, store.TokenMark(c.token)); err != nil {
			t.Fatal(err)
		}
		a.restart()
		if err := a.d.syncChain(bg); err != nil {
			t.Fatal(err)
		}
		if _, ok := refusal(t, a); ok != c.kept {
			t.Fatalf("bare mark of %s: kept %v after a sync, want %v", c.token, ok, c.kept)
		}
	}
}

func TestIsolationTokenMarkUnreadable(t *testing.T) {
	clk := &testClock{}
	tn := newNetWith(t, func(c *config) {
		c.now, c.detectEvery = clk.now, time.Hour
		c.tokenRefused = func() (store.TokenRefusal, bool, error) {
			return store.TokenRefusal{}, false, errors.New("disk I/O error")
		}
	}, "alpha", "beta")
	tn.relay.setClock(clk.now)
	b := tn.nodes[1]
	tn.relay.setKeyHooks(func() *sendAnswer { return &sendAnswer{code: api.CodeForbidden} }, nil)
	clk.add(rotateEvery + time.Minute)
	tick(b, clk, 25*time.Hour)
	ws := b.warnings(warnIsolated)
	if len(ws) != 1 || !strings.Contains(ws[0].Detail, "this device's key rotation has been due since") {
		t.Fatalf("warnings %+v", ws)
	}
	if !strings.Contains(b.log.String(), "cannot read the refused-token mark for the isolation check") {
		t.Fatal("the failed read was not logged")
	}
}

func TestEvidenceAlarmListedFirst(t *testing.T) {
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	a.d.warn(warnAckConflict, b.id.String(), "conflict")
	for i := range 25 {
		clk.add(time.Second)
		a.d.warn(warnCounterGap, newSigner(t).ID().String(), fmt.Sprintf("gap %d", i))
	}
	st := a.d.status()
	if len(st.Warnings) != statusWarnings || st.Warnings[0].Kind != warnAckConflict || st.MoreWarnings != 6 {
		t.Fatalf("%d warnings, first %+v, %d more", len(st.Warnings), st.Warnings[0], st.MoreWarnings)
	}
	for _, kind := range []string{warnAckConflict, warnBadControl, "key_squatted", warnProjectMisbehaved, warnProjectUnknownKey, warnProjectAckConflict} {
		if !slices.Contains(store.EvidenceKinds, kind) {
			t.Fatalf("%s is not an evidence alarm", kind)
		}
	}
}

// silentSetup has the relay drop a's envelopes to b, makes b owe nothing
// yet and has a rotate, so b holds a pending link from a.
func silentSetup(t *testing.T, tn *testNet) {
	t.Helper()
	a, b := tn.nodes[0], tn.nodes[1]
	var on atomic.Bool
	on.Store(true)
	dropFrom(t, tn, a, b, &on)
	if err := a.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the pending link", func() bool { return peerOf(t, b, a.id).HasPending })
}

func TestClocksReachableOnly(t *testing.T) {
	never := func(int) bool { return false }
	t.Run("no relay for three days", func(t *testing.T) {
		clk := &testClock{}
		tn := detectNet(t, clk, time.Hour, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		// a's acknowledgements never reach b, and a sends text after b's
		// message: b is owed one.
		tn.relay.setControlHook(func(dev devicekey.ID, _ envelope.Envelope) *sendAnswer {
			if dev == a.id {
				return &sendAnswer{drop: true}
			}
			return nil
		})
		send(t, b, sb.ID, sa.ID, "first")
		eventually(t, "b's message", func() bool { return a.unread(sa.ID) == 1 })
		clk.add(61 * time.Minute)
		send(t, a, sa.ID, sb.ID, "reply")
		eventually(t, "a's reply", func() bool { return b.unread(sb.ID) == 1 })
		if n, err := b.d.store.OwedAcks(a.id); err != nil || n != 1 {
			t.Fatalf("owed %d %v", n, err)
		}
		if err := a.d.rotate(bg); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the pending link", func() bool { return peerOf(t, b, a.id).HasPending })

		// Ticks at exact times: the sixth falls exactly reachableWithin
		// after the answer.
		clk.pin()
		tickWith(b, clk, 0, func(int) bool { return true })
		answered := clocks(t, b).RelayAnsweredAt
		tickWith(b, clk, 72*time.Hour, never)
		if c := clocks(t, b); c.Reachable != reachableWithin || c.Process != 72*time.Hour {
			t.Fatalf("clocks %+v", c)
		}
		clk.add(rotateEvery)
		tickWith(b, clk, 25*time.Hour, never)
		ws := b.warnings(warnIsolated)
		if len(ws) != 1 || !strings.Contains(ws[0].Detail, "last reached the relay at "+answered.Format(time.RFC3339)) ||
			!strings.Contains(ws[0].Detail, "key rotation has been due") {
			t.Fatalf("isolated %+v", ws)
		}
		if ws := append(b.warnings(warnSilentPeer), b.warnings(warnAckMissing)...); len(ws) != 0 {
			t.Fatalf("warned without reachable uptime: %+v", ws)
		}
	})
	t.Run("stream open half a minute an hour", func(t *testing.T) {
		clk := &testClock{}
		tn := detectNet(t, clk, 30*time.Minute, "alpha", "beta")
		b := tn.nodes[1]
		silentSetup(t, tn)
		tickWith(b, clk, 23*time.Hour, func(i int) bool { return i%2 == 0 })
		if ws := b.warnings(warnSilentPeer); len(ws) != 0 {
			t.Fatalf("warned early: %+v", ws)
		}
		tickWith(b, clk, 2*time.Hour, func(i int) bool { return i%2 == 0 })
		if ws := b.warnings(warnSilentPeer); len(ws) != 1 || !strings.Contains(ws[0].Detail, copyNote) {
			t.Fatalf("silent_peer %+v", ws)
		}
		if c := clocks(t, b); c.Reachable != c.Process {
			t.Fatalf("clocks %+v", c)
		}
	})
	t.Run("sleep", func(t *testing.T) {
		clk := &testClock{}
		tn := detectNet(t, clk, 0, "alpha", "beta")
		b := tn.nodes[1]
		b.d.tickAt(clk.now(), true)
		clk.add(2 * time.Hour)
		b.d.tickAt(clk.now(), true)
		if c := clocks(t, b); c.Process != detectEvery || c.Reachable != detectEvery {
			t.Fatalf("clocks after a 2-hour sleep %+v", c)
		}
	})
	t.Run("relay answers reach the tick", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		b := tn.nodes[1]
		eventually(t, "a relay answer", func() bool { return !b.d.relay.LastAnswer().IsZero() })
		b.d.detectTick()
		if c := clocks(t, b); c.RelayAnsweredAt.IsZero() {
			t.Fatalf("clocks %+v", c)
		}
	})
}

func TestSilentPeer(t *testing.T) {
	clk := &testClock{}
	tn := detectNet(t, clk, time.Hour, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	var dropping atomic.Bool
	dropping.Store(true)
	dropFrom(t, tn, b, a, &dropping)
	if err := b.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	eventually(t, "gamma's announcement from beta", func() bool {
		return len(entries(t, c, b, store.DirAccepted, store.FormAnnouncement)) == 1
	})
	eventually(t, "alpha's clock for beta", func() bool { return peerOf(t, a, b.id).HasPending })
	tick(a, clk, 23*time.Hour)
	if ws := a.warnings(warnSilentPeer); len(ws) != 0 {
		t.Fatalf("warned early: %+v", ws)
	}
	tick(a, clk, 2*time.Hour)
	ws := a.warnings(warnSilentPeer)
	if len(ws) != 1 || ws[0].Subject != b.id.String() || !strings.Contains(ws[0].Detail, "falar devices activity compare "+b.id.String()) {
		t.Fatalf("silent_peer %+v", ws)
	}

	// A link the recovery entry signs starts no clock.
	l, err := chain.Append(tn.relay.chainState(), tn.recovery, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: newEnc(t), Name: "delta", Kind: chain.KindDevice}}, clk.now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(l, true)
	eventually(t, "alpha to apply the recovery link", func() bool { return a.d.chain.State().Head() == l.Hash() })
	if p := peerOf(t, a, tn.recovery.ID()); p.HasPending {
		t.Fatalf("a clock for the recovery entry: %+v", p)
	}

	dropping.Store(false)
	sa, sb := a.register("/w"), b.register("/w")
	send(t, b, sb.ID, sa.ID, "back")
	eventually(t, "the warning cleared", func() bool { return len(a.warnings(warnSilentPeer)) == 0 })
	if p := peerOf(t, a, b.id); p.HasPending {
		t.Fatalf("clock still running: %+v", p)
	}
}

// TestDevicesEnrolledBy: a device an enrollment key added names the device
// that created the key.
func TestDevicesEnrolledBy(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	key, joiner := newSigner(t), newSigner(t)
	now := time.Now().UTC().Truncate(time.Second)
	for _, step := range []struct {
		by   *devicekey.Signer
		body chain.Body
	}{
		{b.signer, chain.Body{Type: chain.TypeEnroll, Enroll: &chain.Enrollment{Key: key.PublicKey(), ExpiresAt: now.Add(time.Hour), MaxDevices: 1}}},
		{key, addBody(t, joiner, "ci")},
	} {
		l, err := chain.Append(tn.relay.chainState(), step.by, step.body, now)
		if err != nil {
			t.Fatal(err)
		}
		tn.relay.appendLink(l, true)
		eventually(t, "alpha to apply the link", func() bool { return a.d.chain.State().Head() == l.Hash() })
	}
	devs, err := a.d.devices()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devs {
		want := devicekey.ID{}
		if d.ID == joiner.ID() {
			want = b.id
		}
		if d.EnrolledBy != want {
			t.Errorf("%s is enrolled by %s, want %s", d.Name, d.EnrolledBy, want)
		}
	}
	if len(devs) != 4 {
		t.Fatalf("devices %+v", devs)
	}
}

func TestMissingRevokeFlag(t *testing.T) {
	clk := &testClock{}
	tn := detectNet(t, clk, time.Hour, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	var dropping atomic.Bool
	dropping.Store(true)
	dropFrom(t, tn, b, a, &dropping)
	if _, err := a.d.revoke(bg, c.id); err != nil {
		t.Fatal(err)
	}
	rev, _ := tn.head()
	beta := func() DeviceInfo {
		t.Helper()
		devs, err := a.d.devices()
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range devs {
			if d.ID == b.id {
				return d
			}
		}
		t.Fatal("beta not listed")
		return DeviceInfo{}
	}
	if d := beta(); len(d.MissingRevokes) != 0 {
		t.Fatalf("flagged within the hour: %+v", d)
	}
	clk.add(61 * time.Minute)
	if d := beta(); !slices.Equal(d.MissingRevokes, []uint64{rev}) {
		t.Fatalf("beta %+v, want the revoke at %d flagged", d, rev)
	}
	dropping.Store(false)
	eventually(t, "beta to apply the revoke", func() bool { return b.d.chain.State().Seq() == rev })
	sa, sb := a.register("/w"), b.register("/w")
	send(t, b, sb.ID, sa.ID, "seen it")
	eventually(t, "the flag cleared", func() bool { d := beta(); return len(d.MissingRevokes) == 0 && d.Seq == rev })
	if d := beta(); d.SeenAt.IsZero() || d.KeySince.IsZero() {
		t.Fatalf("beta %+v", d)
	}
}

func TestRotationsListByLinkHash(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	for range 2 {
		if err := a.d.rotate(bg); err != nil {
			t.Fatal(err)
		}
	}
	seq, _ := tn.head()
	mine, err := a.d.rotations(bg, RotationsReq{Device: a.id})
	if err != nil || len(mine) != 2 || !mine[0].SignedHere || !mine[1].SignedHere || mine[1].Seq != seq {
		t.Fatalf("own listing %+v %v", mine, err)
	}
	eventually(t, "beta at the head", func() bool { return b.d.chain.State().Seq() == seq })
	theirs, err := b.d.rotations(bg, RotationsReq{Device: a.id})
	if err != nil || len(theirs) != 2 {
		t.Fatalf("beta's listing %+v %v", theirs, err)
	}
	for i := range theirs {
		if theirs[i].Seq != mine[i].Seq || theirs[i].LinkHash != mine[i].LinkHash || theirs[i].SignedHere {
			t.Fatalf("listings differ at %d: %+v and %+v", i, theirs[i], mine[i])
		}
	}

	tn.relay.setAppendHook(func() *sendAnswer { return &sendAnswer{code: api.CodeBadRequest} })
	if err := a.d.rotate(bg); !errors.Is(err, ErrRefused) {
		t.Fatalf("rotate: %v", err)
	}
	mine, err = a.d.rotations(bg, RotationsReq{Device: a.id})
	if err != nil || len(mine) != 3 || !mine[2].NotAccepted || !mine[2].SignedHere || mine[2].Seq != seq+1 {
		t.Fatalf("own listing with a refused rotation %+v %v", mine, err)
	}
	if _, err := a.d.rotations(bg, RotationsReq{Device: newSigner(t).ID()}); err == nil {
		t.Fatal("listed a device the chain never had")
	}
}

func TestOwedAcksAlarm(t *testing.T) {
	clk := &testClock{}
	tn := detectNet(t, clk, time.Hour, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	tn.relay.setControlHook(func(dev devicekey.ID, _ envelope.Envelope) *sendAnswer {
		if dev == b.id {
			return &sendAnswer{drop: true}
		}
		return nil
	})
	send(t, a, sa.ID, sb.ID, "hello")
	eventually(t, "the message", func() bool { return b.unread(sb.ID) == 1 })
	clk.add(61 * time.Minute)
	send(t, b, sb.ID, sa.ID, "reply")
	eventually(t, "the reply", func() bool { return a.unread(sa.ID) == 1 })
	tick(a, clk, 23*time.Hour)
	if ws := a.warnings(warnAckMissing); len(ws) != 0 {
		t.Fatalf("warned early: %+v", ws)
	}
	tick(a, clk, 2*time.Hour)
	ws := a.warnings(warnAckMissing)
	if len(ws) != 1 || ws[0].Subject != b.id.String() || !strings.Contains(ws[0].Detail, "falar devices activity compare "+b.id.String()) ||
		!strings.Contains(ws[0].Detail, copyNote) {
		t.Fatalf("ack_missing %+v", ws)
	}
}

// copyNote is how the activity checks say an activity block must travel.
const copyNote = "Copy the block from the other device's own terminal yourself, never through falar, " +
	"since falar messages from a device whose key is in question can be forged."

// postDown fails the envelope posts of the device it names before they are
// written, as when the relay cannot be reached, and counts them;
// everything else passes.
type postDown struct {
	base  http.RoundTripper
	dev   devicekey.ID
	down  *atomic.Pointer[devicekey.ID]
	fails *atomic.Int64
}

func (p postDown) RoundTrip(r *http.Request) (*http.Response, error) {
	if d := p.down.Load(); d != nil && *d == p.dev && r.Method == http.MethodPost && r.URL.Path == api.PathMessages {
		p.fails.Add(1)
		return nil, errors.New("connection refused")
	}
	return p.base.RoundTrip(r)
}

// quiet waits until n has heard nothing from the relay for 200ms, so no
// answer or frame lands in a post attempt that follows.
func quiet(t *testing.T, n *node) {
	t.Helper()
	last, still := n.d.relay.LastAnswer(), 0
	eventually(t, "a quiet relay", func() bool {
		time.Sleep(50 * time.Millisecond)
		at := n.d.relay.LastAnswer()
		if at.Equal(last) {
			still++
		} else {
			last, still = at, 0
		}
		return still >= 4
	})
}

func TestNoAckMissingInNormalUse(t *testing.T) {
	t.Run("text both ways", func(t *testing.T) {
		clk := &testClock{}
		tn := detectNet(t, clk, time.Hour, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		for range 25 {
			ra, rb := send(t, a, sa.ID, sb.ID, "ping"), send(t, b, sb.ID, sa.ID, "pong")
			eventually(t, "both delivered", func() bool {
				return statusOf(t, a, ra.ID) == store.SignedDelivered && statusOf(t, b, rb.ID) == store.SignedDelivered
			})
			clk.add(time.Hour)
			a.d.tickAt(clk.now(), true)
			b.d.tickAt(clk.now(), true)
		}
		if c := clocks(t, a); c.Reachable < 24*time.Hour {
			t.Fatalf("clocks %+v", c)
		}
		if ws := append(a.warnings(warnAckMissing), b.warnings(warnAckMissing)...); len(ws) != 0 {
			t.Fatalf("ack_missing %+v", ws)
		}
	})
	t.Run("peer back after eight days", func(t *testing.T) {
		clk := &testClock{}
		tn := detectNet(t, clk, time.Hour, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		b.stop()
		send(t, a, sa.ID, sb.ID, "while away")
		clk.add(8 * 24 * time.Hour)
		a.d.rotationTick(bg)
		b.start()
		eventually(t, "beta's rotation", func() bool { e, _ := a.d.chain.State().Device(b.id); return clk.now().Sub(e.KeySince) < time.Hour })
		send(t, b, sb.ID, sa.ID, "back")
		eventually(t, "beta's message", func() bool { return a.unread(sa.ID) == 1 })
		tick(a, clk, 25*time.Hour)
		if ws := a.warnings(warnAckMissing); len(ws) != 0 {
			t.Fatalf("ack_missing %+v", ws)
		}
	})
	t.Run("posts fail to connect, then the peer goes offline", func(t *testing.T) {
		clk := &testClock{}
		var down atomic.Pointer[devicekey.ID]
		var fails atomic.Int64
		tn := newNetWith(t, func(c *config) {
			// Retries wait the longest backoff on the test clock, so they
			// run only when the test moves it.
			c.now, c.detectEvery, c.retryBase = clk.now, time.Hour, maxBackoff
			rc, err := relay.New(c.creds.Relay, c.creds.DeviceToken,
				&http.Client{Transport: postDown{base: &http.Transport{}, dev: c.creds.DeviceID, down: &down, fails: &fails}})
			if err != nil {
				t.Fatal(err)
			}
			c.relay = rc
		}, "alpha", "beta")
		tn.relay.setClock(clk.now)
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		quiet(t, a)
		down.Store(&a.id)
		res := send(t, a, sa.ID, sb.ID, "queued")
		if res.Status != SendQueued {
			t.Fatalf("send %+v", res)
		}
		eventually(t, "the first retry", func() bool { return fails.Load() == 2 })
		clk.add(2 * time.Hour)
		eventually(t, "the retry at hour 2", func() bool { return fails.Load() == 3 })
		send(t, b, sb.ID, sa.ID, "from hour 2")
		eventually(t, "beta's message", func() bool { return a.unread(sa.ID) == 1 })
		b.stop()
		clk.add(2 * time.Hour)
		down.Store(nil)
		a.d.wakeSender()
		eventually(t, "alpha's message posted", func() bool { return statusOf(t, a, res.ID) == store.SignedSent })
		row, _, err := a.d.store.SignedByID(res.ID)
		if err != nil || row.FirstPostAt.Before(row.SentAt.Add(4*time.Hour)) {
			t.Fatalf("first post %v of a message sent at %v: %v", row.FirstPostAt, row.SentAt, err)
		}
		tick(a, clk, 2*24*time.Hour)
		if ws := a.warnings(warnAckMissing); len(ws) != 0 {
			t.Fatalf("ack_missing %+v", ws)
		}
	})
}

func TestActivityCompare(t *testing.T) {
	self, peer := newSigner(t).ID(), newSigner(t).ID()
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	entry := func(dir string, at time.Time, h byte) ActivityEntry {
		var sh envelope.SigHash
		sh[0] = h
		return ActivityEntry{Dir: dir, SentAt: at, Lane: store.LaneText, Form: store.FormText, ID: randomHex(16), SigHash: sh}
	}
	mineAt := func(asOf time.Time, es ...ActivityEntry) ActivityReport {
		return ActivityReport{Device: self, Peer: peer, SentSince: now.Add(-20 * day), AsOf: asOf, From: asOf.Add(-30 * day), Entries: es}
	}
	// theirs prints the block peer would print and reads it back.
	theirs := func(t *testing.T, sentSince, asOf time.Time, es ...ActivityEntry) ActivityBlock {
		t.Helper()
		var buf bytes.Buffer
		r := ActivityReport{Device: peer, Peer: self, SentSince: sentSince, AsOf: asOf, From: asOf.Add(-30 * day), Entries: es}
		if err := WriteActivityBlock(&buf, r); err != nil {
			t.Fatal(err)
		}
		b, err := ReadActivityBlock(&buf)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	compare := func(t *testing.T, mine ActivityReport, b ActivityBlock) Comparison {
		t.Helper()
		c, err := CompareActivity(mine, peer, b)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ids := func(es []ActivityEntry) []string {
		var out []string
		for _, e := range es {
			out = append(out, e.ID)
		}
		slices.Sort(out)
		return out
	}
	sorted := func(s ...string) []string { slices.Sort(s); return s }
	at := now.Add(-2 * day)
	since := now.Add(-20 * day)

	t.Run("own key misused", func(t *testing.T) {
		signed := entry(store.DirSigned, at, 1)
		substituted := signed
		substituted.Dir, substituted.SigHash[0] = store.DirAccepted, 2
		never := entry(store.DirAccepted, at, 3)
		c := compare(t, mineAt(now, signed), theirs(t, since, now, substituted, never))
		if got := ids(c.OwnKeyMisused); !slices.Equal(got, sorted(signed.ID, never.ID)) || len(c.PeerKeyMisused) != 0 {
			t.Fatalf("comparison %+v", c)
		}
	})
	t.Run("peer key misused", func(t *testing.T) {
		accepted := entry(store.DirAccepted, at, 4)
		c := compare(t, mineAt(now, accepted), theirs(t, since, now))
		if got := ids(c.PeerKeyMisused); !slices.Equal(got, []string{accepted.ID}) || len(c.OwnKeyMisused) != 0 {
			t.Fatalf("comparison %+v", c)
		}
	})
	t.Run("dropped and matched", func(t *testing.T) {
		lost := entry(store.DirSigned, at, 5)
		sent := entry(store.DirSigned, at, 6)
		got := sent
		got.Dir = store.DirAccepted
		c := compare(t, mineAt(now, lost, sent), theirs(t, since, now, got))
		if !slices.Equal(ids(c.NotAcceptedThere), []string{lost.ID}) || c.Matched != 1 || len(c.OwnKeyMisused)+len(c.PeerKeyMisused) != 0 {
			t.Fatalf("comparison %+v", c)
		}
	})
	t.Run("ack after printing", func(t *testing.T) {
		printed := now.Add(-10 * time.Minute)
		late := entry(store.DirAccepted, printed.Add(5*time.Second), 7)
		late.Lane, late.Form = store.LaneControl, store.FormAck
		c := compare(t, mineAt(now, late), theirs(t, since, printed))
		if len(c.PeerKeyMisused) != 0 || !slices.Equal(ids(c.Unjudged), []string{late.ID}) {
			t.Fatalf("comparison %+v", c)
		}
	})
	t.Run("30-day edge with clock skew", func(t *testing.T) {
		old := entry(store.DirAccepted, now.Add(-30*day+30*time.Minute), 8)
		for _, skew := range []time.Duration{10 * time.Minute, -10 * time.Minute} {
			mine := mineAt(now, old)
			mine.SentSince = now.Add(-40 * day)
			c := compare(t, mine, theirs(t, now.Add(-40*day), now.Add(skew)))
			if len(c.PeerKeyMisused) != 0 || len(c.Unjudged) != 1 {
				t.Fatalf("skew %v: comparison %+v", skew, c)
			}
		}
	})
	t.Run("before the peer's sent_since", func(t *testing.T) {
		early := entry(store.DirAccepted, now.Add(-11*day), 9)
		c := compare(t, mineAt(now, early), theirs(t, now.Add(-10*day), now))
		if len(c.PeerKeyMisused) != 0 || len(c.Unjudged) != 1 {
			t.Fatalf("comparison %+v", c)
		}
	})
	t.Run("own range starts later", func(t *testing.T) {
		cut := entry(store.DirAccepted, now.Add(-10*day), 14)
		mine := mineAt(now)
		mine.From = now.Add(-5 * day)
		c := compare(t, mine, theirs(t, since, now, cut))
		if len(c.OwnKeyMisused) != 0 || !slices.Equal(ids(c.Unjudged), []string{cut.ID}) {
			t.Fatalf("comparison %+v", c)
		}
	})
	t.Run("printing races", func(t *testing.T) {
		printed := now.Add(-10 * time.Minute)
		sameSecond := entry(store.DirAccepted, printed, 10)
		sameSecond.Lane, sameSecond.Form = store.LaneControl, store.FormAck
		heldCommit := entry(store.DirAccepted, printed.Add(-5*time.Second), 11)
		c := compare(t, mineAt(now, sameSecond, heldCommit), theirs(t, since, printed))
		if len(c.PeerKeyMisused) != 0 || len(c.Unjudged) != 2 {
			t.Fatalf("comparison %+v", c)
		}
	})
	t.Run("refused blocks", func(t *testing.T) {
		var buf bytes.Buffer
		r := ActivityReport{Device: peer, Peer: self, SentSince: since, AsOf: now, From: now.Add(-30 * day),
			Entries: []ActivityEntry{entry(store.DirSigned, at, 12), entry(store.DirAccepted, at, 13)}}
		if err := WriteActivityBlock(&buf, r); err != nil {
			t.Fatal(err)
		}
		full := buf.String()
		lines := strings.SplitAfter(full, "\n")
		secret := "signed \x1b[2J not an entry"
		for name, in := range map[string]string{
			"truncated":       strings.Join(lines[:len(lines)-3], ""),
			"no end line":     strings.Join(lines[:len(lines)-2], ""),
			"bad line":        strings.Replace(full, "end\n", secret+"\nend\n", 1),
			"counts mismatch": strings.Replace(full, "entries signed 1", "entries signed 2", 1),
			"empty":           "",
		} {
			_, err := ReadActivityBlock(strings.NewReader(in))
			var be *BlockError
			if !errors.As(err, &be) || strings.Contains(err.Error(), "\x1b") || strings.Contains(err.Error(), "not an entry") {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if _, err := ReadActivityBlock(strings.NewReader(strings.Replace(full, "end\n", secret+"\nend\n", 1))); err == nil ||
			!strings.Contains(err.Error(), "1 line of the block") {
			t.Fatalf("bad line: %v", err)
		}
		b, err := ReadActivityBlock(strings.NewReader(full))
		if err != nil {
			t.Fatal(err)
		}
		other := newSigner(t).ID()
		if _, err := CompareActivity(mineAt(now), other, b); !errors.Is(err, ErrBlockDevices) {
			t.Fatalf("a block from another device: %v", err)
		}
		forOther := r
		forOther.Peer = other
		buf.Reset()
		if err := WriteActivityBlock(&buf, forOther); err != nil {
			t.Fatal(err)
		}
		b, err = ReadActivityBlock(&buf)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CompareActivity(mineAt(now), peer, b); !errors.Is(err, ErrBlockDevices) {
			t.Fatalf("a block printed for another device: %v", err)
		}
	})
	t.Run("two daemons", func(t *testing.T) {
		clk := &testClock{}
		tn := newNetWith(t, withClock(clk), "alpha", "beta")
		tn.relay.setClock(clk.now)
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		ra, rb := send(t, a, sa.ID, sb.ID, "ping"), send(t, b, sb.ID, sa.ID, "pong")
		eventually(t, "both delivered", func() bool {
			return statusOf(t, a, ra.ID) == store.SignedDelivered && statusOf(t, b, rb.ID) == store.SignedDelivered
		})
		clk.add(2 * time.Minute)
		rep, err := b.d.activity(bg, ActivityReq{Device: a.id, Entries: true})
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := WriteActivityBlock(&buf, rep); err != nil {
			t.Fatal(err)
		}
		block, err := ReadActivityBlock(&buf)
		if err != nil {
			t.Fatal(err)
		}
		mine, err := a.d.activity(bg, ActivityReq{Device: b.id, Entries: true})
		if err != nil {
			t.Fatal(err)
		}
		c, err := CompareActivity(mine, b.id, block)
		if err != nil {
			t.Fatal(err)
		}
		if c.Matched < 4 || len(c.OwnKeyMisused)+len(c.PeerKeyMisused)+len(c.NotAcceptedHere)+len(c.NotAcceptedThere) != 0 {
			t.Fatalf("comparison %+v", c)
		}
	})
}

func TestActivityCompareBusyPeer(t *testing.T) {
	if raceDetector {
		t.Skip("the race detector slows SQLite some thirtyfold, and this test has no concurrency of its own")
	}
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	tn.relay.setClock(clk.now)
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	ra, rb := send(t, a, sa.ID, sb.ID, "ping"), send(t, b, sb.ID, sa.ID, "pong")
	eventually(t, "both delivered", func() bool {
		return statusOf(t, a, ra.ID) == store.SignedDelivered && statusOf(t, b, rb.ID) == store.SignedDelivered
	})
	// Alpha signed 110,000 more envelopes to beta over 19 days ending two
	// days ago, more than one report carries.
	start := a.d.nowSecond().Add(-2 * 24 * time.Hour)
	err := a.d.store.Update(func(tx *store.Tx) error {
		for i := range 110_000 {
			var sh envelope.SigHash
			binary.BigEndian.PutUint32(sh[:], uint32(i))
			if err := tx.RecordSigned(store.SignedRow{ID: fmt.Sprintf("%032x", i), Lane: store.LaneText, Form: store.FormText, FromSession: sa.ID,
				ToDevice: b.id, ToSession: sb.ID, SentAt: start.Add(-time.Duration(i) * 15 * time.Second), SigHash: sh}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	clk.add(2 * time.Minute)
	if _, err := a.d.activity(bg, ActivityReq{Device: b.id, Entries: true}); err == nil || !strings.Contains(err.Error(), "--days") {
		t.Fatalf("a report over the cap: %v", err)
	}
	rep, err := b.d.activity(bg, ActivityReq{Device: a.id, Entries: true, Days: 1})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := WriteActivityBlock(&buf, rep); err != nil {
		t.Fatal(err)
	}
	block, err := ReadActivityBlock(&buf)
	if err != nil {
		t.Fatal(err)
	}
	mine, err := a.d.activity(bg, ActivityReq{Device: b.id, Entries: true, From: block.From})
	if err != nil {
		t.Fatal(err)
	}
	c, err := CompareActivity(mine, b.id, block)
	if err != nil {
		t.Fatal(err)
	}
	if c.Empty() || c.Matched < 4 || len(c.OwnKeyMisused)+len(c.PeerKeyMisused)+len(c.NotAcceptedHere)+len(c.NotAcceptedThere)+len(c.Unjudged) != 0 {
		t.Fatalf("comparison over %v to %v: %d matched, %+v", c.From, c.To, c.Matched, c)
	}
}

func TestAnnounceProgressPerPeer(t *testing.T) {
	tn := newNet(t, "alpha", "beta", "gamma", "delta")
	a, b, c, dl := tn.nodes[0], tn.nodes[1], tn.nodes[2], tn.nodes[3]
	var refuse atomic.Bool
	refuse.Store(true)
	tn.relay.setKeyHooks(nil, func(devicekey.EncHash) (devicekey.EncPublic, *sendAnswer) {
		if refuse.Load() {
			return nil, &sendAnswer{code: api.CodeNotFound}
		}
		return nil, nil
	})
	// delta's current key now has to be fetched, and the relay withholds it.
	if err := dl.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	seq, _ := tn.head()
	eventually(t, "alpha at delta's rotation", func() bool { return a.d.chain.State().Seq() == seq })
	if err := a.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	announcements := func(n *node) int { return len(entries(t, n, a, store.DirAccepted, store.FormAnnouncement)) }
	for _, n := range []*node{b, c} {
		eventually(t, "the announcement at "+n.name, func() bool { return announcements(n) == 1 })
	}
	time.Sleep(500 * time.Millisecond)
	if n := announcements(dl); n != 0 {
		t.Fatalf("delta got %d announcements without a usable key", n)
	}
	// With the acknowledgement flush held off delta's key, a warning comes
	// from the announcement alone.
	a.d.mu.Lock()
	a.d.keyRetry[dl.id] = time.Now().Add(time.Hour)
	a.d.mu.Unlock()
	a.d.clearWarning(warnKeyUnavailable, dl.id)
	if err := a.d.announce(bg); err == nil {
		t.Fatal("announced without delta's key")
	}
	if ws := a.warnings(warnKeyUnavailable); len(ws) != 1 || ws[0].Subject != dl.id.String() {
		t.Fatalf("key_unavailable %+v", ws)
	}
	a.d.mu.Lock()
	delete(a.d.keyRetry, dl.id)
	a.d.mu.Unlock()
	refuse.Store(false)
	a.d.requestAnnounce()
	eventually(t, "the announcement at delta", func() bool { return announcements(dl) == 1 })
	time.Sleep(2*announceDelay + 500*time.Millisecond)
	for _, n := range []*node{b, c, dl} {
		if got := announcements(n); got != 1 {
			t.Fatalf("%s got %d announcements", n.name, got)
		}
	}
}
