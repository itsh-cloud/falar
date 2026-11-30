package daemon

import (
	"context"
	"crypto/hpke"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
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

func statusOf(t *testing.T, n *node, id string) store.SignedStatus {
	t.Helper()
	row, ok, err := n.d.store.SignedByID(id)
	if err != nil || !ok {
		t.Fatalf("signed record %s: %v %v", id, ok, err)
	}
	return row.Status
}

// entries returns n's records with peer in direction dir and form form.
func entries(t *testing.T, n *node, peer *node, dir, form string) []store.ActivityEntry {
	t.Helper()
	es, err := n.d.store.Entries(peer.id, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(es, func(e store.ActivityEntry) bool { return e.Dir != dir || e.Form != form })
}

// sealControl has n's daemon seal m to node to and posts it.
func sealControl(t *testing.T, n, to *node, m envelope.Message) {
	t.Helper()
	st := n.d.chain.State()
	if err := n.d.store.Update(func(tx *store.Tx) error { return n.d.sealControl(tx, st, to.id, m) }); err != nil {
		t.Fatal(err)
	}
	n.d.wakeSender()
}

// unknownAck acknowledges, as sent by n, an ID n never signed.
func unknownAck(n *node, sentAt time.Time) envelope.Ack {
	var h envelope.SigHash
	copy(h[:], randomHex(8))
	return envelope.Ack{FromDevice: n.id, ID: randomHex(16), SentAt: sentAt.UTC().Truncate(time.Second), Kind: envelope.AckDelivered, SigHash: h}
}

// ackOf acknowledges the envelope id that n signed, as its record holds it.
func ackOf(t *testing.T, n *node, id string, kind envelope.AckKind) envelope.Ack {
	t.Helper()
	row, ok, err := n.d.store.SignedByID(id)
	if err != nil || !ok {
		t.Fatalf("signed record %s: %v %v", id, ok, err)
	}
	return envelope.Ack{FromDevice: n.id, ID: id, SentAt: row.SentAt, Kind: kind, SigHash: row.SigHash}
}

// nextCounter returns the counter n would use next toward peer in lane.
func nextCounter(t *testing.T, n *node, peer devicekey.ID, lane string) uint64 {
	t.Helper()
	var c uint64
	errPeek := errors.New("peek")
	err := n.d.store.Update(func(tx *store.Tx) error {
		var err error
		if c, err = tx.NextOutCounter(peer, lane); err != nil {
			return err
		}
		return errPeek
	})
	if !errors.Is(err, errPeek) {
		t.Fatal(err)
	}
	return c
}

func controlPending(t *testing.T, n *node, to devicekey.ID) bool {
	t.Helper()
	p, err := n.d.store.ControlPending(to)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// settled waits until n has recorded the failure of each of the refused
// posts of its head control envelope to device to. controlFailed reschedules
// from the clock it reads after the answer, so an answer still in flight
// when a test moves the clock would set the retry past the move.
func settled(t *testing.T, n *node, to devicekey.ID, refused *atomic.Int32) {
	t.Helper()
	eventually(t, "the refusals recorded", func() bool {
		due, err := n.d.store.DueOut(n.d.now().Add(controlRetryMax + time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range due {
			if o.ToDevice == to && o.Lane == store.LaneControl {
				return o.Attempts == int(refused.Load())
			}
		}
		return false
	})
}

func (f *fakeRelay) setSendHook(h func(devicekey.ID, envelope.Envelope) *sendAnswer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sendHook = h
}

// queued is the relay's queue head for dev.
func (f *fakeRelay) queued(dev devicekey.ID) uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.heads[dev]
}

// consumed waits until n has consumed everything queued for it.
func consumed(t *testing.T, tn *testNet, n *node) {
	t.Helper()
	eventually(t, "the queue consumed", func() bool { return tn.relay.ackedUpTo(n.id) == tn.relay.queued(n.id) })
}

func TestDeliveredThenReadStatus(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	res := send(t, a, sa.ID, sb.ID, "hello")
	if st := statusOf(t, a, res.ID); st != store.SignedSent && st != store.SignedDelivered {
		t.Fatalf("status after the post %q", st)
	}
	if row, _, _ := a.d.store.SignedByID(res.ID); row.FirstPostAt.IsZero() {
		t.Fatal("the post attempt was not recorded")
	}
	eventually(t, "delivered", func() bool { return statusOf(t, a, res.ID) == store.SignedDelivered })
	readAll(t, b, sb.ID)
	eventually(t, "read", func() bool { return statusOf(t, a, res.ID) == store.SignedRead })
	out, err := a.d.sent(bg, SentReq{Session: sa.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Messages) != 1 || out.Messages[0].Status != string(store.SignedRead) || out.Messages[0].ToSession != sb.ID ||
		out.Messages[0].DeliveredAt.IsZero() || out.Messages[0].ReadAt.IsZero() {
		t.Fatalf("sent %+v", out)
	}
}

func TestAcksCoalesced(t *testing.T) {
	tn := newNetWith(t, func(c *config) { c.ackEvery = time.Hour }, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	var ids []string
	for i := range 5 {
		ids = append(ids, send(t, a, sa.ID, sb.ID, fmt.Sprint("message ", i)).ID)
	}
	eventually(t, "five messages at b", func() bool { return b.unread(sb.ID) == 5 })
	b.d.flushAcks(bg)
	eventually(t, "all delivered", func() bool {
		for _, id := range ids {
			if statusOf(t, a, id) != store.SignedDelivered {
				return false
			}
		}
		return true
	})
	if n := len(entries(t, b, a, store.DirSigned, store.FormAck)); n != 1 {
		t.Fatalf("%d acknowledgement envelopes, want 1", n)
	}
}

func TestNoAckLoop(t *testing.T) {
	start := time.Now()
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	sealControl(t, a, b, envelope.Message{})
	announcement := entries(t, a, b, store.DirSigned, store.FormAnnouncement)
	if len(announcement) != 1 {
		t.Fatalf("announcements %+v", announcement)
	}
	res := send(t, b, sb.ID, sa.ID, "hello")
	eventually(t, "the announcement acknowledged", func() bool { return statusOf(t, a, announcement[0].ID) == store.SignedDelivered })
	eventually(t, "the message acknowledged", func() bool { return statusOf(t, b, res.ID) == store.SignedDelivered })
	time.Sleep(time.Until(start.Add(10 * time.Second)))
	ackA, ackB := entries(t, a, b, store.DirSigned, store.FormAck), entries(t, b, a, store.DirSigned, store.FormAck)
	if len(ackA)+len(ackB) != 2 {
		t.Fatalf("%d and %d acknowledgement envelopes, want 1 each", len(ackA), len(ackB))
	}
	if ca, cb := tn.relay.controlCount(a.id), tn.relay.controlCount(b.id); ca != 2 || cb != 1 {
		t.Fatalf("control envelopes posted: %d by a, %d by b", ca, cb)
	}
}

func TestControlLaneDoesNotBlockText(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	var limited atomic.Int32
	tn.relay.setControlHook(func(from devicekey.ID, _ envelope.Envelope) *sendAnswer {
		if from != a.id {
			return nil
		}
		limited.Add(1)
		return &sendAnswer{code: api.CodeRateLimited, retryAfter: 3600}
	})
	send(t, b, sb.ID, sa.ID, "to a")
	eventually(t, "a's acknowledgement limited", func() bool { return limited.Load() > 0 })
	if !controlPending(t, a, b.id) {
		t.Fatal("the limited control envelope left the outbox")
	}
	if res := send(t, a, sa.ID, sb.ID, "inline"); res.Status != SendSent {
		t.Fatalf("result %+v", res)
	}
	send(t, a, sa.ID, sb.ID, "next")
	eventually(t, "both messages at b", func() bool { return b.unread(sb.ID) == 2 })
	if !controlPending(t, a, b.id) {
		t.Fatal("the control envelope left the outbox")
	}
}

func TestAckVerifiedLikeEnvelope(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	b.stop()
	res := send(t, a, sa.ID, sb.ID, "hello")
	ack := ackOf(t, a, res.ID, envelope.AckDelivered)
	// Seq 1 under another hash: a fork claim no proof backs.
	tn.relay.inject(a.id, b.sealMsg(a, envelope.ControlSession, envelope.ControlSession, 1, envelope.Message{Acks: []envelope.Ack{ack}},
		1, chain.Hash{9}, time.Now()))
	eventually(t, "a claim stop", func() bool { return a.d.chain.Stops().Claims[b.id] != "" })
	time.Sleep(300 * time.Millisecond)
	if st := statusOf(t, a, res.ID); st != store.SignedSent {
		t.Fatalf("status %q", st)
	}
	if es := entries(t, a, b, store.DirAccepted, store.FormAck); len(es) != 0 {
		t.Fatalf("accepted %+v", es)
	}
}

func TestAckFromThirdDeviceConflicts(t *testing.T) {
	tn := newNet(t, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	sa, sb := a.register("/w"), b.register("/w")
	b.stop()
	res := send(t, a, sa.ID, sb.ID, "for b")
	sealControl(t, c, a, envelope.Message{Acks: []envelope.Ack{ackOf(t, a, res.ID, envelope.AckRead)}})
	eventually(t, "ack_conflict", func() bool { return len(a.warnings(warnAckConflict)) == 1 })
	if w := a.warnings(warnAckConflict)[0]; w.Subject != c.id.String() || !strings.Contains(w.Detail, res.ID) {
		t.Fatalf("warning %+v", w)
	}
	if st := statusOf(t, a, res.ID); st != store.SignedSent {
		t.Fatalf("status %q", st)
	}
}

func TestFutureDatedAckConflicts(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	ack := unknownAck(a, time.Now().Add(time.Hour))
	sealControl(t, b, a, envelope.Message{Acks: []envelope.Ack{ack}})
	eventually(t, "ack_conflict", func() bool { return len(a.warnings(warnAckConflict)) == 1 })
	if w := a.warnings(warnAckConflict)[0]; w.Subject != b.id.String() || !strings.Contains(w.Detail, ack.ID) {
		t.Fatalf("warning %+v", w)
	}
}

// TestRefusedAckEnvelopeKept follows the acknowledgements of acker, which
// the relay refuses, to waiter, the device that waits for them. While the
// relay keeps refusing, waiter raises ack_missing once acker sends it text
// after an owed announcement, and silent_peer otherwise.
func TestRefusedAckEnvelopeKept(t *testing.T) {
	t.Run("acker sends text", func(t *testing.T) { testRefusedAckEnvelopeKept(t, true) })
	t.Run("acker sends no text", func(t *testing.T) { testRefusedAckEnvelopeKept(t, false) })
}

func testRefusedAckEnvelopeKept(t *testing.T, text bool) {
	clk := &testClock{}
	tn := detectNet(t, clk, time.Hour, "acker", "waiter")
	acker, waiter := tn.nodes[0], tn.nodes[1]
	sk, sw := acker.register("/w"), waiter.register("/w")

	const refuse, drop, accept = 0, 1, 2
	var mode, refusals atomic.Int32
	var mu sync.Mutex
	ids := map[uint64]map[string]bool{} // the acker's control IDs by counter
	tn.relay.setControlHook(func(from devicekey.ID, e envelope.Envelope) *sendAnswer {
		if from != acker.id {
			return nil
		}
		h := headerOf(t, e)
		mu.Lock()
		if ids[h.Counter] == nil {
			ids[h.Counter] = map[string]bool{}
		}
		ids[h.Counter][h.ID] = true
		mu.Unlock()
		if h.Counter != 1 {
			return nil
		}
		switch mode.Load() {
		case refuse:
			refusals.Add(1)
			return &sendAnswer{code: api.CodeBadRequest}
		case drop:
			mode.Store(accept)
			return &sendAnswer{drop: true}
		}
		return nil
	})

	sealControl(t, waiter, acker, envelope.Message{})
	send(t, waiter, sw.ID, sk.ID, "first")
	eventually(t, "a refusal", func() bool { return refusals.Load() > 0 })
	eventually(t, "the announcement and the message at the acker", func() bool {
		return acker.unread(sk.ID) == 1 && len(entries(t, acker, waiter, store.DirAccepted, store.FormAnnouncement)) == 1
	})
	time.Sleep(200 * time.Millisecond)
	if n := len(entries(t, acker, waiter, store.DirSigned, store.FormAck)); n != 1 || !controlPending(t, acker, waiter.id) {
		t.Fatalf("%d acknowledgement envelopes, pending %v", n, controlPending(t, acker, waiter.id))
	}
	if ws := acker.warnings(warnControlRefused); len(ws) != 0 {
		t.Fatalf("warned early: %+v", ws)
	}

	// An hour on, the envelope is still refused, and text the acker sends
	// makes the waiter's envelopes owe acknowledgements.
	clk.add(time.Hour + time.Minute)
	eventually(t, "control_refused", func() bool { return len(acker.warnings(warnControlRefused)) == 1 })
	if w := acker.warnings(warnControlRefused)[0]; w.Subject != waiter.id.String() || !relayDriven[warnControlRefused] {
		t.Fatalf("warning %+v", w)
	}
	if !text {
		// The acker's next own link, announced behind the refused
		// envelope, starts the waiter's silent-peer clock.
		if err := acker.d.rotate(bg); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the waiter's clock for the acker", func() bool { return peerOf(t, waiter, acker.id).HasPending })
		tick(waiter, clk, 25*time.Hour)
		if ws := waiter.warnings(warnSilentPeer); len(ws) != 1 || ws[0].Subject != acker.id.String() {
			t.Fatalf("silent_peer %+v", ws)
		}
		if ws := waiter.warnings(warnAckMissing); len(ws) != 0 {
			t.Fatalf("ack_missing without text from the acker: %+v", ws)
		}
		return
	}
	if res := send(t, acker, sk.ID, sw.ID, "reply"); res.Status != SendSent {
		t.Fatalf("result %+v", res)
	}
	eventually(t, "the reply at the waiter", func() bool { return waiter.unread(sw.ID) == 1 })
	if n, err := waiter.d.store.OwedAcks(acker.id); err != nil || n != 2 {
		t.Fatalf("owed acknowledgements %d %v, want the announcement and the first message", n, err)
	}
	tick(waiter, clk, 25*time.Hour)
	if ws := waiter.warnings(warnAckMissing); len(ws) != 1 || ws[0].Subject != acker.id.String() {
		t.Fatalf("ack_missing %+v", ws)
	}
	if ws := waiter.warnings(warnSilentPeer); len(ws) != 0 {
		t.Fatalf("silent_peer although the acker's text arrives: %+v", ws)
	}

	// The relay accepts the envelope and drops it: the next one shows the
	// waiter a gap in the acker's control lane.
	mode.Store(drop)
	settled(t, acker, waiter.id, &refusals)
	clk.add(2 * time.Minute)
	send(t, waiter, sw.ID, sk.ID, "second")
	eventually(t, "the gap", func() bool {
		ws := waiter.warnings(warnControlGap)
		return len(ws) == 1 && strings.Contains(ws[0].Detail, "possibly suppressed acknowledgements")
	})
	if ws := acker.warnings(warnControlRefused); len(ws) != 0 {
		t.Fatalf("control_refused not cleared: %+v", ws)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ids[1]) != 1 || len(ids[2]) != 1 {
		t.Fatalf("control IDs by counter %v", ids)
	}
}

func TestControlDroppedWhenRecipientRevoked(t *testing.T) {
	for _, tc := range []struct {
		name   string
		revoke bool
		wait   time.Duration
	}{
		{"revoked", true, 2 * time.Minute},
		{"seven days old", false, controlMaxAge + 2*time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := &testClock{}
			tn := newNetWith(t, withClock(clk), "alpha", "beta", "gamma")
			tn.relay.setClock(clk.now)
			a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
			sa, sb := a.register("/w"), b.register("/w")
			var refusals atomic.Int32
			tn.relay.setControlHook(func(from devicekey.ID, _ envelope.Envelope) *sendAnswer {
				if from != a.id {
					return nil
				}
				refusals.Add(1)
				return &sendAnswer{code: api.CodeBadRequest}
			})
			send(t, b, sb.ID, sa.ID, "to a")
			eventually(t, "a refusal", func() bool { return refusals.Load() > 0 })
			time.Sleep(100 * time.Millisecond)
			if !controlPending(t, a, b.id) {
				t.Fatal("a refusal dropped the control envelope")
			}
			if tc.revoke {
				l, err := chain.Append(tn.relay.chainState(), c.signer, chain.Body{Type: chain.TypeRevoke, Target: &b.id}, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				tn.relay.appendLink(l, true)
				eventually(t, "a to see the revoke", func() bool { _, ok := a.d.chain.State().Device(b.id); return !ok })
			}
			settled(t, a, b.id, &refusals)
			clk.add(tc.wait)
			eventually(t, "the envelope dropped", func() bool { return !controlPending(t, a, b.id) })
			if n := nextCounter(t, a, b.id, store.LaneControl); n != 2 {
				t.Fatalf("next control counter %d, want the dropped one kept", n)
			}
		})
	}
}

func TestAckConflictAlarmNoStop(t *testing.T) {
	tn := newNet(t, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	first := unknownAck(a, time.Now())
	sealControl(t, b, a, envelope.Message{Acks: []envelope.Ack{first}})
	eventually(t, "ack_conflict", func() bool { return len(a.warnings(warnAckConflict)) == 1 })
	w := a.warnings(warnAckConflict)[0]
	if w.Subject != b.id.String() || !strings.Contains(w.Detail, first.ID) || !strings.Contains(w.Detail, "falar devices activity compare "+b.id.String()) ||
		!strings.Contains(w.Detail, copyNote) {
		t.Fatalf("warning %+v", w)
	}
	if a.d.chain.Stops().Any() || relayDriven[warnAckConflict] {
		t.Fatal("ack_conflict stopped the device or is relay-driven")
	}
	for range 50 {
		sealControl(t, b, a, envelope.Message{Acks: []envelope.Ack{unknownAck(a, time.Now())}})
	}
	eventually(t, "51 occurrences", func() bool {
		ws := a.warnings(warnAckConflict)
		return len(ws) == 1 && ws[0].Count == 51
	})

	l, err := chain.Append(tn.relay.chainState(), c.signer, chain.Body{Type: chain.TypeRevoke, Target: &b.id}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(l, true)
	eventually(t, "the warning cleared", func() bool { return len(a.warnings(warnAckConflict)) == 0 })
}

func TestSubstitutedEnvelopeAlarms(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	var once atomic.Bool
	tn.relay.setSendHook(func(from devicekey.ID, e envelope.Envelope) *sendAnswer {
		if from != a.id || !once.CompareAndSwap(false, true) {
			return nil
		}
		h := headerOf(t, e)
		sub, err := envelope.Seal(a.signer, b.id, b.enc.Public(), envelope.Header{ID: h.ID, Account: h.Account, FromSession: h.FromSession,
			ToSession: h.ToSession, Counter: h.Counter, ChainSeq: h.ChainSeq, ChainHead: h.ChainHead, SentAt: h.SentAt},
			envelope.Message{Text: "substituted"})
		if err != nil {
			t.Error(err)
			return nil
		}
		return &sendAnswer{substitute: &sub}
	})
	res := send(t, a, sa.ID, sb.ID, "original")
	eventually(t, "ack_conflict", func() bool { return len(a.warnings(warnAckConflict)) == 1 })
	if w := a.warnings(warnAckConflict)[0]; w.Subject != b.id.String() || !strings.Contains(w.Detail, res.ID) {
		t.Fatalf("warning %+v", w)
	}
	if st := statusOf(t, a, res.ID); st != store.SignedSent {
		t.Fatalf("status %q", st)
	}
	if got := texts(readAll(t, b, sb.ID)); !slices.Equal(got, []string{"substituted"}) {
		t.Fatalf("texts %q", got)
	}
}

func TestControlGapWording(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	seq, head := tn.head()
	tn.relay.inject(a.id, b.sealMsg(a, envelope.ControlSession, envelope.ControlSession, 3, envelope.Message{}, seq, head, time.Now()))
	eventually(t, "the gap warning", func() bool { return len(a.warnings(warnControlGap)) == 1 })
	w := a.warnings(warnControlGap)[0]
	if w.Subject != b.id.String() || !strings.Contains(w.Detail, "possibly suppressed acknowledgements, or acknowledgements that expired while this device was offline") ||
		!strings.Contains(w.Detail, "falar devices activity compare "+b.id.String()) || !strings.Contains(w.Detail, copyNote) {
		t.Fatalf("warning %+v", w)
	}
	tn.relay.inject(a.id, b.seal(a, randomHex(16), sa.ID, 3, "text lane", seq, head))
	eventually(t, "the text gap", func() bool {
		ws := a.warnings(warnCounterGap)
		return len(ws) == 1 && ws[0].Detail == fmt.Sprintf("2 messages from device %s may be missing", b.id)
	})
	if ws := a.warnings(warnControlGap); len(ws) != 1 || ws[0].Detail != w.Detail {
		t.Fatalf("the text gap replaced the control gap: %+v", ws)
	}
}

func TestAcksCoalesceWhileLimited(t *testing.T) {
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	tn.relay.setClock(clk.now)
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	var limited atomic.Bool
	var answers atomic.Int32
	limited.Store(true)
	tn.relay.setControlHook(func(from devicekey.ID, _ envelope.Envelope) *sendAnswer {
		if from == a.id && limited.Load() {
			answers.Add(1)
			return &sendAnswer{code: api.CodeRateLimited, retryAfter: 1}
		}
		return nil
	})
	var ids []string
	for i := range 10 {
		ids = append(ids, send(t, b, sb.ID, sa.ID, fmt.Sprint("message ", i)).ID)
	}
	eventually(t, "ten messages at a", func() bool { return a.unread(sa.ID) == 10 })
	eventually(t, "the limited head", func() bool { return controlPending(t, a, b.id) })
	for range 10 {
		if res, err := a.d.read(bg, ReadReq{Session: sa.ID, Limit: 1}); err != nil || len(res.Messages) != 1 {
			t.Fatalf("read %+v %v", res, err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if n := len(entries(t, a, b, store.DirSigned, store.FormAck)); n != 1 {
		t.Fatalf("%d acknowledgement envelopes while limited, want 1", n)
	}

	limited.Store(false)
	settled(t, a, b.id, &answers)
	clk.add(controlRetryMin + time.Second)
	eventually(t, "all read", func() bool {
		for _, id := range ids {
			if statusOf(t, b, id) != store.SignedRead {
				return false
			}
		}
		return true
	})
	time.Sleep(300 * time.Millisecond)
	if n := len(entries(t, a, b, store.DirSigned, store.FormAck)); n != 2 {
		t.Fatalf("%d acknowledgement envelopes, want 2", n)
	}
}

func TestLateReadAckIgnored(t *testing.T) {
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	tn.relay.setClock(clk.now)
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	res := send(t, a, sa.ID, sb.ID, "read late")
	eventually(t, "delivered", func() bool { return statusOf(t, a, res.ID) == store.SignedDelivered })
	clk.add(22 * day)
	readAll(t, b, sb.ID)
	eventually(t, "read", func() bool { return statusOf(t, a, res.ID) == store.SignedRead })
	if ws := a.warnings(warnAckConflict); len(ws) != 0 {
		t.Fatalf("warnings %+v", ws)
	}
}

// ignoredThenConflict has the second node acknowledge to the first two IDs
// it never signed: one sent at ignored, which must change nothing, then one
// sent at conflicts, which must raise ack_conflict.
func ignoredThenConflict(t *testing.T, tn *testNet, ignored, conflicts time.Time) {
	t.Helper()
	a, b := tn.nodes[0], tn.nodes[1]
	sealControl(t, b, a, envelope.Message{Acks: []envelope.Ack{unknownAck(a, ignored)}})
	eventually(t, "the acknowledgement accepted", func() bool { return len(entries(t, a, b, store.DirAccepted, store.FormAck)) == 1 })
	if ws := a.warnings(warnAckConflict); len(ws) != 0 {
		t.Fatalf("warnings %+v", ws)
	}
	sealControl(t, b, a, envelope.Message{Acks: []envelope.Ack{unknownAck(a, conflicts)}})
	eventually(t, "ack_conflict", func() bool { return len(a.warnings(warnAckConflict)) == 1 })
}

func TestAckAfterRecordPurgedIgnored(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	if err := tn.nodes[0].d.store.SetMeta(store.MetaSentSince, fmt.Sprint(time.Now().Add(-60*day).Unix())); err != nil {
		t.Fatal(err)
	}
	ignoredThenConflict(t, tn, time.Now().Add(-ackWindow-time.Hour), time.Now().Add(-ackWindow+time.Hour))
}

func TestAckBeforeRecordIgnored(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	since := time.Now().Add(-time.Hour)
	if err := tn.nodes[0].d.store.SetMeta(store.MetaSentSince, fmt.Sprint(since.Unix())); err != nil {
		t.Fatal(err)
	}
	ignoredThenConflict(t, tn, since.Add(-time.Minute), since.Add(time.Minute))
}

func TestHeldSealedLaterKeepsRecord(t *testing.T) {
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	tn.relay.setClock(clk.now)
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	if err := b.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	a.seesKey(b.id, currentHash(t, b.storedKeys()))
	tn.relay.setKeyHooks(nil, notFoundKey)
	res := send(t, a, sa.ID, sb.ID, "held")
	if res.Status != SendHeld {
		t.Fatalf("result %+v", res)
	}
	heldAt := clk.now().UTC().Truncate(time.Second)

	var mu sync.Mutex
	var posted *envelope.Envelope
	tn.relay.setSendHook(func(_ devicekey.ID, e envelope.Envelope) *sendAnswer {
		if headerOf(t, e).ID == res.ID {
			mu.Lock()
			posted = &e
			mu.Unlock()
		}
		return nil
	})
	clk.add(2 * time.Minute)
	tn.relay.setKeyHooks(nil, nil)
	a.d.flushHeld(bg)
	eventually(t, "the sealed message posted", func() bool { mu.Lock(); defer mu.Unlock(); return posted != nil })
	mu.Lock()
	e := *posted
	mu.Unlock()
	row, ok, err := a.d.store.SignedByID(res.ID)
	if err != nil || !ok || row.SentAt != headerOf(t, e).SentAt || row.SentAt.Before(heldAt.Add(2*time.Minute)) ||
		row.SigHash != envelope.SigHashOf(e) || row.Lane != store.LaneText || row.Form != store.FormText {
		t.Fatalf("record %+v %v %v, sealed at %v", row, ok, err, headerOf(t, e).SentAt)
	}
	eventually(t, "delivered", func() bool { return statusOf(t, a, res.ID) == store.SignedDelivered })
}

func TestAckForOwnAckEnvelopeNoAlarm(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	res := send(t, b, sb.ID, sa.ID, "to a")
	eventually(t, "delivered", func() bool { return statusOf(t, b, res.ID) == store.SignedDelivered })
	own := entries(t, a, b, store.DirSigned, store.FormAck)
	if len(own) != 1 {
		t.Fatalf("a's acknowledgement envelopes %+v", own)
	}
	eventually(t, "a's acknowledgement posted", func() bool { return statusOf(t, a, own[0].ID) == store.SignedSent })
	sealControl(t, b, a, envelope.Message{Acks: []envelope.Ack{ackOf(t, a, own[0].ID, envelope.AckDelivered)}})
	eventually(t, "b's acknowledgement accepted", func() bool { return len(entries(t, a, b, store.DirAccepted, store.FormAck)) == 1 })
	if ws := a.warnings(warnAckConflict); len(ws) != 0 {
		t.Fatalf("warnings %+v", ws)
	}
	if st := statusOf(t, a, own[0].ID); st != store.SignedSent {
		t.Fatalf("status %q", st)
	}
}

func TestReplayedAckNoChange(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	var mu sync.Mutex
	var captured []envelope.Envelope
	tn.relay.setControlHook(func(from devicekey.ID, e envelope.Envelope) *sendAnswer {
		if from == b.id {
			mu.Lock()
			captured = append(captured, e)
			mu.Unlock()
		}
		return nil
	})
	sealControl(t, b, a, envelope.Message{Acks: []envelope.Ack{unknownAck(a, time.Now())}})
	eventually(t, "ack_conflict", func() bool { return len(a.warnings(warnAckConflict)) == 1 })
	consumed(t, tn, a)
	mu.Lock()
	replay := captured[0]
	mu.Unlock()
	tn.relay.inject(a.id, replay)
	consumed(t, tn, a)
	if ws := a.warnings(warnAckConflict); len(ws) != 1 || ws[0].Count != 1 {
		t.Fatalf("warnings %+v", ws)
	}
	if n := len(entries(t, a, b, store.DirAccepted, store.FormAck)); n != 1 {
		t.Fatalf("%d accepted", n)
	}
}

func TestNoAcksInStop(t *testing.T) {
	tn := newNet(t, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	sa, sb := a.register("/w"), b.register("/w")
	res := send(t, b, sb.ID, sa.ID, "to a")
	eventually(t, "delivered", func() bool { return statusOf(t, b, res.ID) == store.SignedDelivered })

	// gamma claims a link the relay does not serve yet. Once it does, gamma
	// alone sees a link with its key it never signed.
	seq, _ := tn.head()
	ahead, err := chain.Append(tn.relay.chainState(), c.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: newEnc(t), Name: "delta", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.inject(a.id, c.seal(a, randomHex(16), sa.ID, 1, "claims ahead", seq+1, ahead.Hash()))
	eventually(t, "a claim stop", func() bool { return a.d.chain.Stops().Claims[c.id] != "" })
	// A read hands nothing out in a stop: the message was read just before.
	rows, err := a.d.store.ReadableUnreadRows(sa.ID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("unread rows %v %v", rows, err)
	}
	if err := a.d.store.TakeRead(rows, a.d.nowSecond()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if n := len(entries(t, a, b, store.DirSigned, store.FormAck)); n != 1 {
		t.Fatalf("%d acknowledgement envelopes during the stop", n)
	}
	if targets, err := a.d.store.AckTargets(); err != nil || !slices.Equal(targets, []devicekey.ID{b.id}) {
		t.Fatalf("queued for %v %v", targets, err)
	}

	tn.relay.appendLink(ahead, true)
	eventually(t, "read after the stop", func() bool { return statusOf(t, b, res.ID) == store.SignedRead })
}

// craftEnvelope builds an envelope from n to node to with any header
// sessions and plaintext, signed and sealed as Seal would, without its form
// check.
func craftEnvelope(t *testing.T, n, to *node, fromSession, toSession string, counter uint64, plain []byte) envelope.Envelope {
	t.Helper()
	seq, head := n.net.head()
	h := envelope.Header{V: envelope.Version, ID: randomHex(16), Account: n.net.account, FromSession: fromSession, ToSession: toSession,
		FromDevice: n.id, ToDevice: to.id, ToKey: to.enc.Public().KeyID(), Counter: counter, ChainSeq: seq, ChainHead: envelope.Hash(head),
		SentAt: time.Now().UTC().Truncate(time.Second)}
	header, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := to.enc.Public().HPKE()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), append([]byte("falar-envelope-v1\x00"), header...), plain)
	if err != nil {
		t.Fatal(err)
	}
	msg := binary.BigEndian.AppendUint32(nil, uint32(len(header)))
	msg = append(append(msg, header...), sealed...)
	return envelope.Envelope{Header: header, Sealed: sealed, Sig: n.signer.Sign("falar-envelope-sig-v1", msg)}
}

func TestControlFormEnforced(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	acks, err := json.Marshal(envelope.Message{Acks: []envelope.Ack{unknownAck(a, time.Now())}})
	if err != nil {
		t.Fatal(err)
	}
	ctl := envelope.ControlSession
	mixed := craftEnvelope(t, b, a, ctl, sa.ID, 4, []byte(`{"text":"hi"}`))
	for i, e := range []envelope.Envelope{
		craftEnvelope(t, b, a, ctl, ctl, 1, []byte(`{"text":"hi"}`)),
		craftEnvelope(t, b, a, randomHex(16), sa.ID, 2, acks),
		craftEnvelope(t, b, a, randomHex(16), sa.ID, 3, []byte(`{}`)),
		mixed,
	} {
		tn.relay.inject(a.id, e)
		eventually(t, fmt.Sprint("envelope ", i, " dropped"), func() bool { return tn.relay.ackedUpTo(a.id) == uint64(i+1) })
	}
	ws := a.warnings(warnBadControl)
	if len(ws) != 1 || ws[0].Subject != b.id.String() || ws[0].Count != 4 || relayDriven[warnBadControl] {
		t.Fatalf("warnings %+v", ws)
	}
	if a.unread(sa.ID) != 0 || len(a.warnings(warnOpenFailed)) != 0 || len(a.warnings(warnAckConflict)) != 0 {
		t.Fatal("a malformed envelope was taken")
	}
	if targets, err := a.d.store.AckTargets(); err != nil || len(targets) != 0 {
		t.Fatalf("acknowledgements queued for %v %v", targets, err)
	}
	if _, _, err := envelope.Open(mixed, time.Now(), a.id, tn.account, a.d.chain.State().MessageSender, a.d.lookupKey); !errors.Is(err, envelope.ErrBadForm) {
		t.Fatalf("Open: %v", err)
	}
}

func TestExpiredStatus(t *testing.T) {
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	tn.relay.setClock(clk.now)
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	b.stop()
	res := send(t, a, sa.ID, sb.ID, "while b is away")
	clk.add(store.SignedExpiry + time.Minute)
	out, err := a.d.sent(bg, SentReq{Session: sa.ID, ID: res.ID})
	if err != nil || len(out.Messages) != 1 || out.Messages[0].Status != string(store.SignedExpired) {
		t.Fatalf("sent %+v %v", out, err)
	}
	// A later acknowledgement still counts.
	b.start()
	eventually(t, "delivered", func() bool { return statusOf(t, a, res.ID) == store.SignedDelivered })
}

func TestFalarSentOwnSessionOnly(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	s1, s2, sb := a.register("/one"), a.register("/two"), b.register("/w")
	one := send(t, a, s1.ID, sb.ID, "from one")
	two := send(t, a, s2.ID, sb.ID, "from two")
	send(t, b, sb.ID, s1.ID, "to one")
	eventually(t, "a's acknowledgement", func() bool { return len(entries(t, a, b, store.DirSigned, store.FormAck)) == 1 })
	ackID := entries(t, a, b, store.DirSigned, store.FormAck)[0].ID

	sock, _ := serveNode(t, a, nil)
	var out SentRes
	if code, msg := call(t, sock, http.MethodPost, "/sent", SentReq{Session: s1.ID}, &out); code != http.StatusOK {
		t.Fatalf("sent: %d %s", code, msg)
	}
	if len(out.Messages) != 1 || out.Messages[0].ID != one.ID || out.Messages[0].ToSession != sb.ID || out.Messages[0].ToDevice != b.id {
		t.Fatalf("sent %+v", out)
	}
	for _, id := range []string{two.ID, ackID} {
		if code, _ := call(t, sock, http.MethodPost, "/sent", SentReq{Session: s1.ID, ID: id}, nil); code != http.StatusNotFound {
			t.Fatalf("message %s listed for another session: %d", id, code)
		}
	}
	if code, _ := call(t, sock, http.MethodPost, "/sent", SentReq{Session: s1.ID, ID: one.ID}, &out); code != http.StatusOK || len(out.Messages) != 1 {
		t.Fatalf("by ID: %d %+v", code, out)
	}
}

// TestSealControlOutsideChainLock seals in a transaction while another
// goroutine holds the chain manager's lock and waits for the store, as a
// chain commit does.
func TestSealControlOutsideChainLock(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	st := a.d.chain.State()
	done := make(chan error, 1)
	go func() {
		done <- a.d.store.Update(func(tx *store.Tx) error {
			held := make(chan struct{})
			go func() {
				a.d.chain.mu.Lock()
				defer a.d.chain.mu.Unlock()
				close(held)
				_ = a.d.store.SetMeta("probe", "1")
			}()
			<-held
			return a.d.sealControl(tx, st, b.id, envelope.Message{})
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sealing in a transaction waits for the chain manager's lock")
	}
}

// h2Net is a net whose first node reaches the relay over HTTP/2 with a
// receive window of one byte per stream, so a request body is written only
// as far as the relay reads it. While a hold is set, that node's envelope
// posts go to the hold instead of the relay. While the returned lock is
// held, the relay writes nothing else to that node.
func h2Net(t *testing.T, names ...string) (*testNet, *atomic.Pointer[http.HandlerFunc], *sync.RWMutex) {
	t.Helper()
	var srv atomic.Pointer[httptest.Server]
	tn := newNetWith(t, func(c *config) {
		if s := srv.Load(); s != nil {
			rc, err := relay.New(s.URL, c.creds.DeviceToken, s.Client())
			if err != nil {
				t.Fatal(err)
			}
			c.relay = rc
		}
	}, names...)
	var hold atomic.Pointer[http.HandlerFunc]
	var quiet sync.RWMutex
	inner := tn.relay.srv.Config.Handler
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := hold.Load(); h != nil && r.Method == http.MethodPost && r.URL.Path == api.PathMessages {
			(*h)(w, r)
			return
		}
		inner.ServeHTTP(gatedWriter{w, &quiet}, r)
	}))
	s.EnableHTTP2 = true
	s.Config.HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerStream: 1}
	s.StartTLS()
	t.Cleanup(s.Close)
	srv.Store(s)
	tn.nodes[0].restart()
	return tn, &hold, &quiet
}

// gatedWriter writes and flushes only while its lock can be read-locked.
type gatedWriter struct {
	http.ResponseWriter
	gate *sync.RWMutex
}

func (g gatedWriter) Write(b []byte) (int, error) {
	g.gate.RLock()
	defer g.gate.RUnlock()
	return g.ResponseWriter.Write(b)
}

func (g gatedWriter) WriteHeader(code int) {
	g.gate.RLock()
	defer g.gate.RUnlock()
	g.ResponseWriter.WriteHeader(code)
}

func (g gatedWriter) Flush() {
	g.gate.RLock()
	defer g.gate.RUnlock()
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// heartbeat has the relay send a heartbeat frame on dev's stream.
func (f *fakeRelay) heartbeat(dev devicekey.ID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events[dev] = append(f.events[dev], api.Event{Type: api.EventHeartbeat})
	f.bump()
}

func TestFirstPostAtOverHTTP2(t *testing.T) {
	for _, tc := range []struct {
		name   string
		silent bool
		hold   func(tn *testNet, a *node) http.HandlerFunc
	}{
		{"answered before the request is read", false, func(*testNet, *node) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 {
					t.Errorf("protocol %s", r.Proto)
				}
				writeRelayError(w, api.CodeUnavailable, 60)
			}
		}},
		{"window never opened while the stream goes on", false, func(tn *testNet, a *node) http.HandlerFunc {
			return func(http.ResponseWriter, *http.Request) {
				before := a.d.relay.LastAnswer()
				tn.relay.heartbeat(a.id)
				for end := time.Now().Add(5 * time.Second); a.d.relay.LastAnswer().Equal(before) && time.Now().Before(end); {
					time.Sleep(5 * time.Millisecond)
				}
				panic(http.ErrAbortHandler)
			}
		}},
		{"relay silent for the whole attempt", true, func(*testNet, *node) http.HandlerFunc {
			// The window stays shut and the relay sends this device
			// nothing else until the attempt has ended.
			return func(_ http.ResponseWriter, r *http.Request) {
				<-r.Context().Done()
				panic(http.ErrAbortHandler)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tn, hold, quiet := h2Net(t, "alpha", "beta")
			a, b := tn.nodes[0], tn.nodes[1]
			sa, sb := a.register("/w"), b.register("/w")
			eventually(t, "alpha's stream", func() bool { return a.d.status().Connected })
			fn := tc.hold(tn, a)
			hold.Store(&fn)
			// The gate holds back what the relay writes after it closes, not a
			// stream frame written before that reaches the daemon during the
			// attempt; such an attempt proves nothing and runs again.
			for try := 1; ; try++ {
				seq, head := tn.head()
				e := a.seal(b, sa.ID, sb.ID, 1, "held back", seq, head)
				h := headerOf(t, e)
				if err := a.d.store.Update(func(tx *store.Tx) error {
					return tx.RecordSigned(store.SignedRow{ID: h.ID, Lane: store.LaneText, Form: store.FormText, FromSession: sa.ID,
						ToDevice: b.id, ToSession: sb.ID, SentAt: h.SentAt, SigHash: envelope.SigHashOf(e)})
				}); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := bg, context.CancelFunc(func() {})
				if tc.silent {
					quiet.Lock()
					ctx, cancel = context.WithTimeout(bg, 2*time.Second)
				}
				began, answered := a.d.nowSecond(), a.d.relay.LastAnswer()
				err := a.d.post(ctx, h.ID, e)
				cancel()
				if tc.silent {
					stray := !a.d.relay.LastAnswer().Equal(answered)
					quiet.Unlock()
					if stray {
						if try == 5 {
							t.Fatal("the relay answered during the attempt")
						}
						continue
					}
				}
				if err == nil {
					t.Fatal("the post went through")
				}
				row, _, err := a.d.store.SignedByID(h.ID)
				if err != nil || row.FirstPostAt.IsZero() || row.FirstPostAt.Before(began) {
					t.Fatalf("first post %v, attempt at %v: %v", row.FirstPostAt, began, err)
				}
				break
			}
		})
	}
}

func TestAckKeyFetchPaced(t *testing.T) {
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	tn.relay.setClock(clk.now)
	a, b := tn.nodes[0], tn.nodes[1]
	var gets atomic.Int64
	tn.relay.setKeyHooks(nil, func(devicekey.EncHash) (devicekey.EncPublic, *sendAnswer) {
		gets.Add(1)
		return nil, &sendAnswer{code: api.CodeNotFound}
	})
	// Beta's rotation gives it a key alpha must fetch for the
	// acknowledgement of beta's announcement.
	if err := b.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	eventually(t, "key_unavailable", func() bool {
		ws := a.warnings(warnKeyUnavailable)
		return len(ws) == 1 && ws[0].Subject == b.id.String() && strings.Contains(ws[0].Detail, "acknowledgements and announcements")
	})
	clk.pin()
	gets.Store(0)
	for range 61 {
		a.d.flushAcks(bg)
		clk.add(2 * time.Second)
	}
	if n := gets.Load(); n > 3 {
		t.Fatalf("%d key fetches in 2 minutes", n)
	}
	if n, err := a.d.store.AckTargets(); err != nil || !slices.Contains(n, b.id) {
		t.Fatalf("the acknowledgement to beta is gone: %v %v", n, err)
	}
}
