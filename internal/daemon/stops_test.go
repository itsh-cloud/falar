package daemon

import (
	"math"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

func TestClaimStopSurvivesRestart(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	seq, head := tn.head()
	ahead, err := chain.Append(tn.relay.chainState(), b.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: newEnc(t), Name: "delta", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.inject(a.id, b.seal(a, randomHex(16), sa.ID, 1, "claims ahead", seq+1, ahead.Hash()))
	eventually(t, "a claim stop", func() bool { return a.d.chain.Stops().Claims[b.id] != "" })

	a.stop()
	tn.relay.mu.Lock()
	tn.relay.queues[a.id] = nil
	tn.relay.mu.Unlock()
	a.start()
	tn.relay.inject(a.id, b.seal(a, randomHex(16), sa.ID, 2, "after the restart", seq, head))
	time.Sleep(500 * time.Millisecond)
	if a.d.chain.Stops().Claims[b.id] == "" {
		t.Fatal("the claim stop did not survive the restart")
	}
	if a.unread(sa.ID) != 0 {
		t.Fatal("a message was delivered while the claim stop was set")
	}
}

// rogueBehind appends to the relay, without announcing them, a link by b
// and then an add signed with a's key that a never made, and returns b's
// link: a sync for a claim of b's link passes but sets the self stop.
func rogueBehind(t *testing.T, tn *testNet) chain.Link {
	t.Helper()
	a, b := tn.nodes[0], tn.nodes[1]
	ahead, err := chain.Append(tn.relay.chainState(), b.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: newEnc(t), Name: "delta", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(ahead, false)
	rogue, err := chain.Append(tn.relay.chainState(), a.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: newEnc(t), Name: "rogue", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(rogue, false)
	return ahead
}

func TestNoOpenAfterStopSetDuringDelivery(t *testing.T) {
	t.Run("judge sync", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa := a.register("/w")
		seq, _ := tn.head()
		ahead := rogueBehind(t, tn)
		tn.relay.inject(a.id, b.seal(a, randomHex(16), sa.ID, 1, "claims b's link", seq+1, ahead.Hash()))
		eventually(t, "the self stop", func() bool { return a.d.chain.Stops().Self })
		time.Sleep(300 * time.Millisecond)
		if a.unread(sa.ID) != 0 || tn.relay.ackedUpTo(a.id) != 0 {
			t.Fatal("the envelope was opened after the stop was set")
		}
	})
	t.Run("held retry", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa := a.register("/w")
		seq, head := tn.head()
		ahead := rogueBehind(t, tn)
		bad := b.seal(a, randomHex(16), sa.ID, 2, "bad signature", seq, head)
		bad.Sig = slices.Clone(bad.Sig)
		bad.Sig[0] ^= 1
		until := time.Now().Add(time.Hour)
		for _, h := range []store.HeldEnvelope{
			{ID: "first", Sender: b.id, Envelope: b.seal(a, randomHex(16), sa.ID, 1, "claims b's link", seq+1, ahead.Hash()), Until: until},
			{ID: "second", Sender: b.id, Envelope: bad, Until: until},
		} {
			if err := a.d.store.Hold(h); err != nil {
				t.Fatal(err)
			}
		}
		a.d.retryHeld(bg)
		if !a.d.chain.Stops().Self {
			t.Fatal("no self stop")
		}
		held, _ := a.d.store.Held()
		if a.unread(sa.ID) != 0 || len(held) != 2 || len(a.warnings(warnBadSignature)) != 0 {
			t.Fatalf("held envelopes handled after the stop: %d unread, %d held", a.unread(sa.ID), len(held))
		}
	})
}

// testCursorReset stores a cursor above the relay's queue head while the
// relay still queues a copy of a stored envelope and an unacknowledged one,
// both at or below the head. The reset replays the queue from 0: the
// unacknowledged envelope arrives once, the copy not at all, and no ack goes
// past the head.
func testCursorReset(t *testing.T, tr relay.Transport) {
	tn := newNetWith(t, func(c *config) { c.transports = []relay.Transport{tr} }, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	seq, head := tn.head()
	stored := b.seal(a, randomHex(16), sa.ID, 1, "stored before", seq, head)
	tn.relay.inject(a.id, stored)
	eventually(t, "the first delivery", func() bool { return a.unread(sa.ID) == 1 })
	readAll(t, a, sa.ID)

	var aboveHead atomic.Bool
	tn.relay.mu.Lock()
	tn.relay.readyDelay = 300 * time.Millisecond
	tn.relay.ackHook = func(dev devicekey.ID, upTo uint64) {
		tn.relay.mu.Lock()
		head := tn.relay.heads[dev]
		tn.relay.mu.Unlock()
		if upTo > head {
			aboveHead.Store(true)
		}
	}
	tn.relay.mu.Unlock()
	a.stop()
	tn.relay.inject(a.id, stored)
	tn.relay.inject(a.id, b.seal(a, randomHex(16), sa.ID, 2, "queued at the head", seq, head))
	st, err := store.Open(a.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetMeta(metaCursor, "100"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	a.start()

	eventually(t, "the acknowledgement of the queue", func() bool { return tn.relay.ackedUpTo(a.id) == 3 })
	time.Sleep(200 * time.Millisecond)
	if got := texts(readAll(t, a, sa.ID)); len(got) != 1 || got[0] != "queued at the head" {
		t.Fatalf("delivered %q, want only the unacknowledged envelope, once", got)
	}
	if aboveHead.Load() {
		t.Fatal("an acknowledgement above the queue head was sent")
	}
	if c := a.d.cursor(); c != 3 {
		t.Fatalf("cursor %d, want 3", c)
	}
}

func TestCursorFollowsReadyHead(t *testing.T)     { testCursorReset(t, relay.TransportSSE) }
func TestPollCursorFollowsReadyHead(t *testing.T) { testCursorReset(t, relay.TransportPoll) }

func TestHugeCounterConsumed(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	seq, head := tn.head()
	tn.relay.inject(a.id, b.seal(a, randomHex(16), sa.ID, math.MaxInt64+1, "huge counter", seq, head))
	tn.relay.inject(a.id, b.seal(a, randomHex(16), sa.ID, 1, "after it", seq, head))
	eventually(t, "both envelopes consumed", func() bool { return tn.relay.ackedUpTo(a.id) == 2 })
	if got := texts(readAll(t, a, sa.ID)); len(got) != 1 || got[0] != "after it" {
		t.Fatalf("delivered %q", got)
	}
	if ws := a.warnings(warnBadEnvelope); len(ws) != 1 {
		t.Fatalf("warnings %+v", ws)
	}
}

// A wait answers at once in a stop, set before it or while it waits, since
// nothing is readable until the stop clears.
func TestWaitEndsInStop(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	type result struct {
		res ReadRes
		err error
	}
	wait := func() <-chan result {
		ch := make(chan result, 1)
		go func() {
			res, err := a.d.wait(bg, WaitReq{Session: sa.ID})
			ch <- result{res, err}
		}()
		return ch
	}
	ended := func(when string, ch <-chan result) {
		t.Helper()
		select {
		case r := <-ch:
			if r.err != nil || len(r.res.Messages) != 0 {
				t.Fatalf("%s: %+v", when, r)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("%s: the wait did not end", when)
		}
	}
	early := wait()
	select {
	case r := <-early:
		t.Fatalf("the wait ended without a stop: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
	seq, _ := tn.head()
	a.d.chain.mu.Lock()
	a.d.chain.setClaimLocked(b.id, claim{seq: seq + 1, reason: reasonClaimAhead})
	a.d.chain.mu.Unlock()
	ended("a stop during the wait", early)
	ended("a stop before the wait", wait())
}
