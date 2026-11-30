package daemon

import (
	"bytes"
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/xlink"
)

func currentLinkKey(t *testing.T, n *node, id string) *devicekey.EncKey {
	t.Helper()
	sl, ok := n.d.currentLinkKeys().Get(id)
	if !ok {
		t.Fatal("no link keys")
	}
	k, err := sl.Current()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// sealTo seals a text envelope from from's side of link id to key.
func sealTo(t *testing.T, from *node, id string, key devicekey.EncPublic, kind string, counter uint64, m xlink.Message) xlink.Envelope {
	t.Helper()
	signer, _ := from.d.linkSigner(id)
	lid, _ := xlink.ParseID(id)
	mid, _ := envelope.NewID()
	e, err := xlink.Seal(signer, key, xlink.Header{ID: mid, Link: lid, Kind: kind, Counter: counter, SentAt: from.d.nowSecond()}, m)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestLinkRotation(t *testing.T) {
	clock := &testClock{}
	p := newLinkPair(t, withClock(clock))
	ctx := context.Background()
	id := p.active(true, false)
	old := currentLinkKey(t, p.na, id)
	var checked atomic.Bool
	var rotating atomic.Int64 // the daemon's clock as the rotation begins
	p.xl.setHook(func(step string, dev devicekey.ID) *linkAnswer {
		if step != api.LinkStepAnnounce || dev != p.na.id {
			return nil
		}
		l := storedLink(t, p.na, id)
		cur := currentLinkKey(t, p.na, id)
		known, _ := p.na.d.store.OwnLinkKeyKnown(id, cur.Public().KeyID())
		req, err := decodeRequest(l.Pending)
		if err != nil || req.Step != api.LinkStepAnnounce || !known || req.Announce.Enc.Hash() != cur.Public().Hash() {
			t.Errorf("before the announcement: %+v %v, key recorded %v", l, err, known)
			return nil
		}
		signer, _ := p.na.d.linkSigner(id)
		a, err := xlink.VerifyAnnounce(req.Announce.Announce, signer.PublicKey())
		// The clock runs on: the post may come a second after the key.
		since := time.Unix(0, rotating.Load())
		if err != nil || a.Seq != l.OwnSeq+1 || a.EncHash != cur.Public().Hash() || a.KeySince.Before(since) ||
			a.KeySince.After(p.na.d.nowSecond()) || !a.Files {
			t.Errorf("announcement %+v %v", a, err)
		}
		checked.Store(true)
		return nil
	})
	clock.add(6 * 24 * time.Hour)
	p.na.d.rotationTick(ctx)
	if currentLinkKey(t, p.na, id).Public().KeyID() != old.Public().KeyID() {
		t.Fatal("rotated before 7 days")
	}
	clock.add(24*time.Hour + time.Minute)
	rotating.Store(p.na.d.nowSecond().UnixNano())
	p.na.d.rotationTick(ctx)
	next := currentLinkKey(t, p.na, id)
	if !checked.Load() || next.Public().KeyID() == old.Public().KeyID() {
		t.Fatal("no rotation after 7 days")
	}
	if l := storedLink(t, p.na, id); l.Pending != nil || l.OwnSeq != 1 {
		t.Fatalf("after the announcement: %+v", l)
	}
	eventually(t, "the peer to take the key", func() bool {
		return bytes.Equal(storedLink(t, p.nb, id).PeerEnc, next.Public())
	})
	if _, err := p.send(p.nb, p.sb, id, "to the new key"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the message", func() bool { return p.na.unread(p.sa.ID) == 1 })
	p.a.relay.queueLink(p.na.id, id, sealTo(t, p.nb, id, old.Public(), xlink.KindText, 2, xlink.Message{Text: "to the old key"}))
	eventually(t, "the message to the old key", func() bool { return p.na.unread(p.sa.ID) == 2 })
}

func TestLinkAnnounceResend(t *testing.T) {
	clock := &testClock{}
	p := newLinkPair(t, withClock(clock))
	ctx := context.Background()
	id := p.active(false, false)
	var up atomic.Bool
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step == api.LinkStepAnnounce && !up.Load() {
			return &linkAnswer{down: true}
		}
		return nil
	})
	clock.add(7*24*time.Hour + time.Minute)
	p.na.d.rotationTick(ctx)
	pending := storedLink(t, p.na, id).Pending
	keys := len(p.na.storedLinkKeys().Links[0].Enc)
	if pending == nil {
		t.Fatal("no announcement waits")
	}
	clock.add(24 * time.Hour)
	p.na.d.rotationTick(ctx)
	if !bytes.Equal(storedLink(t, p.na, id).Pending, pending) || len(p.na.storedLinkKeys().Links[0].Enc) != keys {
		t.Fatal("a second key was made while an announcement waits")
	}
	up.Store(true)
	if err := p.na.d.syncLinks(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ := p.xl.state(id)
	req, _ := decodeRequest(pending)
	if storedLink(t, p.na, id).Pending != nil || !sameRecord(st.Inviter.Announce, req.Announce.Announce) {
		t.Fatal("the announcement was not resent unchanged")
	}
}

func TestLinkLateEnvelopeToPrunedInitialKeyDropped(t *testing.T) {
	clock := &testClock{}
	p := newLinkPair(t, withClock(clock))
	ctx := context.Background()
	id := p.active(false, false)
	for _, c := range []struct{ self, peer *node }{{p.na, p.nb}, {p.nb, p.na}} {
		first := currentLinkKey(t, c.self, id)
		clock.add(7*24*time.Hour + time.Minute)
		c.self.d.rotationTick(ctx)
		if currentLinkKey(t, c.self, id).Public().KeyID() == first.Public().KeyID() {
			t.Fatal("no rotation")
		}
		clock.add(16 * 24 * time.Hour)
		c.self.d.pruneLinkKeys()
		if _, ok := c.self.d.linkKeyLookup(id)(first.Public().KeyID()); ok {
			t.Fatal("the first key was not pruned")
		}
		before := len(c.self.warnings(warnLinkDropped))
		relay := p.a.relay
		if c.self == p.nb {
			relay = p.b.relay
		}
		relay.queueLink(c.self.id, id, sealTo(t, c.peer, id, first.Public(), xlink.KindText, 100, xlink.Message{Text: "late"}))
		relay.queueLink(c.self.id, id, sealTo(t, c.peer, id, first.Public(), xlink.KindControl, 100, xlink.Message{Acks: []xlink.Ack{
			{ID: randomHex(16), SentAt: c.peer.d.nowSecond(), Kind: envelope.AckDelivered}}}))
		eventually(t, "both dropped", func() bool {
			return len(c.self.warnings(warnLinkDropped)) > before && warningCount(c.self, warnLinkDropped) >= 2
		})
		if l := storedLink(t, c.self, id); l.State != store.LinkActive {
			t.Fatalf("a late envelope ended the link: %+v", l)
		}
	}
}

func warningCount(n *node, kind string) int {
	c := 0
	for _, w := range n.warnings(kind) {
		c += w.Count
	}
	return c
}

func TestLinkRetiredKeyPruned(t *testing.T) {
	clock := &testClock{}
	p := newLinkPair(t, withClock(clock))
	ctx := context.Background()
	id := p.active(false, false)
	first := currentLinkKey(t, p.na, id)
	sl, _ := p.na.d.currentLinkKeys().Get(id)
	since := sl.Enc[0].Created
	clock.add(7*24*time.Hour + time.Minute)
	p.na.d.rotationTick(ctx)
	rep, _ := p.na.d.store.LinkKeysReplaced(id)
	replaced := rep[first.Public().KeyID()]
	if replaced.IsZero() {
		t.Fatal("no replaced time")
	}
	end := since.Add(linkMaxKeyAge)
	if replaced.After(end) {
		end = replaced
	}
	end = end.Add(keyRetention)
	clock.pin()
	clock.add(end.Sub(p.na.d.now()) - time.Second)
	p.na.d.pruneLinkKeys()
	if _, ok := p.na.d.linkKeyLookup(id)(first.Public().KeyID()); !ok {
		t.Fatal("pruned a second early")
	}
	clock.add(time.Second)
	p.na.d.pruneLinkKeys()
	if _, ok := p.na.d.linkKeyLookup(id)(first.Public().KeyID()); ok {
		t.Fatal("not pruned at its end")
	}
	if known, _ := p.na.d.store.OwnLinkKeyKnown(id, first.Public().KeyID()); !known {
		t.Fatal("the key record went with the key")
	}
}

func TestLinkStalePeerKey(t *testing.T) {
	clock := &testClock{}
	p := newLinkPair(t, withClock(clock))
	ctx := context.Background()
	id := p.active(false, false)
	clock.add(8*24*time.Hour + time.Minute)
	_, err := p.send(p.na, p.sa, id, "to a stale key")
	if userText(err) != `link "to beta": the other side's link key is more than 8 days old, so its device has probably been offline; try again later` {
		t.Fatalf("stale key: %v", err)
	}
	if rows, _ := p.na.d.store.Signed(p.sa.ID, 10); len(rows) != 0 {
		t.Fatal("a refused send was recorded")
	}
	if due, _ := p.na.d.store.DueLinkOut(clock.now().Add(time.Hour)); len(due) != 0 {
		t.Fatal("a refused send was queued")
	}
	p.nb.d.rotationTick(ctx)
	eventually(t, "the peer's new key", func() bool { return p.na.d.linkKeyAge(storedLink(t, p.na, id)) < time.Hour })
	if _, err := p.send(p.na, p.sa, id, "after the rotation"); err != nil {
		t.Fatal(err)
	}
}

func TestLinkKeysDeletedOnEnd(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	key := currentLinkKey(t, p.na, id)
	if _, err := p.na.d.revokeLink(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.na.storedLinkKeys().Get(id); ok {
		t.Fatal("the keys outlived the end")
	}
	if known, _ := p.na.d.store.OwnLinkKeyKnown(id, key.Public().KeyID()); !known {
		t.Fatal("the key record went with the keys")
	}
}

func TestLinkRotationPausedInStop(t *testing.T) {
	clock := &testClock{}
	p := newLinkPair(t, withClock(clock))
	id := p.active(false, false)
	key := currentLinkKey(t, p.na, id)
	setStop(t, p.na, true)
	clock.add(7*24*time.Hour + time.Minute)
	p.na.d.rotateLinks(context.Background())
	if currentLinkKey(t, p.na, id).Public().KeyID() != key.Public().KeyID() || p.xl.postCount(api.LinkStepAnnounce) != 0 {
		t.Fatal("a link key rotated in a stop")
	}
	if !strings.Contains(storedLink(t, p.na, id).State, store.LinkActive) {
		t.Fatal("the link changed")
	}
}
