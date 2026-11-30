package daemon

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/xlink"
)

// linkMessage queues a link envelope for the other endpoint, checked as
// the relay checks it. The caller holds xl.mu.
func (f *fakeRelay) linkMessage(xl *fakeLinks, l *fakeLink, role xlink.Role, r *http.Request) (any, string) {
	var in api.LinkSend
	if api.Decode(r.Body, api.MaxSendBody, &in) != nil {
		return nil, api.CodeBadRequest
	}
	if role == "" || l.st.State != api.LinkActive {
		return nil, api.CodeNotFound
	}
	sign, to, toRelay := l.invSign, l.redeemer, l.redRelay
	if role == xlink.RoleRedeemer {
		sign, to, toRelay = l.redSign, l.inviter, l.invRelay
	}
	h, err := xlink.VerifySender(in.Envelope, sign)
	if err != nil || h.Link.String() != l.st.ID {
		return nil, api.CodeBadRequest
	}
	key := l.st.ID + string(role) + h.ID
	if xl.sent[key] {
		return api.Sent{ID: h.ID, Duplicate: true}, ""
	}
	xl.sent[key] = true
	xl.heads = append(xl.heads, h)
	toRelay.queueLink(to, l.st.ID, in.Envelope)
	return api.Sent{ID: h.ID}, ""
}

// queueLink queues the link envelope e on link for dev.
func (f *fakeRelay) queueLink(dev devicekey.ID, link string, e xlink.Envelope) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.heads[dev]++
	f.queues[dev] = append(f.queues[dev], api.Event{Type: api.EventMessage, Seq: f.heads[dev], LinkID: link, LinkEnvelope: &e})
	f.bump()
}

// peerSeal seals m from from's side of link id to to's current link key.
func peerSeal(t *testing.T, from, to *node, id string, kind string, counter uint64, sentAt time.Time, m xlink.Message) xlink.Envelope {
	t.Helper()
	signer, ok := from.d.linkSigner(id)
	if !ok {
		t.Fatal("no link keys")
	}
	sl, _ := to.d.currentLinkKeys().Get(id)
	cur, err := sl.Current()
	if err != nil {
		t.Fatal(err)
	}
	mid, _ := envelope.NewID()
	lid, _ := xlink.ParseID(id)
	e, err := xlink.Seal(signer, cur.Public(), xlink.Header{ID: mid, Link: lid, Kind: kind, Counter: counter, SentAt: sentAt.UTC().Truncate(time.Second)}, m)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func linkText(t *testing.T, from, to *node, id string, counter uint64, text string) xlink.Envelope {
	t.Helper()
	return peerSeal(t, from, to, id, xlink.KindText, counter, time.Now(), xlink.Message{Text: text})
}

func (p *linkPair) send(n *node, s LocalSession, link, text string) (SendRes, error) {
	return n.d.send(context.Background(), SendReq{FromSession: s.ID, Link: link, Text: text})
}

func readLink(t *testing.T, n *node, s LocalSession) []InMessage {
	t.Helper()
	res, err := n.d.read(context.Background(), ReadReq{Session: s.ID})
	if err != nil {
		t.Fatal(err)
	}
	return res.Messages
}

func sentStatus(t *testing.T, n *node, s LocalSession, id string) SentMessage {
	t.Helper()
	res, err := n.d.sent(context.Background(), SentReq{Session: s.ID, ID: id})
	if err != nil || len(res.Messages) != 1 {
		t.Fatalf("sent %s: %+v %v", id, res, err)
	}
	return res.Messages[0]
}

func TestLinkSendReceive(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	res, err := p.send(p.na, p.sa, "to beta", "hello over the link")
	if err != nil || res.Status != SendSent {
		t.Fatalf("send: %+v %v", res, err)
	}
	eventually(t, "the message to arrive", func() bool { return p.nb.unread(p.sb.ID) == 1 })
	eventually(t, "delivered", func() bool { return sentStatus(t, p.na, p.sa, res.ID).Status == string(store.SignedDelivered) })
	ms := readLink(t, p.nb, p.sb)
	if len(ms) != 1 || ms[0].Link != "to alpha" || ms[0].FromSession != "" || ms[0].FromDevice != (devicekey.ID{}) ||
		ms[0].FromMachine != "" || ms[0].Text != "hello over the link" {
		t.Fatalf("read: %+v", ms)
	}
	eventually(t, "read", func() bool { return sentStatus(t, p.na, p.sa, res.ID).Status == string(store.SignedRead) })
	if m := sentStatus(t, p.na, p.sa, res.ID); m.Link != "to beta" || m.ToSession != "" || m.ToDevice != (devicekey.ID{}) {
		t.Fatalf("sent: %+v", m)
	}
	if storedLink(t, p.na, id).State != store.LinkActive || storedLink(t, p.nb, id).State != store.LinkActive {
		t.Fatal("the link did not stay active")
	}
}

func TestLinkSendRules(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	other := linkSession(t, p.na, t.TempDir())
	for _, c := range []struct {
		s    LocalSession
		link string
		text string
		want string
	}{
		{other, id, "x", "this session does not hold link"},
		{p.sa, id, strings.Repeat("x", envelope.MaxText+1), "longer than"},
		{p.sa, "nonesuch", "x", "no link"},
	} {
		if _, err := p.send(p.na, c.s, c.link, c.text); !strings.Contains(userText(err), c.want) {
			t.Fatalf("%q: %v", c.want, err)
		}
	}
	if _, err := p.send(p.na, p.sa, id, "twice"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.send(p.na, p.sa, id, "twice"); !strings.Contains(userText(err), "duplicate message") {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := p.na.d.send(context.Background(), SendReq{FromSession: p.sa.ID, Link: id, To: "x", Text: "both"}); userText(err) != "name the recipient with to or with link, not both" {
		t.Fatalf("both: %v", err)
	}
	setStop(t, p.na, true)
	if _, err := p.send(p.na, p.sa, id, "stopped"); err == nil {
		t.Fatal("a send in a stop went through")
	}
	setStop(t, p.na, false)
	inv := p.invite("pending")
	if _, err := p.send(p.na, p.sa, inv.ID, "not yet"); !strings.Contains(userText(err), "is not active") {
		t.Fatalf("not active: %v", err)
	}
}

func TestLinkReplayDoesNotEnd(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	e := linkText(t, p.na, p.nb, id, 1, "once")
	p.b.relay.queueLink(p.nb.id, id, e)
	p.b.relay.queueLink(p.nb.id, id, e)
	eventually(t, "both consumed", func() bool { return p.b.relay.ackedUpTo(p.nb.id) >= 2 })
	if n := p.nb.unread(p.sb.ID); n != 1 {
		t.Fatalf("unread %d", n)
	}
	if l := storedLink(t, p.nb, id); l.State != store.LinkActive {
		t.Fatal("a replay ended the link")
	}
	for _, k := range []string{warnLinkBadEnvelope, warnLinkDropped, warnLinkGap, warnLinkMisbehaved} {
		if len(p.nb.warnings(k)) != 0 {
			t.Fatalf("a replay warned %s", k)
		}
	}
}

func TestLinkReflectedEnvelopeDropped(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	own := linkText(t, p.na, p.nb, id, 1, "mine")
	p.a.relay.queueLink(p.na.id, id, own)
	eventually(t, "a warning", func() bool { return len(p.na.warnings(warnLinkBadEnvelope)) == 1 })
	if storedLink(t, p.na, id).State != store.LinkActive || p.na.unread(p.sa.ID) != 0 {
		t.Fatal("a reflected envelope changed the link")
	}
}

func TestLinkReusedCounterEnds(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	p.b.relay.queueLink(p.nb.id, id, linkText(t, p.na, p.nb, id, 1, "first"))
	p.b.relay.queueLink(p.nb.id, id, linkText(t, p.na, p.nb, id, 1, "second"))
	l := waitLinkState(t, p.nb, id, store.LinkEnded)
	// endLink drops the keys and posts the end after it stores the end.
	eventually(t, "the end posted", func() bool {
		st, _ := p.xl.state(id)
		return st.State == api.LinkEnded
	})
	ws := p.nb.warnings(warnLinkMisbehaved)
	if l.EndReason != endMisbehaved || hasLinkKeys(p.nb, id) || len(ws) != 1 ||
		ws[0].Detail != `link "to alpha": envelopes signed with the other side's link key break the link's rules, which an honest device never does: the other side's key is in someone else's hands, or its device runs on a restored copy of its data; the link was ended` {
		t.Fatalf("after a reused counter: %+v %+v", l, ws)
	}
	if st, _ := p.xl.state(id); st.State != api.LinkEnded || st.EndReason != xlink.ReasonMisbehaved {
		t.Fatalf("the end was not posted: %+v", st)
	}
}

func TestLinkUnknownKeyEnds(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	signer, _ := p.na.d.linkSigner(id)
	lid, _ := xlink.ParseID(id)
	mid, _ := envelope.NewID()
	e, err := xlink.Seal(signer, newEnc(t), xlink.Header{ID: mid, Link: lid, Kind: xlink.KindText, Counter: 1, SentAt: time.Now().UTC().Truncate(time.Second)},
		xlink.Message{Text: "to a key never named"})
	if err != nil {
		t.Fatal(err)
	}
	p.b.relay.queueLink(p.nb.id, id, e)
	l := waitLinkState(t, p.nb, id, store.LinkEnded)
	ws := p.nb.warnings(warnLinkUnknownKey)
	if l.EndReason != endMisbehaved || len(ws) != 1 || !strings.HasPrefix(ws[0].Detail, `link "to alpha": the other side sealed an envelope to a link key this device has no record of`) {
		t.Fatalf("after an unknown key: %+v %+v", l, ws)
	}
}

func TestLinkRetiredKeyDropped(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	sl, _ := p.nb.d.currentLinkKeys().Get(id)
	first, _ := sl.Current()
	// The first key is recorded but its private half is gone.
	next, _, err := sl.Rotate(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pruned, _ := keystore.LinkKeys{}.With(next).Prune(id, func(devicekey.KeyID) bool { return true }).Get(id)
	if err := p.nb.d.updateLinkKeys(func(k keystore.LinkKeys) keystore.LinkKeys { return k.With(pruned) }); err != nil {
		t.Fatal(err)
	}
	signer, _ := p.na.d.linkSigner(id)
	lid, _ := xlink.ParseID(id)
	mid, _ := envelope.NewID()
	e, err := xlink.Seal(signer, first.Public(), xlink.Header{ID: mid, Link: lid, Kind: xlink.KindText, Counter: 1, SentAt: time.Now().UTC().Truncate(time.Second)},
		xlink.Message{Text: "late"})
	if err != nil {
		t.Fatal(err)
	}
	p.b.relay.queueLink(p.nb.id, id, e)
	eventually(t, "a dropped envelope", func() bool { return len(p.nb.warnings(warnLinkDropped)) == 1 })
	if storedLink(t, p.nb, id).State != store.LinkActive {
		t.Fatal("a retired key ended the link")
	}
}

func TestLinkAckConflictEnds(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	mid, _ := envelope.NewID()
	e := peerSeal(t, p.na, p.nb, id, xlink.KindControl, 1, time.Now(), xlink.Message{Acks: []xlink.Ack{
		{ID: mid, SentAt: time.Now().UTC().Truncate(time.Second), Kind: envelope.AckDelivered}}})
	p.b.relay.queueLink(p.nb.id, id, e)
	waitLinkState(t, p.nb, id, store.LinkEnded)
	ws := p.nb.warnings(warnLinkAckConflict)
	if len(ws) != 1 || ws[0].Detail != `link "to alpha": the other side acknowledged messages this side has no record of sending: the link key of this side or of the other side is in someone else's hands, or this device runs on a restored copy of its data; the link was ended` {
		all, _ := p.nb.d.store.Warnings(100)
		t.Fatalf("ack conflict: %+v; all %+v; link %+v", ws, all, storedLink(t, p.nb, id))
	}
}

func TestLinkRefusedButDeliveredDoesNotEnd(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	p.xl.setHook(func(step string, dev devicekey.ID) *linkAnswer {
		if step == api.LinkStepMessages && dev == p.na.id {
			return &linkAnswer{code: api.CodeRateLimited, retryAfter: 1, stored: true}
		}
		return nil
	})
	first, err := p.send(p.na, p.sa, id, "stored then refused")
	if err == nil {
		t.Fatalf("a refused send succeeded: %+v", first)
	}
	p.xl.setHook(nil)
	second, err := p.send(p.na, p.sa, id, "next")
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "both arrive", func() bool { return p.nb.unread(p.sb.ID) == 2 })
	if storedLink(t, p.na, id).State != store.LinkActive || storedLink(t, p.nb, id).State != store.LinkActive {
		t.Fatal("a refused envelope ended the link")
	}
	if sentStatus(t, p.na, p.sa, second.ID).Status == string(store.SignedRefused) {
		t.Fatal("the next send was refused")
	}
	if len(p.nb.warnings(warnLinkMisbehaved)) != 0 {
		t.Fatal("the peer saw a broken rule")
	}
}

func TestLinkStaleAndEarlyDropped(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	p.b.relay.queueLink(p.nb.id, id, peerSeal(t, p.na, p.nb, id, xlink.KindText, 1, time.Now().Add(-envelope.Freshness-time.Hour), xlink.Message{Text: "old"}))
	p.b.relay.queueLink(p.nb.id, id, peerSeal(t, p.na, p.nb, id, xlink.KindText, 2, time.Now().Add(10*time.Minute), xlink.Message{Text: "early"}))
	eventually(t, "both dropped", func() bool {
		return len(p.nb.warnings(warnLinkDropped)) == 1 && len(p.nb.warnings(warnLinkClock)) == 1
	})
	if w := p.nb.warnings(warnLinkClock)[0]; !strings.Contains(w.Detail, "the clock of this device or of the other side's device") {
		t.Fatalf("clock warning: %q", w.Detail)
	}
	if storedLink(t, p.nb, id).State != store.LinkActive || p.nb.unread(p.sb.ID) != 0 {
		t.Fatal("a stale or early envelope changed the link")
	}
}

func TestLinkFilesRefused(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	ref := filecrypt.Ref{Name: "a.txt", Size: 3, BlobID: randomHex(16)}
	p.b.relay.queueLink(p.nb.id, id, peerSeal(t, p.na, p.nb, id, xlink.KindText, 1, time.Now(), xlink.Message{Text: "with a file", Files: []filecrypt.Ref{ref}}))
	eventually(t, "the message", func() bool { return p.nb.unread(p.sb.ID) == 1 })
	ms := readLink(t, p.nb, p.sb)
	if len(ms) != 1 || ms[0].Text != "with a file" || len(ms[0].Files) != 1 || ms[0].Files[0].Error != "files are not allowed on this link" {
		t.Fatalf("read: %+v", ms)
	}
}

func TestLinkLimitText(t *testing.T) {
	l := store.Link{Label: "to beta"}
	for _, c := range []struct{ limit, want string }{
		{api.LimitLinkRate, `link "to beta": the link's send rate is used up; try again in 7 seconds`},
		{api.LimitLinkDay, `link "to beta": the link's daily message cap is reached; it resets at 00:00 UTC`},
		{api.LimitLinkBytes, `link "to beta": the link's daily volume is used up; it resets at 00:00 UTC`},
		{api.LimitLinkQueue, `link "to beta": too much is waiting for the other side's device; try again once it has caught up`},
		{api.LimitAccountDay, `link "to beta": your account's daily message cap is reached; it resets at 00:00 UTC`},
	} {
		err := &relay.APIError{Code: api.CodeRateLimited, RetryAfter: 7 * time.Second, Limit: c.limit}
		if got := linkRefusal(l, err); got != c.want {
			t.Fatalf("%s: %q", c.limit, got)
		}
	}
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step == api.LinkStepMessages {
			return &linkAnswer{code: api.CodeRateLimited, retryAfter: 7, limit: api.LimitLinkDay}
		}
		return nil
	})
	if _, err := p.send(p.na, p.sa, id, "capped"); userText(err) != `link "to beta": the link's daily message cap is reached; it resets at 00:00 UTC` {
		t.Fatalf("through the relay: %v", err)
	}
}

func TestLinkAcksFlush(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	l := storedLink(t, p.nb, id)
	l.PeerKeySince = time.Now().Add(-30 * 24 * time.Hour).UTC().Truncate(time.Second)
	if err := p.nb.d.store.UpdateLink(l); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"one", "two", "three"} {
		if _, err := p.send(p.na, p.sa, id, text); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "all three delivered", func() bool { return p.nb.unread(p.sb.ID) == 3 })
	var controls []xlink.Header
	eventually(t, "the acknowledgements to go out", func() bool {
		p.xl.mu.Lock()
		defer p.xl.mu.Unlock()
		controls = controls[:0]
		for _, h := range p.xl.heads {
			if h.Kind == xlink.KindControl {
				controls = append(controls, h)
			}
		}
		return len(controls) > 0
	})
	sl, _ := p.na.d.currentLinkKeys().Get(id)
	cur, _ := sl.Current()
	if controls[0].ToKey != cur.Public().KeyID() {
		t.Fatalf("control envelopes: %+v", controls)
	}
	if len(p.na.warnings(warnLinkAckConflict)) != 0 || storedLink(t, p.na, id).State != store.LinkActive {
		t.Fatal("the acknowledgements ended the link")
	}
}

func TestLinkPausedInStop(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	setStop(t, p.nb, true)
	p.b.relay.queueLink(p.nb.id, id, linkText(t, p.na, p.nb, id, 1, "in a stop"))
	time.Sleep(300 * time.Millisecond)
	if got := p.b.relay.ackedUpTo(p.nb.id); got != 0 {
		t.Fatalf("an envelope was consumed in a stop: %d", got)
	}
	if _, err := p.send(p.nb, p.sb, id, "out"); err == nil {
		t.Fatal("a send went out in a stop")
	}
	setStop(t, p.nb, false)
	p.nb.d.requestChainSync()
	eventually(t, "delivery after the stop", func() bool { return p.nb.unread(p.sb.ID) == 1 })
}

func TestLinkNotYetActiveSyncs(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.redeemed(false, false)
	// The redeemer gets no event of the acceptance: the envelope is what
	// makes it sync.
	p.xl.mu.Lock()
	p.xl.quiet = true
	p.xl.mu.Unlock()
	fp := storedLink(t, p.na, id).Fingerprint
	if _, err := p.na.d.acceptLink(context.Background(), id, LinkAcceptReq{Fingerprint: fp}); err != nil {
		t.Fatal(err)
	}
	if storedLink(t, p.nb, id).State != store.LinkRedeemed {
		t.Fatal("the redeemer learned of the acceptance")
	}
	p.b.relay.queueLink(p.nb.id, id, linkText(t, p.na, p.nb, id, 1, "early"))
	eventually(t, "delivered once active", func() bool { return p.nb.unread(p.sb.ID) == 1 })
	if storedLink(t, p.nb, id).State != store.LinkActive {
		t.Fatal("the redeemer is not active")
	}
}

func TestInviterDropsEnvelopeWithoutOwnAccept(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.redeemed(false, false)
	p.xl.edit(id, func(l *fakeLink) { l.st.State = api.LinkActive })
	p.a.relay.queueLink(p.na.id, id, linkText(t, p.nb, p.na, id, 1, "too early"))
	eventually(t, "the envelope dropped", func() bool { return len(p.na.warnings(warnLinkBadEnvelope)) == 1 })
	if storedLink(t, p.na, id).State != store.LinkRedeemed || p.na.unread(p.sa.ID) != 0 {
		t.Fatal("the inviter took an envelope before its own acceptance")
	}
}

func TestAcceptResentBeforeEnvelope(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.redeemed(false, false)
	var taken atomic.Bool
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step == api.LinkStepAccept && !taken.Load() {
			return &linkAnswer{lost: true}
		}
		return nil
	})
	fp := storedLink(t, p.na, id).Fingerprint
	if _, err := p.na.d.acceptLink(context.Background(), id, LinkAcceptReq{Fingerprint: fp}); err == nil {
		t.Fatal("a lost answer reported success")
	}
	waitLinkState(t, p.nb, id, store.LinkActive)
	taken.Store(true)
	p.a.relay.queueLink(p.na.id, id, linkText(t, p.nb, p.na, id, 1, "after the acceptance"))
	eventually(t, "delivered", func() bool { return p.na.unread(p.sa.ID) == 1 })
	if l := storedLink(t, p.na, id); l.State != store.LinkActive || l.Pending != nil {
		t.Fatalf("inviter: %+v", l)
	}
}
