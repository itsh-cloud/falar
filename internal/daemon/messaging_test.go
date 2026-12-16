package daemon

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
)

var bg = context.Background()

func send(t *testing.T, n *node, from, to, text string) SendRes {
	t.Helper()
	res, err := n.d.send(bg, SendReq{FromSession: from, To: to, Text: text})
	if err != nil {
		t.Fatalf("send %q: %v", text, err)
	}
	return res
}

func sendErr(t *testing.T, n *node, from, to, text string) error {
	t.Helper()
	_, err := n.d.send(bg, SendReq{FromSession: from, To: to, Text: text})
	if err == nil {
		t.Fatalf("send %q succeeded", text)
	}
	return err
}

func readAll(t *testing.T, n *node, session string) []InMessage {
	t.Helper()
	res, err := n.d.read(bg, ReadReq{Session: session, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	return res.Messages
}

func texts(ms []InMessage) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.Text
	}
	return out
}

func TestSendReceiveBetweenTwoDaemons(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/home/x/proj"), b.register("/srv/api")
	if sa.Name != "alpha/proj" || sb.Name != "beta/api" {
		t.Fatalf("names %q %q", sa.Name, sb.Name)
	}
	if res := send(t, a, sa.ID, sb.ID, "hello"); res.Queued || res.ID == "" {
		t.Fatalf("send result %+v", res)
	}
	send(t, a, sa.ID, "beta/api", "by name")
	eventually(t, "two messages at b", func() bool { return b.unread(sb.ID) == 2 })
	ms := readAll(t, b, sb.ID)
	if got := texts(ms); len(got) != 2 || got[0] != "hello" || got[1] != "by name" {
		t.Fatalf("texts %q", got)
	}
	m := ms[0]
	if m.FromSession != sa.ID || m.FromDevice != a.id || m.FromMachine != "alpha" || m.FromSessionName != "alpha/proj" {
		t.Fatalf("message %+v", m)
	}
	if b.unread(sb.ID) != 0 {
		t.Fatal("read messages are still unread")
	}

	send(t, b, sb.ID, sa.ID, "reply")
	eventually(t, "reply at a", func() bool { return a.unread(sa.ID) == 1 })
}

func TestSameDeviceSessions(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	s1, s2 := a.register("/one"), a.register("/two")
	send(t, a, s1.ID, s2.ID, "next door")
	eventually(t, "local delivery", func() bool { return a.unread(s2.ID) == 1 })
	ms := readAll(t, a, s2.ID)
	if ms[0].FromSession != s1.ID || ms[0].FromDevice != a.id {
		t.Fatalf("message %+v", ms[0])
	}
}

func TestSendUnknownSession(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	sa := a.register("/w")
	if err := sendErr(t, a, sa.ID, "nobody/here", "x"); !strings.Contains(err.Error(), "no session") {
		t.Fatalf("error %q", err)
	}
	if err := sendErr(t, a, randomHex(16), sa.ID, "x"); !strings.Contains(err.Error(), "unknown session") {
		t.Fatalf("unknown sender session: %q", err)
	}
	if tn.relay.sendCount() != 0 {
		t.Fatal("something was posted")
	}
	if q, _ := a.d.store.DueOut(time.Now().Add(time.Hour)); len(q) != 0 {
		t.Fatal("something was queued")
	}
}

func TestSendToRevokedDeviceDaemonError(t *testing.T) {
	tn := newNet(t, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	sa, sc := a.register("/w"), c.register("/w")
	l, err := chain.Append(tn.relay.chainState(), b.signer, chain.Body{Type: chain.TypeRevoke, Target: &c.id}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(l, true)
	eventually(t, "a to see the revoke", func() bool { _, ok := a.d.chain.State().Device(c.id); return !ok })
	if err := sendErr(t, a, sa.ID, sc.ID, "x"); !strings.Contains(err.Error(), "recipient device revoked") {
		t.Fatalf("error %q", err)
	}
	if tn.relay.sendCount() != 0 {
		t.Fatal("something was posted")
	}
}

func TestAmbiguousNameRefused(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, b1, b2 := a.register("/w"), b.register("/same"), b.register("/same")
	sameName(t, b, b2.ID, b1.Name)
	a.d.dropPeers()
	err := sendErr(t, a, sa.ID, "beta/same", "x")
	if !strings.Contains(err.Error(), b1.ID) || !strings.Contains(err.Error(), b2.ID) {
		t.Fatalf("error %q does not name both candidates", err)
	}
	send(t, a, sa.ID, b2.ID, "by id")
}

func TestDuplicateSuppressed(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	send(t, a, sa.ID, sb.ID, "same")
	if err := sendErr(t, a, sa.ID, sb.ID, "same"); !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("error %q", err)
	}
	send(t, a, sa.ID, sb.ID, "different")
	eventually(t, "two messages", func() bool { return b.unread(sb.ID) == 2 })
}

func headerOf(t *testing.T, e envelope.Envelope) envelope.Header {
	t.Helper()
	h, err := envelope.PeekHeader(e)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestPermanentRefusalReturnedAndCounterReleased(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	var mu sync.Mutex
	var counters []uint64
	refused := true
	tn.relay.sendHook = func(_ devicekey.ID, e envelope.Envelope) *sendAnswer {
		mu.Lock()
		defer mu.Unlock()
		counters = append(counters, headerOf(t, e).Counter)
		if refused {
			refused = false
			return &sendAnswer{code: api.CodeForbidden}
		}
		return nil
	}
	err := sendErr(t, a, sa.ID, sb.ID, "first")
	if err.Error() != (api.Error{Code: api.CodeForbidden}).Text() {
		t.Fatalf("error %q, want the code's text", err)
	}
	if q, _ := a.d.store.DueOut(time.Now().Add(time.Hour)); len(q) != 0 {
		t.Fatal("the refused message is still queued")
	}
	send(t, a, sa.ID, sb.ID, "second")
	eventually(t, "the second message", func() bool { return b.unread(sb.ID) == 1 })
	mu.Lock()
	defer mu.Unlock()
	if len(counters) != 2 || counters[0] != 1 || counters[1] != 1 {
		t.Fatalf("counters %v, want the refused one reused", counters)
	}
	if len(b.warnings(warnCounterGap)) != 0 {
		t.Fatal("the recipient saw a gap")
	}
}

// failFirst answers the first n sends with code.
func failFirst(n int, code string, retryAfter int) func(devicekey.ID, envelope.Envelope) *sendAnswer {
	var calls atomic.Int64
	return func(devicekey.ID, envelope.Envelope) *sendAnswer {
		if calls.Add(1) <= int64(n) {
			return &sendAnswer{code: code, retryAfter: retryAfter}
		}
		return nil
	}
}

func TestTransientFailureStaysQueued(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	tn.relay.sendHook = failFirst(1, api.CodeUnavailable, 0)
	if res := send(t, a, sa.ID, sb.ID, "later"); !res.Queued {
		t.Fatalf("result %+v, want queued", res)
	}
	eventually(t, "delivery from the outbox", func() bool { return b.unread(sb.ID) == 1 })
	eventually(t, "an empty outbox", func() bool { q, _ := a.d.store.HasQueued(b.id); return !q })
}

func TestQueuedMessagesKeepOrder(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	var open atomic.Bool
	tn.relay.sendHook = func(devicekey.ID, envelope.Envelope) *sendAnswer {
		if open.Load() {
			return nil
		}
		return &sendAnswer{code: api.CodeInternal}
	}
	send(t, a, sa.ID, sb.ID, "one")
	posted := tn.relay.sendCount()
	send(t, a, sa.ID, sb.ID, "two")
	send(t, a, sa.ID, sb.ID, "three")
	if n := tn.relay.sendCount(); n > posted+1 {
		t.Fatalf("later sends were posted inline (%d posts)", n)
	}
	open.Store(true)
	eventually(t, "three messages", func() bool { return b.unread(sb.ID) == 3 })
	if got := texts(readAll(t, b, sb.ID)); got[0] != "one" || got[1] != "two" || got[2] != "three" {
		t.Fatalf("order %q", got)
	}
}

func TestRateLimitedRetriedNotDropped(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	var calls atomic.Int64
	tn.relay.sendHook = func(devicekey.ID, envelope.Envelope) *sendAnswer {
		switch calls.Add(1) {
		case 1:
			return &sendAnswer{code: api.CodeUnavailable}
		case 2:
			return &sendAnswer{code: api.CodeRateLimited, retryAfter: 1}
		}
		return nil
	}
	send(t, a, sa.ID, sb.ID, "patient")
	eventually(t, "delivery after the rate limit", func() bool { return b.unread(sb.ID) == 1 })
	if calls.Load() != 3 {
		t.Fatalf("%d posts", calls.Load())
	}
	if len(a.warnings(warnSendRefused)) != 0 {
		t.Fatal("a rate limit was treated as a refusal")
	}
}

func TestRestartBeforePost(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	var open atomic.Bool
	tn.relay.sendHook = func(devicekey.ID, envelope.Envelope) *sendAnswer {
		if open.Load() {
			return nil
		}
		return &sendAnswer{code: api.CodeUnavailable}
	}
	send(t, a, sa.ID, sb.ID, "survives")
	a.stop()
	open.Store(true)
	a.start()
	eventually(t, "delivery after the restart", func() bool { return b.unread(sb.ID) == 1 })
	time.Sleep(200 * time.Millisecond)
	if b.unread(sb.ID) != 1 {
		t.Fatal("delivered twice")
	}
}

func TestRestartAfterPostBeforeMarkSent(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	var calls atomic.Int64
	var open atomic.Bool
	tn.relay.sendHook = func(devicekey.ID, envelope.Envelope) *sendAnswer {
		switch {
		case calls.Add(1) == 1:
			return &sendAnswer{code: api.CodeUnavailable, store: true} // stored, answer lost
		case open.Load():
			return nil
		}
		return &sendAnswer{code: api.CodeUnavailable}
	}
	if res := send(t, a, sa.ID, sb.ID, "once"); !res.Queued {
		t.Fatalf("result %+v", res)
	}
	a.stop()
	open.Store(true)
	a.start()
	eventually(t, "the outbox to drain", func() bool { q, _ := a.d.store.HasQueued(b.id); return !q })
	eventually(t, "the message at b", func() bool { return b.unread(sb.ID) >= 1 })
	time.Sleep(200 * time.Millisecond)
	if n := b.unread(sb.ID); n != 1 {
		t.Fatalf("b holds %d copies", n)
	}
}

func TestAckOnlyAfterStore(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	var bad atomic.Bool
	var acks atomic.Int64
	tn.relay.ackHook = func(dev devicekey.ID, upTo uint64) {
		if dev != b.id || upTo == 0 {
			return
		}
		acks.Add(1)
		if n, err := b.d.store.UnreadCount(sb.ID); err != nil || uint64(n) < upTo {
			bad.Store(true)
		}
	}
	send(t, a, sa.ID, sb.ID, "one")
	send(t, a, sa.ID, sb.ID, "two")
	eventually(t, "acks", func() bool { return tn.relay.ackedUpTo(b.id) == 2 })
	if bad.Load() || acks.Load() == 0 {
		t.Fatal("an envelope was acknowledged before it was stored")
	}
}

func TestForgedClaimDoesNotStop(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	forger := newNodeKeys(t, "forger")
	forger.net = tn
	e := forger.seal(a, sb.ID, sa.ID, 1, "forged", 1, chain.Hash{7})
	h := headerOf(t, e)
	h.FromDevice = b.id
	hb, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	e.Header = hb
	tn.relay.inject(a.id, e)
	eventually(t, "the forged envelope to be dropped", func() bool { return tn.relay.ackedUpTo(a.id) == 1 })
	if s := a.d.chain.Stops(); s.Any() {
		t.Fatalf("stops %+v", s)
	}
	if len(a.warnings(warnBadSignature)) != 1 || a.unread(sa.ID) != 0 {
		t.Fatal("no warning, or the forged text was stored")
	}
}

func TestUnknownSenderHeldThenDelivered(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	sa := a.register("/w")
	c := newNodeKeys(t, "gamma")
	c.net = tn
	add, err := chain.Append(tn.relay.chainState(), tn.nodes[1].signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: c.signer.PublicKey(), Enc: c.enc.Public(), Name: "gamma", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.inject(a.id, c.seal(a, randomHex(16), sa.ID, 1, "from the future", 2, add.Hash()))
	eventually(t, "the envelope to be held", func() bool { h, _ := a.d.store.Held(); return len(h) == 1 })
	eventually(t, "the held envelope to be acknowledged", func() bool { return tn.relay.ackedUpTo(a.id) == 1 })
	if a.unread(sa.ID) != 0 {
		t.Fatal("delivered before its sender was known")
	}
	tn.relay.appendLink(add, true)
	eventually(t, "delivery after the sync", func() bool { return a.unread(sa.ID) == 1 })
	eventually(t, "the delivered envelope to leave the hold", func() bool { h, _ := a.d.store.Held(); return len(h) == 0 })
	if ms := readAll(t, a, sa.ID); ms[0].FromDevice != c.id || ms[0].FromMachine != "gamma" {
		t.Fatalf("message %+v", ms[0])
	}
}

func TestCounterGapWarns(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	seq, head := tn.head()
	tn.relay.inject(a.id, b.seal(a, randomHex(16), sa.ID, 3, "third", seq, head))
	eventually(t, "the message", func() bool { return a.unread(sa.ID) == 1 })
	ws := a.warnings(warnCounterGap)
	if len(ws) != 1 || ws[0].Subject != b.id.String() {
		t.Fatalf("warnings %+v", ws)
	}
}

func TestStopPausesConsumption(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	from := randomHex(16)
	seq, head := tn.head()
	ahead, err := chain.Append(tn.relay.chainState(), b.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: newEnc(t), Name: "delta", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.inject(a.id, b.seal(a, from, sa.ID, 1, "claims ahead", seq+1, ahead.Hash()))
	tn.relay.inject(a.id, b.seal(a, from, sa.ID, 2, "behind it", seq, head))
	eventually(t, "a claim stop", func() bool { return a.d.chain.Stops().Claims[b.id] != "" })
	time.Sleep(300 * time.Millisecond)
	if a.unread(sa.ID) != 0 || tn.relay.ackedUpTo(a.id) != 0 {
		t.Fatal("messages were consumed while stopped")
	}
	tn.relay.appendLink(ahead, true)
	eventually(t, "both messages after the stop cleared", func() bool { return a.unread(sa.ID) == 2 })
	if got := texts(readAll(t, a, sa.ID)); got[0] != "claims ahead" || got[1] != "behind it" {
		t.Fatalf("order %q", got)
	}

	// A self-check alarm stops consumption too, even of messages whose own
	// chain claim is fine.
	rogue, err := chain.Append(tn.relay.chainState(), a.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: newEnc(t), Name: "rogue", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(rogue, true)
	eventually(t, "the self stop", func() bool { return a.d.chain.Stops().Self })
	acked := tn.relay.ackedUpTo(a.id)
	seq, head = tn.head()
	tn.relay.inject(a.id, b.seal(a, from, sa.ID, 3, "during the alarm", seq, head))
	time.Sleep(300 * time.Millisecond)
	if a.unread(sa.ID) != 0 || tn.relay.ackedUpTo(a.id) != acked {
		t.Fatal("a message was consumed during the self alarm")
	}
}

func TestReadFieldsFromVerifiedSources(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/api")
	send(t, b, sb.ID, sa.ID, "honest")
	eventually(t, "the first message", func() bool { return a.unread(sa.ID) == 1 })
	m := readAll(t, a, sa.ID)[0]
	if m.FromSessionName != "beta/api" || m.FromMachine != "beta" || m.FromDevice != b.id || m.FromSession != sb.ID {
		t.Fatalf("message %+v", m)
	}

	// The relay now claims b's session belongs to a and calls it something
	// else: the name is not shown, the machine still comes from the chain.
	tn.relay.mu.Lock()
	tn.relay.sessionsHook = func(list []api.Session) []api.Session {
		for i := range list {
			if list[i].ID == sb.ID {
				list[i].DeviceID = a.id
				list[i].Name = "alpha/trusted"
			}
		}
		return list
	}
	tn.relay.broadcast(api.Event{Type: api.EventSessions})
	tn.relay.mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	send(t, b, sb.ID, sa.ID, "after")
	eventually(t, "the second message", func() bool { return a.unread(sa.ID) == 1 })
	a.d.dropPeers()
	m = readAll(t, a, sa.ID)[0]
	if m.FromSessionName != "" || m.FromMachine != "beta" || m.FromDevice != b.id {
		t.Fatalf("message %+v", m)
	}
}

func TestWaitReturnsOnArrival(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	got := make(chan ReadRes, 1)
	go func() {
		res, err := b.d.wait(bg, WaitReq{Session: sb.ID, Seconds: 30})
		if err != nil {
			t.Error(err)
		}
		got <- res
	}()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	send(t, a, sa.ID, sb.ID, "wake up")
	select {
	case res := <-got:
		if len(res.Messages) != 1 || res.Messages[0].Text != "wake up" {
			t.Fatalf("result %+v", res)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("wait did not return on arrival")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("wait did not return")
	}
}

func TestWaitCapsAt50s(t *testing.T) {
	var asked []time.Duration
	var mu sync.Mutex
	tn := newNetWith(t, func(c *config) {
		c.waitTimer = func(d time.Duration) <-chan time.Time {
			mu.Lock()
			asked = append(asked, d)
			mu.Unlock()
			ch := make(chan time.Time, 1)
			ch <- time.Now()
			return ch
		}
	}, "alpha", "beta")
	a := tn.nodes[0]
	sa := a.register("/w")
	for _, secs := range []int{120, 0, -5, 7} {
		if _, err := a.d.wait(bg, WaitReq{Session: sa.ID, Seconds: secs}); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	want := []time.Duration{50 * time.Second, 50 * time.Second, 50 * time.Second, 7 * time.Second}
	if len(asked) != len(want) {
		t.Fatalf("asked %v", asked)
	}
	for i := range want {
		if asked[i] != want[i] {
			t.Fatalf("asked %v, want %v", asked, want)
		}
	}
}

func TestEnvelopeDatedBeforeSenderAddedRefused(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	added, _ := a.d.chain.State().Device(b.id)
	seq, head := tn.head()
	tn.relay.inject(a.id, b.sealMsg(a, randomHex(16), sa.ID, 1, envelope.Message{Text: "backdated"}, seq, head, added.AddedAt.Add(-10*time.Minute)))
	eventually(t, "alpha to take the envelope", func() bool { return tn.relay.ackedUpTo(a.id) > 0 })
	if a.unread(sa.ID) != 0 {
		t.Fatal("the envelope was delivered")
	}
	ws := a.warnings(warnBadControl)
	if len(ws) != 1 || ws[0].Subject != b.id.String() || !strings.Contains(ws[0].Detail, "before it was added") {
		t.Fatalf("warnings %+v", ws)
	}
}
