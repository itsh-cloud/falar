package daemon

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
)

const day = 24 * time.Hour

var errKilled = errors.New("killed")

func currentHash(t *testing.T, k keystore.Keys) devicekey.EncHash {
	t.Helper()
	cur, err := k.Current()
	if err != nil {
		t.Fatal(err)
	}
	return cur.Public().Hash()
}

// chainKey is the key hash the relay's chain names for dev.
func (tn *testNet) chainKey(dev devicekey.ID) devicekey.EncHash {
	e, _ := tn.relay.chainState().Device(dev)
	return e.EncHash
}

// seesKey waits until n's verified chain names h as dev's key.
func (n *node) seesKey(dev devicekey.ID, h devicekey.EncHash) {
	n.t.Helper()
	eventually(n.t, "the chain to name the new key", func() bool {
		e, _ := n.d.chain.State().Device(dev)
		return e.EncHash == h
	})
}

// rotatedOnce checks that n rotated exactly once, to the key it saved, and
// that the relay never saw a rotate for a key it did not hold.
func rotatedOnce(t *testing.T, tn *testNet, n *node) {
	t.Helper()
	keys := n.storedKeys()
	if len(keys.Enc) != 2 {
		t.Fatalf("%d keys in the key store, want 2", len(keys.Enc))
	}
	want := currentHash(t, keys)
	eventually(t, "the rotate to land", func() bool { return tn.chainKey(n.id) == want })
	if r := tn.relay.chainState().Rotations(n.id); len(r) != 1 {
		t.Fatalf("%d rotate links", len(r))
	}
	if tn.relay.keyRefusals() != 0 {
		t.Fatal("a rotate named a key the relay never received")
	}
}

// heldRows returns the text held for to without removing it.
func heldRows(t *testing.T, n *node, to devicekey.ID) []store.HeldOut {
	t.Helper()
	var out []store.HeldOut
	errPeek := errors.New("peek")
	err := n.d.store.Update(func(tx *store.Tx) error {
		var err error
		if out, err = tx.TakeHeldOut(to); err != nil {
			return err
		}
		return errPeek
	})
	if !errors.Is(err, errPeek) {
		t.Fatal(err)
	}
	return out
}

func notFoundKey(devicekey.EncHash) (devicekey.EncPublic, *sendAnswer) {
	return nil, &sendAnswer{code: api.CodeNotFound}
}

func TestRotationOrder(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	tn.relay.takeTrace()
	if err := a.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	h := shortHash(currentHash(t, a.storedKeys()))
	if got, want := tn.relay.takeTrace(), []string{"save", "put " + h, "rotate " + h}; !slices.Equal(got, want) {
		t.Fatalf("steps %q, want %q", got, want)
	}
	rotatedOnce(t, tn, a)
	if e, _ := a.d.chain.State().Device(a.id); shortHash(e.EncHash) != h {
		t.Fatal("the verified chain does not name the new key")
	}
}

func TestRotationResumesAfterCrash(t *testing.T) {
	t.Run("after the save", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a := tn.nodes[0]
		a.setSaveHook(func() error { return errKilled })
		if err := a.d.rotate(bg); !errors.Is(err, errKilled) {
			t.Fatalf("rotate: %v", err)
		}
		if got := tn.relay.takeTrace(); !slices.Equal(got, []string{"save"}) {
			t.Fatalf("steps %q", got)
		}
		a.setSaveHook(nil)
		a.restart()
		rotatedOnce(t, tn, a)
	})
	t.Run("after the upload", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a := tn.nodes[0]
		var lost atomic.Bool
		lost.Store(true)
		tn.relay.setKeyHooks(func() *sendAnswer {
			if lost.Swap(false) {
				return &sendAnswer{code: api.CodeUnavailable, store: true}
			}
			return nil
		}, nil)
		if err := a.d.rotate(bg); err == nil {
			t.Fatal("rotate went on after a failed upload")
		}
		if r := tn.relay.chainState().Rotations(a.id); len(r) != 0 {
			t.Fatal("a rotate was appended")
		}
		a.restart()
		rotatedOnce(t, tn, a)
	})
	t.Run("after the append was sent", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a := tn.nodes[0]
		var lost atomic.Bool
		lost.Store(true)
		tn.relay.setAppendHook(func() *sendAnswer {
			if lost.Swap(false) {
				return &sendAnswer{code: api.CodeUnavailable, store: true}
			}
			return nil
		})
		if err := a.d.rotate(bg); !errors.Is(err, ErrPending) {
			t.Fatalf("rotate: %v", err)
		}
		// The relay holds the rotate, but this device has not seen it land.
		if err := a.d.rotate(bg); err != nil {
			t.Fatalf("resumed rotate: %v", err)
		}
		a.restart()
		rotatedOnce(t, tn, a)
	})
}

func TestResendReuploadsKey(t *testing.T) {
	t.Run("pending", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta", "gamma")
		a, c := tn.nodes[0], tn.nodes[2]
		var lose atomic.Bool
		lose.Store(true)
		tn.relay.setAppendHook(func() *sendAnswer {
			if lose.Load() {
				return &sendAnswer{code: api.CodeUnavailable}
			}
			return nil
		})
		if err := a.d.rotate(bg); !errors.Is(err, ErrPending) {
			t.Fatalf("rotate: %v", err)
		}
		tn.relay.dropKeys()
		lose.Store(false)
		tn.relay.takeTrace()
		if _, err := a.d.revoke(bg, c.id); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		h := shortHash(currentHash(t, a.storedKeys()))
		if got, want := tn.relay.takeTrace(), []string{"put " + h, "rotate " + h}; !slices.Equal(got, want) {
			t.Fatalf("steps %q, want %q", got, want)
		}
		if _, active := tn.relay.chainState().Device(c.id); active {
			t.Fatal("the revoke did not land")
		}
		rotatedOnce(t, tn, a)
	})
	t.Run("refused", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta", "gamma")
		a, c := tn.nodes[0], tn.nodes[2]
		var refuse atomic.Bool
		refuse.Store(true)
		tn.relay.setAppendHook(func() *sendAnswer {
			if refuse.Load() {
				return &sendAnswer{code: api.CodeBadRequest}
			}
			return nil
		})
		if err := a.d.rotate(bg); !errors.Is(err, ErrRefused) {
			t.Fatalf("rotate: %v", err)
		}
		_, err := a.d.revoke(bg, c.id)
		if !errors.Is(err, ErrRotateRefused) || !strings.Contains(err.Error(), "revokes included") {
			t.Fatalf("revoke behind a refused rotate: %v", err)
		}
		tn.relay.dropKeys()
		refuse.Store(false)
		tn.relay.takeTrace()
		if err := a.d.chain.ResendRefused(bg); err != nil {
			t.Fatal(err)
		}
		h := shortHash(currentHash(t, a.storedKeys()))
		if got, want := tn.relay.takeTrace(), []string{"put " + h, "rotate " + h}; !slices.Equal(got, want) {
			t.Fatalf("steps %q, want %q", got, want)
		}
		rotatedOnce(t, tn, a)
	})
}

// TestRotationTickDuringRotation checks that a rotation check that runs
// while another rotation is under way does not start a second one once
// that rotation landed.
func TestRotationTickDuringRotation(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	done := make(chan struct{})
	var once sync.Once
	tn.relay.setAppendHook(func() *sendAnswer {
		once.Do(func() {
			// The new key is saved and its rotate is on its way: the check
			// sees a rotation to resume.
			go func() {
				defer close(done)
				a.d.rotationTick(bg)
			}()
			time.Sleep(200 * time.Millisecond)
		})
		return nil
	})
	if err := a.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	<-done
	if n := len(tn.relay.chainState().Rotations(a.id)); n != 1 {
		t.Fatalf("%d rotate links, want 1", n)
	}
}

func TestRotationSchedule(t *testing.T) {
	if got := rotationCheckEvery(7 * day); got != 10*time.Minute {
		t.Fatalf("tick %v", got)
	}
	if got := rotationCheckEvery(time.Minute); got != 15*time.Second {
		t.Fatalf("tick %v", got)
	}
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	tn.relay.setClock(clk.now)
	a, b := tn.nodes[0], tn.nodes[1]
	// beta's start check could run after the clock moves, rotate it and
	// make alpha's rotate lose the append.
	b.stop()
	clk.add(6 * day)
	a.d.rotationTick(bg)
	if r := tn.relay.chainState().Rotations(a.id); len(r) != 0 {
		t.Fatal("rotated after 6 days")
	}
	clk.add(day)
	a.d.rotationTick(bg)
	rotatedOnce(t, tn, a)

	clk.add(2 * day)
	b.start()
	eventually(t, "b to rotate at start", func() bool { return len(b.storedKeys().Enc) == 2 })
	rotatedOnce(t, tn, b)
}

func TestNoRotationInStop(t *testing.T) {
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	tn.relay.setClock(clk.now)
	a := tn.nodes[0]
	// beta's start check could run after the clock moves and rotate it.
	tn.nodes[1].stop()
	a.d.chain.mu.Lock()
	a.d.chain.stops.Self = true
	a.d.chain.mu.Unlock()
	clk.add(8 * day)
	tn.relay.takeTrace()
	a.d.rotationTick(bg)
	if got := tn.relay.takeTrace(); len(got) != 0 {
		t.Fatalf("steps in a stop: %q", got)
	}
	if len(a.storedKeys().Enc) != 1 {
		t.Fatal("a key was generated in a stop")
	}
}

// TestRetiredKeyKeptForLateSenders checks the deletion rule for retired
// keys against chains with and without the rotate that retired them.
func TestRetiredKeyKeptForLateSenders(t *testing.T) {
	self, enc := newSigner(t), newEncKey(t)
	g, err := chain.NewGenesis("acct", self, enc.Public(), "alpha", newSigner(t), t0)
	if err != nil {
		t.Fatal(err)
	}
	before := new(chain.State)
	if err := before.Apply(g, t0); err != nil {
		t.Fatal(err)
	}
	b, err := enc.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	keys := keystore.Keys{Enc: []keystore.StoredEnc{{Key: b, Created: t0}}}
	rotatedAt := t0.Add(7 * day)
	keys, next, err := keys.Rotate(rotatedAt)
	if err != nil {
		t.Fatal(err)
	}
	h := next.Public().Hash()
	r, err := chain.Append(before, self, chain.Body{Type: chain.TypeRotate, EncHash: &h}, rotatedAt)
	if err != nil {
		t.Fatal(err)
	}
	after := before.Clone()
	if err := after.Apply(r, rotatedAt); err != nil {
		t.Fatal(err)
	}
	old := enc.Public().KeyID()
	retention := chain.MaxKeyAge + envelope.Freshness + envelope.MaxSkew
	seenAt := map[string]int64{keyName(old): rotatedAt.Unix()}
	late := map[string]int64{keyName(old): t0.Add(30 * day).Unix()}

	for _, c := range []struct {
		name     string
		st       *chain.State
		replaced map[string]int64
		now      time.Time
		drop     bool
	}{
		{"just before the end", after, seenAt, t0.Add(retention - time.Second), false},
		{"at the end", after, seenAt, t0.Add(retention), true},
		{"named by a chain the rotate has not reached", before, nil, t0.Add(30 * day), false},
		{"no replacement time recorded", after, nil, t0.Add(30 * day), false},
		{"replaced 30 days late, just before the end", after, late, t0.Add(30*day + envelope.Freshness + envelope.MaxSkew - time.Second), false},
		{"replaced 30 days late, at the end", after, late, t0.Add(30*day + envelope.Freshness + envelope.MaxSkew), true},
	} {
		dropped := keys.Without(expiredKeys(c.st, self.ID(), keys, c.replaced, c.now))
		_, kept := dropped.Lookup(old)
		if kept == c.drop {
			t.Errorf("%s: old key kept %v", c.name, kept)
		}
		if _, ok := dropped.Lookup(next.Public().KeyID()); !ok {
			t.Errorf("%s: current key dropped", c.name)
		}
	}

	// A key no link names yet is kept for as long as one built while it was
	// current could make senders use it.
	keys2, _, err := keys.Rotate(rotatedAt.Add(day))
	if err != nil {
		t.Fatal(err)
	}
	unnamed := next.Public().KeyID()
	at := rotatedAt.Add(day + retention)
	if _, ok := keys2.Without(expiredKeys(before, self.ID(), keys2, nil, at.Add(-time.Second))).Lookup(unnamed); !ok {
		t.Error("an unnamed key was dropped early")
	}
	if _, ok := keys2.Without(expiredKeys(before, self.ID(), keys2, nil, at)).Lookup(unnamed); ok {
		t.Error("an unnamed key was kept past its end")
	}
}

// TestControlOpensAfterLateRotation has a rotate land 30 days after the
// key it replaces was set: a control envelope sealed to the old key before
// the rotation reached its sender still opens in the week after.
func TestControlOpensAfterLateRotation(t *testing.T) {
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	tn.relay.setClock(clk.now)
	a, b := tn.nodes[0], tn.nodes[1]
	b.stop()
	clk.add(30 * day)
	b.start() // overdue, so it rotates at start
	eventually(t, "b to rotate", func() bool { return len(b.storedKeys().Enc) == 2 })
	rotatedOnce(t, tn, b)
	b.seesKey(b.id, currentHash(t, b.storedKeys()))
	b.d.pruneKeys()

	clk.add(envelope.Freshness + envelope.MaxSkew - time.Minute)
	seq, head := tn.head()
	sentAt := clk.now().Add(-time.Minute)
	e := a.sealMsg(b, envelope.ControlSession, envelope.ControlSession, 1, envelope.Message{}, seq, head, sentAt)
	b.d.pruneKeys()
	if _, ok := b.storedKeys().Lookup(b.enc.Public().KeyID()); !ok {
		t.Fatal("the old key was deleted within a week of the rotation landing")
	}
	tn.relay.inject(b.id, e)
	eventually(t, "b to take the envelope", func() bool { return tn.relay.ackedUpTo(b.id) > 0 })
	if ws := b.warnings(warnOpenFailed); len(ws) != 0 {
		t.Fatalf("warnings %+v", ws)
	}

	clk.add(time.Minute)
	b.d.pruneKeys()
	if _, ok := b.storedKeys().Lookup(b.enc.Public().KeyID()); ok {
		t.Fatal("the old key was kept past its end")
	}
}

func newEncKey(t *testing.T) *devicekey.EncKey {
	t.Helper()
	k, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestQueuedForOldKeyOpensAfterRotation(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	var open atomic.Bool
	var mu sync.Mutex
	var posted []envelope.Header
	tn.relay.sendHook = func(_ devicekey.ID, e envelope.Envelope) *sendAnswer {
		if !open.Load() {
			return &sendAnswer{code: api.CodeUnavailable}
		}
		if h, err := envelope.PeekHeader(e); err == nil {
			mu.Lock()
			posted = append(posted, h)
			mu.Unlock()
		}
		return nil
	}
	send(t, a, sa.ID, sb.ID, "sealed to the old key")
	if err := b.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	newKey := currentHash(t, b.storedKeys())
	a.seesKey(b.id, newKey)
	open.Store(true)
	eventually(t, "the old message at b", func() bool { return b.unread(sb.ID) == 1 })
	send(t, a, sa.ID, sb.ID, "sealed to the new key")
	eventually(t, "both messages at b", func() bool { return b.unread(sb.ID) == 2 })
	if got := texts(readAll(t, b, sb.ID)); !slices.Equal(got, []string{"sealed to the old key", "sealed to the new key"}) {
		t.Fatalf("texts %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(posted) != 2 || posted[0].ToKey == posted[1].ToKey || posted[1].ToKey != devicekey.KeyID(newKey[:8]) {
		t.Fatalf("headers %+v", posted)
	}
	if len(b.warnings(warnOpenFailed)) != 0 {
		t.Fatal("an envelope did not open")
	}
}

func TestSealsToFetchedKey(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	if err := b.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	newKey := currentHash(t, b.storedKeys())
	a.seesKey(b.id, newKey)
	wrong := newEnc(t)
	tn.relay.setKeyHooks(nil, func(devicekey.EncHash) (devicekey.EncPublic, *sendAnswer) { return wrong, nil })
	posts := tn.relay.sendCount()
	res := send(t, a, sa.ID, sb.ID, "first")
	if res.Status != SendHeld || !res.Queued {
		t.Fatalf("result %+v", res)
	}
	if tn.relay.sendCount() != posts {
		t.Fatal("an envelope was posted")
	}
	if held := heldRows(t, a, b.id); len(held) != 1 || held[0].Reason != store.HeldKeyUnavailable || held[0].ID != res.ID {
		t.Fatalf("held %+v", held)
	}
	if ws := a.warnings(warnKeyUnavailable); len(ws) != 1 || ws[0].Subject != b.id.String() || !relayDriven[warnKeyUnavailable] {
		t.Fatalf("warnings %+v", ws)
	}
	if _, ok, _ := a.d.store.PeerKey(newKey); ok {
		t.Fatal("the wrong key was stored")
	}

	// Once the key can be fetched, held text goes first.
	tn.relay.setKeyHooks(nil, nil)
	if res := send(t, a, sa.ID, sb.ID, "second"); res.Status == SendHeld {
		t.Fatalf("result %+v", res)
	}
	eventually(t, "both messages at b", func() bool { return b.unread(sb.ID) == 2 })
	if got := texts(readAll(t, b, sb.ID)); !slices.Equal(got, []string{"first", "second"}) {
		t.Fatalf("texts %q", got)
	}
	if _, ok, _ := a.d.store.PeerKey(newKey); !ok {
		t.Fatal("the fetched key was not kept")
	}
}

func TestHeldForOverdueKeyThenSent(t *testing.T) {
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	tn.relay.setClock(clk.now)
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	b.stop()
	clk.add(8*day + time.Minute)
	r1 := send(t, a, sa.ID, sb.ID, "first")
	r2 := send(t, a, sa.ID, sb.ID, "second")
	if r1.Status != SendHeld || r2.Status != SendHeld {
		t.Fatalf("results %+v %+v", r1, r2)
	}
	held := heldRows(t, a, b.id)
	if len(held) != 2 || held[0].ID != r1.ID || held[0].Reason != store.HeldKeyAge {
		t.Fatalf("held %+v", held)
	}
	if row, ok, err := a.d.store.SignedByID(r1.ID); err != nil || !ok || row.Status != store.SignedHeld {
		t.Fatalf("listed %+v %v %v", row, ok, err)
	}

	sealedAfter := clk.now().UTC().Truncate(time.Second)
	b.start() // overdue, so it rotates at start
	eventually(t, "the held messages at b", func() bool { return b.unread(sb.ID) == 2 })
	if got := texts(readAll(t, b, sb.ID)); !slices.Equal(got, []string{"first", "second"}) {
		t.Fatalf("texts %q", got)
	}
	if n, _, _ := a.d.store.HeldCount(b.id); n != 0 {
		t.Fatalf("%d still held", n)
	}
	for _, id := range []string{r1.ID, r2.ID} {
		row, ok, err := a.d.store.SignedByID(id)
		if err != nil || !ok || row.Status == store.SignedHeld || row.Form != store.FormText || row.Lane != store.LaneText ||
			row.SigHash == (envelope.SigHash{}) || row.SentAt.Before(sealedAfter) {
			t.Fatalf("record %+v %v %v", row, ok, err)
		}
	}
}

func TestHeldExpires(t *testing.T) {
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
	r1 := send(t, a, sa.ID, sb.ID, "stale")
	if r1.Status != SendHeld {
		t.Fatalf("result %+v", r1)
	}
	b.stop()
	clk.add(store.HeldOutExpiry + time.Minute)
	tn.relay.setKeyHooks(nil, nil)
	r2 := send(t, a, sa.ID, sb.ID, "fresh")
	if r2.Status != SendSent {
		t.Fatalf("result %+v", r2)
	}
	if row, ok, err := a.d.store.SignedByID(r1.ID); err != nil || !ok || row.Status != store.SignedExpired {
		t.Fatalf("held record %+v %v %v", row, ok, err)
	}
	b.start()
	eventually(t, "the fresh message at b", func() bool { return b.unread(sb.ID) == 1 })
	if got := texts(readAll(t, b, sb.ID)); !slices.Equal(got, []string{"fresh"}) {
		t.Fatalf("texts %q", got)
	}
}

func TestHeldCap(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	if err := b.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	a.seesKey(b.id, currentHash(t, b.storedKeys()))
	tn.relay.setKeyHooks(nil, notFoundKey)
	for i := range store.MaxHeldOut {
		if res := send(t, a, sa.ID, sb.ID, "held "+strings.Repeat("x", i+1)); res.Status != SendHeld {
			t.Fatalf("result %+v", res)
		}
	}
	err := sendErr(t, a, sa.ID, sb.ID, "one too many")
	if !strings.Contains(err.Error(), "256 messages") {
		t.Fatalf("error %q", err)
	}
	if n, _, _ := a.d.store.HeldCount(b.id); n != store.MaxHeldOut {
		t.Fatalf("%d held", n)
	}
}

func TestRotateTestIntervalLoopbackOnly(t *testing.T) {
	for _, c := range []struct {
		relay, value string
		want         time.Duration
		err          bool
	}{
		{"http://127.0.0.1:8080", "", 7 * day, false},
		{"http://127.0.0.1:8080", "90s", 90 * time.Second, false},
		{"http://[::1]:8080", "2m", 2 * time.Minute, false},
		{"https://relay.example", "90s", 7 * day, false},
		{"https://relay.example", "nonsense", 7 * day, false},
		{"http://127.0.0.1:8080", "nonsense", 0, true},
		{"http://127.0.0.1:8080", "-1m", 0, true},
	} {
		got, err := rotationInterval(c.relay, c.value)
		if (err != nil) != c.err || err == nil && got != c.want {
			t.Errorf("%s %q: %v, %v", c.relay, c.value, got, err)
		}
	}
}

func TestSquattedPendingKeyReplaced(t *testing.T) {
	for _, viaAdd := range []bool{false, true} {
		name := "rotate"
		if viaAdd {
			name = "add"
		}
		t.Run(name, func(t *testing.T) { testSquattedPendingKey(t, viaAdd) })
	}
}

// testSquattedPendingKey has beta name alpha's uploaded rotation key
// first, in its own rotate or in a device it adds.
func testSquattedPendingKey(t *testing.T, viaAdd bool) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	var fail atomic.Bool
	fail.Store(true)
	tn.relay.setAppendHook(func() *sendAnswer {
		if fail.Load() {
			return &sendAnswer{code: api.CodeUnavailable}
		}
		return nil
	})
	if err := a.d.rotate(bg); !errors.Is(err, ErrPending) {
		t.Fatalf("rotate: %v", err)
	}
	pending, err := a.storedKeys().Current()
	if err != nil {
		t.Fatal(err)
	}
	squatted := pending.Public().Hash()
	fail.Store(false)
	body, subject := chain.Body{Type: chain.TypeRotate, EncHash: &squatted}, b.id
	if viaAdd {
		joiner := newSigner(t)
		body = chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: joiner.PublicKey(), Enc: pending.Public(), Name: "delta", Kind: chain.KindDevice}}
		subject = joiner.ID()
	}
	l, err := chain.Append(tn.relay.chainState(), b.signer, body, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(l, true)
	eventually(t, "alpha to see beta's link", func() bool { return a.d.chain.State().EncReserved(squatted) })

	if err := a.d.rotate(bg); err != nil {
		t.Fatalf("rotate after the squat: %v", err)
	}
	fresh := currentHash(t, a.storedKeys())
	if fresh == squatted || tn.chainKey(a.id) != fresh {
		t.Fatal("the rotation did not land a fresh key")
	}
	if _, ok := a.storedKeys().Lookup(devicekey.KeyID(squatted[:8])); !ok {
		t.Fatal("the squatted key was deleted instead of retired")
	}
	ws := a.warnings(warnKeySquatted)
	if len(ws) != 1 || ws[0].Subject != subject.String() || relayDriven[warnKeySquatted] ||
		!strings.Contains(ws[0].Detail, "revoke device "+subject.String()) {
		t.Fatalf("warnings %+v", ws)
	}
	if viaAdd && strings.Contains(ws[0].Detail, b.id.String()) {
		t.Fatalf("the alarm names the approving device: %s", ws[0].Detail)
	}
	want := fmt.Sprintf("device %[1]s signed a link naming the encryption key this device uploaded for its rotation; "+
		"before it was named, only this device and the relay held that key, and on this device any process running as the same user can read the key file, "+
		"so the key of device %[1]s is in other hands and the relay or such a process passed the key on; revoke device %[1]s from another device", subject)
	if viaAdd {
		want = fmt.Sprintf("device %[1]s was added to the device list with the encryption key this device uploaded for its rotation; "+
			"only this device and the relay held that key, and on this device any process running as the same user can read the key file, "+
			"so the relay or such a process passed it to device %[1]s; revoke device %[1]s from another device", subject)
	}
	if ws[0].Detail != want {
		t.Fatalf("alarm text\n%s\nwant\n%s", ws[0].Detail, want)
	}
}

func TestPruneWhileTokenRefused(t *testing.T) {
	t.Setenv(envRotation, "4s") // a rotation check, and so a prune, every second
	tn := newNet(t, "alpha")
	n := tn.nodes[0]
	n.stop()
	old := newEncKey(t)
	b, err := old.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	// Unnamed, so it may be deleted at Retired + 8 days + keyRetention.
	retired := time.Now().Add(-chain.MaxKeyAge - keyRetention + 4*time.Second).UTC()
	keys := n.storedKeys()
	keys.Enc = append([]keystore.StoredEnc{{Key: b, Created: retired.Add(-day), Retired: retired}}, keys.Enc...)
	dirs := paths.Dirs{Data: filepath.Dir(n.dbPath), Config: t.TempDir(), Runtime: t.TempDir()}
	ks := keystore.FileStore{Path: dirs.KeysFile()}
	if err := ks.Save(keys); err != nil {
		t.Fatal(err)
	}
	creds := paths.Credentials{Relay: tn.relay.srv.URL, Account: tn.account, DeviceID: n.id, DeviceToken: newToken()}
	if err := paths.SaveCredentials(dirs, creds); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(bg)
	done := make(chan error, 1)
	t.Chdir(t.TempDir()) // Run changes the working directory
	go func() { done <- Run(ctx, dirs) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("daemon: %v", err)
		}
	}()
	stored := func() bool {
		k, err := ks.Load()
		if err != nil {
			t.Fatal(err)
		}
		_, ok := k.Lookup(old.Public().KeyID())
		return ok
	}
	eventually(t, "the token-refused state", func() bool {
		var st Status
		code, _ := call(t, dirs.DaemonSocket(), "GET", "/status", nil, &st)
		return code == 200 && st.State == StateTokenRevoked
	})
	if !stored() {
		t.Fatal("the key was deleted before it expired")
	}
	eventually(t, "the expired key to be deleted", func() bool { return !stored() })
}

func TestKeyUnavailableLogThrottled(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	if err := b.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	a.seesKey(b.id, currentHash(t, b.storedKeys()))
	tn.relay.setKeyHooks(nil, notFoundKey)
	for i := range 5 {
		if res := send(t, a, sa.ID, sb.ID, fmt.Sprintf("held %d", i)); res.Status != SendHeld {
			t.Fatalf("result %+v", res)
		}
	}
	lines := 0
	for l := range strings.Lines(a.log.String()) {
		if strings.Contains(l, b.id.String()) && (strings.Contains(l, "key_unavailable") || strings.Contains(l, "fetch")) {
			lines++
		}
	}
	if lines != 1 {
		t.Fatalf("%d log lines for 5 failed key fetches:\n%s", lines, a.log.String())
	}
}

func TestStopDuringKeyFetchLeavesTextUnsealed(t *testing.T) {
	// setup has beta rotate, so alpha must fetch its key, and returns a
	// key hook that sets a stop on alpha before the relay answers.
	setup := func(t *testing.T) (*testNet, *node, *node, string, string, func(devicekey.EncHash) (devicekey.EncPublic, *sendAnswer)) {
		tn := newNet(t, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		if err := b.d.rotate(bg); err != nil {
			t.Fatal(err)
		}
		a.seesKey(b.id, currentHash(t, b.storedKeys()))
		return tn, a, b, sa.ID, sb.ID, func(devicekey.EncHash) (devicekey.EncPublic, *sendAnswer) {
			a.d.chain.mu.Lock()
			a.d.chain.stops.Self = true
			a.d.chain.mu.Unlock()
			return nil, nil
		}
	}
	t.Run("send", func(t *testing.T) {
		tn, a, _, sa, sb, stopHook := setup(t)
		tn.relay.setKeyHooks(nil, stopHook)
		posts := tn.relay.sendCount()
		if err := sendErr(t, a, sa, sb, "sent while a stop is set"); !errors.Is(err, errStopped) {
			t.Fatalf("send: %v", err)
		}
		if tn.relay.sendCount() != posts {
			t.Fatal("an envelope was posted")
		}
		if due, err := a.d.store.DueOut(time.Now().Add(time.Hour)); err != nil || len(due) != 0 {
			t.Fatalf("queued %+v %v", due, err)
		}
	})
	t.Run("held", func(t *testing.T) {
		tn, a, b, sa, sb, stopHook := setup(t)
		tn.relay.setKeyHooks(nil, notFoundKey)
		if res := send(t, a, sa, sb, "held"); res.Status != SendHeld {
			t.Fatalf("result %+v", res)
		}
		tn.relay.setKeyHooks(nil, stopHook)
		a.d.flushHeld(bg)
		if n, _, _ := a.d.store.HeldCount(b.id); n != 1 {
			t.Fatalf("%d held, want 1", n)
		}
	})
}

func TestHeldSealedDespiteCheckpointFailure(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	if err := b.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	a.seesKey(b.id, currentHash(t, b.storedKeys()))
	tn.relay.setKeyHooks(nil, notFoundKey)
	if res := send(t, a, sa.ID, sb.ID, "held"); res.Status != SendHeld {
		t.Fatalf("result %+v", res)
	}
	// A reader on another connection keeps the checkpoint from truncating
	// the WAL.
	db, err := sql.Open("sqlite", a.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	reader, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := reader.QueryRow("SELECT count(*) FROM held_out").Scan(&n); err != nil || n != 1 {
		t.Fatalf("held rows %d %v", n, err)
	}
	tn.relay.setKeyHooks(nil, nil)
	res, err := a.d.send(bg, SendReq{FromSession: sa.ID, To: sb.ID, Text: "new"})
	_ = reader.Rollback()
	if err != nil || res.Status != SendQueued {
		t.Fatalf("send after a failed checkpoint: %+v %v", res, err)
	}
	if !strings.Contains(a.log.String(), "cannot checkpoint") {
		t.Fatal("the checkpoint did not fail; the test does not force it")
	}
	eventually(t, "both messages at b", func() bool { return b.unread(sb.ID) == 2 })
	if got := texts(readAll(t, b, sb.ID)); !slices.Equal(got, []string{"held", "new"}) {
		t.Fatalf("texts %q", got)
	}
}
