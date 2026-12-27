package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
)

// slowRetries has n retry only when released: its own backoff outlasts
// every test.
func slowRetries(c *config) {
	c.retryBase = time.Hour
	c.releaseSpread = time.Millisecond
}

// refusals answers with code until open is set and counts the tries.
type refusals struct {
	open  atomic.Bool
	tries atomic.Int64
}

func (r *refusals) refused() bool {
	r.tries.Add(1)
	return !r.open.Load()
}

// reconnect drops the streams of tn and waits until n has released what
// waited.
func reconnect(t *testing.T, tn *testNet, n *node) {
	t.Helper()
	_, before := n.d.releases.times()
	tn.relay.srv.CloseClientConnections()
	eventually(t, "a release after the stream dropped", func() bool {
		_, last := n.d.releases.times()
		return last.After(before)
	})
}

func (r *releaser) times() (connected, last time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.connected, r.last
}

func (w *ownWaits[K]) len() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.began)
}

// waiting returns the only envelope in n's outbox, due or not.
func (n *node) waiting() (store.Outgoing, bool) {
	out, err := n.d.store.DueOut(time.Now().Add(time.Hour))
	if err != nil || len(out) != 1 {
		return store.Outgoing{}, false
	}
	return out[0], true
}

// TestReconnectReleases has a refused post, upload or download wait, then
// drops the stream: without a retry_after it goes out on the reconnect, and
// with one it stays.
func TestReconnectReleases(t *testing.T) {
	// start makes something wait behind r and returns the network, the node
	// it waits on and whether it went through.
	type start func(t *testing.T, r *refusals, retryAfter int) (*testNet, *node, func() bool)
	for name, start := range map[string]start{
		"messages": func(t *testing.T, r *refusals, retryAfter int) (*testNet, *node, func() bool) {
			tn, a, sa, b, sb := newPair(t, slowRetries)
			tn.relay.setSendHook(func(devicekey.ID, envelope.Envelope) *sendAnswer {
				if r.refused() {
					return &sendAnswer{code: api.CodeUnavailable, retryAfter: retryAfter}
				}
				return nil
			})
			for _, s := range []string{"one", "two", "three"} {
				send(t, a, sa.ID, sb.ID, s)
			}
			return tn, a, func() bool {
				if b.unread(sb.ID) != 3 {
					return false
				}
				if got := texts(readAll(t, b, sb.ID)); !slices.Equal(got, []string{"one", "two", "three"}) {
					t.Errorf("order %q", got)
				}
				return true
			}
		},
		"link messages": func(t *testing.T, r *refusals, retryAfter int) (*testNet, *node, func() bool) {
			p := newLinkPair(t, slowRetries)
			id := p.active(false, false)
			p.xl.setHook(func(step string, dev devicekey.ID) *linkAnswer {
				if step == api.LinkStepMessages && dev == p.na.id && r.refused() {
					return &linkAnswer{code: api.CodeUnavailable, retryAfter: retryAfter}
				}
				return nil
			})
			for _, s := range []string{"one", "two"} {
				if _, err := p.send(p.na, p.sa, id, s); err != nil {
					t.Fatal(err)
				}
			}
			return p.a, p.na, func() bool {
				if p.nb.unread(p.sb.ID) != 2 {
					return false
				}
				if got := texts(readLink(t, p.nb, p.sb)); !slices.Equal(got, []string{"one", "two"}) {
					t.Errorf("order %q", got)
				}
				return true
			}
		},
		"uploads": func(t *testing.T, r *refusals, retryAfter int) (*testNet, *node, func() bool) {
			tn, a, sa, b, sb := newPair(t, slowRetries)
			tn.relay.blobs.setHooks(func() *sendAnswer {
				if r.refused() {
					return &sendAnswer{code: api.CodeUnavailable, retryAfter: retryAfter}
				}
				return nil
			}, nil)
			sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "f.txt", []byte("f")))
			return tn, a, func() bool { return b.unread(sb.ID) == 1 }
		},
		"downloads": func(t *testing.T, r *refusals, retryAfter int) (*testNet, *node, func() bool) {
			tn, a, sa, b, sb := newPair(t, slowRetries)
			tn.relay.blobs.setHooks(nil, func(ct []byte) ([]byte, *sendAnswer) {
				if r.refused() {
					return nil, &sendAnswer{code: api.CodeUnavailable, retryAfter: retryAfter}
				}
				return ct, nil
			})
			sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "f.txt", []byte("f")))
			return tn, b, func() bool { return b.unread(sb.ID) == 1 }
		},
	} {
		// The first post of a message is made within the send, a second one
		// by the sender loop.
		tries := int64(1)
		if strings.HasSuffix(name, "messages") {
			tries = 2
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var r refusals
			tn, n, through := start(t, &r, 0)
			eventually(t, "the refusals", func() bool { return r.tries.Load() == tries })
			waitsRecorded(t, n)
			r.open.Store(true)
			time.Sleep(200 * time.Millisecond)
			if r.tries.Load() != tries {
				t.Fatal("a try before the reconnect")
			}
			reconnect(t, tn, n)
			eventually(t, "what waited", through)
		})
		t.Run(name+" after retry_after", func(t *testing.T) {
			t.Parallel()
			var r refusals
			tn, n, _ := start(t, &r, 3600)
			eventually(t, "the refusals", func() bool { return r.tries.Load() == tries })
			// An upload's wait is in no table, so a moment has to do.
			stored := name != "uploads"
			if stored {
				eventually(t, "the wait to be stored", func() bool { return longWaits(t, n) })
			} else {
				time.Sleep(time.Second)
			}
			r.open.Store(true)
			reconnect(t, tn, n)
			w := n.d.releases
			eventually(t, "the release to be taken", func() bool { return len(w.outbox)+len(w.uploads)+len(w.fetches) == 0 })
			time.Sleep(time.Second)
			if stored && !longWaits(t, n) {
				t.Error("the stored wait was cut short")
			}
			if got := r.tries.Load(); got != tries {
				t.Fatalf("%d tries, want none before retry_after", got-tries)
			}
		})
		if strings.HasSuffix(name, "messages") {
			continue // they wait out the retry_after alone
		}
		t.Run(name+" after a short retry_after", func(t *testing.T) {
			t.Parallel()
			var r refusals
			tn, n, through := start(t, &r, 1)
			eventually(t, "the refusal", func() bool { return r.tries.Load() == tries })
			r.open.Store(true)
			time.Sleep(1500 * time.Millisecond)
			if r.tries.Load() != tries {
				t.Fatal("a try before the reconnect")
			}
			reconnect(t, tn, n)
			within(t, fileRetryBase/2, "the file", through)
		})
	}
}

// TestReconnectSparesCutTransfer cuts a transfer halfway: the relay counted
// it, so the next one waits out its backoff in spite of a reconnect. The
// wait counts from the end of the transfer, which ran longer than it.
func TestReconnectSparesCutTransfer(t *testing.T) {
	for _, name := range []string{"upload", "download"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var clk testClock
			tn, a, sa, b, sb := newPair(t, func(c *config) { slowRetries(c); withClock(&clk)(c) })
			n, blobs := a, tn.relay.blobs
			var r refusals
			r.open.Store(true) // it only counts
			transfer := func() { clk.add(2 * fileRetryBase); r.refused() }
			if name == "download" {
				n = b
				blobs.setHooks(nil, func(ct []byte) ([]byte, *sendAnswer) { transfer(); return ct, nil })
				blobs.cutGets.Store(true)
			} else {
				blobs.setHooks(func() *sendAnswer { transfer(); return nil }, nil)
				blobs.cutPuts.Store(true)
			}
			sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "f.txt", []byte(strings.Repeat("f", 1000))))
			eventually(t, "the transfer", func() bool { return r.tries.Load() == 1 })
			time.Sleep(time.Second) // several passes of the loop
			if got := r.tries.Load(); got != 1 {
				t.Fatalf("%d transfers before the reconnect, want the second one to wait", got)
			}
			blobs.cutGets.Store(false)
			blobs.cutPuts.Store(false)
			reconnect(t, tn, n)
			time.Sleep(time.Second)
			if got := r.tries.Load(); got != 1 {
				t.Fatalf("%d transfers, want the second one to wait", got)
			}
		})
	}
}

// An upload that found no network goes out on the reconnect.
func TestReconnectReleasesUndialledUpload(t *testing.T) {
	t.Parallel()
	var down atomic.Bool
	tn, a, sa, b, sb := newPair(t, func(c *config) {
		slowRetries(c)
		rc, err := relay.New(c.creds.Relay, c.creds.DeviceToken, &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if down.Load() {
					return nil, errors.New("no route to host")
				}
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}}})
		if err != nil {
			t.Fatal(err)
		}
		c.relay = rc
	})
	a.knows(sb.ID)
	down.Store(true)
	tn.relay.srv.CloseClientConnections()
	sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "f.txt", []byte("f")))
	time.Sleep(time.Second)
	down.Store(false)
	within(t, 25*time.Second, "the file", func() bool { return b.unread(sb.ID) == 1 })
}

// longWaits reports whether n stores a wait of more than half an hour.
func longWaits(t *testing.T, n *node) bool {
	t.Helper()
	var waits int
	dbQuery(t, n, `SELECT count(*) FROM (SELECT next_try FROM outbox UNION ALL SELECT next_try FROM xlink_outbox
		UNION ALL SELECT next_try FROM inbox_files) WHERE next_try > unixepoch() + 1800`, &waits)
	return waits > 0
}

// waitsRecorded waits until n has recorded that something waits out its own
// backoff. Uploads keep it inside their loop, so a moment has to do.
func waitsRecorded(t *testing.T, n *node) {
	t.Helper()
	r := n.d.releases
	for end := time.Now().Add(500 * time.Millisecond); r.out.len()+r.files.len() == 0 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOwnWaitsTake(t *testing.T) {
	var w ownWaits[string]
	w.set("own", true, time.Now())
	w.set("relay", true, time.Now())
	w.set("relay", false, time.Now())
	at := time.Now().Add(time.Nanosecond)
	time.Sleep(time.Millisecond)
	w.set("later", true, time.Now()) // tried on the new connection
	if got := w.take(at); !slices.Equal(got, []string{"own"}) {
		t.Fatalf("took %q", got)
	}
	if got := w.take(time.Now().Add(time.Second)); !slices.Equal(got, []string{"later"}) {
		t.Fatalf("then took %q", got)
	}
}

// gate forwards TCP to a server while it is up. Going down closes the open
// connections, whatever was under way.
type gate struct {
	net.Listener
	mu    sync.Mutex
	down  bool
	conns []net.Conn
}

func newGate(t *testing.T, addr string) *gate {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := &gate{Listener: l}
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", addr)
			if err != nil {
				_ = in.Close()
				continue
			}
			g.mu.Lock()
			if g.down {
				_, _ = in.Close(), out.Close()
				g.mu.Unlock()
				continue
			}
			g.conns = append(g.conns, in, out)
			g.mu.Unlock()
			for _, p := range [][2]net.Conn{{in, out}, {out, in}} {
				go func() {
					_, _ = io.Copy(p[0], p[1])
					_, _ = p[0].Close(), p[1].Close()
				}()
			}
		}
	}()
	t.Cleanup(func() { _ = l.Close(); g.set(true) })
	return g
}

func (g *gate) set(down bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.down = down
	if down {
		for _, c := range g.conns {
			_ = c.Close()
		}
		g.conns = nil
	}
}

// gatedNet is a net whose nodes reach the relay through a gate, with the
// relay client's own transport.
func gatedNet(t *testing.T, tweak func(*config), names ...string) (*testNet, *gate) {
	t.Helper()
	var g *gate
	tn := newNetWith(t, func(c *config) {
		if g != nil {
			rc, err := relay.New("http://"+g.Addr().String(), c.creds.DeviceToken, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.relay = rc
		}
		tweak(c)
	}, names...)
	g = newGate(t, tn.relay.srv.Listener.Addr().String())
	for _, n := range tn.nodes {
		n.restart()
	}
	return tn, g
}

// A control envelope that failed for want of a network goes out on the
// reconnect as text does.
func TestReconnectReleasesControl(t *testing.T) {
	t.Parallel()
	tn, g := gatedNet(t, slowRetries, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	eventually(t, "alpha's stream", func() bool { return a.d.status().Connected })
	g.set(true)
	before := tn.relay.controlCount(a.id)
	st := a.d.chain.State()
	if err := a.d.store.Update(func(tx *store.Tx) error { return a.d.sealControl(tx, st, b.id, envelope.Message{}) }); err != nil {
		t.Fatal(err)
	}
	a.d.wakeSender()
	eventually(t, "a failed post", func() bool { o, ok := a.waiting(); return ok && o.Attempts == 1 })
	if n := tn.relay.controlCount(a.id); n != before {
		t.Fatal("a control envelope got through while the network was down")
	}
	g.set(false)
	within(t, 40*time.Second, "the control envelope", func() bool { return tn.relay.controlCount(a.id) > before })
}

// A message at the longest backoff goes out once the stream is back, however
// long the network was away.
func TestLongOutage(t *testing.T) {
	t.Parallel()
	tn, g := gatedNet(t, slowRetries, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	eventually(t, "alpha's stream", func() bool { return a.d.status().Connected })
	a.knows(sb.ID)
	g.set(true)
	send(t, a, sa.ID, sb.ID, "from the tunnel")
	var o store.Outgoing
	eventually(t, "the longest wait", func() (ok bool) { o, ok = a.waiting(); return ok && o.Attempts == 2 })
	if wait := time.Until(o.NextTry); wait < maxBackoff-time.Minute {
		t.Fatalf("the message waits %v, want about %v", wait, maxBackoff)
	}
	time.Sleep(5 * time.Second) // several rounds of the stream fail
	g.set(false)
	start := time.Now()
	within(t, 40*time.Second, "the message", func() bool { return b.unread(sb.ID) > 0 })
	t.Logf("delivered %v after the network came back", time.Since(start))
}

// A post still under way when the stream connects began without a network,
// so its failure does not hold the message back either.
func TestReleaseCoversPostUnderWay(t *testing.T) {
	t.Parallel()
	tn, a, sa, b, sb := newPair(t, slowRetries)
	eventually(t, "alpha's stream", func() bool { return a.d.status().Connected })
	var tries atomic.Int64
	held, goOn := make(chan struct{}), make(chan struct{})
	tn.relay.setSendHook(func(devicekey.ID, envelope.Envelope) *sendAnswer {
		switch tries.Add(1) {
		case 1:
			return &sendAnswer{code: api.CodeInternal}
		case 2:
			close(held)
			<-goOn
			return &sendAnswer{code: api.CodeInternal}
		}
		return nil
	})
	send(t, a, sa.ID, sb.ID, "held")
	<-held
	before, _ := a.d.releases.times()
	a.d.mu.Lock()
	cancel := a.d.cancelStream
	a.d.mu.Unlock()
	cancel()
	eventually(t, "a new stream", func() bool { connected, _ := a.d.releases.times(); return connected.After(before) })
	close(goOn)
	eventually(t, "the message", func() bool { return b.unread(sb.ID) > 0 })
}

// TestFlappingNetwork sends while the network is up for a while and down
// for a while: every message arrives once and in order.
func TestFlappingNetwork(t *testing.T) {
	t.Parallel()
	tn, g := gatedNet(t, func(c *config) { c.releaseSpread = 100 * time.Millisecond }, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	eventually(t, "both streams", func() bool { return a.d.status().Connected && b.d.status().Connected })
	a.knows(sb.ID)
	var want []string
	for i := range 20 {
		g.set(i%2 == 1)
		for j := range 3 {
			text := fmt.Sprintf("message %d.%d", i, j)
			// A send needs the session list, which can be too old while the
			// network is down; then it is refused and nothing is queued.
			if _, err := a.d.send(bg, SendReq{FromSession: sa.ID, To: sb.ID, Text: text}); err == nil {
				want = append(want, text)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	g.set(false)
	if len(want) < 15 {
		t.Fatalf("only %d messages were taken", len(want))
	}
	var got []string
	for end := time.Now().Add(60 * time.Second); len(got) < len(want); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d of %d messages after a minute", len(got), len(want))
		}
		if b.unread(sb.ID) > 0 {
			got = append(got, texts(readAll(t, b, sb.ID))...)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if n := b.unread(sb.ID); n != 0 {
		t.Fatalf("%d messages too many", n)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
	if ws := b.warnings(warnCounterGap); len(ws) != 0 {
		t.Fatalf("counter gaps: %+v", ws)
	}
}

// An attempt that never reached the relay is not recorded as a post, while
// pings and reconnects go on around it.
func TestUnreachableRelayRecordsNoPost(t *testing.T) {
	t.Parallel()
	clk := &testClock{}
	tn, g := gatedNet(t, func(c *config) { slowRetries(c); c.now = clk.now }, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	eventually(t, "alpha's stream", func() bool { return a.d.status().Connected })
	a.knows(sb.ID)
	clk.pin()     // the session list does not age
	_ = g.Close() // nothing takes a connection any more
	g.set(true)
	eventually(t, "the stream to end", func() bool { return !a.d.status().Connected })
	a.d.networkChanged()
	res := send(t, a, sa.ID, sb.ID, "unsent")
	eventually(t, "a retry", func() bool { o, ok := a.waiting(); return ok && o.Attempts == 2 })
	row, _, err := a.d.store.SignedByID(res.ID)
	if err != nil || !row.FirstPostAt.IsZero() {
		t.Fatalf("first post %v, %v, though nothing reached the relay", row.FirstPostAt, err)
	}
}
