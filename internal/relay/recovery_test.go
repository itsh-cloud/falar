package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/envelope"
)

// scale is what these tests divide the real limits by.
const scale = 10

// scaledTiming returns the real limits, scaled.
func scaledTiming() timing {
	t := defaultTiming
	t.connect /= scale
	t.silence /= scale
	t.check /= scale
	t.backoffMin /= scale
	t.backoffMax /= scale
	t.pollGap /= scale
	t.pollWait = 1
	return t
}

// flaky forwards TCP to a server. cut makes the open connections silent, as
// a change of network does: nothing arrives any more and nothing is closed.
type flaky struct {
	net.Listener
	mu   sync.Mutex
	dead []chan struct{}
	n    int
	down bool
	lost bool
	// dials is when the client began each dial.
	dials []time.Time
}

func newFlaky(t *testing.T, addr string) *flaky {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &flaky{Listener: l}
	var open []net.Conn
	go func() {
		for {
			a, err := l.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			down := f.down
			f.mu.Unlock()
			if down {
				_ = a.Close()
				continue
			}
			b, err := net.Dial("tcp", addr)
			if err != nil {
				_ = a.Close()
				continue
			}
			dead := make(chan struct{})
			f.mu.Lock()
			f.dead = append(f.dead, dead)
			f.n++
			open = append(open, a, b)
			f.mu.Unlock()
			go pipe(b, a, dead)
			go pipe(a, b, dead)
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, c := range open {
			_ = c.Close()
		}
	})
	return f
}

// pipe copies src to dst until dead is closed; then it swallows what comes
// and leaves both ends open.
func pipe(dst, src net.Conn, dead chan struct{}) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		select {
		case <-dead:
			_, _ = io.Copy(io.Discard, src)
			return
		default:
		}
		if n > 0 {
			_, _ = dst.Write(buf[:n])
		}
		if err != nil {
			_ = dst.Close()
			return
		}
	}
}

// cut silences the open connections; while down, new ones are refused.
func (f *flaky) cut(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, d := range f.dead {
		close(d)
	}
	f.dead, f.down = nil, down
}

func (f *flaky) up() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down, f.lost = false, false
}

// lose cuts the uplink behind an address that stays: open connections go
// silent, and dials get no answer.
func (f *flaky) lose() {
	f.cut(false)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lost = true
}

// reach waits as a dial does until its first packet gets through: at once,
// or with one of the repeats 1, 3, 7 and 15 s later, scaled.
func (f *flaky) reach(ctx context.Context) error {
	f.mu.Lock()
	f.dials = append(f.dials, time.Now())
	f.mu.Unlock()
	for wait := time.Second / scale; ; wait *= 2 {
		f.mu.Lock()
		lost := f.lost
		f.mu.Unlock()
		if !lost {
			return nil
		}
		if wait > 16*time.Second/scale || !sleep(ctx, wait) {
			return errors.New("no answer")
		}
	}
}

func (f *flaky) dialLog() []time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.dials)
}

func (f *flaky) conns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

// flakyClient returns a client that reaches h over HTTPS through a flaky
// proxy, with the transport New builds and every limit scaled.
func flakyClient(t *testing.T, h http.Handler) (*flaky, *Client) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	f := newFlaky(t, srv.Listener.Addr().String())
	base := http.DefaultTransport.(*http.Transport).Clone()
	dial := base.DialContext
	base.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if err := f.reach(ctx); err != nil {
			return nil, err
		}
		return dial(ctx, network, addr)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	base.TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: "example.com"}
	tr := newTransport(base, pingIdle/scale, pingTimeout/scale)
	t.Cleanup(tr.CloseIdleConnections)
	c, err := New("https://"+f.Addr().String(), testToken(t), &http.Client{Transport: tr})
	if err != nil {
		t.Fatal(err)
	}
	c.timing = scaledTiming()
	return f, c
}

// post sends an empty envelope as the daemon does, within a scaled 10 s.
func post(c *Client) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second/scale)
	defer cancel()
	_, err := c.Send(ctx, envelope.Envelope{})
	return err
}

// sendingClient returns a flakyClient that has sent once, so a connection is
// open.
func sendingClient(t *testing.T) (*flaky, *Client) {
	t.Helper()
	f, c := flakyClient(t, sendsHandler(newFakeRelay()))
	if err := post(c); err != nil {
		t.Fatal(err)
	}
	return f, c
}

func sendsHandler(relay http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == api.PathMessages {
			_, _ = io.Copy(io.Discard, r.Body)
			writeJSON(w, http.StatusOK, api.Sent{ID: strings.Repeat("a", 32)})
			return
		}
		relay.ServeHTTP(w, r)
	})
}

func TestNewClientHasItsOwnTransport(t *testing.T) {
	c, err := New("https://relay.example", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	blobs, ok := c.blobs.Transport.(*transport)
	if !ok || c.tr == nil || c.hc.Transport != c.tr || c.long.Transport != c.tr || blobs == c.tr {
		t.Fatalf("transports %T %T %T", c.hc.Transport, c.long.Transport, c.blobs.Transport)
	}
	if c.tr.Proxy == nil || c.tr.HTTP2.SendPingTimeout != pingIdle || blobs.HTTP2.PingTimeout != blobPingTimeout {
		t.Fatal("the settings of the default transport or the pings are missing")
	}
}

func TestSendsRecoverFromSilentConnection(t *testing.T) {
	t.Parallel()
	f, c := sendingClient(t)
	f.cut(false)
	start, failed := time.Now(), 0
	for post(c) != nil {
		if failed++; failed > 3 {
			t.Fatalf("%d sends failed after the network worked again", failed)
		}
	}
	took := time.Since(start)
	t.Logf("a send got through after %v (unscaled: %v), %d failed", took, scale*took, failed)
}

// Each of the two ways out of a dead HTTP/2 connection works alone.
func TestDeadConnectionDropped(t *testing.T) {
	t.Run("by the ping", func(t *testing.T) {
		t.Parallel()
		f, c := sendingClient(t)
		f.cut(false)
		eventually(t, "the connection to be dropped", func() bool {
			c.tr.mu.Lock()
			defer c.tr.mu.Unlock()
			return len(c.tr.conns) == 0
		})
	})
	t.Run("by a request that timed out", func(t *testing.T) {
		t.Parallel()
		f, c := flakyClient(t, sendsHandler(newFakeRelay()))
		c.tr.HTTP2.PingTimeout = time.Hour
		if err := post(c); err != nil {
			t.Fatal(err)
		}
		f.cut(false)
		if post(c) == nil {
			t.Fatal("a send got through a dead connection")
		}
		if err := post(c); err != nil {
			t.Fatalf("the next send still used the dead connection: %v", err)
		}
	})
}

// After a failed probe an idle connection goes at once. A busy one that is
// alive stays, though its ping was still under way when the probe failed.
func TestDropSinceSparesLiveConnection(t *testing.T) {
	t.Parallel()
	_, c := sendingClient(t)
	tr := c.tr
	const idle = pingIdle / scale
	busy := func() *conn {
		a, b := net.Pipe()
		t.Cleanup(func() { _, _ = a.Close(), b.Close() })
		cn := &conn{Conn: a, t: tr}
		cn.read.Store(sinceEpoch() - int64(idle*11/10))
		tr.mu.Lock()
		defer tr.mu.Unlock()
		tr.conns[cn] = struct{}{}
		return cn
	}
	live, dead := busy(), busy()
	open := func(cn *conn) bool {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		_, ok := tr.conns[cn]
		return ok
	}
	tr.dropSince(time.Now().Add(-idle))
	if !open(live) {
		t.Fatal("closed before its ping could be answered")
	}
	live.read.Store(sinceEpoch())
	eventually(t, "the idle and the dead connection to be dropped", func() bool {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		return len(tr.conns) == 1
	})
	if !open(live) || open(dead) {
		t.Fatal("the live connection was dropped")
	}
}

// A lost WebSocket takes the idle blob connections with it, whose own pings
// tell much later.
func TestDeadStreamDropsBlobConnections(t *testing.T) {
	for _, how := range []string{"recheck", "silence"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			f, c := flakyClient(t, newFakeRelay())
			base := http.DefaultTransport.(*http.Transport).Clone()
			base.TLSClientConfig = c.tr.TLSClientConfig.Clone()
			blobs := newTransport(base, time.Hour, time.Hour)
			c.blobs = &http.Client{Transport: blobs}
			if how == "recheck" {
				c.timing.silence = time.Hour
			}
			s := drain(t, c)
			eventually(t, "the stream", func() bool { return s.Transport() == TransportWS })
			open := func() int {
				blobs.mu.Lock()
				defer blobs.mu.Unlock()
				return len(blobs.conns)
			}
			_, _ = c.GetBlob(context.Background(), strings.Repeat("a", 32), 1)
			if open() != 1 {
				t.Fatal("no blob connection")
			}
			f.cut(false)
			if how == "recheck" {
				s.Recheck()
			}
			within(t, 20*time.Second, "the blob connection to be dropped", func() bool { return open() == 0 })
		})
	}
}

// Only a transfer that broke off after bytes moved is marked, also when the
// relay answers that an upload's body stalled.
func TestTransferCut(t *testing.T) {
	t.Parallel()
	const size = 1000
	var mode atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode.Load() == "refused" {
			writeJSON(w, http.StatusServiceUnavailable, api.ErrorBody{Error: api.Error{Code: api.CodeUnavailable}})
			return
		}
		if mode.Load() == "stalled" && r.Method == http.MethodPost {
			_, _ = io.CopyN(io.Discard, r.Body, size/2)
			writeJSON(w, http.StatusBadRequest, api.ErrorBody{Error: api.Error{Code: api.CodeBadRequest}})
			return
		}
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Length", strconv.Itoa(size))
			_, _ = w.Write(make([]byte, size/2))
			_ = http.NewResponseController(w).Flush()
		} else {
			_, _ = io.CopyN(io.Discard, r.Body, size/2)
		}
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, testToken(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"cut", "stalled", "refused", "unreachable"} {
		mode.Store(step)
		if step == "unreachable" {
			srv.Close()
		}
		_, gerr := c.GetBlob(context.Background(), strings.Repeat("a", 32), size)
		_, perr := c.PutBlob(context.Background(), bytes.NewReader(make([]byte, size)), size)
		for what, err := range map[string]error{"download": gerr, "upload": perr} {
			if err == nil || errors.Is(err, ErrTransferCut) != (step == "cut" || step == "stalled") {
				t.Errorf("%s, %s: %v", step, what, err)
			}
		}
	}
}

// A relay that is only slow keeps its connection: the ping was answered.
func TestSlowAnswerKeepsConnection(t *testing.T) {
	t.Parallel()
	f, c := flakyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == api.PathMessages {
			_, _ = io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
			return
		}
		writeJSON(w, http.StatusOK, api.Config{})
	}))
	answered := c.LastAnswer()
	if post(c) == nil {
		t.Fatal("the slow send ended")
	}
	if !c.LastAnswer().Equal(answered) {
		t.Fatal("a ping counted as an answer of the relay")
	}
	if _, err := c.Config(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := f.conns(); n != 1 {
		t.Fatalf("%d connections, want the first one kept", n)
	}
}

// drain starts a stream whose events are taken and dropped.
func drain(t *testing.T, c *Client, order ...Transport) *Stream {
	t.Helper()
	s := startStreamOn(t, c, 0, order...)
	go dropEvents(s)
	return s
}

func dropEvents(s *Stream) {
	for range s.Events() {
	}
}

// transports lists the transports of the fake relay's connections.
func (f *fakeRelay) transports() []string {
	var out []string
	for _, c := range f.connLog() {
		out = append(out, strings.Fields(c)[0])
	}
	return out
}

func TestSilentStreamDialsSameTransport(t *testing.T) {
	for _, tr := range []Transport{TransportWS, TransportSSE} {
		t.Run(string(tr), func(t *testing.T) {
			t.Parallel()
			r := newFakeRelay()
			if tr == TransportSSE {
				r.setMode(TransportWS, modeRefuse)
			}
			f, c := flakyClient(t, sendsHandler(r))
			s := drain(t, c)
			eventually(t, "the stream", func() bool { return s.Transport() == tr })
			if err := post(c); err != nil {
				t.Fatal(err)
			}
			before := len(r.transports())
			f.cut(false)
			start := time.Now()
			within(t, 20*time.Second, "the stream to come back", func() bool { return len(r.transports()) > before })
			took := time.Since(start)
			t.Logf("back on %s after %v (unscaled: %v)", tr, took, scale*took)
			eventually(t, "the stream again", func() bool { return s.Transport() == tr })
			if got := r.transports()[before:]; !slices.Equal(got, []string{string(tr)}) {
				t.Fatalf("connections after the cut %v, want %s once", got, tr)
			}
		})
	}
}

// swallowWS passes the first frame of each WebSocket and swallows the rest.
// It counts the WebSockets in dials.
func swallowWS(relay http.Handler, dials *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != api.PathStream {
			relay.ServeHTTP(w, r)
			return
		}
		dials.Add(1)
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()
		if ws.Write(r.Context(), websocket.MessageText, []byte(`{"type":"ready","seq":0}`)) == nil {
			_, _, _ = ws.Read(r.Context())
		}
	})
}

func TestSwallowingProxyDemotes(t *testing.T) {
	t.Parallel()
	var dials atomic.Int32
	_, c := flakyClient(t, swallowWS(newFakeRelay(), &dials))
	c.timing.silence, c.timing.upgrade = 500*time.Millisecond, 2*time.Second
	s := drain(t, c)
	eventually(t, "the fallback", func() bool { return s.Transport() == TransportSSE })
	if n := dials.Load(); n != 2 {
		t.Fatalf("%d WebSockets before the fallback, want 2", n)
	}
	// The next try of the better transport is given up at the first silence.
	eventually(t, "a third WebSocket", func() bool { return dials.Load() == 3 })
	eventually(t, "the fallback again", func() bool { return s.Transport() == TransportSSE })
	if n := dials.Load(); n != 3 {
		t.Fatalf("%d WebSockets, want 3", n)
	}
}

func TestSilencesAgain(t *testing.T) {
	const short, middle, long = 20 * time.Second, 3 * time.Minute, time.Hour
	for _, c := range []struct {
		lived []time.Duration
		want  []bool
	}{
		{[]time.Duration{short, short, short}, []bool{true, false, false}},
		{[]time.Duration{middle, middle, middle}, []bool{true, true, false}},
		{[]time.Duration{middle, short}, []bool{true, false}},
		{[]time.Duration{long, long, long, long}, []bool{true, true, true, true}},
		{[]time.Duration{short, short, long, middle}, []bool{true, false, true, true}},
	} {
		var n silences
		for i, lived := range c.lived {
			if got := n.again(lived, defaultTiming); got != c.want[i] {
				t.Errorf("%v: silence %d dialled again: %v", c.lived, i+1, got)
			}
		}
	}
}

func TestRecheck(t *testing.T) {
	t.Run("a dead connection is reopened", func(t *testing.T) {
		t.Parallel()
		r := newFakeRelay()
		f, c := flakyClient(t, r)
		c.timing.silence = time.Hour
		s := drain(t, c)
		eventually(t, "the stream", func() bool { return s.Transport() == TransportWS })
		f.cut(false)
		start := time.Now()
		s.Recheck()
		eventually(t, "a new WebSocket", func() bool { return slices.Equal(r.transports(), []string{"ws", "ws"}) })
		t.Logf("reopened after %v (unscaled: %v)", time.Since(start), scale*time.Since(start))
	})
	t.Run("a live connection stays", func(t *testing.T) {
		t.Parallel()
		r := newFakeRelay()
		_, c := flakyClient(t, r)
		// The consumer takes the first event late, and nothing reads until
		// then: a ping without an answer proves nothing.
		s := startStreamOn(t, c, 0)
		eventually(t, "the stream", func() bool { return s.Transport() == TransportWS })
		s.Recheck()
		time.Sleep(3 * c.timing.check)
		go dropEvents(s)
		for range 5 {
			s.Recheck()
			time.Sleep(c.timing.check / 2)
		}
		if got := r.transports(); !slices.Equal(got, []string{"ws"}) {
			t.Errorf("connections %v, want the first one kept", got)
		}
	})
	t.Run("a backoff ends", func(t *testing.T) {
		t.Parallel()
		r := newFakeRelay()
		r.downRounds = 1
		_, c := flakyClient(t, r)
		c.timing.backoffMin, c.timing.backoffMax = time.Hour, time.Hour
		s := drain(t, c)
		eventually(t, "a failed round", func() bool { return len(r.transports()) == 3 })
		time.Sleep(100 * time.Millisecond)
		s.Recheck()
		eventually(t, "the stream", func() bool { return s.Transport() == TransportWS })
		if got := r.transports(); len(got) != 4 {
			t.Fatalf("connections %v, want one more", got)
		}
	})
	t.Run("retry_after stays", func(t *testing.T) {
		t.Parallel()
		r := newFakeRelay()
		r.setMode(TransportWS, modeRateLimited)
		_, c := flakyClient(t, r)
		start := time.Now()
		s := drain(t, c)
		eventually(t, "the refusal", func() bool { return !c.LastAnswer().IsZero() })
		for s.Transport() == "" && time.Since(start) < 10*time.Second {
			s.Recheck()
			time.Sleep(20 * time.Millisecond)
		}
		if took := time.Since(start); took < time.Second {
			t.Fatalf("connected after %v, before the second the relay asked for", took)
		}
	})
}

// TestTunnel loses the uplink for a long time while every address stays, as
// on a phone's hotspot in a train. Once it works again, the stream connects
// and what waited is sent within 20 s, scaled.
func TestTunnel(t *testing.T) {
	const goal = 20*time.Second/scale + time.Second // the second is for a loaded host
	// The uplink returns at different moments of a round.
	for _, more := range []time.Duration{0, 300, 600, 900, 1200, 1500} {
		t.Run((more * time.Millisecond).String(), func(t *testing.T) {
			t.Parallel()
			r := newFakeRelay()
			f, c := flakyClient(t, sendsHandler(r))
			sent := make(chan error, 8)
			c.OnConnected(func() {
				// The daemon waits up to 3 s before it sends what waited.
				time.AfterFunc(3*time.Second/scale, func() { sent <- post(c) })
			})
			s := drain(t, c)
			eventually(t, "the stream", func() bool { return s.Transport() == TransportWS })
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
			connected := len(f.dialLog())
			f.lose()
			// Four minutes unscaled: by then a doubled backoff is at a minute.
			time.Sleep(24*time.Second + more*time.Millisecond)
			if s.Transport() != "" {
				t.Fatal("still connected without an uplink")
			}
			before := len(r.transports())
			dials := f.dialLog()[connected:]
			for i := range dials[1:] {
				// A dial of 10 s and a wait of at most 10 s, scaled.
				if gap := dials[i+1].Sub(dials[i]); gap > 3*time.Second {
					t.Errorf("no dial for %v without an uplink", gap)
				}
			}
			t.Logf("%d dials without the uplink", len(dials))
			f.up()
			start := time.Now()
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
			took := time.Since(start)
			t.Logf("sent %v after the uplink came back (unscaled: %v)", took, scale*took)
			if took > goal {
				t.Errorf("took %v, want at most %v", took, goal)
			}
			if got := r.transports()[before:]; !slices.Equal(got, []string{"ws"}) {
				t.Errorf("connections %v, want one WebSocket", got)
			}
		})
	}
}

// Polls dial no longer than the other transports without an uplink.
func TestTunnelPoll(t *testing.T) {
	t.Parallel()
	f, c := flakyClient(t, newFakeRelay())
	s := drain(t, c, TransportPoll)
	eventually(t, "the stream", func() bool { return s.Transport() == TransportPoll })
	f.lose()
	eventually(t, "the stream to end", func() bool { return s.Transport() == "" })
	before := len(f.dialLog())
	time.Sleep(9 * time.Second)
	// A dial of 1 s and a wait of at most 1 s; a dial left alone takes 3 s.
	if n := len(f.dialLog()) - before; n < 4 {
		t.Errorf("%d dials in 9 s", n)
	}
	f.up()
	eventually(t, "the stream again", func() bool { return s.Transport() == TransportPoll })
}

// A relay or gateway that answers with errors keeps the long backoff.
func TestAnsweringRelayKeepsLongBackoff(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var rounds []time.Time
	_, c := flakyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == api.PathStream {
			mu.Lock()
			rounds = append(rounds, time.Now())
			mu.Unlock()
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	drain(t, c)
	var got []time.Time
	within(t, 30*time.Second, "six rounds", func() bool {
		mu.Lock()
		defer mu.Unlock()
		got = slices.Clone(rounds)
		return len(got) >= 6
	})
	// 1, 2, 4, 8 and 16 s, each up to twice as long, scaled.
	for i := range 5 {
		if gap, least := got[i+1].Sub(got[i]), c.timing.backoffMin<<i; gap < least {
			t.Errorf("round %d came %v after the one before, want at least %v", i+2, gap, least)
		}
	}
}

// A captive portal's certificate does not verify: one handshake a round.
func TestCaptivePortalOneAttemptPerRound(t *testing.T) {
	t.Parallel()
	f, c := flakyClient(t, newFakeRelay())
	c.tr.TLSClientConfig.RootCAs = x509.NewCertPool()
	c.timing.backoffMin = 400 * time.Millisecond
	drain(t, c)
	time.Sleep(time.Second)
	if n := f.conns(); n < 1 || n > 3 {
		t.Fatalf("%d connections in at most 3 rounds", n)
	}
}

// TestRepeatedCuts pushes messages while the network comes and goes. The
// stream resumes after the last acknowledged one, so each arrives, in order.
func TestRepeatedCuts(t *testing.T) {
	t.Parallel()
	r := newFakeRelay()
	f, c := flakyClient(t, r)
	c.timing.silence = 300 * time.Millisecond
	s := startStreamOn(t, c, 0)
	const total = 40
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			f.up()
			if i < total/4 {
				for n := 1; n <= 4; n++ {
					r.push(testEnvelope(4*i + n))
					time.Sleep(50 * time.Millisecond)
				}
			}
			select {
			case <-stop:
				return
			case <-time.After(500 * time.Millisecond):
			}
			if i < total/4 {
				f.cut(true)
				time.Sleep(300 * time.Millisecond)
			}
		}
	}()
	defer func() { close(stop); <-done }()
	last := uint64(0)
	timeout := time.After(60 * time.Second)
	for last < total {
		select {
		case ev, ok := <-s.Events():
			if !ok {
				t.Fatal(s.Err())
			}
			if ev.Type != api.EventMessage || ev.Seq <= last {
				continue // a copy of one not acknowledged in time
			}
			if ev.Seq != last+1 {
				t.Fatalf("message %d after %d", ev.Seq, last)
			}
			last = ev.Seq
			s.Ack(last)
		case <-timeout:
			t.Fatalf("message %d of %d after a minute", last, total)
		}
	}
}
