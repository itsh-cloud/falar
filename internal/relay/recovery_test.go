package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/envelope"
)

// scale is how much faster than in use these tests run.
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
	f.down = false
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
	f, c := flakyClient(t, sendsHandler(newFakeRelay()))
	if err := post(c); err != nil {
		t.Fatal(err)
	}
	f.cut(false)
	start, failed := time.Now(), 0
	for post(c) != nil {
		if failed++; failed > 3 {
			t.Fatalf("%d sends failed after the network worked again", failed)
		}
	}
	took := time.Since(start)
	t.Logf("a send got through after %v (in use: %v), %d failed", took, scale*took, failed)
}

// Each of the two ways out of a dead HTTP/2 connection works alone.
func TestDeadConnectionDropped(t *testing.T) {
	t.Run("by the ping", func(t *testing.T) {
		t.Parallel()
		f, c := flakyClient(t, sendsHandler(newFakeRelay()))
		if err := post(c); err != nil {
			t.Fatal(err)
		}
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

func drain(t *testing.T, c *Client, order ...Transport) *Stream {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := c.Stream(ctx, 0, order)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range s.Events() {
		}
	}()
	t.Cleanup(func() { cancel(); <-done })
	return s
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
			for len(r.transports()) == before {
				if time.Since(start) > 20*time.Second {
					t.Fatal("the stream did not come back")
				}
				time.Sleep(5 * time.Millisecond)
			}
			took := time.Since(start)
			t.Logf("back on %s after %v (in use: %v)", tr, took, scale*took)
			eventually(t, "the stream again", func() bool { return s.Transport() == tr })
			if got := r.transports()[before:]; !slices.Equal(got, []string{string(tr)}) {
				t.Fatalf("connections after the cut %v, want %s once", got, tr)
			}
		})
	}
}

// swallowWS passes the first frame of each WebSocket and swallows the rest.
func swallowWS(relay http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != api.PathStream {
			relay.ServeHTTP(w, r)
			return
		}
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
	r := newFakeRelay()
	var mu sync.Mutex
	dials := 0
	h := swallowWS(r)
	_, c := flakyClient(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == api.PathStream {
			mu.Lock()
			dials++
			mu.Unlock()
		}
		h.ServeHTTP(w, req)
	}))
	count := func() int { mu.Lock(); defer mu.Unlock(); return dials }
	c.timing.silence, c.timing.upgrade = 500*time.Millisecond, 2*time.Second
	s := drain(t, c)
	eventually(t, "the fallback", func() bool { return s.Transport() == TransportSSE })
	if n := count(); n != 2 {
		t.Fatalf("%d WebSockets before the fallback, want 2", n)
	}
	// The next try of the better transport is given up at the first silence.
	eventually(t, "a third WebSocket", func() bool { return count() == 3 })
	eventually(t, "the fallback again", func() bool { return s.Transport() == TransportSSE })
	if n := count(); n != 3 {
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
		t.Logf("reopened after %v (in use: %v)", time.Since(start), scale*time.Since(start))
	})
	t.Run("a live connection stays", func(t *testing.T) {
		t.Parallel()
		r := newFakeRelay()
		_, c := flakyClient(t, r)
		// The consumer takes the first event late, and nothing reads until
		// then: a ping without an answer proves nothing.
		ctx, cancel := context.WithCancel(context.Background())
		s := c.Stream(ctx, 0, nil)
		eventually(t, "the stream", func() bool { return s.Transport() == TransportWS })
		s.Recheck()
		time.Sleep(3 * c.timing.check)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range s.Events() {
			}
		}()
		for range 5 {
			s.Recheck()
			time.Sleep(c.timing.check / 2)
		}
		if got := r.transports(); !slices.Equal(got, []string{"ws"}) {
			t.Errorf("connections %v, want the first one kept", got)
		}
		cancel()
		<-done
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
		eventually(t, "the refusal", func() bool { return len(r.transports()) == 1 })
		for s.Transport() == "" && time.Since(start) < 10*time.Second {
			s.Recheck()
			time.Sleep(20 * time.Millisecond)
		}
		if took := time.Since(start); took < time.Second {
			t.Fatalf("connected after %v, before the second the relay asked for", took)
		}
	})
}

// TestRepeatedCuts pushes messages while the network comes and goes. The
// stream resumes after the last acknowledged one, so each arrives, in order.
func TestRepeatedCuts(t *testing.T) {
	t.Parallel()
	r := newFakeRelay()
	f, c := flakyClient(t, r)
	c.timing.silence = 300 * time.Millisecond
	s := startStreamOn(t, c)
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

func startStreamOn(t *testing.T, c *Client) *Stream {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := c.Stream(ctx, 0, nil)
	t.Cleanup(func() {
		cancel()
		for range s.Events() {
		}
	})
	return s
}
