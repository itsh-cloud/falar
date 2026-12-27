package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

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
