package relay

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// An HTTP/2 connection that received nothing for pingIdle is pinged and
	// closed when the ping has no answer within pingTimeout. pingTimeout is
	// as long as a post may take: a connection slower than that carries no
	// post either.
	pingIdle    = 5 * time.Second
	pingTimeout = 10 * time.Second
	// A blob's bytes can wait minutes in the send buffer of a slow uplink,
	// with the ping behind them.
	blobPingIdle    = 15 * time.Second
	blobPingTimeout = 2 * time.Minute
)

var epoch = time.Now()

// sinceEpoch is the monotonic clock as a number an atomic can hold.
func sinceEpoch() int64 { return int64(time.Since(epoch)) }

// transport is an HTTP transport that gives up connections which went
// silent without closing, as after a change of network.
type transport struct {
	*http.Transport
	// quiet is how long a connection may have received nothing when a
	// request on it times out. A live one answered a ping by then.
	quiet time.Duration

	mu    sync.Mutex
	conns map[*conn]struct{}
}

// newTransport returns a transport of its own with the settings of base and
// HTTP/2 pings after idle that wait timeout for their answer.
func newTransport(base *http.Transport, idle, timeout time.Duration) *transport {
	t := &transport{Transport: base.Clone(), quiet: idle * 3 / 2, conns: map[*conn]struct{}{}}
	t.HTTP2 = &http.HTTP2Config{SendPingTimeout: idle, PingTimeout: timeout}
	dial := t.DialContext
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		nc, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		c := &conn{Conn: nc, t: t}
		c.read.Store(sinceEpoch())
		t.mu.Lock()
		t.conns[c] = struct{}{}
		t.mu.Unlock()
		return c, nil
	}
	return t
}

// RoundTrip closes the connection of a request that timed out when nothing
// arrived on it for t.quiet, so the next request dials. net/http alone keeps
// such an HTTP/2 connection in use.
func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	var used atomic.Pointer[conn]
	ctx := httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) { used.Store(tracked(i.Conn)) },
	})
	resp, err := t.Transport.RoundTrip(req.WithContext(ctx))
	if err != nil && timedOut(req.Context()) {
		if c := used.Load(); c != nil && c.quietFor(t.quiet) {
			_ = c.Close()
		}
	}
	return resp, err
}

func timedOut(ctx context.Context) bool {
	cause := context.Cause(ctx)
	return errors.Is(cause, context.DeadlineExceeded) || errors.Is(cause, errStalled)
}

// dropQuiet closes the connections that received nothing within d.
func (t *transport) dropQuiet(d time.Duration) {
	if t == nil {
		return
	}
	var dead []*conn
	t.mu.Lock()
	for c := range t.conns {
		if c.quietFor(d) {
			dead = append(dead, c)
		}
	}
	t.mu.Unlock()
	for _, c := range dead {
		_ = c.Close()
	}
}

// dropSince gives up the connections that received nothing since began. The
// idle ones close at once, dead or not. One with a request under way has
// until t.quiet after began: a live one answered a ping by then.
func (t *transport) dropSince(began time.Time) {
	if t == nil {
		return
	}
	t.CloseIdleConnections()
	time.AfterFunc(time.Until(began.Add(t.quiet)), func() { t.dropQuiet(t.quiet) })
}

// conn is a dialled connection that knows when it last received anything.
type conn struct {
	net.Conn
	t    *transport
	read atomic.Int64 // sinceEpoch of the last read
}

// quietFor reports whether c received nothing for longer than d.
func (c *conn) quietFor(d time.Duration) bool { return time.Duration(sinceEpoch()-c.read.Load()) > d }

func (c *conn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.read.Store(sinceEpoch())
	}
	return n, err
}

func (c *conn) Close() error {
	c.t.mu.Lock()
	delete(c.t.conns, c)
	c.t.mu.Unlock()
	return c.Conn.Close()
}

// tracked returns the dialled connection under c's TLS layers, or nil.
func tracked(c net.Conn) *conn {
	for {
		switch v := c.(type) {
		case *conn:
			return v
		case interface{ NetConn() net.Conn }:
			c = v.NetConn()
		default:
			return nil
		}
	}
}
