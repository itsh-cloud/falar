package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/xlink"
)

// fastTiming scales the transport timings down so the fallback tests run in
// well under a second each.
var fastTiming = timing{
	connect:    500 * time.Millisecond,
	silence:    300 * time.Millisecond,
	backoffMin: 10 * time.Millisecond,
	backoffMax: 50 * time.Millisecond,
	upgrade:    time.Hour,
	pollWait:   1,
	pollGap:    10 * time.Millisecond,
}

// Transport behaviours of the fake relay.
const (
	modeOK           = ""
	modeRefuse       = "refuse"       // a middlebox that breaks the transport
	modeStall        = "stall"        // connects, then sends nothing
	modeUnauthorized = "unauthorized" // 401
	modePaused       = "paused"       // 403 device_paused
	modeRateLimited  = "ratelimited"  // one 429, then ok
	modeRefuseOnce   = "refuseonce"   // one refusal, then ok
)

// fakeRelay serves the delivery endpoints of the wire contract from an
// in-memory queue.
type fakeRelay struct {
	mu        sync.Mutex
	msgs      []api.Event
	changed   chan struct{}
	kick      chan struct{}
	mode      map[Transport]string
	heartbeat time.Duration
	conns     []string
	acks      []uint64
	// downRounds refuses every transport until this many polls were refused.
	downRounds int
	// ackLimited answers this many acknowledgements with rate_limited.
	ackLimited int
	ackTimes   []time.Time
	// lowReady makes every ready report a queue head of 0, a little after
	// the replay, as a relay that keeps forcing cursor resets.
	lowReady bool
}

func newFakeRelay() *fakeRelay {
	return &fakeRelay{
		changed:   make(chan struct{}),
		kick:      make(chan struct{}),
		mode:      map[Transport]string{},
		heartbeat: 50 * time.Millisecond,
	}
}

func testEnvelope(n int) *envelope.Envelope {
	return &envelope.Envelope{Header: []byte(fmt.Sprintf("header %d", n)), Sealed: []byte("sealed"), Sig: bytes.Repeat([]byte{1}, 64)}
}

// maxEnvelope has byte fields of the lengths that need the most base64
// padding and that total envelope.MaxEnvelope.
func maxEnvelope() *envelope.Envelope {
	return &envelope.Envelope{
		Header: bytes.Repeat([]byte{0xff}, envelope.MaxHeader),
		Sealed: bytes.Repeat([]byte{0xff}, envelope.MaxEnvelope-envelope.MaxHeader-64),
		Sig:    bytes.Repeat([]byte{0xff}, 64),
	}
}

func (f *fakeRelay) push(e *envelope.Envelope) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgs = append(f.msgs, api.Event{Type: api.EventMessage, Seq: uint64(len(f.msgs) + 1), Envelope: e})
	close(f.changed)
	f.changed = make(chan struct{})
}

func (f *fakeRelay) setMode(tr Transport, m string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode[tr] = m
}

// dropAll closes every open stream and poll.
func (f *fakeRelay) dropAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	close(f.kick)
	f.kick = make(chan struct{})
}

func (f *fakeRelay) connLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.conns...)
}

func (f *fakeRelay) ackLog() []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint64(nil), f.acks...)
}

func (f *fakeRelay) recordAck(a uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.acks = append(f.acks, a)
}

// pending returns the queued messages above after, the queue head, and the
// channels that signal a later change or a drop.
func (f *fakeRelay) pending(after uint64) (evs []api.Event, head uint64, changed, kick chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if after < uint64(len(f.msgs)) {
		evs = append(evs, f.msgs[after:]...)
	}
	return evs, uint64(len(f.msgs)), f.changed, f.kick
}

func (f *fakeRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Every transport has to name the feature, or project events never come.
	if !api.HasFeature(r.Header, api.FeatureProjects) {
		writeError(w, api.Error{Code: api.CodeBadRequest})
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer fdt_") {
		writeError(w, api.Error{Code: api.CodeUnauthorized})
		return
	}
	if r.URL.Path == api.PathAck {
		var a api.Ack
		if err := api.Decode(r.Body, api.MaxAckFrame, &a); err != nil {
			writeError(w, api.Error{Code: api.CodeBadRequest})
			return
		}
		f.mu.Lock()
		f.ackTimes = append(f.ackTimes, time.Now())
		limited := f.ackLimited > 0
		if limited {
			f.ackLimited--
		}
		f.mu.Unlock()
		if limited {
			writeError(w, api.Error{Code: api.CodeRateLimited, RetryAfter: 1})
			return
		}
		f.recordAck(a.UpTo)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var tr Transport
	switch r.URL.Path {
	case api.PathStream:
		tr = TransportWS
	case api.PathEvents:
		tr = TransportSSE
	case api.PathPoll:
		tr = TransportPoll
	default:
		writeError(w, api.Error{Code: api.CodeNotFound})
		return
	}
	after, err := strconv.ParseUint(r.URL.Query().Get(api.QueryAfter), 10, 64)
	if err != nil {
		writeError(w, api.Error{Code: api.CodeBadRequest})
		return
	}
	f.mu.Lock()
	mode := f.mode[tr]
	if mode == modeRateLimited || mode == modeRefuseOnce {
		f.mode[tr] = modeOK
	}
	if f.downRounds > 0 {
		// A round of the default order ends with poll, so the relay comes
		// back between rounds.
		mode = modeRefuse
		if tr == TransportPoll {
			f.downRounds--
		}
	}
	f.conns = append(f.conns, fmt.Sprintf("%s after=%d", tr, after))
	f.mu.Unlock()

	switch mode {
	case modeUnauthorized:
		writeError(w, api.Error{Code: api.CodeUnauthorized})
		return
	case modePaused:
		writeError(w, api.Error{Code: api.CodeDevicePaused})
		return
	case modeRateLimited:
		writeError(w, api.Error{Code: api.CodeRateLimited, RetryAfter: 1})
		return
	case modeRefuse, modeRefuseOnce:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html>proxy error</html>"))
		return
	}
	switch tr {
	case TransportWS:
		f.serveWS(w, r, after, mode)
	case TransportSSE:
		f.serveSSE(w, r, after, mode)
	case TransportPoll:
		f.servePoll(w, r, after, mode)
	}
}

// stream sends the replay above after, ready, then live events and
// heartbeats until the request ends or dropAll is called.
func (f *fakeRelay) stream(ctx context.Context, after uint64, stall bool, send func(api.Event) error) {
	_, _, _, kick := f.pending(after)
	if stall {
		select {
		case <-ctx.Done():
		case <-kick:
		}
		return
	}
	var tick <-chan time.Time
	if f.heartbeat > 0 {
		tk := time.NewTicker(f.heartbeat)
		defer tk.Stop()
		tick = tk.C
	}
	cursor := after
	readySent := false
	for {
		evs, head, changed, kick := f.pending(cursor)
		for _, ev := range evs {
			if send(ev) != nil {
				return
			}
			cursor = ev.Seq
		}
		if !readySent {
			f.mu.Lock()
			low := f.lowReady
			f.mu.Unlock()
			if low {
				time.Sleep(20 * time.Millisecond)
				head = 0
			}
			if send(api.Event{Type: api.EventReady, Seq: head}) != nil {
				return
			}
			readySent = true
		}
		select {
		case <-changed:
		case <-tick:
			if send(api.Event{Type: api.EventHeartbeat}) != nil {
				return
			}
		case <-kick:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (f *fakeRelay) serveWS(w http.ResponseWriter, r *http.Request, after uint64, mode string) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	c.SetReadLimit(api.MaxAckFrame)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		defer cancel()
		for {
			_, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			var a api.Ack
			if api.Decode(bytes.NewReader(b), api.MaxAckFrame, &a) != nil {
				return
			}
			f.recordAck(a.UpTo)
		}
	}()
	f.stream(ctx, after, mode == modeStall, func(ev api.Event) error {
		b, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		return c.Write(ctx, websocket.MessageText, b)
	})
}

func (f *fakeRelay) serveSSE(w http.ResponseWriter, r *http.Request, after uint64, mode string) {
	fl := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	f.stream(r.Context(), after, mode == modeStall, func(ev api.Event) error {
		b, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if ev.Type == api.EventMessage {
			if _, err := fmt.Fprintf(w, "id: %d\n", ev.Seq); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return err
		}
		fl.Flush()
		return nil
	})
}

func (f *fakeRelay) servePoll(w http.ResponseWriter, r *http.Request, after uint64, mode string) {
	evs, head, changed, kick := f.pending(after)
	if after > head && mode != modeStall {
		writeJSON(w, http.StatusOK, api.Poll{Events: []api.Event{{Type: api.EventReady, Seq: head}}})
		return
	}
	if mode == modeStall {
		select {
		case <-r.Context().Done():
		case <-kick:
		}
		return
	}
	if len(evs) == 0 {
		select {
		case <-changed:
		case <-time.After(100 * time.Millisecond):
		case <-kick:
			return
		case <-r.Context().Done():
			return
		}
		evs, head, _, _ = f.pending(after)
	}
	if len(evs) > 0 {
		evs = append(evs, api.Event{Type: api.EventReady, Seq: head})
	}
	writeJSON(w, http.StatusOK, api.Poll{Events: append([]api.Event{}, evs...)})
}

func startStream(t *testing.T, f *fakeRelay, after uint64, order ...Transport) *Stream {
	t.Helper()
	c, _ := newTestClient(t, f)
	return startStreamOn(t, c, after, order...)
}

func startStreamOn(t *testing.T, c *Client, after uint64, order ...Transport) *Stream {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := c.Stream(ctx, after, order)
	t.Cleanup(func() {
		cancel()
		for range s.Events() {
		}
	})
	return s
}

// next returns the next event that is not ready, failing after a timeout.
func next(t *testing.T, s *Stream) api.Event {
	t.Helper()
	for {
		select {
		case ev, ok := <-s.Events():
			if !ok {
				t.Fatalf("stream ended: %v", s.Err())
			}
			if ev.Type == api.EventHeartbeat {
				t.Fatal("heartbeat passed to the consumer")
			}
			if ev.Type != api.EventReady {
				return ev
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no event within 5s")
		}
	}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	within(t, 5*time.Second, what, cond)
}

func within(t *testing.T, limit time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func containsAck(f *fakeRelay, n uint64) func() bool {
	return func() bool {
		for _, a := range f.ackLog() {
			if a == n {
				return true
			}
		}
		return false
	}
}

// testDelivery checks replay, live delivery and acknowledgement on one
// pinned transport.
func testDelivery(t *testing.T, tr Transport) {
	f := newFakeRelay()
	f.push(testEnvelope(1))
	f.push(testEnvelope(2))
	s := startStream(t, f, 1, tr)
	ev := next(t, s)
	if ev.Type != api.EventMessage || ev.Seq != 2 || !bytes.Equal(ev.Envelope.Header, testEnvelope(2).Header) {
		t.Fatalf("got %+v, want message 2", ev)
	}
	if s.Transport() != tr {
		t.Errorf("Transport() = %q, want %q", s.Transport(), tr)
	}
	f.push(testEnvelope(3))
	if ev := next(t, s); ev.Seq != 3 {
		t.Fatalf("got %+v, want live message 3", ev)
	}
	if acks := f.ackLog(); len(acks) != 0 {
		t.Fatalf("acknowledged %v without an Ack: after never acknowledges", acks)
	}
	s.Ack(3)
	eventually(t, "ack 3", containsAck(f, 3))
	if got := f.connLog(); len(got) < 1 || got[0] != fmt.Sprintf("%s after=1", tr) {
		t.Errorf("connections %v", got)
	}
}

func TestStreamWS(t *testing.T)   { testDelivery(t, TransportWS) }
func TestStreamSSE(t *testing.T)  { testDelivery(t, TransportSSE) }
func TestStreamPoll(t *testing.T) { testDelivery(t, TransportPoll) }

func TestMaxEnvelopeEachTransport(t *testing.T) {
	for _, tr := range []Transport{TransportWS, TransportSSE, TransportPoll} {
		t.Run(string(tr), func(t *testing.T) {
			f := newFakeRelay()
			f.push(maxEnvelope())
			s := startStream(t, f, 0, tr)
			ev := next(t, s)
			if ev.Seq != 1 || !bytes.Equal(ev.Envelope.Sealed, maxEnvelope().Sealed) {
				t.Fatalf("maximal envelope not delivered intact")
			}
			if s.Transport() != tr {
				t.Errorf("Transport() = %q", s.Transport())
			}
		})
	}
}

func TestHeartbeatKeepsWSAlive(t *testing.T) {
	f := newFakeRelay()
	s := startStream(t, f, 0)
	// Once ready is consumed the stream waits for frames, and only
	// heartbeats arrive.
	if ev := <-s.Events(); ev.Type != api.EventReady {
		t.Fatalf("got %+v, want ready", ev)
	}
	if s.Transport() != TransportWS {
		t.Fatalf("Transport() = %q", s.Transport())
	}
	// 60 s of heartbeats only, against a 45 s silence limit, scaled by the
	// test timings.
	time.Sleep(4 * fastTiming.silence)
	if s.Transport() != TransportWS {
		t.Fatalf("Transport() = %q after heartbeats only", s.Transport())
	}
	if got := f.connLog(); len(got) != 1 {
		t.Fatalf("connections %v, want the first one kept", got)
	}
	f.push(testEnvelope(1))
	if ev := next(t, s); ev.Seq != 1 {
		t.Fatalf("got %+v", ev)
	}
}

func TestFramesCountAsAnswers(t *testing.T) {
	for _, tr := range []Transport{TransportWS, TransportSSE} {
		t.Run(string(tr), func(t *testing.T) {
			f := newFakeRelay()
			s := startStream(t, f, 0, tr)
			if ev := <-s.Events(); ev.Type != api.EventReady {
				t.Fatalf("got %+v, want ready", ev)
			}
			at := s.c.LastAnswer()
			if at.IsZero() {
				t.Fatal("no answer after ready")
			}
			eventually(t, "a heartbeat counted", func() bool { return s.c.LastAnswer().After(at) })
		})
	}
}

func TestSilentTransportAbandoned(t *testing.T) {
	f := newFakeRelay()
	f.heartbeat = 0
	s := startStream(t, f, 0, TransportWS, TransportSSE)
	// The silence limit applies only while the stream waits for frames, so
	// the ready events are consumed.
	go func() {
		for range s.Events() {
		}
	}()
	eventually(t, "fallback after silence", func() bool { return s.Transport() == TransportSSE })
}

func TestRelayDownDoesNotDemote(t *testing.T) {
	f := newFakeRelay()
	f.downRounds = 3
	f.push(testEnvelope(1))
	s := startStream(t, f, 0)
	if ev := next(t, s); ev.Seq != 1 {
		t.Fatalf("got %+v", ev)
	}
	if s.Transport() != TransportWS {
		t.Errorf("Transport() = %q, want ws", s.Transport())
	}
	var want []string
	for range 3 {
		want = append(want, "ws after=0", "sse after=0", "poll after=0")
	}
	want = append(want, "ws after=0")
	if got := f.connLog(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("connections %v, want %v", got, want)
	}
}

func TestFallbackWhenUpgradeFails(t *testing.T) {
	f := newFakeRelay()
	f.setMode(TransportWS, modeRefuse)
	f.push(testEnvelope(1))
	s := startStream(t, f, 0)
	if ev := next(t, s); ev.Seq != 1 {
		t.Fatalf("got %+v", ev)
	}
	if s.Transport() != TransportSSE {
		t.Errorf("Transport() = %q, want sse", s.Transport())
	}
	if got := f.connLog(); len(got) != 2 || !strings.HasPrefix(got[0], "ws ") || !strings.HasPrefix(got[1], "sse ") {
		t.Errorf("connections %v", got)
	}
}

func TestFallbackWhenSSEStalls(t *testing.T) {
	f := newFakeRelay()
	f.setMode(TransportWS, modeRefuse)
	f.setMode(TransportSSE, modeStall)
	f.push(maxEnvelope())
	s := startStream(t, f, 0)
	ev := next(t, s)
	if ev.Seq != 1 || !bytes.Equal(ev.Envelope.Sealed, maxEnvelope().Sealed) {
		t.Fatalf("got seq %d", ev.Seq)
	}
	if s.Transport() != TransportPoll {
		t.Errorf("Transport() = %q, want poll", s.Transport())
	}
}

func TestRetriesBetterTransport(t *testing.T) {
	f := newFakeRelay()
	f.setMode(TransportWS, modeRefuse)
	c, _ := newTestClient(t, f)
	c.timing.upgrade = 200 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := c.Stream(ctx, 0, nil)
	eventually(t, "sse", func() bool { return s.Transport() == TransportSSE })
	f.setMode(TransportWS, modeOK)
	eventually(t, "back on ws", func() bool { return s.Transport() == TransportWS })
	f.push(testEnvelope(1))
	if ev := next(t, s); ev.Seq != 1 {
		t.Fatalf("got %+v", ev)
	}
}

func TestRateLimitedRetriesSameTransport(t *testing.T) {
	f := newFakeRelay()
	f.setMode(TransportWS, modeRateLimited)
	f.push(testEnvelope(1))
	s := startStream(t, f, 0)
	if ev := next(t, s); ev.Seq != 1 {
		t.Fatalf("got %+v", ev)
	}
	if got := f.connLog(); len(got) != 2 || got[0] != "ws after=0" || got[1] != "ws after=0" {
		t.Errorf("connections %v, want ws twice", got)
	}
}

func TestAckWaitsOutRetryAfter(t *testing.T) {
	for _, tr := range []Transport{TransportSSE, TransportPoll} {
		t.Run(string(tr), func(t *testing.T) {
			f := newFakeRelay()
			f.ackLimited = 1
			f.push(testEnvelope(1))
			s := startStream(t, f, 0, tr)
			if ev := next(t, s); ev.Seq != 1 {
				t.Fatalf("got %+v", ev)
			}
			s.Ack(1)
			eventually(t, "ack 1", containsAck(f, 1))
			f.mu.Lock()
			times := slices.Clone(f.ackTimes)
			f.mu.Unlock()
			if len(times) != 2 || times[1].Sub(times[0]) < time.Second {
				t.Fatalf("ack attempts at %v: the retry did not wait out retry_after", times)
			}
			if got := f.connLog(); len(got) != 1 {
				t.Fatalf("connections %v: the rate limit moved the stream", got)
			}
		})
	}
}

func containsConn(f *fakeRelay, want string) func() bool {
	return func() bool { return slices.Contains(f.connLog(), want) }
}

func TestCursorResetLoopBacksOff(t *testing.T) {
	f := newFakeRelay()
	f.lowReady = true
	f.push(testEnvelope(1))
	c, _ := newTestClient(t, f)
	c.timing.backoffMin, c.timing.backoffMax = 300*time.Millisecond, 600*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	s := c.Stream(ctx, 0, []Transport{TransportSSE})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ev := range s.Events() {
			if ev.Type == api.EventMessage {
				s.Ack(ev.Seq)
			}
		}
	}()
	time.Sleep(1500 * time.Millisecond)
	cancel()
	<-done
	if n := len(f.connLog()); n < 2 || n > 6 {
		t.Fatalf("%d connections in 1.5 seconds of forced resets", n)
	}
}

func TestPollReplaysQueueAfterReset(t *testing.T) {
	f := newFakeRelay()
	f.push(testEnvelope(1))
	f.push(testEnvelope(2))
	s := startStream(t, f, 5, TransportPoll)
	eventually(t, "a poll after 5", containsConn(f, "poll after=5"))
	for want := uint64(1); want <= 2; want++ {
		if ev := next(t, s); ev.Seq != want {
			t.Fatalf("got %+v, want the queued message %d", ev, want)
		}
	}
	f.push(testEnvelope(3))
	if ev := next(t, s); ev.Seq != 3 {
		t.Fatalf("got %+v, want message 3 once", ev)
	}
	if !containsConn(f, "poll after=0")() {
		t.Fatalf("connections %v, want a poll from 0", f.connLog())
	}
	s.Ack(3)
	eventually(t, "ack 3", containsAck(f, 3))
	for _, a := range f.ackLog() {
		if a > 3 {
			t.Fatalf("acknowledged %d, above the queue head", a)
		}
	}
}

func TestResumeAfterDisconnect(t *testing.T) {
	for _, tr := range []Transport{TransportWS, TransportSSE, TransportPoll} {
		t.Run(string(tr), func(t *testing.T) {
			f := newFakeRelay()
			f.push(testEnvelope(1))
			f.push(testEnvelope(2))
			s := startStream(t, f, 0, tr)
			if ev := next(t, s); ev.Seq != 1 {
				t.Fatalf("got %+v", ev)
			}
			if ev := next(t, s); ev.Seq != 2 {
				t.Fatalf("got %+v", ev)
			}
			s.Ack(1)
			eventually(t, "ack 1", containsAck(f, 1))
			// A poll may be between requests when dropAll runs, so the next
			// request is refused as well.
			f.setMode(tr, modeRefuseOnce)
			f.dropAll()
			// Message 2 was delivered but not acknowledged, so the stream
			// resumes after 1 and receives it again.
			if ev := next(t, s); ev.Seq != 2 {
				t.Fatalf("after reconnect got %+v, want message 2 again", ev)
			}
			want := fmt.Sprintf("%s after=1", tr)
			eventually(t, "a reconnect after 1", func() bool {
				for _, c := range f.connLog() {
					if c == want {
						return true
					}
				}
				return false
			})
		})
	}
}

func TestUnauthorizedStops(t *testing.T) { testStops(t, modeUnauthorized, api.CodeUnauthorized) }

func TestPausedStops(t *testing.T) { testStops(t, modePaused, api.CodeDevicePaused) }

// testStops checks that a stream refused in mode ends with code and is not
// tried again.
func testStops(t *testing.T, mode, code string) {
	for _, tr := range []Transport{TransportWS, TransportSSE, TransportPoll} {
		t.Run(string(tr), func(t *testing.T) {
			f := newFakeRelay()
			f.setMode(tr, mode)
			s := startStream(t, f, 0, tr, TransportPoll)
			select {
			case _, ok := <-s.Events():
				if ok {
					t.Fatal("event from a refused stream")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("stream did not stop")
			}
			var ae *APIError
			if !errors.As(s.Err(), &ae) || ae.Code != code {
				t.Fatalf("Err() = %v, want %s", s.Err(), code)
			}
			select {
			case <-s.Connected():
				t.Error("the stream says it connected")
			default:
			}
			if got := f.connLog(); len(got) != 1 {
				t.Errorf("connections %v, want no retry", got)
			}
		})
	}
}

func TestTransportEnvPins(t *testing.T) {
	t.Setenv("FALAR_TRANSPORT", "poll")
	f := newFakeRelay()
	f.push(testEnvelope(1))
	s := startStream(t, f, 0)
	if ev := next(t, s); ev.Seq != 1 {
		t.Fatalf("got %+v", ev)
	}
	if got := f.connLog(); got[0] != "poll after=0" {
		t.Errorf("connections %v, want poll only", got)
	}

	t.Setenv("FALAR_TRANSPORT", "carrier-pigeon")
	s = startStream(t, newFakeRelay(), 0)
	if _, ok := <-s.Events(); ok {
		t.Fatal("stream ran with an unknown FALAR_TRANSPORT")
	}
	if s.Err() == nil || !strings.Contains(s.Err().Error(), "FALAR_TRANSPORT") {
		t.Errorf("Err() = %v", s.Err())
	}
}

func TestStreamLinkEvents(t *testing.T) {
	s := &Stream{c: &Client{}, events: make(chan api.Event, 1)}
	for _, id := range []string{"", "not-a-link", strings.Repeat("A", 32)} {
		if err := s.deliver(context.Background(), api.Event{Type: api.EventLink, LinkID: id}); !errors.Is(err, errBadEvent) {
			t.Fatalf("link_id %q: %v", id, err)
		}
	}
	good := strings.Repeat("ab", 16)
	if err := s.deliver(context.Background(), api.Event{Type: api.EventLink, LinkID: good}); err != nil {
		t.Fatal(err)
	}
	if ev := <-s.events; ev.LinkID != good {
		t.Fatalf("delivered %+v", ev)
	}
	env, le := &envelope.Envelope{}, &xlink.Envelope{}
	for _, ev := range []api.Event{
		{Type: api.EventMessage, Seq: 1},
		{Type: api.EventMessage, Seq: 1, Envelope: env, LinkEnvelope: le, LinkID: good},
		{Type: api.EventMessage, Seq: 1, LinkEnvelope: le},
		{Type: api.EventMessage, Seq: 1, LinkEnvelope: le, LinkID: "x"},
	} {
		if err := s.deliver(context.Background(), ev); !errors.Is(err, errBadEvent) {
			t.Fatalf("%+v: %v", ev, err)
		}
	}
	if err := s.deliver(context.Background(), api.Event{Type: api.EventMessage, Seq: 1, LinkEnvelope: le, LinkID: good}); err != nil {
		t.Fatal(err)
	}
	<-s.events
}
