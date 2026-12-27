package relay

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/xlink"
)

// Transport names a delivery transport.
type Transport string

const (
	TransportWS   Transport = "ws"
	TransportSSE  Transport = "sse"
	TransportPoll Transport = "poll"
)

// defaultOrder is the order of preference Stream uses when given none.
var defaultOrder = []Transport{TransportWS, TransportSSE, TransportPoll}

// TransportEnv pins one transport when set to ws, sse or poll.
const TransportEnv = "FALAR_TRANSPORT"

func (t Transport) valid() bool {
	return t == TransportWS || t == TransportSSE || t == TransportPoll
}

// timing holds the stream's time limits; tests scale them down.
type timing struct {
	// connect bounds a WebSocket handshake and the wait for SSE headers.
	connect time.Duration
	// silence is how long a transport may deliver no frame, heartbeats
	// included, before it is abandoned; it also bounds each poll request.
	silence time.Duration
	// check is how long a WebSocket ping sent after a change of network may
	// go unanswered.
	check time.Duration
	// backoffMin and backoffMax bound the jittered reconnect delay.
	backoffMin, backoffMax time.Duration
	// upgrade is how long the stream stays on a fallback transport before
	// it tries the better ones again.
	upgrade time.Duration
	// pollWait is the wait parameter of a poll, in seconds.
	pollWait int
	// pollGap is the least time between two poll starts, so a relay that
	// answers at once is not polled in a tight loop.
	pollGap time.Duration
}

var defaultTiming = timing{
	connect:    10 * time.Second,
	silence:    45 * time.Second,
	check:      5 * time.Second,
	backoffMin: time.Second,
	backoffMax: 60 * time.Second,
	upgrade:    30 * time.Minute,
	pollWait:   int(api.MaxWait / time.Second),
	pollGap:    time.Second,
}

var (
	// errStalled ends a transport that did not connect in time or went
	// silent; the stream falls back to the next transport, unless this one
	// had worked (silences).
	errStalled = errors.New("relay: transport stalled")
	// errRecheck ends an attempt or a dead connection after Recheck, so the
	// stream dials at once.
	errRecheck = errors.New("relay: the network changed")
	// errUpgrade ends a fallback transport so the better ones are tried.
	errUpgrade  = errors.New("relay: retrying better transports")
	errBadEvent = errors.New("relay: malformed event")
	// errReset ends a connection opened after a position the relay's queue
	// never reached, so the stream reconnects from 0.
	errReset = errors.New("relay: resume position above the queue head")
)

// resetWindow is how long after a cursor reset another one waits for the
// reconnect backoff.
const resetWindow = time.Minute

// Stream delivers the device's events from the relay over the best
// transport that works. It ends when its context is cancelled or the relay
// answers unauthorized or device_paused; Events is then closed and Err says
// why.
type Stream struct {
	c         *Client
	events    chan api.Event
	ackWake   chan struct{}
	connected chan struct{} // closed once a transport has connected
	recheck   chan struct{} // asks for a check of the connection

	mu        sync.Mutex
	acked     uint64
	sentAck   uint64
	transport Transport
	err       error
	// shown is the highest queue seq the relay showed on the current
	// connection, and open whether acknowledgements may be sent on it:
	// after ready, or on a poll after any seq. An Ack never goes past
	// shown, so a cursor the relay's queue never reached is never sent as
	// an acknowledgement.
	shown uint64
	open  bool
	// probe reports whether the current connection still answers; nil while
	// nothing but its own silence limit can tell.
	probe func(context.Context) bool
}

// silences counts how often a transport that had delivered went silent. It
// is dialled again after a silence, since a change of network looks like
// that, but not again and again: a proxy can swallow frames as well.
type silences int

// again counts a silence after a connection that lived for lived and
// reports whether the transport is dialled again. A connection that went
// silent before the limit t.silence passed once counts twice, and one that
// lived for long starts the count over.
func (n *silences) again(lived time.Duration, t timing) bool {
	if lived >= 12*t.silence {
		*n = 0
	}
	*n++
	if lived < t.silence {
		*n++
	}
	return *n <= 2
}

// Stream opens the event stream. after is the highest queue seq the caller
// has stored or dropped: the stream resumes after it, and after every later
// Ack after the highest acknowledged seq. after never acknowledges
// (docs/protocol.md section 14.8); only Ack does, once the relay has shown
// the seq. A ready whose queue head is below the resume position starts
// the stream again from 0.
// order lists the transports to try, best first; nil means ws, sse, poll,
// and TransportEnv overrides it. Heartbeats are consumed by the stream;
// every other event, ready included, appears on Events.
func (c *Client) Stream(ctx context.Context, after uint64, order []Transport) *Stream {
	s := &Stream{
		c:         c,
		events:    make(chan api.Event),
		ackWake:   make(chan struct{}, 1),
		connected: make(chan struct{}),
		recheck:   make(chan struct{}, 1),
		acked:     after,
		sentAck:   after,
	}
	ord, err := transportOrder(order)
	if err != nil {
		s.err = err
		close(s.events)
		return s
	}
	go s.run(ctx, ord)
	return s
}

func transportOrder(order []Transport) ([]Transport, error) {
	if v := os.Getenv(TransportEnv); v != "" {
		if t := Transport(v); t.valid() {
			return []Transport{t}, nil
		}
		return nil, fmt.Errorf("relay: %s=%q is not ws, sse or poll", TransportEnv, v)
	}
	var out []Transport
	for _, t := range order {
		if t.valid() && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		out = defaultOrder
	}
	return out, nil
}

// Events returns the delivered events. It is closed when the stream ends.
func (s *Stream) Events() <-chan api.Event { return s.events }

// Err returns why the stream ended: the context's error, an *APIError with
// code unauthorized or device_paused, or an invalid TransportEnv. It is nil
// while the stream runs.
func (s *Stream) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Ack acknowledges every queued message up to upTo. It returns at once;
// the stream sends the acknowledgement on the current transport and again
// after a reconnect if it was not sent.
func (s *Stream) Ack(upTo uint64) {
	s.mu.Lock()
	s.acked = max(s.acked, upTo)
	s.mu.Unlock()
	s.wakeAcker()
}

func (s *Stream) wakeAcker() {
	select {
	case s.ackWake <- struct{}{}:
	default:
	}
}

// Connected returns a channel that is closed once the relay has taken the
// stream on some transport.
func (s *Stream) Connected() <-chan struct{} { return s.connected }

// ends reports whether err ends the stream: a retry would get it again.
func ends(err error) bool {
	code := ErrorCode(err)
	return code == api.CodeUnauthorized || code == api.CodeDevicePaused
}

// Transport returns the transport that is connected, or "" while none is.
func (s *Stream) Transport() Transport {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.transport
}

func (s *Stream) setTransport(t Transport, probe func(context.Context) bool) {
	s.mu.Lock()
	s.transport, s.probe = t, probe
	if t != "" {
		select {
		case <-s.connected:
		default:
			close(s.connected)
		}
	}
	s.mu.Unlock()
	if t != "" && s.c.onConnected != nil {
		s.c.onConnected()
	}
}

// Recheck tells the stream that the network may have changed. It returns at
// once. An open WebSocket is pinged and dialled again when no answer comes;
// SSE and polls are watched by the pings of their HTTP/2 connection. With
// nothing open, the stream dials now instead of waiting out its backoff,
// but never cuts short a wait the relay asked for.
func (s *Stream) Recheck() {
	select {
	case s.recheck <- struct{}{}:
	default:
	}
}

// watchRechecks answers Recheck during one connection or attempt: it ends
// ctx with errRecheck unless the open connection still answers. The
// returned function waits for it to finish after ctx is cancelled.
func (s *Stream) watchRechecks(ctx context.Context, cancel context.CancelCauseFunc) (wait func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.recheck:
			}
			s.mu.Lock()
			open, probe := s.transport != "", s.probe
			s.mu.Unlock()
			if open && (probe == nil || probe(ctx)) {
				continue
			}
			if open {
				// The requests' connections went the same way.
				s.c.tr.dropQuiet(s.c.timing.check)
			}
			cancel(errRecheck)
			return
		}
	}()
	return func() { <-done }
}

func (s *Stream) resumeAfter() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.acked
}

func (s *Stream) run(ctx context.Context, order []Transport) {
	t := s.c.timing
	// A round tries the transports from preferred on. A transport is
	// demoted only when a later one in the same round connects: when none
	// does, the relay is unreachable and the next round starts again from
	// the preferred one.
	idx, preferred := 0, 0
	backoff := t.backoffMin
	var fellBack, lastReset time.Time
	silent := make([]silences, len(order))
	for {
		rctx, cancel := context.WithCancelCause(ctx)
		var upgrade *time.Timer
		if idx > 0 {
			upgrade = time.AfterFunc(time.Until(fellBack.Add(t.upgrade)), func() { cancel(errUpgrade) })
		}
		s.mu.Lock()
		s.shown, s.open = 0, false
		s.mu.Unlock()
		select {
		case <-s.recheck: // this attempt is the check
		default:
		}
		waitRechecks := s.watchRechecks(rctx, cancel)
		began := time.Now()
		alive, err := s.runOnce(rctx, order[idx], s.resumeAfter())
		if upgrade != nil {
			upgrade.Stop()
		}
		upgraded := errors.Is(context.Cause(rctx), errUpgrade)
		rechecked := errors.Is(context.Cause(rctx), errRecheck)
		cancel(nil)
		waitRechecks()
		s.setTransport("", nil)

		if ctx.Err() != nil {
			s.stop(ctx.Err())
			return
		}
		if ends(err) {
			s.stop(err)
			return
		}
		if alive {
			backoff = t.backoffMin
			preferred = idx
		}
		var ae *APIError
		if alive && errors.Is(err, errStalled) {
			// SSE and polls must not start on what is dead as well.
			s.c.tr.dropQuiet(t.silence)
			s.c.long.CloseIdleConnections()
			if silent[idx].again(time.Since(began)-t.silence, t) {
				continue
			}
		}
		var wait time.Duration
		recheck := s.recheck // ends the wait
		switch {
		case upgraded:
			idx = 0
			continue
		case errors.Is(err, errReset):
			// Only the first reset in a minute reconnects at once: a relay
			// that keeps showing a head below the acknowledged position
			// must not drive the stream to replay at its own pace.
			again := !lastReset.IsZero() && time.Since(lastReset) < resetWindow
			lastReset = time.Now()
			if !again {
				continue
			}
			wait = t.jitter(backoff)
		case errors.As(err, &ae) && ae.RetryAfter > 0:
			// A rate limit or overload is waited out on the same transport.
			wait, recheck = ae.RetryAfter, nil
		case rechecked:
			idx, backoff = preferred, t.backoffMin
			continue
		case alive && !errors.Is(err, errStalled):
			// A connection that worked and dropped is reopened.
			wait = t.jitter(backoff)
		case idx+1 < len(order):
			if idx == 0 {
				fellBack = time.Now()
			}
			idx++
			continue
		default:
			idx = preferred
			wait = t.jitter(backoff)
			backoff = min(2*backoff, t.backoffMax)
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-recheck:
			timer.Stop()
			backoff = t.backoffMin
		case <-ctx.Done():
			timer.Stop()
			s.stop(ctx.Err())
			return
		}
	}
}

func (s *Stream) stop(err error) {
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
	close(s.events)
}

// runOnce runs one connection of transport tr. alive reports that it
// delivered at least one frame.
func (s *Stream) runOnce(ctx context.Context, tr Transport, after uint64) (alive bool, err error) {
	switch tr {
	case TransportWS:
		return s.runWS(ctx, after)
	case TransportSSE:
		return s.runSSE(ctx, after)
	default:
		return s.runPoll(ctx, after)
	}
}

// deliver passes ev to the consumer. Heartbeats only prove liveness, and
// event types this client does not know carry nothing it could act on, so
// both are dropped.
func (s *Stream) deliver(ctx context.Context, ev api.Event) error {
	s.c.noteAnswer()
	switch ev.Type {
	case api.EventMessage:
		if ev.Seq == 0 || (ev.Envelope == nil) == (ev.LinkEnvelope == nil) {
			return errBadEvent
		}
		if _, err := xlink.ParseID(ev.LinkID); ev.LinkEnvelope != nil && err != nil {
			return errBadEvent
		}
	case api.EventPairing:
		if !api.ValidID(ev.PairingID) {
			return errBadEvent
		}
	case api.EventLink:
		if _, err := xlink.ParseID(ev.LinkID); err != nil {
			return errBadEvent
		}
	case api.EventChain, api.EventSessions, api.EventReady:
	default:
		return nil
	}
	reset := s.show(ev)
	select {
	case s.events <- ev:
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	if reset {
		return errReset
	}
	return nil
}

// show records the queue seq a message or ready event shows and wakes the
// acker once acknowledgements may go out. It reports whether a ready below
// the resume position reset it to 0: envelopes still queued at or below the
// head may be unacknowledged, and replaying them costs only copies the
// consumer drops.
func (s *Stream) show(ev api.Event) (reset bool) {
	if ev.Type != api.EventMessage && ev.Type != api.EventReady {
		return false
	}
	s.mu.Lock()
	s.shown = max(s.shown, ev.Seq)
	if ev.Type == api.EventReady || s.transport == TransportPoll {
		s.open = true
	}
	if ev.Type == api.EventReady && ev.Seq < s.acked {
		s.acked, s.sentAck = 0, 0
		reset = true
	}
	s.mu.Unlock()
	s.wakeAcker()
	return reset
}

// startAcker sends acknowledgements with send until ctx ends. An
// answer that ends the stream cancels ctx with that error. The returned function
// waits for the acker to finish after ctx is cancelled.
func (s *Stream) startAcker(ctx context.Context, cancel context.CancelCauseFunc, send func(context.Context, uint64) error) (wait func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := s.acker(ctx, send); err != nil {
			cancel(err)
		}
	}()
	return func() { <-done }
}

func (s *Stream) acker(ctx context.Context, send func(context.Context, uint64) error) error {
	t := s.c.timing
	retry := t.backoffMin
	for {
		s.mu.Lock()
		upTo := min(s.acked, s.shown)
		pending := s.open && upTo > s.sentAck
		s.mu.Unlock()
		if pending {
			actx, cancel := context.WithTimeout(ctx, t.connect)
			err := send(actx, upTo)
			cancel()
			switch {
			case err == nil:
				s.mu.Lock()
				s.sentAck = max(s.sentAck, upTo)
				s.mu.Unlock()
				retry = t.backoffMin
				continue
			case ctx.Err() != nil:
				return nil
			case ends(err):
				return err
			}
			// An acknowledgement waits out a rate limit or overload like the
			// stream does.
			wait := t.jitter(retry)
			var ae *APIError
			if errors.As(err, &ae) {
				wait = max(wait, ae.RetryAfter)
			}
			if !sleep(ctx, wait) {
				return nil
			}
			retry = min(2*retry, t.backoffMax)
			continue
		}
		select {
		case <-s.ackWake:
		case <-ctx.Done():
			return nil
		}
	}
}

func afterQuery(after uint64) url.Values {
	return url.Values{api.QueryAfter: {strconv.FormatUint(after, 10)}}
}

// causeOr returns why ctx ended if it has, else err.
func causeOr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return err
}

// jitter returns a delay from d up to 2d, at most backoffMax.
func (t timing) jitter(d time.Duration) time.Duration {
	return min(d+rand.N(d+1), t.backoffMax)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
