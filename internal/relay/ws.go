package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"falar.dev/falar/protocol/api"
)

var errBinaryFrame = errors.New("relay: binary WebSocket frame")

// pingWS reports whether conn answers a ping within limit. Only a reader sees
// the answer, so a ping counts as lost only when one read waited all along;
// after a frame, or while the consumer takes an event, it asks again.
func pingWS(ctx context.Context, conn *websocket.Conn, reading *atomic.Int64, limit time.Duration) bool {
	for {
		began := int64(time.Since(epoch))
		pctx, cancel := context.WithTimeout(ctx, limit)
		err := conn.Ping(pctx)
		late := pctx.Err() != nil
		cancel()
		if err == nil || !late || ctx.Err() != nil {
			return true // or closed, which its reader notices
		}
		if since := reading.Load(); since != 0 && since <= began {
			return false
		}
	}
}

// runWS reads events from GET /v1/stream: one Event per text message, Ack
// text messages back.
func (s *Stream) runWS(ctx context.Context, after uint64) (alive bool, err error) {
	t := s.c.timing
	h := http.Header{}
	s.c.setAuth(h)
	dctx, dcancel := context.WithTimeout(ctx, t.connect)
	conn, resp, err := websocket.Dial(dctx, s.c.url(api.PathStream, afterQuery(after)), &websocket.DialOptions{
		HTTPClient:      s.c.long,
		HTTPHeader:      h,
		CompressionMode: websocket.CompressionDisabled,
	})
	dcancel()
	if resp != nil {
		s.c.noteAnswer()
	}
	if err != nil {
		if ctx.Err() != nil {
			return false, context.Cause(ctx)
		}
		// A refused upgrade still carries the relay's error body, which
		// tells an unauthorized device or a rate limit from a middlebox.
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols && resp.Body != nil {
			return false, readAPIError(resp)
		}
		return false, fmt.Errorf("relay: WebSocket: %w", err)
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(api.MaxFrame)
	var reading atomic.Int64 // when the current read began, since epoch; 0 outside one
	s.setTransport(TransportWS, func(ctx context.Context) bool { return pingWS(ctx, conn, &reading, t.check) })

	ctx, cancel := context.WithCancelCause(ctx)
	waitAcker := s.startAcker(ctx, cancel, func(ctx context.Context, upTo uint64) error {
		b, err := json.Marshal(api.Ack{UpTo: upTo})
		if err != nil {
			return err
		}
		return conn.Write(ctx, websocket.MessageText, b)
	})
	defer func() {
		cancel(nil)
		waitAcker()
	}()

	for {
		// The silence limit runs only while waiting for a frame, not while
		// the consumer takes an event.
		rctx, rcancel := context.WithTimeout(ctx, t.silence)
		reading.Store(int64(time.Since(epoch)))
		typ, b, err := conn.Read(rctx)
		reading.Store(0)
		silent := errors.Is(rctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
		rcancel()
		switch {
		case err == nil:
		case ctx.Err() != nil:
			return alive, context.Cause(ctx)
		case silent:
			return alive, errStalled
		default:
			return alive, fmt.Errorf("relay: WebSocket: %w", err)
		}
		alive = true
		if typ != websocket.MessageText {
			return alive, errBinaryFrame
		}
		var ev api.Event
		if err := api.Decode(bytes.NewReader(b), api.MaxFrame, &ev); err != nil {
			return alive, fmt.Errorf("relay: WebSocket frame: %w", err)
		}
		if err := s.deliver(ctx, ev); err != nil {
			return alive, err
		}
	}
}
