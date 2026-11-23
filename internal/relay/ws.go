package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/coder/websocket"

	"falar.dev/falar/protocol/api"
)

var errBinaryFrame = errors.New("relay: binary WebSocket frame")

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
	s.setTransport(TransportWS)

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
		typ, b, err := conn.Read(rctx)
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
