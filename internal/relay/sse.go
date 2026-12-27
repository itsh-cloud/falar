package relay

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"time"

	"falar.dev/falar/protocol/api"
)

const (
	sseType = "text/event-stream"
	// maxSSELine is the longest line read: a data line holding one frame.
	maxSSELine = len("data: ") + api.MaxFrame
)

var (
	errNotEventStream = errors.New("relay: answer is not an event stream")
	errLineTooLong    = errors.New("relay: event stream line too long")
)

// runSSE reads events from GET /v1/events: each event is one data line
// holding an Event. id lines are ignored; resuming uses after.
func (s *Stream) runSSE(ctx context.Context, after uint64) (alive bool, err error) {
	t := s.c.timing
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	// One watchdog bounds the wait for headers and then each silence.
	watchdog := time.AfterFunc(t.connect, func() { cancel(errStalled) })
	defer watchdog.Stop()

	req, err := s.c.newRequest(ctx, http.MethodGet, api.PathEvents, afterQuery(after), true, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", sseType)
	resp, err := s.c.long.Do(req)
	if err != nil {
		return false, causeOr(ctx, fmt.Errorf("relay: SSE: %w", err))
	}
	s.c.noteAnswer()
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, readAPIError(resp)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != sseType {
		return false, errNotEventStream
	}
	s.setTransport(TransportSSE, nil)

	waitAcker := s.startAcker(ctx, cancel, s.c.Ack)
	defer func() {
		cancel(nil)
		waitAcker()
	}()

	br := bufio.NewReaderSize(resp.Body, 64<<10)
	var data []byte
	hasData := false
	for {
		watchdog.Reset(t.silence)
		line, err := readLine(br, maxSSELine)
		if err != nil {
			return alive, causeOr(ctx, fmt.Errorf("relay: SSE: %w", err))
		}
		if len(line) > 0 {
			if field, value := sseField(line); field == "data" {
				if hasData {
					data = append(data, '\n')
				}
				data = append(data, value...)
				hasData = true
				if len(data) > api.MaxFrame {
					return alive, causeOr(ctx, fmt.Errorf("relay: SSE: %w", api.ErrTooLarge))
				}
			}
			continue
		}
		if !hasData {
			continue
		}
		alive = true
		var ev api.Event
		err = api.Decode(bytes.NewReader(data), api.MaxFrame, &ev)
		data, hasData = data[:0], false
		if err != nil {
			return alive, fmt.Errorf("relay: SSE frame: %w", err)
		}
		// The silence limit runs only while waiting for a frame, not while
		// the consumer takes an event.
		watchdog.Stop()
		if err := s.deliver(ctx, ev); err != nil {
			return alive, err
		}
	}
}

// sseField splits a line into field and value; a comment has no field.
func sseField(line []byte) (field string, value []byte) {
	if line[0] == ':' {
		return "", nil
	}
	name, value, found := bytes.Cut(line, []byte(":"))
	if found {
		value = bytes.TrimPrefix(value, []byte(" "))
	}
	return string(name), value
}

// readLine reads one line of at most limit bytes without its line ending.
func readLine(br *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(line)+len(chunk) > limit+len("\r\n") {
			return nil, errLineTooLong
		}
		line = append(line, chunk...)
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
	line = bytes.TrimSuffix(line, []byte("\n"))
	return bytes.TrimSuffix(line, []byte("\r")), nil
}
