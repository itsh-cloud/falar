package relay

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"falar.dev/falar/protocol/api"
)

// runPoll reads events from GET /v1/poll. Within one run each poll resumes
// after the highest message delivered, so messages awaiting acknowledgement
// are not fetched again; a new run resumes after the highest acknowledged.
func (s *Stream) runPoll(ctx context.Context, after uint64) (alive bool, err error) {
	t := s.c.timing
	ctx, cancel := context.WithCancelCause(ctx)
	waitAcker := s.startAcker(ctx, cancel, s.c.Ack)
	defer func() {
		cancel(nil)
		waitAcker()
	}()

	cursor := after
	var last time.Time
	for {
		if !sleep(ctx, t.pollGap-time.Since(last)) {
			return alive, context.Cause(ctx)
		}
		last = time.Now()
		q := afterQuery(cursor)
		q.Set(api.QueryWait, strconv.Itoa(t.pollWait))
		var p api.Poll
		pctx, pcancel := context.WithTimeout(ctx, t.silence)
		err := s.c.call(pctx, s.c.long, http.MethodGet, api.PathPoll, q, true, nil, api.MaxPollBody, &p)
		silent := errors.Is(pctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
		pcancel()
		switch {
		case err == nil:
		case ctx.Err() != nil:
			return alive, context.Cause(ctx)
		case silent:
			return alive, errStalled
		default:
			return alive, err
		}
		if !alive {
			alive = true
			s.setTransport(TransportPoll, nil)
		}
		for _, ev := range p.Events {
			if err := s.deliver(ctx, ev); err != nil {
				return alive, err
			}
			if ev.Type == api.EventMessage {
				cursor = max(cursor, ev.Seq)
			}
		}
	}
}
