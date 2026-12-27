package daemon

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
)

const (
	metaPausedSince = "paused_since"
	metaResumedAt   = "resumed_at"

	// pauseRetry is how often a paused device asks the relay for its stream
	// again.
	pauseRetry = time.Minute
	// pauseKeepsBlobs is how long a pause leaves the uploads of incomplete
	// sends on the relay for sure, which keeps them for a day.
	pauseKeepsBlobs = time.Hour
)

// errPaused refuses what the relay does not serve a paused device.
var errPaused = userErr(http.StatusConflict, "%s", StatePaused)

// blocked returns why this device may not send or change links now: a stop,
// or a pause.
func (d *daemon) blocked() error {
	switch {
	case d.chain.Stops().Any():
		return errStopped
	case d.paused():
		return errPaused
	}
	return nil
}

func (d *daemon) paused() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.pausedSince.IsZero()
}

// refusedPaused reports whether err is the relay's refusal of a paused device.
func refusedPaused(err error) bool { return relay.ErrorCode(err) == api.CodeDevicePaused }

// loadPause reads the pause of the previous run: until the relay takes the
// stream again, this one starts paused as well.
func (d *daemon) loadPause() error {
	since, err := d.metaTime(metaPausedSince)
	if err != nil {
		return err
	}
	d.pausedSince = since
	d.resumedAt, err = d.metaTime(metaResumedAt)
	return err
}

func (d *daemon) metaTime(key string) (time.Time, error) {
	n, ok, err := d.metaUint(key)
	if err != nil || !ok {
		return time.Time{}, err
	}
	return time.Unix(int64(n), 0).UTC(), nil
}

func (d *daemon) setMetaTime(key string, at time.Time) {
	if err := d.store.SetMeta(key, strconv.FormatInt(at.Unix(), 10)); err != nil {
		d.log.Error("cannot store the pause", "err", err)
	}
}

// beginPause marks this device paused, on any answer of the relay that says
// so. It ends the stream, so the stream loop finds out whether that holds.
func (d *daemon) beginPause() {
	d.pauseMu.Lock()
	defer d.pauseMu.Unlock()
	if d.paused() {
		return
	}
	now := d.now() // not cut to seconds: tickAt compares it with its ticks
	d.setMetaTime(metaPausedSince, now)
	d.mu.Lock()
	d.pausedSince = now
	cancel := d.cancelStream
	d.mu.Unlock()
	d.log.Warn(StatePaused)
	if cancel != nil {
		cancel()
	}
}

// endPause takes up the work again once the relay takes the stream: what
// waited is sent, and the relay hears of the sessions that ended meanwhile.
func (d *daemon) endPause() {
	d.pauseMu.Lock()
	defer d.pauseMu.Unlock()
	d.mu.Lock()
	since := d.pausedSince
	d.mu.Unlock()
	if since.IsZero() {
		return
	}
	now := d.nowSecond()
	// After a long pause the relay may have deleted the blobs of sends still
	// incomplete, so their files are uploaded again, from the spool.
	if now.Sub(since) >= pauseKeepsBlobs {
		if err := d.store.ClearFileBlobs(); err != nil {
			d.log.Error("cannot reset the uploads", "err", err)
		}
	}
	d.setMetaTime(metaResumedAt, now)
	if err := d.store.DeleteMeta(metaPausedSince); err != nil {
		d.log.Error("cannot store the end of the pause", "err", err)
	}
	d.mu.Lock()
	d.pausedSince, d.resumedAt = time.Time{}, now
	d.mu.Unlock()
	d.log.Info("this machine is no longer paused")

	sessions, err := d.store.SessionsSince(since)
	if err != nil {
		d.log.Error("cannot list sessions", "err", err)
	}
	for _, s := range sessions {
		d.pushes.add(s.ID)
	}
	links, err := d.store.XLinks()
	if err != nil {
		d.log.Error("cannot read links", "err", err)
	}
	for _, l := range links {
		d.linkSyncs.add(l.ID)
	}
	d.syncProjectsSoon()
	d.dropPeers()
	d.requestChainSync()
	d.requestAnnounce()
	d.wakeSender()
	wakeUp(d.files.sendWake)
	wakeUp(d.files.fetchWake)
}

// endPauseOn ends the pause once s has connected, unless ctx ends first.
func (d *daemon) endPauseOn(ctx context.Context, s *relay.Stream) {
	select {
	case <-s.Connected():
		d.endPause()
	case <-ctx.Done():
	}
}

// pausedAgain reports whether this device is paused and the pause began
// within pauseRetry of the end of the last one. The first answer that says
// so has the stream asked at once, but a relay that takes the stream and
// refuses the rest must not set the pace.
func (d *daemon) pausedAgain() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.pausedSince.IsZero() && d.pausedSince.Sub(d.resumedAt) < d.cfg.pauseRetry
}

// checkPause has a paused device ask for its stream now.
func (d *daemon) checkPause() { wakeUp(d.pauseCheck) }

// waitPause waits until the stream is due for its next try.
func (d *daemon) waitPause(ctx context.Context) {
	t := time.NewTimer(d.cfg.pauseRetry)
	defer t.Stop()
	select {
	case <-t.C:
	case <-d.pauseCheck:
	case <-ctx.Done():
	}
}

// waitingSince is from when the limits on the wait of a transfer count that
// was queued at at: a pause does not count.
func (d *daemon) waitingSince(at time.Time) time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.resumedAt.After(at) {
		return d.resumedAt
	}
	return at
}

// planMachines replaces the user's choice of the machines that stay active.
func (d *daemon) planMachines(ctx context.Context, in api.PlanMachines) error {
	err := d.relay.PlanMachines(ctx, in.Keep)
	var ae *relay.APIError
	switch code := relay.ErrorCode(err); {
	case err == nil:
		d.checkPause()
		return nil
	case code == api.CodeNotFound:
		return userErr(http.StatusNotFound, "one of these machines is not on the account any more; falar devices lists them")
	case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
		return userErr(http.StatusNotFound, "%s", TextNoChoice)
	case code == api.CodeRateLimited:
		return userErr(http.StatusTooManyRequests, "the choice was changed too often in the last 24 hours; try again later")
	case code == api.CodeBadRequest:
		return userErr(http.StatusBadRequest, "the relay refused the choice; falar plan shows how many machines can stay active")
	}
	return d.accountFailure("cannot store the choice of machines", err)
}

// notePlan has a paused device ask for its stream when p no longer lists it.
func (d *daemon) notePlan(p api.Plan) {
	if d.paused() && !slices.Contains(p.Paused, d.self) {
		d.checkPause()
	}
}
