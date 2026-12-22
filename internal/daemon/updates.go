package daemon

import (
	"context"
	"fmt"
	"math/rand/v2"
	"time"

	"falar.dev/falar/internal/paths"
	"falar.dev/falar/internal/release"
)

const (
	metaUpdateLook = "update_look"
	metaUpdateTold = "update_told"

	// updateEvery is the least time between two looks for a new release,
	// and between two agents told of one.
	updateEvery = 24 * time.Hour
	// updateTick is how often the daemon checks whether a look is due. The
	// first check comes at a random point of it, so that devices do not
	// ask at the same minute.
	updateTick = 10 * time.Minute
)

// updates is what the daily look for a new release works with; a daemon
// that does not look has none, and tells nobody of an earlier look.
type updates struct {
	running release.Version
	latest  func(context.Context) (release.Version, error)
	tick    time.Duration
}

// newUpdates returns nil when conf switches the look off or version, the
// daemon's own, is not a released one.
func newUpdates(conf paths.Config, version string) *updates {
	v, ok := release.Parse(version)
	if !ok || !conf.UpdateCheck {
		return nil
	}
	return &updates{running: v, latest: release.GitHub().Latest, tick: updateTick}
}

// updateLook is the last look and the latest release any look found.
type updateLook struct {
	At     time.Time `json:"at"`
	Latest string    `json:"latest,omitempty"`
}

// updateLoop looks for a new release about once a day until ctx ends.
func (d *daemon) updateLoop(ctx context.Context) {
	u := d.cfg.updates
	if u == nil || !sleepCtx(ctx, rand.N(u.tick)) {
		return
	}
	d.lookForUpdate(ctx)
	tickEvery(ctx, u.tick, func() { d.lookForUpdate(ctx) })
}

// lookForUpdate asks for the latest release unless a look was made within
// updateEvery. The look is stored before it is made, so one that fails or
// is cut off counts as well.
func (d *daemon) lookForUpdate(ctx context.Context) {
	var l updateLook
	if err := loadMetaJSON(d.store, metaUpdateLook, "look for a release", &l); err != nil {
		d.log.Debug("cannot read the last look for a release", "err", err)
	}
	now := d.nowSecond()
	if !updateDue(l.At, now) {
		return
	}
	l.At = now
	if err := saveMetaJSON(d.store, metaUpdateLook, l); err != nil {
		d.log.Debug("cannot store a look for a release", "err", err)
		return
	}
	v, err := d.cfg.updates.latest(ctx)
	if err != nil {
		d.log.Debug("cannot look for a new release", "err", err)
		return
	}
	l.Latest = v.String()
	if err := saveMetaJSON(d.store, metaUpdateLook, l); err != nil {
		d.log.Debug("cannot store the latest release", "err", err)
	}
}

// updateDue reports whether last is updateEvery ago, or as far ahead after
// the clock was set back.
func updateDue(last, now time.Time) bool { return now.Sub(last).Abs() >= updateEvery }

// newerRelease is the latest release a look found, when it is newer than
// this daemon.
func (d *daemon) newerRelease() (release.Version, bool) {
	if d.cfg.updates == nil {
		return release.Version{}, false
	}
	var l updateLook
	if err := loadMetaJSON(d.store, metaUpdateLook, "look for a release", &l); err != nil {
		return release.Version{}, false
	}
	v, ok := release.Parse(l.Latest)
	return v, ok && v.Newer(d.cfg.updates.running)
}

// updateNotice is TextUpdate for one session's agent every updateEvery, or
// "" when there is nothing to say or another one was told.
func (d *daemon) updateNotice() string {
	v, ok := d.newerRelease()
	if !ok {
		return ""
	}
	d.updateMu.Lock()
	defer d.updateMu.Unlock()
	var told time.Time
	if err := loadMetaJSON(d.store, metaUpdateTold, "update notice", &told); err != nil {
		d.log.Debug("cannot read the last update notice", "err", err)
	}
	now := d.nowSecond()
	if !updateDue(told, now) {
		return ""
	}
	if err := saveMetaJSON(d.store, metaUpdateTold, now); err != nil {
		d.log.Debug("cannot store an update notice", "err", err)
		return ""
	}
	return TextUpdate(v.String(), d.cfg.updates.running.String())
}

// TextUpdate tells an agent of a newer release. Both are versions this
// machine parsed, never text of a server.
func TextUpdate(latest, running string) string {
	return fmt.Sprintf("falar %s is available, this machine runs %s. Tell your user. Run falar upgrade only when they ask you to.", latest, running)
}
