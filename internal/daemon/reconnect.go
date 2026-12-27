package daemon

import (
	"math/rand/v2"
	"sync"
	"time"
)

const (
	// releaseSpread bounds the random delay before a reconnected device sends
	// what waited: a relay that restarts gets its devices back all at once.
	releaseSpread = 3 * time.Second
	// releaseGap is the least time between two releases, so a stream that
	// keeps dropping does not set the pace of the retries.
	releaseGap = 10 * time.Second
)

// ownWaits holds what waits out this device's own backoff, as opposed to a
// wait the relay asked for, with the time the failed attempt began (for a
// file, see fileBackoff). It is kept in memory only: after a restart nothing
// tells the two apart, and every stored wait is kept.
type ownWaits[K comparable] struct {
	mu    sync.Mutex
	began map[K]time.Time
}

// set records whether the wait of id, after an attempt that began at began,
// is the device's own.
func (w *ownWaits[K]) set(id K, own bool, began time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !own {
		delete(w.began, id)
		return
	}
	if w.began == nil {
		w.began = map[K]time.Time{}
	}
	w.began[id] = began
}

// take returns the IDs whose attempt began before at and forgets them. One
// that failed only after at counts too: it began before the network was back.
func (w *ownWaits[K]) take(at time.Time) []K {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []K
	for id, began := range w.began {
		if began.Before(at) {
			out = append(out, id)
			delete(w.began, id)
		}
	}
	return out
}

// fileKey names a received file: its inbox row and index.
type fileKey struct {
	row int64
	idx int
}

// releaser makes what waits out its own backoff due once the stream is
// connected again. Each loop takes its release and changes its own rows, so
// a release never meets a post of the same row.
type releaser struct {
	out   ownWaits[string]  // outbox and link outbox rows, by message ID
	proj  ownWaits[string]  // project outbox rows, by message ID
	files ownWaits[fileKey] // downloads
	// reports holds the sessions whose report got no answer.
	reports ownWaits[string]

	// Each channel hands one loop the time of the connect: what was tried
	// before it is due.
	outbox, uploads, fetches              chan time.Time
	projOutbox, projUploads, projSessions chan time.Time

	mu        sync.Mutex
	pending   bool
	connected time.Time // the last connect
	last      time.Time // the last release
}

func newReleaser() *releaser {
	r := &releaser{}
	for _, ch := range r.loops() {
		*ch = make(chan time.Time, 1)
	}
	return r
}

func (r *releaser) loops() []*chan time.Time {
	return []*chan time.Time{&r.outbox, &r.uploads, &r.fetches, &r.projOutbox, &r.projUploads, &r.projSessions}
}

// releaseSoon runs on each connect of the stream.
func (d *daemon) releaseSoon() {
	r := d.releases
	r.mu.Lock()
	defer r.mu.Unlock()
	r.connected = time.Now()
	if r.pending {
		return
	}
	r.pending = true
	delay := max(rand.N(d.cfg.releaseSpread), time.Until(r.last.Add(releaseGap)))
	time.AfterFunc(delay, func() {
		r.mu.Lock()
		r.pending, r.last = false, time.Now()
		at := r.connected
		r.mu.Unlock()
		for _, id := range r.reports.take(at) {
			d.pushes.add(id)
		}
		d.releaseAsks(at)
		for _, ch := range r.loops() {
			select {
			case <-*ch: // an older release its loop had no time for
			default:
			}
			*ch <- at
		}
	})
}

// releaseOutbox makes the envelopes due that were tried before at and wait
// out their own backoff. Each lane still posts its oldest envelope first.
func (d *daemon) releaseOutbox(at time.Time) {
	if err := d.store.MarkDue(d.releases.out.take(at), d.now()); err != nil {
		d.log.Error("cannot reschedule the waiting messages", "err", err)
	}
}

// releaseProjectOutbox is releaseOutbox for the project envelopes.
func (d *daemon) releaseProjectOutbox(at time.Time) {
	for _, id := range d.releases.proj.take(at) {
		if err := d.store.ReleaseProjectOut(id, d.now()); err != nil {
			d.log.Error("cannot reschedule a project envelope", "id", id, "err", err)
		}
	}
}

// releaseLists is releaseOutbox for the session lists of sent whose last try
// failed.
func releaseLists(sent map[string]sentList, at time.Time) {
	for key, l := range sent {
		if !l.from.IsZero() && l.from.Before(at) {
			l.gap, l.from = time.Time{}, time.Time{}
			sent[key] = l
		}
	}
}

// releaseFetches is releaseOutbox for the downloads.
func (d *daemon) releaseFetches(at time.Time) {
	for _, k := range d.releases.files.take(at) {
		if err := d.store.MarkFileDue(k.row, k.idx, d.now()); err != nil {
			d.log.Error("cannot reschedule a file", "err", err)
		}
	}
}

// releaseUploads is releaseOutbox for the uploads in retry.
func releaseUploads(retry map[string]fileRetry, at time.Time) {
	for id, r := range retry {
		if r.from.Before(at) {
			r.next = time.Time{}
			retry[id] = r
		}
	}
}
