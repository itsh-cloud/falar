package daemon

import (
	"context"
	"net"
	"slices"
	"strings"
	"time"
)

const (
	// netEvery is how often the network and the clocks are looked at.
	netEvery = 3 * time.Second
	// wakeSlack is how much longer than netEvery a look may take to come
	// before the machine counts as having slept.
	wakeSlack = 10 * time.Second
	// netChecks is how many changes in a row are passed on at once, and
	// netCheckGap how long it takes to earn one of them back: interfaces
	// that come and go all the time must not keep the stream dialling.
	netChecks   = 3
	netCheckGap = time.Minute
)

// netWatch notices a change of network and a wake-up from sleep.
type netWatch struct {
	addrs   func() (string, error)
	seen    string
	pending bool          // a change waits to be passed on
	used    time.Duration // time to earn back, netCheckGap for each check
}

// watchNetwork calls changed when the machine's addresses change or it wakes
// up, until ctx ends.
func watchNetwork(ctx context.Context, changed func()) {
	w := netWatch{addrs: upAddrs}
	w.seen, _ = w.addrs()
	last := time.Now()
	tickEvery(ctx, netEvery, func() {
		now := time.Now()
		mono, wall := now.Sub(last), now.Round(0).Sub(last.Round(0))
		last = now
		if w.look(mono, wall) {
			changed()
		}
	})
}

// look reports whether a change is to be passed on, mono and wall after the
// last look by the two clocks. The monotonic clock stands still during sleep
// on some systems and the wall clock can be set back, so the longer one
// counts.
func (w *netWatch) look(mono, wall time.Duration) bool {
	step := max(mono, wall)
	w.used = max(w.used-step, 0)
	if step > netEvery+wakeSlack {
		w.pending = true
	}
	// Without any address there is nothing to dial on: the next one counts.
	if cur, err := w.addrs(); err == nil && cur != w.seen {
		w.seen = cur
		w.pending = w.pending || cur != ""
	}
	if !w.pending || w.used > (netChecks-1)*netCheckGap {
		return false
	}
	w.pending = false
	w.used += netCheckGap
	return true
}

// upAddrs lists the addresses of the interfaces that are up. Loopback and
// link-local addresses are left out: they reach no relay, and containers
// bring link-local ones up and down.
func upAddrs() (string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	var out []string
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, err := i.Addrs()
		if err != nil {
			continue // gone since it was listed
		}
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
				out = append(out, i.Name+" "+n.String())
			}
		}
	}
	slices.Sort(out)
	return strings.Join(out, "\n"), nil
}

// networkChanged has the stream check its connection, or dial now.
func (d *daemon) networkChanged() {
	d.mu.Lock()
	s := d.stream
	d.mu.Unlock()
	if s != nil {
		s.Recheck()
	}
}
