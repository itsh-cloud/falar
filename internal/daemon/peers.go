package daemon

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
)

const (
	warnIsolated   = "isolated"
	warnSilentPeer = "silent_peer"
	warnAckMissing = "ack_missing"

	// detectEvery is the uptime tick; a tick adds at most this much to
	// either clock, so waking from sleep does not make them jump.
	detectEvery = 30 * time.Second
	// reachableWithin is how recent the relay's last answer must be for
	// reachable_uptime to advance.
	reachableWithin = 6 * time.Hour
	// isolatedAfter, silentAfter and ackMissingAfter are how long, in
	// process and reachable uptime, a condition holds before it warns.
	isolatedAfter   = 24 * time.Hour
	silentAfter     = 24 * time.Hour
	ackMissingAfter = 24 * time.Hour

	// announceDelay is how long after an own link is accepted the
	// announcement waits, so several quick appends give one.
	announceDelay = 2 * time.Second
	// announceRetry is how often an announcement that could not be sealed
	// is tried again.
	announceRetry = time.Minute
	// raiseEvery is how often a warning whose condition persists is
	// recorded again.
	raiseEvery = time.Hour
)

// notePeer records the position the verified header h shows for its
// sender. ack marks an acknowledgement envelope. A position at or past the
// sender's pending link ends its silent-peer clock and warning.
func (d *daemon) notePeer(h envelope.Header, ack bool) {
	if h.FromDevice == d.self {
		return
	}
	p := store.PeerPos{Device: h.FromDevice, Seq: h.ChainSeq, Head: chain.Hash(h.ChainHead), SeenAt: h.SentAt}
	if ack {
		p.AckAt = h.SentAt
	}
	reached, err := d.store.NotePeer(p)
	if err != nil {
		d.log.Error("cannot record a peer's position", "err", err)
		return
	}
	if reached {
		d.clearWarning(warnSilentPeer, h.FromDevice)
	}
}

// requestAnnounce asks for an announcement after announceDelay; requests
// made while one waits are folded into it.
func (d *daemon) requestAnnounce() {
	select {
	case d.announceWake <- struct{}{}:
	default:
	}
}

func (d *daemon) announceLoop(ctx context.Context) {
	t := time.NewTicker(announceRetry)
	defer t.Stop()
	for {
		if err := d.announce(ctx); err != nil && ctx.Err() == nil {
			d.log.Warn("cannot announce this device's chain change", "err", cutForLog(err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.announceWake:
			if !sleepCtx(ctx, d.cfg.announceDelay) {
				return
			}
		}
	}
}

func (d *daemon) metaUint(key string) (uint64, bool, error) {
	v, ok, err := d.store.GetMeta(key)
	if err != nil || !ok {
		return 0, false, err
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("daemon: stored %s: %w", key, err)
	}
	return n, true, nil
}

// announce seals an announcement to each other active device that has not
// had one for the own link last accepted, and records it as announced to
// that device in the same transaction. A device added at or after that link
// has it in its chain already. A device whose current key cannot be had is
// left for the next try, so one withheld key holds up no other device. In
// a stop it announces only a revoke, and in a pause nothing.
func (d *daemon) announce(ctx context.Context) error {
	want, ok, err := d.metaUint(store.MetaAnnounceSeq)
	if err != nil || !ok || d.paused() {
		return err
	}
	st := d.chain.State()
	if st.Seq() < want {
		return nil // the commit that applies the link asks again
	}
	peers, err := d.peersByID()
	if err != nil {
		return err
	}
	var due []chain.Entry
	for _, e := range d.otherDevices(st) {
		p := peers[e.ID]
		announced := p.HasAnnounced && p.AnnouncedSeq >= want
		if !announced && e.AddedSeq < want {
			due = append(due, e)
		}
	}
	if len(due) == 0 {
		return nil
	}
	if d.chain.Stops().Any() {
		if revoke, err := d.isRevoke(want); err != nil || !revoke {
			return err
		}
	}
	var to []devicekey.ID
	var missing error
	for _, e := range due {
		if err := d.controlKey(ctx, e); err != nil {
			missing = errors.Join(missing, fmt.Errorf("device %s: %w", e.ID, err))
			continue
		}
		to = append(to, e.ID)
	}
	if len(to) == 0 {
		return missing
	}
	err = d.store.Update(func(tx *store.Tx) error {
		for _, id := range to {
			if err := d.sealControl(tx, st, id, envelope.Message{}); err != nil {
				return err
			}
			if err := tx.SetAnnounced(id, want); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	d.wakeSender()
	return missing
}

// isRevoke reports whether the stored link at seq is a revoke.
func (d *daemon) isRevoke(seq uint64) (bool, error) {
	links, err := d.store.Links()
	if err != nil || seq >= uint64(len(links)) {
		return false, err
	}
	b, err := links[seq].Body()
	return err == nil && b.Type == chain.TypeRevoke, err
}

// otherDevices returns the active device entries other than this device.
func (d *daemon) otherDevices(st *chain.State) []chain.Entry {
	var out []chain.Entry
	for _, e := range st.Devices() {
		if e.Kind == chain.KindDevice && e.ID != d.self {
			out = append(out, e)
		}
	}
	return out
}

// peersByID returns the stored peers keyed by device.
func (d *daemon) peersByID() (map[devicekey.ID]store.Peer, error) {
	peers, err := d.store.Peers()
	if err != nil {
		return nil, err
	}
	byID := make(map[devicekey.ID]store.Peer, len(peers))
	for _, p := range peers {
		byID[p.Device] = p
	}
	return byID, nil
}

// detectLoop advances the uptime clocks and checks liveness every
// cfg.detectEvery until ctx ends. It runs for as long as the daemon
// process does, including while the relay refuses the token.
func (d *daemon) detectLoop(ctx context.Context) {
	d.detectTick()
	tickEvery(ctx, d.cfg.detectEvery, d.detectTick)
}

// detectTick runs one tick at the daemon's time. The relay client stamps
// answers with the wall clock, so the tick takes only whether a new answer
// came since the previous tick.
func (d *daemon) detectTick() {
	at := d.relay.LastAnswer()
	d.mu.Lock()
	answered := !at.IsZero() && !at.Equal(d.lastAnswer)
	d.lastAnswer = at
	d.mu.Unlock()
	d.tickAt(d.now(), answered)
}

// tickAt advances process_uptime by the time since the previous tick, at
// most cfg.detectEvery, and reachable_uptime by as much while the relay
// answered within reachableWithin, then checks liveness. answered records
// a relay answer since the previous tick. A pause holds reachable_uptime
// only when it covered the whole step: the relay says when it begins and
// ends, so a short one at each tick must not stop the clock.
func (d *daemon) tickAt(now time.Time, answered bool) {
	d.mu.Lock()
	prev := d.lastTick
	d.lastTick = now
	paused := !d.pausedSince.IsZero() && !d.pausedSince.After(prev)
	d.mu.Unlock()
	var step time.Duration
	if !prev.IsZero() {
		step = min(max(now.Sub(prev), 0), d.cfg.detectEvery).Round(time.Second)
	}
	c, err := d.store.Clocks()
	if err != nil {
		d.log.Error("cannot read the uptime clocks", "err", err)
		return
	}
	// The answer time is kept in whole seconds, and compared as such.
	sec := now.UTC().Truncate(time.Second)
	if answered {
		c.RelayAnsweredAt = sec
	}
	c.Process += step
	if !c.RelayAnsweredAt.IsZero() && sec.Sub(c.RelayAnsweredAt) <= reachableWithin && !paused {
		c.Reachable += step
	}
	var held time.Duration
	if paused {
		held = step
	}
	if err := d.store.SetClocks(c); err != nil {
		d.log.Error("cannot store the uptime clocks", "err", err)
		return
	}
	d.checkLiveness(now, c, held)
}

// checkLiveness raises and clears silent_peer, ack_missing and isolated
// from the clocks c as stored. held is the last step when a pause covered it.
func (d *daemon) checkLiveness(now time.Time, c store.Clocks, held time.Duration) {
	st := d.chain.State()
	others := d.otherDevices(st)
	byID, err := d.peersByID()
	if err != nil {
		d.logThrottled("cannot read peer positions", err)
		// Without positions no own link counts as confirmed.
		d.checkIsolation(now, st, others, nil, false, c, held)
		return
	}
	for _, e := range others {
		p := byID[e.ID]
		if p.HasPending && c.Reachable-p.PendingSince >= silentAfter {
			d.raise(warnSilentPeer, e.ID.String(), strconv.FormatUint(p.PendingSeq, 10), fmt.Sprintf(
				"device %s has sent nothing that shows its own change at chain position %d for a day of this device's connected time: "+
					"it may be offline or paused, or a relay may be dropping its traffic, which can hide this device's key being used toward it. %s",
				e.ID, p.PendingSeq, d.activityCheck(e.ID)))
		}
		d.checkOwed(e.ID, p, c)
	}
	d.checkIsolation(now, st, others, byID, true, c, held)
}

// checkOwed runs the missing-acknowledgement clock for peer.
func (d *daemon) checkOwed(peer devicekey.ID, p store.Peer, c store.Clocks) {
	n, err := d.store.OwedAcks(peer)
	if err != nil {
		d.log.Error("cannot count owed acknowledgements", "err", err)
		return
	}
	switch {
	case n == 0 && p.HasOwed:
		if err := d.store.StopOwed(peer); err != nil {
			d.log.Error("cannot stop a clock", "err", err)
		}
		d.clearWarning(warnAckMissing, peer)
	case n > 0 && !p.HasOwed:
		if err := d.store.StartOwed(peer, c.Reachable); err != nil {
			d.log.Error("cannot start a clock", "err", err)
		}
	case n > 0 && c.Reachable-p.OwedSince >= ackMissingAfter:
		d.raise(warnAckMissing, peer.String(), "", fmt.Sprintf(
			"device %s has not acknowledged %s from this device although it has sent envelopes since: "+
				"a relay dropping this device's envelopes or the acknowledgements of device %s can hide this device's key being used toward it. %s",
			peer, plural(n, "envelope", "envelopes"), peer, d.activityCheck(peer)))
	}
}

// checkIsolation runs the isolation clock on process uptime while another
// active device exists and any isolation condition holds. It fails closed:
// an unreadable input leaves out only the conditions it feeds and never
// clears the alarm, and an unreadable clock raises it at once while a
// condition holds. peersRead is false when the peer positions could not be
// read. A pause keeps confirmations away, so while nothing but one is
// missing the clock does not count held; it is never cleared for a pause.
func (d *daemon) checkIsolation(now time.Time, st *chain.State, others []chain.Entry, peers map[devicekey.ID]store.Peer, peersRead bool, c store.Clocks, held time.Duration) {
	reasons, unconfirmed, complete := []string(nil), false, true
	if len(others) > 0 {
		reasons, unconfirmed, complete = d.isolationReasons(now, st, others, peers)
		complete = complete && peersRead
	}
	since, running, err := d.metaUint(store.MetaIsolationSince)
	if err != nil {
		d.logThrottled("cannot read the isolation clock", err)
	}
	switch {
	case len(reasons) == 0 && !complete:
		return
	case len(reasons) == 0:
		if running || err != nil {
			if err := d.store.DeleteMeta(store.MetaIsolationSince); err != nil {
				d.log.Error("cannot stop the isolation clock", "err", err)
			}
			d.clearWarning(warnIsolated, d.self)
		}
		return
	case err != nil: // raise
	case !running:
		if err := d.store.SetMeta(store.MetaIsolationSince, strconv.FormatInt(int64(c.Process/time.Second), 10)); err != nil {
			d.log.Error("cannot start the isolation clock", "err", err)
		}
		return
	}
	if err == nil && held > 0 && unconfirmed && complete && len(reasons) == 1 {
		since += uint64(held / time.Second)
		if err := d.store.SetMeta(store.MetaIsolationSince, strconv.FormatUint(since, 10)); err != nil {
			d.log.Error("cannot hold the isolation clock", "err", err)
		}
	}
	if err == nil && c.Process-time.Duration(since)*time.Second < isolatedAfter {
		return
	}
	summary := strings.Join(reasons, "; ")
	var b strings.Builder
	fmt.Fprintf(&b, "this device may be cut off from the account's other devices: %s.", summary)
	for _, e := range others {
		if p := peers[e.ID]; p.HasPos {
			fmt.Fprintf(&b, " Device %s was last heard from at %s, at chain position %d.", e.ID, p.SeenAt.Format(time.RFC3339), p.Seq)
		} else {
			fmt.Fprintf(&b, " Device %s has not been heard from.", e.ID)
		}
	}
	if c.RelayAnsweredAt.IsZero() {
		b.WriteString(" This device has not reached the relay since it started keeping track.")
	} else {
		fmt.Fprintf(&b, " This device last reached the relay at %s.", c.RelayAnsweredAt.Format(time.RFC3339))
	}
	fmt.Fprintf(&b, " A relay cutting this device off and a takeover of its key look the same from here. To tell them apart, "+
		"run falar devices rotations %s on another device and compare the chain positions and link hashes with the same command here, "+
		"and run falar devices activity %s --entries on another device and pass its output to falar devices activity compare with that device's ID here. %s",
		d.self, d.self, CopyBlockNote)
	d.raise(warnIsolated, d.self.String(), summary, b.String())
}

// isolationReasons lists the isolation conditions that hold, whether an
// unconfirmed own link is among them, and whether every input was read. An
// input it cannot read is logged and leaves out only the conditions it
// feeds; an unreadable confirmation start counts every accepted own link.
func (d *daemon) isolationReasons(now time.Time, st *chain.State, others []chain.Entry, peers map[devicekey.ID]store.Peer) (reasons []string, unconfirmed, complete bool) {
	self, ok := st.Device(d.self)
	if !ok {
		return nil, false, true
	}
	complete = true
	own, err := d.store.OwnLinks()
	if err != nil {
		d.logThrottled("cannot read this device's own links for the isolation check", err)
		complete = false
	}
	from, _, err := d.metaUint(store.MetaConfirmFromSeq)
	if err != nil {
		d.logThrottled("cannot read the confirmation start for the isolation check", err)
		from, complete = 0, false
	}
	var confirmed uint64
	heard := false
	for _, e := range others {
		if p := peers[e.ID]; p.HasPos && (!heard || p.Seq > confirmed) {
			confirmed, heard = p.Seq, true
		}
	}
	var last uint64 // the last unconfirmed own link
	for _, o := range own {
		switch {
		case o.Status == store.OwnAccepted && o.Seq > from && (!heard || o.Seq > confirmed):
			last, unconfirmed = o.Seq, true
		case o.Status == store.OwnPending:
			reasons = append(reasons, fmt.Sprintf("the relay has not confirmed this device's change at chain position %d", o.Seq))
		case o.Status == store.OwnRefused:
			reasons = append(reasons, fmt.Sprintf("the relay refused this device's change at chain position %d", o.Seq))
		}
	}
	if unconfirmed {
		reasons = append(reasons, fmt.Sprintf("no other device has confirmed this device's change at chain position %d", last))
	}
	if due := self.KeySince.Add(d.cfg.rotateEvery); !now.Before(due) {
		reasons = append(reasons, "this device's key rotation has been due since "+due.UTC().Format(time.RFC3339))
	}
	r, refused, err := d.cfg.tokenRefused()
	switch {
	case err != nil:
		d.logThrottled("cannot read the refused-token mark for the isolation check", err)
		complete = false
	case refused:
		at := ""
		if !r.At.IsZero() {
			at = " at " + r.At.Format(time.RFC3339)
		}
		reasons = append(reasons, "the relay refused this device's token"+at+
			" although the device list shows the device as active (run falar login to replace the token)")
	}
	return reasons, unconfirmed, complete
}

type raisedWarning struct {
	summary string
	at      time.Time
}

func raisedKey(kind, subject string) string { return kind + "\x00" + subject }

// raise records the alarm kind for subject while its condition holds. A
// check runs every tick, so the row is written only when the condition is
// new to this process, its summary changed, or raiseEvery passed.
func (d *daemon) raise(kind, subject, summary, detail string) {
	key := raisedKey(kind, subject)
	now := d.now()
	d.mu.Lock()
	r, ok := d.raised[key]
	fresh := !ok || r.summary != summary || now.Sub(r.at) >= raiseEvery
	if fresh {
		d.raised[key] = raisedWarning{summary: summary, at: now}
	}
	d.mu.Unlock()
	if fresh {
		d.warn(kind, subject, detail)
	}
}
