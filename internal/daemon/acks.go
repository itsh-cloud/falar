package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
)

const (
	warnAckConflict    = "ack_conflict"
	warnBadControl     = "bad_control"
	warnControlRefused = "control_refused"
	// warnControlGap is a gap in a control lane, kept apart from text-lane
	// gaps so neither replaces the other.
	warnControlGap = "control_gap"

	// ackFlushEvery is how often queued acknowledgements are sealed.
	ackFlushEvery = 2 * time.Second
	// ackWindow bounds how old an acknowledged sent_at may be: the signed
	// record keeps an envelope for store.RecordRetention, a day longer.
	ackWindow = 29 * 24 * time.Hour
	// maxConflictIDs is how many IDs an ack_conflict warning lists.
	maxConflictIDs = 8

	// A refused control envelope is retried no sooner than controlRetryMin
	// and no later than controlRetryMax, warned about once it is older than
	// controlRefusedAfter, and dropped at controlMaxAge.
	controlRetryMin     = time.Minute
	controlRetryMax     = time.Hour
	controlRefusedAfter = time.Hour
	controlMaxAge       = 7 * 24 * time.Hour
	// controlKeyRetry is the least time between two fetches of one
	// recipient's key for its acknowledgements.
	controlKeyRetry = time.Minute
)

// clearedByRevoke are the warning kinds whose subject is a device and that
// end once that device is revoked.
var clearedByRevoke = map[string]bool{warnAckConflict: true, warnSilentPeer: true, warnAckMissing: true}

func (d *daemon) ackLoop(ctx context.Context) {
	tickEvery(ctx, d.cfg.ackEvery, func() {
		d.flushAcks(ctx)
		d.flushLinkAcks(ctx)
		d.flushProjectAcks(ctx)
	})
}

// flushAcks seals the queued acknowledgements, up to envelope.MaxAcks per
// recipient, into one control envelope each. A recipient whose control
// lane still holds an unsent envelope gets none, so its acknowledgements
// coalesce in the queue. Nothing is sealed in a stop or a pause.
func (d *daemon) flushAcks(ctx context.Context) {
	targets, err := d.store.AckTargets()
	if err != nil {
		d.log.Error("cannot read the acknowledgement queue", "err", err)
		return
	}
	sealed := false
	for _, to := range targets {
		if ctx.Err() != nil || d.blocked() != nil {
			break
		}
		pending, err := d.store.ControlPending(to)
		if err != nil {
			d.log.Error("cannot read the outbox", "err", err)
			continue
		}
		if pending {
			continue
		}
		st := d.chain.State()
		e, ok := st.Device(to)
		if !ok || e.Kind != chain.KindDevice {
			continue // Purge drops acknowledgements to revoked devices
		}
		// The key is fetched here, since sealControl runs in a transaction.
		if !d.ackKey(ctx, e) {
			continue
		}
		err = d.store.Update(func(tx *store.Tx) error {
			acks, err := tx.TakeAcks(to, envelope.MaxAcks)
			if err != nil || len(acks) == 0 {
				return err
			}
			return d.sealControl(tx, st, to, envelope.Message{Acks: acks})
		})
		if err != nil {
			d.log.Error("cannot seal acknowledgements", "device", to.String(), "err", err)
			continue
		}
		sealed = true
	}
	if sealed {
		d.wakeSender()
	}
}

// controlKey makes sure the current key of e is stored for sealControl,
// and raises key_unavailable naming e when the relay does not serve it.
func (d *daemon) controlKey(ctx context.Context, e chain.Entry) error {
	_, err := d.recipientKey(ctx, e)
	if errors.Is(err, errKeyUnavailable) {
		d.warn(warnKeyUnavailable, e.ID.String(), fmt.Sprintf(
			"the current encryption key of device %s could not be fetched from the relay; acknowledgements and announcements to it wait until it can", e.ID))
	}
	return err
}

// ackKey is controlKey for the acknowledgement flush. After a failed fetch
// it fetches e's key again no sooner than controlKeyRetry later, so the
// flush interval does not set the pace of fetches and log lines.
func (d *daemon) ackKey(ctx context.Context, e chain.Entry) bool {
	if e.InitialEnc.Hash() == e.EncHash {
		return true
	}
	if _, ok, err := d.store.PeerKey(e.EncHash); err != nil || ok {
		if err != nil {
			d.log.Error("cannot read a stored key", "err", err)
		}
		return ok
	}
	now := d.now()
	d.mu.Lock()
	due := !now.Before(d.keyRetry[e.ID])
	if due {
		d.keyRetry[e.ID] = now.Add(controlKeyRetry)
	}
	d.mu.Unlock()
	if !due {
		return false
	}
	if err := d.controlKey(ctx, e); err != nil {
		d.log.Warn("cannot get a device's key for its acknowledgements", "device", e.ID.String(), "err", cutForLog(err.Error()))
		return false
	}
	d.mu.Lock()
	delete(d.keyRetry, e.ID)
	d.mu.Unlock()
	return true
}

// sealControl seals m, an announcement or acknowledgements, to device to in
// its control lane, queues it and records it as signed, all in tx. The
// recipient's current key must already be stored: its first key is in the
// chain, a later one fetched by recipientKey. st is taken before tx opens:
// the chain manager writes the store while it holds its lock.
func (d *daemon) sealControl(tx *store.Tx, st *chain.State, to devicekey.ID, m envelope.Message) error {
	e, ok := st.Device(to)
	if !ok || e.Kind != chain.KindDevice {
		return fmt.Errorf("daemon: device %s is not active", to)
	}
	key := e.InitialEnc
	if key.Hash() != e.EncHash {
		var err error
		if key, ok, err = tx.PeerKey(e.EncHash); err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: device %s", errKeyUnavailable, to)
		}
	}
	id, err := envelope.NewID()
	if err != nil {
		return err
	}
	form := store.FormAck
	if m.IsAnnouncement() {
		form = store.FormAnnouncement
	}
	now := d.nowSecond()
	o := store.Outgoing{ID: id, ToDevice: to, ToSession: envelope.ControlSession, Lane: store.LaneControl, CreatedAt: now, NextTry: now}
	_, err = d.queueSealed(tx, st, key, o, envelope.ControlSession, form, m)
	return err
}

// consumeControl takes a verified control envelope: it records it as seen
// and accepted, queues the delivered acknowledgement of an announcement and
// applies the entries of an acknowledgement message. A replay changes
// nothing. It reports whether the envelope was consumed.
func (d *daemon) consumeControl(h envelope.Header, sig envelope.SigHash, m envelope.Message) bool {
	now := d.nowSecond()
	var inWindow func(time.Time) bool
	if m.IsAck() {
		since, err := d.store.SentSince()
		if err != nil {
			d.log.Error("cannot read sent_since", "err", err)
			return false
		}
		from := now.Add(-ackWindow)
		if since.After(from) {
			from = since
		}
		inWindow = func(t time.Time) bool { return !t.Before(from) }
	}
	var conflicts []envelope.Ack
	err := d.store.Update(func(tx *store.Tx) error {
		var ack *envelope.Ack
		if m.IsAnnouncement() {
			ack = &envelope.Ack{FromDevice: h.FromDevice, ID: h.ID, SentAt: h.SentAt, Kind: envelope.AckDelivered, SigHash: sig}
		}
		if err := tx.ConsumeControl(h.FromDevice, h, sig, h.SentAt.Add(envelope.Freshness), ack, now); err != nil {
			return err
		}
		if inWindow == nil {
			return nil
		}
		var err error
		conflicts, err = tx.ApplyAcks(d.self, h.FromDevice, m.Acks, inWindow, now)
		return err
	})
	switch {
	case errors.Is(err, store.ErrSeen):
		return true
	case err != nil:
		d.log.Error("cannot store a control envelope", "err", err)
		return false
	}
	if len(conflicts) > 0 {
		ids := make([]string, 0, maxConflictIDs)
		for _, a := range conflicts[:min(len(conflicts), maxConflictIDs)] {
			ids = append(ids, a.ID)
		}
		d.warn(warnAckConflict, h.FromDevice.String(), fmt.Sprintf(
			"device %s acknowledged envelopes this device has no matching record of sending to it (%s): this device's key or the key of device %s signed envelopes this device did not send. %s",
			h.FromDevice, strings.Join(ids, ", "), h.FromDevice, d.activityCheck(h.FromDevice)))
	}
	return true
}

// activityCheck tells the user how to compare this device's records with
// peer's.
func (d *daemon) activityCheck(peer devicekey.ID) string {
	return fmt.Sprintf("To check, run falar devices activity %s --entries on device %s and pass its output to falar devices activity compare %s on this device. %s",
		d.self, peer, peer, CopyBlockNote)
}

// warnGap warns that n counters were skipped in a lane from device from.
func (d *daemon) warnGap(lane string, n uint64, from devicekey.ID) {
	if lane == store.LaneControl {
		d.warn(warnControlGap, from.String(), fmt.Sprintf(
			"%s from device %s %s missing: possibly suppressed acknowledgements, or acknowledgements that expired while this device was offline. %s",
			plural(n, "control envelope", "control envelopes"), from, isAre(n), d.activityCheck(from)))
		return
	}
	d.warn(warnCounterGap, from.String(), fmt.Sprintf("%s from device %s may be missing", plural(n, "message", "messages"), from))
}

// post sends e, the signed envelope id, to the relay. An attempt that
// reached the relay is recorded as the envelope's first post attempt, at
// the time it began: its request headers were written, the relay answered
// it, or the relay answered anything else while it ran. Headers are not
// flow-controlled, so a relay that holds back the body and stays silent
// still starts the clock. An attempt that never connects while nothing
// arrives from the relay starts nothing.
func (d *daemon) post(ctx context.Context, id string, e envelope.Envelope) error {
	began, answered := d.nowSecond(), d.relay.LastAnswer()
	var wrote atomic.Bool
	trace := &httptrace.ClientTrace{WroteHeaders: func() { wrote.Store(true) }}
	pctx, cancel := context.WithTimeout(httptrace.WithClientTrace(ctx, trace), postTimeout)
	_, err := d.relay.Send(pctx, e)
	cancel()
	var ae *relay.APIError
	if wrote.Load() || err == nil || errors.As(err, &ae) || !d.relay.LastAnswer().Equal(answered) {
		if err := d.store.MarkPostAttempt(id, began); err != nil {
			d.log.Error("cannot record a post attempt", "id", id, "err", err)
		}
	}
	return err
}

// setStatus moves the signed envelope id to st.
func (d *daemon) setStatus(id string, st store.SignedStatus) {
	if err := d.store.SetSignedStatus(id, st, d.nowSecond()); err != nil {
		d.log.Error("cannot record a message status", "id", id, "err", err)
	}
}

// dropControl drops the control envelope o, keeping its counter, once its
// recipient is revoked or it is controlMaxAge old, and reports whether it
// did. The recipient then sees a gap.
func (d *daemon) dropControl(o store.Outgoing) bool {
	e, ok := d.chain.State().Device(o.ToDevice)
	if ok && e.Kind == chain.KindDevice && d.now().Before(o.CreatedAt.Add(controlMaxAge)) {
		return false
	}
	if err := d.store.DeleteOut(o.ID); err != nil {
		d.log.Error("cannot drop a control envelope", "id", o.ID, "err", err)
		return false
	}
	d.log.Info("dropped a control envelope that was never accepted", "id", o.ID, "device", o.ToDevice.String())
	d.clearWarning(warnControlRefused, o.ToDevice)
	return true
}

// controlFailed reschedules the control envelope o after a failed post that
// began at began. A relay answer never drops it: it waits the answer's
// retry_after, within controlRetryMin and controlRetryMax, and warns once o
// is older than controlRefusedAfter.
func (d *daemon) controlFailed(o store.Outgoing, err error, began time.Time) {
	now := d.now()
	wait := d.backoff(o.Attempts)
	var ae *relay.APIError
	answered := errors.As(err, &ae)
	if answered {
		wait = min(max(ae.RetryAfter, controlRetryMin), controlRetryMax)
	}
	d.releases.out.set(o.ID, !answered, began)
	if err := d.store.MarkRetry(o.ID, ceilSecond(now.Add(wait))); err != nil {
		d.log.Error("cannot reschedule a control envelope", "id", o.ID, "err", err)
	}
	if answered && now.Sub(o.CreatedAt) >= controlRefusedAfter {
		d.warn(warnControlRefused, o.ToDevice.String(), fmt.Sprintf(
			"the relay has refused this device's control envelopes to device %s for over an hour; the acknowledgements this device owes device %s wait behind them, so device %s may warn that they are missing",
			o.ToDevice, o.ToDevice, o.ToDevice))
	}
}

func (d *daemon) clearWarning(kind string, subject devicekey.ID) {
	d.mu.Lock()
	delete(d.raised, raisedKey(kind, subject.String()))
	d.mu.Unlock()
	if err := d.store.ClearWarning(kind, subject.String()); err != nil {
		d.log.Error("cannot clear a warning", "kind", kind, "err", err)
	}
}

// clearRevoked removes the warnings that end when their subject device is
// no longer active.
func (d *daemon) clearRevoked() {
	ws, err := d.store.Warnings(store.MaxWarnings + store.MaxRelayWarnings)
	if err != nil {
		d.log.Error("cannot read warnings", "err", err)
		return
	}
	st := d.chain.State()
	for _, w := range ws {
		if !clearedByRevoke[w.Kind] {
			continue
		}
		id, err := devicekey.ParseID(w.Subject)
		if err != nil {
			continue
		}
		if e, ok := st.Device(id); !ok || e.Kind != chain.KindDevice {
			d.clearWarning(w.Kind, id)
		}
	}
}

// sent lists the text messages a session sent, newest first, or the one
// message r.ID names, with what this device knows of their delivery.
func (d *daemon) sent(ctx context.Context, r SentReq) (SentRes, error) {
	s, err := d.session(r.Session)
	if err != nil {
		return SentRes{}, err
	}
	if err := d.store.ExpireSigned(d.now()); err != nil {
		return SentRes{}, err
	}
	limit := r.Limit
	switch {
	case limit <= 0:
		limit = 20
	case limit > 100:
		limit = 100
	}
	var overProjects []SentMessage
	if asksProjects(ctx) {
		if overProjects, err = d.projectSent(s.ID, r.ID, limit); err != nil {
			return SentRes{}, err
		}
		if r.ID != "" && len(overProjects) > 0 {
			return SentRes{Messages: overProjects}, nil
		}
	}
	var rows []store.SignedRow
	if r.ID != "" {
		row, ok, err := d.store.SignedByID(r.ID)
		if err != nil {
			return SentRes{}, err
		}
		if !ok || row.Form != store.FormText || row.FromSession != s.ID {
			return SentRes{}, userErr(http.StatusNotFound, "this session sent no message with ID %q", r.ID)
		}
		rows = append(rows, row)
	} else if rows, err = d.store.Signed(s.ID, limit); err != nil {
		return SentRes{}, err
	}
	res := SentRes{Messages: make([]SentMessage, 0, len(rows))}
	for _, row := range rows {
		m := SentMessage{ID: row.ID, ToSession: row.ToSession, ToDevice: row.ToDevice,
			SentAt: row.SentAt, Status: string(row.Status), DeliveredAt: row.DeliveredAt, ReadAt: row.ReadAt, Error: row.Error}
		if row.Link != "" {
			m.Link = d.linkLabel(row.Link)
		}
		res.Messages = append(res.Messages, m)
	}
	if len(overProjects) > 0 {
		res.Messages = append(res.Messages, overProjects...)
		slices.SortStableFunc(res.Messages, func(a, b SentMessage) int { return b.SentAt.Compare(a.SentAt) })
		res.Messages = res.Messages[:min(len(res.Messages), limit)]
	}
	return res, nil
}
