package daemon

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
)

const (
	warnBadEnvelope   = "bad_envelope"
	warnBadSignature  = "bad_signature"
	warnOpenFailed    = "open_failed"
	warnCounterGap    = "counter_gap"
	warnHeldFull      = "held_full"
	warnSendRefused   = "send_refused"
	warnSessionsInval = "relay_sessions_invalid"

	dupWindow     = 30 * time.Second
	postTimeout   = 10 * time.Second
	ownTimeout    = 12 * time.Second // bounds postOwn, below inlineHold
	inlineHold    = 15 * time.Second // keeps the sender loop off a row while the request posts it
	maxBackoff    = 5 * time.Minute
	senderSyncGap = time.Minute
)

// inlineRefusals end a send request with the code's text and give its
// counter back; anything else leaves the message queued.
var inlineRefusals = map[string]bool{
	api.CodeBadRequest: true, api.CodeNotFound: true, api.CodeDeviceNotActive: true, api.CodeTooLarge: true,
	api.CodeForbidden: true, api.CodeLimitReached: true, api.CodeRateLimited: true,
	api.CodeDevicePaused: true,
}

// queuedRefusals drop a queued message with a warning. The sender loop
// waits out a rate limit instead.
var queuedRefusals = map[string]bool{
	api.CodeBadRequest: true, api.CodeNotFound: true, api.CodeDeviceNotActive: true, api.CodeTooLarge: true,
	api.CodeForbidden: true, api.CodeLimitReached: true,
}

// send seals a message to the session r.To names and queues it, or holds
// it unsealed while the recipient's current key cannot be used. The first
// message to a device with nothing queued is posted within the request. A
// send with files, or one behind a send with files that still waits, is
// queued for the upload loop (sendFiles, queueFileSend).
func (d *daemon) send(ctx context.Context, r SendReq) (SendRes, error) {
	if err := d.blocked(); err != nil {
		return SendRes{}, err
	}
	from, err := d.liveSession(r.FromSession)
	if err != nil {
		return SendRes{}, err
	}
	if r.Project != "" { // first: such a send never goes to a session of the own account
		return d.sendProject(ctx, r, from)
	}
	if r.Link != "" && r.To != "" {
		return SendRes{}, userErr(http.StatusBadRequest, "name the recipient with to or with link, not both")
	}
	if len(r.Files) > 0 {
		return d.sendFiles(ctx, r, from)
	}
	if r.Link != "" {
		return d.sendLink(ctx, r, from)
	}
	if err := checkText(r.Text, false); err != nil {
		return SendRes{}, err
	}
	d.touch(from)
	to, err := d.resolve(ctx, r.To)
	if err != nil {
		return SendRes{}, err
	}
	st := d.chain.State()
	entry, ok := st.Device(to.DeviceID)
	if !ok || entry.Kind != chain.KindDevice {
		return SendRes{}, userErr(http.StatusConflict, "recipient device revoked")
	}

	dup := sha256.Sum256([]byte(from.ID + "\x00" + to.ID + "\x00" + r.Text))
	if !d.reserve(dup, d.nowSecond()) {
		return SendRes{}, userErr(http.StatusConflict, "duplicate message: the same text went to this session less than 30 seconds ago")
	}
	id, err := envelope.NewID()
	if err != nil {
		d.release(dup)
		return SendRes{}, err
	}
	behind, err := d.store.FileSendWaiting(from.ID, to.ID)
	if err != nil {
		d.release(dup)
		return SendRes{}, err
	}
	if behind {
		res, err := d.queueFileSend(store.FileSend{ID: id, FromSession: from.ID, ToDevice: to.DeviceID, ToSession: to.ID,
			Text: r.Text, CreatedAt: d.nowSecond()})
		if err != nil {
			d.release(dup)
		}
		return res, err
	}
	key, reason, err := d.textKey(ctx, entry)
	if err != nil {
		d.release(dup)
		return SendRes{}, err
	}
	// The key fetch can be slow, so the stops and the recipient's entry
	// are read again right before sealing.
	st = d.chain.State()
	if err := d.stillSealable(st, entry, reason == ""); err != nil {
		d.release(dup)
		return SendRes{}, err
	}
	msg := store.HeldOut{ID: id, FromSession: from.ID, ToDevice: to.DeviceID, ToSession: to.ID, Text: r.Text, Reason: reason}
	// sent_at is stamped after the key is fetched, right before queuing.
	now := d.nowSecond()
	var out store.Outgoing
	inline := false
	err = d.updateHeld(func(tx *store.Tx) error {
		if reason != "" {
			if err := tx.ExpireHeldOut(now); err != nil {
				return err
			}
			msg.CreatedAt = now
			return tx.HoldOut(msg)
		}
		// Only the text lane: a control envelope waiting in its own lane
		// does not hold this message back.
		queued, err := tx.HasQueued(to.DeviceID)
		if err != nil {
			return err
		}
		// Text held for this recipient goes ahead of this message.
		held, err := d.sealHeld(tx, st, to.DeviceID, key, now)
		if err != nil {
			return err
		}
		inline = !queued && held == 0
		next := now
		if inline {
			next = now.Add(inlineHold)
		}
		out, err = d.sealText(tx, st, key, msg, now, next)
		return err
	})
	switch {
	case errors.Is(err, store.ErrHeldOutFull):
		d.release(dup)
		return SendRes{}, userErr(http.StatusConflict, "%d messages or %d MiB of text are already held for device %s until its encryption key can be used; this message was not sent",
			store.MaxHeldOut, store.MaxHeldOutBytes>>20, to.DeviceID)
	case err != nil:
		d.release(dup)
		return SendRes{}, err
	case reason != "":
		return SendRes{ID: id, Queued: true, Status: SendHeld}, nil
	case !inline:
		d.wakeSender()
		return SendRes{ID: id, Queued: true, Status: SendQueued}, nil
	}

	perr := d.postOwn(ctx, id, out.Envelope)
	if perr == nil {
		if err := d.store.DeleteOut(id); err != nil {
			return SendRes{}, err
		}
		d.setStatus(id, store.SignedSent)
		return SendRes{ID: id, Status: SendSent}, nil
	}
	if inlineRefusals[relay.ErrorCode(perr)] {
		if err := d.store.DeleteOut(id); err != nil {
			return SendRes{}, err
		}
		if err := d.store.ReleaseOutCounter(to.DeviceID, out.Counter); err != nil {
			return SendRes{}, err
		}
		d.setStatus(id, store.SignedRefused)
		d.release(dup)
		if refusedPaused(perr) {
			return SendRes{}, errPaused
		}
		return SendRes{}, userErr(http.StatusConflict, "%s", perr.Error())
	}
	d.log.Info("send queued after a failed post", "id", id, "err", perr)
	if err := d.store.MarkRetry(id, d.now()); err != nil {
		return SendRes{}, err
	}
	d.wakeSender()
	return SendRes{ID: id, Queued: true, Status: SendQueued}, nil
}

// reserve records a send for duplicate suppression and reports whether the
// same send happened within dupWindow.
func (d *daemon) reserve(key [sha256.Size]byte, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, t := range d.recent {
		if now.Sub(t) >= dupWindow {
			delete(d.recent, k)
		}
	}
	if _, ok := d.recent[key]; ok {
		return false
	}
	d.recent[key] = now
	return true
}

func (d *daemon) release(key [sha256.Size]byte) {
	d.mu.Lock()
	delete(d.recent, key)
	d.mu.Unlock()
}

// resolve finds the session a send names: by ID, else by its unique name.
// A name matches only a session that is not offline and whose name starts
// with its device's name in the verified chain, so no session can take
// another machine's session names.
func (d *daemon) resolve(ctx context.Context, to string) (Peer, error) {
	list, err := d.peers(ctx)
	if err != nil {
		return Peer{}, d.relayFailure(http.StatusBadGateway, "the session list is unavailable", err)
	}
	var named []Peer
	for _, p := range list {
		if p.ID == to {
			return p, nil
		}
		if p.Name == to && p.Machine != "" && strings.HasPrefix(p.Name, p.Machine+"/") && p.Status != api.StatusOffline {
			named = append(named, p)
		}
	}
	switch len(named) {
	case 0:
		return Peer{}, userErr(http.StatusNotFound, "no session named %q", to)
	case 1:
		return named[0], nil
	}
	ids := make([]string, len(named))
	for i, p := range named {
		ids[i] = p.ID
	}
	return Peer{}, userErr(http.StatusConflict, "several sessions are named %q: %s; send to a session ID", to, strings.Join(ids, ", "))
}

func (d *daemon) wakeSender() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func (d *daemon) senderLoop(ctx context.Context) {
	t := time.NewTicker(d.cfg.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.wake:
		case at := <-d.releases.outbox:
			d.releaseOutbox(at)
		}
		d.flushOutbox(ctx)
		d.flushLinkOutbox(ctx)
	}
}

// flushOutbox posts each recipient device's oldest due envelope until none
// is due. A paused device posts nothing.
func (d *daemon) flushOutbox(ctx context.Context) {
	for ctx.Err() == nil && !d.paused() {
		due, err := d.store.DueOut(d.now())
		if err != nil {
			d.log.Error("cannot read the outbox", "err", err)
			return
		}
		progressed := false
		for _, o := range due {
			if d.postOut(ctx, o) {
				progressed = true
			}
		}
		if !progressed {
			return
		}
	}
}

// postOut posts o and reports whether its row is gone. A text envelope the
// relay refuses is dropped and gives its counter back; a control envelope
// stays at the head of its lane (dropControl, controlFailed).
func (d *daemon) postOut(ctx context.Context, o store.Outgoing) bool {
	control := o.Lane == store.LaneControl
	if control && d.dropControl(o) {
		return true
	}
	began := time.Now()
	err := d.postOwn(ctx, o.ID, o.Envelope)
	if err == nil {
		if err := d.store.DeleteOut(o.ID); err != nil {
			d.log.Error("cannot delete a sent message", "id", o.ID, "err", err)
			return false
		}
		d.setStatus(o.ID, store.SignedSent)
		if control {
			d.clearWarning(warnControlRefused, o.ToDevice)
		}
		return true
	}
	if ctx.Err() != nil || refusedPaused(err) {
		return false // the envelope waits out a pause as it is
	}
	if control {
		d.controlFailed(o, err, began)
		return false
	}
	now := d.now()
	code := relay.ErrorCode(err)
	var ae *relay.APIError
	wait, own := d.backoff(o.Attempts), true
	switch {
	case queuedRefusals[code]:
		if err := d.store.DeleteOut(o.ID); err != nil {
			d.log.Error("cannot delete a refused message", "id", o.ID, "err", err)
			return false
		}
		if err := d.store.ReleaseOutCounter(o.ToDevice, o.Counter); err != nil {
			d.log.Error("cannot release a counter", "err", err)
		}
		d.setStatus(o.ID, store.SignedRefused)
		d.warn(warnSendRefused, o.ToDevice.String(), fmt.Sprintf("a queued message to device %s was refused: %s", o.ToDevice, err))
		return true
	case (code == api.CodeRateLimited || code == api.CodeUnavailable) && errors.As(err, &ae) && ae.RetryAfter > 0:
		wait, own = ae.RetryAfter, false
	}
	d.releases.out.set(o.ID, own, began)
	if err := d.store.MarkRetry(o.ID, ceilSecond(now.Add(wait))); err != nil {
		d.log.Error("cannot reschedule a message", "id", o.ID, "err", err)
	}
	return false
}

// postOwn is post. When the relay answers bad_request, it reports the sending
// session and posts once more: the relay may not know the session, since its
// report is still under way or the relay deleted it after a week offline. When
// the report fails for now, its error is returned, so the message waits and
// does not count as refused.
func (d *daemon) postOwn(ctx context.Context, id string, e envelope.Envelope) error {
	ctx, cancel := context.WithTimeout(ctx, ownTimeout)
	defer cancel()
	err := d.post(ctx, id, e)
	if relay.ErrorCode(err) != api.CodeBadRequest {
		return err
	}
	h, herr := envelope.PeekHeader(e)
	if herr != nil || envelope.IsControl(h) {
		return err
	}
	s, ok, serr := d.store.Session(h.FromSession)
	if serr != nil || !ok {
		return err
	}
	rerr := d.push(ctx, s)
	switch code := relay.ErrorCode(rerr); {
	case rerr == nil:
		return d.post(ctx, id, e)
	case code == api.CodeBadRequest || code == api.CodeConflict || code == api.CodeLimitReached:
		return err // the relay will not take this session
	}
	return rerr
}

// backoff is the wait before the next post of an envelope already tried
// attempts times.
func (d *daemon) backoff(attempts int) time.Duration {
	return min(d.cfg.retryBase<<min(attempts, 20), maxBackoff)
}

// ceilSecond rounds t up to a whole second, since the outbox keeps seconds
// and a retry must not come before the relay's retry_after.
func ceilSecond(t time.Time) time.Time {
	s := t.Truncate(time.Second)
	if s.Before(t) {
		s = s.Add(time.Second)
	}
	return s
}

// streamLoop keeps a delivery stream open from the acknowledged cursor.
// When a message must wait, the stream is restarted from the cursor later,
// so the relay sends the rest again in order.
func (d *daemon) streamLoop(ctx context.Context) {
	for ctx.Err() == nil {
		sctx, cancel := context.WithCancel(ctx)
		s := d.relay.Stream(sctx, d.cursor(), d.cfg.transports)
		d.mu.Lock()
		d.stream, d.cancelStream, d.skipping = s, cancel, false
		d.mu.Unlock()
		var watch sync.WaitGroup
		watch.Go(func() { d.endPauseOn(sctx, s) })
		for ev := range s.Events() {
			d.handleEvent(ctx, s, ev)
		}
		cancel()
		watch.Wait()
		err := s.Err()
		switch {
		case ctx.Err() != nil:
			return
		case relay.ErrorCode(err) == api.CodeUnauthorized:
			d.log.Error("the relay revoked this device's token")
			d.markRevoked()
			return
		case refusedPaused(err):
			d.beginPause()
			d.waitPause(ctx)
		case err != nil && !errors.Is(err, context.Canceled):
			d.log.Error("delivery stream ended", "err", err)
			return
		case d.pausedAgain():
			d.waitPause(ctx)
		}
	}
}

func (d *daemon) handleEvent(ctx context.Context, s *relay.Stream, ev api.Event) {
	switch ev.Type {
	case api.EventMessage:
		d.onMessage(ctx, s, ev)
	case api.EventChain:
		d.requestChainSync()
	case api.EventSessions:
		d.dropPeers()
	case api.EventLink:
		d.linkSyncs.add(ev.LinkID)
	case api.EventProject:
		d.projectEvent(ev.ProjectID)
	case api.EventProjectSessions:
		d.projLists.add(ev.ProjectID + "/" + ev.Member.String())
	case api.EventReady:
		d.syncProjectsOnConn(true)
		// The relay's queue head is below the stored cursor, as after a
		// relay restore: the stream starts again from 0, and the seen set
		// drops the copies of stored envelopes (section 14.8).
		if ev.Seq < d.cursor() {
			d.log.Warn("the relay's queue head is below the stored cursor; replaying the whole queue", "head", ev.Seq)
			if err := d.store.SetMeta(metaCursor, "0"); err != nil {
				d.log.Error("cannot store the cursor", "err", err)
			}
		}
	}
}

func (d *daemon) onMessage(ctx context.Context, s *relay.Stream, ev api.Event) {
	d.mu.Lock()
	skipping := d.skipping
	d.mu.Unlock()
	if skipping || ev.Envelope == nil && ev.LinkEnvelope == nil && ev.ProjectEnvelope == nil {
		return
	}
	d.recvMu.Lock()
	var consumed bool
	switch {
	case ev.LinkEnvelope != nil:
		consumed = d.receiveLink(ctx, ev.LinkID, *ev.LinkEnvelope)
	case ev.ProjectEnvelope != nil:
		consumed = d.receiveProject(ctx, ev.ProjectID, *ev.ProjectEnvelope)
	default:
		consumed = d.receive(ctx, *ev.Envelope)
	}
	d.recvMu.Unlock()
	if consumed {
		if err := d.store.SetMeta(metaCursor, strconv.FormatUint(ev.Seq, 10)); err == nil {
			s.Ack(ev.Seq)
			return
		}
	}
	d.mu.Lock()
	d.skipping = true
	d.mu.Unlock()
}

// badEnvelope warns about an envelope dropped before its signature was
// checked. The subject is fixed: no header field can be trusted yet.
func (d *daemon) badEnvelope(detail string) {
	d.warn(warnBadEnvelope, "relay", detail)
}

// receive handles one envelope in the order the protocol requires and
// reports whether it was consumed: stored, held or deliberately dropped,
// so it may be acknowledged.
func (d *daemon) receive(ctx context.Context, e envelope.Envelope) bool {
	if d.chain.Stops().Any() {
		return false
	}
	now := d.now()
	h, err := envelope.PeekHeader(e)
	if err != nil {
		d.badEnvelope("the relay delivered an envelope that cannot be read")
		return true
	}
	// The store keeps counters as SQLite integers; a larger one could never
	// be recorded and would hold up every envelope behind it.
	if h.Counter > math.MaxInt64 {
		d.badEnvelope("the relay delivered an envelope whose counter is out of range")
		return true
	}
	if h.Account != d.account || h.ToDevice != d.self || h.SentAt.Before(now.Add(-envelope.Freshness)) || h.SentAt.After(now.Add(envelope.MaxSkew)) {
		d.badEnvelope("the relay delivered an envelope for another account or device, or outside its time window")
		return true
	}
	key, ok := d.chain.State().MessageSender(h.FromDevice)
	if !ok && d.syncForSender(ctx, h.FromDevice) {
		key, ok = d.chain.State().MessageSender(h.FromDevice)
	}
	if !ok {
		err := d.store.Hold(store.HeldEnvelope{ID: h.ID, Sender: h.FromDevice, Envelope: e, Until: h.SentAt.Add(envelope.Freshness)})
		switch {
		case errors.Is(err, store.ErrHeldFull):
			d.warn(warnHeldFull, "held", "envelopes from unknown devices were dropped because too many are held")
		case err != nil:
			d.log.Error("cannot hold an envelope", "err", err)
			return false
		}
		return true
	}
	return d.deliver(ctx, h, e, key)
}

// syncForSender syncs for an unknown sender at most once a minute per
// sender and reports whether it synced. Senders come from unverified
// headers, so at most maxSenderSyncs are remembered; past that no sync is
// made for a new sender until older entries expire.
func (d *daemon) syncForSender(ctx context.Context, from devicekey.ID) bool {
	now := d.now()
	d.mu.Lock()
	for id, t := range d.senderSyncs {
		if now.Sub(t) >= senderSyncGap {
			delete(d.senderSyncs, id)
		}
	}
	_, seen := d.senderSyncs[from]
	if seen || len(d.senderSyncs) >= maxSenderSyncs {
		d.mu.Unlock()
		return false
	}
	d.senderSyncs[from] = now
	d.mu.Unlock()
	return d.chain.Sync(ctx) == nil
}

// deliver checks the signature and chain claim of an envelope from a known
// sender, opens it and stores its text. It reports whether the envelope was
// consumed.
func (d *daemon) deliver(ctx context.Context, h envelope.Header, e envelope.Envelope, key []byte) bool {
	if _, err := envelope.VerifySender(e, key); err != nil {
		d.warn(warnBadSignature, h.FromDevice.String(), fmt.Sprintf("an envelope claiming device %s did not verify and was dropped", h.FromDevice))
		return true
	}
	// A key holder can date an envelope before the sender was added, below
	// any record that sender's acknowledgements are checked against.
	if e, ok := d.chain.State().Device(h.FromDevice); ok && h.SentAt.Before(e.AddedAt.Add(-envelope.MaxSkew)) {
		d.warn(warnBadControl, h.FromDevice.String(), fmt.Sprintf("device %s signed an envelope dated %s, before it was added to the device list at %s; it was dropped",
			h.FromDevice, h.SentAt.Format(time.RFC3339), e.AddedAt.Format(time.RFC3339)))
		return true
	}
	v := d.judge(ctx, h)
	switch v {
	case Wait:
		d.scheduleWaitSync()
	case Pass:
		d.mu.Lock()
		d.waitBackoff = 0
		d.mu.Unlock()
	}
	// The sync a judgement makes can set a stop even when the claim passes.
	if v != Pass || d.chain.Stops().Any() {
		return false
	}
	st := d.chain.State()
	opened, m, err := envelope.Open(e, d.now(), d.self, d.account, st.MessageSender, d.lookupKey)
	switch {
	case errors.Is(err, envelope.ErrBadForm):
		// The signature verified before the message was decrypted.
		d.warn(warnBadControl, h.FromDevice.String(),
			fmt.Sprintf("device %s sent an envelope whose content does not match its sessions; it was dropped", h.FromDevice))
		return true
	case err != nil:
		d.warn(warnOpenFailed, h.FromDevice.String(), fmt.Sprintf("an envelope from device %s could not be opened and was dropped", h.FromDevice))
		return true
	}
	h = opened
	d.notePeer(h, m.IsAck())
	lane := store.LaneText
	if envelope.IsControl(h) {
		lane = store.LaneControl
	}
	gap, err := d.store.CheckInCounter(h.FromDevice, lane, h.Counter)
	if err != nil {
		d.log.Error("cannot record a counter", "err", err)
		return false
	}
	if gap > 0 {
		d.warnGap(lane, gap, h.FromDevice)
	}
	if lane == store.LaneControl {
		return d.consumeControl(h, envelope.SigHashOf(e), m)
	}
	stored, err := d.store.StoreIn(store.Incoming{ID: h.ID, ToSession: h.ToSession, FromSession: h.FromSession,
		FromDevice: h.FromDevice, SentAt: h.SentAt, ReceivedAt: d.nowSecond(), Text: m.Text, SigHash: envelope.SigHashOf(e), Refs: m.Files})
	if err != nil {
		d.log.Error("cannot store a message", "err", err)
		return false
	}
	if stored {
		d.notifyArrival()
		if len(m.Files) > 0 {
			wakeUp(d.files.fetchWake)
		}
		d.wakes.add(h.ToSession)
	}
	return true
}

// judge relates the header's chain position to the verified chain, syncing
// once when it is ahead.
func (d *daemon) judge(ctx context.Context, h envelope.Header) Verdict {
	v := d.chain.Judge(h.ChainSeq, chain.Hash(h.ChainHead), h.FromDevice)
	if v != NeedSync {
		return v
	}
	if err := d.chain.Sync(ctx); err != nil {
		return Wait
	}
	if v = d.chain.Judge(h.ChainSeq, chain.Hash(h.ChainHead), h.FromDevice); v == NeedSync {
		return Wait
	}
	return v
}

// retryHeld delivers held envelopes whose sender the chain now knows.
func (d *daemon) retryHeld(ctx context.Context) {
	if d.chain.Stops().Any() {
		return
	}
	d.recvMu.Lock()
	defer d.recvMu.Unlock()
	senders, err := d.store.HeldSenders()
	if err != nil {
		d.log.Error("cannot read held envelopes", "err", err)
		return
	}
	for _, sender := range senders {
		key, ok := d.chain.State().MessageSender(sender)
		if !ok {
			continue
		}
		held, err := d.store.HeldFrom(sender)
		if err != nil {
			d.log.Error("cannot read held envelopes", "err", err)
			continue
		}
		for _, hv := range held {
			if d.chain.Stops().Any() {
				return
			}
			h, err := envelope.PeekHeader(hv.Envelope)
			if err == nil && !d.deliver(ctx, h, hv.Envelope, key) {
				continue
			}
			if err := d.store.DropHeld(hv.Sender, hv.ID); err != nil {
				d.log.Error("cannot drop a held envelope", "err", err)
			}
		}
	}
}

func (d *daemon) notifyArrival() {
	d.mu.Lock()
	close(d.arrived)
	d.arrived = make(chan struct{})
	d.mu.Unlock()
}

func (d *daemon) arrival() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.arrived
}

// read hands out up to r.Limit unread messages of a session and deletes
// their text. On a paused device it fails once there are none.
func (d *daemon) read(ctx context.Context, r ReadReq) (ReadRes, error) {
	s, err := d.session(r.Session)
	if err != nil {
		return ReadRes{}, err
	}
	if s.EndedAt.IsZero() {
		d.touch(s)
	}
	limit := r.Limit
	switch {
	case limit <= 0:
		limit = 20
	case limit > 100:
		limit = 100
	}
	// Nothing is delivered in a stop, and nothing then asks for a read.
	if d.chain.Stops().Any() {
		return ReadRes{Messages: []InMessage{}}, nil
	}
	d.readMu.Lock()
	defer d.readMu.Unlock()
	keys := d.askedInboxKeys(ctx, s.ID)
	ms, err := d.store.Unread(s.ID, limit, keys...)
	if err != nil {
		return ReadRes{}, err
	}
	if len(ms) == 0 && d.paused() {
		return ReadRes{}, errPaused
	}
	res := ReadRes{Messages: make([]InMessage, 0, len(ms))}
	if len(ms) > 0 {
		names := map[string]Peer{}
		if list, err := d.peers(ctx); err == nil {
			for _, p := range list {
				names[p.ID] = p
			}
		}
		st := d.chain.State()
		listed := map[string][]listedSession{}
		rows := make([]int64, len(ms))
		for i, m := range ms {
			im := InMessage{ID: m.ID, FromSession: m.FromSession, FromDevice: m.FromDevice, Text: m.Text, SentAt: m.SentAt}
			for _, f := range m.Files {
				im.Files = append(im.Files, InFile{Name: f.Name, Size: f.Size, Path: f.Path, Error: f.Error})
			}
			switch {
			case m.Project != "":
				d.inProjectMessage(&im, m, listed)
			case m.Link != "":
				im.Link = d.linkLabel(m.Link)
			default:
				if e, ok := st.Device(m.FromDevice); ok {
					im.FromMachine = e.Name
				}
				if p, ok := names[m.FromSession]; ok && p.DeviceID == m.FromDevice {
					im.FromSessionName = p.Name
				}
			}
			res.Messages = append(res.Messages, im)
			rows[i] = m.Row
		}
		// The session list fetch above can take long enough for a stop.
		if d.chain.Stops().Any() {
			return ReadRes{Messages: []InMessage{}}, nil
		}
		if err := d.store.TakeRead(rows, d.nowSecond(), keys...); err != nil {
			return ReadRes{}, err
		}
	}
	if res.Unread, err = d.store.UnreadCount(s.ID, keys...); err != nil {
		return ReadRes{}, err
	}
	return res, nil
}

// unread counts the unread messages of a session.
func (d *daemon) unread(ctx context.Context, r UnreadReq) (UnreadRes, error) {
	if _, err := d.session(r.Session); err != nil {
		return UnreadRes{}, err
	}
	if d.chain.Stops().Any() {
		return UnreadRes{}, nil
	}
	n, err := d.store.UnreadCount(r.Session, d.askedInboxKeys(ctx, r.Session)...)
	return UnreadRes{Unread: n}, err
}

// unreadHeaders returns the headers of the unread messages of session
// from local state: the machine from the verified chain, the name from the
// cached session list, however old, so a hook never waits on the relay.
func (d *daemon) unreadHeaders(session string) ([]header, error) {
	s, err := d.session(session)
	if errors.Is(err, errUnknownSession) || errors.Is(err, errUserEnded) {
		return nil, nil // it ended while its hook ran
	}
	if err != nil {
		return nil, err
	}
	hs, err := d.store.UnreadHeaders(session, d.inboxKeys(s)...)
	if err != nil || len(hs) == 0 {
		return nil, err
	}
	d.mu.Lock()
	names := make(map[string]Peer, len(d.peerCache))
	for _, p := range d.peerCache {
		names[p.ID] = p
	}
	d.mu.Unlock()
	st := d.chain.State()
	out := make([]header, len(hs))
	for i, h := range hs {
		if h.Link != "" {
			out[i] = header{row: h.Row, id: h.ID, link: d.linkLabel(h.Link), sentAt: h.SentAt, bytes: h.Bytes, files: h.Files}
			continue
		}
		if h.Project != "" {
			out[i] = header{row: h.Row, id: h.ID, project: d.projectLabel(h.Project), how: h.How, others: h.Others,
				sentAt: h.SentAt, bytes: h.Bytes, files: h.Files}
			continue
		}
		out[i] = header{row: h.Row, id: h.ID, session: h.FromSession, machine: h.FromDevice.String(),
			sentAt: h.SentAt, bytes: h.Bytes, files: h.Files}
		if e, ok := st.Device(h.FromDevice); ok {
			out[i].machine = e.Name
		}
		if p, ok := names[h.FromSession]; ok && p.DeviceID == h.FromDevice {
			out[i].name = p.Name
		}
	}
	return out, nil
}

// maxWait caps a wait below the tool timeouts of the harnesses.
const maxWait = 50 * time.Second

// stopPoll is how soon a wait notices a stop, which wakes no waiter.
const stopPoll = time.Second

// wait returns the unread messages of a session as soon as there are any,
// or after r.Seconds (at most 50). In a stop, where nothing is readable, it
// ends without any, and on a paused device as read does.
func (d *daemon) wait(ctx context.Context, r WaitReq) (ReadRes, error) {
	if _, err := d.session(r.Session); err != nil {
		return ReadRes{}, err
	}
	dur := maxWait
	if r.Seconds > 0 && time.Duration(r.Seconds)*time.Second < maxWait {
		dur = time.Duration(r.Seconds) * time.Second
	}
	timer := d.cfg.waitTimer(dur)
	poll := time.NewTicker(stopPoll)
	defer poll.Stop()
waiting:
	for {
		ch := d.arrival()
		n, err := d.store.UnreadCount(r.Session, d.askedInboxKeys(ctx, r.Session)...)
		if err != nil {
			return ReadRes{}, err
		}
		if n > 0 || d.blocked() != nil {
			break
		}
		select {
		case <-ch:
		case <-poll.C:
		case <-timer:
			break waiting
		case <-ctx.Done():
			return ReadRes{}, ctx.Err()
		}
	}
	return d.read(ctx, ReadReq{Session: r.Session})
}
