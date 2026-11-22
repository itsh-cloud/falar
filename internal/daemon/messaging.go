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
	"time"
	"unicode/utf8"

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
	inlineHold    = 15 * time.Second // keeps the sender loop off a row while the request posts it
	maxBackoff    = 5 * time.Minute
	senderSyncGap = time.Minute
)

// inlineRefusals end a send request with the code's text and give its
// counter back; anything else leaves the message queued.
var inlineRefusals = map[string]bool{
	api.CodeBadRequest: true, api.CodeNotFound: true, api.CodeDeviceNotActive: true, api.CodeTooLarge: true,
	api.CodeForbidden: true, api.CodeLimitReached: true, api.CodeRateLimited: true,
}

// queuedRefusals drop a queued message with a warning. The sender loop
// waits out a rate limit instead.
var queuedRefusals = map[string]bool{
	api.CodeBadRequest: true, api.CodeNotFound: true, api.CodeDeviceNotActive: true, api.CodeTooLarge: true,
	api.CodeForbidden: true, api.CodeLimitReached: true,
}

// send seals a message to the session r.To names and queues it. The first
// message to a device with nothing queued is posted within the request.
func (d *daemon) send(ctx context.Context, r SendReq) (SendRes, error) {
	if d.chain.Stops().Any() {
		return SendRes{}, errStopped
	}
	from, err := d.liveSession(r.FromSession)
	if err != nil {
		return SendRes{}, err
	}
	switch {
	case r.Text == "":
		return SendRes{}, userErr(http.StatusBadRequest, "the message is empty")
	case len(r.Text) > envelope.MaxText:
		return SendRes{}, userErr(http.StatusBadRequest, "the message is longer than %d bytes", envelope.MaxText)
	case !utf8.ValidString(r.Text):
		return SendRes{}, userErr(http.StatusBadRequest, "the message is not valid UTF-8")
	}
	d.touch(ctx, from)
	to, err := d.resolve(ctx, r.To)
	if err != nil {
		return SendRes{}, err
	}
	st := d.chain.State()
	entry, ok := st.Device(to.DeviceID)
	if !ok || entry.Kind != chain.KindDevice {
		return SendRes{}, userErr(http.StatusConflict, "recipient device revoked")
	}
	if entry.EncHash != entry.InitialEnc.Hash() {
		return SendRes{}, userErr(http.StatusConflict, "recipient key rotated by a newer client")
	}

	now := d.nowSecond()
	dup := sha256.Sum256([]byte(from.ID + "\x00" + to.ID + "\x00" + r.Text))
	if !d.reserve(dup, now) {
		return SendRes{}, userErr(http.StatusConflict, "duplicate message: the same text went to this session less than 30 seconds ago")
	}
	id, err := envelope.NewID()
	if err != nil {
		d.release(dup)
		return SendRes{}, err
	}
	var env envelope.Envelope
	var counter uint64
	inline := false
	err = d.store.Update(func(tx *store.Tx) error {
		queued, err := tx.HasQueued(to.DeviceID)
		if err != nil {
			return err
		}
		inline = !queued
		if counter, err = tx.NextOutCounter(to.DeviceID); err != nil {
			return err
		}
		h := envelope.Header{ID: id, Account: d.account, FromSession: from.ID, ToSession: to.ID, Counter: counter,
			ChainSeq: st.Seq(), ChainHead: envelope.Hash(st.Head()), SentAt: now}
		if env, err = envelope.Seal(d.signer, to.DeviceID, entry.InitialEnc, h, envelope.Message{Text: r.Text}); err != nil {
			return err
		}
		next := now
		if inline {
			next = now.Add(inlineHold)
		}
		return tx.QueueOut(store.Outgoing{ID: id, ToDevice: to.DeviceID, ToSession: to.ID, Counter: counter,
			Envelope: env, CreatedAt: now, NextTry: next})
	})
	if err != nil {
		d.release(dup)
		return SendRes{}, err
	}
	if !inline {
		d.wakeSender()
		return SendRes{ID: id, Queued: true}, nil
	}

	pctx, cancel := context.WithTimeout(ctx, postTimeout)
	_, perr := d.relay.Send(pctx, env)
	cancel()
	if perr == nil {
		return SendRes{ID: id}, d.store.DeleteOut(id)
	}
	if inlineRefusals[relay.ErrorCode(perr)] {
		if err := d.store.DeleteOut(id); err != nil {
			return SendRes{}, err
		}
		if err := d.store.ReleaseOutCounter(to.DeviceID, counter); err != nil {
			return SendRes{}, err
		}
		d.release(dup)
		return SendRes{}, userErr(http.StatusConflict, "%s", perr.Error())
	}
	d.log.Info("send queued after a failed post", "id", id, "err", perr)
	if err := d.store.MarkRetry(id, d.now()); err != nil {
		return SendRes{}, err
	}
	d.wakeSender()
	return SendRes{ID: id, Queued: true}, nil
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
		}
		d.flushOutbox(ctx)
	}
}

// flushOutbox posts each recipient device's oldest due envelope until none
// is due.
func (d *daemon) flushOutbox(ctx context.Context) {
	for ctx.Err() == nil {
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

// postOut posts o and reports whether its row is gone.
func (d *daemon) postOut(ctx context.Context, o store.Outgoing) bool {
	pctx, cancel := context.WithTimeout(ctx, postTimeout)
	_, err := d.relay.Send(pctx, o.Envelope)
	cancel()
	if err == nil {
		if err := d.store.DeleteOut(o.ID); err != nil {
			d.log.Error("cannot delete a sent message", "id", o.ID, "err", err)
			return false
		}
		return true
	}
	if ctx.Err() != nil {
		return false
	}
	now := d.now()
	code := relay.ErrorCode(err)
	var ae *relay.APIError
	switch {
	case queuedRefusals[code]:
		if err := d.store.DeleteOut(o.ID); err != nil {
			d.log.Error("cannot delete a refused message", "id", o.ID, "err", err)
			return false
		}
		if err := d.store.ReleaseOutCounter(o.ToDevice, o.Counter); err != nil {
			d.log.Error("cannot release a counter", "err", err)
		}
		d.warn(warnSendRefused, o.ToDevice.String(), fmt.Sprintf("a queued message to device %s was refused: %s", o.ToDevice, err))
		return true
	case (code == api.CodeRateLimited || code == api.CodeUnavailable) && errors.As(err, &ae) && ae.RetryAfter > 0:
		err = d.store.MarkRetry(o.ID, ceilSecond(now.Add(ae.RetryAfter)))
	default:
		wait := min(d.cfg.retryBase<<min(o.Attempts, 20), maxBackoff)
		err = d.store.MarkRetry(o.ID, ceilSecond(now.Add(wait)))
	}
	if err != nil {
		d.log.Error("cannot reschedule a message", "id", o.ID, "err", err)
	}
	return false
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
		for ev := range s.Events() {
			d.handleEvent(ctx, s, ev)
		}
		cancel()
		err := s.Err()
		switch {
		case ctx.Err() != nil:
			return
		case relay.ErrorCode(err) == api.CodeUnauthorized:
			d.log.Error("the relay revoked this device's token")
			d.markRevoked()
			return
		case err != nil && !errors.Is(err, context.Canceled):
			d.log.Error("delivery stream ended", "err", err)
			return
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
	case api.EventReady:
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
	if skipping || ev.Envelope == nil {
		return
	}
	d.recvMu.Lock()
	consumed := d.receive(ctx, *ev.Envelope)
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
	opened, m, err := envelope.Open(e, d.now(), d.self, d.account, st.MessageSender, d.keys.Lookup)
	if err != nil {
		d.warn(warnOpenFailed, h.FromDevice.String(), fmt.Sprintf("an envelope from device %s could not be opened and was dropped", h.FromDevice))
		return true
	}
	h = opened
	gap, err := d.store.CheckInCounter(h.FromDevice, h.Counter)
	if err != nil {
		d.log.Error("cannot record a counter", "err", err)
		return false
	}
	if gap > 0 {
		d.warn(warnCounterGap, h.FromDevice.String(), fmt.Sprintf("%d messages from device %s may be missing", gap, h.FromDevice))
	}
	if m.Text == "" {
		return true // a control message
	}
	stored, err := d.store.StoreIn(store.Incoming{ID: h.ID, ToSession: h.ToSession, FromSession: h.FromSession,
		FromDevice: h.FromDevice, SentAt: h.SentAt, ReceivedAt: d.nowSecond(), Text: m.Text})
	if err != nil {
		d.log.Error("cannot store a message", "err", err)
		return false
	}
	if stored {
		d.notifyArrival()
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
// their text.
func (d *daemon) read(ctx context.Context, r ReadReq) (ReadRes, error) {
	s, err := d.session(r.Session)
	if err != nil {
		return ReadRes{}, err
	}
	if s.EndedAt.IsZero() {
		d.touch(ctx, s)
	}
	limit := r.Limit
	switch {
	case limit <= 0:
		limit = 20
	case limit > 100:
		limit = 100
	}
	d.readMu.Lock()
	defer d.readMu.Unlock()
	ms, err := d.store.Unread(s.ID, limit)
	if err != nil {
		return ReadRes{}, err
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
		rows := make([]int64, len(ms))
		for i, m := range ms {
			im := InMessage{ID: m.ID, FromSession: m.FromSession, FromDevice: m.FromDevice, Text: m.Text, SentAt: m.SentAt}
			if e, ok := st.Device(m.FromDevice); ok {
				im.FromMachine = e.Name
			}
			if p, ok := names[m.FromSession]; ok && p.DeviceID == m.FromDevice {
				im.FromSessionName = p.Name
			}
			res.Messages = append(res.Messages, im)
			rows[i] = m.Row
		}
		if err := d.store.TakeRead(rows); err != nil {
			return ReadRes{}, err
		}
	}
	if res.Unread, err = d.store.UnreadCount(s.ID); err != nil {
		return ReadRes{}, err
	}
	return res, nil
}

// unread counts the unread messages of a session.
func (d *daemon) unread(_ context.Context, r UnreadReq) (UnreadRes, error) {
	if _, err := d.session(r.Session); err != nil {
		return UnreadRes{}, err
	}
	n, err := d.store.UnreadCount(r.Session)
	return UnreadRes{Unread: n}, err
}

// maxWait caps a wait below the tool timeouts of the harnesses.
const maxWait = 50 * time.Second

// wait returns the unread messages of a session as soon as there are any,
// or after r.Seconds (at most 50).
func (d *daemon) wait(ctx context.Context, r WaitReq) (ReadRes, error) {
	if _, err := d.session(r.Session); err != nil {
		return ReadRes{}, err
	}
	dur := maxWait
	if r.Seconds > 0 && time.Duration(r.Seconds)*time.Second < maxWait {
		dur = time.Duration(r.Seconds) * time.Second
	}
	timer := d.cfg.waitTimer(dur)
waiting:
	for {
		ch := d.arrival()
		n, err := d.store.UnreadCount(r.Session)
		if err != nil {
			return ReadRes{}, err
		}
		if n > 0 {
			break
		}
		select {
		case <-ch:
		case <-timer:
			break waiting
		case <-ctx.Done():
			return ReadRes{}, ctx.Err()
		}
	}
	return d.read(ctx, ReadReq{Session: r.Session})
}
