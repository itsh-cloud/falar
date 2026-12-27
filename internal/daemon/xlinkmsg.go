package daemon

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/xlink"
)

const (
	warnLinkBadEnvelope = "link_bad_envelope"
	warnLinkDropped     = "link_dropped"
	warnLinkClock       = "link_clock"
	warnLinkGap         = "link_gap"
	warnLinkMisbehaved  = "link_misbehaved"
	warnLinkUnknownKey  = "link_unknown_key"
	warnLinkAckConflict = "link_ack_conflict"
)

// Texts of link sends that cannot go out; the first two take the link's label.
const (
	textStalePeerKey  = "link %q: the other side's link key is more than 8 days old, so its device has probably been offline; try again later"
	textNoPeerFiles   = "link %q: the other side does not accept files over this link"
	textLinkEndedSend = "the link ended before the message could be sent"
)

// sendLink seals text over a link the sending session holds and queues it,
// posting it within the request when nothing else waits in its lane. A
// refusal keeps the counter: it is never handed out again.
func (d *daemon) sendLink(ctx context.Context, r SendReq, from store.Session) (SendRes, error) {
	if err := checkText(r.Text, false); err != nil {
		return SendRes{}, err
	}
	d.touch(ctx, from)
	d.linkMu.Lock()
	l, err := d.sendableLink(r.Link, from)
	if err != nil {
		d.linkMu.Unlock()
		return SendRes{}, err
	}
	dup := sha256.Sum256([]byte(from.ID + "\x00link\x00" + l.ID + "\x00" + r.Text))
	if !d.reserve(dup, d.nowSecond()) {
		d.linkMu.Unlock()
		return SendRes{}, userErr(http.StatusConflict, "duplicate message: the same text went over this link less than 30 seconds ago")
	}
	id, err := envelope.NewID()
	if err != nil {
		d.linkMu.Unlock()
		d.release(dup)
		return SendRes{}, err
	}
	behind, err := d.store.LinkFileSendWaiting(from.ID, l.ID)
	if err != nil {
		d.linkMu.Unlock()
		d.release(dup)
		return SendRes{}, err
	}
	if behind {
		d.linkMu.Unlock()
		res, err := d.queueFileSend(store.FileSend{ID: id, FromSession: from.ID, Link: l.ID, Text: r.Text, CreatedAt: d.nowSecond()})
		if err != nil {
			d.release(dup)
		}
		return res, err
	}
	now := d.nowSecond()
	var out store.LinkOutgoing
	inline := false
	err = d.store.Update(func(tx *store.Tx) error {
		queued, err := tx.HasLinkQueued(l.ID, store.LaneText)
		if err != nil {
			return err
		}
		inline = !queued
		next := now
		if inline {
			next = now.Add(inlineHold)
		}
		out, err = d.queueLinkSealed(tx, l, store.LinkOutgoing{ID: id, Link: l.ID, Lane: store.LaneText, CreatedAt: now, NextTry: next},
			from.ID, xlink.Message{Text: r.Text})
		return err
	})
	d.linkMu.Unlock()
	if err != nil {
		d.release(dup)
		return SendRes{}, err
	}
	if !inline {
		d.wakeSender()
		return SendRes{ID: id, Queued: true, Status: SendQueued}, nil
	}
	perr := d.postLink(ctx, out)
	if perr == nil {
		if err := d.store.DeleteLinkOut(id); err != nil {
			return SendRes{}, err
		}
		d.setStatus(id, store.SignedSent)
		return SendRes{ID: id, Status: SendSent}, nil
	}
	if inlineRefusals[relay.ErrorCode(perr)] {
		if err := d.store.DeleteLinkOut(id); err != nil {
			return SendRes{}, err
		}
		d.setStatus(id, store.SignedRefused)
		d.release(dup)
		if refusedPaused(perr) {
			return SendRes{}, errPaused
		}
		return SendRes{}, userErr(http.StatusConflict, "%s", linkRefusal(l, perr))
	}
	d.log.Info("link send queued after a failed post", "id", id, "err", perr)
	if err := d.store.MarkLinkRetry(id, d.now()); err != nil {
		return SendRes{}, err
	}
	d.wakeSender()
	return SendRes{ID: id, Queued: true, Status: SendQueued}, nil
}

// sendableLink resolves the link a send names and checks that it carries
// sends from the session from now. The caller holds linkMu.
func (d *daemon) sendableLink(ref string, from store.Session) (store.Link, error) {
	if d.chain.Stops().Any() {
		return store.Link{}, errStopped
	}
	l, err := d.resolveLink(ref)
	if err != nil {
		return store.Link{}, err
	}
	if l.State != store.LinkActive {
		return store.Link{}, userErr(http.StatusConflict, "link %q is not active", l.Label)
	}
	if h, ok := d.linkHolder(l); !ok || h.ID != from.ID {
		return store.Link{}, userErr(http.StatusForbidden, "this session does not hold link %q", l.Label)
	}
	if d.linkKeyAge(l) > linkMaxKeyAge {
		return store.Link{}, userErr(http.StatusConflict, textStalePeerKey, l.Label)
	}
	return l, nil
}

// queueLinkSealed seals m under the next counter of o's lane on l, sent at
// o.CreatedAt, queues it as o and, for text, records it as signed from
// session from, all in tx.
func (d *daemon) queueLinkSealed(tx *store.Tx, l store.Link, o store.LinkOutgoing, from string, m xlink.Message) (store.LinkOutgoing, error) {
	signer, ok := d.linkSigner(l.ID)
	if !ok {
		return store.LinkOutgoing{}, errLinkKeysMissing
	}
	lid, err := xlink.ParseID(l.ID)
	if err != nil {
		return store.LinkOutgoing{}, err
	}
	if o.Counter, err = tx.NextLinkCounter(l.ID, o.Lane); err != nil {
		return store.LinkOutgoing{}, err
	}
	kind := xlink.KindText
	if o.Lane == store.LaneControl {
		kind = xlink.KindControl
	}
	h := xlink.Header{ID: o.ID, Link: lid, Kind: kind, Counter: o.Counter, SentAt: o.CreatedAt}
	if o.Envelope, err = xlink.Seal(signer, l.PeerEnc, h, m); err != nil {
		return store.LinkOutgoing{}, err
	}
	if err := tx.QueueLinkOut(o); err != nil {
		return store.LinkOutgoing{}, err
	}
	if o.Lane != store.LaneText {
		return o, nil
	}
	return o, tx.RecordSigned(store.SignedRow{ID: o.ID, Lane: o.Lane, Form: store.FormText, FromSession: from, Link: l.ID,
		SentAt: o.CreatedAt, SigHash: xlink.SigHashOf(o.Envelope)})
}

// postLink posts o to the relay.
func (d *daemon) postLink(ctx context.Context, o store.LinkOutgoing) error {
	pctx, cancel := context.WithTimeout(ctx, postTimeout)
	defer cancel()
	_, err := d.relay.SendLink(pctx, o.Link, o.Envelope)
	return err
}

// linkRefusal is the text of a refused link send: the cap the relay named,
// or its code's text.
func linkRefusal(l store.Link, err error) string {
	var ae *relay.APIError
	if !errors.As(err, &ae) {
		return fmt.Sprintf("link %q: %s", l.Label, err)
	}
	switch ae.Limit {
	case api.LimitLinkRate:
		return fmt.Sprintf("link %q: the link's send rate is used up; try again in %d seconds", l.Label, max(int(ae.RetryAfter/time.Second), 1))
	case api.LimitLinkDay:
		return fmt.Sprintf("link %q: the link's daily message cap is reached; it resets at 00:00 UTC", l.Label)
	case api.LimitLinkBytes:
		return fmt.Sprintf("link %q: the link's daily volume is used up; it resets at 00:00 UTC", l.Label)
	case api.LimitLinkQueue:
		return fmt.Sprintf("link %q: too much is waiting for the other side's device; try again once it has caught up", l.Label)
	case api.LimitAccountDay:
		return fmt.Sprintf("link %q: your account's daily message cap is reached; it resets at 00:00 UTC", l.Label)
	}
	return fmt.Sprintf("link %q: %s", l.Label, ae.Error())
}

// flushLinkOutbox posts each link lane's oldest due envelope until none is
// due. A paused device posts nothing.
func (d *daemon) flushLinkOutbox(ctx context.Context) {
	for ctx.Err() == nil && !d.paused() {
		due, err := d.store.DueLinkOut(d.now())
		if err != nil {
			d.log.Error("cannot read the link outbox", "err", err)
			return
		}
		progressed := false
		for _, o := range due {
			if d.postLinkOut(ctx, o) {
				progressed = true
			}
		}
		if !progressed {
			return
		}
	}
}

// postLinkOut posts o and reports whether its row is gone. A text envelope
// the relay refuses is dropped as refused, its counter spent; a control
// envelope is retried until controlMaxAge after its sent_at.
func (d *daemon) postLinkOut(ctx context.Context, o store.LinkOutgoing) bool {
	control := o.Lane == store.LaneControl
	now := d.now()
	if control && !now.Before(o.CreatedAt.Add(controlMaxAge)) {
		if err := d.store.DeleteLinkOut(o.ID); err != nil {
			d.log.Error("cannot drop a link control envelope", "id", o.ID, "err", err)
			return false
		}
		return true
	}
	began := time.Now()
	err := d.postLink(ctx, o)
	if err == nil {
		if err := d.store.DeleteLinkOut(o.ID); err != nil {
			d.log.Error("cannot delete a sent link envelope", "id", o.ID, "err", err)
			return false
		}
		if !control {
			d.setStatus(o.ID, store.SignedSent)
		}
		return true
	}
	if ctx.Err() != nil || refusedPaused(err) {
		return false // the envelope waits out a pause as it is
	}
	code := relay.ErrorCode(err)
	var ae *relay.APIError
	answered := errors.As(err, &ae)
	wait, own := d.backoff(o.Attempts), true
	switch {
	case control && answered:
		wait, own = min(max(ae.RetryAfter, controlRetryMin), controlRetryMax), false
	case control:
		wait = min(wait, controlRetryMax)
	case queuedRefusals[code]:
		if err := d.store.DeleteLinkOut(o.ID); err != nil {
			d.log.Error("cannot delete a refused link envelope", "id", o.ID, "err", err)
			return false
		}
		d.setStatus(o.ID, store.SignedRefused)
		d.warn(warnSendRefused, o.Link, fmt.Sprintf("a queued message over link %q was refused: %s", d.linkLabel(o.Link), err))
		return true
	case (code == api.CodeRateLimited || code == api.CodeUnavailable) && answered && ae.RetryAfter > 0:
		wait, own = ae.RetryAfter, false
	}
	d.releases.out.set(o.ID, own, began)
	if err := d.store.MarkLinkRetry(o.ID, ceilSecond(now.Add(wait))); err != nil {
		d.log.Error("cannot reschedule a link envelope", "id", o.ID, "err", err)
	}
	return false
}

// flushLinkAcks seals the queued acknowledgements of each active link, up
// to envelope.MaxAcks, into one control envelope to the peer's current
// key, whatever its age. A link whose control lane still holds an unsent
// envelope gets none; nothing is sealed in a stop or a pause.
func (d *daemon) flushLinkAcks(ctx context.Context) {
	targets, err := d.store.LinkAckTargets()
	if err != nil {
		d.log.Error("cannot read the link acknowledgement queue", "err", err)
		return
	}
	sealed := false
	for _, id := range targets {
		if ctx.Err() != nil || d.blocked() != nil {
			break
		}
		if pending, err := d.store.LinkControlPending(id); err != nil || pending {
			continue
		}
		d.linkMu.Lock()
		l, ok, err := d.store.Link(id)
		if err != nil || !ok || l.State != store.LinkActive {
			d.linkMu.Unlock()
			continue
		}
		err = d.store.Update(func(tx *store.Tx) error {
			acks, err := tx.TakeLinkAcks(id, envelope.MaxAcks)
			if err != nil || len(acks) == 0 {
				return err
			}
			mid, err := envelope.NewID()
			if err != nil {
				return err
			}
			now := d.nowSecond()
			_, err = d.queueLinkSealed(tx, l, store.LinkOutgoing{ID: mid, Link: id, Lane: store.LaneControl, CreatedAt: now, NextTry: now},
				"", xlink.Message{Acks: acks})
			return err
		})
		d.linkMu.Unlock()
		if err != nil {
			d.log.Error("cannot seal link acknowledgements", "link", id, "err", err)
			continue
		}
		sealed = true
	}
	if sealed {
		d.wakeSender()
	}
}

// linkKeyLookup returns a lookup of this side's encryption keys of link id.
func (d *daemon) linkKeyLookup(id string) func(devicekey.KeyID) (*devicekey.EncKey, bool) {
	sl, ok := d.currentLinkKeys().Get(id)
	return func(k devicekey.KeyID) (*devicekey.EncKey, bool) {
		if !ok {
			return nil, false
		}
		return sl.Lookup(k)
	}
}

// receiveLink handles one link envelope from the relay and reports whether
// it was consumed. Only evidence the peer signed ends the link; whatever a
// relay can do is dropped or warned.
func (d *daemon) receiveLink(ctx context.Context, id string, e xlink.Envelope) bool {
	if d.chain.Stops().Any() {
		return false
	}
	d.linkMu.Lock()
	defer d.linkMu.Unlock()
	l, ok, err := d.store.Link(id)
	switch {
	case err != nil:
		d.log.Error("cannot read a link", "err", err)
		return false
	case !ok:
		d.warn(warnLinkBadEnvelope, "relay", "the relay delivered a link envelope for a link this device does not hold")
		return true
	case l.State == store.LinkEnded:
		return true
	}
	if l.State != store.LinkActive {
		var consumed bool
		if l, consumed = d.activateFor(ctx, l); l.State != store.LinkActive {
			if consumed {
				d.badLinkEnvelope(l, "for a link that is not active")
			}
			return consumed
		}
	}
	h, err := xlink.PeekHeader(e)
	if err != nil || h.Link.String() != id || h.Counter > math.MaxInt64 {
		d.badLinkEnvelope(l, "that cannot be read or names another link")
		return true
	}
	if _, err := xlink.VerifySender(e, l.PeerSign); err != nil {
		d.badLinkEnvelope(l, "that the other side did not sign")
		return true
	}
	now := d.now()
	opened, m, err := xlink.Open(e, now, h.Link, l.PeerSign, d.linkKeyLookup(id))
	switch {
	case errors.Is(err, xlink.ErrStale):
		d.warn(warnLinkDropped, id, fmt.Sprintf("link %q: an envelope older than the freshness window was dropped", l.Label))
		return true
	case errors.Is(err, xlink.ErrFuture):
		d.warn(warnLinkClock, id, fmt.Sprintf(
			"link %q: an envelope dated more than 5 minutes ahead was dropped; the clock of this device or of the other side's device is probably wrong", l.Label))
		return true
	case errors.Is(err, xlink.ErrUnknownKey):
		known, kerr := d.store.OwnLinkKeyKnown(id, h.ToKey)
		if kerr != nil {
			d.log.Error("cannot read the link key record", "err", kerr)
			return false
		}
		if known {
			d.warn(warnLinkDropped, id, fmt.Sprintf("link %q: an envelope sealed to a link key this device has deleted was dropped", l.Label))
			return true
		}
		d.misbehaved(ctx, l, warnLinkUnknownKey, fmt.Sprintf(
			"link %q: the other side sealed an envelope to a link key this device has no record of: the other side's key is in someone else's hands, or this device runs on a restored copy of its data from before a key change; the link was ended", l.Label))
		return true
	case err != nil:
		d.warn(warnLinkDropped, id, fmt.Sprintf("link %q: an envelope that could not be opened was dropped", l.Label))
		return true
	}
	lane := store.LaneText
	if opened.Kind == xlink.KindControl {
		lane = store.LaneControl
	}
	verdict, gap, err := d.store.AcceptLinkEnvelope(store.LinkIncoming{Link: id, ID: opened.ID, Lane: lane, Counter: opened.Counter,
		SentAt: opened.SentAt, ReceivedAt: d.nowSecond(), SigHash: xlink.SigHashOf(e), Text: m.Text, Refs: m.Files, RefuseFiles: !l.FilesIn})
	switch {
	case err != nil:
		d.log.Error("cannot store a link envelope", "err", err)
		return false
	case verdict == store.LinkDuplicate:
		return true
	case verdict != store.LinkStored:
		d.misbehaved(ctx, l, warnLinkMisbehaved, fmt.Sprintf(
			"link %q: envelopes signed with the other side's link key break the link's rules, which an honest device never does: the other side's key is in someone else's hands, or its device runs on a restored copy of its data; the link was ended", l.Label))
		return true
	}
	if gap > 0 {
		what := "messages"
		if lane == store.LaneControl {
			what = "acknowledgements"
		}
		d.warn(warnLinkGap, id, fmt.Sprintf("link %q: %d %s from the other side may be missing", l.Label, gap, what))
	}
	if lane == store.LaneControl {
		return d.linkAcks(ctx, l, m.Acks)
	}
	d.notifyArrival()
	if len(m.Files) > 0 {
		if l.FilesIn {
			wakeUp(d.files.fetchWake)
		} else {
			for _, f := range m.Files {
				d.dropBlob(ctx, id, f.BlobID)
			}
		}
	}
	if h, ok := d.linkHolder(l); ok && l.Wake {
		d.wakes.add(h.ID)
	}
	return true
}

// activateFor brings l up to date before an envelope on it is handled: a
// redeemer syncs it, an inviter resends its pending acceptance. It returns
// l as stored and whether the envelope may be consumed: a failed sync or
// resend leaves it for a later replay.
func (d *daemon) activateFor(ctx context.Context, l store.Link) (store.Link, bool) {
	switch {
	case l.Role == store.LinkRedeemer && (l.State == store.LinkRedeeming || l.State == store.LinkRedeemed):
		if err := d.syncLinkLocked(ctx, l.ID); err != nil {
			return l, false
		}
	case l.Role == store.LinkInviter && l.State == store.LinkRedeemed && l.Pending != nil:
		if err := d.resendLocked(ctx, l); err != nil && relay.ErrorCode(err) == "" {
			return l, false
		}
	}
	cur, ok, err := d.store.Link(l.ID)
	if err != nil || !ok {
		return l, err == nil
	}
	return cur, true
}

func (d *daemon) badLinkEnvelope(l store.Link, what string) {
	d.warn(warnLinkBadEnvelope, l.ID, fmt.Sprintf("link %q: the relay delivered an envelope %s; it was dropped", l.Label, what))
}

// misbehaved ends l for a broken rule the peer signed and raises kind.
func (d *daemon) misbehaved(ctx context.Context, l store.Link, kind, detail string) {
	d.warn(kind, l.ID, detail)
	d.endLink(ctx, l, endMisbehaved, kind)
}

// linkAcks applies the acknowledgements of a verified control envelope on
// l; one this side has no matching record of ends the link.
func (d *daemon) linkAcks(ctx context.Context, l store.Link, acks []xlink.Ack) bool {
	since, err := d.store.SentSince()
	if err != nil {
		d.log.Error("cannot read sent_since", "err", err)
		return false
	}
	now := d.nowSecond()
	from := now.Add(-ackWindow)
	if since.After(from) {
		from = since
	}
	conflicts, err := d.store.ApplyLinkAcks(l.ID, acks, func(t time.Time) bool { return !t.Before(from) }, now)
	if err != nil {
		d.log.Error("cannot apply link acknowledgements", "err", err)
		return false
	}
	if len(conflicts) > 0 {
		ids := make([]string, 0, maxConflictIDs)
		for _, a := range conflicts[:min(len(conflicts), maxConflictIDs)] {
			ids = append(ids, a.ID)
		}
		d.log.Warn("link acknowledgements without a matching record", "link", l.ID, "ids", strings.Join(ids, ","))
		d.misbehaved(ctx, l, warnLinkAckConflict, fmt.Sprintf(
			"link %q: the other side acknowledged messages this side has no record of sending: the link key of this side or of the other side is in someone else's hands, or this device runs on a restored copy of its data; the link was ended", l.Label))
	}
	return true
}

// linkLabel is the label of link id, or the ID once the link is gone.
func (d *daemon) linkLabel(id string) string {
	if l, ok, err := d.store.Link(id); err == nil && ok {
		return l.Label
	}
	return id
}

// sealLinkFileSend seals f, a send over a link whose files are uploaded,
// over the link: the link must still be active, the peer's key young
// enough and, for files, the peer's scope must still take them. It reports
// whether f moved.
func (d *daemon) sealLinkFileSend(ctx context.Context, f store.FileSend) bool {
	if len(f.Files) > 0 && d.now().Sub(d.waitingSince(f.CreatedAt)) >= fileBlobLife {
		return d.failFileSend(ctx, f, "the files expired on the relay before the message could be sent")
	}
	if d.chain.Stops().Any() {
		return false
	}
	d.linkMu.Lock()
	l, ok, err := d.store.Link(f.Link)
	if err != nil {
		d.linkMu.Unlock()
		d.logThrottled("cannot read a link", err)
		return false
	}
	reason := ""
	switch {
	case !ok || l.State != store.LinkActive:
		reason = textLinkEndedSend
	case d.linkKeyAge(l) > linkMaxKeyAge:
		reason = fmt.Sprintf(textStalePeerKey, l.Label)
	case len(f.Files) > 0 && !l.PeerFiles:
		reason = fmt.Sprintf(textNoPeerFiles, l.Label)
	}
	if reason != "" {
		d.linkMu.Unlock()
		return d.failFileSend(ctx, f, reason)
	}
	refs := make([]filecrypt.Ref, len(f.Files))
	for i, o := range f.Files {
		refs[i] = o.Ref()
	}
	now := d.nowSecond()
	err = d.updateFiles(func(tx *store.Tx) error {
		o := store.LinkOutgoing{ID: f.ID, Link: l.ID, Lane: store.LaneText, CreatedAt: now, NextTry: now}
		if _, err := d.queueLinkSealed(tx, l, o, f.FromSession, xlink.Message{Text: f.Text, Files: refs}); err != nil {
			return err
		}
		return tx.TakeFileSend(f.ID)
	})
	d.linkMu.Unlock()
	if err != nil {
		d.log.Error("cannot seal a queued link message", "id", f.ID, "err", err)
		return false
	}
	d.removeSpool(f.Files)
	d.wakeSender()
	return true
}

// dropBlob deletes blob of link, or the account's blob without a link. The
// relay deletes blobs anyway, so a failure is only logged.
func (d *daemon) dropBlob(ctx context.Context, link, blob string) {
	if link == "" {
		d.deleteBlob(ctx, blob)
		return
	}
	dctx, cancel := context.WithTimeout(ctx, postTimeout)
	defer cancel()
	if err := d.relay.DeleteLinkBlob(dctx, link, blob); err != nil && relay.ErrorCode(err) != api.CodeNotFound && ctx.Err() == nil {
		d.logThrottled("cannot delete a link blob", errors.New(cutForLog(err.Error())))
	}
}
