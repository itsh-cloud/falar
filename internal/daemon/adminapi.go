package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/pairing"
)

const (
	maxFailedApprovals = 3
	failureWindow      = time.Hour
	revealWait         = 10 * time.Minute
	resendEvery        = 2 * time.Second
	// maxSlot caps every pairing expiry the relay supplies, the length of
	// a pairing slot.
	maxSlot = 10 * time.Minute
	// minConfirmLeft is the least time a pairing must have left for its add
	// link to be appended, so the grant can still follow.
	minConfirmLeft = 30 * time.Second
	// pairingReadGap is the least time between two pairing reads that
	// return no change.
	pairingReadGap = time.Second

	metaFailures         = "approve_failures"
	metaPendingAdd       = "pending_add"
	warnLateAdd          = "late_add"
	warnGrantUndelivered = "grant_undelivered"
)

// approval is a pairing this device offered to and whose SAS it showed.
type approval struct {
	approver *pairing.Approver
	joiner   devicekey.ID
	expires  time.Time
}

// devices lists the active entries of the verified chain.
func (d *daemon) devices() []DeviceInfo {
	st := d.chain.State()
	var out []DeviceInfo
	for _, e := range st.Devices() {
		out = append(out, DeviceInfo{ID: e.ID, Name: e.Name, Kind: string(e.Kind), Restricted: e.Restricted,
			AddedSeq: e.AddedSeq, AddedAt: e.AddedAt, Self: e.ID == d.self})
	}
	return out
}

func (d *daemon) pairings(ctx context.Context) ([]api.PairingSummary, error) {
	return d.relay.Pairings(ctx)
}

// failures returns the times of this device's failed approvals within the
// last failureWindow.
func (d *daemon) failures() ([]time.Time, error) {
	var all []time.Time
	if err := loadMetaJSON(d.store, metaFailures, "approval failures", &all); err != nil {
		return nil, err
	}
	cut := d.now().Add(-failureWindow)
	var out []time.Time
	for _, t := range all {
		if t.After(cut) {
			out = append(out, t)
		}
	}
	return out, nil
}

func (d *daemon) addFailure() {
	list, err := d.failures()
	if err == nil {
		err = saveMetaJSON(d.store, metaFailures, append(list, d.now().UTC()))
	}
	if err != nil {
		d.log.Error("cannot record a failed approval", "err", err)
	}
}

func (d *daemon) dropApproval(id string) {
	d.mu.Lock()
	delete(d.approvals, id)
	d.mu.Unlock()
}

// failApproval counts a failure and aborts the pairing on the relay.
func (d *daemon) failApproval(ctx context.Context, id string) {
	d.addFailure()
	d.dropApproval(id)
	if err := d.relay.Abort(context.WithoutCancel(ctx), id); err != nil {
		d.log.Warn("cannot abort a pairing", "pairing", id, "err", err)
	}
}

// approve offers to the joiner of pairing id, waits for its reveal and
// returns the SAS to show.
func (d *daemon) approve(ctx context.Context, id string) (Approving, error) {
	if !api.ValidID(id) {
		return Approving{}, userErr(http.StatusBadRequest, "invalid pairing ID")
	}
	if d.chain.Stops().Any() {
		return Approving{}, errStopped
	}
	d.approveMu.Lock()
	defer d.approveMu.Unlock()
	if fs, err := d.failures(); err != nil {
		return Approving{}, err
	} else if len(fs) >= maxFailedApprovals {
		return Approving{}, userErr(http.StatusTooManyRequests, "%d approvals failed in the last hour; try again later", len(fs))
	}
	list, err := d.relay.Pairings(ctx)
	if err != nil {
		return Approving{}, err
	}
	var sum *api.PairingSummary
	for i := range list {
		if list[i].ID == id {
			sum = &list[i]
		}
	}
	if sum == nil || sum.State != api.PairingCommitted {
		return Approving{}, userErr(http.StatusNotFound, "no pairing waiting for approval has this ID")
	}
	st := d.chain.State()
	me, ok := st.Device(d.self)
	if !ok || me.Restricted {
		return Approving{}, userErr(http.StatusForbidden, "this device may not approve new devices")
	}
	enc, err := d.keys.Current()
	if err != nil {
		return Approving{}, err
	}
	ap, offer, err := pairing.NewApprover(d.signer, pairing.Identity{Sign: d.signer.PublicKey(), Enc: enc.Public(), Name: me.Name}, st, sum.Commit)
	if err != nil {
		return Approving{}, userErr(http.StatusBadRequest, "the pairing cannot be approved: %v", err)
	}
	if err := d.relay.Offer(ctx, id, offer); err != nil {
		return Approving{}, err
	}

	expires := earliest(sum.ExpiresAt, d.now().Add(maxSlot))
	deadline := earliest(expires, d.now().Add(revealWait))
	var reveal *pairing.Reveal
	for reveal == nil {
		if ctx.Err() != nil || !d.now().Before(deadline) {
			d.failApproval(ctx, id)
			return Approving{}, userErr(http.StatusGatewayTimeout, "the new device did not answer in time")
		}
		// Before the reveal no state carries a grant, so the answer is
		// read under the cap of the small pairing messages.
		read := time.Now()
		ps, err := d.relay.Pairing(ctx, id, api.MaxWait, 0, 0)
		code := relay.ErrorCode(err)
		switch {
		case code == api.CodeNotFound || code == api.CodeExpired || code == api.CodeForbidden:
			d.addFailure()
			return Approving{}, userErr(http.StatusConflict, "the pairing ended before the new device answered")
		case err != nil:
			sleepCtx(ctx, resendEvery)
		case ps.State == api.PairingRevealed && ps.Reveal != nil:
			reveal = ps.Reveal
		case ps.State != api.PairingOffered && ps.State != api.PairingCommitted:
			d.addFailure()
			return Approving{}, userErr(http.StatusConflict, "the pairing ended before the new device answered")
		default:
			sleepCtx(ctx, pairingReadGap-time.Since(read))
		}
	}
	sas, err := ap.Check(*reveal)
	if err != nil {
		d.failApproval(ctx, id)
		return Approving{}, userErr(http.StatusConflict, "the new device's answer does not match its first message; the pairing was aborted")
	}
	joiner := devicekey.IDFromSignKey(reveal.Joiner.Sign)
	d.mu.Lock()
	d.approvals[id] = &approval{approver: ap, joiner: joiner, expires: expires}
	d.mu.Unlock()
	return Approving{SAS: sas, JoinerName: reveal.Joiner.Name, JoinerID: joiner}, nil
}

// confirm appends the add link of an approved pairing, resending it until
// it lands or the pairing expires, then sends the grant.
func (d *daemon) confirm(ctx context.Context, id string) (Approved, error) {
	d.approveMu.Lock()
	defer d.approveMu.Unlock()
	d.mu.Lock()
	a := d.approvals[id]
	d.mu.Unlock()
	if a == nil {
		return Approved{}, userErr(http.StatusNotFound, "approve this pairing first")
	}
	if d.chain.Stops().Any() {
		return Approved{}, errStopped
	}
	if a.expires.Sub(d.now()) < minConfirmLeft {
		d.failApproval(ctx, id)
		return Approved{}, userErr(http.StatusConflict, "the pairing was about to end, so the new device was not added; start again on the new device")
	}
	_, err := d.chain.Append(ctx, func(*chain.State) (chain.Link, error) { return a.approver.AddLink(d.now()) })
	for errors.Is(err, ErrPending) && d.now().Before(a.expires) && sleepCtx(ctx, resendEvery) {
		_, err = d.chain.Append(ctx, nil)
	}
	st := d.chain.State()
	entry, added := st.Device(a.joiner)
	if err != nil || !added {
		if errors.Is(err, ErrPending) {
			// The link may still land later; the next sync that shows it
			// warns, since the joiner has stopped waiting by then.
			if serr := d.store.SetMeta(metaPendingAdd, a.joiner.String()); serr != nil {
				d.log.Error("cannot record a pending add", "err", serr)
			}
		}
		d.failApproval(ctx, id)
		if err == nil {
			err = userErr(http.StatusConflict, "the new device was not added")
		}
		return Approved{}, err
	}
	links, err := d.store.Links()
	if err != nil {
		return Approved{}, err
	}
	g, err := a.approver.Grant(links[:entry.AddedSeq+1], d.now())
	if err != nil {
		return Approved{}, err
	}
	err = d.relay.Grant(ctx, id, g)
	for err != nil {
		wait, transient := grantRetry(err)
		if !transient || !d.now().Add(wait).Before(a.expires) || !sleepCtx(ctx, wait) {
			break
		}
		err = d.relay.Grant(ctx, id, g)
	}
	d.dropApproval(id)
	if err != nil {
		d.log.Warn("cannot deliver a grant", "pairing", id, "err", err)
		text := fmt.Sprintf("device %s was added but did not receive its access; revoke it with falar devices revoke %s", a.joiner, a.joiner)
		d.warn(warnGrantUndelivered, a.joiner.String(), text)
		return Approved{}, userErr(http.StatusBadGateway, "%s", text)
	}
	return Approved{DeviceID: a.joiner}, nil
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// grantRetry reports whether a failed grant is worth retrying, and after
// how long: failures to reach the relay, overload and rate limits are.
func grantRetry(err error) (time.Duration, bool) {
	var ae *relay.APIError
	switch {
	case !errors.As(err, &ae):
		return resendEvery, true
	case ae.Code == api.CodeUnavailable || ae.Code == api.CodeRateLimited && ae.RetryAfter > 0:
		return max(ae.RetryAfter, resendEvery), true
	}
	return 0, false
}

// abortPairing aborts a pairing on the relay; it counts as a failed
// approval.
func (d *daemon) abortPairing(ctx context.Context, id string) error {
	if !api.ValidID(id) {
		return userErr(http.StatusBadRequest, "invalid pairing ID")
	}
	d.approveMu.Lock()
	defer d.approveMu.Unlock()
	d.addFailure()
	d.dropApproval(id)
	return d.relay.Abort(ctx, id)
}

// errRevokeLanded ends a revoke whose earlier, pending attempt has just
// landed.
var errRevokeLanded = errors.New("daemon: the pending revoke landed")

// revoke appends a revoke of dev. A rerun after ErrPending reports the
// link that revoked dev when the Append that resends the earlier revoke
// finds dev gone: that revoke, or another device's that superseded it.
func (d *daemon) revoke(ctx context.Context, dev devicekey.ID) (Revoked, error) {
	pending := d.pendingRevoke(dev)
	st, err := d.chain.Append(ctx, func(s *chain.State) (chain.Link, error) {
		if _, active := s.Device(dev); !active && pending {
			return chain.Link{}, errRevokeLanded
		}
		l, err := chain.Append(s, d.signer, chain.Body{Type: chain.TypeRevoke, Target: &dev}, d.now())
		if err != nil {
			return chain.Link{}, userErr(http.StatusBadRequest, "the device cannot be revoked: %v", err)
		}
		return l, nil
	})
	if errors.Is(err, errRevokeLanded) {
		seq, err := d.revokedAt(dev)
		return Revoked{Seq: seq}, err
	}
	if err != nil {
		return Revoked{}, err
	}
	return Revoked{Seq: st.Seq()}, nil
}

// pendingRevoke reports whether the pending own link revokes dev.
func (d *daemon) pendingRevoke(dev devicekey.ID) bool {
	_, l, ok, err := d.store.PendingOwnLink()
	if err != nil || !ok {
		return false
	}
	b, err := l.Body()
	return err == nil && revokes(b, dev)
}

// revokedAt returns the seq of the stored link that revoked dev.
func (d *daemon) revokedAt(dev devicekey.ID) (uint64, error) {
	links, err := d.store.Links()
	if err != nil {
		return 0, err
	}
	for i := len(links) - 1; i >= 0; i-- {
		if b, err := links[i].Body(); err == nil && revokes(b, dev) {
			return b.Seq, nil
		}
	}
	return 0, errors.New("daemon: no stored link revokes the device")
}

func revokes(b chain.Body, dev devicekey.ID) bool {
	return b.Type == chain.TypeRevoke && b.Target != nil && *b.Target == dev
}

// checkLateAdd warns once a device whose add link outlived its pairing
// shows up in the chain.
func (d *daemon) checkLateAdd() {
	v, ok, err := d.store.GetMeta(metaPendingAdd)
	if err != nil || !ok {
		return
	}
	id, err := devicekey.ParseID(v)
	if err != nil {
		_ = d.store.DeleteMeta(metaPendingAdd)
		return
	}
	if _, added := d.chain.State().Device(id); !added {
		return
	}
	d.warn(warnLateAdd, id.String(), fmt.Sprintf("device %s was added after its pairing ended; revoke it unless you expect it", id))
	if err := d.store.DeleteMeta(metaPendingAdd); err != nil {
		d.log.Error("cannot clear a pending add", "err", err)
	}
}

// sleepCtx waits for d or ctx and reports whether d passed.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
