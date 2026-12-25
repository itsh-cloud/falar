package daemon

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

// The shortest beginnings of an ID that name a device, for an agent and in
// the terminal commands. That of a waiting device is long: its ID is the
// joining device's only binding to the approval, so a few characters an
// attacker's device can match are not enough.
const (
	MinDevicePrefix  = 4
	MinWaitingPrefix = 16
)

// TextOtherJoiner ends an approval whose reveal names another device than
// the pairing did.
const TextOtherJoiner = "the device that answered is not the device that asked to join; the pairing was aborted"

var (
	// errNoApproval answers every refused prepare of a device approval, so
	// asking tells an agent nothing about the devices that wait.
	errNoApproval  = userErr(http.StatusTooManyRequests, "no device approval can be prepared now; ask your user to approve the device in a terminal")
	errOtherJoiner = userErr(http.StatusConflict, "%s", TextOtherJoiner)
)

// refuseApproval counts a refused prepare of a device approval like a
// stored one, so an agent cannot ask again and again until a device waits.
func (d *daemon) refuseApproval(session string, now time.Time, why error) error {
	var ue *userError
	if !errors.As(why, &ue) {
		d.log.Warn("cannot prepare a device approval", "err", cutForLog(why.Error()))
	}
	if err := d.store.AddOpEvent(session, OpDeviceApprove, store.OpPrepared, now); err != nil {
		return err
	}
	return errNoApproval
}

// waitingPairings lists the pairings that wait for an approval.
func (d *daemon) waitingPairings(ctx context.Context) ([]api.PairingSummary, error) {
	list, err := d.relay.Pairings(ctx)
	if err != nil {
		return nil, err
	}
	now := d.now()
	return slices.DeleteFunc(list, func(p api.PairingSummary) bool {
		return p.State != api.PairingCommitted || !now.Before(p.ExpiresAt)
	}), nil
}

// pickPairing returns the waiting pairing of the device arg names, or the
// only one without arg. It checks what approve will check. The caller
// shows none of its errors.
func (d *daemon) pickPairing(ctx context.Context, arg string) (api.PairingSummary, error) {
	if err := d.blocked(); err != nil {
		return api.PairingSummary{}, err
	}
	if me, ok := d.chain.State().Device(d.self); !ok || me.Restricted {
		return api.PairingSummary{}, errNoApproval
	}
	if fs, err := d.failures(); err != nil {
		return api.PairingSummary{}, err
	} else if len(fs) >= maxFailedApprovals {
		return api.PairingSummary{}, errNoApproval
	}
	if arg != "" && len(arg) < MinWaitingPrefix {
		return api.PairingSummary{}, errNoApproval
	}
	list, err := d.waitingPairings(ctx)
	if err != nil {
		return api.PairingSummary{}, err
	}
	list = slices.DeleteFunc(list, func(p api.PairingSummary) bool { return !strings.HasPrefix(p.JoinerDevice.String(), arg) })
	if len(list) != 1 {
		return api.PairingSummary{}, errNoApproval
	}
	return list[0], nil
}

// pickRevoke returns the active device arg names by its ID, if this device
// may revoke it. The recovery key is in the same list but is no device.
func (d *daemon) pickRevoke(arg string) (DeviceInfo, error) {
	devs, err := d.devices()
	if err != nil {
		return DeviceInfo{}, err
	}
	restricted := slices.ContainsFunc(devs, func(e DeviceInfo) bool { return e.Self && e.Restricted })
	devs = slices.DeleteFunc(devs, func(e DeviceInfo) bool {
		return e.Kind == string(chain.KindRecovery) || !strings.HasPrefix(e.ID.String(), arg)
	})
	switch {
	case len(arg) < MinDevicePrefix || len(devs) == 0:
		return DeviceInfo{}, userErr(http.StatusNotFound, "no device of the account has the ID %q", arg)
	case len(devs) > 1:
		return DeviceInfo{}, userErr(http.StatusConflict, "%d devices have an ID that begins with %q; give the full ID", len(devs), arg)
	case restricted && !devs[0].Self:
		return DeviceInfo{}, userErr(http.StatusForbidden, "this device may revoke only itself")
	}
	return devs[0], nil
}

// startApproval runs the first step of the device approval o: it offers to
// the joiner and returns the code. An approval that fails to start ends the
// operation, also at the machine limit, where the pairing stays open for a new
// approval. agent is as for approveClaimed.
func (d *daemon) startApproval(ctx context.Context, o store.Op, agent bool) (OpResult, error) {
	// Claimed first, so that a refusal leaves o waiting.
	release, err := d.claimApproval(o.Pairing)
	if err != nil {
		return OpResult{}, err
	}
	defer release()
	if ok, err := d.store.AdvanceOp(o.ID, 0, 1, o.Pairing, o.Joiner); err != nil || !ok {
		return OpResult{}, cmp.Or(err, errNoOp)
	}
	ap, err := d.approveClaimed(ctx, o.Pairing, agent)
	if err == nil && ap.JoinerID.String() != o.Joiner {
		err = errOtherJoiner
		d.abortStarted(ctx, o.Pairing)
	}
	var limit machineLimitError
	switch {
	case errors.Is(err, errNoReveal):
		err = userErr(http.StatusConflict, "%s; the pairing was aborted, and the new device has to run falar login again", err)
	case errors.As(err, &limit):
		err = userErr(http.StatusConflict, "%s", err)
	}
	if err != nil {
		return OpResult{}, errors.Join(ended(err), d.store.DeleteOp(o.ID))
	}
	return OpResult{Approving: &ap}, nil
}

// finishApproval runs the second step: r says whether the user saw the new
// device accept the code, and which one. Whatever keeps the device from
// being added also aborts the pairing.
func (d *daemon) finishApproval(ctx context.Context, o store.Op, r OpConfirm) (OpResult, error) {
	if !r.Accepted {
		if err := d.dropOp(ctx, o, false); err != nil {
			return OpResult{}, err
		}
		return OpResult{Aborted: true}, nil
	}
	if _, ok, err := d.store.TakeOp(o.ID, 1); err != nil || !ok {
		return OpResult{}, cmp.Or(err, errNoOp)
	}
	done, err := d.confirm(ctx, o.Pairing, PairingConfirm{SAS: r.SAS})
	if errors.Is(err, errStopped) || errors.Is(err, errPaused) {
		d.abortStarted(ctx, o.Pairing) // confirm leaves the pairing open here
	}
	var ae *relay.APIError
	switch {
	case errors.Is(err, errNotApproved) && r.Dialog: // falar mcp adds what became of the pairing
		err = userErr(http.StatusConflict, "%s", textNotApproved)
	case errors.As(err, &ae):
		// The relay refused the device, so its pairing was aborted. 502 is
		// for a device that was added and got no access.
		err = userErr(http.StatusConflict, "%s", ae.Error())
	}
	if err != nil {
		return OpResult{}, ended(err)
	}
	return OpResult{Approved: &done}, nil
}

// ended gives err, which ended an operation, a status that does not also
// stand for a refused caller or an operation that is not there: after those
// falar mcp takes the operation for one that still waits.
func ended(err error) error {
	var ue *userError
	if errors.As(err, &ue) && (ue.status == http.StatusForbidden || ue.status == http.StatusNotFound) {
		return userErr(http.StatusConflict, "%s", ue.text)
	}
	return err
}

// abortStarted aborts a pairing whose operation has ended already.
func (d *daemon) abortStarted(ctx context.Context, pairing string) {
	if err := d.abortPairing(context.WithoutCancel(ctx), pairing); err != nil {
		d.log.Warn("cannot abort the pairing of an operation", "err", cutForLog(err.Error()))
	}
}

// deviceFacts reads the pairing or the device the operation o is about.
func (d *daemon) deviceFacts(ctx context.Context, o store.Op, f *opFacts) error {
	if o.Kind == OpDeviceApprove {
		list, err := d.waitingPairings(ctx)
		if err != nil {
			return unreadFacts{err}
		}
		i := slices.IndexFunc(list, func(p api.PairingSummary) bool { return p.ID == o.Pairing && p.JoinerDevice.String() == o.Joiner })
		if i < 0 {
			return errOpChanged
		}
		f.pairing, f.waiting = list[i], len(list)
		return nil
	}
	dev, err := devicekey.ParseID(f.params.Device)
	if err != nil {
		return err
	}
	devs, err := d.devices()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(devs, func(e DeviceInfo) bool { return e.ID == dev })
	if i < 0 {
		return errOpChanged
	}
	f.device = devs[i]
	for _, e := range devs {
		if e.EnrolledBy == dev {
			f.enrolled = append(f.enrolled, e.ID.String())
		}
	}
	return nil
}
