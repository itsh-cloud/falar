package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
)

const (
	warnKeyUnavailable = "key_unavailable"
	warnKeySquatted    = "key_squatted"

	// rotateEvery is how long after its KeySince a device replaces its
	// encryption key.
	rotateEvery = 7 * 24 * time.Hour
	// maxRotationCheck bounds the time between two rotation checks.
	maxRotationCheck = 10 * time.Minute
	// keyRetention is how long after the last time a sender may seal to a
	// key that the key may still open envelopes: an envelope sealed then
	// stays fresh for envelope.Freshness, plus skew.
	keyRetention = envelope.Freshness + envelope.MaxSkew

	// metaKeyReplaced maps the key ID of each retired key the chain named
	// for this device to the unix time this device first saw the chain
	// name a newer one.
	metaKeyReplaced = "key_replaced"

	// envRotation sets the rotation interval, for test relays only.
	envRotation = "FALAR_KEY_ROTATION_INTERVAL"
)

// errRotationLanded ends a rotation whose rotate link, resent from the
// own-link record, is in the chain already.
var errRotationLanded = errors.New("daemon: the rotation landed")

// errKeyUnavailable wraps a failure to get a recipient's current key from
// the relay.
var errKeyUnavailable = errors.New("daemon: the recipient's current key is unavailable")

// keySaver writes the key store. The daemon is its only writer.
type keySaver interface {
	Save(keystore.Keys) error
}

// rotationInterval is the interval value sets when relayURL names a
// loopback IP address, and rotateEvery otherwise: a shorter interval
// widens no exposure on a test relay, but would on a real one.
func rotationInterval(relayURL, value string) (time.Duration, error) {
	u, err := url.Parse(relayURL)
	if err != nil || value == "" {
		return rotateEvery, nil
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err != nil || !ip.IsLoopback() {
		return rotateEvery, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration such as 90s, not %q", envRotation, value)
	}
	return d, nil
}

// rotationCheckEvery is how often the rotation loop runs for interval.
func rotationCheckEvery(interval time.Duration) time.Duration {
	return min(maxRotationCheck, interval/4)
}

func (d *daemon) currentKeys() keystore.Keys {
	d.keyMu.Lock()
	defer d.keyMu.Unlock()
	return d.keys
}

func (d *daemon) setKeys(k keystore.Keys) {
	d.keyMu.Lock()
	defer d.keyMu.Unlock()
	d.keys = k
}

func (d *daemon) lookupKey(id devicekey.KeyID) (*devicekey.EncKey, bool) {
	return d.currentKeys().Lookup(id)
}

func (d *daemon) rotationLoop(ctx context.Context) {
	d.rotationTick(ctx)
	tickEvery(ctx, rotationCheckEvery(d.cfg.rotateEvery), func() { d.rotationTick(ctx) })
}

// pruneLoop deletes expired retired keys at start and at every rotation
// check, for as long as the process runs: deletion needs no relay, so it
// goes on while the relay refuses the token.
func (d *daemon) pruneLoop(ctx context.Context) {
	prune := func() {
		d.pruneKeys()
		d.pruneLinkKeys()
		d.pruneProjectKeys()
	}
	prune()
	tickEvery(ctx, rotationCheckEvery(d.cfg.rotateEvery), prune)
}

// rotationTick settles a rejoin, then rotates, outside a stop, when the key
// is due or a rotation is in progress. The rejoin comes first since its
// revokes are allowed in a stop. The check runs under the rotation lock:
// made outside it, a rotation under way that lands meanwhile would look
// unfinished, and the rotate after it would start a second one.
func (d *daemon) rotationTick(ctx context.Context) {
	d.settleRejoin(ctx)
	if d.chain.Stops().Any() {
		return
	}
	d.settleRetained()
	d.rotateMu.Lock()
	defer d.rotateMu.Unlock()
	d.rotateLinks(ctx)
	d.rotateProjects(ctx)
	e, ok := d.chain.State().Device(d.self)
	if !ok {
		return
	}
	if _, resume := d.pendingKey(d.currentKeys(), e); !resume && d.now().Before(e.KeySince.Add(d.cfg.rotateEvery)) {
		return
	}
	if err := d.rotateLocked(ctx); err != nil && ctx.Err() == nil {
		d.log.Warn("key rotation failed", "err", cutForLog(err.Error()))
	}
}

// rotate replaces this device's encryption key: it saves a new key, uploads
// it and appends the rotate link that names it. A rotation interrupted at
// any step resumes with the same key.
func (d *daemon) rotate(ctx context.Context) error {
	d.rotateMu.Lock()
	defer d.rotateMu.Unlock()
	return d.rotateLocked(ctx)
}

// rotateLocked is rotate for a caller that holds rotateMu.
func (d *daemon) rotateLocked(ctx context.Context) error {
	key, err := d.rotationKey()
	if err != nil {
		return err
	}
	pub := key.Public()
	if err := d.relay.PutKey(ctx, pub); err != nil {
		return fmt.Errorf("daemon: upload the new encryption key: %w", err)
	}
	h := pub.Hash()
	_, err = d.chain.Append(ctx, func(s *chain.State) (chain.Link, error) {
		if e, ok := s.Device(d.self); ok && e.EncHash == h {
			return chain.Link{}, errRotationLanded
		}
		return chain.Append(s, d.signer, chain.Body{Type: chain.TypeRotate, EncHash: &h}, d.now())
	})
	if errors.Is(err, errRotationLanded) {
		return nil
	}
	return err
}

// rotationKey returns the key of the rotation in progress, or else a new
// key, saved in the key store before anything else learns of it.
// A pending key another link already names can never be appended, so it
// is retired and replaced.
func (d *daemon) rotationKey() (*devicekey.EncKey, error) {
	keys := d.currentKeys()
	st := d.chain.State()
	e, ok := st.Device(d.self)
	if !ok {
		return nil, errors.New("daemon: this device is not in the chain")
	}
	if key, ok := d.pendingKey(keys, e); ok {
		h := key.Public().Hash()
		if !st.EncReserved(h) {
			return key, nil
		}
		d.keySquatted(h)
	}
	next, key, err := keys.Rotate(d.now())
	if err != nil {
		return nil, err
	}
	if err := d.cfg.keySaver.Save(next); err != nil {
		return nil, fmt.Errorf("daemon: save the new encryption key: %w", err)
	}
	d.setKeys(next)
	return key, nil
}

// pendingKey returns the key store's current key when self, this device's
// entry, does not name it and it was made after self's key was set: a
// rotation to it started and has not landed.
func (d *daemon) pendingKey(keys keystore.Keys, self chain.Entry) (*devicekey.EncKey, bool) {
	cur, err := keys.Current()
	if err != nil || cur.Public().Hash() == self.EncHash {
		return nil, false
	}
	for _, s := range keys.Enc {
		if s.Retired.IsZero() {
			return cur, s.Created.After(self.KeySince)
		}
	}
	return nil, false
}

// keySquatted raises the alarm for a link that names h, the key this
// device uploaded for a rotation that has not landed. Only the relay and
// this device, where any process of the same user can read the key file,
// held that key. A rotate names its signer, whose key is then in other
// hands; an add names the device it added, which was given the key, not
// the device that approved it.
func (d *daemon) keySquatted(h devicekey.EncHash) {
	links, err := d.store.Links()
	if err != nil {
		d.log.Error("cannot read the chain", "err", err)
		return
	}
	dev, rotate, ok := reservedBy(links, h)
	switch {
	case !ok:
	case rotate:
		d.warn(warnKeySquatted, dev.String(), fmt.Sprintf("device %[1]s signed a link naming the encryption key this device uploaded for its rotation; "+
			"before it was named, only this device and the relay held that key, and on this device any process running as the same user can read the key file, "+
			"so the key of device %[1]s is in other hands and the relay or such a process passed the key on; revoke device %[1]s from another device", dev))
	default:
		d.warn(warnKeySquatted, dev.String(), fmt.Sprintf("device %[1]s was added to the device list with the encryption key this device uploaded for its rotation; "+
			"only this device and the relay held that key, and on this device any process running as the same user can read the key file, "+
			"so the relay or such a process passed it to device %[1]s; revoke device %[1]s from another device", dev))
	}
}

// reservedBy returns the device the first link in links that names the
// encryption key hash h attributes it to: the signer of a rotate, or the
// device an add or genesis link adds.
func reservedBy(links []chain.Link, h devicekey.EncHash) (dev devicekey.ID, rotate, ok bool) {
	for _, l := range links {
		b, err := l.Body()
		switch {
		case err != nil:
		case b.EncHash != nil && *b.EncHash == h:
			return b.Signer, true, true
		case b.Device != nil && len(b.Device.Enc) > 0 && b.Device.Enc.Hash() == h:
			return devicekey.IDFromSignKey(b.Device.Sign), false, true
		}
	}
	return devicekey.ID{}, false, false
}

// pruneKeys records when the chain stopped naming each retired key and
// deletes the retired keys expiredKeys allows.
func (d *daemon) pruneKeys() {
	d.rotateMu.Lock()
	defer d.rotateMu.Unlock()
	keys, st, now := d.currentKeys(), d.chain.State(), d.now()
	replaced := map[string]int64{}
	if err := loadMetaJSON(d.store, metaKeyReplaced, "key replacement times", &replaced); err != nil {
		d.log.Error("cannot read the key replacement times", "err", err)
		return
	}
	e, _ := st.Device(d.self)
	changed := false
	for id := range namedKeys(st, d.self) {
		if _, stored := keys.Lookup(id); stored && id != devicekey.KeyID(e.EncHash[:8]) && replaced[keyName(id)] == 0 {
			replaced[keyName(id)], changed = now.Unix(), true
		}
	}
	kept := keys.Without(expiredKeys(st, d.self, keys, replaced, now))
	if len(kept.Enc) != len(keys.Enc) {
		if err := d.cfg.keySaver.Save(kept); err != nil {
			d.log.Error("cannot delete retired encryption keys", "err", err)
			return
		}
		d.setKeys(kept)
	}
	for n := range replaced {
		if _, ok := kept.Lookup(keyID(n)); !ok {
			delete(replaced, n)
			changed = true
		}
	}
	if !changed {
		return
	}
	if err := saveMetaJSON(d.store, metaKeyReplaced, replaced); err != nil {
		d.log.Error("cannot store the key replacement times", "err", err)
	}
}

func keyName(id devicekey.KeyID) string { return hex.EncodeToString(id[:]) }

func keyID(name string) devicekey.KeyID {
	var id devicekey.KeyID
	_, _ = hex.Decode(id[:], []byte(name))
	return id
}

// namedKeys maps the ID of each key the chain named as self's current key
// to the time of the link that named it.
func namedKeys(st *chain.State, self devicekey.ID) map[devicekey.KeyID]time.Time {
	e, _ := st.Device(self)
	since := map[devicekey.KeyID]time.Time{}
	if len(e.InitialEnc) > 0 {
		since[e.InitialEnc.KeyID()] = e.AddedAt
	}
	for _, r := range st.Rotations(self) {
		since[devicekey.KeyID(r.EncHash[:8])] = r.Time
	}
	return since
}

// expiredKeys reports the retired keys of self that may be deleted at now.
// Senders seal text to a key up to chain.MaxKeyAge after its KeySince, but
// control envelopes to the current key at any age, so a key the chain
// named is kept until keyRetention past the later of KeySince plus
// chain.MaxKeyAge and replaced, the unix time this device first saw the
// chain name a newer key; without a replaced time it is kept. A key no
// link names can be named only by a rotate built while it was current, so
// the time it was retired stands in for its KeySince.
func expiredKeys(st *chain.State, self devicekey.ID, keys keystore.Keys, replaced map[string]int64, now time.Time) func(devicekey.KeyID) bool {
	e, _ := st.Device(self)
	since := namedKeys(st, self)
	current := devicekey.KeyID(e.EncHash[:8])
	expired := map[devicekey.KeyID]bool{}
	for _, s := range keys.Enc {
		k, err := devicekey.ParseEncKey(s.Key)
		if err != nil || s.Retired.IsZero() {
			continue
		}
		id := k.Public().KeyID()
		end := s.Retired.Add(chain.MaxKeyAge)
		if t, named := since[id]; named {
			r, ok := replaced[keyName(id)]
			if !ok {
				continue
			}
			end = t.Add(chain.MaxKeyAge)
			if rt := time.Unix(r, 0); rt.After(end) {
				end = rt
			}
		}
		expired[id] = id != current && !now.Before(end.Add(keyRetention))
	}
	return func(id devicekey.KeyID) bool { return expired[id] }
}

// reuploadKey uploads the key a rotate link l names again, before l is
// resent.
func (d *daemon) reuploadKey(ctx context.Context, l chain.Link) error {
	b, err := l.Body()
	if err != nil || b.Type != chain.TypeRotate {
		return err
	}
	k, ok := d.lookupKey(devicekey.KeyID(b.EncHash[:8]))
	if !ok || k.Public().Hash() != *b.EncHash {
		return errors.New("daemon: the key store lacks the key a recorded rotate link names")
	}
	return d.relay.PutKey(ctx, k.Public())
}

// recipientKey returns the full key the chain names as e's current key:
// the one from e's add link, a stored peer key, or else the relay's, which
// must hash to the chain's hash and be valid.
func (d *daemon) recipientKey(ctx context.Context, e chain.Entry) (devicekey.EncPublic, error) {
	if e.InitialEnc.Hash() == e.EncHash {
		return e.InitialEnc, nil
	}
	k, ok, err := d.store.PeerKey(e.EncHash)
	if err != nil || ok {
		return k, err
	}
	fctx, cancel := context.WithTimeout(ctx, postTimeout)
	defer cancel()
	if k, err = d.relay.Key(fctx, e.EncHash); err != nil {
		return nil, fmt.Errorf("%w: %w", errKeyUnavailable, err)
	}
	if _, err := k.HPKE(); err != nil {
		return nil, fmt.Errorf("%w: %w", errKeyUnavailable, err)
	}
	return k, d.store.PutPeerKey(k)
}

// textKey returns the key to seal text to e with, or the reason the text
// is held instead.
func (d *daemon) textKey(ctx context.Context, e chain.Entry) (devicekey.EncPublic, string, error) {
	if d.now().Sub(e.KeySince) > chain.MaxKeyAge {
		return nil, store.HeldKeyAge, nil
	}
	k, err := d.recipientKey(ctx, e)
	switch {
	case errors.Is(err, errKeyUnavailable):
		// The relay sets the pace of these failures, so the only log line
		// is the warning's, which warn throttles.
		d.warn(warnKeyUnavailable, e.ID.String(),
			fmt.Sprintf("the current encryption key of device %s could not be fetched from the relay; text to it is held until it can", e.ID))
		return nil, store.HeldKeyUnavailable, nil
	case err != nil:
		return nil, "", err
	}
	return k, "", nil
}

// stillSealable reports why text to e, whose key was fetched before st was
// read, cannot be queued now: a stop, or e no longer active. With sealing,
// e must still have the key it had.
func (d *daemon) stillSealable(st *chain.State, e chain.Entry, sealing bool) error {
	if d.chain.Stops().Any() {
		return errStopped
	}
	cur, ok := st.Device(e.ID)
	switch {
	case !ok || cur.Kind != chain.KindDevice:
		return userErr(http.StatusConflict, "recipient device revoked")
	case sealing && cur.EncHash != e.EncHash:
		return userErr(http.StatusConflict, "the encryption key of device %s changed while this message was being sent; it was not sent, send it again", e.ID)
	}
	return nil
}

// queueSealed seals m from session from to key under the next counter of
// o's lane, sent at o.CreatedAt, then queues it as o and records it as
// signed in form, all in tx. It returns o with its counter and envelope.
func (d *daemon) queueSealed(tx *store.Tx, st *chain.State, key devicekey.EncPublic, o store.Outgoing, from, form string, m envelope.Message) (store.Outgoing, error) {
	var err error
	if o.Counter, err = tx.NextOutCounter(o.ToDevice, o.Lane); err != nil {
		return store.Outgoing{}, err
	}
	hdr := envelope.Header{ID: o.ID, Account: d.account, FromSession: from, ToSession: o.ToSession, Counter: o.Counter,
		ChainSeq: st.Seq(), ChainHead: envelope.Hash(st.Head()), SentAt: o.CreatedAt}
	if o.Envelope, err = envelope.Seal(d.signer, o.ToDevice, key, hdr, m); err != nil {
		return store.Outgoing{}, err
	}
	if n := len(o.Envelope.Header) + len(o.Envelope.Sealed) + len(o.Envelope.Sig); o.Lane == store.LaneControl && n > api.MaxControlEnvelope {
		return store.Outgoing{}, fmt.Errorf("daemon: a control envelope of %d bytes", n)
	}
	if err := tx.QueueOut(o); err != nil {
		return store.Outgoing{}, err
	}
	return o, tx.RecordSigned(store.SignedRow{ID: o.ID, Lane: o.Lane, Form: form, FromSession: from,
		ToDevice: o.ToDevice, ToSession: o.ToSession, SentAt: o.CreatedAt, SigHash: envelope.SigHashOf(o.Envelope)})
}

// sealText seals the text h to the recipient key key, queues it in the text
// lane and records it as signed, all in tx.
func (d *daemon) sealText(tx *store.Tx, st *chain.State, key devicekey.EncPublic, h store.HeldOut, now, nextTry time.Time) (store.Outgoing, error) {
	o := store.Outgoing{ID: h.ID, ToDevice: h.ToDevice, ToSession: h.ToSession, Lane: store.LaneText, CreatedAt: now, NextTry: nextTry}
	return d.queueSealed(tx, st, key, o, h.FromSession, store.FormText, envelope.Message{Text: h.Text})
}

// sealHeld seals and queues the text still held for to, oldest first, and
// returns how many it sealed. Text held past store.HeldOutExpiry expires
// first.
func (d *daemon) sealHeld(tx *store.Tx, st *chain.State, to devicekey.ID, key devicekey.EncPublic, now time.Time) (int, error) {
	if err := tx.ExpireHeldOut(now); err != nil {
		return 0, err
	}
	held, err := tx.TakeHeldOut(to)
	if err != nil {
		return 0, err
	}
	for _, h := range held {
		if _, err := d.sealText(tx, st, key, h, now, now); err != nil {
			return 0, err
		}
	}
	return len(held), nil
}

// updateHeld runs fn in one transaction that may take or expire held text
// and returns the transaction's result. The text is sealed or expired once
// it commits, so a failed checkpoint after it is only logged, at most once
// per warnLogGap.
func (d *daemon) updateHeld(fn func(*store.Tx) error) error {
	err, cerr := d.store.UpdateHeld(fn)
	if cerr != nil {
		d.logThrottled("cannot checkpoint the database after taking held text", cerr)
	}
	return err
}

// flushHeld seals the text held for each recipient whose current key can
// be used now, in one transaction per recipient. In a stop it does
// nothing; the stops and the recipient's entry are read again after its
// key is fetched.
func (d *daemon) flushHeld(ctx context.Context) {
	st := d.chain.State()
	sealed := false
	for _, e := range st.Devices() {
		if d.chain.Stops().Any() || ctx.Err() != nil {
			break
		}
		if e.Kind != chain.KindDevice {
			continue
		}
		n, _, err := d.store.HeldCount(e.ID)
		if err != nil {
			d.log.Error("cannot read held text", "err", err)
			continue
		}
		if n == 0 {
			continue
		}
		key, reason, err := d.textKey(ctx, e)
		if err != nil {
			d.log.Error("cannot get a device's key", "device", e.ID.String(), "err", err)
			continue
		}
		if reason != "" {
			continue
		}
		cur := d.chain.State()
		if err := d.stillSealable(cur, e, true); errors.Is(err, errStopped) {
			break
		} else if err != nil {
			continue
		}
		now := d.nowSecond()
		err = d.updateHeld(func(tx *store.Tx) error {
			n, err := d.sealHeld(tx, cur, e.ID, key, now)
			sealed = sealed || n > 0
			return err
		})
		if err != nil {
			d.log.Error("cannot seal held text", "device", e.ID.String(), "err", err)
		}
	}
	if sealed {
		d.wakeSender()
	}
}
