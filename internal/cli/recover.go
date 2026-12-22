package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

const (
	// metaRecoverPending holds the next recovery-signed link not yet known
	// to be accepted, with the position it was built on.
	metaRecoverPending = "recover_pending"
	// metaRecoverReplace holds the hex hash of the recorded link that
	// replaces the recovery key, while it is not settled.
	metaRecoverReplace = "recover_replace"

	recoveryName = "recovery"
)

var (
	errWrongRecovery    = errors.New("this recovery string is not the account's current recovery key")
	errRecoveryUnstored = errors.New("the relay has not confirmed this recovery's last change; run falar login --recover again to continue it")
)

// recoverPending is meta recover_pending: Link was built on the verified
// chain whose head is Head at Seq.
type recoverPending struct {
	Link chain.Link `json:"link"`
	Seq  uint64     `json:"seq"`
	Head chain.Hash `json:"head"`
}

// recovery is one run of a recovery: the relay's chain as verified from
// the recovery key, and the links it holds.
type recovery struct {
	l     *loginRun
	st    *chain.State
	links []chain.Link
	keep  bool // keep the account's other devices
	// prev are earlier IDs of this device, revoked also when keep is set,
	// since their keys are no longer in use.
	prev []devicekey.ID
	// keys is the new identity l.dev holds in memory, set when this
	// recovery replaces the identity from; it is stored once the user
	// confirmed.
	keys *keystore.Keys
	from devicekey.ID
}

// recover adds this device to its account with the recovery key, with no
// other device involved. It revokes every enrollment key and every other
// device first unless keep is set, then adds this device, then replaces the
// recovery key with a new one whose string the user confirmed. Every link
// is built on a copy of the verified chain before the first is posted, and
// each is stored before it is posted, so a run stopped at any point
// continues with the same link and never signs two links at one seq.
//
// The build is skipped only when the chain holds this run's own self-add.
// A device active from any other add, such as an earlier pairing's late
// add, one by whoever read its reveal, or one on a stale chain signed by a
// revoked key, recovers under a new identity and revokes the old one.
func (l *loginRun) recover(ctx context.Context, keep bool) error {
	term, rec, err := l.recoveryString(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	if err := l.stopDaemon(ctx); err != nil {
		return err
	}
	if err := l.session(ctx); err != nil {
		return err
	}
	r := &recovery{l: l, keep: keep}
	if err := r.read(ctx, rec); err != nil {
		return err
	}
	added, err := r.resume(ctx)
	if err != nil {
		return err
	}
	if r.ownSelfAdd(added, rec.ID()) {
		return r.replace(ctx, term)
	}
	if err := r.earlierIDs(); err != nil {
		return err
	}
	if _, active := r.st.Device(l.dev.signer.ID()); active {
		if err := l.genesisUnsettled(); err != nil {
			return err
		}
		if err := r.newIdentity(); err != nil {
			return err
		}
	}
	plan, err := r.build(rec)
	if err != nil {
		return err
	}
	if err := r.confirm(ctx, term, plan); err != nil {
		return err
	}
	if r.keys != nil {
		if err := l.takeIdentity(r.from, *r.keys); err != nil {
			return err
		}
		l.c.printf("%s\n", l.c.outStyles().warn(fmt.Sprintf("This device's ID %s is in the device list from an add this recovery did not make. "+
			"It continues under the new ID %s, and the recovery revokes the old one.", shortID(r.from.String()), shortID(l.dev.signer.ID().String()))))
		if err := l.session(ctx); err != nil {
			return err
		}
	}
	return r.apply(ctx, term, plan)
}

// recoveryString reads the account's recovery string from the terminal,
// with echo off, and returns the terminal and the recovery key.
func (l *loginRun) recoveryString(ctx context.Context) (terminal, *devicekey.Signer, error) {
	term, err := l.c.terminal()
	if err != nil {
		return nil, nil, err
	}
	term.Printf("%s", termStyles(term).ask("Enter the account's recovery string: "))
	text, err := term.ReadSecret(ctx)
	if err == nil {
		var seed devicekey.Seed
		if seed, err = devicekey.ParseRecoveryString(strings.TrimSpace(text)); err == nil {
			return term, devicekey.NewSigner(seed), nil
		}
		err = errors.New("this is not a valid recovery string")
	} else if ctx.Err() != nil {
		err = ctx.Err()
	} else {
		err = errors.New("no recovery string was entered")
	}
	_ = term.Close()
	return nil, nil, err
}

// newIdentity gives l.dev a new seed and encryption key, in memory only.
func (r *recovery) newIdentity() error {
	keys, err := newKeys()
	if err != nil {
		return err
	}
	enc, err := keys.Current()
	if err != nil {
		return err
	}
	l := r.l
	r.from, r.keys = l.dev.signer.ID(), &keys
	r.prev = addTarget(r.prev, r.from, devicekey.ID{})
	l.dev.signer, l.dev.enc = devicekey.NewSigner(keys.Seed), enc
	return nil
}

// earlierIDs adds to prev the IDs this device left: the old ID of its
// rejoin record and the prior IDs of its used-ID path.
func (r *recovery) earlierIDs() error {
	if r.l.old != nil {
		r.prev = addTarget(r.prev, r.l.old.OldID, r.l.dev.signer.ID())
	}
	prior, err := loadPriorIDs(r.l.st)
	for _, id := range prior {
		r.prev = addTarget(r.prev, id, r.l.dev.signer.ID())
	}
	return err
}

// ownSelfAdd reports whether this device's entry in the chain is added by
// added, the self-add an earlier run of this recovery posted, signed by the
// recovery key rec.
func (r *recovery) ownSelfAdd(added chain.Hash, rec devicekey.ID) bool {
	e, ok := r.st.Device(r.l.dev.signer.ID())
	if !ok || added == (chain.Hash{}) {
		return false
	}
	h, _ := r.st.HashAt(e.AddedSeq)
	return h == added && e.AddedBy == rec
}

// apply posts the plan in order, then replaces the recovery key.
func (r *recovery) apply(ctx context.Context, term terminal, plan []chain.Link) error {
	for _, link := range plan {
		if err := r.post(ctx, link); err != nil {
			return err
		}
	}
	return r.replace(ctx, term)
}

// read reads the relay's whole chain and verifies it from the recovery
// key, against the stored genesis when this device is rejoining.
func (r *recovery) read(ctx context.Context, rec *devicekey.Signer) error {
	links, err := r.l.readChain(ctx)
	if err != nil {
		return err
	}
	st, err := chain.VerifyRecovery(links, rec.PublicKey(), time.Now())
	switch {
	case errors.Is(err, chain.ErrNotRecovery):
		return errWrongRecovery
	case err != nil:
		return fmt.Errorf("the relay's device chain does not verify: %w", err)
	case r.l.old != nil && st.Genesis() != r.l.old.Genesis:
		return errors.New("the relay serves another device chain than the one this device was in; nothing was changed")
	case st.Account() != r.l.creds.Account:
		return errors.New("the relay's device chain is for another account than the one the login answered; nothing was changed")
	}
	r.st, r.links = st, links
	return nil
}

// readChain reads the relay's whole chain from seq 0, within the chain caps.
func (l *loginRun) readChain(ctx context.Context) ([]chain.Link, error) {
	var links []chain.Link
	size := 0
	for {
		page, err := l.rc.Chain(ctx, uint64(len(links)))
		if err != nil {
			return nil, fmt.Errorf("cannot read the account's device chain: %w", err)
		}
		for _, link := range page.Links {
			size += len(link.Payload) + len(link.Sig) + len(link.CoSig)
		}
		links = append(links, page.Links...)
		switch {
		case len(links) > chain.MaxLinks || size > chain.MaxChainBytes:
			return nil, errors.New("the relay's device chain is over the chain caps")
		case !page.More:
			return links, nil
		case len(page.Links) == 0:
			return nil, errors.New("the relay's device chain pages do not advance")
		}
	}
}

// resume settles the link an earlier run stored before posting it. The
// relay's chain must still hold the position that link was built on;
// then the link is resent, found accepted, or found superseded by another
// link at its seq, after which this run builds on that link. It returns
// the link's hash when the chain now holds it and it is this device's
// self-add.
func (r *recovery) resume(ctx context.Context) (chain.Hash, error) {
	v, ok, err := r.l.st.GetMeta(metaRecoverPending)
	if err != nil || !ok {
		return chain.Hash{}, err
	}
	var p recoverPending
	if err := json.Unmarshal([]byte(v), &p); err != nil {
		return chain.Hash{}, fmt.Errorf("the stored recovery link is invalid: %w", err)
	}
	if h, ok := r.st.HashAt(p.Seq); !ok || h != p.Head {
		return chain.Hash{}, errors.New("the relay's device chain no longer holds the position this recovery stopped at; nothing was sent")
	}
	if h, ok := r.st.HashAt(p.Seq + 1); ok && h != p.Link.Hash() {
		return chain.Hash{}, r.l.st.DeleteMeta(metaRecoverPending)
	} else if !ok {
		if err := r.post(ctx, p.Link); err != nil {
			return chain.Hash{}, err
		}
	}
	if b, err := p.Link.Body(); err != nil || b.Type != chain.TypeAdd || b.Device == nil ||
		devicekey.IDFromSignKey(b.Device.Sign) != r.l.dev.signer.ID() {
		return chain.Hash{}, nil
	}
	return p.Link.Hash(), nil
}

// build signs every link of the recovery on a copy of the verified chain:
// the revokes of every enrollment key unless keep is set, of this device's
// earlier IDs, of every other device unless keep is set, then the add of
// this device. It also builds a replacement of the recovery key on top, so
// a link the chain refuses fails here, before anything is posted.
func (r *recovery) build(rec *devicekey.Signer) ([]chain.Link, error) {
	now := time.Now()
	cp := r.st.Clone()
	var plan []chain.Link
	add := func(b chain.Body, by *devicekey.Signer) error {
		link, err := chain.Append(cp, by, b, now)
		if err == nil {
			err = cp.Apply(link, now)
		}
		if err != nil {
			return fmt.Errorf("the recovery cannot be built (%w); nothing was sent", err)
		}
		plan = append(plan, link)
		return nil
	}
	var targets []devicekey.ID
	if !r.keep {
		for _, e := range cp.Enrollments() {
			targets = append(targets, e.ID)
		}
	}
	targets = append(targets, r.prev...)
	if !r.keep {
		for _, e := range otherDevices(cp, r.l.dev.signer.ID()) {
			targets = addTarget(targets, e.ID, devicekey.ID{})
		}
	}
	for _, id := range targets {
		// An earlier ID may be gone already, and a revoked entry takes the
		// enrollment keys it created with it.
		_, active := cp.Device(id)
		if !active && !slices.ContainsFunc(cp.Enrollments(), func(e chain.EnrollmentEntry) bool { return e.ID == id }) {
			continue
		}
		if err := add(chain.Body{Type: chain.TypeRevoke, Target: &id}, rec); err != nil {
			return nil, err
		}
	}
	d := r.l.dev
	if err := add(chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: d.signer.PublicKey(), Enc: d.enc.Public(), Name: d.name, Kind: chain.KindDevice}}, rec); err != nil {
		return nil, err
	}
	probe, err := devicekey.NewSeed()
	if err != nil {
		return nil, err
	}
	if _, err := chain.AppendRecovery(cp, d.signer, devicekey.NewSigner(probe), recoveryName, now); err != nil {
		return nil, fmt.Errorf("the recovery cannot be built (%w); nothing was sent", err)
	}
	return plan, nil
}

// keptTable lists the devices a recovery keeps, each ID at the length
// that tells it apart among all of the account's devices.
func (c *CLI) keptTable(all, kept []chain.Entry) *table {
	n := idLenOf(all, func(e chain.Entry) string { return e.ID.String() })
	tb := newTable(column{head: "ID"}, column{head: "NAME"}, column{head: "ADDED"})
	for _, e := range kept {
		tb.add(styledTxt(roleHi, short(e.ID.String(), n)), txt(e.Name), txt(c.when(e.AddedAt)))
	}
	return tb
}

// confirm lists what the recovery changes and asks on the terminal.
func (r *recovery) confirm(ctx context.Context, term terminal, plan []chain.Link) error {
	self := r.l.dev.signer.ID()
	st := termStyles(term)
	if r.keys != nil {
		term.Printf("This device continues under the new ID %s.\n", st.hi(shortID(self.String())))
	}
	for _, id := range r.prev {
		if _, active := r.st.Device(id); active {
			term.Printf("This device's earlier ID %s is revoked.\n", st.hi(shortID(id.String())))
		}
	}
	if r.keep {
		term.Printf("%s\n", st.head("The account's other devices stay in it:"))
		var kept []chain.Entry
		for _, e := range otherDevices(r.st, self) {
			if !slices.Contains(r.prev, e.ID) {
				kept = append(kept, e)
			}
		}
		term.Printf("%s", r.l.c.keptTable(r.st.Devices(), kept).render(st))
		term.Printf("%s\n", st.warn("The relay's device list cannot be checked for being current: a device revoked since may be in it and stay. "+
			"Keep the devices only when you know each of them."))
	} else {
		term.Printf("%s\n", st.warn(fmt.Sprintf("Recovery revokes every other device of the account and every enrollment key (%s), then adds this device.", plural(len(plan)-1, "change", "changes"))))
	}
	ok, err := confirmOn(ctx, term, "Continue?")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("nothing was changed")
	}
	return nil
}

// post stores link as the pending recovery link, appends it on top of the
// verified chain and applies it once the relay accepted it.
func (r *recovery) post(ctx context.Context, link chain.Link) error {
	p, err := json.Marshal(recoverPending{Link: link, Seq: r.st.Seq(), Head: r.st.Head()})
	if err != nil {
		return err
	}
	if err := r.l.st.SetMeta(metaRecoverPending, string(p)); err != nil {
		return err
	}
	seq := r.st.Seq() + 1
	_, err = r.l.rc.Append(ctx, link, seq)
	switch {
	case err == nil:
	case isCode(err, api.CodeChainConflict):
		if !r.l.relayHolds(ctx, seq, link.Hash()) {
			return errors.New("another device changed the device list during the recovery; run falar login --recover again")
		}
	case isAnswer(err):
		return recoveryRefused(err)
	default:
		return errRecoveryUnstored
	}
	if err := r.st.Apply(link, time.Now()); err != nil {
		return err
	}
	r.links = append(r.links, link)
	return nil
}

// recoveryRefused reports the relay's answer refusing a recovery link,
// which stays stored and is sent again first by the next run.
func recoveryRefused(err error) error {
	advice := "The link stays stored, and the next falar login --recover sends it again"
	switch relay.ErrorCode(err) {
	case api.CodeLimitReached:
		advice = "The account is at its machine limit: revoke a device of the account from another device, then run falar login --recover again"
	case api.CodeRateLimited, api.CodeUnavailable, api.CodeInternal:
		return fmt.Errorf("the relay refused a recovery link (%w); run falar login --recover again later", err)
	}
	return fmt.Errorf("the relay refused a recovery link: %w %s", err, advice)
}

// relayHolds reports whether the relay's chain holds the link with hash h
// at seq.
func (l *loginRun) relayHolds(ctx context.Context, seq uint64, h chain.Hash) bool {
	page, err := l.rc.Chain(ctx, seq)
	return err == nil && len(page.Links) > 0 && page.Links[0].Hash() == h
}

// replace shows a new recovery string, and once the user confirmed it
// builds the link that makes it the recovery key, signed by this device.
// One transaction then stores the chain, pins it, records that link and
// clears the pending recovery link; the link is posted after that.
func (r *recovery) replace(ctx context.Context, term terminal) error {
	l := r.l
	keys, err := keystore.FileStore{Path: l.c.Dirs.KeysFile()}.Load()
	if err != nil {
		return err
	}
	enc, err := keys.Current()
	if err != nil {
		return err
	}
	if e, ok := r.st.Device(l.dev.signer.ID()); !ok || e.EncHash != enc.Public().Hash() {
		return errors.New("the device list names another encryption key for this device than the one it holds; nothing was pinned")
	}
	link, err := l.newReplacement(ctx, term, r.st)
	if err != nil {
		return err
	}
	h := link.Hash()
	pin := chain.Pin{Genesis: r.st.Genesis(), Seq: r.st.Seq(), Head: r.st.Head()}
	if err := l.st.PinWithOwnLink(r.links, pin, r.st.Seq()+1, link,
		map[string]string{metaRecoverReplace: hex.EncodeToString(h[:])}, []string{metaRecoverPending}); err != nil {
		return notInstalled(err)
	}
	l.c.printf("%s\n", l.c.outStyles().ok("This device is recovered into the account."))
	if err := l.settleReplacement(ctx, term); err != nil {
		return err
	}
	return l.done()
}

// newReplacement shows a new recovery string on the terminal, waits for the
// user to confirm it is written down, and builds on st the link that makes
// it the account's recovery key. The seed stays in memory only.
func (l *loginRun) newReplacement(ctx context.Context, term terminal, st *chain.State) (chain.Link, error) {
	seed, err := devicekey.NewSeed()
	if err != nil {
		return chain.Link{}, err
	}
	link, err := chain.AppendRecovery(st, l.dev.signer, devicekey.NewSigner(seed), recoveryName, time.Now())
	if err != nil {
		return chain.Link{}, fmt.Errorf("the new recovery key cannot be added (%w)", err)
	}
	sty := termStyles(term)
	term.Printf("\n%s\n\n%s\n\n%s", sty.warn("The account gets a new recovery string. Write it down and keep it offline: "+
		"it replaces the one entered, and it is shown only now."),
		sty.secret("New recovery string:", seed.RecoveryString()), sty.ask("Press Enter once it is written down. "))
	if _, err := term.ReadLine(ctx); err != nil {
		if ctx.Err() != nil {
			return chain.Link{}, ctx.Err()
		}
		return chain.Link{}, errors.New("no confirmation was entered; the new recovery string is not installed, and the earlier one is still the recovery key")
	}
	return link, nil
}

// settleReplacement settles the recorded replacement of the recovery key:
// it is accepted when the relay's chain holds it, posted again while no
// link holds its seq, and issued again with a new string when another link
// took its seq. The caller holds the daemon lock.
func (l *loginRun) settleReplacement(ctx context.Context, term terminal) error {
	h, ok, err := replacementHash(l.st)
	if err != nil || !ok {
		return err
	}
	own, err := l.st.OwnLinks()
	if err != nil {
		return err
	}
	var rec *store.OwnLink
	for i := range own {
		if own[i].Link.Hash() == h {
			rec = &own[i]
		}
	}
	switch {
	case rec == nil || rec.Status == store.OwnSuperseded:
		return l.reissue(ctx, term, nil)
	case rec.Status == store.OwnAccepted:
		l.c.printf("%s\n", l.c.outStyles().ok("The new recovery string is installed."))
		return l.st.DeleteMeta(metaRecoverReplace)
	}
	_, err = l.rc.Append(ctx, rec.Link, rec.Seq)
	switch {
	case err == nil:
	case isCode(err, api.CodeChainConflict):
		// Only the chain verified from the pin shows another link at its
		// seq; a single page the relay serves proves nothing.
		st, err := l.pinnedChain(ctx)
		if err != nil {
			l.c.printf("%s\n", l.c.outStyles().warn(replacementUnconfirmed))
			return err
		}
		at, ok := st.HashAt(rec.Seq)
		switch {
		case !ok:
			l.c.printf("%s\n", l.c.outStyles().warn(replacementUnconfirmed))
			return nil
		case at != h:
			if err := l.st.SetOwnLinkStatus(h, store.OwnSuperseded); err != nil {
				return err
			}
			return l.reissue(ctx, term, st)
		}
	case isCode(err, api.CodeUnauthorized):
		return err
	case isCode(err, api.CodeBadRequest), isCode(err, api.CodeForbidden), isCode(err, api.CodeLimitReached):
		if err := l.st.SetOwnLinkStatus(h, store.OwnRefused); err != nil {
			return err
		}
		l.c.printf("%s\n", l.c.outStyles().bad(replacementRefused))
		return nil
	default:
		l.c.printf("%s\n", l.c.outStyles().warn(replacementUnconfirmed))
		return nil
	}
	if err := l.st.AcceptOwnLink(h); err != nil {
		return err
	}
	if err := l.st.DeleteMeta(metaRecoverReplace); err != nil {
		return err
	}
	l.c.printf("%s\n", l.c.outStyles().ok("The new recovery string is installed."))
	return nil
}

// replacementHash returns the hash meta recover_replace holds.
func replacementHash(st *store.Store) (chain.Hash, bool, error) {
	var h chain.Hash
	v, ok, err := st.GetMeta(metaRecoverReplace)
	if err != nil || !ok {
		return h, false, err
	}
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != len(h) {
		return h, false, errors.New("the stored recovery replacement is invalid")
	}
	copy(h[:], b)
	return h, true, nil
}

const (
	replacementRefused = "The new recovery string is not installed: the relay refused it. " +
		"The earlier recovery string is still the account's recovery key. " +
		"Until another link takes its position in the device list, this device cannot sign further links (key rotation, revokes, pairing adds); " +
		"to get past that, run falar login --rejoin --recover with the earlier recovery string."
	replacementUnconfirmed = "The relay has not confirmed the new recovery string yet; run falar login to check it. " +
		"Until then keep the earlier recovery string as well."
	// replacementUnsettled is what falar status shows while a replacement
	// of the recovery key is unsettled.
	replacementUnsettled = "a new recovery string is not installed yet, so the earlier recovery string is still the account's recovery key; run falar login to finish"
)

// reissue replaces the recovery key again, with a new string, after the
// earlier replacement lost its seq to another link. It builds on st, the
// relay's chain verified from the pin, read here when st is nil. The
// store's own-link checks run before a string is shown, and the link and
// its record are written in one transaction, so a string shown is either
// recorded or reported as not installed.
func (l *loginRun) reissue(ctx context.Context, term terminal, st *chain.State) error {
	if st == nil {
		var err error
		if st, err = l.pinnedChain(ctx); err != nil {
			return err
		}
	}
	seq := st.Seq() + 1
	if err := l.st.CheckOwnLink(seq); err != nil {
		// The daemon settles the own link in the way.
		l.restartDaemon()
		return fmt.Errorf("the new recovery string shown earlier was not installed: another change took its place in the device list. "+
			"A new one cannot be issued yet, since %s; the earlier recovery string still holds. Run falar login again later", ownLinkBlocked(err))
	}
	l.c.printf("%s\n", l.c.outStyles().warn("The new recovery string shown earlier was not installed: another change took its place in the device list. "+
		"A new one is shown on the terminal."))
	term.Printf("\n%s\n", termStyles(term).warn("The new recovery string shown earlier was not installed, and the earlier recovery string still holds until this one is."))
	link, err := l.newReplacement(ctx, term, st)
	if err != nil {
		return err
	}
	h := link.Hash()
	if err := l.st.RecordOwnLinkMeta(seq, link, map[string]string{metaRecoverReplace: hex.EncodeToString(h[:])}); err != nil {
		return notInstalled(err)
	}
	return l.settleReplacement(ctx, term)
}

// pinnedChain reads the relay's whole chain and verifies it from the pin.
func (l *loginRun) pinnedChain(ctx context.Context) (*chain.State, error) {
	pin, ok, err := l.st.Pin()
	if err != nil || !ok {
		return nil, errors.New("this device has no pinned chain to replace the recovery key on")
	}
	links, err := l.readChain(ctx)
	if err != nil {
		return nil, err
	}
	st, err := chain.Verify(links, pin, time.Now())
	if err != nil {
		return nil, fmt.Errorf("the relay's device chain does not verify: %w", err)
	}
	return st, nil
}

// ownLinkBlocked names why the store refuses a new own link.
func ownLinkBlocked(err error) string {
	switch {
	case errors.Is(err, store.ErrOwnLinkPending):
		return "a change this device signed is not settled with the relay yet, which the daemon does while it runs"
	case errors.Is(err, store.ErrOwnLinkRefused):
		return "the relay refused a change this device signed, and no other link has taken its place yet"
	case errors.Is(err, store.ErrOwnSeqUsed):
		return "this device already signed a link at the next position of the device list"
	}
	return err.Error()
}

// notInstalled reports err, a failure after a new recovery string was
// shown and before its link was recorded.
func notInstalled(err error) error {
	return fmt.Errorf("%w; the new recovery string just shown is not installed, and the earlier recovery string still holds", err)
}

// settlePinned settles, on a pinned device, a replacement of the recovery
// key an earlier recovery left unsettled, before anything else runs.
func (l *loginRun) settlePinned(ctx context.Context) error {
	if _, ok, err := l.st.GetMeta(metaRecoverReplace); err != nil || !ok {
		return err
	}
	creds, err := paths.LoadCredentials(l.c.Dirs)
	if err != nil || creds.DeviceID != l.dev.signer.ID() || creds.Account != l.account {
		return errors.New("a new recovery string is not settled yet, and this device has no working login to settle it; check falar status")
	}
	term, err := l.c.terminal()
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	// This can show a new recovery string without asking for the old one.
	// Only a refusal stops it: a login also has to work without a daemon.
	if err := l.c.checkTerminal(ctx); refusedCaller(err) {
		return err
	}
	if err := l.stopDaemon(ctx); err != nil {
		return err
	}
	rc, err := relay.New(creds.Relay, creds.DeviceToken, l.c.HTTP)
	if err != nil {
		return err
	}
	l.creds, l.rc = creds, rc
	err = l.settleReplacement(ctx, term)
	if isCode(err, api.CodeUnauthorized) {
		if err := l.relogin(ctx); err != nil {
			return err
		}
		err = l.settleReplacement(ctx, term)
	}
	return err
}
