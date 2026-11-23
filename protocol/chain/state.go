package chain

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"fmt"
	"maps"
	"slices"
	"time"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/names"
)

// Entry is an active device or recovery key.
type Entry struct {
	ID         devicekey.ID
	Sign       ed25519.PublicKey
	Name       string
	Kind       Kind
	InitialEnc devicekey.EncPublic // full key from the add (or genesis) link; empty for recovery
	EncHash    devicekey.EncHash   // current key: InitialEnc.Hash() or the latest rotate; zero for recovery
	KeySince   time.Time           // Time of the link that set the current key
	AddedSeq   uint64
	AddedAt    time.Time
	AddedBy    devicekey.ID
	Restricted bool // added by an enrollment key
}

func (e *Entry) clone() Entry {
	c := *e
	c.Sign = bytes.Clone(e.Sign)
	c.InitialEnc = bytes.Clone(e.InitialEnc)
	return c
}

// Rotation is a rotate link applied to a State.
type Rotation struct {
	Seq      uint64
	Time     time.Time
	EncHash  devicekey.EncHash
	LinkHash Hash
}

type rotation struct {
	signer devicekey.ID
	Rotation
}

// Relation is how a claimed chain head relates to a State.
type Relation int

const (
	HeadEqual Relation = iota
	HeadAhead
	HeadFork
)

type enrollment struct {
	key        ed25519.PublicKey
	expiresAt  time.Time
	maxDevices int
	used       int
	createdBy  devicekey.ID
	createdSeq uint64
}

// EnrollmentEntry is an active enrollment key.
type EnrollmentEntry struct {
	ID         devicekey.ID
	Key        ed25519.PublicKey
	ExpiresAt  time.Time
	MaxDevices int
	Used       int
	CreatedBy  devicekey.ID // the entry that signed the enroll link
	CreatedSeq uint64       // seq of the enroll link
}

// State is the result of applying a chain's links in order. The zero value
// is an empty chain that accepts only a genesis link. Revoked entries are
// dropped; the IDs and encryption key hashes they used stay reserved.
type State struct {
	account     string
	hashes      []Hash // by seq
	last        time.Time
	size        int
	entries     map[devicekey.ID]*Entry
	enrollments map[devicekey.ID]*enrollment
	recovery    devicekey.ID
	hasRecovery bool
	seenIDs     map[devicekey.ID]struct{}
	seenEnc     map[devicekey.EncHash]struct{}
	rotations   []rotation // in seq order, revoked signers included
}

func (s *State) Account() string { return s.account }

// Seq is the sequence number of the head link; 0 for an empty State.
func (s *State) Seq() uint64 {
	if len(s.hashes) == 0 {
		return 0
	}
	return uint64(len(s.hashes) - 1)
}

// nextSeq is the seq the link after the head carries; hashes is indexed by
// seq.
func (s *State) nextSeq() uint64 { return uint64(len(s.hashes)) }

func (s *State) Head() Hash {
	if len(s.hashes) == 0 {
		return Hash{}
	}
	return s.hashes[len(s.hashes)-1]
}

func (s *State) Genesis() Hash {
	if len(s.hashes) == 0 {
		return Hash{}
	}
	return s.hashes[0]
}

func (s *State) HashAt(seq uint64) (Hash, bool) {
	if seq >= uint64(len(s.hashes)) {
		return Hash{}, false
	}
	return s.hashes[seq], true
}

// Device returns an active device or the active recovery entry.
func (s *State) Device(id devicekey.ID) (Entry, bool) {
	e, ok := s.entries[id]
	if !ok {
		return Entry{}, false
	}
	return e.clone(), true
}

// Devices returns the active devices and recovery entry ordered by
// AddedSeq; within the genesis link the device comes before the recovery
// entry.
func (s *State) Devices() []Entry {
	out := make([]Entry, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, e.clone())
	}
	slices.SortFunc(out, func(a, b Entry) int {
		return cmp.Or(cmp.Compare(a.AddedSeq, b.AddedSeq), cmp.Compare(kindOrder(a.Kind), kindOrder(b.Kind)))
	})
	return out
}

func kindOrder(k Kind) int {
	if k == KindRecovery {
		return 1
	}
	return 0
}

// Enrollments returns the active enrollment keys ordered by CreatedSeq.
// Expiry is not applied: a key past ExpiresAt stays listed until it is
// revoked or its creator is removed.
func (s *State) Enrollments() []EnrollmentEntry {
	out := make([]EnrollmentEntry, 0, len(s.enrollments))
	for id, e := range s.enrollments {
		out = append(out, EnrollmentEntry{
			ID: id, Key: bytes.Clone(e.key), ExpiresAt: e.expiresAt, MaxDevices: e.maxDevices,
			Used: e.used, CreatedBy: e.createdBy, CreatedSeq: e.createdSeq,
		})
	}
	slices.SortFunc(out, func(a, b EnrollmentEntry) int { return cmp.Compare(a.CreatedSeq, b.CreatedSeq) })
	return out
}

// EncReserved reports whether h has appeared in the chain, from a full key
// or a rotate link. A reserved hash can never be introduced again.
func (s *State) EncReserved(h devicekey.EncHash) bool {
	_, ok := s.seenEnc[h]
	return ok
}

// Rotations returns the rotate links id signed, in seq order. A revoked
// device's rotations stay listed.
func (s *State) Rotations(id devicekey.ID) []Rotation {
	var out []Rotation
	for _, r := range s.rotations {
		if r.signer == id {
			out = append(out, r.Rotation)
		}
	}
	return out
}

// MessageSender returns the signing key of an active KindDevice entry.
// Recovery and enrollment keys never send messages.
func (s *State) MessageSender(id devicekey.ID) (ed25519.PublicKey, bool) {
	e, ok := s.entries[id]
	if !ok || e.Kind != KindDevice {
		return nil, false
	}
	return bytes.Clone(e.Sign), true
}

// CheckHead compares a claimed head with s. A claim at or below s's head is
// Equal or Fork by the hash at that seq; a claim above it is Ahead and needs
// the links up to it before it can be judged.
func (s *State) CheckHead(seq uint64, head Hash) Relation {
	h, ok := s.HashAt(seq)
	switch {
	case !ok:
		return HeadAhead
	case h == head:
		return HeadEqual
	default:
		return HeadFork
	}
}

func (s *State) Clone() *State {
	c := *s
	c.hashes = slices.Clone(s.hashes)
	c.entries = make(map[devicekey.ID]*Entry, len(s.entries))
	for id, e := range s.entries {
		v := e.clone()
		c.entries[id] = &v
	}
	c.enrollments = make(map[devicekey.ID]*enrollment, len(s.enrollments))
	for id, e := range s.enrollments {
		v := *e
		c.enrollments[id] = &v
	}
	c.seenIDs = maps.Clone(s.seenIDs)
	c.seenEnc = maps.Clone(s.seenEnc)
	c.rotations = slices.Clone(s.rotations)
	return &c
}

// Apply checks l against s and appends it. On error s is unchanged.
func (s *State) Apply(l Link, now time.Time) error {
	b, err := s.check(l, now)
	if err != nil {
		return err
	}
	s.commit(l, &b)
	return nil
}

// check runs every rule without changing s and returns the decoded body.
func (s *State) check(l Link, now time.Time) (Body, error) {
	// The chain caps also hold link by link, so a State grown by Apply is
	// always one Verify accepts.
	if len(s.hashes) >= MaxLinks {
		return Body{}, ErrTooManyLinks
	}
	if l.size() > MaxChainBytes-s.size {
		return Body{}, ErrChainTooLarge
	}

	// Rule 1: shape.
	b, err := l.Body()
	if err != nil {
		return Body{}, err
	}
	if b.V != Version {
		return Body{}, fmt.Errorf("%w: %d", ErrVersion, b.V)
	}
	tf, ok := typeFields[b.Type]
	if !ok {
		return Body{}, fmt.Errorf("%w: %q", ErrUnknownType, b.Type)
	}
	if f := b.fields(); f&tf.required != tf.required || f&^tf.allowed != 0 {
		return Body{}, fmt.Errorf("%w: %s", ErrFieldsForType, b.Type)
	}

	// Rule 2: position.
	if err := s.checkPosition(&b, now); err != nil {
		return Body{}, err
	}

	// Rule 3: signatures and who may sign.
	if b.Type == TypeGenesis {
		err = checkGenesisSigs(&b, l)
	} else {
		err = s.checkSigner(&b, l)
	}
	if err != nil {
		return Body{}, err
	}

	// Rule 4: keys.
	if err := s.checkKeys(&b); err != nil {
		return Body{}, err
	}

	// Rules 5 to 9: per type.
	switch b.Type {
	case TypeAdd:
		err = s.checkAdd(&b)
	case TypeRevoke:
		_, isEntry := s.entries[*b.Target]
		_, isEnrollment := s.enrollments[*b.Target]
		if !isEntry && !isEnrollment {
			err = fmt.Errorf("%w: %v", ErrTargetNotActive, *b.Target)
		}
	case TypeRotate:
		if e := s.entries[b.Signer]; e == nil || e.Kind != KindDevice {
			err = ErrSignerNotAllowed
		}
	case TypeEnroll:
		err = s.checkEnroll(&b)
	case TypeVetoReset:
		if e := s.entries[b.Signer]; e == nil || e.Restricted {
			err = ErrSignerNotAllowed
		} else if names.ValidToken(b.ResetID) != nil {
			err = fmt.Errorf("%w: %q", ErrResetID, b.ResetID)
		}
	}
	if err != nil {
		return Body{}, err
	}
	return b, nil
}

func (s *State) checkPosition(b *Body, now time.Time) error {
	empty := len(s.hashes) == 0
	if empty && b.Type != TypeGenesis {
		return ErrNotGenesis
	}
	if !empty && b.Type == TypeGenesis {
		return ErrUnexpectedGenesis
	}
	if seq := s.nextSeq(); b.Seq != seq {
		return fmt.Errorf("%w: %d, want %d", ErrSeq, b.Seq, seq)
	}
	if b.Prev != s.Head() {
		return ErrPrev
	}
	if empty && names.ValidToken(b.Account) != nil || !empty && b.Account != s.account {
		return fmt.Errorf("%w: %q", ErrAccount, b.Account)
	}
	if !empty && b.Time.Before(s.last) {
		return fmt.Errorf("%w: %v before %v", ErrTimeNotMonotonic, b.Time, s.last)
	}
	if b.Time.After(now.Add(MaxSkew)) {
		return fmt.Errorf("%w: %v", ErrFutureLink, b.Time)
	}
	return nil
}

func checkGenesisSigs(b *Body, l Link) error {
	d, r := b.Device, b.Recovery
	if b.Signer != devicekey.IDFromSignKey(d.Sign) {
		return fmt.Errorf("%w: signer is not the genesis device", ErrSignature)
	}
	if !devicekey.Verify(d.Sign, sigDomain, l.Payload, l.Sig) {
		return ErrSignature
	}
	if !devicekey.Verify(r.Sign, coSigDomain, l.Payload, l.CoSig) {
		return ErrCoSignature
	}
	if d.Kind != KindDevice || r.Kind != KindRecovery || len(r.Enc) != 0 {
		return fmt.Errorf("%w: genesis needs a device and a recovery key without encryption key", ErrFieldsForType)
	}
	if devicekey.IDFromSignKey(d.Sign) == devicekey.IDFromSignKey(r.Sign) {
		return fmt.Errorf("%w: device and recovery key are the same", ErrIDReused)
	}
	if names.ValidName(d.Name) != nil || names.ValidName(r.Name) != nil {
		return ErrName
	}
	return nil
}

// checkSigner verifies the signature of a non-genesis link and whether its
// signer may sign that type. The signature is checked before the permission,
// so a permission error always refers to an authentic link.
func (s *State) checkSigner(b *Body, l Link) error {
	var key ed25519.PublicKey
	e := s.entries[b.Signer]
	enr := s.enrollments[b.Signer]
	switch {
	case e != nil:
		key = e.Sign
	case enr != nil:
		key = enr.key
	default:
		return fmt.Errorf("%w: %v", ErrSignerNotActive, b.Signer)
	}
	if !devicekey.Verify(key, sigDomain, l.Payload, l.Sig) {
		return ErrSignature
	}
	allowed := true
	switch {
	case enr != nil:
		allowed = b.Type == TypeAdd
	case e.Kind == KindRecovery:
		allowed = b.Type == TypeAdd || b.Type == TypeRevoke || b.Type == TypeEnroll || b.Type == TypeVetoReset
	case e.Restricted:
		allowed = b.Type == TypeRotate || b.Type == TypeRevoke && *b.Target == b.Signer
	}
	if !allowed {
		return fmt.Errorf("%w: %s", ErrSignerNotAllowed, b.Type)
	}
	if b.Type == TypeAdd && b.Device.Kind == KindRecovery {
		if !devicekey.Verify(b.Device.Sign, coSigDomain, l.Payload, l.CoSig) {
			return ErrCoSignature
		}
	} else if len(l.CoSig) != 0 {
		return fmt.Errorf("%w: unexpected", ErrCoSignature)
	}
	return nil
}

// checkKeys validates every key the link introduces and that none of them
// has appeared in the chain before.
func (s *State) checkKeys(b *Body) error {
	var devs []*Device
	var keys []ed25519.PublicKey
	var encs []devicekey.EncHash
	switch b.Type {
	case TypeGenesis:
		devs = []*Device{b.Device, b.Recovery}
	case TypeAdd:
		devs = []*Device{b.Device}
	case TypeEnroll:
		keys = []ed25519.PublicKey{b.Enroll.Key}
	case TypeRotate:
		encs = []devicekey.EncHash{*b.EncHash}
	}
	for _, d := range devs {
		keys = append(keys, d.Sign)
	}
	ids := make([]devicekey.ID, 0, len(keys))
	for _, k := range keys {
		if !devicekey.ValidSignKey(k) {
			return ErrBadKey
		}
		ids = append(ids, devicekey.IDFromSignKey(k))
	}
	for _, d := range devs {
		if len(d.Enc) == 0 && d.Kind != KindDevice {
			continue
		}
		if _, err := d.Enc.HPKE(); err != nil {
			return fmt.Errorf("%w: %v", ErrBadEnc, err)
		}
		encs = append(encs, d.Enc.Hash())
	}
	for _, h := range encs {
		if _, ok := s.seenEnc[h]; ok {
			return ErrEncReused
		}
	}
	for _, id := range ids {
		if _, ok := s.seenIDs[id]; ok {
			return fmt.Errorf("%w: %v", ErrIDReused, id)
		}
	}
	return nil
}

func (s *State) checkAdd(b *Body) error {
	d := b.Device
	enr := s.enrollments[b.Signer]
	switch d.Kind {
	case KindDevice:
		// The encryption key passed rule 4, which requires one for a device.
		if names.ValidName(d.Name) != nil {
			return ErrName
		}
		if enr != nil {
			if b.Time.After(enr.expiresAt) {
				return ErrEnrollmentExpired
			}
			if enr.used >= enr.maxDevices {
				return ErrEnrollmentExhausted
			}
		}
	case KindRecovery:
		if len(d.Enc) != 0 {
			return fmt.Errorf("%w: recovery key with encryption key", ErrFieldsForType)
		}
		if enr != nil || s.entries[b.Signer].Restricted {
			return fmt.Errorf("%w: recovery add", ErrSignerNotAllowed)
		}
		if names.ValidName(d.Name) != nil {
			return ErrName
		}
	default:
		return fmt.Errorf("%w: kind %q", ErrFieldsForType, d.Kind)
	}
	return nil
}

func (s *State) checkEnroll(b *Body) error {
	if e := s.entries[b.Signer]; e == nil || e.Restricted {
		return ErrSignerNotAllowed
	}
	life := b.Enroll.ExpiresAt.Sub(b.Time)
	if life <= 0 || life > MaxEnrollment || b.Enroll.MaxDevices < 1 || b.Enroll.MaxDevices > 1000 {
		return ErrEnrollmentBounds
	}
	return nil
}

// commit applies a link that check accepted.
func (s *State) commit(l Link, b *Body) {
	hash := l.Hash()
	// Each map on its own: a Clone of the zero State has some of them.
	if s.entries == nil {
		s.entries = make(map[devicekey.ID]*Entry)
	}
	if s.enrollments == nil {
		s.enrollments = make(map[devicekey.ID]*enrollment)
	}
	if s.seenIDs == nil {
		s.seenIDs = make(map[devicekey.ID]struct{})
	}
	if s.seenEnc == nil {
		s.seenEnc = make(map[devicekey.EncHash]struct{})
	}
	switch b.Type {
	case TypeGenesis:
		s.account = b.Account
		s.addEntry(b, b.Device, false)
		s.addEntry(b, b.Recovery, false)
	case TypeAdd:
		enr := s.enrollments[b.Signer]
		if enr != nil {
			enr.used++
		}
		if b.Device.Kind == KindRecovery && s.hasRecovery {
			s.removeEntry(s.recovery)
		}
		s.addEntry(b, b.Device, enr != nil)
	case TypeRevoke:
		s.removeEntry(*b.Target)
		delete(s.enrollments, *b.Target)
		if s.hasRecovery && s.recovery == *b.Target {
			s.hasRecovery = false
		}
	case TypeRotate:
		e := s.entries[b.Signer]
		e.EncHash = *b.EncHash
		e.KeySince = b.Time
		s.seenEnc[*b.EncHash] = struct{}{}
		s.rotations = append(s.rotations, rotation{b.Signer, Rotation{Seq: b.Seq, Time: b.Time, EncHash: *b.EncHash, LinkHash: hash}})
	case TypeEnroll:
		id := devicekey.IDFromSignKey(b.Enroll.Key)
		s.enrollments[id] = &enrollment{
			key: b.Enroll.Key, expiresAt: b.Enroll.ExpiresAt, maxDevices: b.Enroll.MaxDevices,
			createdBy: b.Signer, createdSeq: b.Seq,
		}
		s.seenIDs[id] = struct{}{}
	}
	s.hashes = append(s.hashes, hash)
	s.last = b.Time
	s.size += l.size()
}

// removeEntry drops an entry and every enrollment key it created: an
// enrollment key is only as trusted as the entry that issued it.
func (s *State) removeEntry(id devicekey.ID) {
	delete(s.entries, id)
	for k, e := range s.enrollments {
		if e.createdBy == id {
			delete(s.enrollments, k)
		}
	}
}

func (s *State) addEntry(b *Body, d *Device, restricted bool) {
	e := &Entry{
		ID: devicekey.IDFromSignKey(d.Sign), Sign: d.Sign, Name: d.Name, Kind: d.Kind,
		AddedSeq: b.Seq, AddedAt: b.Time, AddedBy: b.Signer, Restricted: restricted,
	}
	if d.Kind == KindDevice {
		e.InitialEnc = d.Enc
		e.EncHash = d.Enc.Hash()
		e.KeySince = b.Time
		s.seenEnc[e.EncHash] = struct{}{}
	} else {
		s.recovery = e.ID
		s.hasRecovery = true
	}
	s.entries[e.ID] = e
	s.seenIDs[e.ID] = struct{}{}
}
