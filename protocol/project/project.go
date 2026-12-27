// Package project implements project links (docs/protocol.md section 17):
// the signed records, the statements that decide which machines belong to a
// side, the invite string, the fingerprint, the cards a machine joins with
// and project envelopes.
//
// It shares its identifiers, the record form and the fingerprint format with
// protocol/xlink, and none of its domain strings, so nothing signed for one
// verifies for the other. When a client accepts, pins or acts on a record is
// a client rule; this package checks what records and envelopes prove.
package project

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"falar.dev/falar/internal/canonjson"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/internal/wire"
	"falar.dev/falar/protocol/xlink"
)

const (
	Version = 1
	// MaxBody bounds the body of every record except a statement.
	MaxBody = 1 << 10
	// MaxStatement bounds a statement's body; it holds a remove that keeps
	// MaxAdded adds.
	MaxStatement = 8 << 10
	// MaxSealedRedeem bounds a sealed redemption.
	MaxSealedRedeem = 2 << 10
	// MaxInviteLife bounds an offer's ExpiresAt after its CreatedAt.
	MaxInviteLife = 7 * 24 * time.Hour
	// MaxMembers is how many machines a side has at once. The relay enforces
	// it; Members does not.
	MaxMembers = 10
	// MaxAdded is how many machines a side adds over the life of a project,
	// its first one not counted.
	MaxAdded = 64
	// MaxRepeats is how many different adds, removes or blocks of one member
	// an honest machine signs at most: one, and one more for each time the
	// relay refuses a remove for an unknown add in Keep.
	MaxRepeats = 4
	// MaxTargets is how many members one machine can remove, or block: all a
	// side ever has.
	MaxTargets = MaxAdded + 1

	offerDomain       = "falar-project-offer-v1"
	redeemDomain      = "falar-project-redeem-v1"
	acceptDomain      = "falar-project-accept-v1"
	joinDomain        = "falar-project-join-v1"
	joinDeviceDomain  = "falar-project-join-device-v1"
	statementDomain   = "falar-project-statement-v1"
	announceDomain    = "falar-project-announce-v1"
	endDomain         = "falar-project-end-v1"
	memberDomain      = "falar-project-member-v1"
	statementIDDomain = "falar-project-statement-id-v1"
	viewDomain        = "falar-project-view-v1"
	repeatsDomain     = "falar-project-repeats-v1"
	fingerprintDomain = "falar-project-fingerprint-v1"
	sealDomain        = "falar-project-redeem-seal-v1"

	sealVersion  = 0x01
	sealNonce    = 12
	sealOverhead = 1 + sealNonce + 16
)

// The sides of a project.
const (
	SideInviter  Side = 0
	SideRedeemer Side = 1
)

// Kinds of a statement.
const (
	KindAdd    = "add"
	KindRemove = "remove"
	KindBlock  = "block"
)

// Signed end reasons, those of a link. The relay's own reasons are in
// protocol/api.
const (
	ReasonRevoked     = xlink.ReasonRevoked
	ReasonMisbehaved  = xlink.ReasonMisbehaved
	ReasonNotAccepted = xlink.ReasonNotAccepted
)

var (
	ErrMalformed      = errors.New("project: malformed")
	ErrBadSignature   = errors.New("project: bad signature")
	ErrDecrypt        = errors.New("project: decryption failed")
	ErrInviteFormat   = errors.New("project: malformed invite")
	ErrInviteChecksum = errors.New("project: invite checksum mismatch")
	ErrTooLarge       = errors.New("project: too large")
	ErrWrongProject   = errors.New("project: wrong project")
	ErrWrongMember    = errors.New("project: wrong member")
	ErrUnknownSender  = errors.New("project: sender is not a member")
	ErrUnknownSigner  = errors.New("project: statement by no member")
	ErrUnknownTarget  = errors.New("project: statement on no member")
	ErrUnknownKeep    = errors.New("project: remove keeps an unknown add")
	ErrTooMany        = errors.New("project: too many machines added")
	ErrStale          = errors.New("project: older than the freshness window")
	ErrFuture         = errors.New("project: sent too far in the future")
	ErrUnknownKey     = errors.New("project: sealed to an unknown key")
	ErrBadMessage     = errors.New("project: malformed message")
)

// ErrLinkInvite is the ErrInviteFormat of a valid invite to a session link.
var ErrLinkInvite = fmt.Errorf("%w: an invite to a session link", ErrInviteFormat)

// ID names a project. Its text form is 32 lowercase hex characters.
type ID = xlink.ID

// Secret is the invite's one-time secret.
type Secret = xlink.Secret

// Record is a signed record: a body exactly as signed, and the signature.
type Record = xlink.Record

// NewID returns a random project ID.
func NewID() (ID, error) { return xlink.NewID() }

// ParseID accepts exactly the text ID.String produces.
func ParseID(s string) (ID, error) { return xlink.ParseID(s) }

// NewSecret returns a random secret.
func NewSecret() (Secret, error) { return xlink.NewSecret() }

// Side is one of the two accounts of a project.
type Side int

func (s Side) Valid() bool { return s == SideInviter || s == SideRedeemer }

// Other is the opposite of a valid side.
func (s Side) Other() Side { return SideRedeemer - s }

// MemberID names a machine in a project: the first 16 bytes of SHA-256 over
// its project signing key. Its text form is 32 lowercase hex characters.
type MemberID [16]byte

// MemberIDOf returns SHA-256(D("falar-project-member-v1", sign))[:16].
func MemberIDOf(sign ed25519.PublicKey) MemberID {
	h := sha256.Sum256(wire.Domain(memberDomain, sign))
	return MemberID(h[:16])
}

// ParseMemberID accepts exactly the text String produces.
func ParseMemberID(s string) (MemberID, error) {
	var id MemberID
	err := id.UnmarshalText([]byte(s))
	return id, err
}

func (id MemberID) String() string {
	b, _ := wire.MarshalHex(id[:])
	return string(b)
}

func (id MemberID) MarshalText() ([]byte, error) { return wire.MarshalHex(id[:]) }

func (id *MemberID) UnmarshalText(text []byte) error {
	return wire.UnmarshalHex(id[:], text, "project: invalid member ID")
}

// StatementID names a statement by its body and signature. Its text form is
// 64 lowercase hex characters.
type StatementID [32]byte

// StatementIDOf returns SHA-256(D("falar-project-statement-id-v1",
// lp(body) || lp(sig))).
func StatementIDOf(r Record) StatementID {
	return sha256.Sum256(wire.Domain(statementIDDomain, wire.LengthPrefixed(r.Body, r.Sig)))
}

func (id StatementID) MarshalText() ([]byte, error) { return wire.MarshalHex(id[:]) }

func (id *StatementID) UnmarshalText(text []byte) error {
	return wire.UnmarshalHex(id[:], text, "project: invalid statement ID")
}

func compareIDs(a, b StatementID) int { return bytes.Compare(a[:], b[:]) }

// Offer is signed by the first machine of the inviting side, which it makes
// that side's root.
type Offer struct {
	V         int               `json:"v"`
	Project   ID                `json:"project"`
	Sign      []byte            `json:"sign"`
	EncHash   devicekey.EncHash `json:"enc_hash"`
	CreatedAt time.Time         `json:"created_at"`
	ExpiresAt time.Time         `json:"expires_at"`
}

func (o Offer) check() string {
	switch {
	case o.V != Version:
		return "v"
	case !devicekey.ValidSignKey(o.Sign):
		return "sign"
	case !validTime(o.CreatedAt):
		return "created_at"
	case !validTime(o.ExpiresAt) || !o.ExpiresAt.After(o.CreatedAt) || o.ExpiresAt.Sub(o.CreatedAt) > MaxInviteLife:
		return "expires_at"
	}
	return ""
}

// Redeem is signed by the first machine of the redeeming side and then
// sealed under the invite's secret.
type Redeem struct {
	V         int               `json:"v"`
	Project   ID                `json:"project"`
	Sign      []byte            `json:"sign"`
	EncHash   devicekey.EncHash `json:"enc_hash"`
	Files     bool              `json:"files"`
	CreatedAt time.Time         `json:"created_at"`
}

func (r Redeem) check() string {
	switch {
	case r.V != Version:
		return "v"
	case !devicekey.ValidSignKey(r.Sign):
		return "sign"
	case !validTime(r.CreatedAt):
		return "created_at"
	}
	return ""
}

// Accept is signed by the inviting side's root and names the redeeming
// side's.
type Accept struct {
	V        int       `json:"v"`
	Project  ID        `json:"project"`
	Redeemer []byte    `json:"redeemer"`
	Files    bool      `json:"files"`
	Time     time.Time `json:"time"`
}

func (a Accept) check() string {
	switch {
	case a.V != Version:
		return "v"
	case !devicekey.ValidSignKey(a.Redeemer):
		return "redeemer"
	case !validTime(a.Time):
		return "time"
	}
	return ""
}

// Join asks a side's members to add the machine that signed it.
type Join struct {
	V       int               `json:"v"`
	Project ID                `json:"project"`
	Side    Side              `json:"side"`
	Sign    []byte            `json:"sign"`
	EncHash devicekey.EncHash `json:"enc_hash"`
	Files   bool              `json:"files"`
	Time    time.Time         `json:"time"`
}

func (j Join) check() string {
	switch {
	case j.V != Version:
		return "v"
	case !j.Side.Valid():
		return "side"
	case !devicekey.ValidSignKey(j.Sign):
		return "sign"
	case !validTime(j.Time):
		return "time"
	}
	return ""
}

// Statement is signed by the member By of Side. An add makes the machine
// with the key Sign a member of the side, a remove ends the member Member of
// the side and keeps only the adds of Keep among those it signed, and a
// block refuses the member Member of the other side. Members says which
// statements count.
type Statement struct {
	V       int           `json:"v"`
	Project ID            `json:"project"`
	Side    Side          `json:"side"`
	Kind    string        `json:"kind"`
	By      MemberID      `json:"by"`
	Sign    []byte        `json:"sign,omitempty"` // add only
	Member  MemberID      `json:"member"`
	Keep    []StatementID `json:"keep,omitempty"` // remove only, ascending
	Time    time.Time     `json:"time"`
}

func (s Statement) check() string {
	add := s.Kind == KindAdd
	switch {
	case s.V != Version:
		return "v"
	case !s.Side.Valid():
		return "side"
	case !add && s.Kind != KindRemove && s.Kind != KindBlock:
		return "kind"
	case add && !devicekey.ValidSignKey(s.Sign) || !add && len(s.Sign) > 0:
		return "sign"
	case add && s.Member != MemberIDOf(s.Sign):
		return "member"
	case s.Kind != KindRemove && len(s.Keep) > 0 || len(s.Keep) > MaxAdded || !ascending(s.Keep):
		return "keep"
	case !validTime(s.Time):
		return "time"
	}
	return ""
}

// ascending also rules out duplicates.
func ascending(ids []StatementID) bool {
	for i := 1; i < len(ids); i++ {
		if compareIDs(ids[i-1], ids[i]) >= 0 {
			return false
		}
	}
	return true
}

// Announce names the member By's current encryption key and whether it
// takes files. Seq counts the member's announcements from 1.
type Announce struct {
	V        int               `json:"v"`
	Project  ID                `json:"project"`
	Side     Side              `json:"side"`
	By       MemberID          `json:"by"`
	Seq      uint64            `json:"seq"`
	EncHash  devicekey.EncHash `json:"enc_hash"`
	KeySince time.Time         `json:"key_since"`
	Files    bool              `json:"files"`
	Time     time.Time         `json:"time"`
}

func (a Announce) check() string {
	switch {
	case a.V != Version:
		return "v"
	case !a.Side.Valid():
		return "side"
	case a.Seq == 0:
		return "seq"
	case !validTime(a.Time):
		return "time"
	case !validTime(a.KeySince) || a.KeySince.After(a.Time):
		return "key_since"
	}
	return ""
}

// End is signed by any member of either side.
type End struct {
	V       int       `json:"v"`
	Project ID        `json:"project"`
	Side    Side      `json:"side"`
	By      MemberID  `json:"by"`
	Reason  string    `json:"reason"` // ReasonRevoked, ReasonMisbehaved, ReasonNotAccepted
	Time    time.Time `json:"time"`
}

func (e End) check() string {
	switch {
	case e.V != Version:
		return "v"
	case !e.Side.Valid():
		return "side"
	case e.Reason != ReasonRevoked && e.Reason != ReasonMisbehaved && e.Reason != ReasonNotAccepted:
		return "reason"
	case !validTime(e.Time):
		return "time"
	}
	return ""
}

// body is a record body or card type; check names the first field out of
// bounds.
type body interface {
	Offer | Redeem | Accept | Join | Statement | Announce | End | Card
	check() string
}

func validTime(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC && t.Nanosecond() == 0
}

// decode reads a body in canonical form and checks its bounds, the size
// before anything else.
func decode[T body](b []byte) (T, error) {
	var v, zero T
	limit := MaxBody
	if _, ok := any(v).(Statement); ok {
		limit = MaxStatement
	}
	if len(b) > limit {
		return zero, fmt.Errorf("%w: body is %d bytes", ErrMalformed, len(b))
	}
	if err := canonjson.Decode(b, &v); err != nil {
		return zero, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if field := v.check(); field != "" {
		return zero, fmt.Errorf("%w: %s", ErrMalformed, field)
	}
	return v, nil
}

// encode is the canonical form of v, checked as a receiver would.
func encode[T body](v T) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if _, err := decode[T](b); err != nil {
		return nil, err
	}
	return b, nil
}

func signBody[T body](s *devicekey.Signer, domain string, v T) (Record, error) {
	b, err := encode(v)
	if err != nil {
		return Record{}, err
	}
	return Record{Body: b, Sig: s.Sign(domain, b)}, nil
}

func verify[T body](r Record, domain string, key ed25519.PublicKey) (T, error) {
	v, err := decode[T](r.Body)
	if err != nil {
		return v, err
	}
	if !devicekey.Verify(key, domain, r.Body, r.Sig) {
		var zero T
		return zero, ErrBadSignature
	}
	return v, nil
}

// SignOffer sets o.V and o.Sign and signs o.
func SignOffer(s *devicekey.Signer, o Offer) (Record, error) {
	o.V, o.Sign = Version, s.PublicKey()
	return signBody(s, offerDomain, o)
}

// PeekOffer decodes and checks an offer without verifying its signature,
// for a relay that learns the signing key from the offer itself.
func PeekOffer(r Record) (Offer, error) { return decode[Offer](r.Body) }

// VerifyOffer also requires o.Sign to be sign.
func VerifyOffer(r Record, sign ed25519.PublicKey) (Offer, error) {
	o, err := verify[Offer](r, offerDomain, sign)
	if err != nil {
		return Offer{}, err
	}
	if !bytes.Equal(o.Sign, sign) {
		return Offer{}, ErrBadSignature
	}
	return o, nil
}

func SignAccept(s *devicekey.Signer, a Accept) (Record, error) {
	a.V = Version
	return signBody(s, acceptDomain, a)
}

func VerifyAccept(r Record, inviter ed25519.PublicKey) (Accept, error) {
	return verify[Accept](r, acceptDomain, inviter)
}

// SignJoin sets j.V and j.Sign and signs j with the new member's key.
func SignJoin(s *devicekey.Signer, j Join) (Record, error) {
	j.V, j.Sign = Version, s.PublicKey()
	return signBody(s, joinDomain, j)
}

// VerifyJoin checks a join under the key it names, which proves only that
// its sender holds that key. A member that adds it calls VerifyJoinDevice.
func VerifyJoin(r Record) (Join, error) {
	j, err := decode[Join](r.Body)
	if err != nil {
		return Join{}, err
	}
	return verify[Join](r, joinDomain, j.Sign)
}

// SignJoinDevice signs a join's body with the device key of the machine
// that joins.
func SignJoinDevice(device *devicekey.Signer, join Record) ([]byte, error) {
	if _, err := VerifyJoin(join); err != nil {
		return nil, err
	}
	return device.Sign(joinDeviceDomain, join.Body), nil
}

// VerifyJoinDevice checks a join under its own key and that sig is device's
// signature of it, so the relay cannot present one device's join as
// another's. device comes from the account's verified chain.
func VerifyJoinDevice(join Record, device ed25519.PublicKey, sig []byte) (Join, error) {
	j, err := VerifyJoin(join)
	if err != nil {
		return Join{}, err
	}
	if !devicekey.Verify(device, joinDeviceDomain, join.Body, sig) {
		return Join{}, ErrBadSignature
	}
	return j, nil
}

// SignStatement sets st.V and st.By, for an add also st.Member, sorts Keep
// and signs st.
func SignStatement(s *devicekey.Signer, st Statement) (Record, error) {
	st.V, st.By = Version, MemberIDOf(s.PublicKey())
	if st.Kind == KindAdd {
		st.Member = MemberIDOf(st.Sign)
	}
	st.Keep = slices.SortedFunc(slices.Values(st.Keep), compareIDs)
	return signBody(s, statementDomain, st)
}

// PeekStatement decodes and checks a statement without verifying its
// signature, to find out who signed it.
func PeekStatement(r Record) (Statement, error) { return decode[Statement](r.Body) }

// VerifyStatement also requires By to be sign's member ID. Whether the
// statement counts is for Members to say.
func VerifyStatement(r Record, sign ed25519.PublicKey) (Statement, error) {
	st, err := verify[Statement](r, statementDomain, sign)
	if err != nil {
		return Statement{}, err
	}
	if st.By != MemberIDOf(sign) {
		return Statement{}, ErrBadSignature
	}
	return st, nil
}

// SignAnnounce sets a.V and a.By and signs a.
func SignAnnounce(s *devicekey.Signer, a Announce) (Record, error) {
	a.V, a.By = Version, MemberIDOf(s.PublicKey())
	return signBody(s, announceDomain, a)
}

// VerifyAnnounce also requires By to be sign's member ID.
func VerifyAnnounce(r Record, sign ed25519.PublicKey) (Announce, error) {
	a, err := verify[Announce](r, announceDomain, sign)
	if err != nil {
		return Announce{}, err
	}
	if a.By != MemberIDOf(sign) {
		return Announce{}, ErrBadSignature
	}
	return a, nil
}

// SignEnd sets e.V and e.By and signs e.
func SignEnd(s *devicekey.Signer, e End) (Record, error) {
	e.V, e.By = Version, MemberIDOf(s.PublicKey())
	return signBody(s, endDomain, e)
}

// PeekEnd decodes and checks an end without verifying its signature: the
// relay records ends without verifying them.
func PeekEnd(r Record) (End, error) { return decode[End](r.Body) }

// VerifyEnd also requires By to be sign's member ID.
func VerifyEnd(r Record, sign ed25519.PublicKey) (End, error) {
	e, err := verify[End](r, endDomain, sign)
	if err != nil {
		return End{}, err
	}
	if e.By != MemberIDOf(sign) {
		return End{}, ErrBadSignature
	}
	return e, nil
}

// SealRedeem sets r.V and r.Sign, signs r and seals the record under secret.
// A redemption is sealed once per project and resent byte for byte, so no
// two plaintexts are ever sealed under one key.
func SealRedeem(secret Secret, s *devicekey.Signer, r Redeem) ([]byte, error) {
	r.V, r.Sign = Version, s.PublicKey()
	rec, err := signBody(s, redeemDomain, r)
	if err != nil {
		return nil, err
	}
	return sealRecord(secret, r.Project, rec)
}

func sealRecord(secret Secret, project ID, rec Record) ([]byte, error) {
	plain, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	gcm, err := sealCipher(secret, project)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+sealNonce, sealOverhead+len(plain))
	out[0] = sealVersion
	if _, err := rand.Read(out[1:]); err != nil {
		return nil, err
	}
	out = gcm.Seal(out, out[1:], plain, []byte(sealDomain))
	if len(out) > MaxSealedRedeem {
		return nil, fmt.Errorf("%w: sealed redemption is %d bytes", ErrMalformed, len(out))
	}
	return out, nil
}

func sealCipher(secret Secret, project ID) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, secret[:], project[:], sealDomain, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// OpenRedeem opens a sealed redemption of project and checks its signature
// under its own Sign.
func OpenRedeem(secret Secret, project ID, sealed []byte) (Redeem, error) {
	if len(sealed) > MaxSealedRedeem {
		return Redeem{}, fmt.Errorf("%w: sealed redemption is %d bytes", ErrMalformed, len(sealed))
	}
	if len(sealed) < sealOverhead || sealed[0] != sealVersion {
		return Redeem{}, ErrDecrypt
	}
	gcm, err := sealCipher(secret, project)
	if err != nil {
		return Redeem{}, err
	}
	plain, err := gcm.Open(nil, sealed[1:1+sealNonce], sealed[1+sealNonce:], []byte(sealDomain))
	if err != nil {
		return Redeem{}, ErrDecrypt
	}
	var rec Record
	if err := canonjson.DecodeStrict(plain, &rec); err != nil {
		return Redeem{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	r, err := decode[Redeem](rec.Body)
	if err != nil {
		return Redeem{}, err
	}
	if r.Project != project {
		return Redeem{}, ErrWrongProject
	}
	if !devicekey.Verify(r.Sign, redeemDomain, rec.Body, rec.Sig) {
		return Redeem{}, ErrBadSignature
	}
	return r, nil
}
