// Package xlink implements cross-account links (docs/protocol.md section
// 16): the signed link records, the invite string, the fingerprint, the
// sealed redemption and link envelopes.
//
// Which records a side accepts, pins or acts on, and when a link ends, are
// client rules (section 16.7); this package checks only what a single
// record or envelope can prove on its own.
package xlink

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"falar.dev/falar/internal/canonjson"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/internal/b32"
	"falar.dev/falar/protocol/internal/wire"
)

const (
	Version = 1
	// MaxBody bounds a record body.
	MaxBody = 1 << 10
	// MaxSealedRedeem bounds a sealed redemption.
	MaxSealedRedeem = 2 << 10
	// MaxInviteLife bounds an offer's ExpiresAt after its CreatedAt.
	MaxInviteLife = 7 * 24 * time.Hour

	offerDomain       = "falar-xlink-offer-v1"
	redeemDomain      = "falar-xlink-redeem-v1"
	acceptDomain      = "falar-xlink-accept-v1"
	announceDomain    = "falar-xlink-announce-v1"
	endDomain         = "falar-xlink-end-v1"
	fingerprintDomain = "falar-xlink-fingerprint-v1"
	sealDomain        = "falar-xlink-redeem-seal-v1"
	inviteHRP         = "falar-link"

	inviteVersion      = 0x01
	inviteBytes        = 1 + 16 + ed25519.PublicKeySize + 32
	inviteDataSymbols  = (inviteBytes*8 + 4) / 5
	inviteSymbols      = inviteDataSymbols + b32.ChecksumSymbols
	fingerprintSymbols = 20

	fingerprintHashPrefix = "h:"
	sealVersion           = 0x01
	sealNonce             = 12
	sealOverhead          = 1 + sealNonce + 16
)

// Roles of a link endpoint.
const (
	RoleInviter  Role = "inviter"
	RoleRedeemer Role = "redeemer"
)

// Signed end reasons. The relay's own reasons are in protocol/api.
const (
	ReasonRevoked     = "revoked"
	ReasonMisbehaved  = "misbehaved"
	ReasonNotAccepted = "not_accepted"
)

var (
	ErrMalformed         = errors.New("xlink: malformed")
	ErrBadSignature      = errors.New("xlink: bad signature")
	ErrDecrypt           = errors.New("xlink: decryption failed")
	ErrInviteFormat      = errors.New("xlink: malformed invite")
	ErrFingerprintFormat = errors.New("xlink: malformed fingerprint")
	ErrInviteChecksum    = errors.New("xlink: invite checksum mismatch")
	ErrTooLarge          = errors.New("xlink: too large")
	ErrWrongLink         = errors.New("xlink: wrong link")
	ErrStale             = errors.New("xlink: older than the freshness window")
	ErrFuture            = errors.New("xlink: sent too far in the future")
	ErrUnknownKey        = errors.New("xlink: sealed to an unknown key")
	ErrBadMessage        = errors.New("xlink: malformed message")
)

// ID names a link. Its text form is 32 lowercase hex characters.
type ID [16]byte

// NewID returns a random link ID.
func NewID() (ID, error) {
	var id ID
	_, err := rand.Read(id[:])
	return id, err
}

// ParseID accepts exactly the text String produces.
func ParseID(s string) (ID, error) {
	var id ID
	err := id.UnmarshalText([]byte(s))
	return id, err
}

func (id ID) String() string {
	b, _ := wire.MarshalHex(id[:])
	return string(b)
}

func (id ID) MarshalText() ([]byte, error) {
	return wire.MarshalHex(id[:])
}

func (id *ID) UnmarshalText(text []byte) error {
	return wire.UnmarshalHex(id[:], text, "xlink: invalid link ID")
}

// Secret is the invite's one-time secret.
type Secret [32]byte

// NewSecret returns a random secret.
func NewSecret() (Secret, error) {
	var s Secret
	_, err := rand.Read(s[:])
	return s, err
}

// Role is the side of a link an endpoint holds.
type Role string

func (r Role) known() bool { return r == RoleInviter || r == RoleRedeemer }

// Record is a signed link record: the canonical JSON of a body exactly as
// signed, and the signature over D(domain, body).
type Record struct {
	Body []byte `json:"body"`
	Sig  []byte `json:"sig"`
}

// Offer is signed by the inviter's link key, domain falar-xlink-offer-v1.
type Offer struct {
	V         int               `json:"v"`
	Link      ID                `json:"link"`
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

// Redeem is signed by the redeemer's link key, domain
// falar-xlink-redeem-v1, and then sealed under the invite's secret.
type Redeem struct {
	V         int               `json:"v"`
	Link      ID                `json:"link"`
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

// Accept is signed by the inviter's link key, domain falar-xlink-accept-v1.
type Accept struct {
	V        int       `json:"v"`
	Link     ID        `json:"link"`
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

// Announce is signed by either endpoint's link key, domain
// falar-xlink-announce-v1.
type Announce struct {
	V        int               `json:"v"`
	Link     ID                `json:"link"`
	Role     Role              `json:"role"`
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
	case !a.Role.known():
		return "role"
	case a.Seq == 0:
		return "seq"
	case !validTime(a.Time):
		return "time"
	case !validTime(a.KeySince) || a.KeySince.After(a.Time):
		return "key_since"
	}
	return ""
}

// End is signed by either endpoint's link key, domain falar-xlink-end-v1.
type End struct {
	V      int       `json:"v"`
	Link   ID        `json:"link"`
	Role   Role      `json:"role"`
	Reason string    `json:"reason"` // ReasonRevoked, ReasonMisbehaved, ReasonNotAccepted
	Time   time.Time `json:"time"`
}

func (e End) check() string {
	switch {
	case e.V != Version:
		return "v"
	case !e.Role.known():
		return "role"
	case e.Reason != ReasonRevoked && e.Reason != ReasonMisbehaved && e.Reason != ReasonNotAccepted:
		return "reason"
	case !validTime(e.Time):
		return "time"
	}
	return ""
}

// body is a record body type; check names the first field out of bounds.
type body interface {
	Offer | Redeem | Accept | Announce | End
	check() string
}

func validTime(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC && t.Nanosecond() == 0
}

// decode reads a body of at most MaxBody bytes in canonical form and checks
// its bounds.
func decode[T body](b []byte) (T, error) {
	var v T
	if len(b) > MaxBody {
		return v, fmt.Errorf("%w: body is %d bytes", ErrMalformed, len(b))
	}
	if err := canonjson.Decode(b, &v); err != nil {
		return v, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if field := v.check(); field != "" {
		return v, fmt.Errorf("%w: %s", ErrMalformed, field)
	}
	return v, nil
}

// signBody signs v after checking that it decodes as a receiver would.
func signBody[T body](s *devicekey.Signer, domain string, v T) (Record, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return Record{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if _, err := decode[T](b); err != nil {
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
func PeekOffer(r Record) (Offer, error) {
	return decode[Offer](r.Body)
}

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

func SignAnnounce(s *devicekey.Signer, a Announce) (Record, error) {
	a.V = Version
	return signBody(s, announceDomain, a)
}

func VerifyAnnounce(r Record, sign ed25519.PublicKey) (Announce, error) {
	return verify[Announce](r, announceDomain, sign)
}

func SignEnd(s *devicekey.Signer, e End) (Record, error) {
	e.V = Version
	return signBody(s, endDomain, e)
}

func VerifyEnd(r Record, sign ed25519.PublicKey) (End, error) {
	return verify[End](r, endDomain, sign)
}

// PeekEnd decodes and checks an end without verifying its signature: the
// relay records ends without verifying them.
func PeekEnd(r Record) (End, error) {
	return decode[End](r.Body)
}

// SealRedeem sets r.V and r.Sign, signs r and seals the record under secret.
// A redemption is sealed once per link and resent byte for byte, so no two
// plaintexts are ever sealed under one key.
func SealRedeem(secret Secret, s *devicekey.Signer, r Redeem) ([]byte, error) {
	r.V, r.Sign = Version, s.PublicKey()
	rec, err := signBody(s, redeemDomain, r)
	if err != nil {
		return nil, err
	}
	return sealRecord(secret, r.Link, rec)
}

func sealRecord(secret Secret, link ID, rec Record) ([]byte, error) {
	plain, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	gcm, err := sealCipher(secret, link)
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

func sealCipher(secret Secret, link ID) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, secret[:], link[:], sealDomain, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// OpenRedeem opens a sealed redemption of link and checks its signature
// under its own Sign.
func OpenRedeem(secret Secret, link ID, sealed []byte) (Redeem, error) {
	if len(sealed) > MaxSealedRedeem {
		return Redeem{}, fmt.Errorf("%w: sealed redemption is %d bytes", ErrMalformed, len(sealed))
	}
	if len(sealed) < sealOverhead || sealed[0] != sealVersion {
		return Redeem{}, ErrDecrypt
	}
	gcm, err := sealCipher(secret, link)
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
	if r.Link != link {
		return Redeem{}, ErrWrongLink
	}
	if !devicekey.Verify(r.Sign, redeemDomain, rec.Body, rec.Sig) {
		return Redeem{}, ErrBadSignature
	}
	return r, nil
}

// Invite is what the invite string carries.
type Invite struct {
	Link   ID
	Sign   ed25519.PublicKey // 32 bytes
	Secret Secret
}

// String encodes 0x01 || link || sign || secret as 130 symbols and a
// bech32m checksum over "falar-link", in Crockford base32 groups of 5.
func (i Invite) String() string {
	b := make([]byte, 0, inviteBytes)
	b = append(b, inviteVersion)
	b = append(b, i.Link[:]...)
	b = append(b, i.Sign...)
	b = append(b, i.Secret[:]...)
	data := b32.Symbols(b)
	sum := b32.Checksum(inviteHRP, data)
	return b32.Format(append(data, sum[:]...))
}

// ParseInvite reads an invite as a person may type it, like a recovery
// string. A wrong symbol count, a symbol outside the alphabet, nonzero pad
// bits, an unknown version or a signing key that fails the key check is
// ErrInviteFormat; a checksum mismatch is ErrInviteChecksum.
func ParseInvite(s string) (Invite, error) {
	syms, err := b32.Parse(s, inviteSymbols)
	if err != nil {
		return Invite{}, ErrInviteFormat
	}
	if !b32.Verify(inviteHRP, syms) {
		return Invite{}, ErrInviteChecksum
	}
	b, ok := b32.Bytes(syms[:inviteDataSymbols], inviteBytes)
	if !ok || b[0] != inviteVersion {
		return Invite{}, ErrInviteFormat
	}
	i := Invite{Link: ID(b[1:17]), Sign: ed25519.PublicKey(bytes.Clone(b[17:49])), Secret: Secret(b[49:])}
	if !devicekey.ValidSignKey(i.Sign) {
		return Invite{}, ErrInviteFormat
	}
	return i, nil
}

// Fingerprint is the first 100 bits of SHA-256(D(domain, link || inviter ||
// redeemer || secret)) as 20 Crockford symbols in groups of 5. Both keys
// are 32 bytes.
func Fingerprint(link ID, inviter, redeemer ed25519.PublicKey, secret Secret) string {
	h := sha256.Sum256(wire.Domain(fingerprintDomain, link[:], inviter, redeemer, secret[:]))
	return b32.Format(b32.Symbols(h[:13])[:fingerprintSymbols])
}

// ParseFingerprint reads a fingerprint as a person may type it, like a
// recovery string, and returns it in Fingerprint's format.
func ParseFingerprint(s string) (string, error) {
	syms, err := b32.Parse(s, fingerprintSymbols)
	if err != nil {
		return "", ErrFingerprintFormat
	}
	return b32.Format(syms), nil
}

// FingerprintHash is "h:" and the SHA-256 of fp's canonical form in
// lowercase hex. Its 100 random bits need no salt.
func FingerprintHash(fp string) string {
	if c, err := ParseFingerprint(fp); err == nil {
		fp = c
	}
	h := sha256.Sum256([]byte(fp))
	return fingerprintHashPrefix + hex.EncodeToString(h[:])
}

// IsFingerprintHash reports whether s is a FingerprintHash, which no
// fingerprint looks like.
func IsFingerprintHash(s string) bool { return strings.HasPrefix(s, fingerprintHashPrefix) }
