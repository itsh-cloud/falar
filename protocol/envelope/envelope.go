// Package envelope seals messages between devices: the header is signed by
// the sender's device key and bound into the HPKE encryption of the message
// to the recipient's current encryption key.
//
// Replay suppression, counter gaps and acting on a header's chain position
// are the receiving daemon's job; this package checks only what a single
// envelope can prove on its own.
package envelope

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"

	"falar.dev/falar/protocol/devicekey"
)

const (
	Version     = 1
	MaxHeader   = 4 << 10
	MaxEnvelope = 448 << 10
	MaxText     = 64 << 10
	MaxFiles    = 5
	Freshness   = 7*24*time.Hour + time.Hour
	MaxSkew     = 5 * time.Minute

	infoDomain = "falar-envelope-v1"
	sigDomain  = "falar-envelope-sig-v1"
	idBytes    = 16
)

var (
	ErrTooLarge      = errors.New("envelope: too large")
	ErrMalformed     = errors.New("envelope: malformed header")
	ErrWrongAccount  = errors.New("envelope: wrong account")
	ErrNotForMe      = errors.New("envelope: addressed to another device")
	ErrStale         = errors.New("envelope: outside the freshness window")
	ErrUnknownSender = errors.New("envelope: sender is not an active device")
	ErrBadSignature  = errors.New("envelope: bad signature")
	ErrUnknownKey    = errors.New("envelope: sealed to an unknown key")
	ErrDecrypt       = errors.New("envelope: decryption failed")
	ErrBadMessage    = errors.New("envelope: malformed message")
)

// Hash is a chain head hash. Its text form is lowercase hex.
type Hash [32]byte

// Header is signed by the sender and visible to the relay.
type Header struct {
	V           int             `json:"v"`
	ID          string          `json:"id"` // 32 lowercase hex chars
	Account     string          `json:"account"`
	FromSession string          `json:"from_session"`
	ToSession   string          `json:"to_session"`
	FromDevice  devicekey.ID    `json:"from_device"`
	ToDevice    devicekey.ID    `json:"to_device"`
	ToKey       devicekey.KeyID `json:"to_key"`
	Counter     uint64          `json:"counter"`   // per (FromDevice, ToDevice), starts at 1
	ChainSeq    uint64          `json:"chain_seq"` // sender's relay-accepted chain head when sealing
	ChainHead   Hash            `json:"chain_head"`
	SentAt      time.Time       `json:"sent_at"` // UTC, second precision
}

// Envelope is what travels through the relay. Header holds the exact header
// bytes that were signed and bound into the encryption.
type Envelope struct {
	Header []byte `json:"header"`
	Sealed []byte `json:"sealed"`
	Sig    []byte `json:"sig"`
}

// NewID returns a random message ID.
func NewID() (string, error) {
	var b [idBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// Seal fills in the header's version, devices and recipient key, encrypts m
// to toKey and signs the result. It fails rather than produce an envelope
// Open would refuse.
func Seal(from *devicekey.Signer, toDevice devicekey.ID, toKey devicekey.EncPublic, h Header, m Message) (Envelope, error) {
	if err := m.validate(); err != nil {
		return Envelope{}, err
	}
	pub, err := toKey.HPKE()
	if err != nil {
		return Envelope{}, fmt.Errorf("envelope: recipient key: %w", err)
	}
	// json.Marshal would replace invalid UTF-8 with U+FFFD, which decodes
	// canonically, so the header would silently differ from the caller's.
	for _, s := range []string{h.ID, h.Account, h.FromSession, h.ToSession} {
		if !utf8.ValidString(s) {
			return Envelope{}, fmt.Errorf("%w: header field is not valid UTF-8", ErrMalformed)
		}
	}
	h.V = Version
	h.FromDevice = from.ID()
	h.ToDevice = toDevice
	h.ToKey = toKey.KeyID()
	header, err := json.Marshal(h)
	if err != nil {
		return Envelope{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if len(header) > MaxHeader {
		return Envelope{}, fmt.Errorf("%w: header is %d bytes", ErrTooLarge, len(header))
	}
	// Decoding our own output catches anything that does not re-encode to
	// the same bytes, such as invalid UTF-8 or a non-UTC time.
	if _, err := decodeHeader(header); err != nil {
		return Envelope{}, err
	}
	plain, err := json.Marshal(m)
	if err != nil {
		return Envelope{}, fmt.Errorf("%w: %w", ErrBadMessage, err)
	}
	if _, err := decodeMessage(plain); err != nil {
		return Envelope{}, err
	}
	sealed, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info(header), plain)
	if err != nil {
		return Envelope{}, fmt.Errorf("envelope: seal: %w", err)
	}
	e := Envelope{Header: header, Sealed: sealed, Sig: from.Sign(sigDomain, sigInput(header, sealed))}
	if size(e) > MaxEnvelope {
		return Envelope{}, fmt.Errorf("%w: envelope is %d bytes", ErrTooLarge, size(e))
	}
	return e, nil
}

// Open checks e in the order a receiving device needs and returns the
// decrypted message. sender returns the signing key of a device that may
// currently send messages; keys returns one of self's encryption keys.
func Open(e Envelope, now time.Time, self devicekey.ID, account string,
	sender func(devicekey.ID) (ed25519.PublicKey, bool),
	keys func(devicekey.KeyID) (*devicekey.EncKey, bool)) (Header, Message, error) {
	h, err := checkedHeader(e)
	if err != nil {
		return Header{}, Message{}, err
	}
	if h.Account != account {
		return Header{}, Message{}, ErrWrongAccount
	}
	if h.ToDevice != self {
		return Header{}, Message{}, ErrNotForMe
	}
	if h.SentAt.Before(now.Add(-Freshness)) || h.SentAt.After(now.Add(MaxSkew)) {
		return Header{}, Message{}, fmt.Errorf("%w: sent %v", ErrStale, h.SentAt)
	}
	pub, ok := sender(h.FromDevice)
	if !ok {
		return Header{}, Message{}, fmt.Errorf("%w: %v", ErrUnknownSender, h.FromDevice)
	}
	if !devicekey.Verify(pub, sigDomain, sigInput(e.Header, e.Sealed), e.Sig) {
		return Header{}, Message{}, ErrBadSignature
	}
	key, ok := keys(h.ToKey)
	if !ok || key.Public().KeyID() != h.ToKey {
		return Header{}, Message{}, fmt.Errorf("%w: %x", ErrUnknownKey, h.ToKey[:])
	}
	plain, err := hpke.Open(key.HPKE(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info(e.Header), e.Sealed)
	if err != nil {
		return Header{}, Message{}, ErrDecrypt
	}
	m, err := decodeMessage(plain)
	if err != nil {
		return Header{}, Message{}, err
	}
	return h, m, nil
}

// VerifySender checks the size, the header and the signature without
// decrypting, for a relay that knows the sender's key but not the recipient's.
func VerifySender(e Envelope, sender ed25519.PublicKey) (Header, error) {
	h, err := checkedHeader(e)
	if err != nil {
		return Header{}, err
	}
	if !devicekey.Verify(sender, sigDomain, sigInput(e.Header, e.Sealed), e.Sig) {
		return Header{}, ErrBadSignature
	}
	return h, nil
}

// PeekHeader decodes the header without authenticating it, so a caller can
// find the sender's key before calling Open or VerifySender.
func PeekHeader(e Envelope) (Header, error) {
	return decodeHeader(e.Header)
}

func checkedHeader(e Envelope) (Header, error) {
	if size(e) > MaxEnvelope {
		return Header{}, ErrTooLarge
	}
	return decodeHeader(e.Header)
}

func size(e Envelope) int {
	return len(e.Header) + len(e.Sealed) + len(e.Sig)
}

func info(header []byte) []byte {
	b := make([]byte, 0, len(infoDomain)+1+len(header))
	b = append(b, infoDomain...)
	b = append(b, 0)
	return append(b, header...)
}

// sigInput is u32(len(header)) || header || sealed; Sign adds the domain.
func sigInput(header, sealed []byte) []byte {
	b := make([]byte, 0, 4+len(header)+len(sealed))
	b = binary.BigEndian.AppendUint32(b, uint32(len(header)))
	b = append(b, header...)
	return append(b, sealed...)
}

func decodeHeader(b []byte) (Header, error) {
	if len(b) > MaxHeader {
		return Header{}, fmt.Errorf("%w: header is %d bytes", ErrMalformed, len(b))
	}
	var h Header
	if err := decodeCanonical(b, &h); err != nil {
		return Header{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	switch {
	case h.V != Version:
		return Header{}, fmt.Errorf("%w: version %d", ErrMalformed, h.V)
	case !validID(h.ID):
		return Header{}, fmt.Errorf("%w: message ID", ErrMalformed)
	case h.Counter == 0:
		return Header{}, fmt.Errorf("%w: counter 0", ErrMalformed)
	case h.SentAt.Location() != time.UTC || h.SentAt.Nanosecond() != 0:
		return Header{}, fmt.Errorf("%w: sent_at must be UTC with second precision", ErrMalformed)
	}
	return h, nil
}

func validID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == idBytes && hex.EncodeToString(b) == id
}

// decodeCanonical decodes b into v and accepts it only if json.Marshal(v)
// reproduces b exactly. That rejects duplicate and unknown keys, key case
// variants, missing fields, whitespace, escapes and lenient base64.
func decodeCanonical(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	re, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if !bytes.Equal(re, b) {
		return errors.New("not in canonical form")
	}
	return nil
}

func (h Hash) MarshalText() ([]byte, error) {
	return []byte(hex.EncodeToString(h[:])), nil
}

func (h *Hash) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	if err != nil || len(b) != len(h) || hex.EncodeToString(b) != string(text) {
		return errors.New("envelope: invalid hash text")
	}
	copy(h[:], b)
	return nil
}
