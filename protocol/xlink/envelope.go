package xlink

import (
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
	"unicode/utf8"

	"falar.dev/falar/internal/canonjson"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/internal/wire"
)

const (
	KindText    = "text"
	KindControl = "control"
	// MaxControl bounds a control envelope's header, sealed and sig bytes;
	// it holds envelope.MaxAcks link acknowledgements (about 36 KiB).
	MaxControl = 40 << 10

	envInfoDomain = "falar-xlink-envelope-v1"
	envSigDomain  = "falar-xlink-envelope-sig-v1"
	msgIDBytes    = 16
)

// ErrBadForm is the ErrBadMessage of a message whose form does not match
// the header's kind.
var ErrBadForm = fmt.Errorf("%w: form does not match the kind", ErrBadMessage)

// Header is signed by the sender's link key and visible to the relay.
type Header struct {
	V       int             `json:"v"`
	ID      string          `json:"id"` // 32 lowercase hex chars
	Link    ID              `json:"link"`
	Kind    string          `json:"kind"`
	ToKey   devicekey.KeyID `json:"to_key"`
	Counter uint64          `json:"counter"` // per (link, sender, kind), starts at 1
	SentAt  time.Time       `json:"sent_at"` // UTC, second precision
}

// Ack acknowledges one envelope the peer sent on the link.
type Ack struct {
	ID      string           `json:"id"`
	SentAt  time.Time        `json:"sent_at"` // the acknowledged header's sent_at
	Kind    envelope.AckKind `json:"kind"`
	SigHash envelope.SigHash `json:"sig_hash"`
}

// Message is the encrypted payload: text or files in a text envelope,
// acknowledgements only in a control envelope.
type Message struct {
	Text  string          `json:"text,omitempty"`
	Files []filecrypt.Ref `json:"files,omitempty"`
	Acks  []Ack           `json:"acks,omitempty"`
}

// Envelope is what travels through the relay. Header holds the exact header
// bytes that were signed and bound into the encryption.
type Envelope struct {
	Header []byte `json:"header"`
	Sealed []byte `json:"sealed"`
	Sig    []byte `json:"sig"`
}

// Seal sets h.V and h.ToKey, encrypts m to the peer's key and signs the
// result with the sender's link key. It fails rather than produce an
// envelope Open would refuse.
func Seal(from *devicekey.Signer, to devicekey.EncPublic, h Header, m Message) (Envelope, error) {
	if err := m.validate(); err != nil {
		return Envelope{}, err
	}
	pub, err := to.HPKE()
	if err != nil {
		return Envelope{}, fmt.Errorf("xlink: recipient key: %w", err)
	}
	h.V = Version
	h.ToKey = to.KeyID()
	header, err := json.Marshal(h)
	if err != nil {
		return Envelope{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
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
	if err := checkForm(h, m); err != nil {
		return Envelope{}, err
	}
	sealed, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), wire.Domain(envInfoDomain, header), plain)
	if err != nil {
		return Envelope{}, fmt.Errorf("xlink: seal: %w", err)
	}
	e := Envelope{Header: header, Sealed: sealed, Sig: from.Sign(envSigDomain, sigInput(header, sealed))}
	if err := checkSize(e, h.Kind); err != nil {
		return Envelope{}, err
	}
	return e, nil
}

// Open checks e in the order section 16.5 gives and returns the decrypted
// message. peer is the peer's link signing key; keys returns one of this
// side's link encryption keys. The signature is checked before the
// freshness, so ErrStale, ErrFuture and every later error concern an
// envelope the peer signed.
func Open(e Envelope, now time.Time, link ID, peer ed25519.PublicKey,
	keys func(devicekey.KeyID) (*devicekey.EncKey, bool)) (Header, Message, error) {
	h, err := checkedHeader(e)
	if err != nil {
		return Header{}, Message{}, err
	}
	if h.Link != link {
		return Header{}, Message{}, ErrWrongLink
	}
	if !devicekey.Verify(peer, envSigDomain, sigInput(e.Header, e.Sealed), e.Sig) {
		return Header{}, Message{}, ErrBadSignature
	}
	if h.SentAt.Before(now.Add(-envelope.Freshness)) {
		return Header{}, Message{}, fmt.Errorf("%w: sent %v", ErrStale, h.SentAt)
	}
	if h.SentAt.After(now.Add(envelope.MaxSkew)) {
		return Header{}, Message{}, fmt.Errorf("%w: sent %v", ErrFuture, h.SentAt)
	}
	key, ok := keys(h.ToKey)
	if !ok || key == nil || key.Public().KeyID() != h.ToKey {
		return Header{}, Message{}, fmt.Errorf("%w: %x", ErrUnknownKey, h.ToKey[:])
	}
	plain, err := hpke.Open(key.HPKE(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), wire.Domain(envInfoDomain, e.Header), e.Sealed)
	if err != nil {
		return Header{}, Message{}, ErrDecrypt
	}
	m, err := decodeMessage(plain)
	if err != nil {
		return Header{}, Message{}, err
	}
	if err := checkForm(h, m); err != nil {
		return Header{}, Message{}, err
	}
	return h, m, nil
}

// VerifySender checks the size, the header and the signature without
// decrypting, for a relay that holds the sender's link key.
func VerifySender(e Envelope, sign ed25519.PublicKey) (Header, error) {
	h, err := checkedHeader(e)
	if err != nil {
		return Header{}, err
	}
	if !devicekey.Verify(sign, envSigDomain, sigInput(e.Header, e.Sealed), e.Sig) {
		return Header{}, ErrBadSignature
	}
	return h, nil
}

// PeekHeader decodes and checks the header without authenticating it.
func PeekHeader(e Envelope) (Header, error) {
	return decodeHeader(e.Header)
}

// SigHashOf is the sig_hash an acknowledgement of e carries.
func SigHashOf(e Envelope) envelope.SigHash {
	return envelope.SigHashOf(envelope.Envelope(e))
}

func checkedHeader(e Envelope) (Header, error) {
	if size(e) > envelope.MaxEnvelope {
		return Header{}, ErrTooLarge
	}
	h, err := decodeHeader(e.Header)
	if err != nil {
		return Header{}, err
	}
	if err := checkSize(e, h.Kind); err != nil {
		return Header{}, err
	}
	return h, nil
}

func checkSize(e Envelope, kind string) error {
	n := size(e)
	if n > envelope.MaxEnvelope || kind == KindControl && n > MaxControl {
		return fmt.Errorf("%w: %s envelope is %d bytes", ErrTooLarge, kind, n)
	}
	return nil
}

func size(e Envelope) int {
	return len(e.Header) + len(e.Sealed) + len(e.Sig)
}

// sigInput is u32(len(header)) || header || sealed; Sign adds the domain.
func sigInput(header, sealed []byte) []byte {
	return append(wire.LengthPrefixed(header), sealed...)
}

func decodeHeader(b []byte) (Header, error) {
	if len(b) > envelope.MaxHeader {
		return Header{}, fmt.Errorf("%w: header is %d bytes", ErrMalformed, len(b))
	}
	var h Header
	if err := canonjson.Decode(b, &h); err != nil {
		return Header{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	var field string
	switch {
	case h.V != Version:
		field = "v"
	case !validMsgID(h.ID):
		field = "id"
	case h.Kind != KindText && h.Kind != KindControl:
		field = "kind"
	case h.Counter == 0:
		field = "counter"
	case h.SentAt.Location() != time.UTC || h.SentAt.Nanosecond() != 0:
		field = "sent_at"
	default:
		return h, nil
	}
	return Header{}, fmt.Errorf("%w: header %s", ErrMalformed, field)
}

// checkForm ties the message to the kind: text or files in a text
// envelope, acknowledgements only in a control envelope.
func checkForm(h Header, m Message) error {
	content := m.Text != "" || len(m.Files) > 0
	switch {
	case h.Kind == KindText && (!content || len(m.Acks) > 0):
		return fmt.Errorf("%w: a text envelope without text or files", ErrBadForm)
	case h.Kind == KindControl && (content || len(m.Acks) == 0):
		return fmt.Errorf("%w: a control envelope without only acknowledgements", ErrBadForm)
	}
	return nil
}

func (m Message) validate() error {
	if len(m.Text) > envelope.MaxText {
		return fmt.Errorf("%w: text is %d bytes", ErrTooLarge, len(m.Text))
	}
	if len(m.Files) > envelope.MaxFiles {
		return fmt.Errorf("%w: %d files", ErrTooLarge, len(m.Files))
	}
	if len(m.Acks) > envelope.MaxAcks {
		return fmt.Errorf("%w: %d acks", ErrTooLarge, len(m.Acks))
	}
	if !utf8.ValidString(m.Text) {
		return fmt.Errorf("%w: text is not valid UTF-8", ErrBadMessage)
	}
	for _, f := range m.Files {
		if err := f.Validate(); err != nil {
			return fmt.Errorf("%w: %w", ErrBadMessage, err)
		}
	}
	type ackKey struct {
		id   string
		kind envelope.AckKind
	}
	seen := make(map[ackKey]bool, len(m.Acks))
	for i, a := range m.Acks {
		k := ackKey{a.ID, a.Kind}
		var field string
		switch {
		case !validMsgID(a.ID):
			field = "id"
		case a.SentAt.Location() != time.UTC || a.SentAt.Nanosecond() != 0:
			field = "sent_at"
		case a.Kind != envelope.AckDelivered && a.Kind != envelope.AckRead:
			field = "kind"
		case seen[k]:
			field = "duplicate"
		}
		if field != "" {
			return fmt.Errorf("%w: ack %d: %s", ErrBadMessage, i, field)
		}
		seen[k] = true
	}
	return nil
}

// decodeMessage decodes strictly but does not demand the canonical form, as
// for device messages: the sender's signature covers the sealed bytes.
func decodeMessage(b []byte) (Message, error) {
	if len(b) > envelope.MaxEnvelope {
		return Message{}, fmt.Errorf("%w: %d bytes", ErrBadMessage, len(b))
	}
	var m Message
	if err := canonjson.DecodeStrict(b, &m); err != nil {
		return Message{}, fmt.Errorf("%w: %w", ErrBadMessage, err)
	}
	if err := m.validate(); err != nil {
		return Message{}, fmt.Errorf("%w: %w", ErrBadMessage, err)
	}
	return m, nil
}

// validMsgID is the message ID form of device envelopes, so a link
// message's ID can be quoted in hook context like theirs.
func validMsgID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == msgIDBytes && hex.EncodeToString(b) == id
}
