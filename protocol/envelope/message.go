package envelope

import (
	"crypto/sha256"
	"fmt"
	"time"
	"unicode/utf8"

	"falar.dev/falar/internal/canonjson"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/internal/wire"
)

// ControlSession is the from_session and to_session of a control envelope:
// a message between daemons that never reaches an agent. Session IDs are
// hex, so it never names a session.
const ControlSession = "device"

// MaxAcks bounds the acknowledgements in one message.
const MaxAcks = 256

// AckKind is what an acknowledgement confirms.
type AckKind string

const (
	AckDelivered AckKind = "delivered" // the recipient's daemon stored the envelope
	AckRead      AckKind = "read"      // an agent saw the full text
)

// SigHash binds an acknowledgement to one envelope's content: the first 16
// bytes of SHA-256 over its sig. Ed25519 signatures are deterministic, so any
// other header or ciphertext under the same ID gives another SigHash. Its
// text form is lowercase hex.
type SigHash [16]byte

func SigHashOf(e Envelope) SigHash {
	sum := sha256.Sum256(e.Sig)
	return SigHash(sum[:16])
}

func (h SigHash) MarshalText() ([]byte, error) {
	return wire.MarshalHex(h[:])
}

func (h *SigHash) UnmarshalText(text []byte) error {
	return wire.UnmarshalHex(h[:], text, "envelope: invalid sig hash text")
}

// Ack acknowledges one envelope that FromDevice sent to the acking device.
type Ack struct {
	FromDevice devicekey.ID `json:"from_device"`
	ID         string       `json:"id"`
	SentAt     time.Time    `json:"sent_at"` // the acknowledged header's sent_at
	Kind       AckKind      `json:"kind"`
	SigHash    SigHash      `json:"sig_hash"`
}

// Message is the encrypted payload. It takes one of three forms: text or
// files for an agent, an announcement of the sender's chain position (no
// fields), or acknowledgements only. CheckForm ties the form to the header.
type Message struct {
	Text  string          `json:"text,omitempty"`
	Files []filecrypt.Ref `json:"files,omitempty"`
	Acks  []Ack           `json:"acks,omitempty"`
}

// IsAnnouncement reports whether m is the empty message.
func (m Message) IsAnnouncement() bool {
	return m.Text == "" && len(m.Files) == 0 && len(m.Acks) == 0
}

// IsAck reports whether m carries acknowledgements and nothing else.
func (m Message) IsAck() bool {
	return len(m.Acks) > 0 && m.Text == "" && len(m.Files) == 0
}

func (m Message) isContent() bool {
	return (m.Text != "" || len(m.Files) > 0) && len(m.Acks) == 0
}

// IsControl reports whether h addresses a control envelope.
func IsControl(h Header) bool {
	return h.FromSession == ControlSession && h.ToSession == ControlSession
}

// ErrBadForm is the ErrBadMessage of CheckForm: the message does not have
// the form its sessions call for. A receiver can tell it from a message that
// does not decode, since both follow a valid signature.
var ErrBadForm = fmt.Errorf("%w: form does not match the sessions", ErrBadMessage)

// CheckForm checks that h and m agree: both sessions are ControlSession or
// neither is, a control envelope carries an announcement or acknowledgements,
// and a session envelope carries text or files. Its errors wrap ErrBadForm.
func CheckForm(h Header, m Message) error {
	switch control := IsControl(h); {
	case !control && (h.FromSession == ControlSession || h.ToSession == ControlSession):
		return fmt.Errorf("%w: only one session is %q", ErrBadForm, ControlSession)
	case control && !m.IsAnnouncement() && !m.IsAck():
		return fmt.Errorf("%w: a control envelope with text or files", ErrBadForm)
	case !control && !m.isContent():
		return fmt.Errorf("%w: a session envelope without text or files", ErrBadForm)
	}
	return nil
}

func (m Message) validate() error {
	if len(m.Text) > MaxText {
		return fmt.Errorf("%w: text is %d bytes", ErrTooLarge, len(m.Text))
	}
	if len(m.Files) > MaxFiles {
		return fmt.Errorf("%w: %d files", ErrTooLarge, len(m.Files))
	}
	if len(m.Acks) > MaxAcks {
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
	if len(m.Acks) > 0 && (m.Text != "" || len(m.Files) > 0) {
		return fmt.Errorf("%w: acks with text or files", ErrBadMessage)
	}
	type ackKey struct {
		from devicekey.ID
		id   string
		kind AckKind
	}
	seen := make(map[ackKey]bool, len(m.Acks))
	for i, a := range m.Acks {
		k := ackKey{a.FromDevice, a.ID, a.Kind}
		var field string
		switch {
		case a.FromDevice == devicekey.ID{}:
			field = "from_device"
		case !validID(a.ID):
			field = "id"
		case a.SentAt.Location() != time.UTC || a.SentAt.Nanosecond() != 0:
			field = "sent_at"
		case a.Kind != AckDelivered && a.Kind != AckRead:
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

// decodeMessage decodes strictly but does not demand the canonical form:
// the bytes are already covered by the sender's signature over the sealed
// payload, and free text may hold characters whose escaping an encoder
// could change.
func decodeMessage(b []byte) (Message, error) {
	if len(b) > MaxEnvelope {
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
