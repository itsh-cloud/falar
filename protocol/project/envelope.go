package project

import (
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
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
	"falar.dev/falar/protocol/names"
	"falar.dev/falar/protocol/xlink"
)

// Kinds of an envelope.
const (
	KindText     = "text"
	KindControl  = "control"
	KindSessions = "sessions"
)

// Ways to address a message.
const (
	HowSession = "session"
	HowFree    = "free"
	HowAll     = "all"
)

// Status values of a session, those of the account's session registry.
const (
	StatusActive  = "active"
	StatusIdle    = "idle"
	StatusOffline = "offline"
)

const (
	// MaxControl bounds the header, sealed and sig bytes of a control or
	// sessions envelope; it holds envelope.MaxAcks acknowledgements.
	MaxControl = 64 << 10
	// MaxSessions bounds a session list and the sessions one copy of a
	// message to all names.
	MaxSessions = 64
	// MaxOthers bounds Message.Others: what all members of a side can list.
	MaxOthers = MaxMembers * MaxSessions
	// MaxNotices bounds the statements in one message.
	MaxNotices = 32

	envInfoDomain = "falar-project-envelope-v1"
	envSigDomain  = "falar-project-envelope-sig-v1"
	hexIDBytes    = 16
)

// ErrBadForm is the ErrBadMessage of a message whose form does not match
// the header's kind.
var ErrBadForm = fmt.Errorf("%w: form does not match the kind", ErrBadMessage)

// Header is signed by the sender's project key and visible to the relay.
type Header struct {
	V       int             `json:"v"`
	ID      string          `json:"id"` // 32 lowercase hex chars
	Project ID              `json:"project"`
	Kind    string          `json:"kind"`
	From    MemberID        `json:"from"`
	To      MemberID        `json:"to"`
	ToKey   devicekey.KeyID `json:"to_key"`
	Counter uint64          `json:"counter"` // per (project, from, to, kind), starts at 1
	SentAt  time.Time       `json:"sent_at"` // UTC, second precision
}

// Session names a session. ID is 32 lowercase hex chars made for this
// project, so it matches no ID the session has elsewhere.
type Session struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Address says whom a text is for: the one session it names, by ID and
// name, one session the sender's machine picked as free, or every session
// of the receiving machine that was listed.
type Address struct {
	How      string   `json:"how"`
	Sessions []string `json:"sessions"`
	Name     string   `json:"name,omitempty"` // HowSession only
}

// Ack acknowledges one envelope the receiver sent, for one session. A
// delivered one may name none.
type Ack struct {
	xlink.Ack
	Session string `json:"session,omitempty"`
}

// SessionInfo is a session as the other side sees it. CanWake says whether a
// message could wake it now or, while it is active, if its turn ended now.
type SessionInfo struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Status  string    `json:"status"`
	Since   time.Time `json:"since"`
	CanWake bool      `json:"can_wake"`
}

// Message is the encrypted payload. Its form follows from the header's kind:
// text or files with From and To, acknowledgements or notices, or a list of
// sessions, which may be empty.
type Message struct {
	From     Session         `json:"from,omitzero"`
	To       Address         `json:"to,omitzero"`
	Others   int             `json:"others,omitempty"` // HowAll only: sessions that got the message beside the one that reads it
	Text     string          `json:"text,omitempty"`
	Files    []filecrypt.Ref `json:"files,omitempty"`
	Acks     []Ack           `json:"acks,omitempty"`
	Sessions []SessionInfo   `json:"sessions,omitempty"`
	View     []byte          `json:"view"`              // View of what the sender knows
	Notices  []Record        `json:"notices,omitempty"` // statements the receiver may lack
}

// Envelope is what travels through the relay, in the form of a link's.
type Envelope = xlink.Envelope

// Seal sets h.V, h.From and h.ToKey, encrypts m to the key of the member
// h.To and signs the result with the sender's project key. It fails rather
// than produce an envelope Open would refuse.
func Seal(from *devicekey.Signer, to devicekey.EncPublic, h Header, m Message) (Envelope, error) {
	pub, err := to.HPKE()
	if err != nil {
		return Envelope{}, fmt.Errorf("project: recipient key: %w", err)
	}
	h.V = Version
	h.From = MemberIDOf(from.PublicKey())
	h.ToKey = to.KeyID()
	header, err := json.Marshal(h)
	if err != nil {
		return Envelope{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if _, err := decodeHeader(header); err != nil {
		return Envelope{}, err
	}
	// Marshal replaces invalid UTF-8, so m is checked before and after.
	if err := m.validate(); err != nil {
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
		return Envelope{}, fmt.Errorf("project: seal: %w", err)
	}
	e := Envelope{Header: header, Sealed: sealed, Sig: from.Sign(envSigDomain, sigInput(header, sealed))}
	if err := checkSize(e, h.Kind); err != nil {
		return Envelope{}, err
	}
	return e, nil
}

// Open checks e in the order section 17.5 gives and returns the decrypted
// message. self is this machine's member ID, sender returns the project key
// of a member of the other side this machine accepts, and keys returns one
// of this machine's project encryption keys. As for a link, ErrStale and
// every later error concern an envelope the sender signed.
func Open(e Envelope, now time.Time, project ID, self MemberID,
	sender func(MemberID) (ed25519.PublicKey, bool),
	keys func(devicekey.KeyID) (*devicekey.EncKey, bool)) (Header, Message, error) {
	h, err := checkedHeader(e)
	if err != nil {
		return Header{}, Message{}, err
	}
	if h.Project != project {
		return Header{}, Message{}, ErrWrongProject
	}
	if h.To != self {
		return Header{}, Message{}, fmt.Errorf("%w: addressed to %v", ErrWrongMember, h.To)
	}
	sign, ok := sender(h.From)
	if !ok || MemberIDOf(sign) != h.From {
		return Header{}, Message{}, fmt.Errorf("%w: %v", ErrUnknownSender, h.From)
	}
	if !devicekey.Verify(sign, envSigDomain, sigInput(e.Header, e.Sealed), e.Sig) {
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

// VerifySender checks the size, the header, that it names sign's member as
// the sender, and the signature, without decrypting, for a relay that holds
// the sender's project key.
func VerifySender(e Envelope, sign ed25519.PublicKey) (Header, error) {
	h, err := checkedHeader(e)
	if err != nil {
		return Header{}, err
	}
	if h.From != MemberIDOf(sign) {
		return Header{}, fmt.Errorf("%w: from %v", ErrWrongMember, h.From)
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
func SigHashOf(e Envelope) envelope.SigHash { return xlink.SigHashOf(e) }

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
	if n > envelope.MaxEnvelope || kind != KindText && n > MaxControl {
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
	case !validHexID(h.ID):
		field = "id"
	case h.Kind != KindText && h.Kind != KindControl && h.Kind != KindSessions:
		field = "kind"
	case h.From == MemberID{}:
		field = "from"
	case h.To == MemberID{} || h.To == h.From:
		field = "to"
	case h.Counter == 0:
		field = "counter"
	case !validTime(h.SentAt):
		field = "sent_at"
	default:
		return h, nil
	}
	return Header{}, fmt.Errorf("%w: header %s", ErrMalformed, field)
}

// checkForm ties the message to the kind.
func checkForm(h Header, m Message) error {
	content := m.Text != "" || len(m.Files) > 0
	addressed := m.From != (Session{}) || m.To.How != ""
	switch {
	case h.Kind != KindSessions && len(m.Sessions) > 0:
		return fmt.Errorf("%w: a session list in a %s envelope", ErrBadForm, h.Kind)
	case h.Kind == KindText && (!content || m.From == (Session{}) || m.To.How == "" || len(m.Acks) > 0):
		return fmt.Errorf("%w: a text envelope without only text or files, sender and address", ErrBadForm)
	case h.Kind == KindControl && (content || addressed || len(m.Acks)+len(m.Notices) == 0):
		return fmt.Errorf("%w: a control envelope without only acknowledgements or notices", ErrBadForm)
	case h.Kind == KindSessions && (content || addressed || len(m.Acks)+len(m.Notices) > 0):
		return fmt.Errorf("%w: a sessions envelope with more than sessions", ErrBadForm)
	}
	return nil
}

func (m Message) validate() error {
	for _, c := range []struct {
		name   string
		n, max int
	}{
		{"bytes of text", len(m.Text), envelope.MaxText}, {"files", len(m.Files), envelope.MaxFiles},
		{"acks", len(m.Acks), envelope.MaxAcks}, {"sessions", len(m.Sessions), MaxSessions},
		{"addressed sessions", len(m.To.Sessions), MaxSessions}, {"notices", len(m.Notices), MaxNotices},
	} {
		if c.n > c.max {
			return fmt.Errorf("%w: %d %s", ErrTooLarge, c.n, c.name)
		}
	}
	if !utf8.ValidString(m.Text) {
		return fmt.Errorf("%w: text is not valid UTF-8", ErrBadMessage)
	}
	if len(m.View) != sha256.Size {
		return fmt.Errorf("%w: view", ErrBadMessage)
	}
	if m.From != (Session{}) && (!validHexID(m.From.ID) || names.ValidName(m.From.Name) != nil) {
		return fmt.Errorf("%w: from", ErrBadMessage)
	}
	if !m.To.valid() {
		return fmt.Errorf("%w: to", ErrBadMessage)
	}
	if m.Others < 0 || m.Others > MaxOthers || m.Others > 0 && m.To.How != HowAll {
		return fmt.Errorf("%w: others", ErrBadMessage)
	}
	for _, f := range m.Files {
		if err := f.Validate(); err != nil {
			return fmt.Errorf("%w: %w", ErrBadMessage, err)
		}
	}
	seen := map[string]bool{}
	for i, a := range m.Acks {
		if field := a.check(seen); field != "" {
			return fmt.Errorf("%w: ack %d: %s", ErrBadMessage, i, field)
		}
	}
	clear(seen)
	for i, s := range m.Sessions {
		if field := s.check(seen); field != "" {
			return fmt.Errorf("%w: session %d: %s", ErrBadMessage, i, field)
		}
	}
	for i, n := range m.Notices {
		if len(n.Sig) != ed25519.SignatureSize {
			return fmt.Errorf("%w: notice %d: sig", ErrBadMessage, i)
		}
		if _, err := PeekStatement(n); err != nil {
			return fmt.Errorf("%w: notice %d: %w", ErrBadMessage, i, err)
		}
	}
	return nil
}

// valid reports whether a is empty or names sessions as How calls for.
func (a Address) valid() bool {
	seen := map[string]bool{}
	for _, id := range a.Sessions {
		if !validHexID(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	switch a.How {
	case HowSession:
		return len(a.Sessions) == 1 && names.ValidName(a.Name) == nil
	case HowFree:
		return len(a.Sessions) == 1 && a.Name == ""
	case HowAll:
		return len(a.Sessions) > 0 && a.Name == ""
	}
	return a.How == "" && a.Sessions == nil && a.Name == ""
}

// check names the first field out of bounds. seen holds the
// acknowledgements before a.
func (a Ack) check(seen map[string]bool) string {
	k := a.ID + "/" + a.Session + "/" + string(a.Kind)
	switch {
	case !validHexID(a.ID):
		return "id"
	case !validTime(a.SentAt):
		return "sent_at"
	case a.Kind != envelope.AckDelivered && a.Kind != envelope.AckRead:
		return "kind"
	case !validHexID(a.Session) && (a.Session != "" || a.Kind == envelope.AckRead):
		return "session"
	case seen[k]:
		return "duplicate"
	}
	seen[k] = true
	return ""
}

func (s SessionInfo) check(seen map[string]bool) string {
	switch {
	case !validHexID(s.ID):
		return "id"
	case names.ValidName(s.Name) != nil:
		return "name"
	case s.Status != StatusActive && s.Status != StatusIdle && s.Status != StatusOffline:
		return "status"
	case !validTime(s.Since):
		return "since"
	case seen[s.ID]:
		return "duplicate"
	}
	seen[s.ID] = true
	return ""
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

// validHexID is the form of message and session IDs.
func validHexID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == hexIDBytes && hex.EncodeToString(b) == id
}
