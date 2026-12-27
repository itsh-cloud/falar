// Package api is the wire contract between a falar client and the relay:
// paths, request and response bodies, stream events, error codes and the
// size cap of every body. docs/protocol.md section 14 describes it.
//
// Bodies are decoded with Decode under their cap. Signed bytes they carry
// (link payloads, envelope headers, pairing messages) are checked by the
// packages that define them, never here.
package api

import (
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/names"
	"falar.dev/falar/protocol/pairing"
	"falar.dev/falar/protocol/project"
	"falar.dev/falar/protocol/xlink"
)

// Prefix is the base path of every endpoint.
const Prefix = "/v1"

// Paths. A session or pairing ID follows PathSessions or PathPairings as
// one more segment, built by SessionPath, PairingPath and PairingStepPath;
// an encryption key hash follows PathKeys, built by KeyPath; a blob ID
// follows PathBlobs, built by BlobPath; a link ID follows PathLinks, built
// by LinkPath, LinkStepPath and LinkBlobPath.
const (
	PathConfig      = Prefix + "/config"
	PathLoginGitHub = Prefix + "/login/github"
	PathEmailStart  = Prefix + "/login/email/start"
	PathEmailFinish = Prefix + "/login/email/finish"
	PathChain       = Prefix + "/chain"
	PathSessions    = Prefix + "/sessions"
	PathMessages    = Prefix + "/messages"
	PathStream      = Prefix + "/stream"
	PathEvents      = Prefix + "/events"
	PathPoll        = Prefix + "/poll"
	PathAck         = Prefix + "/ack"
	PathPairings    = Prefix + "/pairings"
	PathKeys        = Prefix + "/keys"
	PathBlobs       = Prefix + "/blobs"
	PathLinks       = Prefix + "/xlinks"
	PathAccount     = Prefix + "/account"
	PathWithdraw    = Prefix + "/account/withdraw"
)

// Pairing steps, the last segment of a pairing step path.
const (
	StepOffer  = "offer"
	StepReveal = "reveal"
	StepGrant  = "grant"
	StepAbort  = "abort"
)

// Link steps, the segment after a link ID.
const (
	LinkStepOffer    = "offer"
	LinkStepRedeem   = "redeem"
	LinkStepAccept   = "accept"
	LinkStepAnnounce = "announce"
	LinkStepEnd      = "end"
	LinkStepMessages = "messages"
	LinkStepBlobs    = "blobs"
)

// Query parameters.
const (
	QueryFrom  = "from"
	QueryAfter = "after"
	QueryWait  = "wait"
)

const (
	// ContentType is required on every POST and PUT except a blob upload.
	ContentType = "application/json"
	// BlobContentType is the body type of a blob upload and download, which
	// carry file ciphertext as raw bytes.
	BlobContentType = "application/octet-stream"
	// MaxWait bounds the wait parameter of polls and pairing reads; the
	// parameter is whole seconds.
	MaxWait = 25 * time.Second
	// Heartbeat is how often WebSocket and SSE streams send a heartbeat event.
	Heartbeat = 20 * time.Second
)

func SessionPath(id string) string { return PathSessions + "/" + id }

func PairingPath(id string) string { return PathPairings + "/" + id }

func PairingStepPath(id, step string) string { return PairingPath(id) + "/" + step }

func KeyPath(h devicekey.EncHash) string {
	text, _ := h.MarshalText()
	return PathKeys + "/" + string(text)
}

func BlobPath(id string) string { return PathBlobs + "/" + id }

func LinkPath(id string) string { return PathLinks + "/" + id }

func LinkStepPath(id, step string) string { return LinkPath(id) + "/" + step }

func LinkBlobPath(link, blob string) string { return LinkStepPath(link, LinkStepBlobs) + "/" + blob }

// Config is the answer to GET /v1/config. An empty GitHubClientID means
// GitHub login is off. A non-empty TermsVersion is the terms version a login
// must accept; TermsURL is its permanent page, with a plain-text twin at
// TermsURL + ".txt", and TermsBy names the operator offering them.
// BetaLimits, sent with every TermsVersion, is the text of the separate
// question on the service's limits that a login asks before the terms.
type Config struct {
	GitHubClientID string `json:"github_client_id"`
	EmailLogin     bool   `json:"email_login"`
	ClosedBeta     bool   `json:"closed_beta,omitempty"`
	TermsVersion   string `json:"terms_version,omitempty"`
	TermsURL       string `json:"terms_url,omitempty"`
	TermsBy        string `json:"terms_by,omitempty"`
	PrivacyURL     string `json:"privacy_url,omitempty"`
	BetaLimits     string `json:"beta_limits,omitempty"`
}

// ChainPage answers GET /v1/chain?from=N: the links from seq N on, in
// order, and the account's current head. Links is empty when N is past the
// head; More reports links after the page.
type ChainPage struct {
	Links []chain.Link `json:"links"`
	Seq   uint64       `json:"seq"`
	Head  chain.Hash   `json:"head"`
	More  bool         `json:"more"`
}

// Append is POST /v1/chain. Seq is the new link's seq, which must equal the
// relay's chain length.
type Append struct {
	Link chain.Link `json:"link"`
	Seq  uint64     `json:"seq"`
}

// Appended is the new head after an accepted append.
type Appended struct {
	Seq  uint64     `json:"seq"`
	Head chain.Hash `json:"head"`
}

// Harness values.
const (
	HarnessClaudeCode = "claude-code"
	HarnessCodex      = "codex"
	HarnessOther      = "other"
)

// Session status values.
const (
	StatusActive  = "active"
	StatusIdle    = "idle"
	StatusOffline = "offline"
)

// SessionUpdate is PUT /v1/sessions/{id}.
type SessionUpdate struct {
	Name    string `json:"name"`
	Harness string `json:"harness"`
	Workdir string `json:"workdir"`
	Status  string `json:"status"`
}

// Session is a session record as the relay serves it. Workdir is a
// directory basename. It names no machine: clients take the device's name
// from the verified chain.
type Session struct {
	ID       string       `json:"id"`
	DeviceID devicekey.ID `json:"device_id"`
	Name     string       `json:"name"`
	Harness  string       `json:"harness"`
	Workdir  string       `json:"workdir"`
	Status   string       `json:"status"`
	LastSeen time.Time    `json:"last_seen"`
}

// SessionList answers GET /v1/sessions.
type SessionList struct {
	Sessions []Session `json:"sessions"`
}

// ControlSession is both sessions of a control envelope, which the relay
// routes to the recipient device without session rows.
const ControlSession = envelope.ControlSession

// MaxControlEnvelope bounds a control envelope's header, sealed and sig
// bytes; it holds envelope.MaxAcks acknowledgements.
const MaxControlEnvelope = 96 << 10

// Send is POST /v1/messages.
type Send struct {
	Envelope envelope.Envelope `json:"envelope"`
}

// Sent answers a send. Duplicate reports that the relay already held a
// message with this ID from this device.
type Sent struct {
	ID        string `json:"id"`
	Duplicate bool   `json:"duplicate"`
}

// KeyUpload is PUT /v1/keys: a device's next encryption public key, uploaded
// before the rotate link that names it.
type KeyUpload struct {
	Enc devicekey.EncPublic `json:"enc"`
}

// KeyAnswer answers GET /v1/keys/{hash}. The caller checks that Enc hashes
// to the requested hash before using it.
type KeyAnswer struct {
	Enc devicekey.EncPublic `json:"enc"`
}

// BlobCreated answers POST /v1/blobs. ID has the ValidID form; the relay
// keeps the blob until Expires.
type BlobCreated struct {
	ID      string    `json:"id"`
	Expires time.Time `json:"expires"`
}

// Event types.
const (
	EventMessage   = "message"
	EventChain     = "chain"
	EventSessions  = "sessions"
	EventPairing   = "pairing"
	EventReady     = "ready"
	EventHeartbeat = "heartbeat"
	EventLink      = "xlink"
	// EventProject and EventProjectSessions reach only a caller that named
	// FeatureProjects.
	EventProject         = "project"
	EventProjectSessions = "project_sessions"
)

// Event is one frame of a delivery stream or one element of a poll answer.
// message carries Seq (the queue position) and exactly one of Envelope,
// LinkEnvelope with LinkID and ProjectEnvelope with ProjectID; chain carries
// ChainSeq and ChainHead; pairing carries PairingID; xlink carries LinkID;
// project carries ProjectID; project_sessions carries ProjectID and Member,
// whose session list is new; ready carries Seq (the queue head); sessions
// and heartbeat carry nothing else.
type Event struct {
	Type         string             `json:"type"`
	Seq          uint64             `json:"seq,omitempty"`
	Envelope     *envelope.Envelope `json:"envelope,omitempty"`
	ChainSeq     uint64             `json:"chain_seq,omitempty"`
	ChainHead    chain.Hash         `json:"chain_head,omitzero"`
	PairingID    string             `json:"pairing_id,omitempty"`
	LinkID       string             `json:"link_id,omitempty"`
	LinkEnvelope *xlink.Envelope    `json:"link_envelope,omitempty"`

	ProjectID       string            `json:"project_id,omitempty"`
	ProjectEnvelope *project.Envelope `json:"project_envelope,omitempty"`
	Member          project.MemberID  `json:"member,omitzero"`
}

// Poll answers GET /v1/poll.
type Poll struct {
	Events []Event `json:"events"`
}

// Ack is POST /v1/ack and the client's WebSocket frame: every queued
// message with seq up to UpTo is acknowledged.
type Ack struct {
	UpTo uint64 `json:"up_to"`
}

// Pairing states.
const (
	PairingCommitted = "committed"
	PairingOffered   = "offered"
	PairingRevealed  = "revealed"
	PairingGranted   = "granted"
	PairingAborted   = "aborted"
	PairingExpired   = "expired"
)

// PairingStart is POST /v1/pairings.
type PairingStart struct {
	Commit pairing.Commit `json:"commit"`
}

type PairingCreated struct {
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// PairingSummary is an open pairing in GET /v1/pairings. It carries no
// name: the joiner's name is authenticated only by the reveal and the SAS.
type PairingSummary struct {
	ID           string         `json:"id"`
	JoinerDevice devicekey.ID   `json:"joiner_device"`
	Commit       pairing.Commit `json:"commit"`
	State        string         `json:"state"`
	CreatedAt    time.Time      `json:"created_at"`
	ExpiresAt    time.Time      `json:"expires_at"`
}

type PairingList struct {
	Pairings []PairingSummary `json:"pairings"`
}

// PairingState answers GET /v1/pairings/{id}. Each message is present once
// it was posted; an aborted or expired pairing carries none.
type PairingState struct {
	ID        string          `json:"id"`
	State     string          `json:"state"`
	Commit    *pairing.Commit `json:"commit,omitempty"`
	Offer     *pairing.Offer  `json:"offer,omitempty"`
	Reveal    *pairing.Reveal `json:"reveal,omitempty"`
	Grant     *pairing.Grant  `json:"grant,omitempty"`
	ExpiresAt time.Time       `json:"expires_at"`
}

type PairingOffer struct {
	Offer pairing.Offer `json:"offer"`
}

type PairingReveal struct {
	Reveal pairing.Reveal `json:"reveal"`
}

type PairingGrant struct {
	Grant pairing.Grant `json:"grant"`
}

// PairingAbort is the body of an abort, the empty object.
type PairingAbort struct{}

// Link states, as the relay serves them.
const (
	LinkInvited  = "invited"
	LinkRedeemed = "redeemed"
	LinkActive   = "active"
	LinkEnded    = "ended"
)

// End reasons the relay sets itself, next to the signed reasons of
// protocol/xlink. The relay ends a removed device's links with EndRelay, so
// the other account never learns that a device left its chain.
const (
	EndExpired = "expired"
	EndRelay   = "relay"
)

// LinkCreate is POST /v1/xlinks: the signed offer and the full key its
// enc_hash names.
type LinkCreate struct {
	Offer xlink.Record        `json:"offer"`
	Enc   devicekey.EncPublic `json:"enc"`
}

type LinkCreated struct {
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// LinkOffer answers GET /v1/xlinks/{id}/offer.
type LinkOffer struct {
	Offer xlink.Record        `json:"offer"`
	Enc   devicekey.EncPublic `json:"enc"`
}

// LinkRedeem is POST /v1/xlinks/{id}/redeem: the sealed redemption and the
// full key its enc_hash names, which the relay cannot check.
type LinkRedeem struct {
	Sealed []byte              `json:"sealed"`
	Enc    devicekey.EncPublic `json:"enc"`
}

type LinkAccept struct {
	Accept xlink.Record `json:"accept"`
}

type LinkAnnounce struct {
	Announce xlink.Record        `json:"announce"`
	Enc      devicekey.EncPublic `json:"enc"`
}

type LinkEnd struct {
	End xlink.Record `json:"end"`
}

// LinkSend is POST /v1/xlinks/{id}/messages, answered by Sent.
type LinkSend struct {
	Envelope xlink.Envelope `json:"envelope"`
}

// LinkEndpoint is one side's newest announcement and the full key its
// enc_hash names; the inviter's Enc is the offer's key until it announces.
type LinkEndpoint struct {
	Announce *xlink.Record       `json:"announce,omitempty"`
	Enc      devicekey.EncPublic `json:"enc,omitempty"`
}

// LinkState answers GET /v1/xlinks/{id} and is an element of LinkList. It
// names no account, device or session of either side.
type LinkState struct {
	ID        string        `json:"id"`
	Role      xlink.Role    `json:"role"` // the caller's
	State     string        `json:"state"`
	ExpiresAt time.Time     `json:"expires_at"`
	Offer     xlink.Record  `json:"offer"`
	Redeem    []byte        `json:"redeem,omitempty"`
	Accept    *xlink.Record `json:"accept,omitempty"`
	Inviter   LinkEndpoint  `json:"inviter"`
	Redeemer  LinkEndpoint  `json:"redeemer"`
	End       *xlink.Record `json:"end,omitempty"`
	EndReason string        `json:"end_reason,omitempty"`
}

// LinkList answers GET /v1/xlinks.
type LinkList struct {
	Links []LinkState `json:"links"`
}

// ErrBadSession wraps every ValidSession failure.
var ErrBadSession = errors.New("api: invalid session")

// ValidSession checks a session record: the ID format, a nonzero device
// ID, names.ValidName on the name and the workdir, the harness and status
// values, and a nonzero UTC whole-second LastSeen.
func ValidSession(s Session) error {
	var field string
	switch {
	case !ValidID(s.ID):
		field = "id"
	case s.DeviceID == devicekey.ID{}:
		field = "device_id"
	case names.ValidName(s.Name) != nil:
		field = "name"
	case names.ValidName(s.Workdir) != nil:
		field = "workdir"
	case s.Harness != HarnessClaudeCode && s.Harness != HarnessCodex && s.Harness != HarnessOther:
		field = "harness"
	case s.Status != StatusActive && s.Status != StatusIdle && s.Status != StatusOffline:
		field = "status"
	case !wholeSecondUTC(s.LastSeen):
		field = "last_seen"
	default:
		return nil
	}
	return fmt.Errorf("%w: %s", ErrBadSession, field)
}

func wholeSecondUTC(t time.Time) bool {
	_, offset := t.Zone()
	return !t.IsZero() && offset == 0 && t.Nanosecond() == 0
}

// idBytes is the length of account, session, pairing, blob and email login
// IDs, which are written as lowercase hex.
const idBytes = 16

// ValidID reports whether s is an account, session, pairing, blob or email
// login ID: 32 lowercase hex characters.
func ValidID(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == idBytes && hex.EncodeToString(b) == s
}
