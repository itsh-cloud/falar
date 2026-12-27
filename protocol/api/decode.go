package api

import (
	"errors"
	"fmt"
	"io"

	"falar.dev/falar/internal/canonjson"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
)

// Request caps, in bytes. Byte fields travel as base64, about 4/3 of their
// decoded size.
const (
	MaxLoginBody   = 8 << 10
	MaxAppendBody  = 64 << 10
	MaxSessionBody = 2 << 10
	MaxSendBody    = envelope.MaxEnvelope*4/3 + 4<<10
	MaxPairingBody = 8 << 10
	MaxAckFrame    = 1 << 10
	// MaxKeyBody caps KeyUpload and KeyAnswer, which carry one 1,216-byte
	// encryption public key.
	MaxKeyBody = 8 << 10
	// MaxBlobBody caps a blob upload and download: the ciphertext of the
	// largest file. It is raw bytes, not JSON.
	MaxBlobBody = filecrypt.MaxSize + filecrypt.Overhead
	// MaxLinkBody caps LinkCreate, LinkOffer, LinkRedeem, LinkAccept,
	// LinkAnnounce and LinkEnd. LinkSend takes MaxSendBody.
	MaxLinkBody = 8 << 10
)

// Response caps, in bytes.
const (
	// MaxChainPage: the relay fills a page with at most 1 MiB of payload,
	// sig and cosig bytes, and with at least one link.
	MaxChainPage = 2 << 20
	// MaxSessionList holds 64 sessions for each of 100 devices.
	MaxSessionList = 4 << 20
	// MaxPairingList holds the open pairings of an account, at most 5.
	MaxPairingList = 64 << 10
	// MaxPollBody: a poll answer stops adding events past 4 MiB but always
	// carries at least one.
	MaxPollBody = 4<<20 + MaxSendBody
	// MaxFrame is one WebSocket or SSE event.
	MaxFrame     = MaxSendBody + 1<<10
	MaxErrorBody = 4 << 10
	// MaxSmallBody caps the answers that have no cap of their own: Config,
	// LoginResult, EmailStarted, Appended, Sent, PairingCreated,
	// BlobCreated, LinkCreated and ProjectCreated.
	MaxSmallBody = 8 << 10
	// MaxLinkState caps a LinkState answer.
	MaxLinkState = 32 << 10
	// MaxLinkList holds at most 64 links of MaxLinkState.
	MaxLinkList = 2 << 20
)

// sealOverhead is what HPKE adds to the grant plaintext (docs/protocol.md
// section 1).
const sealOverhead = 1120 + 16

// MaxGrantBody caps a PairingGrant body for a chain of chainBytes link
// bytes and links links: the grant plaintext holds the links in base64 with
// up to 64 bytes of JSON per link and 64 KiB of slack, and the body
// base64-encodes the sealed plaintext again. A client that does not know
// the chain, such as a joiner, passes chain.MaxChainBytes and
// chain.MaxLinks.
func MaxGrantBody(chainBytes, links int) int64 {
	plain := int64(chainBytes)*4/3 + int64(links)*64 + 64<<10
	return (plain+sealOverhead)*4/3 + 4<<10
}

// MaxPairingState caps a PairingState answer, which carries the grant next
// to the smaller pairing messages.
func MaxPairingState(chainBytes, links int) int64 {
	return MaxGrantBody(chainBytes, links) + 16<<10
}

var (
	ErrTooLarge  = errors.New("api: body too large")
	ErrMalformed = errors.New("api: malformed body")
)

// Decode reads at most limit+1 bytes from r and decodes them strictly into
// v: unknown fields and trailing data are refused. A body over limit is
// ErrTooLarge, before any parsing; a body that does not decode is
// ErrMalformed. Errors reading r are returned as they are.
func Decode(r io.Reader, limit int64, v any) error {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return fmt.Errorf("api: read body: %w", err)
	}
	if int64(len(b)) > limit {
		return ErrTooLarge
	}
	if err := canonjson.DecodeStrict(b, v); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return nil
}
