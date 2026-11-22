// Package chain implements an account's signed device chain: an append-only
// list of links that adds, revokes and rotates the keys of the devices that
// may read the account's messages.
package chain

import (
	"crypto/sha256"
	"fmt"
	"time"

	"falar.dev/falar/protocol/internal/wire"
	"falar.dev/falar/protocol/names"
)

const (
	Version       = 1
	MaxPayload    = 4 << 10
	MaxLinks      = 100_000
	MaxChainBytes = 16 << 20
	MaxSkew       = 5 * time.Minute
	MaxEnrollment = 30 * 24 * time.Hour
	MaxName       = names.MaxLen
	// MaxKeyAge bounds how long a withheld rotate link keeps senders on an
	// old key: senders do not seal to a key whose KeySince is older.
	MaxKeyAge = 8 * 24 * time.Hour
)

const (
	linkHashDomain = "falar-chain-link-v1"
	sigDomain      = "falar-chain-sig-v1"
	coSigDomain    = "falar-chain-cosig-v1"
)

// Hash identifies a link. Its text form is lowercase hex.
type Hash [32]byte

func (h Hash) MarshalText() ([]byte, error) {
	return wire.MarshalHex(h[:])
}

func (h *Hash) UnmarshalText(text []byte) error {
	return wire.UnmarshalHex(h[:], text, "chain: invalid hash text")
}

// Link is one signed entry of the chain. Payload is the canonical JSON of a
// Body exactly as signed; it is never re-encoded.
type Link struct {
	Payload []byte `json:"payload"`
	Sig     []byte `json:"sig"`
	CoSig   []byte `json:"cosig,omitempty"` // genesis: by the recovery key; add of a recovery key: by the new key
}

// Hash length-prefixes every field so that moving bytes between fields
// changes it.
func (l Link) Hash() Hash {
	return sha256.Sum256(wire.Domain(linkHashDomain, wire.LengthPrefixed(l.Payload, l.Sig, l.CoSig)))
}

// Body decodes the payload with the same canonical decoder Apply uses. It
// checks the encoding only: a link is authentic and in place only once a
// State accepted it.
func (l Link) Body() (Body, error) {
	if len(l.Payload) > MaxPayload {
		return Body{}, fmt.Errorf("%w: %d bytes", ErrPayloadTooLarge, len(l.Payload))
	}
	return decodeBody(l.Payload)
}

func (l Link) size() int {
	return len(l.Payload) + len(l.Sig) + len(l.CoSig)
}
