// Package chain implements an account's signed device chain: an append-only
// list of links that adds, revokes and rotates the keys of the devices that
// may read the account's messages.
package chain

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"
)

const (
	Version       = 1
	MaxPayload    = 4 << 10
	MaxLinks      = 100_000
	MaxChainBytes = 16 << 20
	MaxSkew       = 5 * time.Minute
	MaxEnrollment = 30 * 24 * time.Hour
	MaxName       = 64
	// MaxKeyAge bounds how long a withheld rotate link keeps senders on an
	// old key: senders do not seal to a key whose KeySince is older.
	MaxKeyAge = 8 * 24 * time.Hour
)

const (
	linkHashDomain = "falar-chain-link-v1"
	sigDomain      = "falar-chain-sig-v1"
	coSigDomain    = "falar-chain-cosig-v1"
)

var errHashText = errors.New("chain: invalid hash text")

// Hash identifies a link. Its text form is lowercase hex.
type Hash [32]byte

func (h Hash) MarshalText() ([]byte, error) {
	return []byte(hex.EncodeToString(h[:])), nil
}

// UnmarshalText accepts exactly the text MarshalText produces and leaves h
// unchanged on error.
func (h *Hash) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	if err != nil || len(b) != len(h) || hex.EncodeToString(b) != string(text) {
		return errHashText
	}
	copy(h[:], b)
	return nil
}

// Link is one signed entry of the chain. Payload is the canonical JSON of a
// Body exactly as signed; it is never re-encoded.
type Link struct {
	Payload []byte `json:"payload"`
	Sig     []byte `json:"sig"`
	CoSig   []byte `json:"cosig,omitempty"` // genesis: by the recovery key; add of a recovery key: by the new key
}

// Hash returns SHA-256(domain || 0x00 || u32(len)||Payload || u32(len)||Sig
// || u32(len)||CoSig), so moving bytes between fields changes it.
func (l Link) Hash() Hash {
	h := sha256.New()
	h.Write([]byte(linkHashDomain))
	h.Write([]byte{0})
	for _, f := range [][]byte{l.Payload, l.Sig, l.CoSig} {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(f))))
		h.Write(f)
	}
	return Hash(h.Sum(nil))
}

func (l Link) size() int {
	return len(l.Payload) + len(l.Sig) + len(l.CoSig)
}
