package devicekey

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"errors"

	"falar.dev/falar/protocol/internal/wire"
)

const idDomain = "falar-device-id-v1"

// ID identifies a device. It derives from the signing key only, so it
// survives encryption key rotation.
type ID [16]byte

var (
	idEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	idTextLen  = idEncoding.EncodedLen(len(ID{}))
	errID      = errors.New("devicekey: invalid device ID")
)

// IDFromSignKey returns SHA-256(domain || 0x00 || pub)[:16].
func IDFromSignKey(pub ed25519.PublicKey) ID {
	h := sha256.Sum256(wire.Domain(idDomain, pub))
	return ID(h[:16])
}

// String returns the ID as 26 chars of lowercase unpadded RFC 4648 base32.
func (id ID) String() string {
	return idEncoding.EncodeToString(id[:])
}

// ParseID accepts exactly the text String produces.
func ParseID(s string) (ID, error) {
	if len(s) != idTextLen {
		return ID{}, errID
	}
	b, err := idEncoding.DecodeString(s)
	if err != nil || len(b) != len(ID{}) {
		return ID{}, errID
	}
	id := ID(b)
	if id.String() != s {
		return ID{}, errID
	}
	return id, nil
}

func (id ID) MarshalText() ([]byte, error) {
	return []byte(id.String()), nil
}

func (id *ID) UnmarshalText(text []byte) error {
	v, err := ParseID(string(text))
	if err != nil {
		return err
	}
	*id = v
	return nil
}
