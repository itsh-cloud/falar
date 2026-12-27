package project

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"fmt"
	"time"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/internal/wire"
	"falar.dev/falar/protocol/names"
)

const (
	// MaxCard bounds a sealed card.
	MaxCard = 2 << 10

	cardInfoDomain = "falar-project-card-v1"
	cardSigDomain  = "falar-project-card-sig-v1"
	cardVersion    = 0x01
	cardHeader     = 1 + len(devicekey.KeyID{})
)

// Card tells another device of the same account what it needs to join: the
// side, the root keys of both sides, and the label and folder name its user
// knows the project by.
type Card struct {
	V       int       `json:"v"`
	Project ID        `json:"project"`
	Side    Side      `json:"side"`
	Label   string    `json:"label"`
	Roots   [2][]byte `json:"roots"` // by side
	Folder  string    `json:"folder"`
	Time    time.Time `json:"time"`
}

func (c Card) check() string {
	switch {
	case c.V != Version:
		return "v"
	case !c.Side.Valid():
		return "side"
	case names.ValidName(c.Label) != nil:
		return "label"
	case !devicekey.ValidSignKey(c.Roots[0]) || !devicekey.ValidSignKey(c.Roots[1]) || bytes.Equal(c.Roots[0], c.Roots[1]):
		return "roots"
	case names.ValidName(c.Folder) != nil:
		return "folder"
	case !validTime(c.Time):
		return "time"
	}
	return ""
}

// SealCard sets c.V, seals c to a device's encryption key and signs it with
// the sending device's key. The result is 0x01 || key ID || sealed || sig:
// base64 in JSON would not leave room for a card in MaxCard.
func SealCard(from *devicekey.Signer, to devicekey.EncPublic, c Card) ([]byte, error) {
	c.V = Version
	plain, err := encode(c)
	if err != nil {
		return nil, err
	}
	pub, err := to.HPKE()
	if err != nil {
		return nil, fmt.Errorf("project: recipient key: %w", err)
	}
	id := to.KeyID()
	out := append([]byte{cardVersion}, id[:]...)
	sealed, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), wire.Domain(cardInfoDomain, out), plain)
	if err != nil {
		return nil, fmt.Errorf("project: seal card: %w", err)
	}
	out = append(out, sealed...)
	out = append(out, from.Sign(cardSigDomain, out)...)
	if len(out) > MaxCard {
		return nil, fmt.Errorf("%w: card is %d bytes", ErrTooLarge, len(out))
	}
	return out, nil
}

// OpenCard opens a card that from signed for this device. from is an active
// device of the account's verified chain, and keys returns one of this
// device's encryption keys. The caller compares the card's project with the
// one it asked for.
func OpenCard(b []byte, from ed25519.PublicKey, keys func(devicekey.KeyID) (*devicekey.EncKey, bool)) (Card, error) {
	if len(b) > MaxCard {
		return Card{}, fmt.Errorf("%w: card is %d bytes", ErrTooLarge, len(b))
	}
	if len(b) < cardHeader+ed25519.SignatureSize || b[0] != cardVersion {
		return Card{}, fmt.Errorf("%w: card", ErrMalformed)
	}
	signed, sig := b[:len(b)-ed25519.SignatureSize], b[len(b)-ed25519.SignatureSize:]
	if !devicekey.Verify(from, cardSigDomain, signed, sig) {
		return Card{}, ErrBadSignature
	}
	id := devicekey.KeyID(signed[1:cardHeader])
	key, ok := keys(id)
	if !ok || key == nil || key.Public().KeyID() != id {
		return Card{}, fmt.Errorf("%w: %x", ErrUnknownKey, id[:])
	}
	plain, err := hpke.Open(key.HPKE(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(),
		wire.Domain(cardInfoDomain, signed[:cardHeader]), signed[cardHeader:])
	if err != nil {
		return Card{}, ErrDecrypt
	}
	return decode[Card](plain)
}
