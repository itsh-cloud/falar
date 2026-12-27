package project

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/internal/b32"
	"falar.dev/falar/protocol/internal/wire"
	"falar.dev/falar/protocol/xlink"
)

const (
	inviteHRP          = "falar-project"
	inviteVersion      = 0x02
	inviteBytes        = 1 + 16 + ed25519.PublicKeySize + 32
	inviteDataSymbols  = (inviteBytes*8 + 4) / 5
	inviteSymbols      = inviteDataSymbols + b32.ChecksumSymbols
	fingerprintSymbols = 20
)

// Invite is what the invite string carries.
type Invite struct {
	Project ID
	Sign    ed25519.PublicKey // 32 bytes
	Secret  Secret
}

// String encodes 0x02 || project || sign || secret like a link's invite,
// with a checksum over "falar-project".
func (i Invite) String() string {
	b := make([]byte, 0, inviteBytes)
	b = append(b, inviteVersion)
	b = append(b, i.Project[:]...)
	b = append(b, i.Sign...)
	b = append(b, i.Secret[:]...)
	data := b32.Symbols(b)
	sum := b32.Checksum(inviteHRP, data)
	return b32.Format(append(data, sum[:]...))
}

// ParseInvite reads an invite as a person may type it. Its errors are those
// of xlink.ParseInvite, and ErrLinkInvite for an invite to a session link.
func ParseInvite(s string) (Invite, error) {
	syms, err := b32.Parse(s, inviteSymbols)
	if err != nil {
		return Invite{}, ErrInviteFormat
	}
	if !b32.Verify(inviteHRP, syms) {
		if _, err := xlink.ParseInvite(s); err == nil {
			return Invite{}, ErrLinkInvite
		}
		return Invite{}, ErrInviteChecksum
	}
	b, ok := b32.Bytes(syms[:inviteDataSymbols], inviteBytes)
	if !ok || b[0] != inviteVersion {
		return Invite{}, ErrInviteFormat
	}
	i := Invite{Project: ID(b[1:17]), Sign: ed25519.PublicKey(bytes.Clone(b[17:49])), Secret: Secret(b[49:])}
	if !devicekey.ValidSignKey(i.Sign) {
		return Invite{}, ErrInviteFormat
	}
	return i, nil
}

// Fingerprint is a link's fingerprint in the domain of projects, over the
// project and the root keys of both sides. xlink.ParseFingerprint and
// xlink.FingerprintHash take it too.
func Fingerprint(project ID, inviter, redeemer ed25519.PublicKey, secret Secret) string {
	h := sha256.Sum256(wire.Domain(fingerprintDomain, project[:], inviter, redeemer, secret[:]))
	return b32.Format(b32.Symbols(h[:13])[:fingerprintSymbols])
}
