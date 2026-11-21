package chain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"falar.dev/falar/protocol/devicekey"
)

type Type string

const (
	TypeGenesis   Type = "genesis"
	TypeAdd       Type = "add"
	TypeRevoke    Type = "revoke"
	TypeRotate    Type = "rotate"
	TypeEnroll    Type = "enroll"
	TypeVetoReset Type = "veto_reset"
)

type Kind string

const (
	KindDevice   Kind = "device"
	KindRecovery Kind = "recovery"
)

// Body is the signed content of a link.
type Body struct {
	V        int                `json:"v"`
	Type     Type               `json:"type"`
	Seq      uint64             `json:"seq"`
	Prev     Hash               `json:"prev"`
	Account  string             `json:"account"`
	Signer   devicekey.ID       `json:"signer"`
	Time     time.Time          `json:"time"`               // UTC, second precision
	Device   *Device            `json:"device,omitempty"`   // genesis, add
	Recovery *Device            `json:"recovery,omitempty"` // genesis
	Target   *devicekey.ID      `json:"target,omitempty"`   // revoke
	EncHash  *devicekey.EncHash `json:"enc_hash,omitempty"` // rotate: hash of the signer's new encryption key
	Enroll   *Enrollment        `json:"enroll,omitempty"`   // enroll
	ResetID  string             `json:"reset_id,omitempty"` // veto_reset
}

// Device is a device or recovery key added to the chain. A recovery entry
// carries no encryption key, since it never receives messages.
type Device struct {
	Sign ed25519.PublicKey   `json:"sign"`
	Enc  devicekey.EncPublic `json:"enc,omitempty"`
	Name string              `json:"name"`
	Kind Kind                `json:"kind"`
}

// Enrollment authorises Key to add up to MaxDevices restricted devices
// until ExpiresAt.
type Enrollment struct {
	Key        ed25519.PublicKey `json:"key"`
	ExpiresAt  time.Time         `json:"expires_at"`
	MaxDevices int               `json:"max_devices"`
}

// Optional fields of Body, by presence.
const (
	fDevice = 1 << iota
	fRecovery
	fTarget
	fEncHash
	fEnroll
	fResetID
)

// typeFields lists, per type, the optional fields that must be present and
// those that may be. ResetID is allowed but not required on veto_reset
// because an empty one is indistinguishable from an absent one; rule 9
// rejects it with ErrResetID.
var typeFields = map[Type]struct{ required, allowed int }{
	TypeGenesis:   {fDevice | fRecovery, fDevice | fRecovery},
	TypeAdd:       {fDevice, fDevice},
	TypeRevoke:    {fTarget, fTarget},
	TypeRotate:    {fEncHash, fEncHash},
	TypeEnroll:    {fEnroll, fEnroll},
	TypeVetoReset: {0, fResetID},
}

func (b *Body) fields() int {
	f := 0
	if b.Device != nil {
		f |= fDevice
	}
	if b.Recovery != nil {
		f |= fRecovery
	}
	if b.Target != nil {
		f |= fTarget
	}
	if b.EncHash != nil {
		f |= fEncHash
	}
	if b.Enroll != nil {
		f |= fEnroll
	}
	if b.ResetID != "" {
		f |= fResetID
	}
	return f
}

// decodeBody parses p, which must be exactly the bytes json.Marshal
// produces for the Body it holds. That rejects duplicate and case-variant
// keys, missing fields, nulls for omitted fields, whitespace and lenient
// base64. Times must also be UTC whole seconds, which the re-encoding alone
// does not enforce.
func decodeBody(p []byte) (Body, error) {
	var b Body
	dec := json.NewDecoder(bytes.NewReader(p))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return Body{}, fmt.Errorf("%w: %v", ErrNonCanonical, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Body{}, fmt.Errorf("%w: trailing data", ErrNonCanonical)
	}
	out, err := json.Marshal(b)
	if err != nil || !bytes.Equal(out, p) {
		return Body{}, fmt.Errorf("%w: does not re-encode to the same bytes", ErrNonCanonical)
	}
	if !canonicalTime(b.Time) || b.Enroll != nil && !canonicalTime(b.Enroll.ExpiresAt) {
		return Body{}, fmt.Errorf("%w: time is not UTC whole seconds", ErrNonCanonical)
	}
	return b, nil
}

func canonicalTime(t time.Time) bool {
	_, offset := t.Zone()
	return offset == 0 && t.Nanosecond() == 0
}

// validResetID reports whether id is 1 to 64 characters of [A-Za-z0-9_-].
func validResetID(id string) bool {
	if len(id) < 1 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if !resetIDChar(id[i]) {
			return false
		}
	}
	return true
}

func resetIDChar(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '-'
}
