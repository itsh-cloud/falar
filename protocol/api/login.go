package api

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/internal/wire"
	"falar.dev/falar/protocol/names"
)

const loginDomain = "falar-relay-login-v1"

// ErrBadProof wraps every DeviceHello.Verify failure.
var ErrBadProof = errors.New("api: invalid device login proof")

// DeviceHello introduces the logging-in device: its signing key, its name
// and a proof that the device's key consented to this login.
type DeviceHello struct {
	Sign  ed25519.PublicKey `json:"sign"`
	Name  string            `json:"name"`
	Proof []byte            `json:"proof"`
}

// GitHubLogin is POST /v1/login/github with a GitHub user access token.
// Terms is the terms version the user accepted for this login, if any.
type GitHubLogin struct {
	GitHubToken string      `json:"github_token"`
	Device      DeviceHello `json:"device"`
	Terms       string      `json:"terms,omitempty"`
}

// EmailStart is POST /v1/login/email/start.
type EmailStart struct {
	Email string `json:"email"`
}

// EmailStarted answers EmailStart identically for known and unknown
// addresses.
type EmailStarted struct {
	LoginID   string    `json:"login_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// EmailFinish is POST /v1/login/email/finish with the mailed code. Terms
// is as in GitHubLogin.
type EmailFinish struct {
	LoginID string      `json:"login_id"`
	Code    string      `json:"code"`
	Device  DeviceHello `json:"device"`
	Terms   string      `json:"terms,omitempty"`
}

// LoginResult answers both logins. ChainSeq is the head seq when HasChain.
type LoginResult struct {
	Account     string       `json:"account"`
	DeviceID    devicekey.ID `json:"device_id"`
	DeviceToken string       `json:"device_token"`
	HasChain    bool         `json:"has_chain"`
	ChainSeq    uint64       `json:"chain_seq"`
	// WithdrawalCancelled reports that this login cancelled the deletion a
	// withdrawal of the account had scheduled.
	WithdrawalCancelled bool `json:"withdrawal_cancelled,omitempty"`
}

// GitHubCredential is lp("github") || lp(token). The kind tag keeps a
// proof for one login kind from standing for the other.
func GitHubCredential(token string) []byte {
	return wire.LengthPrefixed([]byte("github"), []byte(token))
}

// EmailCredential is lp("email") || lp(loginID) || lp(code).
func EmailCredential(loginID, code string) []byte {
	return wire.LengthPrefixed([]byte("email"), []byte(loginID), []byte(code))
}

// LoginProof signs D("falar-relay-login-v1", SHA-256(credential)), binding
// the device key to the one login that credential completes.
func LoginProof(s *devicekey.Signer, credential []byte) []byte {
	h := sha256.Sum256(credential)
	return s.Sign(loginDomain, h[:])
}

// Verify checks the signing key, the name (names.ValidName) and the proof
// over credential. Any failure is ErrBadProof.
func (h DeviceHello) Verify(credential []byte) error {
	if !devicekey.ValidSignKey(h.Sign) {
		return fmt.Errorf("%w: signing key", ErrBadProof)
	}
	if names.ValidName(h.Name) != nil {
		return fmt.Errorf("%w: name", ErrBadProof)
	}
	d := sha256.Sum256(credential)
	if !devicekey.Verify(h.Sign, loginDomain, d[:], h.Proof) {
		return ErrBadProof
	}
	return nil
}

// deviceTokenPrefix starts every device token; 32 random bytes in unpadded
// base64url follow it.
const deviceTokenPrefix = "fdt_"

// ValidDeviceToken reports whether s is "fdt_" followed by the 43-character
// unpadded base64url form of 32 bytes.
func ValidDeviceToken(s string) bool {
	rest, ok := strings.CutPrefix(s, deviceTokenPrefix)
	if !ok || len(rest) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	return err == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == rest
}
