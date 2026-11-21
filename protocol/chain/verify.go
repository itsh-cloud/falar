package chain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"falar.dev/falar/protocol/devicekey"
)

// recoveryName is the name of the recovery entry a genesis link creates.
const recoveryName = "recovery"

var errNilArg = errors.New("chain: nil state or signer")

// Pin is a device's trusted view of its chain. Seq == 0 pins the genesis only.
type Pin struct {
	Genesis Hash
	Seq     uint64
	Head    Hash
}

// NewGenesis creates the first link of an account's chain, signed by the
// first device and co-signed by the recovery key.
func NewGenesis(account string, first *devicekey.Signer, firstEnc devicekey.EncPublic, firstName string, recovery *devicekey.Signer, now time.Time) (Link, error) {
	if first == nil || recovery == nil {
		return Link{}, errNilArg
	}
	b := Body{
		V: Version, Type: TypeGenesis, Account: account, Signer: first.ID(), Time: linkTime(now, time.Time{}),
		Device:   &Device{Sign: first.PublicKey(), Enc: bytes.Clone(firstEnc), Name: firstName, Kind: KindDevice},
		Recovery: &Device{Sign: recovery.PublicKey(), Name: recoveryName, Kind: KindRecovery},
	}
	return new(State).build(b, first, recovery, now)
}

// Append builds the next link of s from b, signed by signer. It fills V,
// Seq, Prev, Account, Signer, and Time = max(now, previous link's Time),
// truncated to the second, and returns an error for any link Apply would
// refuse. s is not changed.
func Append(s *State, signer *devicekey.Signer, b Body, now time.Time) (Link, error) {
	if s == nil || signer == nil {
		return Link{}, errNilArg
	}
	return s.build(s.fill(b, signer, now), signer, nil, now)
}

// AppendRecovery builds the add link that makes newRecovery the account's
// recovery key, co-signed by it. The current recovery entry becomes
// inactive once the link is applied.
func AppendRecovery(s *State, signer *devicekey.Signer, newRecovery *devicekey.Signer, name string, now time.Time) (Link, error) {
	if s == nil || signer == nil || newRecovery == nil {
		return Link{}, errNilArg
	}
	b := Body{Type: TypeAdd, Device: &Device{Sign: newRecovery.PublicKey(), Name: name, Kind: KindRecovery}}
	return s.build(s.fill(b, signer, now), signer, newRecovery, now)
}

func (s *State) fill(b Body, signer *devicekey.Signer, now time.Time) Body {
	b.V = Version
	b.Seq = 0
	if len(s.hashes) > 0 {
		b.Seq = s.Seq() + 1
	}
	b.Prev = s.Head()
	b.Account = s.account
	b.Signer = signer.ID()
	b.Time = linkTime(now, s.last)
	return b
}

func linkTime(now, prev time.Time) time.Time {
	t := now.UTC().Truncate(time.Second)
	if t.Before(prev) {
		return prev
	}
	return t
}

func (s *State) build(b Body, signer, cosigner *devicekey.Signer, now time.Time) (Link, error) {
	p, err := json.Marshal(b)
	if err != nil {
		return Link{}, fmt.Errorf("chain: encode link: %w", err)
	}
	l := Link{Payload: p, Sig: signer.Sign(sigDomain, p)}
	if cosigner != nil {
		l.CoSig = cosigner.Sign(coSigDomain, p)
	}
	if _, err := s.check(l, now); err != nil {
		return Link{}, err
	}
	return l, nil
}

// checkCaps enforces the chain limits before any link is decoded.
func checkCaps(links []Link) error {
	if len(links) == 0 {
		return ErrEmpty
	}
	if len(links) > MaxLinks {
		return fmt.Errorf("%w: %d", ErrTooManyLinks, len(links))
	}
	total := 0
	for _, l := range links {
		total += l.size()
		if total > MaxChainBytes {
			return ErrChainTooLarge
		}
	}
	return nil
}

func applyAll(links []Link, now time.Time) (*State, error) {
	s := new(State)
	for i, l := range links {
		if err := s.Apply(l, now); err != nil {
			return nil, fmt.Errorf("link %d: %w", i, err)
		}
	}
	return s, nil
}

// Verify checks a whole chain from its first link against pin.
// ErrGenesisMismatch means a different chain, which callers treat as an
// account reset, not a fork.
func Verify(links []Link, pin Pin, now time.Time) (*State, error) {
	if err := checkCaps(links); err != nil {
		return nil, err
	}
	if links[0].Hash() != pin.Genesis {
		return nil, ErrGenesisMismatch
	}
	s, err := applyAll(links, now)
	if err != nil {
		return nil, err
	}
	if pin.Seq > 0 {
		if s.Seq() < pin.Seq {
			return nil, fmt.Errorf("%w: chain ends at %d, pinned %d", ErrRollback, s.Seq(), pin.Seq)
		}
		if h, _ := s.HashAt(pin.Seq); h != pin.Head {
			return nil, fmt.Errorf("%w: at %d", ErrFork, pin.Seq)
		}
	}
	return s, nil
}

// VerifyRecovery checks a whole chain for a device recovering without a pin:
// recovery must be the active recovery entry at the head. The genesis
// co-signature binds the chain to the recovery key from its first link.
func VerifyRecovery(links []Link, recovery ed25519.PublicKey, now time.Time) (*State, error) {
	if err := checkCaps(links); err != nil {
		return nil, err
	}
	s, err := applyAll(links, now)
	if err != nil {
		return nil, err
	}
	e, ok := s.entries[devicekey.IDFromSignKey(recovery)]
	if !ok || e.Kind != KindRecovery || !bytes.Equal(e.Sign, recovery) {
		return nil, ErrNotRecovery
	}
	return s, nil
}

// ProveFork returns k when branch is a validly signed continuation of
// local[:k] whose first link differs from local[k]: two conflicting links
// at the same position of the same chain. local is the device's own
// verified chain and branch the links the relay supplied for a claimed
// head. Every other case returns ErrNoFork, which wraps no other sentinel so
// a failed proof is never mistaken for a reset or a verified fork.
func ProveFork(local []Link, branch []Link, now time.Time) (uint64, error) {
	noFork := func(reason any) (uint64, error) { return 0, fmt.Errorf("%w: %v", ErrNoFork, reason) }
	if len(local) == 0 || len(branch) == 0 {
		return noFork("empty chain or branch")
	}
	if len(branch) > MaxLinks {
		return noFork(ErrTooManyLinks)
	}
	if len(branch[0].Payload) > MaxPayload {
		return noFork(ErrPayloadTooLarge)
	}
	b, err := decodeBody(branch[0].Payload)
	if err != nil {
		return noFork(err)
	}
	k := b.Seq
	if k == 0 || k >= uint64(len(local)) {
		return noFork("branch does not start inside the local chain")
	}
	joined := make([]Link, 0, int(k)+len(branch))
	joined = append(joined, local[:k]...)
	joined = append(joined, branch...)
	if _, err := Verify(joined, Pin{Genesis: local[0].Hash()}, now); err != nil {
		return noFork(err)
	}
	if branch[0].Hash() == local[k].Hash() {
		return noFork("branch matches the local chain")
	}
	return k, nil
}
