// Package pairing approves a new device for an account by a short
// authentication string (SAS) with commitment. The new device (the joiner)
// commits to its identity and a nonce before it sees the approving device's
// offer, so a relay in the middle gets one guess at the 6-digit SAS per
// attempt. Each side runs once per user-initiated attempt and stops for
// good at the first error.
package pairing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/internal/wire"
	"falar.dev/falar/protocol/names"
)

// MaxGrant caps the grant plaintext: a chain at chain.MaxChainBytes in
// base64, plus JSON and base64 padding overhead per link, plus slack.
const MaxGrant = chain.MaxChainBytes/3*4 + chain.MaxLinks*64 + 64<<10

const (
	commitDomain     = "falar-pair-commit-v1"
	sasSalt          = "falar-pair-sas-v1"
	transcriptDomain = "falar-pair-transcript-v1"
	grantInfoDomain  = "falar-pair-grant-v1"
	grantSigDomain   = "falar-pair-grant-sig-v1"

	// sealOverhead is what hpke.Seal adds with MLKEM768X25519 and
	// ChaCha20Poly1305: the 1120-byte encapsulated key and the 16-byte tag.
	sealOverhead = 1120 + 16
)

var (
	ErrCommitMismatch = errors.New("pairing: reveal does not match the commitment")
	ErrSASMismatch    = errors.New("pairing: short authentication string does not match")
	ErrState          = errors.New("pairing: call out of order or after a failure")
	ErrBadGrant       = errors.New("pairing: invalid grant")
	ErrBadIdentity    = errors.New("pairing: invalid identity")
)

// Nonce is a pairing nonce. Its text form is standard base64.
type Nonce [32]byte

// Commitment is the joiner's commitment to its identity and nonce. Its text
// form is standard base64.
type Commitment [32]byte

func (n Nonce) MarshalText() ([]byte, error) {
	return wire.MarshalBase64(n[:])
}

func (n *Nonce) UnmarshalText(text []byte) error {
	return wire.UnmarshalBase64(n[:], text, "pairing: invalid nonce text")
}

func (c Commitment) MarshalText() ([]byte, error) {
	return wire.MarshalBase64(c[:])
}

func (c *Commitment) UnmarshalText(text []byte) error {
	return wire.UnmarshalBase64(c[:], text, "pairing: invalid commitment text")
}

// Identity is what a device shows of itself during pairing. Enc is
// optional for an approver because the recovery key has none.
type Identity struct {
	Sign ed25519.PublicKey   `json:"sign"`
	Enc  devicekey.EncPublic `json:"enc,omitempty"`
	Name string              `json:"name"`
}

// Validate checks the signing key, the encryption key when present or
// required, and the name, which follows the chain's rule for device names
// (names.ValidName).
func (i Identity) Validate(requireEnc bool) error {
	if !devicekey.ValidSignKey(i.Sign) {
		return fmt.Errorf("%w: signing key", ErrBadIdentity)
	}
	if len(i.Enc) > 0 || requireEnc {
		if _, err := i.Enc.HPKE(); err != nil {
			return fmt.Errorf("%w: encryption key", ErrBadIdentity)
		}
	}
	if names.ValidName(i.Name) != nil {
		return fmt.Errorf("%w: name", ErrBadIdentity)
	}
	return nil
}

func cloneIdentity(i Identity) Identity {
	return Identity{Sign: bytes.Clone(i.Sign), Enc: bytes.Clone(i.Enc), Name: i.Name}
}

// Commit is the joiner's first message.
type Commit struct {
	C Commitment `json:"c"`
}

// Offer is the approver's answer to a Commit: its identity, its nonce and
// its view of the chain.
type Offer struct {
	Approver Identity   `json:"approver"`
	Nonce    Nonce      `json:"nonce"`
	Genesis  chain.Hash `json:"genesis"`
	HeadSeq  uint64     `json:"head_seq"`
	Head     chain.Hash `json:"head"`
}

// Reveal opens the joiner's commitment.
type Reveal struct {
	Joiner Identity `json:"joiner"`
	Nonce  Nonce    `json:"nonce"`
}

// Grant carries the chain, ending in the joiner's add link, sealed to the
// joiner and signed by the approver, both bound to the pairing transcript.
type Grant struct {
	Sealed []byte `json:"sealed"`
	Sig    []byte `json:"sig"`
}

// grantPlain is the grant plaintext.
type grantPlain struct {
	Links []chain.Link `json:"links"`
}

func idBytes(i Identity) []byte {
	return wire.LengthPrefixed(i.Sign, i.Enc, []byte(i.Name))
}

// offerBytes is idBytes(Approver) || Nonce || Genesis || u64(HeadSeq) || Head.
func offerBytes(o Offer) []byte {
	b := idBytes(o.Approver)
	b = append(b, o.Nonce[:]...)
	b = append(b, o.Genesis[:]...)
	b = binary.BigEndian.AppendUint64(b, o.HeadSeq)
	return append(b, o.Head[:]...)
}

func commitment(joiner Identity, n Nonce) Commitment {
	return sha256.Sum256(wire.Domain(commitDomain, idBytes(joiner), n[:]))
}

func transcript(c Commitment, o Offer, joiner Identity, n Nonce) [32]byte {
	return sha256.Sum256(wire.Domain(transcriptDomain, c[:], offerBytes(o), idBytes(joiner), n[:]))
}

// SAS returns the 6-digit string both devices derive from the joiner's
// identity, the offer and both nonces.
func SAS(joiner Identity, o Offer, joinerNonce Nonce) string {
	return fmt.Sprintf("%06d", sasValue(joiner, o, joinerNonce))
}

func sasValue(joiner Identity, o Offer, joinerNonce Nonce) uint64 {
	secret := append(joinerNonce[:], o.Nonce[:]...)
	info := string(append(idBytes(joiner), offerBytes(o)...))
	k, err := hkdf.Key(sha256.New, secret, []byte(sasSalt), info, 8)
	if err != nil {
		// hkdf.Key fails only for outputs over 255 blocks or, in FIPS
		// 140-only mode, secrets under 112 bits; this secret is 512 bits.
		panic("pairing: " + err.Error())
	}
	return binary.BigEndian.Uint64(k) % 1_000_000
}

// sealGrant seals plain to the joiner's key and signs T || sealed.
func sealGrant(signer *devicekey.Signer, to devicekey.EncPublic, tr [32]byte, plain []byte) (Grant, error) {
	pub, err := to.HPKE()
	if err != nil {
		return Grant{}, fmt.Errorf("pairing: joiner key: %w", err)
	}
	sealed, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), wire.Domain(grantInfoDomain, tr[:]), plain)
	if err != nil {
		return Grant{}, fmt.Errorf("pairing: seal grant: %w", err)
	}
	return Grant{Sealed: sealed, Sig: signer.Sign(grantSigDomain, grantSigInput(tr, sealed))}, nil
}

// grantSigInput is T || sealed; Sign adds the domain.
func grantSigInput(tr [32]byte, sealed []byte) []byte {
	return append(tr[:], sealed...)
}

// checkGrantSig checks the size of g.Sealed and then the approver's
// signature over T || sealed.
func checkGrantSig(approver ed25519.PublicKey, tr [32]byte, g Grant) error {
	if len(g.Sealed) > MaxGrant+sealOverhead {
		return fmt.Errorf("sealed grant is %d bytes", len(g.Sealed))
	}
	if !devicekey.Verify(approver, grantSigDomain, grantSigInput(tr, g.Sealed), g.Sig) {
		return errors.New("signature does not verify under the approver's key")
	}
	return nil
}

// VerifyGrantSig recomputes the transcript T from the pairing messages and
// checks the grant's size and signature under the offer's approver key, as
// the joiner does before opening it. It lets a relay, which cannot open the
// grant, refuse one the joiner would reject at that check. Any failure is
// ErrBadGrant.
func VerifyGrantSig(c Commit, o Offer, r Reveal, g Grant) error {
	if err := checkGrantSig(o.Approver.Sign, transcript(c.C, o, r.Joiner, r.Nonce), g); err != nil {
		return fmt.Errorf("%w: %v", ErrBadGrant, err)
	}
	return nil
}

// decodeGrant parses the grant plaintext, which must be exactly the bytes
// json.Marshal produces for it. chain.Link has no canonical decoder of its
// own, and its byte fields go through encoding/json's lenient base64, so
// only the re-encoding comparison rejects aliases. The links are decoded one
// at a time and counted, so a plaintext of many tiny elements is refused at
// chain.MaxLinks instead of being decoded whole.
func decodeGrant(plain []byte) ([]chain.Link, error) {
	if len(plain) > MaxGrant {
		return nil, fmt.Errorf("plaintext is %d bytes", len(plain))
	}
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	for _, want := range []json.Token{json.Delim('{'), "links", json.Delim('[')} {
		if tok, err := dec.Token(); err != nil || tok != want {
			return nil, errors.New("not a links object")
		}
	}
	var links []chain.Link
	for dec.More() {
		if len(links) == chain.MaxLinks {
			return nil, fmt.Errorf("%w: more than %d", chain.ErrTooManyLinks, chain.MaxLinks)
		}
		var l chain.Link
		if err := dec.Decode(&l); err != nil {
			return nil, err
		}
		links = append(links, l)
	}
	for _, want := range []json.Token{json.Delim(']'), json.Delim('}')} {
		if tok, err := dec.Token(); err != nil || tok != want {
			return nil, errors.New("not a links object")
		}
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	re, err := json.Marshal(grantPlain{Links: links})
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(re, plain) {
		return nil, errors.New("not in canonical form")
	}
	return links, nil
}

// fsm runs each step of a pairing side once and in order. Any error,
// including a call out of order, ends the side for good.
type fsm struct {
	mu     sync.Mutex
	step   int
	failed bool
}

func (m *fsm) run(at int, f func() error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failed || m.step != at {
		m.failed = true
		return ErrState
	}
	if err := f(); err != nil {
		m.failed = true
		return err
	}
	m.step++
	return nil
}

// Joiner is the new device's side: Reveal, Confirm, Accept, each once.
type Joiner struct {
	fsm
	self    Identity
	nonce   Nonce
	commit  Commitment
	offer   Offer
	tr      [32]byte
	sas     string
	genesis *chain.Hash
}

const (
	joinerReveal = iota
	joinerConfirm
	joinerAccept
)

// NewJoiner starts a pairing for self, which must carry an encryption key.
func NewJoiner(self Identity) (*Joiner, Commit, error) {
	if err := self.Validate(true); err != nil {
		return nil, Commit{}, err
	}
	j := &Joiner{self: cloneIdentity(self)}
	if _, err := rand.Read(j.nonce[:]); err != nil {
		return nil, Commit{}, fmt.Errorf("pairing: nonce: %w", err)
	}
	j.commit = commitment(j.self, j.nonce)
	return j, Commit{C: j.commit}, nil
}

// RequireGenesis makes Reveal refuse an offer for any chain other than the
// one whose first link hashes to g. A device that pairs again into its
// account calls it before Reveal, so it never joins another chain.
func (j *Joiner) RequireGenesis(g chain.Hash) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.genesis = &g
}

// Reveal answers the approver's offer by opening the commitment.
func (j *Joiner) Reveal(o Offer) (Reveal, error) {
	var r Reveal
	err := j.run(joinerReveal, func() error {
		if err := o.Approver.Validate(false); err != nil {
			return err
		}
		if j.genesis != nil && o.Genesis != *j.genesis {
			return fmt.Errorf("%w: offer names another chain", ErrBadIdentity)
		}
		j.offer = o
		j.offer.Approver = cloneIdentity(o.Approver)
		j.tr = transcript(j.commit, j.offer, j.self, j.nonce)
		j.sas = SAS(j.self, j.offer, j.nonce)
		r = Reveal{Joiner: cloneIdentity(j.self), Nonce: j.nonce}
		return nil
	})
	return r, err
}

// Confirm checks the digits the user typed from the approving device. Any
// difference, including whitespace, ends the attempt, so callers check the
// input is 6 digits before calling.
func (j *Joiner) Confirm(typed string) error {
	return j.run(joinerConfirm, func() error {
		if subtle.ConstantTimeCompare([]byte(typed), []byte(j.sas)) != 1 {
			return ErrSASMismatch
		}
		return nil
	})
}

// Accept opens the grant with enc, the private half of the joiner's
// encryption key, and returns the verified chain pinned to the offer it
// confirmed. Any failure is ErrBadGrant.
func (j *Joiner) Accept(g Grant, enc *devicekey.EncKey, now time.Time) (*chain.State, []chain.Link, error) {
	var (
		s     *chain.State
		links []chain.Link
	)
	err := j.run(joinerAccept, func() error {
		var err error
		s, links, err = j.accept(g, enc, now)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBadGrant, err)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return s, links, nil
}

func (j *Joiner) accept(g Grant, enc *devicekey.EncKey, now time.Time) (*chain.State, []chain.Link, error) {
	if enc == nil || !bytes.Equal(enc.Public(), j.self.Enc) {
		return nil, nil, errors.New("decryption key is not the joiner's")
	}
	if err := checkGrantSig(j.offer.Approver.Sign, j.tr, g); err != nil {
		return nil, nil, err
	}
	plain, err := hpke.Open(enc.HPKE(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), wire.Domain(grantInfoDomain, j.tr[:]), g.Sealed)
	if err != nil {
		return nil, nil, errors.New("decryption failed")
	}
	links, err := decodeGrant(plain)
	if err != nil {
		return nil, nil, err
	}
	o := j.offer
	s, err := chain.Verify(links, chain.Pin{Genesis: o.Genesis, Seq: o.HeadSeq, Head: o.Head}, now)
	if err != nil {
		return nil, nil, err
	}
	// chain.Verify ignores the pinned head at seq 0.
	if h, _ := s.HashAt(o.HeadSeq); h != o.Head {
		return nil, nil, errors.New("chain does not contain the offered head")
	}
	// Other devices may append between the offer and the add, so the add
	// may land past head_seq + 1; check 8 requires it to be the last link.
	if s.Seq() <= o.HeadSeq {
		return nil, nil, fmt.Errorf("chain ends at %d, not past the offered head", s.Seq())
	}
	approver := devicekey.IDFromSignKey(o.Approver.Sign)
	if e, ok := s.Device(approver); !ok || !bytes.Equal(e.Sign, o.Approver.Sign) || e.Restricted {
		return nil, nil, errors.New("approver is not an active unrestricted entry")
	}
	b, err := links[len(links)-1].Body()
	if err != nil {
		return nil, nil, err
	}
	d := b.Device
	if b.Type != chain.TypeAdd || d == nil || d.Kind != chain.KindDevice || b.Signer != approver ||
		!bytes.Equal(d.Sign, j.self.Sign) || !bytes.Equal(d.Enc, j.self.Enc) || d.Name != j.self.Name {
		return nil, nil, errors.New("last link is not the approver adding this device")
	}
	return s, links, nil
}

// Approver is the approving device's side: Check, AddLink, Grant, each once.
type Approver struct {
	fsm
	signer  *devicekey.Signer
	state   *chain.State
	commit  Commitment
	offer   Offer
	joiner  Identity
	tr      [32]byte
	addHash chain.Hash
}

const (
	approverCheck = iota
	approverAddLink
	approverGrant
)

// NewApprover answers the joiner's commit. me must be self's identity and
// self an active unrestricted entry of s, whose head the offer carries.
func NewApprover(self *devicekey.Signer, me Identity, s *chain.State, c Commit) (*Approver, Offer, error) {
	if self == nil || s == nil {
		return nil, Offer{}, fmt.Errorf("%w: no signer or chain", ErrBadIdentity)
	}
	if err := me.Validate(false); err != nil {
		return nil, Offer{}, err
	}
	if !bytes.Equal(me.Sign, self.PublicKey()) {
		return nil, Offer{}, fmt.Errorf("%w: identity is not the signer's", ErrBadIdentity)
	}
	if e, ok := s.Device(self.ID()); !ok || e.Restricted {
		return nil, Offer{}, fmt.Errorf("%w: signer is not an active unrestricted entry", ErrBadIdentity)
	}
	a := &Approver{signer: self, state: s.Clone(), commit: c.C}
	a.offer = Offer{Approver: cloneIdentity(me), Genesis: a.state.Genesis(), HeadSeq: a.state.Seq(), Head: a.state.Head()}
	if _, err := rand.Read(a.offer.Nonce[:]); err != nil {
		return nil, Offer{}, fmt.Errorf("pairing: nonce: %w", err)
	}
	o := a.offer
	o.Approver = cloneIdentity(me)
	return a, o, nil
}

// Check verifies the reveal against the commitment and returns the SAS for
// the approving device to show.
func (a *Approver) Check(r Reveal) (string, error) {
	var sas string
	err := a.run(approverCheck, func() error {
		if err := r.Joiner.Validate(true); err != nil {
			return err
		}
		c := commitment(r.Joiner, r.Nonce)
		if subtle.ConstantTimeCompare(c[:], a.commit[:]) != 1 {
			return ErrCommitMismatch
		}
		a.joiner = cloneIdentity(r.Joiner)
		a.tr = transcript(a.commit, a.offer, a.joiner, r.Nonce)
		sas = SAS(a.joiner, a.offer, r.Nonce)
		return nil
	})
	return sas, err
}

// AddLink returns the link adding the revealed joiner on top of cur, the
// approver's chain as it stands now, for the caller to upload to the relay.
// It is called only after the user confirmed on this device that the
// joiner accepted the SAS. Other devices may have appended since the
// offer, so cur may be ahead of it; it must have the offered genesis and
// the offered head at its seq (else ErrState), and the approver must still
// be an active unrestricted entry of it (else ErrBadIdentity).
func (a *Approver) AddLink(cur *chain.State, now time.Time) (chain.Link, error) {
	var l chain.Link
	err := a.run(approverAddLink, func() error {
		if cur == nil || cur.Genesis() != a.offer.Genesis {
			return fmt.Errorf("%w: chain is not the offered one", ErrState)
		}
		if h, ok := cur.HashAt(a.offer.HeadSeq); !ok || h != a.offer.Head {
			return fmt.Errorf("%w: chain does not extend the offered head", ErrState)
		}
		if e, ok := cur.Device(a.signer.ID()); !ok || e.Restricted {
			return fmt.Errorf("%w: signer is not an active unrestricted entry", ErrBadIdentity)
		}
		d := chain.Device{Sign: bytes.Clone(a.joiner.Sign), Enc: bytes.Clone(a.joiner.Enc), Name: a.joiner.Name, Kind: chain.KindDevice}
		var err error
		l, err = chain.Append(cur, a.signer, chain.Body{Type: chain.TypeAdd, Device: &d}, now)
		if err != nil {
			return err
		}
		a.addHash = l.Hash()
		return nil
	})
	return l, err
}

// Grant seals accepted, the chain as the relay accepted it, to the joiner.
// accepted must verify from this device's view of the chain at the offer
// and end with exactly the link AddLink returned. Any failure is ErrBadGrant.
func (a *Approver) Grant(accepted []chain.Link, now time.Time) (Grant, error) {
	var g Grant
	err := a.run(approverGrant, func() error {
		var err error
		g, err = a.grant(accepted, now)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBadGrant, err)
		}
		return nil
	})
	return g, err
}

func (a *Approver) grant(accepted []chain.Link, now time.Time) (Grant, error) {
	pin := chain.Pin{Genesis: a.state.Genesis(), Seq: a.state.Seq(), Head: a.state.Head()}
	if _, err := chain.Verify(accepted, pin, now); err != nil {
		return Grant{}, err
	}
	if accepted[len(accepted)-1].Hash() != a.addHash {
		return Grant{}, errors.New("accepted chain does not end with the add link")
	}
	plain, err := json.Marshal(grantPlain{Links: accepted})
	if err != nil {
		return Grant{}, err
	}
	if len(plain) > MaxGrant {
		return Grant{}, fmt.Errorf("plaintext is %d bytes", len(plain))
	}
	return sealGrant(a.signer, a.joiner.Enc, a.tr, plain)
}
