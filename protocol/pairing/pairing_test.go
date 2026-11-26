package pairing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

var t0 = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

func newSigner(t testing.TB) *devicekey.Signer {
	t.Helper()
	seed, err := devicekey.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	return devicekey.NewSigner(seed)
}

type device struct {
	signer *devicekey.Signer
	enc    *devicekey.EncKey
	id     Identity
}

func newDevice(t testing.TB, name string) device {
	t.Helper()
	s := newSigner(t)
	e, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	return device{signer: s, enc: e, id: Identity{Sign: s.PublicKey(), Enc: e.Public(), Name: name}}
}

// account is a chain whose genesis is signed by approver; with headSeq 1 a
// second device, other, is added at seq 1.
type account struct {
	links    []chain.Link
	state    *chain.State
	approver device
	other    device
	recovery *devicekey.Signer
}

func newAccount(t *testing.T, headSeq uint64) *account {
	t.Helper()
	a := &account{approver: newDevice(t, "laptop"), recovery: newSigner(t)}
	g, err := chain.NewGenesis("acct", a.approver.signer, a.approver.enc.Public(), "laptop", a.recovery, t0)
	if err != nil {
		t.Fatal(err)
	}
	a.links = []chain.Link{g}
	a.state, err = chain.Verify(a.links, chain.Pin{Genesis: g.Hash()}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if headSeq > 0 {
		a.other = newDevice(t, "desktop")
		l := addLink(t, a.state, a.approver.signer, a.other.id)
		if err := a.state.Apply(l, t0); err != nil {
			t.Fatal(err)
		}
		a.links = append(a.links, l)
	}
	return a
}

func addLink(t *testing.T, s *chain.State, by *devicekey.Signer, d Identity) chain.Link {
	t.Helper()
	l, err := chain.Append(s, by, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: d.Sign, Enc: d.Enc, Name: d.Name, Kind: chain.KindDevice}}, t0)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// with returns the account's links followed by extra, without changing the account.
func (a *account) with(extra ...chain.Link) []chain.Link {
	return append(slices.Clone(a.links), extra...)
}

type session struct {
	acct   *account
	joiner device
	j      *Joiner
	a      *Approver
	offer  Offer
	reveal Reveal
	sas    string
}

// start runs a pairing with the account's first device as approver up to
// the approver showing the SAS.
func start(t *testing.T, acct *account) *session {
	t.Helper()
	return startWith(t, acct, acct.approver.signer, acct.approver.id, newDevice(t, "server"))
}

func startWith(t *testing.T, acct *account, signer *devicekey.Signer, me Identity, joiner device) *session {
	t.Helper()
	s := &session{acct: acct, joiner: joiner}
	j, c, err := NewJoiner(joiner.id)
	if err != nil {
		t.Fatal(err)
	}
	a, o, err := NewApprover(signer, me, acct.state, c)
	if err != nil {
		t.Fatal(err)
	}
	r, err := j.Reveal(o)
	if err != nil {
		t.Fatal(err)
	}
	sas, err := a.Check(r)
	if err != nil {
		t.Fatal(err)
	}
	s.j, s.a, s.offer, s.reveal, s.sas = j, a, o, r, sas
	return s
}

func (s *session) confirm(t *testing.T) {
	t.Helper()
	if err := s.j.Confirm(s.sas); err != nil {
		t.Fatal(err)
	}
}

// approve runs the approver's AddLink and Grant as if the relay accepted
// the add link.
func (s *session) approve(t *testing.T) (chain.Link, Grant) {
	t.Helper()
	l, err := s.a.AddLink(s.acct.state, t0)
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.a.Grant(s.acct.with(l), t0)
	if err != nil {
		t.Fatal(err)
	}
	return l, g
}

func marshalGrant(t testing.TB, links []chain.Link) []byte {
	t.Helper()
	b, err := json.Marshal(grantPlain{Links: links})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// forge seals plain to the joiner under this session's transcript, signed by by.
func (s *session) forge(t *testing.T, by *devicekey.Signer, plain []byte) Grant {
	t.Helper()
	g, err := sealGrant(by, s.joiner.id.Enc, s.j.tr, plain)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// expectBadGrant confirms, then checks that g is refused for good.
func (s *session) expectBadGrant(t *testing.T, g Grant) {
	t.Helper()
	s.confirm(t)
	if _, _, err := s.j.Accept(g, s.joiner.enc, t0); !errors.Is(err, ErrBadGrant) {
		t.Fatalf("Accept: got %v, want ErrBadGrant", err)
	}
	if _, _, err := s.j.Accept(g, s.joiner.enc, t0); !errors.Is(err, ErrState) {
		t.Fatalf("Accept after failure: got %v, want ErrState", err)
	}
}

func TestPairingHappyPath(t *testing.T) {
	for _, headSeq := range []uint64{0, 1} {
		t.Run(fmt.Sprintf("head %d", headSeq), func(t *testing.T) {
			acct := newAccount(t, headSeq)
			s := start(t, acct)
			if s.offer.Genesis != acct.state.Genesis() || s.offer.HeadSeq != headSeq || s.offer.Head != acct.state.Head() {
				t.Fatalf("offer chain view %+v does not match the approver's state", s.offer)
			}
			s.confirm(t)
			add, g := s.approve(t)

			// The grant layout, rebuilt from docs/protocol.md section 8.2.
			sigMsg := append(s.j.tr[:], g.Sealed...)
			if !devicekey.Verify(acct.approver.id.Sign, "falar-pair-grant-sig-v1", sigMsg, g.Sig) {
				t.Fatal("grant signature is not Sign(grant-sig domain, T || sealed)")
			}
			plain, err := hpke.Open(s.joiner.enc.HPKE(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), append([]byte("falar-pair-grant-v1\x00"), s.j.tr[:]...), g.Sealed)
			if err != nil {
				t.Fatalf("grant does not open with the grant info: %v", err)
			}
			if !bytes.Equal(plain, marshalGrant(t, acct.with(add))) {
				t.Fatal("grant plaintext is not the canonical {\"links\":[...]}")
			}

			st, links, err := s.j.Accept(g, s.joiner.enc, t0)
			if err != nil {
				t.Fatal(err)
			}
			if st.Genesis() != s.offer.Genesis || st.Seq() != headSeq+1 {
				t.Fatalf("state at genesis %x seq %d", st.Genesis(), st.Seq())
			}
			if h, _ := st.HashAt(headSeq); h != s.offer.Head {
				t.Fatal("state does not contain the offered head")
			}
			if len(links) != int(headSeq)+2 || links[len(links)-1].Hash() != add.Hash() {
				t.Fatal("returned links are not the accepted chain")
			}
			e, ok := st.Device(s.joiner.signer.ID())
			if !ok || !bytes.Equal(e.Sign, s.joiner.id.Sign) || !bytes.Equal(e.InitialEnc, s.joiner.id.Enc) ||
				e.Name != "server" || e.Kind != chain.KindDevice || e.AddedBy != acct.approver.signer.ID() {
				t.Fatalf("joiner entry %+v", e)
			}
			if _, ok := st.Device(acct.approver.signer.ID()); !ok {
				t.Fatal("approver missing from the joiner's state")
			}
			if _, _, err := s.j.Accept(g, s.joiner.enc, t0); !errors.Is(err, ErrState) {
				t.Fatalf("second Accept: %v", err)
			}
			if _, err := s.a.Grant(acct.with(add), t0); !errors.Is(err, ErrState) {
				t.Fatalf("second Grant: %v", err)
			}
		})
	}
	t.Run("recovery approves", func(t *testing.T) {
		acct := newAccount(t, 0)
		me := Identity{Sign: acct.recovery.PublicKey(), Name: "recovery"}
		s := startWith(t, acct, acct.recovery, me, newDevice(t, "server"))
		s.confirm(t)
		_, g := s.approve(t)
		st, _, err := s.j.Accept(g, s.joiner.enc, t0)
		if err != nil {
			t.Fatal(err)
		}
		if e, ok := st.Device(s.joiner.signer.ID()); !ok || e.AddedBy != acct.recovery.ID() {
			t.Fatalf("joiner entry %+v", e)
		}
	})
}

func TestAcceptBeforeConfirm(t *testing.T) {
	s := start(t, newAccount(t, 1))
	_, g := s.approve(t)
	if _, _, err := s.j.Accept(g, s.joiner.enc, t0); !errors.Is(err, ErrState) {
		t.Fatalf("Accept before Confirm: got %v, want ErrState", err)
	}
	if err := s.j.Confirm(s.sas); !errors.Is(err, ErrState) {
		t.Fatalf("Confirm after the refused Accept: got %v, want ErrState", err)
	}
	if _, _, err := s.j.Accept(g, s.joiner.enc, t0); !errors.Is(err, ErrState) {
		t.Fatalf("Accept again: got %v, want ErrState", err)
	}
}

func TestConfirmMismatchAborts(t *testing.T) {
	acct := newAccount(t, 1)
	for name, typed := range map[string]func(sas string) string{
		"other number":  func(sas string) string { return fmt.Sprintf("%06d", (atoi(sas)+1)%1_000_000) },
		"short":         func(sas string) string { return sas[:5] },
		"trailing":      func(sas string) string { return sas + "\n" },
		"leading space": func(sas string) string { return " " + sas },
		"empty":         func(string) string { return "" },
	} {
		t.Run(name, func(t *testing.T) {
			s := start(t, acct)
			if err := s.j.Confirm(typed(s.sas)); !errors.Is(err, ErrSASMismatch) {
				t.Fatalf("got %v, want ErrSASMismatch", err)
			}
			if err := s.j.Confirm(s.sas); !errors.Is(err, ErrState) {
				t.Fatalf("Confirm with the right SAS after a mismatch: got %v, want ErrState", err)
			}
			_, g := s.approve(t)
			if _, _, err := s.j.Accept(g, s.joiner.enc, t0); !errors.Is(err, ErrState) {
				t.Fatalf("Accept after a mismatch: got %v, want ErrState", err)
			}
		})
	}
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

func TestRevealMismatchesCommit(t *testing.T) {
	acct := newAccount(t, 1)
	other := newDevice(t, "other")
	for name, change := range map[string]func(r *Reveal){
		"sign":  func(r *Reveal) { r.Joiner.Sign = other.id.Sign },
		"enc":   func(r *Reveal) { r.Joiner.Enc = other.id.Enc },
		"name":  func(r *Reveal) { r.Joiner.Name = "servers" },
		"nonce": func(r *Reveal) { r.Nonce[31] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			joiner := newDevice(t, "server")
			j, c, err := NewJoiner(joiner.id)
			if err != nil {
				t.Fatal(err)
			}
			a, o, err := NewApprover(acct.approver.signer, acct.approver.id, acct.state, c)
			if err != nil {
				t.Fatal(err)
			}
			r, err := j.Reveal(o)
			if err != nil {
				t.Fatal(err)
			}
			changed := r
			changed.Joiner = cloneIdentity(r.Joiner)
			change(&changed)
			if _, err := a.Check(changed); !errors.Is(err, ErrCommitMismatch) {
				t.Fatalf("got %v, want ErrCommitMismatch", err)
			}
			if _, err := a.Check(r); !errors.Is(err, ErrState) {
				t.Fatalf("Check with the committed reveal after a mismatch: got %v, want ErrState", err)
			}
			if _, err := a.AddLink(acct.state, t0); !errors.Is(err, ErrState) {
				t.Fatalf("AddLink after a mismatch: got %v, want ErrState", err)
			}
		})
	}
}

func TestOutOfOrder(t *testing.T) {
	acct := newAccount(t, 1)
	type step func(s *session) error
	reveal := func(s *session) error { _, err := s.j.Reveal(s.offer); return err }
	confirm := func(s *session) error { return s.j.Confirm(s.sas) }
	accept := func(s *session) error { _, _, err := s.j.Accept(Grant{}, s.joiner.enc, t0); return err }
	check := func(s *session) error { _, err := s.a.Check(s.reveal); return err }
	addLink := func(s *session) error { _, err := s.a.AddLink(s.acct.state, t0); return err }
	grant := func(s *session) error { _, err := s.a.Grant(acct.links, t0); return err }

	// fresh builds a session in which neither side has made its first call.
	fresh := func(t *testing.T) *session {
		s := &session{acct: acct, joiner: newDevice(t, "server")}
		j, c, err := NewJoiner(s.joiner.id)
		if err != nil {
			t.Fatal(err)
		}
		a, o, err := NewApprover(acct.approver.signer, acct.approver.id, acct.state, c)
		if err != nil {
			t.Fatal(err)
		}
		// The reveal and SAS a correct run would use, so a call made out of
		// order is the only fault.
		s.j, s.a, s.offer = j, a, o
		s.reveal = Reveal{Joiner: s.joiner.id, Nonce: j.nonce}
		s.sas = SAS(s.joiner.id, o, j.nonce)
		return s
	}
	cases := []struct {
		name string
		ok   []step // calls that succeed
		bad  []step // calls that then each return ErrState
	}{
		{"confirm first", nil, []step{confirm, reveal, confirm}},
		{"accept first", nil, []step{accept, reveal}},
		{"reveal twice", []step{reveal}, []step{reveal, confirm}},
		{"accept before confirm", []step{reveal}, []step{accept, confirm}},
		{"add link first", nil, []step{addLink, check}},
		{"grant first", nil, []step{grant, check}},
		{"grant before add link", []step{check}, []step{grant, addLink}},
		{"add link twice", []step{check, addLink}, []step{addLink, grant}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := fresh(t)
			for i, f := range c.ok {
				if err := f(s); err != nil {
					t.Fatalf("call %d: %v", i, err)
				}
			}
			for i, f := range c.bad {
				if err := f(s); !errors.Is(err, ErrState) {
					t.Fatalf("out-of-order call %d: got %v, want ErrState", i, err)
				}
			}
		})
	}
	t.Run("check twice", func(t *testing.T) {
		s := start(t, acct)
		if _, err := s.a.Check(s.reveal); !errors.Is(err, ErrState) {
			t.Fatalf("second Check: %v", err)
		}
		if _, err := s.a.AddLink(s.acct.state, t0); !errors.Is(err, ErrState) {
			t.Fatalf("AddLink after a second Check: %v", err)
		}
	})
	t.Run("confirm twice", func(t *testing.T) {
		s := start(t, acct)
		s.confirm(t)
		if err := s.j.Confirm(s.sas); !errors.Is(err, ErrState) {
			t.Fatalf("second Confirm: %v", err)
		}
		_, g := s.approve(t)
		if _, _, err := s.j.Accept(g, s.joiner.enc, t0); !errors.Is(err, ErrState) {
			t.Fatalf("Accept after a second Confirm: %v", err)
		}
	})
}

// badIdentities are hostile identities that must be refused without a panic.
func badIdentities(t *testing.T) map[string]Identity {
	good := newDevice(t, "x").id
	smallOrder := make(ed25519.PublicKey, 32)
	identity := make(ed25519.PublicKey, 32)
	identity[0] = 1
	identityHigh := slices.Clone(identity)
	identityHigh[31] = 0x80
	return map[string]Identity{
		"31-byte sign":      {Sign: good.Sign[:31], Enc: good.Enc, Name: "x"},
		"33-byte sign":      {Sign: append(slices.Clone(good.Sign), 0), Enc: good.Enc, Name: "x"},
		"nil sign":          {Enc: good.Enc, Name: "x"},
		"zero sign":         {Sign: smallOrder, Enc: good.Enc, Name: "x"},
		"identity sign":     {Sign: identity, Enc: good.Enc, Name: "x"},
		"identity sign alt": {Sign: identityHigh, Enc: good.Enc, Name: "x"},
		"short enc":         {Sign: good.Sign, Enc: good.Enc[:10], Name: "x"},
		"long name":         {Sign: good.Sign, Enc: good.Enc, Name: strings.Repeat("a", chain.MaxName+1)},
		"invalid utf-8":     {Sign: good.Sign, Enc: good.Enc, Name: "\xff"},
		"empty name":        {Sign: good.Sign, Enc: good.Enc, Name: ""},
		"escape in name":    {Sign: good.Sign, Enc: good.Enc, Name: "x\x1b[2K"},
	}
}

func TestOfferBadKeyNoPanic(t *testing.T) {
	acct := newAccount(t, 1)
	for name, bad := range badIdentities(t) {
		t.Run(name, func(t *testing.T) {
			s := &session{acct: acct, joiner: newDevice(t, "server")}
			j, c, err := NewJoiner(s.joiner.id)
			if err != nil {
				t.Fatal(err)
			}
			_, o, err := NewApprover(acct.approver.signer, acct.approver.id, acct.state, c)
			if err != nil {
				t.Fatal(err)
			}
			o.Approver = bad
			if _, err := j.Reveal(o); !errors.Is(err, ErrBadIdentity) {
				t.Fatalf("Reveal: got %v, want ErrBadIdentity", err)
			}
			if err := j.Confirm(SAS(s.joiner.id, o, Nonce{})); !errors.Is(err, ErrState) {
				t.Fatalf("Confirm after a refused offer: got %v, want ErrState", err)
			}
		})
		t.Run(name+" joiner", func(t *testing.T) {
			if _, _, err := NewJoiner(bad); !errors.Is(err, ErrBadIdentity) {
				t.Fatalf("NewJoiner: got %v, want ErrBadIdentity", err)
			}
			// A hostile reveal with a commitment that matches it.
			n := Nonce{7}
			a, _, err := NewApprover(acct.approver.signer, acct.approver.id, acct.state, Commit{C: commitment(bad, n)})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := a.Check(Reveal{Joiner: bad, Nonce: n}); !errors.Is(err, ErrBadIdentity) {
				t.Fatalf("Check: got %v, want ErrBadIdentity", err)
			}
			if _, err := a.AddLink(acct.state, t0); !errors.Is(err, ErrState) {
				t.Fatalf("AddLink after a refused reveal: got %v, want ErrState", err)
			}
		})
	}
	t.Run("joiner without enc", func(t *testing.T) {
		d := newDevice(t, "server")
		d.id.Enc = nil
		if _, _, err := NewJoiner(d.id); !errors.Is(err, ErrBadIdentity) {
			t.Fatalf("got %v, want ErrBadIdentity", err)
		}
	})
}

func TestIdentityValidate(t *testing.T) {
	d := newDevice(t, strings.Repeat("a", chain.MaxName))
	if err := d.id.Validate(true); err != nil {
		t.Fatalf("64-byte name: %v", err)
	}
	noEnc := Identity{Sign: d.id.Sign, Name: "recovery"}
	if err := noEnc.Validate(false); err != nil {
		t.Fatalf("no enc, not required: %v", err)
	}
	if err := noEnc.Validate(true); !errors.Is(err, ErrBadIdentity) {
		t.Fatalf("no enc, required: got %v", err)
	}
	badEnc := Identity{Sign: d.id.Sign, Enc: devicekey.EncPublic{1, 2, 3}, Name: "x"}
	if err := badEnc.Validate(false); !errors.Is(err, ErrBadIdentity) {
		t.Fatalf("bad enc, not required: got %v", err)
	}
}

func TestIdentityNameWithEscapeRejected(t *testing.T) {
	d := newDevice(t, "x")
	for _, name := range []string{"server\x1b[1A\x1b[2K123456", "a\rb", "a\x7fb", "rtl\u202ex", "a\u2028b", `a"b`, "a&b"} {
		id := d.id
		id.Name = name
		if err := id.Validate(true); !errors.Is(err, ErrBadIdentity) {
			t.Errorf("%q: got %v, want ErrBadIdentity", name, err)
		}
	}
	d.id.Name = "Küche 書斎 🙂"
	if err := d.id.Validate(true); err != nil {
		t.Fatalf("non-ASCII name: %v", err)
	}
}

func TestApproverIdentityMismatch(t *testing.T) {
	acct := newAccount(t, 1)
	stranger := newDevice(t, "stranger")
	_, c, err := NewJoiner(newDevice(t, "server").id)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		signer *devicekey.Signer
		me     Identity
		state  *chain.State
	}{
		"me is another device": {acct.approver.signer, acct.other.id, acct.state},
		"me is a stranger":     {acct.approver.signer, stranger.id, acct.state},
		"signer not in chain":  {stranger.signer, stranger.id, acct.state},
		"bad me":               {acct.approver.signer, Identity{Sign: acct.approver.id.Sign[:31], Name: "x"}, acct.state},
		"nil signer":           {nil, acct.approver.id, acct.state},
		"nil state":            {acct.approver.signer, acct.approver.id, nil},
		"empty state":          {acct.approver.signer, acct.approver.id, new(chain.State)},
	}
	for name, c2 := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := NewApprover(c2.signer, c2.me, c2.state, c); !errors.Is(err, ErrBadIdentity) {
				t.Fatalf("got %v, want ErrBadIdentity", err)
			}
		})
	}
}

func TestGrantFromOtherKey(t *testing.T) {
	acct := newAccount(t, 1)
	stranger := newSigner(t)
	honest := func(t *testing.T) (*session, []byte) {
		s := start(t, acct)
		l, err := s.a.AddLink(s.acct.state, t0)
		if err != nil {
			t.Fatal(err)
		}
		return s, marshalGrant(t, acct.with(l))
	}
	t.Run("other active device", func(t *testing.T) {
		s, plain := honest(t)
		s.expectBadGrant(t, s.forge(t, acct.other.signer, plain))
	})
	t.Run("stranger", func(t *testing.T) {
		s, plain := honest(t)
		s.expectBadGrant(t, s.forge(t, stranger, plain))
	})
	t.Run("flipped signature", func(t *testing.T) {
		s, plain := honest(t)
		g := s.forge(t, acct.approver.signer, plain)
		g.Sig[0] ^= 1
		s.expectBadGrant(t, g)
	})
	t.Run("flipped ciphertext", func(t *testing.T) {
		s, plain := honest(t)
		g := s.forge(t, acct.approver.signer, plain)
		g.Sealed[len(g.Sealed)-1] ^= 1
		s.expectBadGrant(t, g)
	})
	t.Run("flipped ciphertext re-signed", func(t *testing.T) {
		s, plain := honest(t)
		g := s.forge(t, acct.approver.signer, plain)
		g.Sealed[len(g.Sealed)-1] ^= 1
		g.Sig = acct.approver.signer.Sign(grantSigDomain, append(s.j.tr[:], g.Sealed...))
		s.expectBadGrant(t, g)
	})
}

func TestGrantGenesisDiffersFromOffer(t *testing.T) {
	acct := newAccount(t, 1)
	s := start(t, acct)
	// The approver's own key heads a second chain that also lists the joiner.
	g0, err := chain.NewGenesis("acct", acct.approver.signer, acct.approver.enc.Public(), "laptop", newSigner(t), t0)
	if err != nil {
		t.Fatal(err)
	}
	st, err := chain.Verify([]chain.Link{g0}, chain.Pin{Genesis: g0.Hash()}, t0)
	if err != nil {
		t.Fatal(err)
	}
	l1 := addLink(t, st, acct.approver.signer, acct.other.id)
	if err := st.Apply(l1, t0); err != nil {
		t.Fatal(err)
	}
	l2 := addLink(t, st, acct.approver.signer, s.joiner.id)
	s.expectBadGrant(t, s.forge(t, acct.approver.signer, marshalGrant(t, []chain.Link{g0, l1, l2})))
}

func TestGrantForkedHead(t *testing.T) {
	acct := newAccount(t, 1)
	s := start(t, acct)
	st, err := chain.Verify(acct.links[:1], chain.Pin{Genesis: acct.links[0].Hash()}, t0)
	if err != nil {
		t.Fatal(err)
	}
	l1 := addLink(t, st, acct.approver.signer, newDevice(t, "third").id)
	if err := st.Apply(l1, t0); err != nil {
		t.Fatal(err)
	}
	l2 := addLink(t, st, acct.approver.signer, s.joiner.id)
	s.expectBadGrant(t, s.forge(t, acct.approver.signer, marshalGrant(t, []chain.Link{acct.links[0], l1, l2})))
}

// TestGrantHeadAtSeqZero covers an offer whose head at seq 0 is not the
// genesis: chain.Verify ignores the pinned head there, so Accept checks it.
func TestGrantHeadAtSeqZero(t *testing.T) {
	acct := newAccount(t, 0)
	joiner := newDevice(t, "server")
	j, c, err := NewJoiner(joiner.id)
	if err != nil {
		t.Fatal(err)
	}
	_, o, err := NewApprover(acct.approver.signer, acct.approver.id, acct.state, c)
	if err != nil {
		t.Fatal(err)
	}
	o.Head[0] ^= 1
	if _, err := j.Reveal(o); err != nil {
		t.Fatal(err)
	}
	s := &session{acct: acct, joiner: joiner, j: j, offer: o, sas: SAS(joiner.id, o, j.nonce)}
	l := addLink(t, acct.state, acct.approver.signer, joiner.id)
	s.expectBadGrant(t, s.forge(t, acct.approver.signer, marshalGrant(t, acct.with(l))))
}

func TestGrantWithoutJoiner(t *testing.T) {
	acct := newAccount(t, 1)
	third := newDevice(t, "third")
	t.Run("ends at the offered head", func(t *testing.T) {
		s := start(t, acct)
		s.expectBadGrant(t, s.forge(t, acct.approver.signer, marshalGrant(t, acct.links)))
	})
	t.Run("adds another device", func(t *testing.T) {
		s := start(t, acct)
		l := addLink(t, acct.state, acct.approver.signer, third.id)
		s.expectBadGrant(t, s.forge(t, acct.approver.signer, marshalGrant(t, acct.with(l))))
	})
}

// apply appends l to st and links.
func apply(t *testing.T, st *chain.State, links *[]chain.Link, l chain.Link) {
	t.Helper()
	if err := st.Apply(l, t0); err != nil {
		t.Fatal(err)
	}
	*links = append(*links, l)
}

func appendLink(t *testing.T, st *chain.State, by *devicekey.Signer, b chain.Body) chain.Link {
	t.Helper()
	l, err := chain.Append(st, by, b, t0)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestPairingAcrossChainChange(t *testing.T) {
	acct := newAccount(t, 1)
	fourth := newDevice(t, "tablet")
	l := addLink(t, acct.state, acct.approver.signer, fourth.id)
	if err := acct.state.Apply(l, t0); err != nil {
		t.Fatal(err)
	}
	acct.links = append(acct.links, l)
	s := start(t, acct)
	s.confirm(t)

	// Between the offer and the add, the third device rotates and the
	// fourth is revoked.
	cur := acct.state.Clone()
	links := slices.Clone(acct.links)
	newEnc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	h := newEnc.Public().Hash()
	apply(t, cur, &links, appendLink(t, cur, acct.other.signer, chain.Body{Type: chain.TypeRotate, EncHash: &h}))
	target := fourth.signer.ID()
	apply(t, cur, &links, appendLink(t, cur, acct.approver.signer, chain.Body{Type: chain.TypeRevoke, Target: &target}))

	add, err := s.a.AddLink(cur, t0)
	if err != nil {
		t.Fatal(err)
	}
	links = append(links, add)
	g, err := s.a.Grant(links, t0)
	if err != nil {
		t.Fatal(err)
	}
	st, got, err := s.j.Accept(g, s.joiner.enc, t0)
	if err != nil {
		t.Fatal(err)
	}
	if st.Seq() != s.offer.HeadSeq+3 || st.Head() != add.Hash() || got[len(got)-1].Hash() != add.Hash() {
		t.Fatalf("joiner state ends at %d, want the add at %d", st.Seq(), s.offer.HeadSeq+3)
	}
	if _, ok := st.Device(s.joiner.signer.ID()); !ok {
		t.Fatal("joiner is not active in the accepted chain")
	}
	if _, ok := st.Device(target); ok {
		t.Fatal("revoked device is active in the accepted chain")
	}
}

func TestAcceptRefusesChainNotExtendingOffer(t *testing.T) {
	acct := newAccount(t, 1)
	s := start(t, acct)
	// Another link at the offered head seq, then more, then the add.
	st, err := chain.Verify(acct.links[:1], chain.Pin{Genesis: acct.links[0].Hash()}, t0)
	if err != nil {
		t.Fatal(err)
	}
	links := slices.Clone(acct.links[:1])
	apply(t, st, &links, addLink(t, st, acct.approver.signer, newDevice(t, "third").id))
	apply(t, st, &links, addLink(t, st, acct.approver.signer, newDevice(t, "fourth").id))
	links = append(links, addLink(t, st, acct.approver.signer, s.joiner.id))
	s.expectBadGrant(t, s.forge(t, acct.approver.signer, marshalGrant(t, links)))
}

func TestAddLinkRefusesForkedState(t *testing.T) {
	acct := newAccount(t, 1)
	forked, err := chain.Verify(acct.links[:1], chain.Pin{Genesis: acct.links[0].Hash()}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := forked.Apply(addLink(t, forked, acct.approver.signer, newDevice(t, "third").id), t0); err != nil {
		t.Fatal(err)
	}
	rolledBack, err := chain.Verify(acct.links[:1], chain.Pin{Genesis: acct.links[0].Hash()}, t0)
	if err != nil {
		t.Fatal(err)
	}
	other := newAccount(t, 1)
	revoked := acct.state.Clone()
	approverID := acct.approver.signer.ID()
	if err := revoked.Apply(appendLink(t, revoked, acct.other.signer, chain.Body{Type: chain.TypeRevoke, Target: &approverID}), t0); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		cur  *chain.State
		want error
	}{
		"other link at the offered head": {forked, ErrState},
		"before the offered head":        {rolledBack, ErrState},
		"other genesis":                  {other.state, ErrState},
		"no state":                       {nil, ErrState},
		"approver revoked":               {revoked, ErrBadIdentity},
	} {
		t.Run(name, func(t *testing.T) {
			s := start(t, acct)
			if _, err := s.a.AddLink(c.cur, t0); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if _, err := s.a.AddLink(acct.state, t0); !errors.Is(err, ErrState) {
				t.Fatalf("AddLink after a refusal: got %v, want ErrState", err)
			}
		})
	}
}

func TestJoinerRequiredGenesis(t *testing.T) {
	acct := newAccount(t, 1)
	other := newAccount(t, 1)
	for name, c := range map[string]struct {
		genesis chain.Hash
		want    error
	}{
		"same genesis":  {acct.state.Genesis(), nil},
		"other genesis": {other.state.Genesis(), ErrBadIdentity},
	} {
		t.Run(name, func(t *testing.T) {
			joiner := newDevice(t, "server")
			j, commit, err := NewJoiner(joiner.id)
			if err != nil {
				t.Fatal(err)
			}
			j.RequireGenesis(c.genesis)
			_, o, err := NewApprover(acct.approver.signer, acct.approver.id, acct.state, commit)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := j.Reveal(o); !errors.Is(err, c.want) {
				t.Fatalf("Reveal: got %v, want %v", err, c.want)
			}
		})
	}
}

func TestGrantAddsDifferentEnc(t *testing.T) {
	acct := newAccount(t, 1)
	other := newDevice(t, "other")
	for name, f := range map[string]func(s *session) chain.Link{
		"different enc": func(s *session) chain.Link {
			id := Identity{Sign: s.joiner.id.Sign, Enc: other.id.Enc, Name: s.joiner.id.Name}
			return addLink(t, acct.state, acct.approver.signer, id)
		},
		"different sign": func(s *session) chain.Link {
			id := Identity{Sign: other.id.Sign, Enc: s.joiner.id.Enc, Name: s.joiner.id.Name}
			return addLink(t, acct.state, acct.approver.signer, id)
		},
		"different name": func(s *session) chain.Link {
			id := Identity{Sign: s.joiner.id.Sign, Enc: s.joiner.id.Enc, Name: "servers"}
			return addLink(t, acct.state, acct.approver.signer, id)
		},
		"added by another device": func(s *session) chain.Link {
			return addLink(t, acct.state, acct.other.signer, s.joiner.id)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := start(t, acct)
			s.expectBadGrant(t, s.forge(t, acct.approver.signer, marshalGrant(t, acct.with(f(s)))))
		})
	}
}

func TestGrantWrongTranscript(t *testing.T) {
	acct := newAccount(t, 1)
	joiner := newDevice(t, "server")
	s1 := startWith(t, acct, acct.approver.signer, acct.approver.id, joiner)
	s2 := startWith(t, acct, acct.approver.signer, acct.approver.id, joiner)
	s2.confirm(t)
	_, g2 := s2.approve(t)
	s1.expectBadGrant(t, g2)
}

func TestVerifyGrantSig(t *testing.T) {
	acct := newAccount(t, 1)
	joiner := newDevice(t, "server")
	s := startWith(t, acct, acct.approver.signer, acct.approver.id, joiner)
	s.confirm(t)
	_, g := s.approve(t)
	c := Commit{C: s.j.commit}
	if err := VerifyGrantSig(c, s.offer, s.reveal, g); err != nil {
		t.Fatalf("valid grant: %v", err)
	}
	if _, _, err := s.j.Accept(g, joiner.enc, t0); err != nil {
		t.Fatalf("Accept: %v", err)
	}

	other := startWith(t, acct, acct.approver.signer, acct.approver.id, joiner)
	other.confirm(t)
	_, otherGrant := other.approve(t)
	byOther := other.forge(t, acct.other.signer, marshalGrant(t, acct.links))
	otherKey := s.offer
	otherKey.Approver = acct.other.id

	for name, f := range map[string]func() (Commit, Offer, Reveal, Grant){
		"grant from another transcript": func() (Commit, Offer, Reveal, Grant) { return c, s.offer, s.reveal, otherGrant },
		"signed by another key": func() (Commit, Offer, Reveal, Grant) {
			return Commit{C: other.j.commit}, other.offer, other.reveal, byOther
		},
		"offer names another key": func() (Commit, Offer, Reveal, Grant) { return c, otherKey, s.reveal, g },
		"other commitment": func() (Commit, Offer, Reveal, Grant) {
			return Commit{C: other.j.commit}, s.offer, s.reveal, g
		},
		"other reveal nonce": func() (Commit, Offer, Reveal, Grant) { return c, s.offer, other.reveal, g },
		"flipped sealed": func() (Commit, Offer, Reveal, Grant) {
			return c, s.offer, s.reveal, Grant{Sealed: flip(g.Sealed), Sig: g.Sig}
		},
		"flipped signature": func() (Commit, Offer, Reveal, Grant) {
			return c, s.offer, s.reveal, Grant{Sealed: g.Sealed, Sig: flip(g.Sig)}
		},
		"oversize sealed": func() (Commit, Offer, Reveal, Grant) {
			return c, s.offer, s.reveal, Grant{Sealed: make([]byte, MaxGrant+sealOverhead+1), Sig: g.Sig}
		},
	} {
		if err := VerifyGrantSig(f()); !errors.Is(err, ErrBadGrant) {
			t.Errorf("%s: got %v, want ErrBadGrant", name, err)
		}
	}
}

func flip(b []byte) []byte {
	c := bytes.Clone(b)
	c[len(c)-1] ^= 1
	return c
}

func TestGrantRequiresAcceptedAddLink(t *testing.T) {
	acct := newAccount(t, 1)
	g0, err := chain.NewGenesis("acct", acct.approver.signer, acct.approver.enc.Public(), "laptop", newSigner(t), t0)
	if err != nil {
		t.Fatal(err)
	}
	third := newDevice(t, "third")
	for name, accepted := range map[string]func(add chain.Link) []chain.Link{
		"without the add link": func(chain.Link) []chain.Link { return acct.links },
		"other add link": func(chain.Link) []chain.Link {
			return acct.with(addLink(t, acct.state, acct.approver.signer, third.id))
		},
		"rolled back":   func(chain.Link) []chain.Link { return acct.links[:1] },
		"other genesis": func(chain.Link) []chain.Link { return []chain.Link{g0} },
		"tampered add link": func(add chain.Link) []chain.Link {
			add.Sig = slices.Clone(add.Sig)
			add.Sig[0] ^= 1
			return acct.with(add)
		},
		"empty": func(chain.Link) []chain.Link { return nil },
		"forged prefix": func(add chain.Link) []chain.Link {
			return []chain.Link{{Payload: []byte("{}"), Sig: add.Sig}, acct.links[1], add}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := start(t, acct)
			add, err := s.a.AddLink(s.acct.state, t0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.a.Grant(accepted(add), t0); !errors.Is(err, ErrBadGrant) {
				t.Fatalf("got %v, want ErrBadGrant", err)
			}
			if _, err := s.a.Grant(acct.with(add), t0); !errors.Is(err, ErrState) {
				t.Fatalf("Grant after a refusal: got %v, want ErrState", err)
			}
		})
	}
}

func TestGrantNonCanonical(t *testing.T) {
	acct := newAccount(t, 1)
	for name, f := range map[string]func(plain []byte) []byte{
		"whitespace":    func(p []byte) []byte { return bytes.Replace(p, []byte(`{"links":[`), []byte(`{"links": [`), 1) },
		"unknown field": func(p []byte) []byte { return append(slices.Clone(p[:len(p)-1]), `,"x":1}`...) },
		"trailing data": func(p []byte) []byte { return append(slices.Clone(p), "{}"...) },
		"duplicate key": func(p []byte) []byte { return append([]byte(`{"links":[],`), p[1:]...) },
		"key case":      func(p []byte) []byte { return bytes.Replace(p, []byte(`"links"`), []byte(`"Links"`), 1) },
		"null links":    func([]byte) []byte { return []byte(`{"links":null}`) },
		"no links":      func([]byte) []byte { return []byte(`{}`) },
		"not json":      func([]byte) []byte { return []byte("links") },
	} {
		t.Run(name, func(t *testing.T) {
			s := start(t, acct)
			l, err := s.a.AddLink(s.acct.state, t0)
			if err != nil {
				t.Fatal(err)
			}
			s.expectBadGrant(t, s.forge(t, acct.approver.signer, f(marshalGrant(t, acct.with(l)))))
		})
	}
}

func TestGrantTooLarge(t *testing.T) {
	acct := newAccount(t, 0)
	t.Run("sealed over the cap", func(t *testing.T) {
		s := start(t, acct)
		s.expectBadGrant(t, Grant{Sealed: make([]byte, MaxGrant+sealOverhead+1), Sig: make([]byte, ed25519.SignatureSize)})
	})
	t.Run("plaintext over the cap", func(t *testing.T) {
		s := start(t, acct)
		s.expectBadGrant(t, s.forge(t, acct.approver.signer, make([]byte, MaxGrant+1)))
	})
}

// emptyLinks returns a grant plaintext listing n empty link objects.
func emptyLinks(n int) []byte {
	return []byte(`{"links":[` + strings.TrimSuffix(strings.Repeat("{},", n), ",") + `]}`)
}

func TestGrantManyEmptyLinksRejectedEarly(t *testing.T) {
	acct := newAccount(t, 0)
	plain := emptyLinks(chain.MaxLinks + 1)
	s := start(t, acct)
	s.expectBadGrant(t, s.forge(t, acct.approver.signer, plain))
	// The count, not the canonical comparison after a full decode, refuses it.
	if _, err := decodeGrant(plain); !errors.Is(err, chain.ErrTooManyLinks) {
		t.Fatalf("decodeGrant: got %v, want ErrTooManyLinks", err)
	}
	// Ten times as many elements cost about what MaxLinks of them do; a full
	// decode of them allocates over 500 MiB.
	many := emptyLinks(10 * chain.MaxLinks)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := decodeGrant(many)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, chain.ErrTooManyLinks) {
		t.Fatalf("decodeGrant: got %v, want ErrTooManyLinks", err)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 128<<20 {
		t.Fatalf("decodeGrant allocated %d bytes", n)
	}
}

func TestAcceptWrongEncKey(t *testing.T) {
	acct := newAccount(t, 1)
	other := newDevice(t, "other")
	for name, enc := range map[string]*devicekey.EncKey{"nil": nil, "other key": other.enc} {
		t.Run(name, func(t *testing.T) {
			s := start(t, acct)
			s.confirm(t)
			_, g := s.approve(t)
			if _, _, err := s.j.Accept(g, enc, t0); !errors.Is(err, ErrBadGrant) {
				t.Fatalf("got %v, want ErrBadGrant", err)
			}
			if _, _, err := s.j.Accept(g, s.joiner.enc, t0); !errors.Is(err, ErrState) {
				t.Fatalf("Accept with the right key after a failure: got %v, want ErrState", err)
			}
		})
	}
}

func TestGrantCapCoversMaxChain(t *testing.T) {
	sig := make([]byte, ed25519.SignatureSize)
	check := func(t *testing.T, links []chain.Link) {
		total := 0
		for _, l := range links {
			total += len(l.Payload) + len(l.Sig) + len(l.CoSig)
		}
		if total > chain.MaxChainBytes {
			t.Fatalf("test chain is %d bytes, over MaxChainBytes", total)
		}
		plain := marshalGrant(t, links)
		if len(plain) > MaxGrant {
			t.Fatalf("grant plaintext is %d bytes, MaxGrant is %d", len(plain), MaxGrant)
		}
		if _, err := decodeGrant(plain); err != nil {
			t.Fatalf("decodeGrant: %v", err)
		}
		t.Logf("%d links, %d chain bytes, %d plaintext bytes, %d spare", len(links), total, len(plain), MaxGrant-len(plain))
	}
	t.Run("max links", func(t *testing.T) {
		// Signature and co-signature on every link, 64 bytes each (1 mod 3,
		// the most base64 padding), payloads filling the rest of the cap.
		links := make([]chain.Link, chain.MaxLinks)
		per, rem := chain.MaxChainBytes/chain.MaxLinks, chain.MaxChainBytes%chain.MaxLinks
		for i := range links {
			n := per - 2*len(sig)
			if i < rem {
				n++
			}
			links[i] = chain.Link{Payload: make([]byte, n), Sig: sig, CoSig: sig}
		}
		check(t, links)
	})
	t.Run("max payload", func(t *testing.T) {
		links := make([]chain.Link, 4000)
		for i := range links {
			links[i] = chain.Link{Payload: make([]byte, chain.MaxPayload), Sig: sig}
		}
		check(t, links)
	})
}

func TestSealOverhead(t *testing.T) {
	d := newDevice(t, "x")
	pub, err := d.id.Enc.HPKE()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 1000} {
		sealed, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), nil, make([]byte, n))
		if err != nil {
			t.Fatal(err)
		}
		if len(sealed) != n+sealOverhead {
			t.Fatalf("sealed %d bytes to %d, want %d", n, len(sealed), n+sealOverhead)
		}
	}
}

// fixedDevice returns an identity derived only from b.
func fixedDevice(t *testing.T, b byte, name string) Identity {
	t.Helper()
	enc, err := devicekey.ParseEncKey(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return Identity{Sign: devicekey.NewSigner(devicekey.Seed{b}).PublicKey(), Enc: enc.Public(), Name: name}
}

func TestSASFormat(t *testing.T) {
	joiner := fixedDevice(t, 1, "server")
	o := Offer{Approver: fixedDevice(t, 2, "laptop"), Nonce: Nonce{3}, Genesis: chain.Hash{4}, HeadSeq: 5, Head: chain.Hash{6}}
	six := regexp.MustCompile(`^[0-9]{6}$`)
	small := 0
	for i := uint32(0); small < 3; i++ {
		var n Nonce
		binary.BigEndian.PutUint32(n[:], i)
		v := sasValue(joiner, o, n)
		got := SAS(joiner, o, n)
		if v >= 1_000_000 || got != fmt.Sprintf("%06d", v) || !six.MatchString(got) {
			t.Fatalf("nonce %d: SAS %q for value %d", i, got, v)
		}
		if v < 1000 {
			if !strings.HasPrefix(got, "000") {
				t.Fatalf("value %d gave %q", v, got)
			}
			small++
		}
		if i > 1_000_000 {
			t.Fatal("no small SAS values found")
		}
	}
}

func TestSASChangesWithAnyInput(t *testing.T) {
	joiner := fixedDevice(t, 1, "server")
	o := Offer{Approver: fixedDevice(t, 2, "laptop"), Nonce: Nonce{3}, Genesis: chain.Hash{4}, HeadSeq: 5, Head: chain.Hash{6}}
	jn := Nonce{7}
	base := SAS(joiner, o, jn)
	other := fixedDevice(t, 9, "other")
	cases := map[string]func(j *Identity, o *Offer, jn *Nonce){
		"joiner sign":      func(j *Identity, _ *Offer, _ *Nonce) { j.Sign = other.Sign },
		"joiner enc":       func(j *Identity, _ *Offer, _ *Nonce) { j.Enc = other.Enc },
		"joiner name":      func(j *Identity, _ *Offer, _ *Nonce) { j.Name = "servers" },
		"approver sign":    func(_ *Identity, o *Offer, _ *Nonce) { o.Approver.Sign = other.Sign },
		"approver enc":     func(_ *Identity, o *Offer, _ *Nonce) { o.Approver.Enc = other.Enc },
		"approver no enc":  func(_ *Identity, o *Offer, _ *Nonce) { o.Approver.Enc = nil },
		"approver name":    func(_ *Identity, o *Offer, _ *Nonce) { o.Approver.Name = "laptops" },
		"genesis":          func(_ *Identity, o *Offer, _ *Nonce) { o.Genesis[31] ^= 1 },
		"head seq":         func(_ *Identity, o *Offer, _ *Nonce) { o.HeadSeq++ },
		"head":             func(_ *Identity, o *Offer, _ *Nonce) { o.Head[31] ^= 1 },
		"joiner nonce":     func(_ *Identity, _ *Offer, jn *Nonce) { jn[31] ^= 1 },
		"approver nonce":   func(_ *Identity, o *Offer, _ *Nonce) { o.Nonce[31] ^= 1 },
		"nonces swapped":   func(_ *Identity, o *Offer, jn *Nonce) { *jn, o.Nonce = o.Nonce, *jn },
		"name byte moved":  func(j *Identity, o *Offer, _ *Nonce) { j.Name, o.Approver.Name = "serverl", "aptop" },
		"identities moved": func(j *Identity, o *Offer, _ *Nonce) { *j, o.Approver = o.Approver, *j },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			j2, o2, n2 := cloneIdentity(joiner), o, jn
			o2.Approver = cloneIdentity(o.Approver)
			change(&j2, &o2, &n2)
			if got := SAS(j2, o2, n2); got == base {
				t.Fatalf("SAS unchanged: %s", got)
			}
		})
	}
	if SAS(joiner, o, jn) != base {
		t.Fatal("SAS is not deterministic or an input was changed in place")
	}
}

// TestEncodingLayout rebuilds the commitment, transcript and SAS from the
// byte layouts the protocol defines.
func TestEncodingLayout(t *testing.T) {
	j := Identity{Sign: []byte{1, 2}, Enc: []byte{3}, Name: "n"}
	jb := []byte{0, 0, 0, 2, 1, 2, 0, 0, 0, 1, 3, 0, 0, 0, 1, 'n'}
	if !bytes.Equal(idBytes(j), jb) {
		t.Fatalf("idBytes = %x", idBytes(j))
	}
	o := Offer{Approver: Identity{Sign: []byte{9}}, Nonce: Nonce{0xa}, Genesis: chain.Hash{0xb}, HeadSeq: 0x0102, Head: chain.Hash{0xc}}
	ob := []byte{0, 0, 0, 1, 9, 0, 0, 0, 0, 0, 0, 0, 0}
	ob = append(ob, o.Nonce[:]...)
	ob = append(ob, o.Genesis[:]...)
	ob = append(ob, 0, 0, 0, 0, 0, 0, 1, 2)
	ob = append(ob, o.Head[:]...)
	if !bytes.Equal(offerBytes(o), ob) {
		t.Fatalf("offerBytes = %x", offerBytes(o))
	}
	n := Nonce{0xd}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	c := sha256.Sum256(cat([]byte("falar-pair-commit-v1\x00"), jb, n[:]))
	if commitment(j, n) != Commitment(c) {
		t.Fatal("commitment layout")
	}
	tr := sha256.Sum256(cat([]byte("falar-pair-transcript-v1\x00"), c[:], ob, jb, n[:]))
	if transcript(Commitment(c), o, j, n) != tr {
		t.Fatal("transcript layout")
	}
	k, err := hkdf.Key(sha256.New, cat(n[:], o.Nonce[:]), []byte("falar-pair-sas-v1"), string(cat(jb, ob)), 8)
	if err != nil {
		t.Fatal(err)
	}
	if want := binary.BigEndian.Uint64(k) % 1_000_000; sasValue(j, o, n) != want {
		t.Fatalf("sasValue = %d, want %d", sasValue(j, o, n), want)
	}
}

func TestNonceText(t *testing.T) {
	n := Nonce{0xfb, 0xff}
	b, err := json.Marshal(struct {
		N Nonce      `json:"n"`
		C Commitment `json:"c"`
	}{n, Commitment(n)})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"n":"+/8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","c":"+/8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`
	if string(b) != want {
		t.Fatalf("got %s", b)
	}
	var back Nonce
	if err := back.UnmarshalText([]byte(want[6:50])); err != nil || back != n {
		t.Fatalf("round trip: %v %x", err, back)
	}
	for _, bad := range []string{
		"",
		"+/8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",    // no padding
		"+/8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=",   // nonzero pad bits
		"-_8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",   // URL alphabet
		"+/8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",   // 31 bytes
		"+/8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",   // 33 bytes
		"+/8AAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nAAAAAAAAAAA=", // newline
	} {
		keep := Nonce{1}
		if err := keep.UnmarshalText([]byte(bad)); err == nil || keep != (Nonce{1}) {
			t.Errorf("%q: err %v, nonce %x", bad, err, keep)
		}
		var c Commitment
		if err := c.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("commitment %q accepted", bad)
		}
	}
}
