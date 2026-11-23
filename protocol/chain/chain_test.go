package chain_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

var t0 = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

const (
	account     = "acct-1"
	sigDomain   = "falar-chain-sig-v1"
	coSigDomain = "falar-chain-cosig-v1"
)

func newSigner(t testing.TB) *devicekey.Signer {
	t.Helper()
	seed, err := devicekey.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	return devicekey.NewSigner(seed)
}

func newEnc(t testing.TB) devicekey.EncPublic {
	t.Helper()
	k, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.Public()
}

func marshal(t testing.TB, b chain.Body) []byte {
	t.Helper()
	p, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func signPayload(signer *devicekey.Signer, p []byte) chain.Link {
	return chain.Link{Payload: p, Sig: signer.Sign(sigDomain, p)}
}

func linkSize(l chain.Link) int {
	return len(l.Payload) + len(l.Sig) + len(l.CoSig)
}

func addBody(d *devicekey.Signer, enc devicekey.EncPublic, name string) chain.Body {
	return chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: d.PublicKey(), Enc: enc, Name: name, Kind: chain.KindDevice}}
}

func addKeyBody(key ed25519.PublicKey, enc devicekey.EncPublic) chain.Body {
	return chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: key, Enc: enc, Name: "device", Kind: chain.KindDevice}}
}

func revokeBody(id devicekey.ID) chain.Body {
	return chain.Body{Type: chain.TypeRevoke, Target: &id}
}

func rotateBody(h devicekey.EncHash) chain.Body {
	return chain.Body{Type: chain.TypeRotate, EncHash: &h}
}

func vetoBody(id string) chain.Body {
	return chain.Body{Type: chain.TypeVetoReset, ResetID: id}
}

func enrollBody(key ed25519.PublicKey, expires time.Time, maxDevices int) chain.Body {
	return chain.Body{Type: chain.TypeEnroll, Enroll: &chain.Enrollment{Key: key, ExpiresAt: expires, MaxDevices: maxDevices}}
}

func genesisBody(first, rec *devicekey.Signer, enc devicekey.EncPublic) chain.Body {
	return chain.Body{
		V: chain.Version, Type: chain.TypeGenesis, Account: account, Signer: first.ID(), Time: t0,
		Device:   &chain.Device{Sign: first.PublicKey(), Enc: enc, Name: "laptop", Kind: chain.KindDevice},
		Recovery: &chain.Device{Sign: rec.PublicKey(), Name: "recovery", Kind: chain.KindRecovery},
	}
}

func signGenesis(t testing.TB, b chain.Body, signer, cosigner *devicekey.Signer) chain.Link {
	t.Helper()
	p := marshal(t, b)
	return chain.Link{Payload: p, Sig: signer.Sign(sigDomain, p), CoSig: cosigner.Sign(coSigDomain, p)}
}

// rejectGenesis asserts that g fails with want as a first link, through
// Apply on an empty state and through Verify.
func rejectGenesis(t *testing.T, g chain.Link, want error) {
	t.Helper()
	if err := new(chain.State).Apply(g, t0); !errors.Is(err, want) {
		t.Fatalf("Apply: got %v, want %v", err, want)
	}
	if _, err := chain.Verify([]chain.Link{g}, chain.Pin{Genesis: g.Hash()}, t0); !errors.Is(err, want) {
		t.Fatalf("Verify: got %v, want %v", err, want)
	}
}

type testChain struct {
	t     *testing.T
	s     *chain.State
	links []chain.Link
	now   time.Time
}

func newAccount(t *testing.T) (*testChain, *devicekey.Signer, *devicekey.Signer) {
	t.Helper()
	first, rec := newSigner(t), newSigner(t)
	g, err := chain.NewGenesis(account, first, newEnc(t), "laptop", rec, t0)
	if err != nil {
		t.Fatal(err)
	}
	s, err := chain.Verify([]chain.Link{g}, chain.Pin{Genesis: g.Hash()}, t0)
	if err != nil {
		t.Fatal(err)
	}
	return &testChain{t: t, s: s, links: []chain.Link{g}, now: t0}, first, rec
}

func (c *testChain) pin() chain.Pin {
	return chain.Pin{Genesis: c.links[0].Hash(), Seq: c.s.Seq(), Head: c.s.Head()}
}

func (c *testChain) add(l chain.Link) {
	c.t.Helper()
	if err := c.s.Apply(l, c.now); err != nil {
		c.t.Fatalf("Apply: %v", err)
	}
	c.links = append(c.links, l)
}

func (c *testChain) append(signer *devicekey.Signer, b chain.Body) chain.Link {
	c.t.Helper()
	l, err := chain.Append(c.s, signer, b, c.now)
	if err != nil {
		c.t.Fatalf("Append: %v", err)
	}
	c.add(l)
	return l
}

func (c *testChain) appendRecovery(signer, newRec *devicekey.Signer) chain.Link {
	c.t.Helper()
	l, err := chain.AppendRecovery(c.s, signer, newRec, "paper", c.now)
	if err != nil {
		c.t.Fatalf("AppendRecovery: %v", err)
	}
	c.add(l)
	return l
}

func (c *testChain) addDevice(by *devicekey.Signer) (*devicekey.Signer, devicekey.EncPublic) {
	c.t.Helper()
	d, enc := newSigner(c.t), newEnc(c.t)
	c.append(by, addBody(d, enc, "device"))
	return d, enc
}

// enroll adds an enrollment key that expires in an hour and may add n devices.
func (c *testChain) enroll(by *devicekey.Signer, n int) *devicekey.Signer {
	c.t.Helper()
	e := newSigner(c.t)
	c.append(by, enrollBody(e.PublicKey(), c.now.Add(time.Hour), n))
	return e
}

func (c *testChain) entry(id devicekey.ID) chain.Entry {
	c.t.Helper()
	e, ok := c.s.Device(id)
	if !ok {
		c.t.Fatalf("device %v not active", id)
	}
	return e
}

// fill sets the fields Append sets, so tests can sign links Append refuses.
func (c *testChain) fill(signer *devicekey.Signer, b chain.Body) chain.Body {
	b.V = chain.Version
	b.Seq = c.s.Seq() + 1
	b.Prev = c.s.Head()
	b.Account = c.s.Account()
	b.Signer = signer.ID()
	b.Time = c.now
	return b
}

func (c *testChain) sign(signer *devicekey.Signer, b chain.Body) chain.Link {
	return signPayload(signer, marshal(c.t, c.fill(signer, b)))
}

// accepts asserts that l would apply, without applying it.
func (c *testChain) accepts(l chain.Link) {
	c.t.Helper()
	if err := c.s.Clone().Apply(l, c.now); err != nil {
		c.t.Fatalf("Apply: %v", err)
	}
}

// reject asserts that l fails with want through Apply and through Verify of
// the whole chain, and that the failed Apply left the state unchanged.
func (c *testChain) reject(l chain.Link, want error) {
	c.t.Helper()
	seq, head, n := c.s.Seq(), c.s.Head(), len(c.s.Devices())
	if err := c.s.Apply(l, c.now); !errors.Is(err, want) {
		c.t.Fatalf("Apply: got %v, want %v", err, want)
	}
	if c.s.Seq() != seq || c.s.Head() != head || len(c.s.Devices()) != n {
		c.t.Fatal("failed Apply changed the state")
	}
	_, err := chain.Verify(slices.Concat(c.links, []chain.Link{l}), chain.Pin{Genesis: c.links[0].Hash()}, c.now)
	if !errors.Is(err, want) {
		c.t.Fatalf("Verify: got %v, want %v", err, want)
	}
}

// rejectBody asserts that b signed by signer fails with want, and that
// Append refuses to build it.
func (c *testChain) rejectBody(signer *devicekey.Signer, b chain.Body, want error) {
	c.t.Helper()
	c.reject(c.sign(signer, b), want)
	if _, err := chain.Append(c.s, signer, b, c.now); !errors.Is(err, want) {
		c.t.Fatalf("Append: got %v, want %v", err, want)
	}
}

// stateAt returns the state at seq of c's chain, for building conflicting links.
func (c *testChain) stateAt(seq int) *chain.State {
	c.t.Helper()
	s, err := chain.Verify(c.links[:seq+1], chain.Pin{Genesis: c.links[0].Hash()}, c.now)
	if err != nil {
		c.t.Fatal(err)
	}
	return s
}

// Genesis

func TestGenesisVerify(t *testing.T) {
	first, rec, enc := newSigner(t), newSigner(t), newEnc(t)
	created := t0.Add(1500 * time.Millisecond)
	g, err := chain.NewGenesis(account, first, enc, "laptop", rec, created)
	if err != nil {
		t.Fatal(err)
	}
	s, err := chain.Verify([]chain.Link{g}, chain.Pin{Genesis: g.Hash()}, created)
	if err != nil {
		t.Fatal(err)
	}
	if s.Account() != account || s.Seq() != 0 || s.Head() != g.Hash() || s.Genesis() != g.Hash() {
		t.Fatalf("state: account %q seq %d", s.Account(), s.Seq())
	}
	if h, ok := s.HashAt(0); !ok || h != g.Hash() {
		t.Fatal("HashAt(0)")
	}
	if _, ok := s.HashAt(1); ok {
		t.Fatal("HashAt(1) on a one-link chain")
	}
	e, ok := s.Device(first.ID())
	want := t0.Add(time.Second)
	if !ok || e.ID != first.ID() || e.Kind != chain.KindDevice || !bytes.Equal(e.Sign, first.PublicKey()) ||
		e.Name != "laptop" || !bytes.Equal(e.InitialEnc, enc) || e.EncHash != enc.Hash() ||
		!e.KeySince.Equal(want) || e.AddedSeq != 0 || !e.AddedAt.Equal(want) || e.AddedBy != first.ID() || e.Restricted {
		t.Fatalf("first device entry: %+v", e)
	}
	r, ok := s.Device(rec.ID())
	if !ok || r.Kind != chain.KindRecovery || !bytes.Equal(r.Sign, rec.PublicKey()) || len(r.InitialEnc) != 0 ||
		r.EncHash != (devicekey.EncHash{}) || r.AddedBy != first.ID() {
		t.Fatalf("recovery entry: %+v", r)
	}
	ds := s.Devices()
	if len(ds) != 2 || ds[0].ID != first.ID() || ds[1].ID != rec.ID() {
		t.Fatalf("Devices: %+v", ds)
	}
	if k, ok := s.MessageSender(first.ID()); !ok || !bytes.Equal(k, first.PublicKey()) {
		t.Fatal("first device is not a message sender")
	}
	if _, err := chain.VerifyRecovery([]chain.Link{g}, rec.PublicKey(), created); err != nil {
		t.Fatal(err)
	}
}

func TestGenesisWithoutRecoverySigRejected(t *testing.T) {
	first, rec := newSigner(t), newSigner(t)
	g, err := chain.NewGenesis(account, first, newEnc(t), "laptop", rec, t0)
	if err != nil {
		t.Fatal(err)
	}
	g.CoSig = nil
	rejectGenesis(t, g, chain.ErrCoSignature)

	// A relay naming the real recovery key without holding its private half.
	relay := newSigner(t)
	b := genesisBody(relay, rec, newEnc(t))
	rejectGenesis(t, signGenesis(t, b, relay, relay), chain.ErrCoSignature)
	l := signGenesis(t, b, relay, relay)
	l.CoSig = nil
	rejectGenesis(t, l, chain.ErrCoSignature)
}

func TestGenesisRecoverySigWrongKey(t *testing.T) {
	first, rec, other := newSigner(t), newSigner(t), newSigner(t)
	b := genesisBody(first, rec, newEnc(t))
	rejectGenesis(t, signGenesis(t, b, first, other), chain.ErrCoSignature)

	p := marshal(t, b)
	wrongDomain := chain.Link{Payload: p, Sig: first.Sign(sigDomain, p), CoSig: rec.Sign(sigDomain, p)}
	rejectGenesis(t, wrongDomain, chain.ErrCoSignature)
	rejectGenesis(t, signGenesis(t, b, first, rec), nil)
}

func TestGenesisSameIDRejected(t *testing.T) {
	first := newSigner(t)
	if _, err := chain.NewGenesis(account, first, newEnc(t), "laptop", first, t0); !errors.Is(err, chain.ErrIDReused) {
		t.Fatalf("NewGenesis: got %v", err)
	}
	b := genesisBody(first, first, newEnc(t))
	rejectGenesis(t, signGenesis(t, b, first, first), chain.ErrIDReused)
}

func TestGenesisFieldRules(t *testing.T) {
	first, rec := newSigner(t), newSigner(t)
	enc := newEnc(t)
	cases := []struct {
		name string
		edit func(b *chain.Body)
		want error
	}{
		{"device kind recovery", func(b *chain.Body) { b.Device.Kind = chain.KindRecovery }, chain.ErrFieldsForType},
		{"recovery kind device", func(b *chain.Body) { b.Recovery.Kind = chain.KindDevice }, chain.ErrFieldsForType},
		{"recovery with enc", func(b *chain.Body) { b.Recovery.Enc = newEnc(t) }, chain.ErrFieldsForType},
		{"device without enc", func(b *chain.Body) { b.Device.Enc = nil }, chain.ErrBadEnc},
		{"signer is not the device", func(b *chain.Body) { b.Signer = rec.ID() }, chain.ErrSignature},
		{"empty account", func(b *chain.Body) { b.Account = "" }, chain.ErrAccount},
		{"nonzero prev", func(b *chain.Body) { b.Prev = chain.Hash{1} }, chain.ErrPrev},
		{"seq 1", func(b *chain.Body) { b.Seq = 1 }, chain.ErrSeq},
		{"device name too long", func(b *chain.Body) { b.Device.Name = strings.Repeat("n", chain.MaxName+1) }, chain.ErrName},
		{"recovery name too long", func(b *chain.Body) { b.Recovery.Name = strings.Repeat("n", chain.MaxName+1) }, chain.ErrName},
		{"no recovery", func(b *chain.Body) { b.Recovery = nil }, chain.ErrFieldsForType},
		{"no device", func(b *chain.Body) { b.Device = nil }, chain.ErrFieldsForType},
		{"future", func(b *chain.Body) { b.Time = t0.Add(chain.MaxSkew + time.Second) }, chain.ErrFutureLink},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := genesisBody(first, rec, enc)
			tc.edit(&b)
			p := marshal(t, b)
			l := chain.Link{Payload: p, Sig: first.Sign(sigDomain, p), CoSig: rec.Sign(coSigDomain, p)}
			rejectGenesis(t, l, tc.want)
		})
	}
	if _, err := chain.NewGenesis("", first, enc, "laptop", rec, t0); !errors.Is(err, chain.ErrAccount) {
		t.Fatalf("NewGenesis with empty account: %v", err)
	}
}

func TestGenesisAccountTokenRejected(t *testing.T) {
	first, rec := newSigner(t), newSigner(t)
	enc := newEnc(t)
	for _, acct := range []string{"a b", "acct\x1b", "ä", "a/b", strings.Repeat("a", 65)} {
		b := genesisBody(first, rec, enc)
		b.Account = acct
		rejectGenesis(t, signGenesis(t, b, first, rec), chain.ErrAccount)
		if _, err := chain.NewGenesis(acct, first, enc, "laptop", rec, t0); !errors.Is(err, chain.ErrAccount) {
			t.Fatalf("NewGenesis %q: %v", acct, err)
		}
	}
	for name, edit := range map[string]func(*chain.Body){
		"device name":   func(b *chain.Body) { b.Device.Name = "a\nb" },
		"recovery name": func(b *chain.Body) { b.Recovery.Name = "" },
	} {
		b := genesisBody(first, rec, enc)
		edit(&b)
		if err := new(chain.State).Apply(signGenesis(t, b, first, rec), t0); !errors.Is(err, chain.ErrName) {
			t.Fatalf("%s: got %v, want ErrName", name, err)
		}
	}
}

func TestFirstLinkNotGenesisRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	l, err := chain.Append(c.s, first, addBody(newSigner(t), newEnc(t), "x"), c.now)
	if err != nil {
		t.Fatal(err)
	}
	rejectGenesis(t, l, chain.ErrNotGenesis)
	if _, err := chain.Append(new(chain.State), first, vetoBody("r"), t0); !errors.Is(err, chain.ErrNotGenesis) {
		t.Fatalf("Append on an empty state: %v", err)
	}
}

func TestSecondGenesisRejected(t *testing.T) {
	c, first, rec := newAccount(t)
	b := c.fill(first, genesisBody(first, rec, newEnc(t)))
	p := marshal(t, b)
	c.reject(chain.Link{Payload: p, Sig: first.Sign(sigDomain, p), CoSig: rec.Sign(coSigDomain, p)}, chain.ErrUnexpectedGenesis)
}

// Add

func TestAddByActiveDevice(t *testing.T) {
	c, first, rec := newAccount(t)
	c.now = t0.Add(time.Minute)
	b, enc := c.addDevice(first)
	e := c.entry(b.ID())
	if e.Kind != chain.KindDevice || e.AddedBy != first.ID() || e.AddedSeq != 1 || e.Restricted ||
		!bytes.Equal(e.InitialEnc, enc) || e.EncHash != enc.Hash() {
		t.Fatalf("entry: %+v", e)
	}
	c2, _ := c.addDevice(b)
	ds := c.s.Devices()
	if len(ds) != 4 || ds[0].ID != first.ID() || ds[1].ID != rec.ID() || ds[2].ID != b.ID() || ds[3].ID != c2.ID() {
		t.Fatalf("Devices order: %+v", ds)
	}
	if _, err := chain.Verify(c.links, c.pin(), c.now); err != nil {
		t.Fatal(err)
	}
}

func TestAddByRecovery(t *testing.T) {
	c, _, rec := newAccount(t)
	d, _ := c.addDevice(rec)
	if e := c.entry(d.ID()); e.AddedBy != rec.ID() || e.Kind != chain.KindDevice || e.Restricted {
		t.Fatalf("entry: %+v", e)
	}
	if _, ok := c.s.MessageSender(d.ID()); !ok {
		t.Fatal("device added by recovery cannot send")
	}
}

func TestAddByRevokedSignerRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	b, _ := c.addDevice(first)
	c.append(first, revokeBody(b.ID()))
	c.rejectBody(b, addBody(newSigner(t), newEnc(t), "x"), chain.ErrSignerNotActive)
	c.rejectBody(newSigner(t), addBody(newSigner(t), newEnc(t), "x"), chain.ErrSignerNotActive)
}

func TestReAddRevokedIDRejected(t *testing.T) {
	c, first, rec := newAccount(t)
	b, _ := c.addDevice(first)
	c.append(first, revokeBody(b.ID()))
	c.rejectBody(first, addBody(b, newEnc(t), "again"), chain.ErrIDReused)
	c.rejectBody(first, addBody(first, newEnc(t), "self"), chain.ErrIDReused)
	c.rejectBody(first, addBody(rec, newEnc(t), "recovery as device"), chain.ErrIDReused)
}

func TestAddShortKeyNoPanic(t *testing.T) {
	c, first, _ := newAccount(t)
	for _, key := range []ed25519.PublicKey{nil, make([]byte, 31), make([]byte, 33)} {
		c.rejectBody(first, addKeyBody(key, newEnc(t)), chain.ErrBadKey)
		c.rejectBody(first, enrollBody(key, c.now.Add(time.Hour), 1), chain.ErrBadKey)
	}
	l := c.sign(first, addBody(newSigner(t), newEnc(t), "x"))
	l.Sig = l.Sig[:31]
	c.reject(l, chain.ErrSignature)
	l.Sig = nil
	c.reject(l, chain.ErrSignature)

	short := chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: make([]byte, 31), Name: "r", Kind: chain.KindRecovery}}
	l = c.sign(first, short)
	l.CoSig = make([]byte, 64)
	c.reject(l, chain.ErrCoSignature)

	g := genesisBody(first, first, newEnc(t))
	g.Recovery.Sign = make([]byte, 31)
	rejectGenesis(t, signGenesis(t, g, first, first), chain.ErrCoSignature)
	g = genesisBody(first, newSigner(t), newEnc(t))
	g.Device.Sign = make([]byte, 31)
	rejectGenesis(t, signGenesis(t, g, first, first), chain.ErrSignature)
}

func TestAddSmallOrderKeyRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	identity := make([]byte, 32)
	identity[0] = 1
	identitySigned := bytes.Clone(identity)
	identitySigned[31] |= 0x80
	for _, key := range []ed25519.PublicKey{identity, identitySigned, make([]byte, 32)} {
		c.rejectBody(first, addKeyBody(key, newEnc(t)), chain.ErrBadKey)
		c.rejectBody(first, enrollBody(key, c.now.Add(time.Hour), 1), chain.ErrBadKey)
	}

	// crypto/ed25519 accepts a fixed signature with an identity R over any
	// message under the identity key; Verify refuses that R, so a recovery
	// add with the key fails at its co-signature.
	b := chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: identity, Name: "r", Kind: chain.KindRecovery}}
	l := c.sign(first, b)
	forged := append(bytes.Clone(identity), make([]byte, 32)...)
	if !ed25519.Verify(identity, append([]byte(coSigDomain+"\x00"), l.Payload...), forged) {
		t.Fatal("forged signature for the identity key does not verify under crypto/ed25519")
	}
	l.CoSig = forged
	c.reject(l, chain.ErrCoSignature)
}

func TestAddBadEncRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	good := newEnc(t)
	unreduced := bytes.Clone(good)
	for i := range 384 {
		unreduced[i] = 0xff
	}
	for name, enc := range map[string]devicekey.EncPublic{
		"empty":     nil,
		"short":     good[:len(good)-1],
		"long":      append(bytes.Clone(good), 0),
		"unreduced": unreduced,
	} {
		t.Run(name, func(t *testing.T) {
			c.t = t
			c.rejectBody(first, addBody(newSigner(t), enc, "x"), chain.ErrBadEnc)
		})
	}
}

func TestAddReusedEncRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	firstEnc := c.entry(first.ID()).InitialEnc
	c.rejectBody(first, addBody(newSigner(t), firstEnc, "x"), chain.ErrEncReused)

	b, encB := c.addDevice(first)
	c.append(first, revokeBody(b.ID()))
	c.rejectBody(first, addBody(newSigner(t), encB, "x"), chain.ErrEncReused)

	rotated := newEnc(t)
	c.append(first, rotateBody(rotated.Hash()))
	c.rejectBody(first, addBody(newSigner(t), rotated, "x"), chain.ErrEncReused)
	c.rejectBody(first, addBody(newSigner(t), firstEnc, "x"), chain.ErrEncReused)
}

func TestAddNameTooLong(t *testing.T) {
	c, first, _ := newAccount(t)
	c.rejectBody(first, addBody(newSigner(t), newEnc(t), strings.Repeat("n", chain.MaxName+1)), chain.ErrName)
	c.rejectBody(first, addBody(newSigner(t), newEnc(t), strings.Repeat("é", 33)), chain.ErrName)
	c.append(first, addBody(newSigner(t), newEnc(t), strings.Repeat("n", chain.MaxName)))
	c.append(first, addBody(newSigner(t), newEnc(t), strings.Repeat("é", 32)))
	if _, err := chain.AppendRecovery(c.s, first, newSigner(t), strings.Repeat("n", chain.MaxName+1), c.now); !errors.Is(err, chain.ErrName) {
		t.Fatalf("recovery name: %v", err)
	}
}

func TestAddNameWithControlRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	for _, name := range []string{"", "evil\x1b[2Jlaptop", "a\rb", "a\x7fb", "rtl\u202ex", `a"b`, "a<b"} {
		c.rejectBody(first, addBody(newSigner(t), newEnc(t), name), chain.ErrName)
		if _, err := chain.AppendRecovery(c.s, first, newSigner(t), name, c.now); !errors.Is(err, chain.ErrName) {
			t.Fatalf("recovery name %q: %v", name, err)
		}
	}
	c.append(first, addBody(newSigner(t), newEnc(t), "Küche 書斎 🙂"))
}

func TestReplaceRecovery(t *testing.T) {
	c, first, rec := newAccount(t)
	newRec := newSigner(t)
	c.appendRecovery(first, newRec)
	if _, ok := c.s.Device(rec.ID()); ok {
		t.Fatal("old recovery entry still active")
	}
	if e := c.entry(newRec.ID()); e.Kind != chain.KindRecovery || e.AddedBy != first.ID() || e.Name != "paper" {
		t.Fatalf("new recovery entry: %+v", e)
	}
	c.rejectBody(rec, addBody(newSigner(t), newEnc(t), "x"), chain.ErrSignerNotActive)
	c.addDevice(newRec)

	// The recovery entry can replace itself.
	newer := newSigner(t)
	c.appendRecovery(newRec, newer)
	if _, ok := c.s.Device(newRec.ID()); ok {
		t.Fatal("replaced recovery entry still active")
	}
	if _, err := chain.VerifyRecovery(c.links, newer.PublicKey(), c.now); err != nil {
		t.Fatal(err)
	}
	recoveries := 0
	for _, e := range c.s.Devices() {
		if e.Kind == chain.KindRecovery {
			recoveries++
		}
	}
	if recoveries != 1 {
		t.Fatalf("%d active recovery entries", recoveries)
	}
}

func TestAddRecoveryWithoutCoSigRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	newRec := newSigner(t)
	l, err := chain.AppendRecovery(c.s, first, newRec, "paper", c.now)
	if err != nil {
		t.Fatal(err)
	}
	c.accepts(l)
	l.CoSig = nil
	c.reject(l, chain.ErrCoSignature)
	l.CoSig = first.Sign(coSigDomain, l.Payload)
	c.reject(l, chain.ErrCoSignature)
	l.CoSig = newRec.Sign(sigDomain, l.Payload)
	c.reject(l, chain.ErrCoSignature)

	b := chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: newRec.PublicKey(), Name: "paper", Kind: chain.KindRecovery}}
	c.rejectBody(first, b, chain.ErrCoSignature)

	// A co-signature on a link that takes none.
	d := c.sign(first, addBody(newSigner(t), newEnc(t), "x"))
	d.CoSig = first.Sign(coSigDomain, d.Payload)
	c.reject(d, chain.ErrCoSignature)
}

func TestAddRecoveryShapeRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	newRec := newSigner(t)
	cosigned := func(b chain.Body) chain.Link {
		l := c.sign(first, b)
		l.CoSig = newRec.Sign(coSigDomain, l.Payload)
		return l
	}
	withEnc := chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: newRec.PublicKey(), Enc: newEnc(t), Name: "r", Kind: chain.KindRecovery}}
	c.reject(cosigned(withEnc), chain.ErrFieldsForType)
	unknownKind := addBody(newSigner(t), newEnc(t), "x")
	unknownKind.Device.Kind = "server"
	c.rejectBody(first, unknownKind, chain.ErrFieldsForType)
}

func TestEntryAddedAt(t *testing.T) {
	c, first, _ := newAccount(t)
	c.now = t0.Add(90*time.Second + 400*time.Millisecond)
	d, _ := c.addDevice(first)
	e := c.entry(d.ID())
	want := t0.Add(90 * time.Second)
	if !e.AddedAt.Equal(want) || !e.KeySince.Equal(want) || e.AddedSeq != 1 || e.AddedBy != first.ID() {
		t.Fatalf("entry: %+v", e)
	}
	if e.AddedAt.Location() != time.UTC {
		t.Fatalf("AddedAt location %v", e.AddedAt.Location())
	}
}

// Revoke

func TestRevokeRemovesDevice(t *testing.T) {
	c, first, rec := newAccount(t)
	b, _ := c.addDevice(first)
	c.append(first, revokeBody(b.ID()))
	if _, ok := c.s.Device(b.ID()); ok {
		t.Fatal("revoked device still active")
	}
	if _, ok := c.s.MessageSender(b.ID()); ok {
		t.Fatal("revoked device is a message sender")
	}
	if len(c.s.Devices()) != 2 {
		t.Fatalf("Devices: %+v", c.s.Devices())
	}

	self, _ := c.addDevice(first)
	c.append(self, revokeBody(self.ID()))
	if _, ok := c.s.Device(self.ID()); ok {
		t.Fatal("self-revoked device still active")
	}

	c.append(first, revokeBody(rec.ID()))
	if _, ok := c.s.Device(rec.ID()); ok {
		t.Fatal("revoked recovery entry still active")
	}
	if _, err := chain.Verify(c.links, c.pin(), c.now); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeInactiveTargetRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	b, _ := c.addDevice(first)
	c.append(first, revokeBody(b.ID()))
	c.rejectBody(first, revokeBody(b.ID()), chain.ErrTargetNotActive)
	c.rejectBody(first, revokeBody(newSigner(t).ID()), chain.ErrTargetNotActive)
}

// Rotate

func TestRotateUpdatesEncHash(t *testing.T) {
	c, first, _ := newAccount(t)
	initial := c.entry(first.ID()).InitialEnc
	c.now = t0.Add(7 * 24 * time.Hour)
	next := newEnc(t)
	c.append(first, rotateBody(next.Hash()))
	e := c.entry(first.ID())
	if e.EncHash != next.Hash() || !e.KeySince.Equal(c.now) || !bytes.Equal(e.InitialEnc, initial) || !e.AddedAt.Equal(t0) {
		t.Fatalf("entry after rotate: %+v", e)
	}
	s, err := chain.Verify(c.links, c.pin(), c.now)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Device(first.ID()); v.EncHash != next.Hash() || !v.KeySince.Equal(c.now) {
		t.Fatalf("verified entry: %+v", v)
	}
}

func TestRotateReusedKeyRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	initial := c.entry(first.ID()).EncHash
	c.rejectBody(first, rotateBody(initial), chain.ErrEncReused)
	h1 := newEnc(t).Hash()
	c.append(first, rotateBody(h1))
	c.rejectBody(first, rotateBody(h1), chain.ErrEncReused)
	c.rejectBody(first, rotateBody(initial), chain.ErrEncReused)
	_, encB := c.addDevice(first)
	c.rejectBody(first, rotateBody(encB.Hash()), chain.ErrEncReused)
}

func TestRotateByRecoveryRejected(t *testing.T) {
	c, first, rec := newAccount(t)
	c.rejectBody(rec, rotateBody(newEnc(t).Hash()), chain.ErrSignerNotAllowed)
	e := c.enroll(first, 1)
	c.rejectBody(e, rotateBody(newEnc(t).Hash()), chain.ErrSignerNotAllowed)
}

func TestRotateByOtherDeviceRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	b, encB := c.addDevice(first)
	next := newEnc(t).Hash()
	c.append(first, rotateBody(next))
	if c.entry(first.ID()).EncHash != next {
		t.Fatal("signer's key not rotated")
	}
	if c.entry(b.ID()).EncHash != encB.Hash() {
		t.Fatal("rotate by A changed B's key")
	}
	// Naming B as the signer needs B's signature.
	body := c.fill(first, rotateBody(newEnc(t).Hash()))
	body.Signer = b.ID()
	c.reject(signPayload(first, marshal(t, body)), chain.ErrSignature)
	if c.entry(b.ID()).EncHash != encB.Hash() {
		t.Fatal("B's key changed")
	}
}

func TestEncReservedAfterRotate(t *testing.T) {
	c, first, _ := newAccount(t)
	initial := c.entry(first.ID()).EncHash
	next := newEnc(t).Hash()
	if !c.s.EncReserved(initial) || c.s.EncReserved(next) {
		t.Fatal("before the rotate")
	}
	c.append(first, rotateBody(next))
	if !c.s.EncReserved(initial) || !c.s.EncReserved(next) {
		t.Fatal("after the rotate")
	}
	b, encB := c.addDevice(first)
	c.append(first, revokeBody(b.ID()))
	if !c.s.EncReserved(encB.Hash()) {
		t.Fatal("a revoked device's key is not reserved")
	}
	if c.s.Clone().EncReserved(newEnc(t).Hash()) || !c.s.Clone().EncReserved(next) {
		t.Fatal("Clone")
	}
}

func TestRotationsList(t *testing.T) {
	c, first, _ := newAccount(t)
	b, _ := c.addDevice(first)
	type rot struct {
		by   *devicekey.Signer
		hash devicekey.EncHash
		link chain.Link
		at   time.Time
	}
	var all []rot
	for i, by := range []*devicekey.Signer{first, b, first} {
		c.now = t0.Add(time.Duration(i+1) * 7 * 24 * time.Hour)
		h := newEnc(t).Hash()
		all = append(all, rot{by, h, c.append(by, rotateBody(h)), c.now})
	}
	want := func(by *devicekey.Signer) []chain.Rotation {
		var out []chain.Rotation
		for i, r := range all {
			if r.by == by {
				out = append(out, chain.Rotation{Seq: uint64(i + 2), Time: r.at, EncHash: r.hash, LinkHash: r.link.Hash()})
			}
		}
		return out
	}
	check := func(name string, s *chain.State) {
		t.Helper()
		for _, by := range []*devicekey.Signer{first, b} {
			if got := s.Rotations(by.ID()); !slices.Equal(got, want(by)) {
				t.Errorf("%s: Rotations = %+v, want %+v", name, got, want(by))
			}
		}
		if got := s.Rotations(newSigner(t).ID()); len(got) != 0 {
			t.Errorf("%s: unknown device has rotations %+v", name, got)
		}
	}
	check("applied", c.s)
	v, err := chain.Verify(c.links, c.pin(), c.now)
	if err != nil {
		t.Fatal(err)
	}
	check("verified", v)
	check("clone", c.s.Clone())

	// The result is a copy, and a revoke keeps the revoked device's history.
	c.s.Rotations(first.ID())[0].Seq = 99
	c.append(first, revokeBody(b.ID()))
	check("after revoke", c.s)
}

// Enrollment

func TestEnrollmentAddsUntilMax(t *testing.T) {
	c, first, _ := newAccount(t)
	e := c.enroll(first, 2)
	d1, _ := c.addDevice(e)
	d2, _ := c.addDevice(e)
	for _, d := range []*devicekey.Signer{d1, d2} {
		if en := c.entry(d.ID()); !en.Restricted || en.AddedBy != e.ID() || en.Kind != chain.KindDevice {
			t.Fatalf("enrolled entry: %+v", en)
		}
		if _, ok := c.s.MessageSender(d.ID()); !ok {
			t.Fatal("enrolled device cannot send")
		}
	}
	if _, ok := c.s.Device(e.ID()); ok {
		t.Fatal("enrollment key listed as a device")
	}
	c.rejectBody(e, addBody(newSigner(t), newEnc(t), "x"), chain.ErrEnrollmentExhausted)
	if _, err := chain.Verify(c.links, c.pin(), c.now); err != nil {
		t.Fatal(err)
	}
}

func TestEnrollmentExpired(t *testing.T) {
	c, first, _ := newAccount(t)
	e := c.enroll(first, 5)
	c.now = t0.Add(time.Hour)
	c.addDevice(e)
	c.now = t0.Add(time.Hour + time.Second)
	c.rejectBody(e, addBody(newSigner(t), newEnc(t), "x"), chain.ErrEnrollmentExpired)
}

func TestEnrollmentBackdatedAddRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	e := c.enroll(first, 5)
	c.now = t0.Add(2 * time.Hour)
	c.append(first, vetoBody("r1"))
	b := c.fill(e, addBody(newSigner(t), newEnc(t), "x"))
	b.Time = t0.Add(30 * time.Minute)
	c.reject(signPayload(e, marshal(t, b)), chain.ErrTimeNotMonotonic)
}

func TestEnrollmentRevoked(t *testing.T) {
	c, first, _ := newAccount(t)
	e := c.enroll(first, 5)
	c.append(first, revokeBody(e.ID()))
	c.rejectBody(e, addBody(newSigner(t), newEnc(t), "x"), chain.ErrSignerNotActive)
	c.rejectBody(first, revokeBody(e.ID()), chain.ErrTargetNotActive)
}

func enrollmentIDs(s *chain.State) []devicekey.ID {
	var ids []devicekey.ID
	for _, e := range s.Enrollments() {
		ids = append(ids, e.ID)
	}
	return ids
}

func TestRevokeCreatorDeactivatesEnrollment(t *testing.T) {
	c, first, rec := newAccount(t)
	b, _ := c.addDevice(first)
	byB := c.enroll(b, 5)
	byFirst := c.enroll(first, 5)
	byRec := c.enroll(rec, 5)
	c.append(first, revokeBody(b.ID()))
	if got := enrollmentIDs(c.s); !slices.Equal(got, []devicekey.ID{byFirst.ID(), byRec.ID()}) {
		t.Fatalf("after revoking the creator: %v", got)
	}
	c.rejectBody(first, revokeBody(byB.ID()), chain.ErrTargetNotActive)

	// Replacing the recovery key ends the enrollment keys the old one created.
	c.appendRecovery(first, newSigner(t))
	if got := enrollmentIDs(c.s); !slices.Equal(got, []devicekey.ID{byFirst.ID()}) {
		t.Fatalf("after replacing the recovery key: %v", got)
	}
	// A revoked recovery entry takes its enrollment keys with it too.
	c2, first2, rec2 := newAccount(t)
	e2 := c2.enroll(rec2, 1)
	c2.append(first2, revokeBody(rec2.ID()))
	if got := enrollmentIDs(c2.s); len(got) != 0 {
		t.Fatalf("after revoking the recovery entry: %v", got)
	}
	c2.rejectBody(e2, addBody(newSigner(t), newEnc(t), "x"), chain.ErrSignerNotActive)

	// Verify rebuilds the same state from the links.
	s, err := chain.Verify(c.links, c.pin(), c.now)
	if err != nil {
		t.Fatal(err)
	}
	if got := enrollmentIDs(s); !slices.Equal(got, []devicekey.ID{byFirst.ID()}) {
		t.Fatalf("verified state: %v", got)
	}
}

func TestEnrollmentFromRevokedCreatorCannotAdd(t *testing.T) {
	c, first, _ := newAccount(t)
	b, _ := c.addDevice(first)
	e := c.enroll(b, 5)
	c.addDevice(e)
	c.append(first, revokeBody(b.ID()))
	c.rejectBody(e, addBody(newSigner(t), newEnc(t), "x"), chain.ErrSignerNotActive)
	// Its ID stays reserved.
	c.rejectBody(first, enrollBody(e.PublicKey(), c.now.Add(time.Hour), 1), chain.ErrIDReused)
}

func TestEnrollmentsListed(t *testing.T) {
	c, first, rec := newAccount(t)
	if got := c.s.Enrollments(); len(got) != 0 {
		t.Fatalf("new account: %+v", got)
	}
	e1 := c.enroll(first, 2)
	c.now = c.now.Add(time.Minute)
	e2 := c.enroll(rec, 3)
	c.addDevice(e2)
	got := c.s.Enrollments()
	want := []chain.EnrollmentEntry{
		{ID: e1.ID(), Key: e1.PublicKey(), ExpiresAt: t0.Add(time.Hour), MaxDevices: 2, Used: 0, CreatedBy: first.ID(), CreatedSeq: 1},
		{ID: e2.ID(), Key: e2.PublicKey(), ExpiresAt: t0.Add(time.Minute + time.Hour), MaxDevices: 3, Used: 1, CreatedBy: rec.ID(), CreatedSeq: 2},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.ID != w.ID || !bytes.Equal(g.Key, w.Key) || !g.ExpiresAt.Equal(w.ExpiresAt) || g.MaxDevices != w.MaxDevices ||
			g.Used != w.Used || g.CreatedBy != w.CreatedBy || g.CreatedSeq != w.CreatedSeq {
			t.Fatalf("enrollment %d: got %+v, want %+v", i, g, w)
		}
	}
	got[0].Key[0] ^= 1
	if k := c.s.Enrollments()[0].Key; !bytes.Equal(k, e1.PublicKey()) {
		t.Fatal("editing a returned key changed the state")
	}
	c.append(first, revokeBody(e1.ID()))
	if ids := enrollmentIDs(c.s); !slices.Equal(ids, []devicekey.ID{e2.ID()}) {
		t.Fatalf("after revoke: %v", ids)
	}
}

func TestEnrollmentLifetimeCap(t *testing.T) {
	c, first, _ := newAccount(t)
	key := func() ed25519.PublicKey { return newSigner(t).PublicKey() }
	for name, b := range map[string]chain.Body{
		"over lifetime": enrollBody(key(), c.now.Add(chain.MaxEnrollment+time.Second), 1),
		"zero lifetime": enrollBody(key(), c.now, 1),
		"expired":       enrollBody(key(), c.now.Add(-time.Hour), 1),
		"zero devices":  enrollBody(key(), c.now.Add(time.Hour), 0),
		"neg devices":   enrollBody(key(), c.now.Add(time.Hour), -1),
		"over devices":  enrollBody(key(), c.now.Add(time.Hour), 1001),
	} {
		t.Run(name, func(t *testing.T) {
			c.t = t
			c.rejectBody(first, b, chain.ErrEnrollmentBounds)
		})
	}
	c.t = t
	for _, b := range []chain.Body{
		enrollBody(key(), c.now.Add(chain.MaxEnrollment), 1000),
		enrollBody(key(), c.now.Add(time.Second), 1),
	} {
		l, err := chain.Append(c.s, first, b, c.now)
		if err != nil {
			t.Fatal(err)
		}
		c.accepts(l)
	}
}

func TestEnrollmentKeyReuseRejected(t *testing.T) {
	c, first, rec := newAccount(t)
	exp := c.now.Add(time.Hour)
	c.rejectBody(first, enrollBody(first.PublicKey(), exp, 1), chain.ErrIDReused)
	c.rejectBody(first, enrollBody(rec.PublicKey(), exp, 1), chain.ErrIDReused)
	e := c.enroll(first, 1)
	c.rejectBody(first, enrollBody(e.PublicKey(), exp, 1), chain.ErrIDReused)
	c.rejectBody(first, addBody(e, newEnc(t), "x"), chain.ErrIDReused)
	c.append(first, revokeBody(e.ID()))
	c.rejectBody(first, enrollBody(e.PublicKey(), exp, 1), chain.ErrIDReused)
	d, _ := c.addDevice(first)
	c.append(first, revokeBody(d.ID()))
	c.rejectBody(first, enrollBody(d.PublicKey(), exp, 1), chain.ErrIDReused)
}

func TestEnrolledDeviceCannotRevokeOthers(t *testing.T) {
	c, first, rec := newAccount(t)
	e := c.enroll(first, 2)
	d, _ := c.addDevice(e)
	d2, _ := c.addDevice(e)
	c.rejectBody(d, revokeBody(first.ID()), chain.ErrSignerNotAllowed)
	c.rejectBody(d, revokeBody(rec.ID()), chain.ErrSignerNotAllowed)
	c.rejectBody(d, revokeBody(e.ID()), chain.ErrSignerNotAllowed)
	c.rejectBody(d, revokeBody(d2.ID()), chain.ErrSignerNotAllowed)
	c.rejectBody(d, addBody(newSigner(t), newEnc(t), "x"), chain.ErrSignerNotAllowed)
	c.rejectBody(d, enrollBody(newSigner(t).PublicKey(), c.now.Add(time.Hour), 1), chain.ErrSignerNotAllowed)
	c.rejectBody(d, vetoBody("r1"), chain.ErrSignerNotAllowed)
	if _, err := chain.AppendRecovery(c.s, d, newSigner(t), "r", c.now); !errors.Is(err, chain.ErrSignerNotAllowed) {
		t.Fatalf("recovery add by restricted device: %v", err)
	}
}

func TestEnrolledDeviceCanRotateAndRevokeItself(t *testing.T) {
	c, first, _ := newAccount(t)
	e := c.enroll(first, 1)
	d, _ := c.addDevice(e)
	next := newEnc(t).Hash()
	c.append(d, rotateBody(next))
	if en := c.entry(d.ID()); en.EncHash != next || !en.Restricted {
		t.Fatalf("entry: %+v", en)
	}
	c.append(d, revokeBody(d.ID()))
	if _, ok := c.s.Device(d.ID()); ok {
		t.Fatal("self-revoked enrolled device still active")
	}
}

func TestEnrollmentKeyOnlyAddsDevices(t *testing.T) {
	c, first, _ := newAccount(t)
	e := c.enroll(first, 5)
	c.rejectBody(e, revokeBody(first.ID()), chain.ErrSignerNotAllowed)
	c.rejectBody(e, revokeBody(e.ID()), chain.ErrSignerNotAllowed)
	c.rejectBody(e, enrollBody(newSigner(t).PublicKey(), c.now.Add(time.Hour), 1), chain.ErrSignerNotAllowed)
	c.rejectBody(e, vetoBody("r1"), chain.ErrSignerNotAllowed)
	if _, err := chain.AppendRecovery(c.s, e, newSigner(t), "r", c.now); !errors.Is(err, chain.ErrSignerNotAllowed) {
		t.Fatalf("recovery add by enrollment key: %v", err)
	}
}

// Veto

func TestVetoReset(t *testing.T) {
	c, first, rec := newAccount(t)
	c.append(first, vetoBody("reset_2026-11-20"))
	c.append(rec, vetoBody("R"))
	if _, err := chain.Verify(c.links, c.pin(), c.now); err != nil {
		t.Fatal(err)
	}
}

func TestVetoResetIDBounds(t *testing.T) {
	c, first, _ := newAccount(t)
	for _, id := range []string{"", strings.Repeat("a", 65), "a b", "a.b", "é", "a/b", "a\n"} {
		c.rejectBody(first, vetoBody(id), chain.ErrResetID)
	}
	c.append(first, vetoBody(strings.Repeat("Z", 64)))
	c.append(first, vetoBody("aZ09_-"))
}

// Structure

func TestReorderRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	c.addDevice(first)
	c.append(first, vetoBody("r1"))
	pin := chain.Pin{Genesis: c.links[0].Hash()}
	for _, links := range [][]chain.Link{
		{c.links[0], c.links[2], c.links[1]},
		{c.links[0], c.links[1], c.links[1]},
		{c.links[0], c.links[2]},
	} {
		if _, err := chain.Verify(links, pin, c.now); !errors.Is(err, chain.ErrSeq) {
			t.Fatalf("got %v", err)
		}
	}
}

func TestWrongPrevRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	c.addDevice(first)
	b := c.fill(first, vetoBody("r1"))
	b.Prev = chain.Hash{1}
	c.reject(signPayload(first, marshal(t, b)), chain.ErrPrev)
	b.Prev = c.links[0].Hash()
	c.reject(signPayload(first, marshal(t, b)), chain.ErrPrev)
}

func TestWrongAccountRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	for _, a := range []string{"acct-2", "", "ACCT-1"} {
		b := c.fill(first, vetoBody("r1"))
		b.Account = a
		c.reject(signPayload(first, marshal(t, b)), chain.ErrAccount)
	}
}

func TestUnknownFieldRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	p := string(marshal(t, c.fill(first, addBody(newSigner(t), newEnc(t), "x"))))
	for _, bad := range []string{
		`{"extra":1,` + p[1:],
		strings.Replace(p, `"kind":"device"`, `"kind":"device","extra":1`, 1),
	} {
		c.reject(signPayload(first, []byte(bad)), chain.ErrNonCanonical)
	}
}

func TestUnknownTypeRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	c.rejectBody(first, chain.Body{Type: "merge"}, chain.ErrUnknownType)
	c.rejectBody(first, chain.Body{Type: ""}, chain.ErrUnknownType)
	c.rejectBody(first, chain.Body{Type: "Add", Device: addBody(newSigner(t), newEnc(t), "x").Device}, chain.ErrUnknownType)
}

func TestVersionRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	for _, v := range []int{0, 2, -1} {
		b := c.fill(first, vetoBody("r1"))
		b.V = v
		c.reject(signPayload(first, marshal(t, b)), chain.ErrVersion)
	}
}

func TestNonCanonicalPayloadRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	enc := newEnc(t)
	p := string(marshal(t, c.fill(first, addBody(newSigner(t), enc, "laptop"))))
	c.accepts(signPayload(first, []byte(p)))

	b64 := base64.StdEncoding.EncodeToString(enc)
	if !strings.HasSuffix(b64, "==") {
		t.Fatalf("encryption key base64 %q has no padding", b64[len(b64)-4:])
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := strings.IndexByte(alphabet, b64[len(b64)-3])
	lenient := b64[:len(b64)-3] + string(alphabet[last|1]) + "=="

	cases := map[string]string{
		"duplicate key":     `{"v":1,` + p[1:],
		"upper-case key":    strings.Replace(p, `"type":`, `"Type":`, 1),
		"trailing space":    p + " ",
		"trailing newline":  p + "\n",
		"trailing object":   p + "{}",
		"inner whitespace":  strings.Replace(p, `,"seq":`, `, "seq":`, 1),
		"reordered keys":    `{` + strings.TrimSuffix(strings.TrimPrefix(p, `{"v":1,`), `}`) + `,"v":1}`,
		"missing field":     strings.Replace(p, `"account":"acct-1",`, ``, 1),
		"time offset":       strings.Replace(p, `"time":"2026-11-20T12:00:00Z"`, `"time":"2026-11-20T13:00:00+01:00"`, 1),
		"time zero offset":  strings.Replace(p, `"time":"2026-11-20T12:00:00Z"`, `"time":"2026-11-20T12:00:00+00:00"`, 1),
		"fractional second": strings.Replace(p, `"time":"2026-11-20T12:00:00Z"`, `"time":"2026-11-20T12:00:00.5Z"`, 1),
		"escaped letter":    strings.Replace(p, `"name":"laptop"`, `"name":"l\u0061ptop"`, 1),
		"lenient base64":    strings.Replace(p, b64, lenient, 1),
		"upper-case prev":   strings.Replace(p, `"prev":"`+hexOf(c.s.Head()), `"prev":"`+strings.ToUpper(hexOf(c.s.Head())), 1),
		"null optional":     strings.Replace(p, `"device":`, `"target":null,"device":`, 1),
		"string number":     strings.Replace(p, `"v":1`, `"v":"1"`, 1),
		"float number":      strings.Replace(p, `"v":1`, `"v":1.0`, 1),
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			if bad == p {
				t.Fatal("edit did not change the payload")
			}
			c.t = t
			c.reject(signPayload(first, []byte(bad)), chain.ErrNonCanonical)
		})
	}
}

func hexOf(h chain.Hash) string {
	b, _ := h.MarshalText()
	return string(b)
}

func TestFieldNotUsedByTypeRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	dev := addBody(newSigner(t), newEnc(t), "x").Device
	id := first.ID()
	h := newEnc(t).Hash()
	enr := enrollBody(newSigner(t).PublicKey(), c.now.Add(time.Hour), 1).Enroll
	for name, b := range map[string]chain.Body{
		"add without device":     {Type: chain.TypeAdd},
		"add with target":        {Type: chain.TypeAdd, Device: dev, Target: &id},
		"add with recovery":      {Type: chain.TypeAdd, Device: dev, Recovery: dev},
		"add with reset id":      {Type: chain.TypeAdd, Device: dev, ResetID: "r"},
		"revoke without target":  {Type: chain.TypeRevoke},
		"revoke with device":     {Type: chain.TypeRevoke, Target: &id, Device: dev},
		"rotate without hash":    {Type: chain.TypeRotate},
		"rotate with target":     {Type: chain.TypeRotate, EncHash: &h, Target: &id},
		"enroll without enroll":  {Type: chain.TypeEnroll},
		"enroll with reset id":   {Type: chain.TypeEnroll, Enroll: enr, ResetID: "r"},
		"veto with enc hash":     {Type: chain.TypeVetoReset, ResetID: "r", EncHash: &h},
		"veto with enrollment":   {Type: chain.TypeVetoReset, ResetID: "r", Enroll: enr},
		"revoke with enc hash":   {Type: chain.TypeRevoke, Target: &id, EncHash: &h},
		"rotate with enrollment": {Type: chain.TypeRotate, EncHash: &h, Enroll: enr},
		"enroll with device":     {Type: chain.TypeEnroll, Enroll: enr, Device: dev},
		"veto with recovery":     {Type: chain.TypeVetoReset, ResetID: "r", Recovery: dev},
		"revoke with reset id":   {Type: chain.TypeRevoke, Target: &id, ResetID: "r"},
		"rotate with device":     {Type: chain.TypeRotate, EncHash: &h, Device: dev},
		"enroll with target":     {Type: chain.TypeEnroll, Enroll: enr, Target: &id},
		"veto with device":       {Type: chain.TypeVetoReset, ResetID: "r", Device: dev},
		"add with enc hash":      {Type: chain.TypeAdd, Device: dev, EncHash: &h},
		"revoke with enrollment": {Type: chain.TypeRevoke, Target: &id, Enroll: enr},
		"rotate with reset id":   {Type: chain.TypeRotate, EncHash: &h, ResetID: "r"},
		"enroll with enc hash":   {Type: chain.TypeEnroll, Enroll: enr, EncHash: &h},
		"veto with target":       {Type: chain.TypeVetoReset, ResetID: "r", Target: &id},
		"revoke with recovery":   {Type: chain.TypeRevoke, Target: &id, Recovery: dev},
		"enroll with recovery":   {Type: chain.TypeEnroll, Enroll: enr, Recovery: dev},
		"rotate with recovery":   {Type: chain.TypeRotate, EncHash: &h, Recovery: dev},
		"add with enrollment":    {Type: chain.TypeAdd, Device: dev, Enroll: enr},
		"veto with target only":  {Type: chain.TypeVetoReset, Target: &id},
	} {
		t.Run(name, func(t *testing.T) {
			c.t = t
			c.rejectBody(first, b, chain.ErrFieldsForType)
		})
	}
}

func TestTimeNotMonotonicRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	c.now = t0.Add(time.Minute)
	c.append(first, vetoBody("r1"))
	b := c.fill(first, vetoBody("r2"))
	b.Time = c.now.Add(-time.Second)
	c.reject(signPayload(first, marshal(t, b)), chain.ErrTimeNotMonotonic)
	b.Time = c.now
	c.accepts(signPayload(first, marshal(t, b)))
}

func TestFutureLinkRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	b := c.fill(first, vetoBody("r1"))
	b.Time = c.now.Add(chain.MaxSkew + time.Second)
	c.reject(signPayload(first, marshal(t, b)), chain.ErrFutureLink)
	b.Time = c.now.Add(chain.MaxSkew)
	c.accepts(signPayload(first, marshal(t, b)))
}

func TestAppendAfterFastClock(t *testing.T) {
	c, first, _ := newAccount(t)
	ahead := t0.Add(3 * time.Minute)
	l, err := chain.Append(c.s, first, vetoBody("r1"), ahead)
	if err != nil {
		t.Fatal(err)
	}
	c.add(l)
	l2 := c.append(first, vetoBody("r2"))
	var b chain.Body
	if err := json.Unmarshal(l2.Payload, &b); err != nil {
		t.Fatal(err)
	}
	if !b.Time.Equal(ahead) {
		t.Fatalf("link time %v, want %v", b.Time, ahead)
	}
}

func TestAppendFillsFields(t *testing.T) {
	c, first, _ := newAccount(t)
	now := t0.Add(999 * time.Millisecond).In(time.FixedZone("plus1", 3600))
	l, err := chain.Append(c.s, first, chain.Body{V: 7, Seq: 9, Account: "other", Type: chain.TypeVetoReset, ResetID: "r1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	var b chain.Body
	if err := json.Unmarshal(l.Payload, &b); err != nil {
		t.Fatal(err)
	}
	if b.V != chain.Version || b.Seq != 1 || b.Prev != c.s.Head() || b.Account != account || b.Signer != first.ID() || !b.Time.Equal(t0) {
		t.Fatalf("body: %+v", b)
	}
	if !bytes.Contains(l.Payload, []byte(`"time":"2026-11-20T12:00:00Z"`)) {
		t.Fatalf("payload time not UTC whole seconds: %s", l.Payload)
	}
	if len(l.CoSig) != 0 || !devicekey.Verify(first.PublicKey(), sigDomain, l.Payload, l.Sig) {
		t.Fatal("link signatures")
	}
	if c.s.Seq() != 0 {
		t.Fatal("Append changed the state")
	}
}

func TestApplyIsAtomic(t *testing.T) {
	c, first, _ := newAccount(t)
	d, enc := newSigner(t), newEnc(t)
	// Fails on the name after the key, ID and encryption key checks passed.
	c.rejectBody(first, addBody(d, enc, strings.Repeat("n", chain.MaxName+1)), chain.ErrName)
	c.append(first, addBody(d, enc, "ok"))

	e := c.enroll(first, 1)
	c.now = c.now.Add(2 * time.Hour)
	c.rejectBody(e, addBody(newSigner(t), newEnc(t), "x"), chain.ErrEnrollmentExpired)
}

func TestCloneIsIndependent(t *testing.T) {
	c, first, _ := newAccount(t)
	before := c.entry(first.ID())
	cl := c.s.Clone()
	l, err := chain.Append(cl, first, rotateBody(newEnc(t).Hash()), c.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.Apply(l, c.now); err != nil {
		t.Fatal(err)
	}
	d := newSigner(t)
	l, err = chain.Append(cl, first, addBody(d, newEnc(t), "x"), c.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.Apply(l, c.now); err != nil {
		t.Fatal(err)
	}
	if c.s.Seq() != 0 || c.entry(first.ID()).EncHash != before.EncHash {
		t.Fatal("Apply on a clone changed the original")
	}
	if _, ok := c.s.Device(d.ID()); ok {
		t.Fatal("device added to a clone appears in the original")
	}
	// Returned entries do not alias the state.
	before.Sign[0] ^= 1
	before.InitialEnc[0] ^= 1
	if after := c.entry(first.ID()); !bytes.Equal(after.Sign, first.PublicKey()) || after.InitialEnc.Hash() != after.EncHash {
		t.Fatal("editing a returned entry changed the state")
	}
	k, _ := c.s.MessageSender(first.ID())
	k[0] ^= 1
	if k2, _ := c.s.MessageSender(first.ID()); !bytes.Equal(k2, first.PublicKey()) {
		t.Fatal("editing a returned sender key changed the state")
	}
}

func TestCloneOfEmptyStateAppliesGenesis(t *testing.T) {
	first, rec := newSigner(t), newSigner(t)
	g, err := chain.NewGenesis(account, first, newEnc(t), "laptop", rec, t0)
	if err != nil {
		t.Fatal(err)
	}
	s := new(chain.State).Clone()
	if err := s.Apply(g, t0); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Device(first.ID()); !ok {
		t.Fatal("genesis device not active")
	}
}

// Pinning

func TestEmptyChainRejected(t *testing.T) {
	if _, err := chain.Verify(nil, chain.Pin{}, t0); !errors.Is(err, chain.ErrEmpty) {
		t.Fatalf("Verify: %v", err)
	}
	if _, err := chain.VerifyRecovery([]chain.Link{}, newSigner(t).PublicKey(), t0); !errors.Is(err, chain.ErrEmpty) {
		t.Fatalf("VerifyRecovery: %v", err)
	}
}

func TestGenesisMismatchIsDistinct(t *testing.T) {
	c, first, _ := newAccount(t)
	c.addDevice(first)
	other, _, _ := newAccount(t)
	for _, pin := range []chain.Pin{
		{Genesis: other.links[0].Hash()},
		{Genesis: other.links[0].Hash(), Seq: 1, Head: c.links[1].Hash()},
	} {
		_, err := chain.Verify(c.links, pin, c.now)
		if !errors.Is(err, chain.ErrGenesisMismatch) || errors.Is(err, chain.ErrFork) || errors.Is(err, chain.ErrRollback) {
			t.Fatalf("got %v", err)
		}
	}
}

func TestRollbackAgainstPin(t *testing.T) {
	c, first, _ := newAccount(t)
	c.addDevice(first)
	c.append(first, vetoBody("r1"))
	pin := c.pin()
	if _, err := chain.Verify(c.links[:2], pin, c.now); !errors.Is(err, chain.ErrRollback) {
		t.Fatalf("got %v", err)
	}
	if _, err := chain.Verify(c.links[:1], pin, c.now); !errors.Is(err, chain.ErrRollback) {
		t.Fatalf("got %v", err)
	}
	if _, err := chain.Verify(c.links, pin, c.now); err != nil {
		t.Fatal(err)
	}
	older := chain.Pin{Genesis: pin.Genesis, Seq: 1, Head: c.links[1].Hash()}
	if _, err := chain.Verify(c.links, older, c.now); err != nil {
		t.Fatal(err)
	}
}

func TestForkAgainstPin(t *testing.T) {
	c, first, _ := newAccount(t)
	c.addDevice(first)
	c.append(first, vetoBody("r1"))
	pin := c.pin()

	s := c.stateAt(1)
	alt, err := chain.Append(s, first, vetoBody("r2"), c.now)
	if err != nil {
		t.Fatal(err)
	}
	forked := []chain.Link{c.links[0], c.links[1], alt}
	if _, err := chain.Verify(forked, pin, c.now); !errors.Is(err, chain.ErrFork) {
		t.Fatalf("got %v", err)
	}
	if err := s.Apply(alt, c.now); err != nil {
		t.Fatal(err)
	}
	alt2, err := chain.Append(s, first, vetoBody("r3"), c.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := chain.Verify(append(forked, alt2), pin, c.now); !errors.Is(err, chain.ErrFork) {
		t.Fatalf("longer fork: got %v", err)
	}
}

// Sizes

func TestOversizePayloadRejected(t *testing.T) {
	c, first, _ := newAccount(t)
	p := marshal(t, c.fill(first, vetoBody("r1")))
	pad := append(bytes.Clone(p), bytes.Repeat([]byte(" "), chain.MaxPayload+1-len(p))...)
	c.reject(signPayload(first, pad), chain.ErrPayloadTooLarge)
	c.reject(signPayload(first, pad[:chain.MaxPayload]), chain.ErrNonCanonical)
}

func TestTooManyLinks(t *testing.T) {
	links := make([]chain.Link, chain.MaxLinks+1)
	if _, err := chain.Verify(links, chain.Pin{}, t0); !errors.Is(err, chain.ErrTooManyLinks) {
		t.Fatalf("Verify: %v", err)
	}
	if _, err := chain.VerifyRecovery(links, newSigner(t).PublicKey(), t0); !errors.Is(err, chain.ErrTooManyLinks) {
		t.Fatalf("VerifyRecovery: %v", err)
	}
	// At the cap the count check passes and the genesis check runs.
	if _, err := chain.Verify(links[:chain.MaxLinks], chain.Pin{}, t0); !errors.Is(err, chain.ErrGenesisMismatch) {
		t.Fatalf("at cap: %v", err)
	}
	c, first, _ := newAccount(t)
	c.addDevice(first)
	if _, err := chain.ProveFork(c.links, links, c.now); !errors.Is(err, chain.ErrNoFork) {
		t.Fatalf("ProveFork: %v", err)
	}
}

func TestChainBytesCap(t *testing.T) {
	// The caps run before any decoding, so a link over every size limit
	// reports the chain cap, not the payload cap.
	big := chain.Link{Payload: make([]byte, chain.MaxChainBytes+1)}
	if _, err := chain.Verify([]chain.Link{big}, chain.Pin{}, t0); !errors.Is(err, chain.ErrChainTooLarge) {
		t.Fatalf("one link: %v", err)
	}
	half := chain.MaxChainBytes / 2
	atCap := []chain.Link{
		{Payload: make([]byte, half-100), Sig: make([]byte, 64), CoSig: make([]byte, 36)},
		{Payload: make([]byte, half-64), Sig: make([]byte, 64)},
	}
	if _, err := chain.Verify(atCap, chain.Pin{}, t0); !errors.Is(err, chain.ErrGenesisMismatch) {
		t.Fatalf("at cap: %v", err)
	}
	atCap[1].CoSig = []byte{0}
	if _, err := chain.Verify(atCap, chain.Pin{}, t0); !errors.Is(err, chain.ErrChainTooLarge) {
		t.Fatalf("cap + 1: %v", err)
	}
	if _, err := chain.VerifyRecovery(atCap, newSigner(t).PublicKey(), t0); !errors.Is(err, chain.ErrChainTooLarge) {
		t.Fatalf("VerifyRecovery cap + 1: %v", err)
	}

	if testing.Short() {
		t.Skip("building a full-size chain")
	}
	// Apply holds the same cap, so a chain grown link by link stays one
	// Verify accepts.
	c, first, _ := newAccount(t)
	total := linkSize(c.links[0])
	name := strings.Repeat("n", chain.MaxName)
	for {
		l := c.sign(first, addBody(newSigner(t), newEnc(t), name))
		if total+linkSize(l) > chain.MaxChainBytes {
			c.reject(l, chain.ErrChainTooLarge)
			break
		}
		c.add(l)
		total += linkSize(l)
	}
	s, err := chain.Verify(c.links, c.pin(), c.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Devices()) != len(c.links)+1 {
		t.Fatalf("%d devices for %d links", len(s.Devices()), len(c.links))
	}
}

// Head, forks and senders

func TestCheckHeadEqual(t *testing.T) {
	c, first, _ := newAccount(t)
	c.addDevice(first)
	c.append(first, vetoBody("r1"))
	for i, l := range c.links {
		if r := c.s.CheckHead(uint64(i), l.Hash()); r != chain.HeadEqual {
			t.Fatalf("seq %d: %v", i, r)
		}
	}
}

func TestCheckHeadFork(t *testing.T) {
	c, first, _ := newAccount(t)
	c.addDevice(first)
	for seq := range uint64(2) {
		if r := c.s.CheckHead(seq, chain.Hash{9}); r != chain.HeadFork {
			t.Fatalf("seq %d: %v", seq, r)
		}
	}
	if r := c.s.CheckHead(0, c.links[1].Hash()); r != chain.HeadFork {
		t.Fatalf("hash of another seq: %v", r)
	}
}

func TestCheckHeadAhead(t *testing.T) {
	c, first, _ := newAccount(t)
	c.addDevice(first)
	for _, seq := range []uint64{2, 3, 1 << 63} {
		if r := c.s.CheckHead(seq, c.s.Head()); r != chain.HeadAhead {
			t.Fatalf("seq %d: %v", seq, r)
		}
	}
}

// forkedAccount returns a chain of four links and a validly signed branch
// of two links that conflicts with it from seq 2.
func forkedAccount(t *testing.T) (*testChain, []chain.Link, *devicekey.Signer) {
	t.Helper()
	c, first, _ := newAccount(t)
	c.addDevice(first)
	c.append(first, vetoBody("r1"))
	c.append(first, vetoBody("r2"))
	s := c.stateAt(1)
	var branch []chain.Link
	for _, id := range []string{"x1", "x2"} {
		l, err := chain.Append(s, first, vetoBody(id), c.now)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Apply(l, c.now); err != nil {
			t.Fatal(err)
		}
		branch = append(branch, l)
	}
	return c, branch, first
}

func TestProveForkWithConflictingBranch(t *testing.T) {
	c, branch, first := forkedAccount(t)
	for _, b := range [][]chain.Link{branch, branch[:1]} {
		k, err := chain.ProveFork(c.links, b, c.now)
		if err != nil || k != 2 {
			t.Fatalf("got %d, %v", k, err)
		}
	}
	// A fork at the head.
	s := c.stateAt(2)
	l, err := chain.Append(s, first, vetoBody("y"), c.now)
	if err != nil {
		t.Fatal(err)
	}
	if k, err := chain.ProveFork(c.links, []chain.Link{l}, c.now); err != nil || k != 3 {
		t.Fatalf("got %d, %v", k, err)
	}
	// A conflicting add right after genesis.
	s = c.stateAt(0)
	l, err = chain.Append(s, first, addBody(newSigner(t), newEnc(t), "z"), c.now)
	if err != nil {
		t.Fatal(err)
	}
	if k, err := chain.ProveFork(c.links, []chain.Link{l}, c.now); err != nil || k != 1 {
		t.Fatalf("got %d, %v", k, err)
	}
}

func TestProveForkRejectsUnsignedClaim(t *testing.T) {
	c, branch, first := forkedAccount(t)
	noFork := func(name string, b []chain.Link) {
		t.Helper()
		_, err := chain.ProveFork(c.links, b, c.now)
		if !errors.Is(err, chain.ErrNoFork) {
			t.Fatalf("%s: got %v", name, err)
		}
		if errors.Is(err, chain.ErrGenesisMismatch) || errors.Is(err, chain.ErrSignature) {
			t.Fatalf("%s: error carries a second sentinel: %v", name, err)
		}
	}
	noFork("empty", nil)

	bad := slices.Clone(branch)
	bad[0].Sig = bytes.Clone(bad[0].Sig)
	bad[0].Sig[0] ^= 1
	noFork("bad signature", bad)

	bad = slices.Clone(branch)
	bad[1].Sig = nil
	noFork("bad second link", bad)

	stranger := newSigner(t)
	noFork("unknown signer", []chain.Link{signPayload(stranger, marshal(t, c.fillAt(2, stranger, vetoBody("s"))))})

	b := c.fillAt(2, first, vetoBody("s"))
	b.Prev = chain.Hash{1}
	noFork("does not attach", []chain.Link{signPayload(first, marshal(t, b))})

	next, err := chain.Append(c.s, first, vetoBody("next"), c.now)
	if err != nil {
		t.Fatal(err)
	}
	noFork("extends local", []chain.Link{next})

	other, _, _ := newAccount(t)
	noFork("other genesis", other.links)
	noFork("garbage", []chain.Link{{Payload: []byte("{"), Sig: make([]byte, 64)}})
	noFork("oversize", []chain.Link{{Payload: make([]byte, chain.MaxPayload+1)}})

	if _, err := chain.ProveFork(nil, branch, c.now); !errors.Is(err, chain.ErrNoFork) {
		t.Fatalf("empty local: %v", err)
	}
}

// fillAt fills b as the link at seq of c's chain.
func (c *testChain) fillAt(seq int, signer *devicekey.Signer, b chain.Body) chain.Body {
	b.V = chain.Version
	b.Seq = uint64(seq)
	b.Prev = c.links[seq-1].Hash()
	b.Account = account
	b.Signer = signer.ID()
	b.Time = c.now
	return b
}

func TestProveForkRejectsSameLinks(t *testing.T) {
	c, _, _ := forkedAccount(t)
	for _, b := range [][]chain.Link{c.links[1:], c.links[2:3], c.links[3:]} {
		if _, err := chain.ProveFork(c.links, b, c.now); !errors.Is(err, chain.ErrNoFork) {
			t.Fatalf("got %v", err)
		}
	}
}

func TestMessageSenderExcludesRecoveryAndRevoked(t *testing.T) {
	c, first, rec := newAccount(t)
	b, _ := c.addDevice(first)
	e := c.enroll(first, 1)
	d, _ := c.addDevice(e)
	c.append(first, revokeBody(b.ID()))
	for _, id := range []devicekey.ID{rec.ID(), b.ID(), e.ID(), newSigner(t).ID()} {
		if _, ok := c.s.MessageSender(id); ok {
			t.Fatalf("%v is a message sender", id)
		}
	}
	for _, s := range []*devicekey.Signer{first, d} {
		if k, ok := c.s.MessageSender(s.ID()); !ok || !bytes.Equal(k, s.PublicKey()) {
			t.Fatalf("%v is not a message sender", s.ID())
		}
	}
}

// Recovery

func TestVerifyRecoveryAcceptsOwnKey(t *testing.T) {
	c, first, rec := newAccount(t)
	c.addDevice(first)
	c.append(rec, vetoBody("r1"))
	s, err := chain.VerifyRecovery(c.links, rec.PublicKey(), c.now)
	if err != nil {
		t.Fatal(err)
	}
	if s.Head() != c.s.Head() || s.Seq() != 2 {
		t.Fatalf("state at seq %d", s.Seq())
	}
	if _, err := chain.VerifyRecovery(c.links, first.PublicKey(), c.now); !errors.Is(err, chain.ErrNotRecovery) {
		t.Fatalf("device key: %v", err)
	}
	if _, err := chain.VerifyRecovery(c.links, make([]byte, 31), c.now); !errors.Is(err, chain.ErrNotRecovery) {
		t.Fatalf("short key: %v", err)
	}
}

func TestVerifyRecoveryRejectsReplacedKey(t *testing.T) {
	c, first, rec := newAccount(t)
	newRec := newSigner(t)
	c.appendRecovery(first, newRec)
	if _, err := chain.VerifyRecovery(c.links, rec.PublicKey(), c.now); !errors.Is(err, chain.ErrNotRecovery) {
		t.Fatalf("replaced key: %v", err)
	}
	c.append(first, revokeBody(newRec.ID()))
	if _, err := chain.VerifyRecovery(c.links, newRec.PublicKey(), c.now); !errors.Is(err, chain.ErrNotRecovery) {
		t.Fatalf("revoked key: %v", err)
	}
	// A chain built by someone else around their own recovery key.
	relay, relayRec := newSigner(t), newSigner(t)
	g, err := chain.NewGenesis(account, relay, newEnc(t), "relay", relayRec, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := chain.VerifyRecovery([]chain.Link{g}, rec.PublicKey(), t0); !errors.Is(err, chain.ErrNotRecovery) {
		t.Fatalf("foreign chain: %v", err)
	}
}

func TestSignatureDomainSeparation(t *testing.T) {
	c, first, _ := newAccount(t)
	p := marshal(t, c.fill(first, vetoBody("r1")))
	c.reject(chain.Link{Payload: p, Sig: first.Sign("falar-envelope-sig-v1", p)}, chain.ErrSignature)
	c.reject(chain.Link{Payload: p, Sig: first.Sign(coSigDomain, p)}, chain.ErrSignature)
	c.accepts(signPayload(first, p))

	l, err := chain.AppendRecovery(c.s, first, newSigner(t), "paper", c.now)
	if err != nil {
		t.Fatal(err)
	}
	co := l.CoSig
	l.Sig, l.CoSig = l.CoSig, l.Sig
	c.reject(l, chain.ErrSignature)
	l.Sig, l.CoSig = first.Sign(sigDomain, l.Payload), co
	c.accepts(l)
}

// Encoding

func TestLinkHashFormat(t *testing.T) {
	u32 := func(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }
	l := chain.Link{Payload: []byte("pay"), Sig: []byte("ss"), CoSig: []byte("c")}
	in := slices.Concat([]byte("falar-chain-link-v1\x00"), u32(3), []byte("pay"), u32(2), []byte("ss"), u32(1), []byte("c"))
	if l.Hash() != sha256.Sum256(in) {
		t.Fatal("hash with co-signature")
	}
	l.CoSig = nil
	in = slices.Concat([]byte("falar-chain-link-v1\x00"), u32(3), []byte("pay"), u32(2), []byte("ss"), u32(0))
	if l.Hash() != sha256.Sum256(in) {
		t.Fatal("hash without co-signature")
	}
	a := chain.Link{Payload: []byte("ab"), Sig: []byte("c")}
	b := chain.Link{Payload: []byte("a"), Sig: []byte("bc")}
	if a.Hash() == b.Hash() {
		t.Fatal("field boundaries not bound")
	}
}

func TestHashText(t *testing.T) {
	var h chain.Hash
	for i := range h {
		h[i] = byte(i * 7)
	}
	text, err := h.MarshalText()
	if err != nil || len(text) != 64 || string(text) != strings.ToLower(string(text)) {
		t.Fatalf("text %q", text)
	}
	var back chain.Hash
	if err := back.UnmarshalText(text); err != nil || back != h {
		t.Fatal("round trip")
	}
	s := string(text)
	for _, bad := range []string{strings.ToUpper(s), s[:63], s + "0", "zz" + s[2:], ""} {
		v := chain.Hash{5}
		if err := v.UnmarshalText([]byte(bad)); err == nil || v != (chain.Hash{5}) {
			t.Fatalf("%q accepted or receiver changed", bad)
		}
	}
	j, err := json.Marshal(struct {
		H chain.Hash `json:"h"`
	}{h})
	if err != nil || string(j) != `{"h":"`+s+`"}` {
		t.Fatalf("json %s", j)
	}
}

func TestLinkBody(t *testing.T) {
	c, first, _ := newAccount(t)
	d, _ := c.addDevice(first)
	b, err := c.links[1].Body()
	if err != nil {
		t.Fatal(err)
	}
	if b.Type != chain.TypeAdd || b.Seq != 1 || b.Signer != first.ID() || b.Account != account ||
		b.Device == nil || !bytes.Equal(b.Device.Sign, d.PublicKey()) || !b.Time.Equal(t0) {
		t.Fatalf("body %+v", b)
	}
	if g, err := c.links[0].Body(); err != nil || g.Type != chain.TypeGenesis || g.Recovery == nil {
		t.Fatalf("genesis body %+v %v", g, err)
	}

	spaced := c.links[1]
	spaced.Payload = append([]byte(" "), spaced.Payload...)
	if _, err := spaced.Body(); !errors.Is(err, chain.ErrNonCanonical) {
		t.Fatalf("non-canonical payload: %v", err)
	}
	big := chain.Link{Payload: bytes.Repeat([]byte("x"), chain.MaxPayload+1)}
	if _, err := big.Body(); !errors.Is(err, chain.ErrPayloadTooLarge) {
		t.Fatalf("oversized payload: %v", err)
	}
}
