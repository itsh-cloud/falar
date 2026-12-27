package protocol

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/pairing"
	"falar.dev/falar/protocol/project"
	"falar.dev/falar/protocol/xlink"
)

var update = flag.Bool("update", false, "regenerate testdata/vectors.json")

const (
	vectorsPath   = "testdata/vectors.json"
	vectorAccount = "example-account"
	githubToken   = "gho_test"
	fileText      = "falar test vector file\n"
	blobID        = "example-blob"
	deviceCName   = "Küchen-Tablet"
	// messageText holds every class of character json.Marshal escapes, and
	// some it does not, to show the message body round-trips.
	messageText = "Hello from device A.\n" +
		"Escapes: \b\f\n\r\t\x00\x01\x1f \" \\ < > & \u2028 \u2029 \x7f" +
		" Grüße, 你好, 🙂"
)

var vectorTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// vectors is the layout of testdata/vectors.json. Every value except the
// file and envelope ciphertexts follows from the fixed inputs.
type vectors struct {
	Time       time.Time        `json:"time"`
	Account    string           `json:"account"`
	Devices    []deviceVector   `json:"devices"`
	EncKeys    []encVector      `json:"enc_keys"`
	Chain      []linkVector     `json:"chain"`
	Pairing    pairingVector    `json:"pairing"`
	Ed25519    []sigVector      `json:"ed25519"`
	LoginProof loginProofVector `json:"login_proof"`
	File       fileVector       `json:"file"`
	Envelope   envelopeVector   `json:"envelope"`
	AckMessage envelopeVector   `json:"ack_message"`
	XLink      xlinkVector      `json:"xlink"`
	Project    projectVector    `json:"project"`
}

type deviceVector struct {
	Role           string         `json:"role"`
	Seed           devicekey.Seed `json:"seed"`
	RecoveryString string         `json:"recovery_string"`
	SignKeySeed    []byte         `json:"sign_key_seed"` // Ed25519 private key seed derived from Seed
	Sign           []byte         `json:"sign"`
	ID             devicekey.ID   `json:"id"`
}

type encVector struct {
	Role   string            `json:"role"`
	Key    []byte            `json:"key"` // private key, 32-byte seed form
	Public []byte            `json:"public"`
	Hash   devicekey.EncHash `json:"hash"`
	KeyID  devicekey.KeyID   `json:"key_id"`
}

type linkVector struct {
	Body string     `json:"body"` // Link.Payload as text
	Link chain.Link `json:"link"`
	Hash chain.Hash `json:"hash"`
}

type pairingVector struct {
	Joiner      pairing.Identity   `json:"joiner"`
	JoinerNonce pairing.Nonce      `json:"joiner_nonce"`
	Offer       pairing.Offer      `json:"offer"`
	Commitment  pairing.Commitment `json:"commitment"`
	Transcript  string             `json:"transcript"` // lowercase hex
	SAS         string             `json:"sas"`
}

// sigVector is an Ed25519 verification case: sig over D(domain, msg) under
// pub, and whether a verifier following docs/protocol.md section 4.1
// accepts it.
type sigVector struct {
	Case   string `json:"case"`
	Pub    []byte `json:"pub"`
	Domain string `json:"domain"`
	Msg    string `json:"msg"`
	Sig    []byte `json:"sig"`
	Valid  bool   `json:"valid"`
}

// loginProofVector is device A's proof for a GitHub login with Token.
type loginProofVector struct {
	Token      string `json:"github_token"`
	Credential []byte `json:"credential"`
	Sign       []byte `json:"sign"`
	Proof      []byte `json:"proof"`
}

type fileVector struct {
	Plaintext  string        `json:"plaintext"`
	Ciphertext []byte        `json:"ciphertext"`
	Ref        filecrypt.Ref `json:"ref"`
}

type envelopeVector struct {
	HeaderText string            `json:"header_text"` // Envelope.Header as text
	Plaintext  string            `json:"plaintext"`   // the sealed Message JSON
	OpenKey    []byte            `json:"open_key"`    // recipient's private key, 32-byte seed form
	Envelope   envelope.Envelope `json:"envelope"`
}

// xlinkVector is a cross-account link from the fixed link inputs. Every
// value except the envelope follows from them.
type xlinkVector struct {
	Link        xlink.ID        `json:"link"`
	Secret      []byte          `json:"secret"`
	Endpoints   []linkKeyVector `json:"endpoints"`
	EncKeys     []encVector     `json:"enc_keys"`
	Invite      string          `json:"invite"`
	Fingerprint string          `json:"fingerprint"`
	OfferBody   string          `json:"offer_body"`
	Offer       xlink.Record    `json:"offer"`
	AcceptBody  string          `json:"accept_body"`
	Accept      xlink.Record    `json:"accept"`
	Envelope    xlinkEnvelope   `json:"envelope"`
}

// linkKeyVector is an endpoint's link signing key, derived from its seed as
// a device key is.
type linkKeyVector struct {
	Role        string         `json:"role"`
	Seed        devicekey.Seed `json:"seed"`
	SignKeySeed []byte         `json:"sign_key_seed"`
	Sign        []byte         `json:"sign"`
}

type xlinkEnvelope struct {
	HeaderText string         `json:"header_text"`
	Plaintext  string         `json:"plaintext"`
	OpenKey    []byte         `json:"open_key"` // the inviter's private key, 32-byte seed form
	Envelope   xlink.Envelope `json:"envelope"`
}

// projectVector is a project link from the fixed project inputs. Every value
// except the card and the envelope follows from them.
type projectVector struct {
	Project     project.ID            `json:"project"`
	Secret      []byte                `json:"secret"`
	Members     []projectMemberVector `json:"members"`
	EncKeys     []encVector           `json:"enc_keys"`
	Invite      string                `json:"invite"`
	Fingerprint string                `json:"fingerprint"`
	Records     []projectRecordVector `json:"records"`
	DeviceSig   []byte                `json:"device_sig"` // device B's, of the join
	IDs         []project.StatementID `json:"statement_ids"`
	View        string                `json:"view"` // lowercase hex
	Card        projectCardVector     `json:"card"`
	Envelope    projectEnvelopeVector `json:"envelope"`
	EnvelopeAll projectEnvelopeVector `json:"envelope_all"`
}

type projectMemberVector struct {
	Side        project.Side     `json:"side"`
	Seed        devicekey.Seed   `json:"seed"`
	SignKeySeed []byte           `json:"sign_key_seed"`
	Sign        []byte           `json:"sign"`
	ID          project.MemberID `json:"id"`
}

type projectRecordVector struct {
	Name   string         `json:"name"`
	Body   string         `json:"body"`
	Record project.Record `json:"record"`
}

type projectCardVector struct {
	Plaintext string `json:"plaintext"`
	OpenKey   []byte `json:"open_key"` // device B's private key, 32-byte seed form
	Card      []byte `json:"card"`
}

type projectEnvelopeVector struct {
	HeaderText string           `json:"header_text"`
	Plaintext  string           `json:"plaintext"`
	OpenKey    []byte           `json:"open_key"` // the added machine's private key, 32-byte seed form
	Envelope   project.Envelope `json:"envelope"`
}

// fixture holds the keys and chain built from the fixed inputs.
type fixture struct {
	a, b, c, rec               *devicekey.Signer
	encA, encB, encA2, encC    *devicekey.EncKey
	idA, idB                   pairing.Identity
	inviter, redeemer          *devicekey.Signer
	encInviter, encRedeemer    *devicekey.EncKey
	link                       xlink.ID
	secret                     xlink.Secret
	links                      []chain.Link
	state                      *chain.State
	joinerNonce, approverNonce pairing.Nonce
}

func fill(b byte) [32]byte { return [32]byte(bytes.Repeat([]byte{b}, 32)) }

func mustEnc(t *testing.T, b byte) *devicekey.EncKey {
	t.Helper()
	seed := fill(b)
	k, err := devicekey.ParseEncKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{
		a:    devicekey.NewSigner(fill(0x01)),
		b:    devicekey.NewSigner(fill(0x02)),
		rec:  devicekey.NewSigner(fill(0x03)),
		c:    devicekey.NewSigner(fill(0x04)),
		encA: mustEnc(t, 0x11), encB: mustEnc(t, 0x12), encA2: mustEnc(t, 0x13), encC: mustEnc(t, 0x14),
		joinerNonce: fill(0x21), approverNonce: fill(0x22),
		inviter: devicekey.NewSigner(fill(0x51)), redeemer: devicekey.NewSigner(fill(0x52)),
		encInviter: mustEnc(t, 0x53), encRedeemer: mustEnc(t, 0x54),
		link: xlink.ID(bytes.Repeat([]byte{0x61}, 16)), secret: fill(0x62),
	}
	f.idA = pairing.Identity{Sign: f.a.PublicKey(), Enc: f.encA.Public(), Name: "device-a"}
	f.idB = pairing.Identity{Sign: f.b.PublicKey(), Enc: f.encB.Public(), Name: "device-b"}

	genesis, err := chain.NewGenesis(vectorAccount, f.a, f.encA.Public(), "device-a", f.rec, vectorTime)
	if err != nil {
		t.Fatal(err)
	}
	s := new(chain.State)
	apply := func(l chain.Link) {
		t.Helper()
		if err := s.Apply(l, vectorTime); err != nil {
			t.Fatal(err)
		}
		f.links = append(f.links, l)
	}
	apply(genesis)
	add, err := chain.Append(s, f.a, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: f.b.PublicKey(), Enc: f.encB.Public(), Name: "device-b", Kind: chain.KindDevice}}, vectorTime)
	if err != nil {
		t.Fatal(err)
	}
	apply(add)
	h := f.encA2.Public().Hash()
	rot, err := chain.Append(s, f.a, chain.Body{Type: chain.TypeRotate, EncHash: &h}, vectorTime)
	if err != nil {
		t.Fatal(err)
	}
	apply(rot)
	addC, err := chain.Append(s, f.a, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: f.c.PublicKey(), Enc: f.encC.Public(), Name: deviceCName, Kind: chain.KindDevice}}, vectorTime)
	if err != nil {
		t.Fatal(err)
	}
	apply(addC)
	f.state = s
	return f
}

// offer is device A's offer to device B at the genesis head.
func (f *fixture) offer() pairing.Offer {
	g := f.links[0].Hash()
	return pairing.Offer{Approver: f.idA, Nonce: f.approverNonce, Genesis: g, HeadSeq: 0, Head: g}
}

func (f *fixture) header(t *testing.T) envelope.Header {
	t.Helper()
	return envelope.Header{
		V: envelope.Version, ID: "000102030405060708090a0b0c0d0e0f", Account: vectorAccount,
		FromSession: "session-a", ToSession: "session-b",
		FromDevice: f.a.ID(), ToDevice: f.b.ID(), ToKey: f.encB.Public().KeyID(),
		Counter: 1, ChainSeq: f.state.Seq(), ChainHead: envelope.Hash(f.state.Head()), SentAt: vectorTime,
	}
}

// ackHeader is device B's control envelope to device A, sealed to A's
// rotated key.
func (f *fixture) ackHeader(t *testing.T) envelope.Header {
	t.Helper()
	return envelope.Header{
		V: envelope.Version, ID: "101112131415161718191a1b1c1d1e1f", Account: vectorAccount,
		FromSession: "device", ToSession: "device",
		FromDevice: f.b.ID(), ToDevice: f.a.ID(), ToKey: f.encA2.Public().KeyID(),
		Counter: 1, ChainSeq: f.state.Seq(), ChainHead: envelope.Hash(f.state.Head()), SentAt: vectorTime,
	}
}

// deterministic returns every vector that follows from the fixed inputs.
func (f *fixture) deterministic(t *testing.T) vectors {
	t.Helper()
	v := vectors{Time: vectorTime, Account: vectorAccount}
	for _, d := range []struct {
		role string
		seed devicekey.Seed
		s    *devicekey.Signer
	}{{"device_a", fill(0x01), f.a}, {"device_b", fill(0x02), f.b}, {"recovery", fill(0x03), f.rec}, {"device_c", fill(0x04), f.c}} {
		v.Devices = append(v.Devices, deviceVector{
			Role: d.role, Seed: d.seed, RecoveryString: d.seed.RecoveryString(),
			SignKeySeed: signKeySeed(t, d.seed), Sign: d.s.PublicKey(), ID: d.s.ID(),
		})
	}
	for _, e := range []struct {
		role string
		k    *devicekey.EncKey
	}{{"device_a", f.encA}, {"device_b", f.encB}, {"device_a_rotated", f.encA2}, {"device_c", f.encC}} {
		key, err := e.k.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		pub := e.k.Public()
		v.EncKeys = append(v.EncKeys, encVector{Role: e.role, Key: key, Public: pub, Hash: pub.Hash(), KeyID: pub.KeyID()})
	}
	for _, l := range f.links {
		v.Chain = append(v.Chain, linkVector{Body: string(l.Payload), Link: l, Hash: l.Hash()})
	}
	o := f.offer()
	c := commitment(f.idB, f.joinerNonce)
	tr := transcript(c, o, f.idB, f.joinerNonce)
	v.Pairing = pairingVector{
		Joiner: f.idB, JoinerNonce: f.joinerNonce, Offer: o, Commitment: c,
		Transcript: hex.EncodeToString(tr[:]), SAS: pairing.SAS(f.idB, o, f.joinerNonce),
	}
	v.Ed25519 = f.sigCases(t)
	cred := api.GitHubCredential(githubToken)
	v.LoginProof = loginProofVector{Token: githubToken, Credential: cred, Sign: f.a.PublicKey(), Proof: api.LoginProof(f.a, cred)}
	v.XLink = f.xlinkDeterministic(t)
	v.Project = projectDeterministic(t, f)
	return v
}

func (f *fixture) xlinkDeterministic(t *testing.T) xlinkVector {
	t.Helper()
	x := xlinkVector{Link: f.link, Secret: f.secret[:]}
	for _, d := range []struct {
		role string
		seed devicekey.Seed
		s    *devicekey.Signer
	}{{"inviter", fill(0x51), f.inviter}, {"redeemer", fill(0x52), f.redeemer}} {
		x.Endpoints = append(x.Endpoints, linkKeyVector{Role: d.role, Seed: d.seed, SignKeySeed: signKeySeed(t, d.seed), Sign: d.s.PublicKey()})
	}
	for _, e := range []struct {
		role string
		k    *devicekey.EncKey
	}{{"inviter", f.encInviter}, {"redeemer", f.encRedeemer}} {
		key, err := e.k.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		pub := e.k.Public()
		x.EncKeys = append(x.EncKeys, encVector{Role: e.role, Key: key, Public: pub, Hash: pub.Hash(), KeyID: pub.KeyID()})
	}
	x.Invite = xlink.Invite{Link: f.link, Sign: f.inviter.PublicKey(), Secret: f.secret}.String()
	x.Fingerprint = xlink.Fingerprint(f.link, f.inviter.PublicKey(), f.redeemer.PublicKey(), f.secret)
	offer, err := xlink.SignOffer(f.inviter, xlink.Offer{Link: f.link, EncHash: f.encInviter.Public().Hash(), CreatedAt: vectorTime, ExpiresAt: vectorTime.Add(xlink.MaxInviteLife)})
	if err != nil {
		t.Fatal(err)
	}
	accept, err := xlink.SignAccept(f.inviter, xlink.Accept{Link: f.link, Redeemer: f.redeemer.PublicKey(), Files: true, Time: vectorTime})
	if err != nil {
		t.Fatal(err)
	}
	x.OfferBody, x.Offer, x.AcceptBody, x.Accept = string(offer.Body), offer, string(accept.Body), accept
	return x
}

// linkHeader is the redeemer's text envelope to the inviter.
func (f *fixture) linkHeader() xlink.Header {
	return xlink.Header{V: xlink.Version, ID: "202122232425262728292a2b2c2d2e2f", Link: f.link, Kind: xlink.KindText,
		ToKey: f.encInviter.Public().KeyID(), Counter: 1, SentAt: vectorTime}
}

const (
	sigDomain = "falar-chain-sig-v1"
	sigMsg    = "falar Ed25519 test vector"
)

// sigCases are the Ed25519 verdicts of docs/protocol.md section 4.1. The
// identity point verifies [S]B = R + [k]A with S = 0 and R the identity for
// any k, and a non-canonical encoding of it as A leaves R = [S]B.
func (f *fixture) sigCases(t *testing.T) []sigVector {
	t.Helper()
	identity := make([]byte, 32)
	identity[0] = 1
	nonCanonicalIdentity, _ := hex.DecodeString("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	zero := make([]byte, 32)
	good := f.a.Sign(sigDomain, []byte(sigMsg))

	order, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	sPlusL := littleEndian(new(big.Int).Add(fromLittleEndian(good[32:]), order))

	// R = [s]B for the clamped scalar s of a fixed seed, which is that
	// seed's Ed25519 public key; S = s mod L.
	rSeed := bytes.Repeat([]byte{0x31}, ed25519.SeedSize)
	h := sha512.Sum512(rSeed)
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	s := littleEndian(new(big.Int).Mod(fromLittleEndian(h[:32]), order))
	r := ed25519.NewKeyFromSeed(rSeed).Public().(ed25519.PublicKey)

	cases := []sigVector{
		{Case: "valid", Pub: f.a.PublicKey(), Sig: good, Valid: true},
		{Case: "small_order_r", Pub: identity, Sig: slices.Concat(identity, zero)},
		{Case: "non_canonical_r", Pub: identity, Sig: slices.Concat(nonCanonicalIdentity, zero)},
		{Case: "s_not_reduced", Pub: f.a.PublicKey(), Sig: slices.Concat(good[:32], sPlusL)},
		{Case: "non_canonical_a", Pub: nonCanonicalIdentity, Sig: slices.Concat(r, s)},
		// Fixed output of TestVerifyRejectsSmallOrderRMixedKey in
		// protocol/devicekey; docs/protocol.md section 13 gives the construction.
		{Case: "small_order_r_mixed_key", Pub: mustHex(t, "d924e9f666bbc830cac07e64dfac733fb1030a4d468cecda4ee222cb3a83feaa"), Domain: "d", Msg: "mixed x",
			Sig: mustHex(t, "01000000000000000000000000000000000000000000000000000000000000000206e63bbba656e3c832e149485c619d11ae8ef62271c627b0b1ca0d6ca67005")},
	}
	for i := range cases {
		if cases[i].Domain == "" {
			cases[i].Domain, cases[i].Msg = sigDomain, sigMsg
		}
	}
	return cases
}

func fromLittleEndian(b []byte) *big.Int {
	be := slices.Clone(b)
	slices.Reverse(be)
	return new(big.Int).SetBytes(be)
}

func littleEndian(n *big.Int) []byte {
	b := n.FillBytes(make([]byte, 32))
	slices.Reverse(b)
	return b
}

// sealed adds a fresh encrypted file and an envelope carrying its Ref.
func (f *fixture) sealed(t *testing.T, v *vectors) {
	t.Helper()
	ct, ref, err := filecrypt.Encrypt(strings.NewReader(fileText), "notes.txt")
	if err != nil {
		t.Fatal(err)
	}
	v.File = fileVector{Plaintext: fileText, Ciphertext: ct, Ref: ref}
	ref.BlobID = blobID
	m := envelope.Message{Text: messageText, Files: []filecrypt.Ref{ref}}
	e, err := envelope.Seal(f.a, f.b.ID(), f.encB.Public(), f.header(t), m)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	key, err := f.encB.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	v.Envelope = envelopeVector{HeaderText: string(e.Header), Plaintext: string(plain), OpenKey: key, Envelope: e}

	h := f.header(t)
	sig := envelope.SigHashOf(e)
	am := envelope.Message{Acks: []envelope.Ack{
		{FromDevice: f.a.ID(), ID: h.ID, SentAt: h.SentAt, Kind: envelope.AckDelivered, SigHash: sig},
		{FromDevice: f.a.ID(), ID: h.ID, SentAt: h.SentAt, Kind: envelope.AckRead, SigHash: sig},
	}}
	ae, err := envelope.Seal(f.b, f.a.ID(), f.encA2.Public(), f.ackHeader(t), am)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err = json.Marshal(am); err != nil {
		t.Fatal(err)
	}
	if key, err = f.encA2.Bytes(); err != nil {
		t.Fatal(err)
	}
	v.AckMessage = envelopeVector{HeaderText: string(ae.Header), Plaintext: string(plain), OpenKey: key, Envelope: ae}

	lm := xlink.Message{Text: messageText}
	le, err := xlink.Seal(f.redeemer, f.encInviter.Public(), f.linkHeader(), lm)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err = json.Marshal(lm); err != nil {
		t.Fatal(err)
	}
	if key, err = f.encInviter.Bytes(); err != nil {
		t.Fatal(err)
	}
	v.XLink.Envelope = xlinkEnvelope{HeaderText: string(le.Header), Plaintext: string(plain), OpenKey: key, Envelope: le}
	sealProject(t, f, &v.Project)
}

// TestVectors checks testdata/vectors.json against the packages. With
// -update it first writes a new file.
func TestVectors(t *testing.T) {
	f := newFixture(t)
	want := f.deterministic(t)
	if *update {
		v := want
		f.sealed(t, &v)
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsPath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := loadVectors(t)
	gotXLink := got.XLink
	gotXLink.Envelope = xlinkEnvelope{}
	gotProject := got.Project
	gotProject.Card, gotProject.Envelope, gotProject.EnvelopeAll = projectCardVector{}, projectEnvelopeVector{}, projectEnvelopeVector{}

	for _, sec := range []struct {
		name      string
		got, want any
	}{
		{"time", got.Time, want.Time}, {"account", got.Account, want.Account},
		{"devices", got.Devices, want.Devices}, {"enc_keys", got.EncKeys, want.EncKeys},
		{"chain", got.Chain, want.Chain}, {"pairing", got.Pairing, want.Pairing},
		{"ed25519", got.Ed25519, want.Ed25519}, {"login_proof", got.LoginProof, want.LoginProof},
		{"xlink", gotXLink, want.XLink}, {"project", gotProject, want.Project},
	} {
		g, _ := json.Marshal(sec.got)
		w, _ := json.Marshal(sec.want)
		if !bytes.Equal(g, w) {
			i := 0
			for i < len(g) && i < len(w) && g[i] == w[i] {
				i++
			}
			t.Errorf("%s differs from the packages at byte %d:\n got ...%s\nwant ...%s", sec.name, i, g[max(i-40, 0):min(i+40, len(g))], w[max(i-40, 0):min(i+40, len(w))])
		}
	}
	checkLayouts(t, f, &got)
	checkSigs(t, &got)
	checkPairingLive(t, f)
	checkFile(t, &got)
	checkEnvelope(t, f, &got)
	checkAckMessage(t, f, &got)
	checkXLink(t, f, &got)
	checkRedeemSealLive(t, f)
	checkProject(t, f, &got)
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	b, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The functions below rebuild each construction from the byte layouts in
// docs/protocol.md, independently of the packages.

func withDomain(domain string, parts ...[]byte) []byte {
	b := append([]byte(domain), 0)
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func u32(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }

func lp(fields ...[]byte) []byte {
	var b []byte
	for _, f := range fields {
		b = append(append(b, u32(len(f))...), f...)
	}
	return b
}

func signKeySeed(t *testing.T, seed devicekey.Seed) []byte {
	t.Helper()
	k, err := hkdf.Key(sha256.New, seed[:], nil, "falar-device-sign-v1", ed25519.SeedSize)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func idBytes(i pairing.Identity) []byte { return lp(i.Sign, i.Enc, []byte(i.Name)) }

func offerBytes(o pairing.Offer) []byte {
	b := idBytes(o.Approver)
	b = append(b, o.Nonce[:]...)
	b = append(b, o.Genesis[:]...)
	b = binary.BigEndian.AppendUint64(b, o.HeadSeq)
	return append(b, o.Head[:]...)
}

func commitment(joiner pairing.Identity, n pairing.Nonce) pairing.Commitment {
	return sha256.Sum256(withDomain("falar-pair-commit-v1", idBytes(joiner), n[:]))
}

func transcript(c pairing.Commitment, o pairing.Offer, joiner pairing.Identity, n pairing.Nonce) [32]byte {
	return sha256.Sum256(withDomain("falar-pair-transcript-v1", c[:], offerBytes(o), idBytes(joiner), n[:]))
}

func sas(t *testing.T, joiner pairing.Identity, o pairing.Offer, n pairing.Nonce) string {
	t.Helper()
	secret := append(bytes.Clone(n[:]), o.Nonce[:]...)
	info := string(append(idBytes(joiner), offerBytes(o)...))
	k, err := hkdf.Key(sha256.New, secret, []byte("falar-pair-sas-v1"), info, 8)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%06d", binary.BigEndian.Uint64(k)%1_000_000)
}

func checkLayouts(t *testing.T, f *fixture, v *vectors) {
	t.Helper()
	for _, d := range v.Devices {
		if pub := ed25519.NewKeyFromSeed(d.SignKeySeed).Public().(ed25519.PublicKey); !bytes.Equal(pub, d.Sign) {
			t.Errorf("%s: sign_key_seed does not give sign", d.Role)
		}
		if h := sha256.Sum256(withDomain("falar-device-id-v1", d.Sign)); devicekey.ID(h[:16]) != d.ID {
			t.Errorf("%s: id layout", d.Role)
		}
	}
	for _, e := range v.EncKeys {
		h := sha256.Sum256(withDomain("falar-enc-key-hash-v1", e.Public))
		if len(e.Public) != 1216 || devicekey.EncHash(h) != e.Hash || devicekey.KeyID(h[:8]) != e.KeyID {
			t.Errorf("%s: encryption key hash layout", e.Role)
		}
	}
	links := make([]chain.Link, len(v.Chain))
	for i, lv := range v.Chain {
		l := lv.Link
		links[i] = l
		if chain.Hash(sha256.Sum256(withDomain("falar-chain-link-v1", lp(l.Payload, l.Sig, l.CoSig)))) != lv.Hash {
			t.Errorf("link %d: hash layout", i)
		}
		if lv.Body != string(l.Payload) || !ed25519.Verify(f.a.PublicKey(), withDomain("falar-chain-sig-v1", l.Payload), l.Sig) {
			t.Errorf("link %d: body or signature layout", i)
		}
		if i == 0 && !ed25519.Verify(f.rec.PublicKey(), withDomain("falar-chain-cosig-v1", l.Payload), l.CoSig) {
			t.Error("genesis co-signature layout")
		}
	}
	head := v.Chain[len(v.Chain)-1].Hash
	if _, err := chain.Verify(links, chain.Pin{Genesis: v.Chain[0].Hash, Seq: uint64(len(links) - 1), Head: head}, v.Time); err != nil {
		t.Errorf("chain does not verify: %v", err)
	}
	p := v.Pairing
	if got := sas(t, p.Joiner, p.Offer, p.JoinerNonce); got != p.SAS {
		t.Errorf("SAS layout: %s, vector %s", got, p.SAS)
	}
	lv := v.LoginProof
	if !bytes.Equal(lv.Credential, lp([]byte("github"), []byte(lv.Token))) {
		t.Error("GitHub credential layout")
	}
	digest := sha256.Sum256(lv.Credential)
	if len(lv.Sign) != ed25519.PublicKeySize || !ed25519.Verify(lv.Sign, withDomain("falar-relay-login-v1", digest[:]), lv.Proof) {
		t.Error("login proof layout")
	}
	if err := (api.DeviceHello{Sign: lv.Sign, Name: "device-a", Proof: lv.Proof}).Verify(lv.Credential); err != nil {
		t.Errorf("login proof does not verify: %v", err)
	}
}

// checkSigs checks each Ed25519 verdict against devicekey.Verify, and that
// crypto/ed25519 alone accepts the cases section 4.1 rejects on top of it:
// a small-order R, a small-order key, and a small-order R under a key that
// passes the key check.
func checkSigs(t *testing.T, v *vectors) {
	t.Helper()
	if len(v.Ed25519) == 0 {
		t.Fatal("no Ed25519 cases")
	}
	for _, c := range v.Ed25519 {
		if got := devicekey.Verify(c.Pub, c.Domain, []byte(c.Msg), c.Sig); got != c.Valid {
			t.Errorf("%s: Verify = %v, vector %v", c.Case, got, c.Valid)
		}
		goAccepts := ed25519.Verify(c.Pub, withDomain(c.Domain, []byte(c.Msg)), c.Sig)
		switch c.Case {
		case "small_order_r", "non_canonical_a":
			if !goAccepts {
				t.Errorf("%s: crypto/ed25519 rejects it", c.Case)
			}
		case "small_order_r_mixed_key":
			if !goAccepts {
				t.Logf("%s: crypto/ed25519 now rejects it, so the case no longer isolates the R check; premise check skipped", c.Case)
			}
		}
	}
}

// checkPairingLive runs a real pairing with random nonces and checks the
// commitment and transcript layouts against what the package produces.
func checkPairingLive(t *testing.T, f *fixture) {
	t.Helper()
	s, err := chain.Verify(f.links[:1], chain.Pin{Genesis: f.links[0].Hash()}, vectorTime)
	if err != nil {
		t.Fatal(err)
	}
	j, commit, err := pairing.NewJoiner(f.idB)
	if err != nil {
		t.Fatal(err)
	}
	a, offer, err := pairing.NewApprover(f.a, f.idA, s, commit)
	if err != nil {
		t.Fatal(err)
	}
	r, err := j.Reveal(offer)
	if err != nil {
		t.Fatal(err)
	}
	if commitment(f.idB, r.Nonce) != commit.C {
		t.Error("commitment layout")
	}
	code, err := a.Check(r)
	if err != nil {
		t.Fatal(err)
	}
	if code != sas(t, f.idB, offer, r.Nonce) {
		t.Error("SAS layout with random nonces")
	}
	if err := j.Confirm(code); err != nil {
		t.Fatal(err)
	}
	add, err := a.AddLink(s, vectorTime)
	if err != nil {
		t.Fatal(err)
	}
	if add.Hash() != f.links[1].Hash() {
		t.Error("AddLink differs from the vector add link")
	}
	accepted := []chain.Link{f.links[0], add}
	g, err := a.Grant(accepted, vectorTime)
	if err != nil {
		t.Fatal(err)
	}
	tr := transcript(commit.C, offer, f.idB, r.Nonce)
	if !ed25519.Verify(f.a.PublicKey(), withDomain("falar-pair-grant-sig-v1", tr[:], g.Sealed), g.Sig) {
		t.Error("grant signature or transcript layout")
	}
	plain, err := hpke.Open(f.encB.HPKE(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), withDomain("falar-pair-grant-v1", tr[:]), g.Sealed)
	if err != nil {
		t.Fatalf("grant info layout: %v", err)
	}
	want, _ := json.Marshal(struct {
		Links []chain.Link `json:"links"`
	}{accepted})
	if !bytes.Equal(plain, want) {
		t.Errorf("grant plaintext: %s", plain)
	}
	if _, _, err := j.Accept(g, f.encB, vectorTime); err != nil {
		t.Errorf("Accept: %v", err)
	}
}

func checkFile(t *testing.T, v *vectors) {
	t.Helper()
	ct, ref := v.File.Ciphertext, v.File.Ref
	plain, err := filecrypt.Decrypt(ct, ref)
	if err != nil || string(plain) != v.File.Plaintext {
		t.Fatalf("Decrypt: %v, %q", err, plain)
	}
	if filecrypt.Hash(sha256.Sum256(ct)) != ref.SHA256 || int64(len(ct)) != ref.Size+filecrypt.Overhead || ct[0] != 0x01 {
		t.Error("file hash or framing layout")
	}
	block, err := aes.NewCipher(ref.Key[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := gcm.Open(nil, ct[1:13], ct[13:], []byte("falar-file-v1")); err != nil || string(p) != v.File.Plaintext {
		t.Errorf("file AEAD layout: %v", err)
	}
}

func checkEnvelope(t *testing.T, f *fixture, v *vectors) {
	t.Helper()
	ev := v.Envelope
	e := ev.Envelope
	wantHeader, _ := json.Marshal(f.header(t))
	if string(e.Header) != ev.HeaderText || !bytes.Equal(e.Header, wantHeader) {
		t.Errorf("header:\n got %s\nwant %s", e.Header, wantHeader)
	}
	key, err := devicekey.ParseEncKey(ev.OpenKey)
	if err != nil {
		t.Fatal(err)
	}
	links := make([]chain.Link, len(v.Chain))
	for i, lv := range v.Chain {
		links[i] = lv.Link
	}
	s, err := chain.Verify(links, chain.Pin{Genesis: links[0].Hash()}, v.Time)
	if err != nil {
		t.Fatal(err)
	}
	keys := func(id devicekey.KeyID) (*devicekey.EncKey, bool) { return key, key.Public().KeyID() == id }
	h, m, err := envelope.Open(e, v.Time, f.b.ID(), v.Account, s.MessageSender, keys)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if hb, _ := json.Marshal(h); !bytes.Equal(hb, wantHeader) {
		t.Errorf("opened header %s", hb)
	}
	if mb, _ := json.Marshal(m); string(mb) != ev.Plaintext || m.Text != messageText || len(m.Files) != 1 {
		t.Fatalf("opened message %s", mb)
	}
	ref := m.Files[0]
	if ref.BlobID != blobID {
		t.Errorf("blob_id %q", ref.BlobID)
	}
	ref.BlobID = ""
	if ref != v.File.Ref {
		t.Error("message ref differs from the file vector")
	}
	if !ed25519.Verify(f.a.PublicKey(), withDomain("falar-envelope-sig-v1", u32(len(e.Header)), e.Header, e.Sealed), e.Sig) {
		t.Error("envelope signature layout")
	}
	plain, err := hpke.Open(key.HPKE(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), withDomain("falar-envelope-v1", e.Header), e.Sealed)
	if err != nil || string(plain) != ev.Plaintext || len(e.Sealed) != 1120+len(plain)+16 {
		t.Errorf("envelope HPKE layout: %v", err)
	}
}

// checkAckMessage opens B's acknowledgement of the envelope vector and
// rebuilds its plaintext and sig_hash from section 6.2.
func checkAckMessage(t *testing.T, f *fixture, v *vectors) {
	t.Helper()
	av := v.AckMessage
	e := av.Envelope
	wantHeader, _ := json.Marshal(f.ackHeader(t))
	if string(e.Header) != av.HeaderText || !bytes.Equal(e.Header, wantHeader) {
		t.Errorf("ack header:\n got %s\nwant %s", e.Header, wantHeader)
	}
	sum := sha256.Sum256(v.Envelope.Envelope.Sig)
	ack := func(kind string) string {
		return `{"from_device":"` + f.a.ID().String() + `","id":"000102030405060708090a0b0c0d0e0f","sent_at":"2026-01-01T00:00:00Z","kind":"` +
			kind + `","sig_hash":"` + hex.EncodeToString(sum[:16]) + `"}`
	}
	wantPlain := `{"acks":[` + ack("delivered") + `,` + ack("read") + `]}`
	if av.Plaintext != wantPlain {
		t.Errorf("ack plaintext:\n got %s\nwant %s", av.Plaintext, wantPlain)
	}
	key, err := devicekey.ParseEncKey(av.OpenKey)
	if err != nil {
		t.Fatal(err)
	}
	if key.Public().KeyID() != f.encA2.Public().KeyID() {
		t.Error("open_key is not device A's rotated key")
	}
	links := make([]chain.Link, len(v.Chain))
	for i, lv := range v.Chain {
		links[i] = lv.Link
	}
	s, err := chain.Verify(links, chain.Pin{Genesis: links[0].Hash()}, v.Time)
	if err != nil {
		t.Fatal(err)
	}
	keys := func(id devicekey.KeyID) (*devicekey.EncKey, bool) { return key, key.Public().KeyID() == id }
	h, m, err := envelope.Open(e, v.Time, f.a.ID(), v.Account, s.MessageSender, keys)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !envelope.IsControl(h) || !m.IsAck() || len(m.Acks) != 2 {
		t.Fatalf("opened %+v, %+v", h, m)
	}
	if mb, _ := json.Marshal(m); string(mb) != wantPlain {
		t.Errorf("opened message %s", mb)
	}
	if !ed25519.Verify(f.b.PublicKey(), withDomain("falar-envelope-sig-v1", u32(len(e.Header)), e.Header, e.Sealed), e.Sig) {
		t.Error("ack envelope signature layout")
	}
	plain, err := hpke.Open(key.HPKE(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), withDomain("falar-envelope-v1", e.Header), e.Sealed)
	if err != nil || string(plain) != wantPlain {
		t.Errorf("ack envelope HPKE layout: %v", err)
	}
}

// checkXLink rebuilds the invite, the fingerprint and the record bodies
// from section 16, and opens the link envelope.
func checkXLink(t *testing.T, f *fixture, v *vectors) {
	t.Helper()
	x := v.XLink
	for _, d := range x.Endpoints {
		if pub := ed25519.NewKeyFromSeed(d.SignKeySeed).Public().(ed25519.PublicKey); !bytes.Equal(pub, d.Sign) {
			t.Errorf("%s: sign_key_seed does not give sign", d.Role)
		}
	}
	inviter, redeemer := x.Endpoints[0].Sign, x.Endpoints[1].Sign
	crockford := base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

	syms := strings.ReplaceAll(x.Invite, "-", "")
	raw := slices.Concat([]byte{0x01}, x.Link[:], inviter, x.Secret)
	if len(syms) != 136 || syms[:130] != crockford.EncodeToString(raw) {
		t.Errorf("invite data layout: %s", x.Invite)
	}
	inv, err := xlink.ParseInvite(x.Invite)
	if err != nil || inv.Link != x.Link || !bytes.Equal(inv.Sign, inviter) || !bytes.Equal(inv.Secret[:], x.Secret) {
		t.Errorf("ParseInvite: %+v, %v", inv, err)
	}

	sum := sha256.Sum256(withDomain("falar-xlink-fingerprint-v1", x.Link[:], inviter, redeemer, x.Secret))
	fp := crockford.EncodeToString(sum[:13])[:20]
	if x.Fingerprint != fp[:5]+"-"+fp[5:10]+"-"+fp[10:15]+"-"+fp[15:] {
		t.Errorf("fingerprint layout: %s, want %s", x.Fingerprint, fp)
	}

	b64 := base64.StdEncoding.EncodeToString
	link := x.Link.String()
	wantOffer := `{"v":1,"link":"` + link + `","sign":"` + b64(inviter) + `","enc_hash":"` + hex.EncodeToString(x.EncKeys[0].Hash[:]) +
		`","created_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-08T00:00:00Z"}`
	if x.OfferBody != wantOffer || string(x.Offer.Body) != wantOffer {
		t.Errorf("offer body:\n got %s\nwant %s", x.Offer.Body, wantOffer)
	}
	if !ed25519.Verify(inviter, withDomain("falar-xlink-offer-v1", x.Offer.Body), x.Offer.Sig) {
		t.Error("offer signature layout")
	}
	if _, err := xlink.VerifyOffer(x.Offer, inviter); err != nil {
		t.Errorf("VerifyOffer: %v", err)
	}
	wantAccept := `{"v":1,"link":"` + link + `","redeemer":"` + b64(redeemer) + `","files":true,"time":"2026-01-01T00:00:00Z"}`
	if x.AcceptBody != wantAccept || string(x.Accept.Body) != wantAccept {
		t.Errorf("accept body:\n got %s\nwant %s", x.Accept.Body, wantAccept)
	}
	if !ed25519.Verify(inviter, withDomain("falar-xlink-accept-v1", x.Accept.Body), x.Accept.Sig) {
		t.Error("accept signature layout")
	}

	ev := x.Envelope
	e := ev.Envelope
	wantHeader := `{"v":1,"id":"202122232425262728292a2b2c2d2e2f","link":"` + link + `","kind":"text","to_key":"` +
		hex.EncodeToString(x.EncKeys[0].KeyID[:]) + `","counter":1,"sent_at":"2026-01-01T00:00:00Z"}`
	if string(e.Header) != ev.HeaderText || ev.HeaderText != wantHeader {
		t.Errorf("link header:\n got %s\nwant %s", e.Header, wantHeader)
	}
	key, err := devicekey.ParseEncKey(ev.OpenKey)
	if err != nil {
		t.Fatal(err)
	}
	keys := func(id devicekey.KeyID) (*devicekey.EncKey, bool) { return key, key.Public().KeyID() == id }
	if _, m, err := xlink.Open(e, v.Time, x.Link, redeemer, keys); err != nil || m.Text != messageText {
		t.Fatalf("Open: %v", err)
	}
	if !ed25519.Verify(redeemer, withDomain("falar-xlink-envelope-sig-v1", u32(len(e.Header)), e.Header, e.Sealed), e.Sig) {
		t.Error("link envelope signature layout")
	}
	plain, err := hpke.Open(key.HPKE(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), withDomain("falar-xlink-envelope-v1", e.Header), e.Sealed)
	if err != nil || string(plain) != ev.Plaintext {
		t.Errorf("link envelope HPKE layout: %v", err)
	}
}

// checkRedeemSealLive seals a redemption with the fixed inputs and opens it
// by the layout of section 16.2.
func checkRedeemSealLive(t *testing.T, f *fixture) {
	t.Helper()
	sealed, err := xlink.SealRedeem(f.secret, f.redeemer, xlink.Redeem{Link: f.link, EncHash: f.encRedeemer.Public().Hash(), CreatedAt: vectorTime})
	if err != nil {
		t.Fatal(err)
	}
	k, err := hkdf.Key(sha256.New, f.secret[:], f.link[:], "falar-xlink-redeem-seal-v1", 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	if sealed[0] != 0x01 {
		t.Fatalf("seal version %#x", sealed[0])
	}
	plain, err := gcm.Open(nil, sealed[1:13], sealed[13:], []byte("falar-xlink-redeem-seal-v1"))
	if err != nil {
		t.Fatalf("redeem seal layout: %v", err)
	}
	var rec xlink.Record
	if err := json.Unmarshal(plain, &rec); err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(f.redeemer.PublicKey(), withDomain("falar-xlink-redeem-v1", rec.Body), rec.Sig) {
		t.Error("redeem signature layout")
	}
	if r, err := xlink.OpenRedeem(f.secret, f.link, sealed); err != nil || r.Files {
		t.Errorf("OpenRedeem: %+v, %v", r, err)
	}
}

func mustHex(t *testing.T, h string) []byte {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
