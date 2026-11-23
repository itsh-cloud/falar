package envelope_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/names"
)

const account = "acct-1"

var now = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

type party struct {
	signer *devicekey.Signer
	enc    *devicekey.EncKey
}

func newParty(t *testing.T) party {
	t.Helper()
	seed, err := devicekey.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	return party{signer: devicekey.NewSigner(seed), enc: enc}
}

func (p party) id() devicekey.ID { return p.signer.ID() }

func newHeader(t *testing.T) envelope.Header {
	t.Helper()
	id, err := envelope.NewID()
	if err != nil {
		t.Fatal(err)
	}
	return envelope.Header{
		ID:          id,
		Account:     account,
		FromSession: "session-a",
		ToSession:   "session-b",
		Counter:     1,
		ChainSeq:    7,
		ChainHead:   envelope.Hash{0xab, 0xcd, 0xef},
		SentAt:      now,
	}
}

func senders(ps ...party) func(devicekey.ID) (ed25519.PublicKey, bool) {
	return func(id devicekey.ID) (ed25519.PublicKey, bool) {
		for _, p := range ps {
			if p.id() == id {
				return p.signer.PublicKey(), true
			}
		}
		return nil, false
	}
}

func keyring(keys ...*devicekey.EncKey) func(devicekey.KeyID) (*devicekey.EncKey, bool) {
	return func(id devicekey.KeyID) (*devicekey.EncKey, bool) {
		for _, k := range keys {
			if k.Public().KeyID() == id {
				return k, true
			}
		}
		return nil, false
	}
}

func noSender(t *testing.T) func(devicekey.ID) (ed25519.PublicKey, bool) {
	return func(devicekey.ID) (ed25519.PublicKey, bool) {
		t.Fatal("sender lookup called")
		return nil, false
	}
}

func noKeys(t *testing.T) func(devicekey.KeyID) (*devicekey.EncKey, bool) {
	return func(devicekey.KeyID) (*devicekey.EncKey, bool) {
		t.Fatal("key lookup called")
		return nil, false
	}
}

func seal(t *testing.T, from, to party, h envelope.Header, m envelope.Message) envelope.Envelope {
	t.Helper()
	e, err := envelope.Seal(from.signer, to.id(), to.enc.Public(), h, m)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return e
}

func open(e envelope.Envelope, from, to party) (envelope.Header, envelope.Message, error) {
	return envelope.Open(e, now, to.id(), account, senders(from), keyring(to.enc))
}

// sign reproduces the envelope signature over arbitrary bytes, so tests can
// craft envelopes whose only defect is the one under test.
func sign(s *devicekey.Signer, header, sealed []byte) []byte {
	msg := binary.BigEndian.AppendUint32(nil, uint32(len(header)))
	msg = append(msg, header...)
	msg = append(msg, sealed...)
	return s.Sign("falar-envelope-sig-v1", msg)
}

// craft builds a validly signed envelope that seals plain under header.
func craft(t *testing.T, from, to party, header, plain []byte) envelope.Envelope {
	t.Helper()
	pub, err := to.enc.Public().HPKE()
	if err != nil {
		t.Fatal(err)
	}
	info := append([]byte("falar-envelope-v1\x00"), header...)
	sealed, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, plain)
	if err != nil {
		t.Fatal(err)
	}
	return envelope.Envelope{Header: header, Sealed: sealed, Sig: sign(from.signer, header, sealed)}
}

func fileRef(t *testing.T, name string) filecrypt.Ref {
	t.Helper()
	_, ref, err := filecrypt.Encrypt(strings.NewReader("contents of "+name), name)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func TestRoundTrip(t *testing.T) {
	a, b := newParty(t), newParty(t)
	h := newHeader(t)
	// Seal sets these itself.
	h.V = 9
	h.FromDevice = b.id()
	h.ToKey = devicekey.KeyID{}
	m := envelope.Message{Text: "hello <world> & co", Files: []filecrypt.Ref{fileRef(t, "a.txt"), fileRef(t, "b.png")}}
	e := seal(t, a, b, h, m)

	gotH, gotM, err := open(e, a, b)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	want := h
	want.V = envelope.Version
	want.FromDevice = a.id()
	want.ToDevice = b.id()
	want.ToKey = b.enc.Public().KeyID()
	if gotH != want {
		t.Fatalf("header = %+v, want %+v", gotH, want)
	}
	if gotM.Text != m.Text || len(gotM.Files) != 2 || gotM.Files[0] != m.Files[0] || gotM.Files[1] != m.Files[1] {
		t.Fatalf("message = %+v, want %+v", gotM, m)
	}
	if total := len(e.Header) + len(e.Sealed) + len(e.Sig); total > envelope.MaxEnvelope {
		t.Fatalf("envelope is %d bytes", total)
	}
}

func TestTamperedHeader(t *testing.T) {
	a, b := newParty(t), newParty(t)
	e := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	h, err := envelope.PeekHeader(e)
	if err != nil {
		t.Fatal(err)
	}
	h.ToSession = "session-c"
	if e.Header, err = json.Marshal(h); err != nil {
		t.Fatal(err)
	}
	if _, _, err := open(e, a, b); !errors.Is(err, envelope.ErrBadSignature) {
		t.Fatalf("err = %v, want ErrBadSignature", err)
	}
}

func TestTamperedSealed(t *testing.T) {
	a, b := newParty(t), newParty(t)
	e := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	for _, i := range []int{0, len(e.Sealed) / 2, len(e.Sealed) - 1} {
		e2 := e
		e2.Sealed = bytes.Clone(e.Sealed)
		e2.Sealed[i] ^= 1
		if _, _, err := open(e2, a, b); !errors.Is(err, envelope.ErrBadSignature) {
			t.Fatalf("byte %d: err = %v, want ErrBadSignature", i, err)
		}
	}
	e.Sig = bytes.Clone(e.Sig)
	e.Sig[0] ^= 1
	if _, _, err := open(e, a, b); !errors.Is(err, envelope.ErrBadSignature) {
		t.Fatalf("signature: err = %v, want ErrBadSignature", err)
	}
}

func TestOpenNotForMe(t *testing.T) {
	a, b, c := newParty(t), newParty(t), newParty(t)
	e := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	if _, _, err := envelope.Open(e, now, c.id(), account, noSender(t), noKeys(t)); !errors.Is(err, envelope.ErrNotForMe) {
		t.Fatalf("err = %v, want ErrNotForMe", err)
	}
}

func TestOpenWrongAccount(t *testing.T) {
	a, b := newParty(t), newParty(t)
	e := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	if _, _, err := envelope.Open(e, now, b.id(), "acct-2", noSender(t), noKeys(t)); !errors.Is(err, envelope.ErrWrongAccount) {
		t.Fatalf("err = %v, want ErrWrongAccount", err)
	}
}

func TestOpenRevokedSender(t *testing.T) {
	a, b, c := newParty(t), newParty(t), newParty(t)
	e := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	// The caller's view of the chain no longer lists a as a message sender.
	if _, _, err := envelope.Open(e, now, b.id(), account, senders(c), noKeys(t)); !errors.Is(err, envelope.ErrUnknownSender) {
		t.Fatalf("err = %v, want ErrUnknownSender", err)
	}
}

func TestOpenRotatedKey(t *testing.T) {
	a, b := newParty(t), newParty(t)
	old := b.enc
	e := seal(t, a, b, newHeader(t), envelope.Message{Text: "to old"})
	b.enc = newParty(t).enc
	e2 := seal(t, a, b, newHeader(t), envelope.Message{Text: "to new"})
	ring := keyring(b.enc, old)
	for _, c := range []struct {
		e    envelope.Envelope
		text string
	}{{e, "to old"}, {e2, "to new"}} {
		_, m, err := envelope.Open(c.e, now, b.id(), account, senders(a), ring)
		if err != nil || m.Text != c.text {
			t.Fatalf("Open = %q, %v; want %q", m.Text, err, c.text)
		}
	}
}

func TestOpenDeletedKey(t *testing.T) {
	a, b := newParty(t), newParty(t)
	e := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	if _, _, err := envelope.Open(e, now, b.id(), account, senders(a), keyring(newParty(t).enc)); !errors.Is(err, envelope.ErrUnknownKey) {
		t.Fatalf("err = %v, want ErrUnknownKey", err)
	}
	// A keyring that answers with a key other than the one named is not trusted.
	wrong := func(devicekey.KeyID) (*devicekey.EncKey, bool) { return newParty(t).enc, true }
	if _, _, err := envelope.Open(e, now, b.id(), account, senders(a), wrong); !errors.Is(err, envelope.ErrUnknownKey) {
		t.Fatalf("mismatched key: err = %v, want ErrUnknownKey", err)
	}
}

func TestOpenNilKeyFromLookup(t *testing.T) {
	a, b := newParty(t), newParty(t)
	e := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	nilKey := func(devicekey.KeyID) (*devicekey.EncKey, bool) { return nil, true }
	if _, _, err := envelope.Open(e, now, b.id(), account, senders(a), nilKey); !errors.Is(err, envelope.ErrUnknownKey) {
		t.Fatalf("err = %v, want ErrUnknownKey", err)
	}
}

func TestOpenStale(t *testing.T) {
	a, b := newParty(t), newParty(t)
	for _, c := range []struct {
		sent time.Time
		ok   bool
	}{
		{now.Add(-8 * 24 * time.Hour), false},
		{now.Add(10 * time.Minute), false},
		{now.Add(-envelope.Freshness - time.Second), false},
		{now.Add(envelope.MaxSkew + time.Second), false},
		{now.Add(-envelope.Freshness), true},
		{now.Add(envelope.MaxSkew), true},
	} {
		h := newHeader(t)
		h.SentAt = c.sent
		e := seal(t, a, b, h, envelope.Message{Text: "hi"})
		_, _, err := open(e, a, b)
		if c.ok && err != nil {
			t.Errorf("sent %v: %v", c.sent, err)
		}
		if !c.ok && !errors.Is(err, envelope.ErrStale) {
			t.Errorf("sent %v: err = %v, want ErrStale", c.sent, err)
		}
	}
}

func TestSealTooLarge(t *testing.T) {
	a, b := newParty(t), newParty(t)
	refs := make([]filecrypt.Ref, envelope.MaxFiles+1)
	for i := range refs {
		refs[i] = fileRef(t, "f.txt")
	}
	h := newHeader(t)
	for name, m := range map[string]envelope.Message{
		"text":  {Text: strings.Repeat("a", envelope.MaxText+1)},
		"files": {Files: refs},
	} {
		if _, err := envelope.Seal(a.signer, b.id(), b.enc.Public(), h, m); !errors.Is(err, envelope.ErrTooLarge) {
			t.Errorf("%s: err = %v, want ErrTooLarge", name, err)
		}
	}
}

func TestSealBadSessionTokenRejected(t *testing.T) {
	a, b := newParty(t), newParty(t)
	for name, mod := range map[string]func(*envelope.Header){
		"escape in from_session": func(h *envelope.Header) { h.FromSession = "s\x1b[2J" },
		"space in to_session":    func(h *envelope.Header) { h.ToSession = "session b" },
		"long to_session":        func(h *envelope.Header) { h.ToSession = strings.Repeat("s", 65) },
		"empty from_session":     func(h *envelope.Header) { h.FromSession = "" },
		"non-ASCII account":      func(h *envelope.Header) { h.Account = "äcct" },
	} {
		h := newHeader(t)
		mod(&h)
		if _, err := envelope.Seal(a.signer, b.id(), b.enc.Public(), h, envelope.Message{}); !errors.Is(err, envelope.ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", name, err)
		}
	}
}

func TestOpenBadSessionTokenRejected(t *testing.T) {
	a, b := newParty(t), newParty(t)
	for name, mod := range map[string]func(*envelope.Header){
		"escape in from_session": func(h *envelope.Header) { h.FromSession = "s\x1b[2J" },
		"quote in to_session":    func(h *envelope.Header) { h.ToSession = `s"b` },
		"empty to_session":       func(h *envelope.Header) { h.ToSession = "" },
	} {
		h := newHeader(t)
		h.V, h.FromDevice, h.ToDevice, h.ToKey = envelope.Version, a.id(), b.id(), b.enc.Public().KeyID()
		mod(&h)
		hdr, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		e := craft(t, a, b, hdr, []byte(`{"text":"hi"}`))
		if _, _, err := open(e, a, b); !errors.Is(err, envelope.ErrMalformed) {
			t.Errorf("%s: Open err = %v, want ErrMalformed", name, err)
		}
		if _, err := envelope.VerifySender(e, a.signer.PublicKey()); !errors.Is(err, envelope.ErrMalformed) {
			t.Errorf("%s: VerifySender err = %v, want ErrMalformed", name, err)
		}
	}
}

// TestSealEscapedTextFits seals the largest envelope the limits allow: text
// of control characters that each escape to six bytes, file names of '<'
// that do too, and every token at its maximum length.
func TestSealEscapedTextFits(t *testing.T) {
	a, b := newParty(t), newParty(t)
	refs := make([]filecrypt.Ref, envelope.MaxFiles)
	for i := range refs {
		refs[i] = fileRef(t, strings.Repeat("<", 255))
		refs[i].BlobID = strings.Repeat(string(rune('a'+i)), names.MaxLen)
	}
	m := envelope.Message{Text: strings.Repeat("\x01", envelope.MaxText), Files: refs}
	h := newHeader(t)
	h.Account = strings.Repeat("A", names.MaxLen)
	h.FromSession = strings.Repeat("f", names.MaxLen)
	h.ToSession = strings.Repeat("t", names.MaxLen)
	h.Counter, h.ChainSeq = math.MaxUint64, math.MaxUint64
	e := seal(t, a, b, h, m)
	t.Logf("header %d bytes, envelope %d of %d bytes", len(e.Header), len(e.Header)+len(e.Sealed)+len(e.Sig), envelope.MaxEnvelope)
	_, got, err := envelope.Open(e, now, b.id(), h.Account, senders(a), keyring(b.enc))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got.Text != m.Text || len(got.Files) != envelope.MaxFiles || got.Files[0] != refs[0] {
		t.Fatal("message changed in transit")
	}
}

func TestEmptyMessageAllowed(t *testing.T) {
	a, b := newParty(t), newParty(t)
	e := seal(t, a, b, controlHeader(t), envelope.Message{})
	_, m, err := open(e, a, b)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if m.Text != "" || m.Files != nil || m.Acks != nil || !m.IsAnnouncement() || m.IsAck() {
		t.Fatalf("message = %+v", m)
	}
}

func TestOpenTooLarge(t *testing.T) {
	for _, e := range []envelope.Envelope{
		{Header: make([]byte, envelope.MaxEnvelope+1)},
		{Header: []byte("{}"), Sealed: make([]byte, envelope.MaxEnvelope-2-64+1), Sig: make([]byte, 64)},
		{Sig: make([]byte, envelope.MaxEnvelope+1)},
	} {
		if _, _, err := envelope.Open(e, now, devicekey.ID{}, account, noSender(t), noKeys(t)); !errors.Is(err, envelope.ErrTooLarge) {
			t.Errorf("Open: err = %v, want ErrTooLarge", err)
		}
		if _, err := envelope.VerifySender(e, nil); !errors.Is(err, envelope.ErrTooLarge) {
			t.Errorf("VerifySender: err = %v, want ErrTooLarge", err)
		}
	}
}

func TestOpenMalformedHeader(t *testing.T) {
	a, b := newParty(t), newParty(t)
	good := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	h, err := envelope.PeekHeader(good)
	if err != nil {
		t.Fatal(err)
	}
	h2 := h
	h2.V = 2
	v2, _ := json.Marshal(h2)
	h2 = h
	h2.Counter = 0
	c0, _ := json.Marshal(h2)
	big := bytes.Replace(good.Header, []byte(`"session-a"`), []byte(`"`+strings.Repeat("s", envelope.MaxHeader)+`"`), 1)
	for name, hdr := range map[string][]byte{
		"empty":     nil,
		"not json":  []byte("not json"),
		"empty obj": []byte("{}"),
		"array":     []byte("[]"),
		"null":      []byte("null"),
		"version 2": v2,
		"counter 0": c0,
		"oversize":  big,
	} {
		e := envelope.Envelope{Header: hdr, Sealed: good.Sealed, Sig: sign(a.signer, hdr, good.Sealed)}
		if _, _, err := envelope.Open(e, now, b.id(), account, noSender(t), noKeys(t)); !errors.Is(err, envelope.ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", name, err)
		}
		if _, err := envelope.PeekHeader(e); !errors.Is(err, envelope.ErrMalformed) {
			t.Errorf("%s: PeekHeader err = %v, want ErrMalformed", name, err)
		}
	}
}

func TestOpenDecryptFailure(t *testing.T) {
	a, b := newParty(t), newParty(t)
	good := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	for _, n := range []int{0, 1, 1119, 1120, 1136, 4000} {
		sealed := make([]byte, n)
		rand.Read(sealed)
		e := envelope.Envelope{Header: good.Header, Sealed: sealed, Sig: sign(a.signer, good.Header, sealed)}
		if _, _, err := open(e, a, b); !errors.Is(err, envelope.ErrDecrypt) {
			t.Errorf("%d random bytes: err = %v, want ErrDecrypt", n, err)
		}
	}
	// Sealed under a different header: the HPKE info binds the header.
	other := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	e := envelope.Envelope{Header: good.Header, Sealed: other.Sealed, Sig: sign(a.signer, good.Header, other.Sealed)}
	if _, _, err := open(e, a, b); !errors.Is(err, envelope.ErrDecrypt) {
		t.Errorf("swapped sealed: err = %v, want ErrDecrypt", err)
	}
}

func TestOpenBadMessage(t *testing.T) {
	a, b := newParty(t), newParty(t)
	good := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	ref, _ := json.Marshal(fileRef(t, "a.txt"))
	refs := strings.TrimSuffix(strings.Repeat(string(ref)+",", envelope.MaxFiles+1), ",")
	for name, plain := range map[string]string{
		"not json":       "hi",
		"trailing":       `{"text":"hi"} {}`,
		"unknown field":  `{"text":"hi","x":1}`,
		"text too long":  `{"text":"` + strings.Repeat("a", envelope.MaxText+1) + `"}`,
		"too many files": `{"files":[` + refs + `]}`,
		"bad file name":  `{"files":[` + strings.Replace(string(ref), `"a.txt"`, `"../a.txt"`, 1) + `]}`,
		"bad file key":   `{"files":[` + strings.Replace(string(ref), `"key":"`, `"key":"A`, 1) + `]}`,
	} {
		e := craft(t, a, b, good.Header, []byte(plain))
		if _, _, err := open(e, a, b); !errors.Is(err, envelope.ErrBadMessage) || errors.Is(err, envelope.ErrBadForm) {
			t.Errorf("%s: err = %v, want ErrBadMessage without ErrBadForm", name, err)
		}
	}
	// The crafted path itself is sound.
	if _, m, err := open(craft(t, a, b, good.Header, []byte(`{"text":"hi"}`)), a, b); err != nil || m.Text != "hi" {
		t.Fatalf("canonical crafted message: %q, %v", m.Text, err)
	}
}

// TestMessageBodyNotReencoded opens message bodies that are valid JSON but
// not the bytes json.Marshal would write: the body is decoded strictly, not
// compared with a re-encoding.
func TestMessageBodyNotReencoded(t *testing.T) {
	a, b := newParty(t), newParty(t)
	good := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	for plain, want := range map[string]string{
		`{ "text": "hi" }`:                   "hi",
		`{"text":"\u0068i"}`:                 "hi",
		`{"text":"<b> & \/"}`:                "<b> & /",
		"{\"text\":\"a\u2028b\"}":            "a\u2028b",
		`{"text":"tab\u0009,\u007f,\u00fc"}`: "tab\t,\x7f,ü",
	} {
		_, m, err := open(craft(t, a, b, good.Header, []byte(plain)), a, b)
		if err != nil || m.Text != want {
			t.Errorf("%s: got %q, %v; want %q", plain, m.Text, err, want)
		}
	}
}

func TestNonCanonicalHeaderRejected(t *testing.T) {
	a, b := newParty(t), newParty(t)
	good := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	h, err := envelope.PeekHeader(good)
	if err != nil {
		t.Fatal(err)
	}
	canon := string(good.Header)
	var m map[string]any
	if err := json.Unmarshal(good.Header, &m); err != nil {
		t.Fatal(err)
	}
	sorted, _ := json.Marshal(m)
	from := h.FromDevice.String()
	toKey, _ := h.ToKey.MarshalText()
	head, _ := h.ChainHead.MarshalText()
	variants := map[string]string{
		"reordered":       string(sorted),
		"leading space":   " " + canon,
		"inner space":     strings.Replace(canon, `{"v":1,`, `{"v": 1,`, 1),
		"trailing space":  canon + " ",
		"trailing object": canon + "{}",
		"key case":        strings.Replace(canon, `"v":1`, `"V":1`, 1),
		"duplicate key":   strings.Replace(canon, `{"v":1,`, `{"v":1,"v":1,`, 1),
		"unknown field":   strings.TrimSuffix(canon, "}") + `,"x":1}`,
		"missing field":   strings.Replace(canon, `"counter":1,`, "", 1),
		"escaped char":    strings.Replace(canon, `"acct-1"`, `"`+"\\"+`u0061cct-1"`, 1),
		"offset zero":     strings.Replace(canon, `"2026-11-20T12:00:00Z"`, `"2026-11-20T12:00:00+00:00"`, 1),
		"offset one":      strings.Replace(canon, `"2026-11-20T12:00:00Z"`, `"2026-11-20T13:00:00+01:00"`, 1),
		"fraction":        strings.Replace(canon, `"2026-11-20T12:00:00Z"`, `"2026-11-20T12:00:00.5Z"`, 1),
		"device case":     strings.Replace(canon, from, strings.ToUpper(from), 1),
		"key id case":     strings.Replace(canon, string(toKey), strings.ToUpper(string(toKey)), 1),
		"head case":       strings.Replace(canon, string(head), strings.ToUpper(string(head)), 1),
		"counter float":   strings.Replace(canon, `"counter":1,`, `"counter":1.0,`, 1),
		"counter exp":     strings.Replace(canon, `"counter":1,`, `"counter":1e0,`, 1),
	}
	if strings.ToUpper(string(toKey)) == string(toKey) {
		delete(variants, "key id case") // a key ID with no hex letters has no case variant
	}
	for name, v := range variants {
		if v == canon {
			t.Fatalf("%s: variant equals the canonical header", name)
		}
		hdr := []byte(v)
		e := envelope.Envelope{Header: hdr, Sealed: good.Sealed, Sig: sign(a.signer, hdr, good.Sealed)}
		if _, _, err := envelope.Open(e, now, b.id(), account, senders(a), keyring(b.enc)); !errors.Is(err, envelope.ErrMalformed) {
			t.Errorf("%s: Open err = %v, want ErrMalformed", name, err)
		}
		if _, err := envelope.VerifySender(e, a.signer.PublicKey()); !errors.Is(err, envelope.ErrMalformed) {
			t.Errorf("%s: VerifySender err = %v, want ErrMalformed", name, err)
		}
	}

	// Seal refuses a header it could not reproduce byte for byte.
	for name, mod := range map[string]func(*envelope.Header){
		"local time":   func(h *envelope.Header) { h.SentAt = now.In(time.FixedZone("x", 3600)) },
		"fraction":     func(h *envelope.Header) { h.SentAt = now.Add(time.Millisecond) },
		"invalid utf8": func(h *envelope.Header) { h.ToSession = "a\xffb" },
		"counter 0":    func(h *envelope.Header) { h.Counter = 0 },
	} {
		h := newHeader(t)
		mod(&h)
		if _, err := envelope.Seal(a.signer, b.id(), b.enc.Public(), h, envelope.Message{}); !errors.Is(err, envelope.ErrMalformed) {
			t.Errorf("Seal %s: err = %v, want ErrMalformed", name, err)
		}
	}
	if _, err := envelope.Seal(a.signer, b.id(), b.enc.Public(), newHeader(t), envelope.Message{Text: "a\xffb"}); !errors.Is(err, envelope.ErrBadMessage) {
		t.Errorf("Seal invalid UTF-8 text: err = %v, want ErrBadMessage", err)
	}
	blob := fileRef(t, "a.txt")
	blob.BlobID = "a\xffb"
	if _, err := envelope.Seal(a.signer, b.id(), b.enc.Public(), newHeader(t), envelope.Message{Files: []filecrypt.Ref{blob}}); !errors.Is(err, envelope.ErrBadMessage) {
		t.Errorf("Seal invalid blob ID: err = %v, want ErrBadMessage", err)
	}
	bad := fileRef(t, "a.txt")
	bad.Name = "../a.txt"
	if _, err := envelope.Seal(a.signer, b.id(), b.enc.Public(), newHeader(t), envelope.Message{Files: []filecrypt.Ref{bad}}); !errors.Is(err, envelope.ErrBadMessage) {
		t.Errorf("Seal bad ref: err = %v, want ErrBadMessage", err)
	}
}

func TestBadIDRejected(t *testing.T) {
	id, err := envelope.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(id) {
		t.Fatalf("NewID = %q", id)
	}
	if id2, _ := envelope.NewID(); id2 == id {
		t.Fatal("NewID repeated")
	}

	a, b := newParty(t), newParty(t)
	good := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	h, _ := envelope.PeekHeader(good)
	for _, bad := range []string{"", id[:31], id + "0", strings.ToUpper(id), "g" + id[1:], strings.Repeat("0", 31) + " "} {
		if bad == id {
			continue
		}
		hb := newHeader(t)
		hb.ID = bad
		if _, err := envelope.Seal(a.signer, b.id(), b.enc.Public(), hb, envelope.Message{}); !errors.Is(err, envelope.ErrMalformed) {
			t.Errorf("Seal ID %q: err = %v, want ErrMalformed", bad, err)
		}
		h2 := h
		h2.ID = bad
		hdr, _ := json.Marshal(h2)
		e := envelope.Envelope{Header: hdr, Sealed: good.Sealed, Sig: sign(a.signer, hdr, good.Sealed)}
		if _, _, err := envelope.Open(e, now, b.id(), account, noSender(t), noKeys(t)); !errors.Is(err, envelope.ErrMalformed) {
			t.Errorf("Open ID %q: err = %v, want ErrMalformed", bad, err)
		}
	}
}

func TestVerifySender(t *testing.T) {
	a, b := newParty(t), newParty(t)
	e := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	h, err := envelope.VerifySender(e, a.signer.PublicKey())
	if err != nil {
		t.Fatalf("VerifySender: %v", err)
	}
	if h.FromDevice != a.id() || h.ToDevice != b.id() {
		t.Fatalf("header = %+v", h)
	}
	for _, key := range []ed25519.PublicKey{b.signer.PublicKey(), nil, make([]byte, 31)} {
		if _, err := envelope.VerifySender(e, key); !errors.Is(err, envelope.ErrBadSignature) {
			t.Errorf("key %x: err = %v, want ErrBadSignature", key, err)
		}
	}
}

func TestPeekHeaderMatches(t *testing.T) {
	a, b := newParty(t), newParty(t)
	e := seal(t, a, b, newHeader(t), envelope.Message{Text: "hi"})
	peek, err := envelope.PeekHeader(e)
	if err != nil {
		t.Fatalf("PeekHeader: %v", err)
	}
	got, _, err := open(e, a, b)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if peek != got {
		t.Fatalf("PeekHeader = %+v, Open = %+v", peek, got)
	}
	// PeekHeader does not authenticate.
	e.Sig = nil
	if _, err := envelope.PeekHeader(e); err != nil {
		t.Fatalf("PeekHeader without signature: %v", err)
	}
}

func TestSealBadRecipientKey(t *testing.T) {
	a, b := newParty(t), newParty(t)
	for _, key := range []devicekey.EncPublic{nil, make([]byte, 31), b.enc.Public()[:1215]} {
		if _, err := envelope.Seal(a.signer, b.id(), key, newHeader(t), envelope.Message{}); err == nil {
			t.Errorf("%d-byte recipient key accepted", len(key))
		}
	}
}

func TestHashText(t *testing.T) {
	var h envelope.Hash
	for _, bad := range []string{"", strings.Repeat("0", 63), strings.Repeat("0", 65), strings.Repeat("A", 64)} {
		if err := h.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("hash text %q accepted", bad)
		}
	}
	want := envelope.Hash{0xab}
	text, _ := want.MarshalText()
	if string(text) != "ab"+strings.Repeat("0", 62) {
		t.Fatalf("MarshalText = %s", text)
	}
	if err := h.UnmarshalText(text); err != nil || h != want {
		t.Fatalf("UnmarshalText = %x, %v", h, err)
	}
}

func controlHeader(t *testing.T) envelope.Header {
	t.Helper()
	h := newHeader(t)
	h.FromSession, h.ToSession = envelope.ControlSession, envelope.ControlSession
	return h
}

func newAck(t *testing.T, from party, kind envelope.AckKind) envelope.Ack {
	t.Helper()
	id, err := envelope.NewID()
	if err != nil {
		t.Fatal(err)
	}
	return envelope.Ack{FromDevice: from.id(), ID: id, SentAt: now.Add(-time.Hour), Kind: kind, SigHash: envelope.SigHash{0x5a, 0xa5}}
}

// headerBytes encodes h with the fields Seal fills in, for crafted envelopes.
func headerBytes(t *testing.T, from, to party, h envelope.Header) []byte {
	t.Helper()
	h.V, h.FromDevice, h.ToDevice, h.ToKey = envelope.Version, from.id(), to.id(), to.enc.Public().KeyID()
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAckMessageRoundTrip(t *testing.T) {
	a, b := newParty(t), newParty(t)
	sent := seal(t, b, a, newHeader(t), envelope.Message{Text: "hi"})
	sh, err := envelope.PeekHeader(sent)
	if err != nil {
		t.Fatal(err)
	}
	acks := []envelope.Ack{
		{FromDevice: b.id(), ID: sh.ID, SentAt: sh.SentAt, Kind: envelope.AckDelivered, SigHash: envelope.SigHashOf(sent)},
		{FromDevice: b.id(), ID: sh.ID, SentAt: sh.SentAt, Kind: envelope.AckRead, SigHash: envelope.SigHashOf(sent)},
	}
	e := seal(t, a, b, controlHeader(t), envelope.Message{Acks: acks})
	h, m, err := open(e, a, b)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !envelope.IsControl(h) || !m.IsAck() || m.IsAnnouncement() || m.Text != "" || m.Files != nil {
		t.Fatalf("header %+v, message %+v", h, m)
	}
	if len(m.Acks) != 2 || m.Acks[0] != acks[0] || m.Acks[1] != acks[1] {
		t.Fatalf("acks = %+v, want %+v", m.Acks, acks)
	}

	b1, err := json.Marshal(acks[0])
	if err != nil {
		t.Fatal(err)
	}
	sig := envelope.SigHashOf(sent)
	want := `{"from_device":"` + b.id().String() + `","id":"` + sh.ID + `","sent_at":"2026-11-20T12:00:00Z","kind":"delivered","sig_hash":"` + hex.EncodeToString(sig[:]) + `"}`
	if string(b1) != want {
		t.Fatalf("ack JSON:\n got %s\nwant %s", b1, want)
	}
}

func TestSigHashText(t *testing.T) {
	var h envelope.SigHash
	for _, bad := range []string{"", strings.Repeat("0", 31), strings.Repeat("0", 33), strings.Repeat("A", 32), strings.Repeat("0", 64)} {
		if err := h.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("sig hash text %q accepted", bad)
		}
	}
	want := envelope.SigHash{0xab}
	text, _ := want.MarshalText()
	if string(text) != "ab"+strings.Repeat("0", 30) {
		t.Fatalf("MarshalText = %s", text)
	}
	if err := h.UnmarshalText(text); err != nil || h != want {
		t.Fatalf("UnmarshalText = %x, %v", h, err)
	}
}

func TestAckMessageValidation(t *testing.T) {
	a, b := newParty(t), newParty(t)
	many := make([]envelope.Ack, envelope.MaxAcks+1)
	for i := range many {
		many[i] = newAck(t, b, envelope.AckDelivered)
	}
	ack := newAck(t, b, envelope.AckDelivered)
	with := func(mod func(*envelope.Ack)) []envelope.Ack {
		c := ack
		mod(&c)
		return []envelope.Ack{c}
	}
	for _, c := range []struct {
		name string
		m    envelope.Message
		seal error // Seal's error; Open always gives ErrBadMessage
	}{
		{"acks with text", envelope.Message{Text: "hi", Acks: []envelope.Ack{ack}}, envelope.ErrBadMessage},
		{"acks with files", envelope.Message{Files: []filecrypt.Ref{fileRef(t, "a.txt")}, Acks: []envelope.Ack{ack}}, envelope.ErrBadMessage},
		{"257 acks", envelope.Message{Acks: many}, envelope.ErrTooLarge},
		{"bad id", envelope.Message{Acks: with(func(a *envelope.Ack) { a.ID = strings.ToUpper(a.ID) })}, envelope.ErrBadMessage},
		{"non-UTC sent_at", envelope.Message{Acks: with(func(a *envelope.Ack) { a.SentAt = a.SentAt.In(time.FixedZone("x", 3600)) })}, envelope.ErrBadMessage},
		{"unknown kind", envelope.Message{Acks: with(func(a *envelope.Ack) { a.Kind = "seen" })}, envelope.ErrBadMessage},
		{"zero from_device", envelope.Message{Acks: with(func(a *envelope.Ack) { a.FromDevice = devicekey.ID{} })}, envelope.ErrBadMessage},
		{"duplicate", envelope.Message{Acks: []envelope.Ack{ack, newAck(t, b, envelope.AckRead), ack}}, envelope.ErrBadMessage},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := controlHeader(t)
			if _, err := envelope.Seal(a.signer, b.id(), b.enc.Public(), h, c.m); !errors.Is(err, c.seal) {
				t.Errorf("Seal: err = %v, want %v", err, c.seal)
			}
			plain, err := json.Marshal(c.m)
			if err != nil {
				t.Fatal(err)
			}
			e := craft(t, a, b, headerBytes(t, a, b, h), plain)
			if _, _, err := open(e, a, b); !errors.Is(err, envelope.ErrBadMessage) {
				t.Errorf("Open: err = %v, want ErrBadMessage", err)
			}
		})
	}

	// The limits themselves are accepted, and one ID may be acknowledged as
	// delivered and as read in one message.
	read := ack
	read.Kind = envelope.AckRead
	for name, acks := range map[string][]envelope.Ack{"256 acks": many[:envelope.MaxAcks], "delivered and read": {ack, read}} {
		e := seal(t, a, b, controlHeader(t), envelope.Message{Acks: acks})
		if _, m, err := open(e, a, b); err != nil || len(m.Acks) != len(acks) {
			t.Errorf("%s: %d acks, %v", name, len(m.Acks), err)
		}
	}
}

func TestCheckForm(t *testing.T) {
	a, b := newParty(t), newParty(t)
	sessions := map[string][2]string{
		"control":       {envelope.ControlSession, envelope.ControlSession},
		"session":       {"session-a", "session-b"},
		"control first": {envelope.ControlSession, "session-b"},
		"control last":  {"session-a", envelope.ControlSession},
	}
	forms := map[string]envelope.Message{
		"text":         {Text: "hi"},
		"files":        {Files: []filecrypt.Ref{fileRef(t, "a.txt")}},
		"announcement": {},
		"ack":          {Acks: []envelope.Ack{newAck(t, b, envelope.AckDelivered)}},
	}
	valid := map[[2]string]bool{
		{"control", "announcement"}: true, {"control", "ack"}: true,
		{"session", "text"}: true, {"session", "files"}: true,
	}
	for sk, s := range sessions {
		for fk, m := range forms {
			ok := valid[[2]string{sk, fk}]
			h := newHeader(t)
			h.FromSession, h.ToSession = s[0], s[1]
			t.Run(sk+"/"+fk, func(t *testing.T) {
				if err := envelope.CheckForm(h, m); ok != (err == nil) || !ok && !errors.Is(err, envelope.ErrBadForm) {
					t.Errorf("CheckForm: %v", err)
				}
				_, err := envelope.Seal(a.signer, b.id(), b.enc.Public(), h, m)
				if ok != (err == nil) || !ok && !errors.Is(err, envelope.ErrBadMessage) {
					t.Errorf("Seal: %v", err)
				}
				plain, err := json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				gotH, gotM, err := open(craft(t, a, b, headerBytes(t, a, b, h), plain), a, b)
				if ok != (err == nil) || !ok && !errors.Is(err, envelope.ErrBadForm) {
					t.Errorf("Open: %v", err)
				}
				if ok && envelope.IsControl(gotH) != (sk == "control") {
					t.Errorf("IsControl = %v", envelope.IsControl(gotH))
				}
				if ok && (gotM.IsAnnouncement() != (fk == "announcement") || gotM.IsAck() != (fk == "ack")) {
					t.Errorf("message form of %+v", gotM)
				}
			})
		}
	}
}

func TestSigHashChangesWithContent(t *testing.T) {
	a, b := newParty(t), newParty(t)
	h := newHeader(t)
	e1 := seal(t, a, b, h, envelope.Message{Text: "one"})
	e2 := seal(t, a, b, h, envelope.Message{Text: "two"})
	if !bytes.Equal(e1.Header, e2.Header) {
		t.Fatal("headers differ")
	}
	if envelope.SigHashOf(e1) == envelope.SigHashOf(e2) {
		t.Fatal("same sig_hash for different content")
	}
	sum := sha256.Sum256(e1.Sig)
	if envelope.SigHashOf(e1) != envelope.SigHash(sum[:16]) {
		t.Fatal("sig_hash is not the first 16 bytes of SHA-256 over sig")
	}
}
