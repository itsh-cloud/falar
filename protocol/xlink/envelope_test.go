package xlink

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/internal/wire"
)

const msgID = "000102030405060708090a0b0c0d0e0f"

// side is one endpoint: its link signing key and its encryption keys.
type side struct {
	sign *devicekey.Signer
	enc  *devicekey.EncKey
}

func newSide(t *testing.T) side { return side{newSigner(t), newEnc(t)} }

func (s side) keys(id devicekey.KeyID) (*devicekey.EncKey, bool) {
	return s.enc, s.enc.Public().KeyID() == id
}

func textHeader() Header {
	return Header{ID: msgID, Link: linkA, Kind: KindText, Counter: 1, SentAt: t0}
}

func sampleRef(t *testing.T) filecrypt.Ref {
	t.Helper()
	_, ref, err := filecrypt.Encrypt(strings.NewReader("hello"), "notes.txt")
	if err != nil {
		t.Fatal(err)
	}
	ref.BlobID = "0123456789abcdef0123456789abcdef"
	return ref
}

func sampleAcks(n int) []Ack {
	acks := make([]Ack, n)
	for i := range acks {
		id := make([]byte, 16)
		id[0], id[1] = byte(i), byte(i>>8)
		acks[i] = Ack{ID: hex.EncodeToString(id), SentAt: t0, Kind: envelope.AckDelivered, SigHash: envelope.SigHash{0xff}}
	}
	return acks
}

func TestLinkEnvelopeRoundTrip(t *testing.T) {
	a, b := newSide(t), newSide(t)
	control := textHeader()
	control.Kind = KindControl
	for name, c := range map[string]struct {
		h Header
		m Message
	}{
		"text":       {textHeader(), Message{Text: "hello \u2028 <b>"}},
		"files":      {textHeader(), Message{Text: "see attached", Files: []filecrypt.Ref{sampleRef(t), sampleRef(t)}}},
		"only files": {textHeader(), Message{Files: []filecrypt.Ref{sampleRef(t)}}},
		"acks":       {control, Message{Acks: append(sampleAcks(1), Ack{ID: msgID, SentAt: t0, Kind: envelope.AckRead, SigHash: envelope.SigHash{1}})}},
	} {
		e, err := Seal(a.sign, b.enc.Public(), c.h, c.m)
		if err != nil {
			t.Fatalf("%s: Seal: %v", name, err)
		}
		h, m, err := Open(e, t0, linkA, a.sign.PublicKey(), b.keys)
		if err != nil {
			t.Fatalf("%s: Open: %v", name, err)
		}
		want := c.h
		want.V, want.ToKey = Version, b.enc.Public().KeyID()
		if h != want {
			t.Errorf("%s: header %+v, want %+v", name, h, want)
		}
		got, _ := json.Marshal(m)
		exp, _ := json.Marshal(c.m)
		if !bytes.Equal(got, exp) {
			t.Errorf("%s: message %s, want %s", name, got, exp)
		}
		if p, err := PeekHeader(e); err != nil || p != want {
			t.Errorf("%s: PeekHeader = %+v, %v", name, p, err)
		}
	}
}

// craft builds an envelope from h and m as given, skipping Seal's checks.
func craft(t *testing.T, from *devicekey.Signer, to devicekey.EncPublic, h Header, plain []byte) Envelope {
	t.Helper()
	header, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := to.HPKE()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), wire.Domain(envInfoDomain, header), plain)
	if err != nil {
		t.Fatal(err)
	}
	return Envelope{Header: header, Sealed: sealed, Sig: from.Sign(envSigDomain, sigInput(header, sealed))}
}

// TestLinkOpenOrder gives each check an envelope that passes every check
// before it and fails it and, where it can, every check after it.
func TestLinkOpenOrder(t *testing.T) {
	peer, me := newSide(t), newSide(t)
	stranger := newEnc(t).Public()
	otherLink := linkA
	otherLink[0] ^= 1
	stale := t0.Add(-envelope.Freshness - time.Second)
	early := t0.Add(envelope.MaxSkew + time.Second)
	text, _ := json.Marshal(Message{Text: "hi"})
	acks, _ := json.Marshal(Message{Acks: sampleAcks(1)})
	hdr := func(id string, link ID, kind string, sent time.Time, to devicekey.EncPublic) Header {
		return Header{V: Version, ID: id, Link: link, Kind: kind, ToKey: to.KeyID(), Counter: 1, SentAt: sent}
	}
	for _, c := range []struct {
		name string
		e    Envelope
		want error
	}{
		{"uppercase id", craft(t, me.sign, stranger, hdr(strings.ToUpper("abcdef"+msgID[6:]), otherLink, KindText, stale, stranger), acks), ErrMalformed},
		{"short id", craft(t, me.sign, stranger, hdr(msgID[:30], otherLink, KindText, stale, stranger), acks), ErrMalformed},
		{"unknown kind", craft(t, me.sign, stranger, hdr(msgID, otherLink, "file", stale, stranger), acks), ErrMalformed},
		{"another link", craft(t, me.sign, stranger, hdr(msgID, otherLink, KindText, stale, stranger), acks), ErrWrongLink},
		{"reflected", craft(t, me.sign, stranger, hdr(msgID, linkA, KindText, stale, stranger), acks), ErrBadSignature},
		{"stale", craft(t, peer.sign, stranger, hdr(msgID, linkA, KindText, stale, stranger), acks), ErrStale},
		{"early", craft(t, peer.sign, stranger, hdr(msgID, linkA, KindText, early, stranger), acks), ErrFuture},
		{"unknown key", craft(t, peer.sign, stranger, hdr(msgID, linkA, KindText, t0, stranger), acks), ErrUnknownKey},
		{"not a message", craft(t, peer.sign, me.enc.Public(), hdr(msgID, linkA, KindText, t0, me.enc.Public()), []byte(`{"text":"hi","x":1}`)), ErrBadMessage},
		{"text with acks", craft(t, peer.sign, me.enc.Public(), hdr(msgID, linkA, KindText, t0, me.enc.Public()), acks), ErrBadForm},
		{"control with text", craft(t, peer.sign, me.enc.Public(), hdr(msgID, linkA, KindControl, t0, me.enc.Public()), text), ErrBadForm},
		{"control empty", craft(t, peer.sign, me.enc.Public(), hdr(msgID, linkA, KindControl, t0, me.enc.Public()), []byte(`{}`)), ErrBadForm},
	} {
		_, _, err := Open(c.e, t0, linkA, peer.sign.PublicKey(), me.keys)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}

	e := craft(t, peer.sign, me.enc.Public(), hdr(msgID, linkA, KindText, t0, me.enc.Public()), text)
	flipped := e
	flipped.Sealed = bytes.Clone(e.Sealed)
	flipped.Sealed[len(flipped.Sealed)-1] ^= 1
	flipped.Sig = peer.sign.Sign(envSigDomain, sigInput(flipped.Header, flipped.Sealed))
	if _, _, err := Open(flipped, t0, linkA, peer.sign.PublicKey(), me.keys); !errors.Is(err, ErrDecrypt) {
		t.Errorf("flipped ciphertext: %v", err)
	}
	// Both freshness bounds are inclusive.
	for _, now := range []time.Time{t0.Add(envelope.Freshness), t0.Add(-envelope.MaxSkew)} {
		if _, _, err := Open(e, now, linkA, peer.sign.PublicKey(), me.keys); err != nil {
			t.Errorf("at %v: %v", now, err)
		}
	}
	if _, _, err := Open(e, t0, linkA, peer.sign.PublicKey(), func(devicekey.KeyID) (*devicekey.EncKey, bool) { return newEnc(t), true }); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("keys answering another key: %v", err)
	}
	big := e
	big.Sealed = make([]byte, envelope.MaxEnvelope)
	if _, _, err := Open(big, t0, linkA, peer.sign.PublicKey(), me.keys); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over 448 KiB: %v", err)
	}
}

func TestLinkSealRefuses(t *testing.T) {
	a, b := newSide(t), newSide(t)
	control := textHeader()
	control.Kind = KindControl
	dup := sampleAcks(2)
	dup[1].ID = dup[0].ID
	for name, c := range map[string]struct {
		h    Header
		m    Message
		want error
	}{
		// 256 acknowledgements never pass MaxControl, so a control message
		// that would is one with text beside them, refused by its form.
		"control over MaxControl": {control, Message{Text: strings.Repeat("x", MaxControl), Acks: sampleAcks(256)}, ErrBadForm},
		"text over 64 KiB":        {textHeader(), Message{Text: strings.Repeat("x", envelope.MaxText+1)}, ErrTooLarge},
		"257 acks":                {control, Message{Acks: sampleAcks(257)}, ErrTooLarge},
		"duplicate ack":           {control, Message{Acks: dup}, ErrBadMessage},
		"6 files":                 {textHeader(), Message{Files: make([]filecrypt.Ref, 6)}, ErrTooLarge},
		"invalid UTF-8":           {textHeader(), Message{Text: "\xff"}, ErrBadMessage},
		"empty text":              {textHeader(), Message{}, ErrBadForm},
		"bad id":                  {Header{ID: "x", Link: linkA, Kind: KindText, Counter: 1, SentAt: t0}, Message{Text: "hi"}, ErrMalformed},
		"counter 0":               {Header{ID: msgID, Link: linkA, Kind: KindText, SentAt: t0}, Message{Text: "hi"}, ErrMalformed},
		"non-UTC":                 {Header{ID: msgID, Link: linkA, Kind: KindText, Counter: 1, SentAt: t0.In(time.FixedZone("x", 3600))}, Message{Text: "hi"}, ErrMalformed},
	} {
		if _, err := Seal(a.sign, b.enc.Public(), c.h, c.m); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	if _, err := Seal(a.sign, b.enc.Public(), textHeader(), Message{Text: strings.Repeat("x", envelope.MaxText)}); err != nil {
		t.Errorf("text of exactly 64 KiB: %v", err)
	}
	if _, err := Seal(a.sign, make(devicekey.EncPublic, 1216), textHeader(), Message{Text: "hi"}); err == nil {
		t.Error("sealed to an invalid key")
	}
}

// TestLinkControlFitsCap seals the largest control envelope: MaxAcks
// acknowledgements of the longest kind under a header with every variable
// field at its maximum.
func TestLinkControlFitsCap(t *testing.T) {
	a, b := newSide(t), newSide(t)
	acks := sampleAcks(envelope.MaxAcks)
	for i := range acks {
		acks[i].SentAt = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	}
	h := Header{ID: msgID, Link: linkA, Kind: KindControl, Counter: 1<<64 - 1, SentAt: time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)}
	e, err := Seal(a.sign, b.enc.Public(), h, Message{Acks: acks})
	if err != nil {
		t.Fatal(err)
	}
	n := size(e)
	if n > MaxControl {
		t.Fatalf("control envelope is %d bytes, cap %d", n, MaxControl)
	}
	t.Logf("control envelope: %d bytes, cap %d, %d spare", n, MaxControl, MaxControl-n)
}

func TestLinkVerifySender(t *testing.T) {
	a, b := newSide(t), newSide(t)
	e, err := Seal(a.sign, b.enc.Public(), textHeader(), Message{Text: "hi"})
	if err != nil {
		t.Fatal(err)
	}
	if h, err := VerifySender(e, a.sign.PublicKey()); err != nil || h.Link != linkA || h.Counter != 1 {
		t.Fatalf("VerifySender = %+v, %v", h, err)
	}
	if _, err := VerifySender(e, b.sign.PublicKey()); !errors.Is(err, ErrBadSignature) {
		t.Errorf("another key: %v", err)
	}
	if _, err := VerifySender(e, make([]byte, 32)); !errors.Is(err, ErrBadSignature) {
		t.Errorf("a small-order key: %v", err)
	}
	tampered := e
	tampered.Sealed = append(bytes.Clone(e.Sealed), 0)
	if _, err := VerifySender(tampered, a.sign.PublicKey()); !errors.Is(err, ErrBadSignature) {
		t.Errorf("tampered sealed bytes: %v", err)
	}

	// A control envelope over MaxControl is refused before its signature,
	// a text envelope of that size is not.
	h := textHeader()
	h.Kind = KindControl
	h.ToKey = b.enc.Public().KeyID()
	h.V = Version
	header, _ := json.Marshal(h)
	big := Envelope{Header: header, Sealed: make([]byte, MaxControl), Sig: make([]byte, 64)}
	if _, err := VerifySender(big, a.sign.PublicKey()); !errors.Is(err, ErrTooLarge) {
		t.Errorf("control over MaxControl: %v", err)
	}
	h.Kind = KindText
	big.Header, _ = json.Marshal(h)
	if _, err := VerifySender(big, a.sign.PublicKey()); !errors.Is(err, ErrBadSignature) {
		t.Errorf("text of that size: %v", err)
	}
	big.Sealed = make([]byte, envelope.MaxEnvelope)
	if _, err := VerifySender(big, a.sign.PublicKey()); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over 448 KiB: %v", err)
	}

	sum := sha256.Sum256(e.Sig)
	if SigHashOf(e) != envelope.SigHash(sum[:16]) {
		t.Error("SigHashOf is not the first 16 bytes of SHA-256 over sig")
	}
}

func TestLinkHeaderCanonical(t *testing.T) {
	a, b := newSide(t), newSide(t)
	e, err := Seal(a.sign, b.enc.Public(), textHeader(), Message{Text: "hi"})
	if err != nil {
		t.Fatal(err)
	}
	h := textHeader()
	h.V, h.ToKey = Version, b.enc.Public().KeyID()
	want, _ := json.Marshal(h)
	if !bytes.Equal(e.Header, want) {
		t.Fatalf("header %s, want %s", e.Header, want)
	}
	s := string(e.Header)
	for name, bad := range map[string]string{
		"whitespace":    strings.Replace(s, `,"link"`, ` ,"link"`, 1),
		"reordered":     strings.Replace(s, `{"v":1,"id":"`+msgID+`"`, `{"id":"`+msgID+`","v":1`, 1),
		"unknown field": strings.TrimSuffix(s, "}") + `,"x":1}`,
		"missing field": strings.Replace(s, `,"counter":1`, "", 1),
		"uppercase key": strings.Replace(s, `"kind"`, `"Kind"`, 1),
		"escaped":       strings.Replace(s, `"text"`, `"\u0074ext"`, 1),
		"version 2":     strings.Replace(s, `{"v":1,`, `{"v":2,`, 1),
		"fraction":      strings.Replace(s, `12:00:00Z`, `12:00:00.1Z`, 1),
		"offset":        strings.Replace(s, `12:00:00Z`, `13:00:00+01:00`, 1),
		"over 4 KiB":    s + strings.Repeat(" ", envelope.MaxHeader),
	} {
		if bad == s {
			t.Fatalf("%s: no change", name)
		}
		if _, err := PeekHeader(Envelope{Header: []byte(bad)}); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %v, want ErrMalformed", name, err)
		}
	}
}
