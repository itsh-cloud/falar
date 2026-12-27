package project

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/internal/wire"
	"falar.dev/falar/protocol/xlink"
)

const (
	msgID     = "000102030405060708090a0b0c0d0e0f"
	sessionID = "101112131415161718191a1b1c1d1e1f"
)

// machine is one member: its signing key and its encryption key.
type machine struct {
	sign *devicekey.Signer
	enc  *devicekey.EncKey
}

func newMachine(t testing.TB) machine { return machine{newSigner(t), newEnc(t)} }

func (m machine) id() MemberID { return MemberIDOf(m.sign.PublicKey()) }

func (m machine) keys(id devicekey.KeyID) (*devicekey.EncKey, bool) {
	return m.enc, m.enc.Public().KeyID() == id
}

// senders accepts the machines given.
func senders(ms ...machine) func(MemberID) (ed25519.PublicKey, bool) {
	return func(id MemberID) (ed25519.PublicKey, bool) {
		for _, m := range ms {
			if m.id() == id {
				return m.sign.PublicKey(), true
			}
		}
		return nil, false
	}
}

func hexID(i int) string {
	id := make([]byte, 16)
	id[0], id[1] = byte(i), byte(i>>8)
	return hex.EncodeToString(id)
}

func testAcks(n int) []Ack {
	acks := make([]Ack, n)
	for i := range acks {
		acks[i] = Ack{xlink.Ack{ID: hexID(i), SentAt: t0, Kind: envelope.AckDelivered, SigHash: envelope.SigHash{0xff}}, sessionID}
	}
	return acks
}

func testSessions(n int) []SessionInfo {
	list := make([]SessionInfo, n)
	for i := range list {
		list[i] = SessionInfo{ID: hexID(i), Name: "falar", Status: StatusIdle, Since: t0, CanWake: true}
	}
	return list
}

var testView = bytes.Repeat([]byte{9}, 32)

func textMessage() Message {
	return Message{From: Session{sessionID, "falar-2"}, To: Address{How: HowSession, Sessions: []string{hexID(1)}, Name: "coordinator"}, Text: "hello \u2028 <b>", View: testView}
}

func testHeader(to machine, kind string) Header {
	return Header{ID: msgID, Project: projectA, Kind: kind, To: to.id(), Counter: 1, SentAt: t0}
}

func testNotice(t testing.TB) Record {
	t.Helper()
	r, err := SignStatement(newSigner(t), Statement{Project: projectA, Kind: KindRemove, Member: MemberID{1}, Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEnvelopeRoundTrip(t *testing.T) {
	a, b := newMachine(t), newMachine(t)
	_, ref, err := filecrypt.Encrypt(strings.NewReader("hello"), "notes.txt")
	if err != nil {
		t.Fatal(err)
	}
	files := textMessage()
	files.Text, files.Files, files.To = "", []filecrypt.Ref{ref, ref}, Address{How: HowFree, Sessions: []string{sessionID}}
	all := textMessage()
	all.To, all.Others, all.Notices = Address{How: HowAll, Sessions: []string{hexID(1), hexID(2)}}, MaxOthers, []Record{testNotice(t)}
	twoReaders := testAcks(2)
	twoReaders[1].ID = twoReaders[0].ID
	twoReaders[1].Session = hexID(9)
	noSession := testAcks(1)
	noSession[0].Session = ""
	for name, c := range map[string]struct {
		kind string
		m    Message
	}{
		"text":              {KindText, textMessage()},
		"files":             {KindText, files},
		"all with notices":  {KindText, all},
		"acks":              {KindControl, Message{Acks: twoReaders, View: testView}},
		"ack of no session": {KindControl, Message{Acks: noSession, View: testView}},
		"notices":           {KindControl, Message{Notices: []Record{testNotice(t)}, View: testView}},
		"sessions":          {KindSessions, Message{Sessions: testSessions(3), View: testView}},
		"no sessions":       {KindSessions, Message{View: testView}},
	} {
		h := testHeader(b, c.kind)
		e, err := Seal(a.sign, b.enc.Public(), h, c.m)
		if err != nil {
			t.Fatalf("%s: Seal: %v", name, err)
		}
		h.V, h.From, h.ToKey = Version, a.id(), b.enc.Public().KeyID()
		got, m, err := Open(e, t0, projectA, b.id(), senders(a), b.keys)
		if err != nil || got != h {
			t.Fatalf("%s: Open = %+v, %v, want %+v", name, got, err, h)
		}
		if !bytes.Equal(mustJSON(t, m), mustJSON(t, c.m)) {
			t.Errorf("%s: message %s", name, mustJSON(t, m))
		}
		if p, err := PeekHeader(e); err != nil || p != h {
			t.Errorf("%s: PeekHeader = %+v, %v", name, p, err)
		}
		if p, err := VerifySender(e, a.sign.PublicKey()); err != nil || p != h {
			t.Errorf("%s: VerifySender = %+v, %v", name, p, err)
		}
	}
}

// craft builds an envelope from h and plain as given, skipping Seal's checks.
func craft(t testing.TB, from *devicekey.Signer, to devicekey.EncPublic, h Header, plain []byte) Envelope {
	t.Helper()
	header := mustJSON(t, h)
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

// TestOpenOrder gives each check an envelope that passes every check before
// it and fails it and, where it can, every check after it.
func TestOpenOrder(t *testing.T) {
	peer, me, stranger := newMachine(t), newMachine(t), newMachine(t)
	otherProject := projectA
	otherProject[0] ^= 1
	stale, early := t0.Add(-envelope.Freshness-time.Second), t0.Add(envelope.MaxSkew+time.Second)
	acks := mustJSON(t, Message{Acks: testAcks(1), View: testView})
	text := mustJSON(t, textMessage())
	hdr := func(mutate func(*Header)) Header {
		h := Header{V: Version, ID: msgID, Project: projectA, Kind: KindText, From: peer.id(), To: me.id(), ToKey: stranger.enc.Public().KeyID(), Counter: 1, SentAt: stale}
		mutate(&h)
		return h
	}
	mine := func(kind string) Header {
		return hdr(func(h *Header) { h.Kind, h.ToKey, h.SentAt = kind, me.enc.Public().KeyID(), t0 })
	}
	big := craft(t, stranger.sign, stranger.enc.Public(), hdr(func(h *Header) { h.Kind, h.Project = KindSessions, otherProject }), acks)
	big.Sealed = make([]byte, MaxControl)
	huge := big
	huge.Sealed = make([]byte, envelope.MaxEnvelope)
	for _, c := range []struct {
		name string
		e    Envelope
		want error
	}{
		{"over 448 KiB", huge, ErrTooLarge},
		{"unknown kind", craft(t, stranger.sign, stranger.enc.Public(), hdr(func(h *Header) { h.Kind, h.Project = "file", otherProject }), acks), ErrMalformed},
		{"sessions over 64 KiB", big, ErrTooLarge},
		{"another project", craft(t, stranger.sign, stranger.enc.Public(), hdr(func(h *Header) { h.Project, h.To, h.From = otherProject, stranger.id(), MemberID{1} }), acks), ErrWrongProject},
		{"to another member", craft(t, stranger.sign, stranger.enc.Public(), hdr(func(h *Header) { h.To, h.From = stranger.id(), MemberID{1} }), acks), ErrWrongMember},
		{"from a stranger", craft(t, peer.sign, stranger.enc.Public(), hdr(func(h *Header) { h.From = stranger.id() }), acks), ErrUnknownSender},
		{"signed by another", craft(t, stranger.sign, stranger.enc.Public(), hdr(func(*Header) {}), acks), ErrBadSignature},
		{"stale", craft(t, peer.sign, stranger.enc.Public(), hdr(func(*Header) {}), acks), ErrStale},
		{"early", craft(t, peer.sign, stranger.enc.Public(), hdr(func(h *Header) { h.SentAt = early }), acks), ErrFuture},
		{"unknown key", craft(t, peer.sign, stranger.enc.Public(), hdr(func(h *Header) { h.SentAt = t0 }), acks), ErrUnknownKey},
		{"sealed to another key", craft(t, peer.sign, stranger.enc.Public(), mine(KindText), acks), ErrDecrypt},
		{"not a message", craft(t, peer.sign, me.enc.Public(), mine(KindText), []byte(`{"text":"hi","x":1}`)), ErrBadMessage},
		{"text with acks", craft(t, peer.sign, me.enc.Public(), mine(KindText), acks), ErrBadForm},
		{"control with text", craft(t, peer.sign, me.enc.Public(), mine(KindControl), text), ErrBadForm},
	} {
		if _, _, err := Open(c.e, t0, projectA, me.id(), senders(peer), me.keys); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	e := craft(t, peer.sign, me.enc.Public(), mine(KindText), text)
	for _, now := range []time.Time{t0.Add(envelope.Freshness), t0.Add(-envelope.MaxSkew)} {
		if _, _, err := Open(e, now, projectA, me.id(), senders(peer), me.keys); err != nil {
			t.Errorf("at %v: %v", now, err)
		}
	}
}

func TestOpenRefusesWrongMember(t *testing.T) {
	a, b, b2 := newMachine(t), newMachine(t), newMachine(t)
	e, err := Seal(a.sign, b.enc.Public(), testHeader(b, KindText), textMessage())
	if err != nil {
		t.Fatal(err)
	}
	// The other member of the side, even with the key it was sealed to.
	if _, _, err := Open(e, t0, projectA, b2.id(), senders(a), b.keys); !errors.Is(err, ErrWrongMember) {
		t.Errorf("opened by the other member: %v", err)
	}
	// A sender this machine does not accept, or no longer.
	if _, _, err := Open(e, t0, projectA, b.id(), senders(b2), b.keys); !errors.Is(err, ErrUnknownSender) {
		t.Errorf("from someone not accepted: %v", err)
	}
	// A lookup that answers with another member's key.
	wrong := func(MemberID) (ed25519.PublicKey, bool) { return b2.sign.PublicKey(), true }
	if _, _, err := Open(e, t0, projectA, b.id(), wrong, b.keys); !errors.Is(err, ErrUnknownSender) {
		t.Errorf("a key of another member: %v", err)
	}
	// One member cannot write in the name of another.
	h := testHeader(b, KindText)
	h.V, h.From, h.ToKey = Version, a.id(), b.enc.Public().KeyID()
	forged := craft(t, b2.sign, b.enc.Public(), h, mustJSON(t, textMessage()))
	if _, _, err := Open(forged, t0, projectA, b.id(), senders(a, b2), b.keys); !errors.Is(err, ErrBadSignature) {
		t.Errorf("signed by another member: %v", err)
	}
	if _, err := VerifySender(forged, b2.sign.PublicKey()); !errors.Is(err, ErrWrongMember) {
		t.Errorf("VerifySender with another sender named: %v", err)
	}
	if _, err := VerifySender(e, b2.sign.PublicKey()); !errors.Is(err, ErrWrongMember) {
		t.Errorf("VerifySender under another key: %v", err)
	}
	if _, err := VerifySender(forged, a.sign.PublicKey()); !errors.Is(err, ErrBadSignature) {
		t.Errorf("VerifySender of a forgery: %v", err)
	}
	h = testHeader(b, KindText)
	h.To = MemberID{}
	if _, err := Seal(a.sign, b.enc.Public(), h, textMessage()); !errors.Is(err, ErrMalformed) {
		t.Errorf("sealed to nobody: %v", err)
	}
	if _, err := Seal(a.sign, a.enc.Public(), testHeader(a, KindText), textMessage()); !errors.Is(err, ErrMalformed) {
		t.Errorf("sealed to itself: %v", err)
	}
}

func TestSessionsOnlyInSessionsKind(t *testing.T) {
	a, b := newMachine(t), newMachine(t)
	list := Message{Sessions: testSessions(1), View: testView}
	withList := func(m Message) Message { m.Sessions = testSessions(1); return m }
	with := func(mutate func(*Message)) Message { m := list; mutate(&m); return m }
	for _, c := range []struct {
		name, kind string
		m          Message
	}{
		{"list in text", KindText, withList(textMessage())},
		{"list alone in text", KindText, list},
		{"list in control", KindControl, withList(Message{Acks: testAcks(1), View: testView})},
		{"list alone in control", KindControl, list},
		{"text in sessions", KindSessions, withList(textMessage())},
		{"acks in sessions", KindSessions, with(func(m *Message) { m.Acks = testAcks(1) })},
		{"notices in sessions", KindSessions, with(func(m *Message) { m.Notices = []Record{testNotice(t)} })},
		{"sender in sessions", KindSessions, with(func(m *Message) { m.From = textMessage().From })},
		{"address in sessions", KindSessions, with(func(m *Message) { m.To = textMessage().To })},
		{"empty control", KindControl, Message{View: testView}},
		{"address in control", KindControl, Message{Acks: testAcks(1), To: textMessage().To, View: testView}},
		{"text without sender", KindText, Message{Text: "hi", To: textMessage().To, View: testView}},
		{"text without address", KindText, Message{Text: "hi", From: textMessage().From, View: testView}},
		{"empty text", KindText, Message{From: textMessage().From, To: textMessage().To, View: testView}},
	} {
		if _, err := Seal(a.sign, b.enc.Public(), testHeader(b, c.kind), c.m); !errors.Is(err, ErrBadForm) {
			t.Errorf("%s: Seal gave %v, want ErrBadForm", c.name, err)
		}
		h := testHeader(b, c.kind)
		h.V, h.From, h.ToKey = Version, a.id(), b.enc.Public().KeyID()
		if _, _, err := Open(craft(t, a.sign, b.enc.Public(), h, mustJSON(t, c.m)), t0, projectA, b.id(), senders(a), b.keys); !errors.Is(err, ErrBadForm) {
			t.Errorf("%s: Open gave %v, want ErrBadForm", c.name, err)
		}
	}
}

func TestMessageBounds(t *testing.T) {
	text := func(mutate func(*Message)) Message { m := textMessage(); mutate(&m); return m }
	ack := func(mutate func(*Ack), others ...int) Message {
		m := Message{Acks: testAcks(2), View: testView}
		for _, n := range others {
			m.Others = n
		}
		mutate(&m.Acks[1])
		return m
	}
	session := func(mutate func(*SessionInfo)) Message {
		m := Message{Sessions: testSessions(2), View: testView}
		mutate(&m.Sessions[1])
		return m
	}
	ids := make([]string, MaxSessions+1)
	for i := range ids {
		ids[i] = hexID(i)
	}
	toAll := func(others int) Message {
		return text(func(m *Message) { m.To, m.Others = Address{How: HowAll, Sessions: ids[:1]}, others })
	}
	if err := toAll(0).validate(); err != nil {
		t.Errorf("nobody else: %v", err)
	}
	notices := func(r Record, n int) Message {
		return text(func(m *Message) { m.Notices = slices.Repeat([]Record{r}, n) })
	}
	good := testNotice(t)
	for name, c := range map[string]struct {
		m    Message
		want error
	}{
		"text over 64 KiB":      {text(func(m *Message) { m.Text = strings.Repeat("x", envelope.MaxText+1) }), ErrTooLarge},
		"6 files":               {text(func(m *Message) { m.Files = make([]filecrypt.Ref, 6) }), ErrTooLarge},
		"a bad file":            {text(func(m *Message) { m.Files = make([]filecrypt.Ref, 1) }), ErrBadMessage},
		"257 acks":              {Message{Acks: testAcks(257), View: testView}, ErrTooLarge},
		"65 sessions":           {Message{Sessions: testSessions(65), View: testView}, ErrTooLarge},
		"65 addressed":          {text(func(m *Message) { m.To = Address{How: HowAll, Sessions: ids} }), ErrTooLarge},
		"33 notices":            {notices(good, 33), ErrTooLarge},
		"invalid UTF-8":         {text(func(m *Message) { m.Text = "\xff" }), ErrBadMessage},
		"no view":               {text(func(m *Message) { m.View = nil }), ErrBadMessage},
		"short view":            {text(func(m *Message) { m.View = m.View[:31] }), ErrBadMessage},
		"from without ID":       {text(func(m *Message) { m.From.ID = "" }), ErrBadMessage},
		"from without name":     {text(func(m *Message) { m.From.Name = "" }), ErrBadMessage},
		"from name":             {text(func(m *Message) { m.From.Name = "a\nb" }), ErrBadMessage},
		"unknown how":           {text(func(m *Message) { m.To.How = "any" }), ErrBadMessage},
		"no how":                {text(func(m *Message) { m.To.How = "" }), ErrBadMessage},
		"session: none":         {text(func(m *Message) { m.To.Sessions = nil }), ErrBadMessage},
		"session: two":          {text(func(m *Message) { m.To.Sessions = ids[:2] }), ErrBadMessage},
		"session: no name":      {text(func(m *Message) { m.To.Name = "" }), ErrBadMessage},
		"session: bad ID":       {text(func(m *Message) { m.To.Sessions = []string{"x"} }), ErrBadMessage},
		"free: two":             {text(func(m *Message) { m.To = Address{How: HowFree, Sessions: ids[:2]} }), ErrBadMessage},
		"free: name":            {text(func(m *Message) { m.To.How = HowFree }), ErrBadMessage},
		"all: none":             {text(func(m *Message) { m.To = Address{How: HowAll} }), ErrBadMessage},
		"all: one twice":        {text(func(m *Message) { m.To = Address{How: HowAll, Sessions: []string{ids[0], ids[0]}} }), ErrBadMessage},
		"all: name":             {text(func(m *Message) { m.To.How = HowAll }), ErrBadMessage},
		"others over the limit": {toAll(MaxOthers + 1), ErrBadMessage},
		"negative others":       {toAll(-1), ErrBadMessage},
		"session: others":       {text(func(m *Message) { m.Others = 1 }), ErrBadMessage},
		"free: others":          {text(func(m *Message) { m.To, m.Others = Address{How: HowFree, Sessions: ids[:1]}, 1 }), ErrBadMessage},
		"control: others":       {ack(func(*Ack) {}, 1), ErrBadMessage},
		"ack: ID":               {ack(func(a *Ack) { a.ID = "x" }), ErrBadMessage},
		"ack: time":             {ack(func(a *Ack) { a.SentAt = time.Time{} }), ErrBadMessage},
		"ack: kind":             {ack(func(a *Ack) { a.Kind = "seen" }), ErrBadMessage},
		"ack: session":          {ack(func(a *Ack) { a.Session = "x" }), ErrBadMessage},
		"ack: read by nobody":   {ack(func(a *Ack) { a.Kind, a.Session = envelope.AckRead, "" }), ErrBadMessage},
		"ack: twice":            {ack(func(a *Ack) { a.ID = hexID(0) }), ErrBadMessage},
		"session list: ID":      {session(func(s *SessionInfo) { s.ID = strings.ToUpper("ab" + s.ID[2:]) }), ErrBadMessage},
		"session list: name":    {session(func(s *SessionInfo) { s.Name = "" }), ErrBadMessage},
		"session list: status":  {session(func(s *SessionInfo) { s.Status = "busy" }), ErrBadMessage},
		"session list: since":   {session(func(s *SessionInfo) { s.Since = t0.Add(1) }), ErrBadMessage},
		"session list: twice":   {session(func(s *SessionInfo) { s.ID = hexID(0) }), ErrBadMessage},
		"a malformed notice":    {notices(Record{Body: []byte("{}"), Sig: good.Sig}, 1), ErrBadMessage},
		"a notice without sig":  {notices(Record{Body: good.Body}, 1), ErrBadMessage},
		"a notice over its cap": {notices(Record{Body: make([]byte, MaxStatement+1), Sig: good.Sig}, 1), ErrBadMessage},
	} {
		if err := c.m.validate(); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
		// A list that JSON writes differently, as invalid UTF-8, is Seal's to catch.
		if _, err := decodeMessage(mustJSON(t, c.m)); err == nil && name != "invalid UTF-8" {
			t.Errorf("%s: decoded", name)
		}
	}
}

// TestLargestControlFits seals the largest acknowledgements and the largest
// session list under a header with every variable field at its maximum.
func TestLargestControlFits(t *testing.T) {
	a, b := newMachine(t), newMachine(t)
	acks := testAcks(envelope.MaxAcks)
	for i := range acks {
		acks[i].SentAt = lastTime
	}
	list := testSessions(MaxSessions)
	for i := range list {
		list[i].Name, list[i].Status, list[i].Since, list[i].CanWake = strings.Repeat("n", 64), StatusOffline, lastTime, false
	}
	s := newSigner(t)
	keep := make([]StatementID, MaxAdded)
	for i := range keep {
		keep[i][0] = byte(i)
	}
	remove, err := SignStatement(s, Statement{Project: projectA, Kind: KindRemove, Member: MemberID{1}, Keep: keep, Time: lastTime})
	if err != nil {
		t.Fatal(err)
	}
	add, err := SignStatement(s, Statement{Project: projectA, Kind: KindAdd, Sign: s.PublicKey(), Time: lastTime})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		kind string
		m    Message
	}{
		"acknowledgements": {KindControl, Message{Acks: acks, View: testView}},
		"sessions":         {KindSessions, Message{Sessions: list, View: testView}},
		// The largest remove always goes out with 31 adds beside it.
		"notices": {KindControl, Message{Notices: append(slices.Repeat([]Record{add}, MaxNotices-1), remove), View: testView}},
	} {
		h := testHeader(b, c.kind)
		h.Counter, h.SentAt = 1<<64-1, lastTime
		e, err := Seal(a.sign, b.enc.Public(), h, c.m)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if n := size(e); n > MaxControl {
			t.Errorf("%s: %d bytes, cap %d", name, n, MaxControl)
		} else {
			t.Logf("%s: %d bytes, cap %d, %d spare", name, n, MaxControl, MaxControl-n)
		}
	}
	// Seal refuses what would not fit.
	over := Message{Notices: slices.Repeat([]Record{remove}, MaxNotices), View: testView}
	if _, err := Seal(a.sign, b.enc.Public(), testHeader(b, KindControl), over); !errors.Is(err, ErrTooLarge) {
		t.Errorf("%d of the largest removes: %v", MaxNotices, err)
	}
}

// TestNoticesProveTheirSigner sends a remove signed by a machine the
// receiver has not heard of: with the adds beside it, it counts as soon as
// the message is read, and without them it does not.
func TestNoticesProveTheirSigner(t *testing.T) {
	side := newTeam(t, SideInviter, 4)
	peer := newMachine(t)
	side.add(0, 1)
	known := slices.Clone(side.recs) // all the receiver has
	side.add(0, 2)
	side.add(2, 3)
	remove := side.remove(3, 1)
	path, ok := PathTo(side.root(), projectA, side.side, side.recs, side.id(3))
	if !ok {
		t.Fatal("no path to 3")
	}

	read := func(notices []Record) Set {
		m := textMessage()
		m.Notices = notices
		sender := machine{side.s[0], nil}
		e, err := Seal(sender.sign, peer.enc.Public(), testHeader(peer, KindText), m)
		if err != nil {
			t.Fatal(err)
		}
		_, got, err := Open(e, t0, projectA, peer.id(), senders(sender), peer.keys)
		if err != nil {
			t.Fatal(err)
		}
		return side.members(append(slices.Clone(known), got.Notices...))
	}
	if s := read(append([]Record{remove}, path...)); !s.Removed[side.id(1)] || s.Live[side.id(1)] != nil || s.Live[side.id(3)] == nil {
		t.Errorf("with the adds: %+v", s)
	}
	if s := read([]Record{remove}); s.Removed[side.id(1)] || s.Live[side.id(1)] == nil {
		t.Errorf("without the adds: %+v", s)
	}
}

func TestHeaderCanonical(t *testing.T) {
	a, b := newMachine(t), newMachine(t)
	e, err := Seal(a.sign, b.enc.Public(), testHeader(b, KindText), textMessage())
	if err != nil {
		t.Fatal(err)
	}
	s := string(e.Header)
	key, _ := json.Marshal(b.enc.Public().KeyID())
	if want := `{"v":1,"id":"` + msgID + `","project":"` + projectA.String() + `","kind":"text","from":"` + a.id().String() + `","to":"` + b.id().String() +
		`","to_key":` + string(key) + `,"counter":1,"sent_at":"2026-12-26T12:00:00Z"}`; s != want {
		t.Fatalf("header %s, want %s", s, want)
	}
	zero := strings.Repeat("0", 32)
	for name, bad := range map[string]string{
		"whitespace":     strings.Replace(s, `,"project"`, ` ,"project"`, 1),
		"unknown field":  strings.TrimSuffix(s, "}") + `,"x":1}`,
		"no from":        strings.Replace(s, `"from":"`+a.id().String()+`",`, "", 1),
		"zero from":      strings.Replace(s, a.id().String(), zero, 1),
		"zero to":        strings.Replace(s, b.id().String(), zero, 1),
		"to the sender":  strings.Replace(s, b.id().String(), a.id().String(), 1),
		"uppercase to":   strings.Replace(s, `"to":"`+b.id().String(), `"to":"`+strings.ToUpper(b.id().String()[:31])+"A", 1),
		"uppercase id":   strings.Replace(s, msgID, strings.ToUpper(msgID), 1),
		"counter 0":      strings.Replace(s, `"counter":1`, `"counter":0`, 1),
		"version 2":      strings.Replace(s, `{"v":1,`, `{"v":2,`, 1),
		"a link's field": strings.Replace(s, `"project"`, `"link"`, 1),
		"fraction":       strings.Replace(s, `12:00:00Z`, `12:00:00.1Z`, 1),
		"over 4 KiB":     s + strings.Repeat(" ", envelope.MaxHeader),
	} {
		if bad == s {
			t.Fatalf("%s: no change", name)
		}
		if _, err := PeekHeader(Envelope{Header: []byte(bad)}); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %v, want ErrMalformed", name, err)
		}
	}
}
