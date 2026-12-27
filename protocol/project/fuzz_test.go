package project

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
)

// fuzzBody checks that a body that decodes is within its cap, in its one
// form, and accepted for signing.
func fuzzBody[T body](f *testing.F, valid T) {
	f.Add(mustJSON(f, valid))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := decode[T](b)
		if err != nil {
			return
		}
		if len(b) > MaxStatement {
			t.Errorf("%d bytes decoded", len(b))
		}
		if re, err := encode(v); err != nil || !bytes.Equal(re, b) {
			t.Errorf("%s encodes as %s, %v", b, re, err)
		}
	})
}

func FuzzOffer(f *testing.F) {
	fuzzBody(f, Offer{V: 1, Project: projectA, Sign: newSigner(f).PublicKey(), CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)})
}

func FuzzRedeem(f *testing.F) {
	fuzzBody(f, Redeem{V: 1, Project: projectA, Sign: newSigner(f).PublicKey(), CreatedAt: t0})
}

func FuzzAccept(f *testing.F) {
	fuzzBody(f, Accept{V: 1, Project: projectA, Redeemer: newSigner(f).PublicKey(), Time: t0})
}

func FuzzJoin(f *testing.F) {
	fuzzBody(f, Join{V: 1, Project: projectA, Sign: newSigner(f).PublicKey(), Time: t0})
}

func FuzzStatement(f *testing.F) {
	key := newSigner(f).PublicKey()
	f.Add(mustJSON(f, Statement{V: 1, Project: projectA, Kind: KindAdd, Sign: key, Member: MemberIDOf(key), Time: t0}))
	fuzzBody(f, Statement{V: 1, Project: projectA, Kind: KindRemove, Keep: []StatementID{{1}, {2}}, Time: t0})
}

func FuzzAnnounce(f *testing.F) {
	fuzzBody(f, Announce{V: 1, Project: projectA, Seq: 1, KeySince: t0, Time: t0})
}

func FuzzEnd(f *testing.F) {
	fuzzBody(f, End{V: 1, Project: projectA, Reason: ReasonRevoked, Time: t0})
}

func FuzzCard(f *testing.F) { fuzzBody(f, testCard(f)) }

func FuzzHeader(f *testing.F) {
	f.Add(mustJSON(f, Header{V: 1, ID: msgID, Project: projectA, Kind: KindText, From: MemberID{1}, To: MemberID{2}, Counter: 1, SentAt: t0}))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := PeekHeader(Envelope{Header: b})
		if err != nil {
			return
		}
		if re := mustJSON(t, h); len(b) > envelope.MaxHeader || !bytes.Equal(re, b) {
			t.Errorf("%s encodes as %s", b, re)
		}
	})
}

func FuzzMessage(f *testing.F) {
	m := textMessage()
	m.Notices = []Record{testNotice(f)}
	f.Add(mustJSON(f, m))
	f.Add(mustJSON(f, Message{Acks: testAcks(2), View: testView}))
	f.Add(mustJSON(f, Message{Sessions: testSessions(2), View: testView}))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := decodeMessage(b)
		if err != nil {
			return
		}
		again, err := decodeMessage(mustJSON(t, m))
		if err != nil || !bytes.Equal(mustJSON(t, again), mustJSON(t, m)) {
			t.Errorf("%s does not come back the same: %v", b, err)
		}
		forms := 0
		for _, kind := range []string{KindText, KindControl, KindSessions} {
			if checkForm(Header{Kind: kind}, m) == nil {
				forms++
			}
		}
		if forms > 1 {
			t.Errorf("%s has %d forms", b, forms)
		}
	})
}

func FuzzOpenRedeem(f *testing.F) {
	secret := Secret(fill(1))
	sealed, err := SealRedeem(secret, newSigner(f), Redeem{Project: projectA, CreatedAt: t0})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sealed, false)
	f.Add([]byte(`{"body":"e30=","sig":""}`), true)
	f.Fuzz(func(t *testing.T, b []byte, inner bool) {
		if inner { // b is what someone who holds the secret sealed
			var rec Record
			if json.Unmarshal(b, &rec) != nil {
				return
			}
			var err error
			if b, err = sealRecord(secret, projectA, rec); err != nil {
				return
			}
		}
		if r, err := OpenRedeem(secret, projectA, b); err == nil && (r.Project != projectA || r.check() != "") {
			t.Errorf("opened %+v", r)
		}
	})
}

func FuzzOpenCard(f *testing.F) {
	device, enc := newSigner(f), newEnc(f)
	b, err := SealCard(device, enc.Public(), testCard(f))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b[:len(b)-64])
	f.Add([]byte{cardVersion})
	keys := func(id devicekey.KeyID) (*devicekey.EncKey, bool) { return enc, true }
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, err := OpenCard(b, device.PublicKey(), keys); err == nil {
			t.Error("opened without a signature")
		}
		if c, err := OpenCard(append(bytes.Clone(b), device.Sign(cardSigDomain, b)...), device.PublicKey(), keys); err == nil && c.check() != "" {
			t.Errorf("opened %+v", c)
		}
	})
}

func FuzzParseInvite(f *testing.F) {
	inv := Invite{Project: projectA, Sign: newSigner(f).PublicKey(), Secret: fill(3)}
	f.Add(inv.String())
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		i, err := ParseInvite(s)
		if err != nil {
			return
		}
		if again, err := ParseInvite(i.String()); err != nil || again.String() != i.String() {
			t.Errorf("%q does not come back the same: %v", s, err)
		}
	})
}

// FuzzMembers mixes a record from outside into a side: unless one of its
// members signed it, it changes nothing.
func FuzzMembers(f *testing.F) {
	g := newTeam(f, SideInviter, 3)
	g.add(0, 1)
	g.add(1, 2)
	base := bytes.Clone(View(Valid(g.root(), projectA, g.side, g.recs), nil))
	for _, r := range g.recs {
		f.Add(r.Body, r.Sig)
	}
	f.Add(mustJSON(f, Statement{V: 1, Project: projectA, Kind: KindRemove, By: g.id(0), Member: g.id(1), Time: t0}), make([]byte, 64))
	f.Fuzz(func(t *testing.T, body, sig []byte) {
		recs := append([]Record{{Body: body, Sig: sig}}, g.recs...)
		if s := g.members(recs); len(s.Live) != 3 || len(s.Removed)+len(s.Blocks) != 0 {
			t.Errorf("%s changed the side: %+v", body, s)
		}
		if !bytes.Equal(View(Valid(g.root(), projectA, g.side, recs), nil), base) {
			t.Errorf("%s changed the view", body)
		}
	})
}
