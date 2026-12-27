package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/project"
)

const (
	projectMessageID = "303132333435363738393a3b3c3d3e3f"
	projectAllID     = "404142434445464748494a4b4c4d4e4f"
)

var (
	vectorProject = project.ID(bytes.Repeat([]byte{0x81}, 16))
	projectSecret = project.Secret(fill(0x82))
	// The first machine of side 0, the one it adds, and side 1's first.
	projectSeeds = []devicekey.Seed{fill(0x71), fill(0x72), fill(0x73)}
	projectSides = []project.Side{project.SideInviter, project.SideInviter, project.SideRedeemer}
)

func vectorCard() project.Card {
	return project.Card{V: project.Version, Project: vectorProject, Side: project.SideInviter, Label: "example",
		Roots: [2][]byte{devicekey.NewSigner(projectSeeds[0]).PublicKey(), devicekey.NewSigner(projectSeeds[2]).PublicKey()}, Folder: "falar", Time: vectorTime}
}

func projectDeterministic(t *testing.T, f *fixture) projectVector {
	t.Helper()
	x := projectVector{Project: vectorProject, Secret: projectSecret[:]}
	var s []*devicekey.Signer
	var enc []devicekey.EncHash
	for i, seed := range projectSeeds {
		s = append(s, devicekey.NewSigner(seed))
		x.Members = append(x.Members, projectMemberVector{Side: projectSides[i], Seed: seed, SignKeySeed: signKeySeed(t, seed), Sign: s[i].PublicKey(), ID: project.MemberIDOf(s[i].PublicKey())})
		k := mustEnc(t, 0x74+byte(i))
		key, err := k.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		pub := k.Public()
		enc = append(enc, pub.Hash())
		x.EncKeys = append(x.EncKeys, encVector{Role: []string{"first", "added", "redeemer"}[i], Key: key, Public: pub, Hash: pub.Hash(), KeyID: pub.KeyID()})
	}
	x.Invite = project.Invite{Project: vectorProject, Sign: s[0].PublicKey(), Secret: projectSecret}.String()
	x.Fingerprint = project.Fingerprint(vectorProject, s[0].PublicKey(), s[2].PublicKey(), projectSecret)

	record := func(name string, r project.Record, err error) project.Record {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		x.Records = append(x.Records, projectRecordVector{Name: name, Body: string(r.Body), Record: r})
		return r
	}
	r, err := project.SignOffer(s[0], project.Offer{Project: vectorProject, EncHash: enc[0], CreatedAt: vectorTime, ExpiresAt: vectorTime.Add(project.MaxInviteLife)})
	record("offer", r, err)
	r, err = project.SignAccept(s[0], project.Accept{Project: vectorProject, Redeemer: s[2].PublicKey(), Files: true, Time: vectorTime})
	record("accept", r, err)
	r, err = project.SignJoin(s[1], project.Join{Project: vectorProject, EncHash: enc[1], Time: vectorTime})
	join := record("join", r, err)
	if x.DeviceSig, err = project.SignJoinDevice(f.b, join); err != nil {
		t.Fatal(err)
	}
	r, err = project.SignStatement(s[0], project.Statement{Project: vectorProject, Kind: project.KindAdd, Sign: s[1].PublicKey(), Time: vectorTime})
	add := record("add", r, err)
	r, err = project.SignStatement(s[1], project.Statement{Project: vectorProject, Kind: project.KindRemove, Member: x.Members[0].ID,
		Keep: []project.StatementID{project.StatementIDOf(add)}, Time: vectorTime})
	remove := record("remove", r, err)
	r, err = project.SignStatement(s[2], project.Statement{Project: vectorProject, Side: project.SideRedeemer, Kind: project.KindBlock, Member: x.Members[0].ID, Time: vectorTime})
	block := record("block", r, err)
	r, err = project.SignAnnounce(s[1], project.Announce{Project: vectorProject, Seq: 1, EncHash: enc[1], KeySince: vectorTime, Time: vectorTime})
	record("announce", r, err)
	r, err = project.SignEnd(s[2], project.End{Project: vectorProject, Side: project.SideRedeemer, Reason: project.ReasonRevoked, Time: vectorTime})
	record("end", r, err)

	x.IDs = []project.StatementID{project.StatementIDOf(add), project.StatementIDOf(remove), project.StatementIDOf(block)}
	x.View = hex.EncodeToString(project.View([]project.Record{add, remove}, []project.Record{block}))
	return x
}

// sealProject adds device A's card for device B and the redeemer's message
// to the added machine.
func sealProject(t *testing.T, f *fixture, x *projectVector) {
	t.Helper()
	plain, err := json.Marshal(vectorCard())
	if err != nil {
		t.Fatal(err)
	}
	key, err := f.encB.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	card, err := project.SealCard(f.a, f.encB.Public(), vectorCard())
	if err != nil {
		t.Fatal(err)
	}
	x.Card = projectCardVector{Plaintext: string(plain), OpenKey: key, Card: card}

	view, err := hex.DecodeString(x.View)
	if err != nil {
		t.Fatal(err)
	}
	m := project.Message{From: project.Session{ID: strings.Repeat("91", 16), Name: "falar"}, Text: messageText, View: view,
		To: project.Address{How: project.HowSession, Sessions: []string{strings.Repeat("92", 16)}, Name: "coordinator"}, Notices: []project.Record{x.Records[5].Record}}
	seal := func(id string, counter uint64, m project.Message) projectEnvelopeVector {
		h := project.Header{ID: id, Project: x.Project, Kind: project.KindText, To: x.Members[1].ID, Counter: counter, SentAt: vectorTime}
		e, err := project.Seal(devicekey.NewSigner(projectSeeds[2]), x.EncKeys[1].Public, h, m)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return projectEnvelopeVector{HeaderText: string(e.Header), Plaintext: string(plain), OpenKey: x.EncKeys[1].Key, Envelope: e}
	}
	x.Envelope = seal(projectMessageID, 1, m)
	m.To, m.Others, m.Text, m.Notices = project.Address{How: project.HowAll, Sessions: []string{strings.Repeat("92", 16), strings.Repeat("93", 16)}}, 3, "to all", nil
	x.EnvelopeAll = seal(projectAllID, 2, m)
}

// checkProject rebuilds every construction from section 17.
func checkProject(t *testing.T, f *fixture, v *vectors) {
	t.Helper()
	x := v.Project
	first, added, redeemer := x.Members[0], x.Members[1], x.Members[2]
	for _, m := range x.Members {
		if pub := ed25519.NewKeyFromSeed(m.SignKeySeed).Public().(ed25519.PublicKey); !bytes.Equal(pub, m.Sign) {
			t.Errorf("member %v: sign_key_seed does not give sign", m.ID)
		}
		if sum := sha256.Sum256(withDomain("falar-project-member-v1", m.Sign)); !bytes.Equal(sum[:16], m.ID[:]) {
			t.Errorf("member %v: ID layout", m.ID)
		}
	}
	crockford := base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)
	syms := strings.ReplaceAll(x.Invite, "-", "")
	if len(syms) != 136 || syms[:130] != crockford.EncodeToString(slices.Concat([]byte{0x02}, x.Project[:], first.Sign, x.Secret)) {
		t.Errorf("invite data layout: %s", x.Invite)
	}
	if inv, err := project.ParseInvite(x.Invite); err != nil || inv.Project != x.Project || !bytes.Equal(inv.Sign, first.Sign) || !bytes.Equal(inv.Secret[:], x.Secret) {
		t.Errorf("ParseInvite: %+v, %v", inv, err)
	}
	sum := sha256.Sum256(withDomain("falar-project-fingerprint-v1", x.Project[:], first.Sign, redeemer.Sign, x.Secret))
	if fp := crockford.EncodeToString(sum[:13])[:20]; strings.ReplaceAll(x.Fingerprint, "-", "") != fp {
		t.Errorf("fingerprint layout: %s, want %s", x.Fingerprint, fp)
	}

	b64 := base64.StdEncoding.EncodeToString
	const at = `"2026-01-01T00:00:00Z"`
	head := `{"v":1,"project":"` + x.Project.String() + `",`
	encHash := func(i int) string { return hex.EncodeToString(x.EncKeys[i].Hash[:]) }
	for i, w := range []struct {
		name, domain string
		sign         []byte
		body         string
	}{
		{"offer", "falar-project-offer-v1", first.Sign, `"sign":"` + b64(first.Sign) + `","enc_hash":"` + encHash(0) + `","created_at":` + at + `,"expires_at":"2026-01-08T00:00:00Z"}`},
		{"accept", "falar-project-accept-v1", first.Sign, `"redeemer":"` + b64(redeemer.Sign) + `","files":true,"time":` + at + `}`},
		{"join", "falar-project-join-v1", added.Sign, `"side":0,"sign":"` + b64(added.Sign) + `","enc_hash":"` + encHash(1) + `","files":false,"time":` + at + `}`},
		{"add", "falar-project-statement-v1", first.Sign, `"side":0,"kind":"add","by":"` + first.ID.String() + `","sign":"` + b64(added.Sign) + `","member":"` + added.ID.String() + `","time":` + at + `}`},
		{"remove", "falar-project-statement-v1", added.Sign, `"side":0,"kind":"remove","by":"` + added.ID.String() + `","member":"` + first.ID.String() + `","keep":["` + hex.EncodeToString(x.IDs[0][:]) + `"],"time":` + at + `}`},
		{"block", "falar-project-statement-v1", redeemer.Sign, `"side":1,"kind":"block","by":"` + redeemer.ID.String() + `","member":"` + first.ID.String() + `","time":` + at + `}`},
		{"announce", "falar-project-announce-v1", added.Sign, `"side":0,"by":"` + added.ID.String() + `","seq":1,"enc_hash":"` + encHash(1) + `","key_since":` + at + `,"files":false,"time":` + at + `}`},
		{"end", "falar-project-end-v1", redeemer.Sign, `"side":1,"by":"` + redeemer.ID.String() + `","reason":"revoked","time":` + at + `}`},
	} {
		r := x.Records[i]
		if r.Name != w.name || r.Body != head+w.body || string(r.Record.Body) != r.Body {
			t.Errorf("%s body:\n got %s\nwant %s", w.name, r.Record.Body, head+w.body)
		}
		if !ed25519.Verify(w.sign, withDomain(w.domain, r.Record.Body), r.Record.Sig) {
			t.Errorf("%s signature layout", w.name)
		}
	}
	join := x.Records[2].Record
	if !ed25519.Verify(f.b.PublicKey(), withDomain("falar-project-join-device-v1", join.Body), x.DeviceSig) {
		t.Error("device_sig layout")
	}
	if _, err := project.VerifyJoinDevice(join, f.b.PublicKey(), x.DeviceSig); err != nil {
		t.Errorf("VerifyJoinDevice: %v", err)
	}

	for i, id := range x.IDs {
		r := x.Records[3+i].Record
		if sha256.Sum256(withDomain("falar-project-statement-id-v1", lp(r.Body, r.Sig))) != id {
			t.Errorf("statement ID %d layout", i)
		}
	}
	ids := slices.SortedFunc(slices.Values(x.IDs), func(a, b project.StatementID) int { return bytes.Compare(a[:], b[:]) })
	if sum := sha256.Sum256(withDomain("falar-project-view-v1", ids[0][:], ids[1][:], ids[2][:])); hex.EncodeToString(sum[:]) != x.View {
		t.Error("view layout")
	}
	// The added machine removed the first one and stays.
	set := project.Members(first.Sign, x.Project, project.SideInviter, []project.Record{x.Records[4].Record, x.Records[3].Record})
	if len(set.Live) != 1 || !bytes.Equal(set.Live[added.ID], added.Sign) || !set.Removed[first.ID] {
		t.Errorf("Members: %+v", set)
	}

	open := func(seed []byte) (*devicekey.EncKey, func(devicekey.KeyID) (*devicekey.EncKey, bool)) {
		key, err := devicekey.ParseEncKey(seed)
		if err != nil {
			t.Fatal(err)
		}
		return key, func(id devicekey.KeyID) (*devicekey.EncKey, bool) { return key, key.Public().KeyID() == id }
	}
	key, keys := open(x.Card.OpenKey)
	b, id := x.Card.Card, key.Public().KeyID()
	if b[0] != 0x01 || !bytes.Equal(b[1:9], id[:]) || !ed25519.Verify(f.a.PublicKey(), withDomain("falar-project-card-sig-v1", b[:len(b)-64]), b[len(b)-64:]) {
		t.Error("card layout")
	}
	plain, err := hpke.Open(key.HPKE(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), withDomain("falar-project-card-v1", b[:9]), b[9:len(b)-64])
	if err != nil || string(plain) != x.Card.Plaintext {
		t.Errorf("card HPKE layout: %v", err)
	}
	if c, err := project.OpenCard(b, f.a.PublicKey(), keys); err != nil || c.Label != "example" || c.Folder != "falar" {
		t.Errorf("OpenCard: %+v, %v", c, err)
	}

	sender := func(id project.MemberID) (ed25519.PublicKey, bool) { return redeemer.Sign, id == redeemer.ID }
	view, err := hex.DecodeString(x.View)
	if err != nil {
		t.Fatal(err)
	}
	from := `{"from":{"id":"` + strings.Repeat("91", 16) + `","name":"falar"},"to":{"how":`
	for i, ev := range []projectEnvelopeVector{x.Envelope, x.EnvelopeAll} {
		e := ev.Envelope
		wantHeader := `{"v":1,"id":"` + []string{projectMessageID, projectAllID}[i] + `","project":"` + x.Project.String() + `","kind":"text","from":"` + redeemer.ID.String() +
			`","to":"` + added.ID.String() + `","to_key":"` + hex.EncodeToString(x.EncKeys[1].KeyID[:]) + `","counter":` + []string{"1", "2"}[i] + `,"sent_at":` + at + `}`
		if string(e.Header) != ev.HeaderText || ev.HeaderText != wantHeader {
			t.Errorf("project header:\n got %s\nwant %s", e.Header, wantHeader)
		}
		if !ed25519.Verify(redeemer.Sign, withDomain("falar-project-envelope-sig-v1", u32(len(e.Header)), e.Header, e.Sealed), e.Sig) {
			t.Error("project envelope signature layout")
		}
		key, keys = open(ev.OpenKey)
		if plain, err = hpke.Open(key.HPKE(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), withDomain("falar-project-envelope-v1", e.Header), e.Sealed); err != nil || string(plain) != ev.Plaintext {
			t.Errorf("project envelope HPKE layout: %v", err)
		}
		_, m, err := project.Open(e, v.Time, x.Project, added.ID, sender, keys)
		if err != nil {
			t.Errorf("Open: %v", err)
		}
		if i == 0 && (m.Text != messageText || len(m.Notices) != 1 || !strings.HasPrefix(ev.Plaintext, from+`"session","sessions":["`+strings.Repeat("92", 16)+`"],"name":"coordinator"},"text":`)) {
			t.Errorf("message to a session: %s", ev.Plaintext)
		}
		if want := from + `"all","sessions":["` + strings.Repeat("92", 16) + `","` + strings.Repeat("93", 16) + `"]},"others":3,"text":"to all","view":"` + b64(view) + `"}`; i == 1 && ev.Plaintext != want {
			t.Errorf("message to all:\n got %s\nwant %s", ev.Plaintext, want)
		}
	}
}
