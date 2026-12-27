package project

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/internal/b32"
	"falar.dev/falar/protocol/internal/wire"
	"falar.dev/falar/protocol/xlink"
)

var (
	t0       = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	projectA = ID(bytes.Repeat([]byte{0x81}, 16))
	lastTime = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
)

func fill(b byte) [32]byte { return [32]byte(bytes.Repeat([]byte{b}, 32)) }

func newSigner(t testing.TB) *devicekey.Signer {
	t.Helper()
	seed, err := devicekey.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	return devicekey.NewSigner(seed)
}

func newEnc(t testing.TB) *devicekey.EncKey {
	t.Helper()
	k, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustJSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestIDTexts(t *testing.T) {
	m := MemberIDOf(newSigner(t).PublicKey())
	if got, err := ParseMemberID(m.String()); err != nil || got != m {
		t.Errorf("ParseMemberID(%v) = %v, %v", m, got, err)
	}
	for _, bad := range []string{"", m.String()[1:], m.String() + "0", strings.Repeat("A", 32), strings.Repeat("g", 32)} {
		if _, err := ParseMemberID(bad); err == nil {
			t.Errorf("ParseMemberID(%q) accepted", bad)
		}
	}
	r := Record{Body: []byte("ab"), Sig: []byte("c")}
	if StatementIDOf(r) == StatementIDOf(Record{Body: []byte("a"), Sig: []byte("bc")}) {
		t.Error("body and signature run into each other")
	}
	id := StatementIDOf(r)
	var got StatementID
	if err := json.Unmarshal(mustJSON(t, id), &got); err != nil || got != id {
		t.Errorf("statement ID %v, %v", got, err)
	}
	sign := newSigner(t).PublicKey()
	h := sha256.Sum256(append([]byte("falar-project-member-v1\x00"), sign...))
	if MemberIDOf(sign) != MemberID(h[:16]) {
		t.Error("member ID layout")
	}
}

// recordCase is one record body with everything that must make it refused.
type recordCase[T body] struct {
	valid  T
	domain string
	verify func(Record) error
	bad    map[string]func(*T)
}

func (c recordCase[T]) run(t *testing.T, s *devicekey.Signer) {
	t.Helper()
	name := fmt.Sprintf("%T", c.valid)
	raw := func(b []byte) Record { return Record{Body: b, Sig: s.Sign(c.domain, b)} }
	if r, err := signBody(s, c.domain, c.valid); err != nil || c.verify(r) != nil {
		t.Fatalf("%s: the valid body: %v, %v", name, err, c.verify(r))
	}
	for what, mutate := range c.bad {
		v := c.valid
		mutate(&v)
		if _, err := signBody(s, c.domain, v); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s %s: Sign gave %v, want ErrMalformed", name, what, err)
		}
		if err := c.verify(raw(mustJSON(t, v))); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s %s: Verify gave %v, want ErrMalformed", name, what, err)
		}
	}
	body := string(mustJSON(t, c.valid))
	id := `"project":"` + projectA.String() + `"`
	for what, b := range map[string]string{
		"whitespace":        strings.Replace(body, `,"project"`, `, "project"`, 1),
		"reordered":         strings.Replace(body, `{"v":1,`+id, `{`+id+`,"v":1`, 1),
		"unknown field":     strings.TrimSuffix(body, "}") + `,"x":1}`,
		"duplicate field":   strings.TrimSuffix(body, "}") + `,"v":1}`,
		"uppercase project": strings.Replace(body, projectA.String(), "ABCDEF"+projectA.String()[6:], 1),
		"no project":        strings.Replace(body, ","+id, "", 1),
		"trailing data":     body + "{}",
		"over the cap":      body + strings.Repeat(" ", MaxStatement),
		"empty":             "",
		"null":              "null",
	} {
		if b == body {
			t.Fatalf("%s %s: no change", name, what)
		}
		if err := c.verify(raw([]byte(b))); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s %s: got %v, want ErrMalformed", name, what, err)
		} else if what == "over the cap" && !strings.Contains(err.Error(), "bytes") {
			t.Errorf("%s over the cap was decoded first: %v", name, err)
		}
	}
	if err := c.verify(Record{Body: []byte(body), Sig: newSigner(t).Sign(c.domain, []byte(body))}); !errors.Is(err, ErrBadSignature) {
		t.Errorf("%s signed by another key: %v", name, err)
	}
	if err := c.verify(Record{Body: []byte(body), Sig: s.Sign("falar-other-v1", []byte(body))}); !errors.Is(err, ErrBadSignature) {
		t.Errorf("%s signed in another domain: %v", name, err)
	}
}

func TestProjectRecordBounds(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	sign, me := s.PublicKey(), MemberIDOf(s.PublicKey())
	badKey := make([]byte, 32)
	notWhole, notUTC := t0.Add(time.Millisecond), t0.In(time.FixedZone("x", 3600))

	recordCase[Offer]{
		Offer{V: 1, Project: projectA, Sign: sign, CreatedAt: t0, ExpiresAt: t0.Add(MaxInviteLife)}, offerDomain,
		func(r Record) error { _, err := VerifyOffer(r, sign); return err },
		map[string]func(*Offer){
			"v":                     func(o *Offer) { o.V = 2 },
			"small-order sign":      func(o *Offer) { o.Sign = badKey },
			"short sign":            func(o *Offer) { o.Sign = o.Sign[:31] },
			"zero created_at":       func(o *Offer) { o.CreatedAt = time.Time{} },
			"fractional created_at": func(o *Offer) { o.CreatedAt = notWhole },
			"expires at created":    func(o *Offer) { o.ExpiresAt = t0 },
			"expires past 7 days":   func(o *Offer) { o.ExpiresAt = t0.Add(MaxInviteLife + time.Second) },
			"non-UTC expires_at":    func(o *Offer) { o.ExpiresAt = notUTC.Add(time.Hour) },
		}}.run(t, s)
	recordCase[Redeem]{
		Redeem{V: 1, Project: projectA, Sign: sign, Files: true, CreatedAt: t0}, redeemDomain,
		func(r Record) error { _, err := verify[Redeem](r, redeemDomain, sign); return err },
		map[string]func(*Redeem){
			"v":               func(r *Redeem) { r.V = 0 },
			"sign":            func(r *Redeem) { r.Sign = badKey },
			"zero created_at": func(r *Redeem) { r.CreatedAt = time.Time{} },
		}}.run(t, s)
	recordCase[Accept]{
		Accept{V: 1, Project: projectA, Redeemer: other.PublicKey(), Time: t0}, acceptDomain,
		func(r Record) error { _, err := VerifyAccept(r, sign); return err },
		map[string]func(*Accept){
			"v":        func(a *Accept) { a.V = 2 },
			"redeemer": func(a *Accept) { a.Redeemer = badKey },
			"time":     func(a *Accept) { a.Time = notWhole },
		}}.run(t, s)
	recordCase[Join]{
		Join{V: 1, Project: projectA, Side: SideRedeemer, Sign: sign, Time: t0}, joinDomain,
		func(r Record) error { _, err := VerifyJoin(r); return err },
		map[string]func(*Join){
			"v":           func(j *Join) { j.V = 2 },
			"side 2":      func(j *Join) { j.Side = 2 },
			"side -1":     func(j *Join) { j.Side = -1 },
			"sign":        func(j *Join) { j.Sign = badKey },
			"no sign":     func(j *Join) { j.Sign = nil },
			"non-UTC":     func(j *Join) { j.Time = notUTC },
			"zero time":   func(j *Join) { j.Time = time.Time{} },
			"fractional":  func(j *Join) { j.Time = notWhole },
			"longer sign": func(j *Join) { j.Sign = append(slices.Clone(sign), 0) },
		}}.run(t, s)

	vStatement := func(r Record) error { _, err := VerifyStatement(r, sign); return err }
	ids := []StatementID{{1}, {2}, {3}}
	recordCase[Statement]{
		Statement{V: 1, Project: projectA, Kind: KindAdd, By: me, Sign: other.PublicKey(), Member: MemberIDOf(other.PublicKey()), Time: t0}, statementDomain, vStatement,
		map[string]func(*Statement){
			"v":                      func(s *Statement) { s.V = 2 },
			"side":                   func(s *Statement) { s.Side = 2 },
			"unknown kind":           func(s *Statement) { s.Kind = "demote" },
			"no sign":                func(s *Statement) { s.Sign = nil },
			"small-order sign":       func(s *Statement) { s.Sign, s.Member = badKey, MemberIDOf(badKey) },
			"another key's member":   func(s *Statement) { s.Member = me },
			"another member's key":   func(s *Statement) { s.Sign = sign },
			"keep":                   func(s *Statement) { s.Keep = ids },
			"time":                   func(s *Statement) { s.Time = notWhole },
			"add presented as block": func(s *Statement) { s.Kind = KindBlock },
		}}.run(t, s)
	recordCase[Statement]{
		Statement{V: 1, Project: projectA, Side: SideRedeemer, Kind: KindRemove, By: me, Member: MemberID{1}, Keep: ids, Time: t0}, statementDomain, vStatement,
		map[string]func(*Statement){
			"sign":           func(s *Statement) { s.Sign = sign },
			"keep reordered": func(s *Statement) { s.Keep = []StatementID{{2}, {1}} },
			"keep twice":     func(s *Statement) { s.Keep = []StatementID{{1}, {1}} },
			"keep over 64": func(s *Statement) {
				s.Keep = make([]StatementID, MaxAdded+1)
				for i := range s.Keep {
					s.Keep[i][0] = byte(i)
				}
			},
			"zero time": func(s *Statement) { s.Time = time.Time{} },
		}}.run(t, s)
	recordCase[Statement]{
		Statement{V: 1, Project: projectA, Kind: KindBlock, By: me, Member: MemberID{1}, Time: t0}, statementDomain, vStatement,
		map[string]func(*Statement){
			"sign": func(s *Statement) { s.Sign = sign },
			"keep": func(s *Statement) { s.Keep = ids },
		}}.run(t, s)

	recordCase[Announce]{
		Announce{V: 1, Project: projectA, By: me, Seq: 1, KeySince: t0, Time: t0}, announceDomain,
		func(r Record) error { _, err := VerifyAnnounce(r, sign); return err },
		map[string]func(*Announce){
			"v":                    func(a *Announce) { a.V = 2 },
			"side":                 func(a *Announce) { a.Side = 3 },
			"seq 0":                func(a *Announce) { a.Seq = 0 },
			"key_since after time": func(a *Announce) { a.KeySince = t0.Add(time.Second) },
			"zero key_since":       func(a *Announce) { a.KeySince = time.Time{} },
			"time":                 func(a *Announce) { a.Time = notWhole },
		}}.run(t, s)
	recordCase[End]{
		End{V: 1, Project: projectA, Side: SideRedeemer, By: me, Reason: ReasonRevoked, Time: t0}, endDomain,
		func(r Record) error { _, err := VerifyEnd(r, sign); return err },
		map[string]func(*End){
			"v":      func(e *End) { e.V = 2 },
			"side":   func(e *End) { e.Side = -1 },
			"reason": func(e *End) { e.Reason = "expired" },
			"time":   func(e *End) { e.Time = time.Time{} },
		}}.run(t, s)
}

// TestRecordsNameTheirSigner gives each verifier a record whose body names
// a key or member other than the one that signed it.
func TestRecordsNameTheirSigner(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	key, them := s.PublicKey(), MemberIDOf(other.PublicKey())
	raw := func(domain string, v any) Record {
		b := mustJSON(t, v)
		return Record{Body: b, Sig: s.Sign(domain, b)}
	}
	_, offer := VerifyOffer(raw(offerDomain, Offer{V: 1, Project: projectA, Sign: other.PublicKey(), CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}), key)
	_, join := VerifyJoin(raw(joinDomain, Join{V: 1, Project: projectA, Sign: other.PublicKey(), Time: t0}))
	_, statement := VerifyStatement(raw(statementDomain, Statement{V: 1, Project: projectA, Kind: KindRemove, By: them, Time: t0}), key)
	_, announce := VerifyAnnounce(raw(announceDomain, Announce{V: 1, Project: projectA, By: them, Seq: 1, KeySince: t0, Time: t0}), key)
	_, end := VerifyEnd(raw(endDomain, End{V: 1, Project: projectA, By: them, Reason: ReasonRevoked, Time: t0}), key)
	for name, err := range map[string]error{"offer": offer, "join": join, "statement": statement, "announce": announce, "end": end} {
		if !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: %v, want ErrBadSignature", name, err)
		}
	}
}

func TestSignFillsIn(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	me := MemberIDOf(s.PublicKey())
	keep := []StatementID{{3}, {1}, {2}}
	r, err := SignStatement(s, Statement{Project: projectA, Kind: KindRemove, Member: MemberID{1}, Keep: keep, Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	st, err := VerifyStatement(r, s.PublicKey())
	if err != nil || st.By != me || !slices.IsSortedFunc(st.Keep, compareIDs) || keep[0] != (StatementID{3}) {
		t.Errorf("remove %+v, %v; the caller's list is now %v", st, err, keep)
	}
	if r, err = SignStatement(s, Statement{Project: projectA, Kind: KindAdd, Sign: other.PublicKey(), Time: t0}); err != nil {
		t.Fatal(err)
	}
	if st, err := PeekStatement(r); err != nil || st.Member != MemberIDOf(other.PublicKey()) {
		t.Errorf("add %+v, %v", st, err)
	}
	if r, err = SignEnd(s, End{Project: projectA, Reason: ReasonMisbehaved, Time: t0}); err != nil {
		t.Fatal(err)
	}
	if e, err := PeekEnd(r); err != nil || e.By != me {
		t.Errorf("end %+v, %v", e, err)
	}
	if r, err = SignAnnounce(s, Announce{Project: projectA, Seq: 1, KeySince: t0, Time: t0}); err != nil {
		t.Fatal(err)
	}
	if a, err := VerifyAnnounce(r, s.PublicKey()); err != nil || a.By != me {
		t.Errorf("announce %+v, %v", a, err)
	}
	if r, err = SignOffer(s, Offer{Project: projectA, CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if o, err := PeekOffer(r); err != nil || !bytes.Equal(o.Sign, s.PublicKey()) {
		t.Errorf("offer %+v, %v", o, err)
	}
	if r, err = SignAccept(s, Accept{Project: projectA, Redeemer: other.PublicKey(), Time: t0}); err != nil {
		t.Fatal(err)
	}
	if a, err := VerifyAccept(r, s.PublicKey()); err != nil || a.V != Version {
		t.Errorf("accept %+v, %v", a, err)
	}
}

// TestLargestStatementFits also shows that a list of statements at their
// largest stays decodable, since a remove is never refused.
func TestLargestStatementFits(t *testing.T) {
	keep := make([]StatementID, MaxAdded)
	for i := range keep {
		keep[i] = sha256.Sum256([]byte{byte(i)})
	}
	s := newSigner(t)
	r, err := SignStatement(s, Statement{Project: projectA, Side: SideRedeemer, Kind: KindRemove, Member: MemberID{1}, Keep: keep, Time: lastTime})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Body) > MaxStatement || len(r.Body) <= MaxBody {
		t.Errorf("%d bytes, cap %d", len(r.Body), MaxStatement)
	}
	if _, err := VerifyStatement(r, s.PublicKey()); err != nil {
		t.Error(err)
	}
	t.Logf("a remove that keeps %d adds: %d bytes, cap %d", MaxAdded, len(r.Body), MaxStatement)
}

// TestDomainsDiffer signs the same bytes as a link would and the other way
// round: no signature passes from one to the other.
func TestDomainsDiffer(t *testing.T) {
	s := newSigner(t)
	key := s.PublicKey()
	project := []string{offerDomain, redeemDomain, acceptDomain, joinDomain, joinDeviceDomain, statementDomain, announceDomain, endDomain,
		memberDomain, statementIDDomain, viewDomain, repeatsDomain, fingerprintDomain, sealDomain, envInfoDomain, envSigDomain, cardInfoDomain, cardSigDomain}
	seen := map[string]bool{}
	for _, d := range project {
		if seen[d] || !strings.HasPrefix(d, "falar-project-") || !strings.HasSuffix(d, "-v1") {
			t.Errorf("domain %q", d)
		}
		seen[d] = true
	}

	// The signature of each link record over its own body and over the body
	// of the project's record of the same name.
	body := func(v any) []byte { return mustJSON(t, v) }
	offer := body(Offer{V: 1, Project: projectA, Sign: key, CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)})
	accept := body(Accept{V: 1, Project: projectA, Redeemer: key, Time: t0})
	announce := body(Announce{V: 1, Project: projectA, By: MemberIDOf(key), Seq: 1, KeySince: t0, Time: t0})
	end := body(End{V: 1, Project: projectA, By: MemberIDOf(key), Reason: ReasonRevoked, Time: t0})
	statement := body(Statement{V: 1, Project: projectA, Kind: KindRemove, By: MemberIDOf(key), Member: MemberID{1}, Time: t0})
	join := body(Join{V: 1, Project: projectA, Sign: key, Time: t0})
	verifiers := map[string]struct {
		body   []byte
		domain string
		verify func(Record) error
	}{
		"offer":     {offer, offerDomain, func(r Record) error { _, err := VerifyOffer(r, key); return err }},
		"accept":    {accept, acceptDomain, func(r Record) error { _, err := VerifyAccept(r, key); return err }},
		"announce":  {announce, announceDomain, func(r Record) error { _, err := VerifyAnnounce(r, key); return err }},
		"end":       {end, endDomain, func(r Record) error { _, err := VerifyEnd(r, key); return err }},
		"statement": {statement, statementDomain, func(r Record) error { _, err := VerifyStatement(r, key); return err }},
		"join":      {join, joinDomain, func(r Record) error { _, err := VerifyJoin(r); return err }},
	}
	domains := slices.Clone(project)
	for _, n := range []string{"offer", "redeem", "accept", "announce", "end", "envelope-sig"} {
		domains = append(domains, "falar-xlink-"+n+"-v1")
	}
	for name, v := range verifiers {
		for _, d := range domains {
			err := v.verify(Record{Body: v.body, Sig: s.Sign(d, v.body)})
			if d == v.domain && err != nil || d != v.domain && !errors.Is(err, ErrBadSignature) {
				t.Errorf("%s signed in %s: %v", name, d, err)
			}
		}
	}

	link := xlink.ID(projectA)
	lo, err1 := xlink.SignOffer(s, xlink.Offer{Link: link, CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)})
	la, err2 := xlink.SignAccept(s, xlink.Accept{Link: link, Redeemer: key, Time: t0})
	ln, err3 := xlink.SignAnnounce(s, xlink.Announce{Link: link, Role: xlink.RoleInviter, Seq: 1, KeySince: t0, Time: t0})
	le, err4 := xlink.SignEnd(s, xlink.End{Link: link, Role: xlink.RoleInviter, Reason: ReasonRevoked, Time: t0})
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		t.Fatal(err)
	}
	for kind, r := range map[string]Record{"offer": lo, "accept": la, "announce": ln, "end": le} {
		for name, v := range verifiers {
			if v.verify(r) == nil {
				t.Errorf("a link's %s verified as a project's %s", kind, name)
			}
		}
	}
	po := Record{Body: offer, Sig: s.Sign(offerDomain, offer)}
	if _, err := xlink.VerifyOffer(po, key); err == nil {
		t.Error("a project's offer verified as a link's")
	}

	// A sealed redemption opens only as what it is, under the same secret.
	secret := Secret(fill(1))
	sealed, err := xlink.SealRedeem(secret, s, xlink.Redeem{Link: link, CreatedAt: t0})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRedeem(secret, projectA, sealed); !errors.Is(err, ErrDecrypt) {
		t.Errorf("a link's redemption: %v", err)
	}
	if Fingerprint(projectA, key, key, secret) == xlink.Fingerprint(link, key, key, secret) {
		t.Error("a link and a project share a fingerprint")
	}
	if bytes.Equal([]byte(MemberIDOf(key).String()), []byte(fmt.Sprintf("%x", s.ID()))) {
		t.Error("the member ID is the device ID")
	}
}

func TestRedeemSeal(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	secret := Secret(fill(0x82))
	r := Redeem{Project: projectA, EncHash: devicekey.EncHash{7}, Files: true, CreatedAt: t0}
	sealed, err := SealRedeem(secret, s, r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenRedeem(secret, projectA, sealed)
	if err != nil || !bytes.Equal(got.Sign, s.PublicKey()) || got.EncHash != r.EncHash || !got.Files || !got.CreatedAt.Equal(t0) {
		t.Fatalf("OpenRedeem = %+v, %v", got, err)
	}

	// The seal by the layout of section 17.2.
	key, err := hkdf.Key(sha256.New, secret[:], projectA[:], "falar-project-redeem-seal-v1", 32)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, sealed[1:13], sealed[13:], []byte("falar-project-redeem-seal-v1"))
	if err != nil || sealed[0] != 0x01 {
		t.Fatalf("seal layout: %v", err)
	}
	var rec Record
	if err := json.Unmarshal(plain, &rec); err != nil || !ed25519.Verify(s.PublicKey(), wire.Domain("falar-project-redeem-v1", rec.Body), rec.Sig) {
		t.Fatalf("plaintext %s: %v", plain, err)
	}

	otherProject, otherSecret := projectA, secret
	otherProject[0] ^= 1
	otherSecret[0] ^= 1
	flipped, version := bytes.Clone(sealed), bytes.Clone(sealed)
	flipped[len(flipped)/2] ^= 1
	version[0] = 2
	r.V, r.Sign = Version, s.PublicKey()
	b := mustJSON(t, r)
	forged, err1 := sealRecord(secret, projectA, Record{Body: b, Sig: other.Sign(redeemDomain, b)})
	r.Project = otherProject
	b = mustJSON(t, r)
	wrong, err2 := sealRecord(secret, projectA, Record{Body: b, Sig: s.Sign(redeemDomain, b)})
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		secret  Secret
		project ID
		sealed  []byte
		want    error
	}{
		"another secret":        {otherSecret, projectA, sealed, ErrDecrypt},
		"another project":       {secret, otherProject, sealed, ErrDecrypt},
		"a flipped byte":        {secret, projectA, flipped, ErrDecrypt},
		"version 2":             {secret, projectA, version, ErrDecrypt},
		"short":                 {secret, projectA, sealed[:sealOverhead-1], ErrDecrypt},
		"over 2 KiB":            {secret, projectA, make([]byte, MaxSealedRedeem+1), ErrMalformed},
		"signed by another key": {secret, projectA, forged, ErrBadSignature},
		"another project's":     {secret, projectA, wrong, ErrWrongProject},
	} {
		if _, err := OpenRedeem(c.secret, c.project, c.sealed); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	if n := sealOverhead + len(`{"body":"","sig":""}`) + (MaxBody+2)/3*4 + 88; n > MaxSealedRedeem {
		t.Errorf("a sealed redemption of a maximal body takes %d bytes", n)
	}
}

func testInvite(t *testing.T) Invite {
	t.Helper()
	id, err1 := NewID()
	secret, err2 := NewSecret()
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	return Invite{Project: id, Sign: newSigner(t).PublicKey(), Secret: secret}
}

func inviteString(hrp string, b []byte) string {
	data := b32.Symbols(b)
	sum := b32.Checksum(hrp, data)
	return b32.Format(append(data, sum[:]...))
}

func TestInvite(t *testing.T) {
	inv := testInvite(t)
	s := inv.String()
	if !regexp.MustCompile(`^([0-9A-HJKMNP-TV-Z]{5}-){27}[0-9A-HJKMNP-TV-Z]$`).MatchString(s) {
		t.Fatalf("invite %q", s)
	}
	b := slices.Concat([]byte{0x02}, inv.Project[:], inv.Sign, inv.Secret[:])
	if s != inviteString("falar-project", b) {
		t.Error("invite layout")
	}
	for _, v := range []string{s, strings.ToLower(s), strings.ReplaceAll(s, "-", " ")} {
		got, err := ParseInvite(v)
		if err != nil || got.Project != inv.Project || !bytes.Equal(got.Sign, inv.Sign) || got.Secret != inv.Secret {
			t.Fatalf("ParseInvite(%q) = %+v, %v", v, got, err)
		}
	}
	syms := []byte(strings.ReplaceAll(s, "-", ""))
	for i := range syms {
		orig := syms[i]
		for _, c := range []byte(b32.Alphabet) {
			if syms[i] = c; c == orig {
				continue
			}
			if _, err := ParseInvite(string(syms)); !errors.Is(err, ErrInviteChecksum) {
				t.Fatalf("substitution at %d gave %v", i, err)
			}
		}
		syms[i] = orig
	}
	smallOrder := bytes.Clone(b)
	copy(smallOrder[17:49], make([]byte, 32))
	v3 := bytes.Clone(b)
	v3[0] = 3
	for name, bad := range map[string]string{
		"empty": "", "short": string(syms[:135]), "long": string(syms) + "0", "outside alphabet": "U" + string(syms[1:]),
		"version 3": inviteString(inviteHRP, v3), "small-order key": inviteString(inviteHRP, smallOrder),
	} {
		if _, err := ParseInvite(bad); !errors.Is(err, ErrInviteFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestInviteKindsDoNotMix(t *testing.T) {
	inv := testInvite(t)
	link := xlink.Invite{Link: xlink.ID(inv.Project), Sign: inv.Sign, Secret: inv.Secret}
	if _, err := ParseInvite(link.String()); !errors.Is(err, ErrLinkInvite) || !errors.Is(err, ErrInviteFormat) {
		t.Errorf("a link's invite: %v, want ErrLinkInvite", err)
	}
	if _, err := xlink.ParseInvite(inv.String()); !errors.Is(err, xlink.ErrInviteChecksum) {
		t.Errorf("a project's invite to a client that knows links only: %v", err)
	}
	// Neither the prefix nor the version alone lets one pass as the other.
	b := slices.Concat([]byte{0x01}, inv.Project[:], inv.Sign, inv.Secret[:])
	if _, err := ParseInvite(inviteString(inviteHRP, b)); !errors.Is(err, ErrInviteFormat) || errors.Is(err, ErrLinkInvite) {
		t.Errorf("version 1 with the project prefix: %v", err)
	}
	b[0] = 0x02
	s := inviteString("falar-link", b)
	if _, err := ParseInvite(s); !errors.Is(err, ErrInviteChecksum) {
		t.Errorf("version 2 with the link prefix: %v", err)
	}
	if _, err := xlink.ParseInvite(s); !errors.Is(err, xlink.ErrInviteFormat) {
		t.Errorf("version 2 with the link prefix, read as a link's: %v", err)
	}
}

func TestFingerprint(t *testing.T) {
	a, b := newSigner(t).PublicKey(), newSigner(t).PublicKey()
	secret := Secret(fill(0x82))
	fp := Fingerprint(projectA, a, b, secret)
	in := slices.Concat([]byte("falar-project-fingerprint-v1\x00"), projectA[:], a, b, secret[:])
	sum := sha256.Sum256(in)
	want := base32.NewEncoding(b32.Alphabet).EncodeToString(sum[:])[:20]
	if strings.ReplaceAll(fp, "-", "") != want {
		t.Errorf("fingerprint %s, layout gives %s", fp, want)
	}
	if got, err := xlink.ParseFingerprint(strings.ToLower(fp)); err != nil || got != fp {
		t.Errorf("ParseFingerprint = %s, %v", got, err)
	}
	otherProject, otherSecret := projectA, secret
	otherProject[0] ^= 1
	otherSecret[0] ^= 1
	for name, got := range map[string]string{
		"project": Fingerprint(otherProject, a, b, secret), "secret": Fingerprint(projectA, a, b, otherSecret),
		"order": Fingerprint(projectA, b, a, secret), "key": Fingerprint(projectA, a, a, secret),
	} {
		if got == fp {
			t.Errorf("changing the %s keeps the fingerprint", name)
		}
	}
}

func testCard(t testing.TB) Card {
	return Card{V: Version, Project: projectA, Side: SideRedeemer, Label: "Büro", Roots: [2][]byte{newSigner(t).PublicKey(), newSigner(t).PublicKey()}, Folder: "falar", Time: t0}
}

func TestCardOnlyForItsDevice(t *testing.T) {
	device, stranger := newSigner(t), newSigner(t)
	mine, theirs := newEnc(t), newEnc(t)
	keys := func(k *devicekey.EncKey) func(devicekey.KeyID) (*devicekey.EncKey, bool) {
		return func(id devicekey.KeyID) (*devicekey.EncKey, bool) { return k, k.Public().KeyID() == id }
	}
	always := func(devicekey.KeyID) (*devicekey.EncKey, bool) { return theirs, true }
	c := testCard(t)
	b, err := SealCard(device, mine.Public(), c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenCard(b, device.PublicKey(), keys(mine))
	if err != nil || !bytes.Equal(mustJSON(t, got), mustJSON(t, c)) {
		t.Fatalf("OpenCard = %+v, %v", got, err)
	}

	resign := func(b []byte, s *devicekey.Signer) []byte {
		signed := b[:len(b)-ed25519.SignatureSize]
		return append(bytes.Clone(signed), s.Sign(cardSigDomain, signed)...)
	}
	// The key ID changed to another device's, by the sender itself.
	readdressed := bytes.Clone(b)
	id := theirs.Public().KeyID()
	copy(readdressed[1:], id[:])
	flipped := bytes.Clone(b)
	flipped[len(b)-ed25519.SignatureSize-1] ^= 1
	version := bytes.Clone(b)
	version[0] = 2
	for name, o := range map[string]struct {
		b    []byte
		from ed25519.PublicKey
		keys func(devicekey.KeyID) (*devicekey.EncKey, bool)
		want error
	}{
		"another device":              {b, device.PublicKey(), keys(theirs), ErrUnknownKey},
		"another key under its ID":    {b, device.PublicKey(), always, ErrUnknownKey},
		"readdressed by its sender":   {resign(readdressed, device), device.PublicKey(), keys(theirs), ErrDecrypt},
		"readdressed by the relay":    {readdressed, device.PublicKey(), keys(theirs), ErrBadSignature},
		"signed by a stranger":        {resign(b, stranger), device.PublicKey(), keys(mine), ErrBadSignature},
		"checked for another sender":  {b, stranger.PublicKey(), keys(mine), ErrBadSignature},
		"flipped":                     {flipped, device.PublicKey(), keys(mine), ErrBadSignature},
		"flipped by its sender":       {resign(flipped, device), device.PublicKey(), keys(mine), ErrDecrypt},
		"version 2":                   {resign(version, device), device.PublicKey(), keys(mine), ErrMalformed},
		"empty":                       {nil, device.PublicKey(), keys(mine), ErrMalformed},
		"shorter than its fixed part": {b[:cardHeader+63], device.PublicKey(), keys(mine), ErrMalformed},
		"over 2 KiB":                  {make([]byte, MaxCard+1), device.PublicKey(), keys(mine), ErrTooLarge},
	} {
		if _, err := OpenCard(o.b, o.from, o.keys); !errors.Is(err, o.want) {
			t.Errorf("%s: got %v, want %v", name, err, o.want)
		}
	}
}

func TestCardBounds(t *testing.T) {
	device, enc := newSigner(t), newEnc(t)
	c := testCard(t)
	c.Label, c.Folder, c.Time = strings.Repeat("l", 64), strings.Repeat("f", 64), lastTime
	b, err := SealCard(device, enc.Public(), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the largest card: %d bytes, cap %d", len(b), MaxCard)
	for name, mutate := range map[string]func(*Card){
		"side":           func(c *Card) { c.Side = 2 },
		"no label":       func(c *Card) { c.Label = "" },
		"label":          func(c *Card) { c.Label = "a\x1b[31m" },
		"long label":     func(c *Card) { c.Label = strings.Repeat("l", 65) },
		"no folder":      func(c *Card) { c.Folder = "" },
		"folder":         func(c *Card) { c.Folder = "a\nb" },
		"no second root": func(c *Card) { c.Roots[1] = nil },
		"a bad root":     func(c *Card) { c.Roots[0] = make([]byte, 32) },
		"one root twice": func(c *Card) { c.Roots[0] = c.Roots[1] },
		"time":           func(c *Card) { c.Time = time.Time{} },
	} {
		bad := testCard(t)
		mutate(&bad)
		if _, err := SealCard(device, enc.Public(), bad); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := SealCard(device, make(devicekey.EncPublic, 1216), testCard(t)); err == nil {
		t.Error("sealed to an invalid key")
	}
}

func TestJoinNamesItsDevice(t *testing.T) {
	member, device, other := newSigner(t), newSigner(t), newSigner(t)
	join, err := SignJoin(member, Join{Project: projectA, Side: SideRedeemer, Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignJoinDevice(device, join)
	if err != nil {
		t.Fatal(err)
	}
	if j, err := VerifyJoinDevice(join, device.PublicKey(), sig); err != nil || !bytes.Equal(j.Sign, member.PublicKey()) || j.Side != SideRedeemer {
		t.Fatalf("VerifyJoinDevice = %+v, %v", j, err)
	}
	if !ed25519.Verify(device.PublicKey(), wire.Domain("falar-project-join-device-v1", join.Body), sig) {
		t.Error("device signature layout")
	}
	second, err := SignJoin(other, Join{Project: projectA, Side: SideRedeemer, Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	unsigned := Record{Body: join.Body, Sig: second.Sig}
	for name, c := range map[string]struct {
		join   Record
		device ed25519.PublicKey
		sig    []byte
	}{
		"presented for another device":    {join, other.PublicKey(), sig},
		"another device's signature":      {join, device.PublicKey(), other.Sign(joinDeviceDomain, join.Body)},
		"the signature of another join":   {second, device.PublicKey(), sig},
		"signed in the join's own domain": {join, device.PublicKey(), device.Sign(joinDomain, join.Body)},
		"a join its key did not sign":     {unsigned, device.PublicKey(), sig},
		"no signature":                    {join, device.PublicKey(), nil},
		"the join key as the device key":  {join, member.PublicKey(), join.Sig},
	} {
		if _, err := VerifyJoinDevice(c.join, c.device, c.sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: %v, want ErrBadSignature", name, err)
		}
	}
	if _, err := SignJoinDevice(device, unsigned); err == nil {
		t.Error("signed a join that does not verify")
	}
}
