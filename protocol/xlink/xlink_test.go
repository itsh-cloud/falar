package xlink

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
	"regexp"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/internal/b32"
	"falar.dev/falar/protocol/internal/wire"
)

var t0 = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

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

func fill(b byte) [32]byte { return [32]byte(bytes.Repeat([]byte{b}, 32)) }

var linkA = ID(bytes.Repeat([]byte{0x61}, 16))

func TestIDText(t *testing.T) {
	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	s := id.String()
	if len(s) != 32 || strings.ToLower(s) != s {
		t.Fatalf("String = %q", s)
	}
	if got, err := ParseID(s); err != nil || got != id {
		t.Fatalf("ParseID(%q) = %v, %v", s, got, err)
	}
	b, _ := json.Marshal(id)
	if string(b) != `"`+s+`"` {
		t.Fatalf("JSON %s", b)
	}
	for _, bad := range []string{"", s[:31], s + "0", strings.ToUpper(s), "g" + s[1:]} {
		if _, err := ParseID(bad); err == nil {
			t.Errorf("ParseID(%q) accepted", bad)
		}
	}
}

var invitePattern = regexp.MustCompile(`^([0-9A-HJKMNP-TV-Z]{5}-){27}[0-9A-HJKMNP-TV-Z]$`)

func randomInvite(t *testing.T) Invite {
	t.Helper()
	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	return Invite{Link: id, Sign: newSigner(t).PublicKey(), Secret: secret}
}

func TestInviteRoundTrip(t *testing.T) {
	for range 20 {
		inv := randomInvite(t)
		s := inv.String()
		if !invitePattern.MatchString(s) {
			t.Fatalf("invite %q does not match the display format", s)
		}
		if n := len(strings.ReplaceAll(s, "-", "")); n != 136 {
			t.Fatalf("%d symbols", n)
		}
		// The version byte makes the first symbol 0.
		for _, v := range []string{s, strings.ToLower(s), strings.ReplaceAll(s, "-", " "), strings.ReplaceAll(s, "0", "O")} {
			got, err := ParseInvite(v)
			if err != nil || got.Link != inv.Link || !bytes.Equal(got.Sign, inv.Sign) || got.Secret != inv.Secret {
				t.Fatalf("ParseInvite(%q) = %+v, %v", v, got, err)
			}
		}
	}
}

// inviteString writes b as an invite whose checksum is valid.
func inviteString(b []byte) string {
	data := b32.Symbols(b)
	sum := b32.Checksum(inviteHRP, data)
	return b32.Format(append(data, sum[:]...))
}

func inviteBytesOf(inv Invite) []byte {
	return append(append(append([]byte{inviteVersion}, inv.Link[:]...), inv.Sign...), inv.Secret[:]...)
}

func TestInviteTypo(t *testing.T) {
	inv := randomInvite(t)
	syms := []byte(strings.ReplaceAll(inv.String(), "-", ""))
	for i := range syms {
		orig := syms[i]
		for j := range len(b32.Alphabet) {
			if b32.Alphabet[j] == orig {
				continue
			}
			syms[i] = b32.Alphabet[j]
			if _, err := ParseInvite(string(syms)); !errors.Is(err, ErrInviteChecksum) {
				t.Fatalf("substitution at %d gave %v", i, err)
			}
		}
		syms[i] = orig
	}
	for i := range len(syms) - 1 {
		if syms[i] == syms[i+1] {
			continue
		}
		syms[i], syms[i+1] = syms[i+1], syms[i]
		if _, err := ParseInvite(string(syms)); !errors.Is(err, ErrInviteChecksum) {
			t.Fatalf("swap at %d gave %v", i, err)
		}
		syms[i], syms[i+1] = syms[i+1], syms[i]
	}

	b := inviteBytesOf(inv)
	v2 := bytes.Clone(b)
	v2[0] = 2
	smallOrder := bytes.Clone(b)
	copy(smallOrder[17:49], make([]byte, 32))
	padded := b32.Symbols(b)
	padded[len(padded)-1] |= 1
	sum := b32.Checksum(inviteHRP, padded)
	seed, err := devicekey.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"135 symbols":      string(syms[:135]),
		"137 symbols":      string(syms) + "0",
		"version 2":        inviteString(v2),
		"nonzero pad bits": b32.Format(append(padded, sum[:]...)),
		"small-order key":  inviteString(smallOrder),
		"recovery string":  seed.RecoveryString(),
		"empty":            "",
		"outside alphabet": "U" + string(syms[1:]),
	} {
		if _, err := ParseInvite(s); !errors.Is(err, ErrInviteFormat) {
			t.Errorf("%s: got %v, want ErrInviteFormat", name, err)
		}
	}
}

// fingerprintOf rebuilds the fingerprint from the layout of section 16.4.
func fingerprintOf(link ID, inviter, redeemer []byte, secret Secret) string {
	in := append(append(append(append([]byte("falar-xlink-fingerprint-v1\x00"), link[:]...), inviter...), redeemer...), secret[:]...)
	sum := sha256.Sum256(in)
	s := base32.NewEncoding(b32.Alphabet).EncodeToString(sum[:])[:20]
	return s[:5] + "-" + s[5:10] + "-" + s[10:15] + "-" + s[15:]
}

func TestFingerprint(t *testing.T) {
	inviter := devicekey.NewSigner(fill(0x51)).PublicKey()
	redeemer := devicekey.NewSigner(fill(0x52)).PublicKey()
	secret := Secret(fill(0x62))
	fp := Fingerprint(linkA, inviter, redeemer, secret)
	if !regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){3}$`).MatchString(fp) {
		t.Fatalf("fingerprint %q", fp)
	}
	if want := fingerprintOf(linkA, inviter, redeemer, secret); fp != want {
		t.Fatalf("fingerprint %s, layout gives %s", fp, want)
	}
	other := newSigner(t).PublicKey()
	otherLink := linkA
	otherLink[15] ^= 1
	otherSecret := secret
	otherSecret[0] ^= 1
	for name, got := range map[string]string{
		"link":     Fingerprint(otherLink, inviter, redeemer, secret),
		"inviter":  Fingerprint(linkA, other, redeemer, secret),
		"redeemer": Fingerprint(linkA, inviter, other, secret),
		"secret":   Fingerprint(linkA, inviter, redeemer, otherSecret),
		"swapped":  Fingerprint(linkA, redeemer, inviter, secret),
	} {
		if got == fp {
			t.Errorf("changing the %s keeps the fingerprint", name)
		}
	}
}

func testOffer() Offer {
	return Offer{Link: linkA, EncHash: devicekey.EncHash{1}, CreatedAt: t0, ExpiresAt: t0.Add(MaxInviteLife)}
}

// resign signs body as given, bypassing the checks of the Sign functions.
func resign(s *devicekey.Signer, domain string, body string) Record {
	return Record{Body: []byte(body), Sig: s.Sign(domain, []byte(body))}
}

func TestRecordDomains(t *testing.T) {
	s := newSigner(t)
	r, err := SignOffer(s, testOffer())
	if err != nil {
		t.Fatal(err)
	}
	o, err := VerifyOffer(r, s.PublicKey())
	if err != nil || !bytes.Equal(o.Sign, s.PublicKey()) || o.V != Version {
		t.Fatalf("VerifyOffer = %+v, %v", o, err)
	}
	if _, err := VerifyAccept(r, s.PublicKey()); err == nil {
		t.Error("an offer verified as an accept")
	}
	if _, err := VerifyAnnounce(r, s.PublicKey()); err == nil {
		t.Error("an offer verified as an announce")
	}
	if _, err := VerifyEnd(r, s.PublicKey()); err == nil {
		t.Error("an offer verified as an end")
	}
	// The offer's signature does not verify in another domain over the same body.
	if devicekey.Verify(s.PublicKey(), acceptDomain, r.Body, r.Sig) {
		t.Error("offer signature valid in the accept domain")
	}

	body := string(r.Body)
	created := `"created_at":"2026-11-27T12:00:00Z"`
	for name, b := range map[string]string{
		"whitespace":        strings.Replace(body, `,"link"`, `, "link"`, 1),
		"reordered":         strings.Replace(body, `{"v":1,"link":"`+linkA.String()+`"`, `{"link":"`+linkA.String()+`","v":1`, 1),
		"unknown field":     strings.TrimSuffix(body, "}") + `,"x":1}`,
		"fractional second": strings.Replace(body, created, `"created_at":"2026-11-27T12:00:00.5Z"`, 1),
		"non-UTC time":      strings.Replace(body, created, `"created_at":"2026-11-27T13:00:00+01:00"`, 1),
	} {
		if _, err := VerifyOffer(resign(s, offerDomain, b), s.PublicKey()); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %v, want ErrMalformed", name, err)
		}
	}

	other := newSigner(t)
	if _, err := VerifyOffer(resign(other, offerDomain, body), s.PublicKey()); !errors.Is(err, ErrBadSignature) {
		t.Errorf("signed by another key: %v", err)
	}
	if _, err := VerifyOffer(resign(other, offerDomain, body), other.PublicKey()); !errors.Is(err, ErrBadSignature) {
		t.Errorf("verified under a key other than Offer.Sign: %v", err)
	}
	a, err := SignAccept(s, Accept{Link: linkA, Redeemer: other.PublicKey(), Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAccept(a, other.PublicKey()); !errors.Is(err, ErrBadSignature) {
		t.Errorf("accept under another key: %v", err)
	}
	if got, err := VerifyAccept(a, s.PublicKey()); err != nil || !bytes.Equal(got.Redeemer, other.PublicKey()) {
		t.Errorf("VerifyAccept = %+v, %v", got, err)
	}
	if p, err := PeekOffer(resign(other, offerDomain, body)); err != nil || !bytes.Equal(p.Sign, s.PublicKey()) {
		t.Errorf("PeekOffer = %+v, %v", p, err)
	}
}

func TestRecordBounds(t *testing.T) {
	s := newSigner(t)
	bad := func(name string, rec Record, err error, verify func(Record) error) {
		t.Helper()
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: Sign gave %v, want ErrMalformed", name, err)
		}
		if err := verify(rec); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: Verify gave %v, want ErrMalformed", name, err)
		}
	}
	vOffer := func(r Record) error { _, err := VerifyOffer(r, s.PublicKey()); return err }
	vAnnounce := func(r Record) error { _, err := VerifyAnnounce(r, s.PublicKey()); return err }
	vEnd := func(r Record) error { _, err := VerifyEnd(r, s.PublicKey()); return err }
	raw := func(domain string, v any) Record {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return Record{Body: b, Sig: s.Sign(domain, b)}
	}

	for name, mutate := range map[string]func(*Offer){
		"expires at created":    func(o *Offer) { o.ExpiresAt = o.CreatedAt },
		"expires before":        func(o *Offer) { o.ExpiresAt = o.CreatedAt.Add(-time.Second) },
		"expires past 7 days":   func(o *Offer) { o.ExpiresAt = o.CreatedAt.Add(MaxInviteLife + time.Second) },
		"zero created":          func(o *Offer) { o.CreatedAt = time.Time{} },
		"small-order sign key":  func(o *Offer) { o.Sign = make([]byte, 32) },
		"fractional expires_at": func(o *Offer) { o.ExpiresAt = o.ExpiresAt.Add(-time.Millisecond) },
	} {
		o := testOffer()
		o.V, o.Sign = Version, s.PublicKey()
		mutate(&o)
		_, err := signBody(s, offerDomain, o)
		bad("offer "+name, raw(offerDomain, o), err, vOffer)
	}
	if _, err := SignOffer(s, testOffer()); err != nil {
		t.Errorf("an offer of exactly 7 days: %v", err)
	}

	ann := Announce{V: Version, Link: linkA, Role: RoleInviter, Seq: 1, KeySince: t0, Time: t0}
	if _, err := SignAnnounce(s, ann); err != nil {
		t.Errorf("valid announce: %v", err)
	}
	for name, mutate := range map[string]func(*Announce){
		"seq 0":                func(a *Announce) { a.Seq = 0 },
		"unknown role":         func(a *Announce) { a.Role = "observer" },
		"key_since after time": func(a *Announce) { a.KeySince = a.Time.Add(time.Second) },
	} {
		a := ann
		mutate(&a)
		_, err := SignAnnounce(s, a)
		bad("announce "+name, raw(announceDomain, a), err, vAnnounce)
	}

	end := End{V: Version, Link: linkA, Role: RoleRedeemer, Reason: ReasonRevoked, Time: t0}
	for _, reason := range []string{ReasonRevoked, ReasonMisbehaved, ReasonNotAccepted} {
		e := end
		e.Reason = reason
		if _, err := SignEnd(s, e); err != nil {
			t.Errorf("end %s: %v", reason, err)
		}
	}
	for name, mutate := range map[string]func(*End){
		"unknown reason": func(e *End) { e.Reason = "expired" },
		"unknown role":   func(e *End) { e.Role = "" },
	} {
		e := end
		mutate(&e)
		_, err := SignEnd(s, e)
		bad("end "+name, raw(endDomain, e), err, vEnd)
	}

	v2 := raw(endDomain, End{V: 2, Link: linkA, Role: RoleInviter, Reason: ReasonRevoked, Time: t0})
	if err := vEnd(v2); !errors.Is(err, ErrMalformed) {
		t.Errorf("version 2: %v", err)
	}
	big := Record{Body: append(bytes.Repeat([]byte(" "), MaxBody), '{', '}')}
	big.Sig = s.Sign(endDomain, big.Body)
	if err := vEnd(big); !errors.Is(err, ErrMalformed) {
		t.Errorf("body over 1 KiB: %v", err)
	}
	if _, err := PeekEnd(big); !errors.Is(err, ErrMalformed) {
		t.Errorf("PeekEnd of a body over 1 KiB: %v", err)
	}
}

func TestRedeemSeal(t *testing.T) {
	s := newSigner(t)
	secret, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	r := Redeem{Link: linkA, EncHash: devicekey.EncHash{7}, Files: true, CreatedAt: t0}
	sealed, err := SealRedeem(secret, s, r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenRedeem(secret, linkA, sealed)
	if err != nil || !bytes.Equal(got.Sign, s.PublicKey()) || got.EncHash != r.EncHash || !got.Files || !got.CreatedAt.Equal(t0) {
		t.Fatalf("OpenRedeem = %+v, %v", got, err)
	}
	again, err := SealRedeem(secret, s, r)
	if err != nil || bytes.Equal(again, sealed) {
		t.Error("two seals share a nonce")
	}

	otherSecret := secret
	otherSecret[0] ^= 1
	otherLink := linkA
	otherLink[0] ^= 1
	flipped := bytes.Clone(sealed)
	flipped[len(flipped)/2] ^= 1
	version := bytes.Clone(sealed)
	version[0] = 2
	for name, c := range map[string]struct {
		secret Secret
		link   ID
		sealed []byte
	}{
		"another secret":  {otherSecret, linkA, sealed},
		"another link ID": {secret, otherLink, sealed},
		"a flipped byte":  {secret, linkA, flipped},
		"version 2":       {secret, linkA, version},
		"short":           {secret, linkA, sealed[:sealOverhead-1]},
	} {
		if _, err := OpenRedeem(c.secret, c.link, c.sealed); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: got %v, want ErrDecrypt", name, err)
		}
	}

	// A body naming one key but signed by another.
	other := newSigner(t)
	r.V, r.Sign = Version, s.PublicKey()
	b, _ := json.Marshal(r)
	forged, err := sealRecord(secret, linkA, Record{Body: b, Sig: other.Sign(redeemDomain, b)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRedeem(secret, linkA, forged); !errors.Is(err, ErrBadSignature) {
		t.Errorf("signed by a key other than its Sign: %v", err)
	}
	// A body for another link, sealed under this link's key.
	r.Link = otherLink
	b, _ = json.Marshal(r)
	wrong, err := sealRecord(secret, linkA, Record{Body: b, Sig: s.Sign(redeemDomain, b)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRedeem(secret, linkA, wrong); !errors.Is(err, ErrWrongLink) {
		t.Errorf("body of another link: %v", err)
	}
	if _, err := OpenRedeem(secret, linkA, make([]byte, MaxSealedRedeem+1)); !errors.Is(err, ErrMalformed) {
		t.Errorf("sealed over 2 KiB: %v", err)
	}
	// A maximal body still seals within the cap.
	if n := sealOverhead + len(`{"body":"","sig":""}`) + (MaxBody+2)/3*4 + 88; n > MaxSealedRedeem {
		t.Errorf("a sealed redemption of a maximal body takes %d bytes", n)
	}
}

func TestSealKeyLayout(t *testing.T) {
	// The seal key is HKDF(secret, salt = link, info = the domain); a seal
	// under a key built from that layout opens.
	secret := Secret(fill(0x62))
	s := devicekey.NewSigner(fill(0x52))
	sealed, err := SealRedeem(secret, s, Redeem{Link: linkA, CreatedAt: t0})
	if err != nil {
		t.Fatal(err)
	}
	key, err := hkdf.Key(sha256.New, secret[:], linkA[:], "falar-xlink-redeem-seal-v1", 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	if sealed[0] != 0x01 {
		t.Fatalf("version byte %#x", sealed[0])
	}
	plain, err := gcm.Open(nil, sealed[1:13], sealed[13:], []byte("falar-xlink-redeem-seal-v1"))
	if err != nil {
		t.Fatal(err)
	}
	var rec Record
	if err := json.Unmarshal(plain, &rec); err != nil || !ed25519.Verify(s.PublicKey(), wire.Domain("falar-xlink-redeem-v1", rec.Body), rec.Sig) {
		t.Fatalf("plaintext %s: %v", plain, err)
	}
}

func TestParseFingerprint(t *testing.T) {
	const fp = "7K0QD-4M1ZX-ABCDE-01TVW"
	for _, typed := range []string{fp, strings.ToLower(fp), strings.ReplaceAll(fp, "-", ""), " " + strings.ReplaceAll(fp, "-", " ") + " ",
		strings.ReplaceAll(strings.ReplaceAll(fp, "0", "O"), "1", "l")} {
		if got, err := ParseFingerprint(typed); err != nil || got != fp {
			t.Errorf("%q: %q %v", typed, got, err)
		}
	}
	for _, bad := range []string{"", fp[:22], fp + "A", "UUUUU-UUUUU-UUUUU-UUUUU"} {
		if _, err := ParseFingerprint(bad); !errors.Is(err, ErrFingerprintFormat) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	h := FingerprintHash(fp)
	if !IsFingerprintHash(h) || IsFingerprintHash(fp) || len(h) != 66 || h != FingerprintHash(strings.ToLower(fp)) ||
		h == FingerprintHash("8"+fp[1:]) {
		t.Errorf("hash %q", h)
	}
}
