package devicekey_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"

	"falar.dev/falar/protocol/devicekey"
)

const idAlphabet = "abcdefghijklmnopqrstuvwxyz234567"

func newSeed(t *testing.T) devicekey.Seed {
	t.Helper()
	s, err := devicekey.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newEncKey(t *testing.T) *devicekey.EncKey {
	t.Helper()
	k, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSignerDeterministic(t *testing.T) {
	seed := newSeed(t)
	a, b := devicekey.NewSigner(seed), devicekey.NewSigner(seed)
	if a.ID() != b.ID() {
		t.Fatal("same seed gave different IDs")
	}
	if !bytes.Equal(a.PublicKey(), b.PublicKey()) {
		t.Fatal("same seed gave different keys")
	}
	if a.ID() != devicekey.IDFromSignKey(a.PublicKey()) {
		t.Fatal("ID() does not match IDFromSignKey(PublicKey())")
	}
	if bytes.Equal(a.PublicKey(), seed[:]) {
		t.Fatal("public key equals the seed")
	}
	c := devicekey.NewSigner(newSeed(t))
	if a.ID() == c.ID() {
		t.Fatal("different seeds gave the same ID")
	}
}

func TestIDTextRoundTrip(t *testing.T) {
	for range 50 {
		id := devicekey.NewSigner(newSeed(t)).ID()
		s := id.String()
		if len(s) != 26 {
			t.Fatalf("ID text %q has %d chars, want 26", s, len(s))
		}
		got, err := devicekey.ParseID(s)
		if err != nil || got != id {
			t.Fatalf("ParseID(%q) = %v, %v", s, got, err)
		}

		bad := []string{s[:25], s + "a", strings.ToUpper(s), s[:10] + "1" + s[11:], s[:10] + "=" + s[11:], ""}
		last := strings.IndexByte(idAlphabet, s[25])
		for _, bit := range []int{1, 2} {
			bad = append(bad, s[:25]+string(idAlphabet[last^bit]))
		}
		for _, b := range bad {
			if _, err := devicekey.ParseID(b); err == nil {
				t.Errorf("ParseID(%q) accepted non-canonical text of %q", b, s)
			}
		}
	}
}

func TestVerifyDomainSeparation(t *testing.T) {
	s := devicekey.NewSigner(newSeed(t))
	pub := s.PublicKey()
	msg := []byte("hello")
	sig := s.Sign("a", msg)
	if !devicekey.Verify(pub, "a", msg, sig) {
		t.Fatal("valid signature rejected")
	}
	if devicekey.Verify(pub, "b", msg, sig) {
		t.Fatal("signature verified under another domain")
	}
	flipped := bytes.Clone(msg)
	flipped[0] ^= 1
	if devicekey.Verify(pub, "a", flipped, sig) {
		t.Fatal("signature verified over a modified message")
	}
	if devicekey.Verify(pub, "ab", []byte("c"), s.Sign("a", []byte("bc"))) {
		t.Fatal("domain and message boundary is ambiguous")
	}
	if ed25519.Verify(pub, msg, sig) {
		t.Fatal("signature verified without the domain")
	}
}

func TestVerifyShortKeyNoPanic(t *testing.T) {
	s := devicekey.NewSigner(newSeed(t))
	msg := []byte("m")
	sig := s.Sign("d", msg)
	for _, n := range []int{0, 31, 33} {
		if devicekey.Verify(make([]byte, n), "d", msg, sig) {
			t.Errorf("%d-byte key verified", n)
		}
	}
	for _, n := range []int{0, 63, 65} {
		if devicekey.Verify(s.PublicKey(), "d", msg, make([]byte, n)) {
			t.Errorf("%d-byte signature verified", n)
		}
	}
	if devicekey.Verify(s.PublicKey(), "d", msg, sig[:63]) {
		t.Error("truncated signature verified")
	}
	if devicekey.Verify(nil, "d", msg, nil) {
		t.Error("nil key and signature verified")
	}
}

func TestValidSignKey(t *testing.T) {
	if !devicekey.ValidSignKey(devicekey.NewSigner(newSeed(t)).PublicKey()) {
		t.Fatal("generated key rejected")
	}
	if devicekey.ValidSignKey(make([]byte, 31)) || devicekey.ValidSignKey(make([]byte, 33)) || devicekey.ValidSignKey(nil) {
		t.Fatal("wrong-length key accepted")
	}
	smallOrder := []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	}
	for _, h := range smallOrder {
		k, _ := hex.DecodeString(h)
		if devicekey.ValidSignKey(k) {
			t.Errorf("small-order key %s accepted", h)
		}
		k[31] |= 0x80
		if devicekey.ValidSignKey(k) {
			t.Errorf("small-order key %s with top bit set accepted", h)
		}
	}
}

func TestVerifyRejectsSmallOrderR(t *testing.T) {
	identity := make([]byte, 32)
	identity[0] = 1
	msg := []byte("any message")
	sig := append(bytes.Clone(identity), make([]byte, 32)...) // R = identity, S = 0
	if !ed25519.Verify(identity, append([]byte("d\x00"), msg...), sig) {
		t.Fatal("crypto/ed25519 rejects the identity signature; the test premise is gone")
	}
	if devicekey.Verify(identity, "d", msg, sig) {
		t.Fatal("signature with an identity R verified")
	}
	sig[31] |= 0x80
	if devicekey.Verify(identity, "d", msg, sig) {
		t.Fatal("signature with a sign-flipped identity R verified")
	}
}

// TestVerifyRejectsSmallOrderKey forges a signature under an encoding of
// the identity point: [k]A is the identity for every k, so R = [s]B with
// S = s verifies any message under the cofactorless equation, and R is of
// large order, so only the key check refuses it.
func TestVerifyRejectsSmallOrderKey(t *testing.T) {
	seed := bytes.Repeat([]byte{0x31}, ed25519.SeedSize)
	h := sha512.Sum512(seed)
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	order, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	le := slices.Clone(h[:32])
	slices.Reverse(le)
	sc := new(big.Int).Mod(new(big.Int).SetBytes(le), order).FillBytes(make([]byte, 32))
	slices.Reverse(sc)
	sig := slices.Concat(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), sc)

	msg := []byte("forged")
	for _, k := range []string{
		"0100000000000000000000000000000000000000000000000000000000000000",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		pub, _ := hex.DecodeString(k)
		if !ed25519.Verify(pub, append([]byte("d\x00"), msg...), sig) {
			t.Fatalf("key %s: crypto/ed25519 rejects the forgery; the test premise is gone", k)
		}
		if devicekey.Verify(pub, "d", msg, sig) {
			t.Errorf("key %s: forgery verified", k)
		}
	}
}

// withX25519 returns pub with its X25519 half replaced by u, given as
// little-endian hex.
func withX25519(t *testing.T, pub devicekey.EncPublic, u string) devicekey.EncPublic {
	t.Helper()
	b, err := hex.DecodeString(u)
	if err != nil || len(b) != 32 {
		t.Fatalf("bad u %s", u)
	}
	out := bytes.Clone(pub)
	copy(out[len(out)-32:], b)
	return out
}

func TestEncPublicRejectsLowOrderX25519(t *testing.T) {
	pub := newEncKey(t).Public()
	for _, u := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000", // u = 0
		"0100000000000000000000000000000000000000000000000000000000000000", // u = 1
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", // order 8
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", // order 8
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // u = p - 1
	} {
		bad := withX25519(t, pub, u)
		if _, err := hpke.MLKEM768X25519().NewPublicKey(bad); err != nil {
			t.Fatalf("u %s: the KEM itself refuses it: %v", u, err)
		}
		if _, err := bad.HPKE(); err == nil {
			t.Errorf("low-order u %s accepted", u)
		}
	}
}

func TestEncPublicRejectsNonCanonicalX25519(t *testing.T) {
	pub := newEncKey(t).Public()
	if _, err := pub.HPKE(); err != nil {
		t.Fatalf("generated key: %v", err)
	}
	topBit := bytes.Clone(pub)
	topBit[len(topBit)-1] |= 0x80
	for name, bad := range map[string]devicekey.EncPublic{
		"top bit set": topBit,
		"u = p":       withX25519(t, pub, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
		"u = p + 9":   withX25519(t, pub, "f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
		"u = 2^255-1": withX25519(t, pub, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
	} {
		if _, err := bad.HPKE(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// u = 9, the base point, and u = p - 2 are canonical and of large order.
	for _, u := range []string{
		"0900000000000000000000000000000000000000000000000000000000000000",
		"ebffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		if _, err := withX25519(t, pub, u).HPKE(); err != nil {
			t.Errorf("u %s: %v", u, err)
		}
	}
}

func TestEncKeyRoundTrip(t *testing.T) {
	k := newEncKey(t)
	b, err := k.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := devicekey.ParseEncKey(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.Public(), k2.Public()) {
		t.Fatal("parsed key has a different public key")
	}
	b[0] ^= 1
	if b2, _ := k.Bytes(); b2[0] == b[0] {
		t.Fatal("Bytes returns the key's internal storage")
	}

	other := newEncKey(t)
	if k.Public().Hash() == other.Public().Hash() || k.Public().KeyID() == other.Public().KeyID() {
		t.Fatal("two keys share a Hash or KeyID")
	}
	h, id := k.Public().Hash(), k.Public().KeyID()
	if !bytes.Equal(id[:], h[:8]) {
		t.Fatal("KeyID is not Hash()[:8]")
	}

	pub, err := k.Public().HPKE()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("info"), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := hpke.Open(k.HPKE(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("info"), ct)
	if err != nil || string(pt) != "secret" {
		t.Fatalf("Open = %q, %v", pt, err)
	}

	if _, err := (devicekey.EncPublic{1, 2, 3}).HPKE(); err == nil {
		t.Fatal("3-byte public key parsed")
	}
	if _, err := devicekey.ParseEncKey(make([]byte, 31)); err == nil {
		t.Fatal("31-byte private key parsed")
	}
}

// unmarshalString decodes s as a JSON string into v.
func unmarshalString(s string, v any) error {
	q, _ := json.Marshal(s)
	return json.Unmarshal(q, v)
}

func TestTextEncodings(t *testing.T) {
	seed := newSeed(t)
	id := devicekey.NewSigner(seed).ID()
	pub := newEncKey(t).Public()
	hash, keyID := pub.Hash(), pub.KeyID()

	roundTrip := func(name string, v, out any, want string) {
		t.Helper()
		j, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if string(j) != `"`+want+`"` {
			t.Fatalf("%s: JSON %s, want %q", name, j, want)
		}
		if err := json.Unmarshal(j, out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	var seed2 devicekey.Seed
	seedText := base64.StdEncoding.EncodeToString(seed[:])
	roundTrip("Seed", seed, &seed2, seedText)
	var id2 devicekey.ID
	roundTrip("ID", id, &id2, id.String())
	var hash2 devicekey.EncHash
	roundTrip("EncHash", hash, &hash2, hex.EncodeToString(hash[:]))
	var keyID2 devicekey.KeyID
	roundTrip("KeyID", keyID, &keyID2, hex.EncodeToString(keyID[:]))
	if seed2 != seed || id2 != id || hash2 != hash || keyID2 != keyID {
		t.Fatal("round trip changed a value")
	}

	// Seed text is 44 chars ending in one '='; the char before it carries 2 pad bits.
	b64 := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	padAlias := seedText[:42] + string(b64[strings.IndexByte(b64, seedText[42])^1]) + "="
	hashHex, keyIDHex := hex.EncodeToString(hash[:]), hex.EncodeToString(keyID[:])
	cases := []struct {
		name string
		v    any
		bad  []string
	}{
		{"Seed", new(devicekey.Seed), []string{
			base64.StdEncoding.EncodeToString(make([]byte, 31)),
			base64.StdEncoding.EncodeToString(make([]byte, 33)),
			seedText[:43],
			padAlias,
			seedText[:20] + "\n" + seedText[20:],
			base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 32)),
			"",
		}},
		{"ID", new(devicekey.ID), []string{id.String()[:25], strings.ToUpper(id.String()), ""}},
		{"EncHash", new(devicekey.EncHash), []string{hashHex[:62], hashHex + "00", strings.Repeat("AB", 32), strings.Repeat("g0", 32), ""}},
		{"KeyID", new(devicekey.KeyID), []string{keyIDHex[:14], keyIDHex + "00", "ABCDEF0123456789", "g000000000000000", ""}},
	}
	for _, c := range cases {
		for _, b := range c.bad {
			if err := unmarshalString(b, c.v); err == nil {
				t.Errorf("%s accepted %q", c.name, b)
			}
		}
	}
}

const fipsHelperEnv = "FALAR_DEVICEKEY_FIPS_HELPER"

// TestPackageLoadsUnderFIPSOnly runs TestFIPSOnlyHelper in a child process
// with GODEBUG=fips140=only, where X25519 is not available: loading the
// package and checking a key must fail with errors, not a panic.
func TestPackageLoadsUnderFIPSOnly(t *testing.T) {
	if runtime.GOOS == "js" || runtime.GOOS == "wasip1" || runtime.GOOS == "ios" {
		t.Skipf("cannot start a child process on %s", runtime.GOOS)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestFIPSOnlyHelper$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only", fipsHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	if bytes.Contains(out, []byte("panic")) || err != nil {
		t.Fatalf("child under fips140=only: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("--- PASS: TestFIPSOnlyHelper")) {
		t.Fatalf("helper did not run:\n%s", out)
	}
	t.Logf("%s", out)
}

func TestFIPSOnlyHelper(t *testing.T) {
	if os.Getenv(fipsHelperEnv) != "1" {
		t.Skip("run by TestPackageLoadsUnderFIPSOnly")
	}
	k, err := devicekey.GenerateEncKey()
	t.Logf("GenerateEncKey: %v", err)
	pub := devicekey.EncPublic(make([]byte, 1216))
	if err == nil {
		pub = k.Public()
	}
	_, err = pub.HPKE()
	if err == nil {
		t.Fatal("HPKE accepted a key under fips140=only; the X25519 check must fail closed")
	}
	t.Logf("HPKE: %v", err)
}

// TestVerifyRejectsSmallOrderRMixedKey isolates the small-order R check
// with a key that passes ValidSignKey: A' = [a]B + T8, T8 of order 8. When
// k = H(R || A' || M) mod L is a multiple of 8, [k]T8 vanishes, so R = the
// identity and S = k*a mod L satisfy the cofactorless equation
// [S]B = R + [k]A'.
func TestVerifyRejectsSmallOrderRMixedKey(t *testing.T) {
	base, ok := edDecode(mustHex(t, "5866666666666666666666666666666666666666666666666666666666666666"))
	if !ok {
		t.Fatal("base point does not decode")
	}
	t8, ok := edDecode(mustHex(t, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))
	if !ok {
		t.Fatal("order-8 point does not decode")
	}
	if !edEqual(edMul(big.NewInt(8), t8), edIdentity()) || edEqual(edMul(big.NewInt(4), t8), edIdentity()) {
		t.Fatal("T8 is not of order 8")
	}

	// a is the clamped scalar of a seed; [a]B must match crypto/ed25519's
	// public key, which checks the arithmetic above.
	seed := bytes.Repeat([]byte{0x41}, ed25519.SeedSize)
	h := sha512.Sum512(seed)
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	a := leInt(h[:32])
	if pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey); !bytes.Equal(edEncode(edMul(a, base)), pub) {
		t.Fatal("scalar multiplication disagrees with crypto/ed25519")
	}
	mixed := ed25519.PublicKey(edEncode(edAdd(edMul(a, base), t8)))
	if !devicekey.ValidSignKey(mixed) {
		t.Fatal("ValidSignKey rejects the mixed-order key")
	}

	r := edEncode(edIdentity())
	var msg []byte
	var k *big.Int
	for i := 0; ; i++ {
		msg = []byte("mixed " + strings.Repeat("x", i))
		d := sha512.Sum512(slices.Concat(r, mixed, []byte("d\x00"), msg))
		k = new(big.Int).Mod(leInt(d[:]), edL)
		if k.Bit(0) == 0 && k.Bit(1) == 0 && k.Bit(2) == 0 {
			break
		}
	}
	s := new(big.Int).Mod(new(big.Int).Mul(k, a), edL)
	sig := slices.Concat(r, leBytes(s))

	if !ed25519.Verify(mixed, append([]byte("d\x00"), msg...), sig) {
		t.Skip("crypto/ed25519 rejects the identity-R signature under a mixed-order key; the R check is not isolated by this test")
	}
	if devicekey.Verify(mixed, "d", msg, sig) {
		t.Fatal("signature with an identity R verified under a mixed-order key")
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
