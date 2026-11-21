package filecrypt_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"falar.dev/falar/protocol/filecrypt"
)

func encrypt(t *testing.T, plain []byte, name string) ([]byte, filecrypt.Ref) {
	t.Helper()
	ct, ref, err := filecrypt.Encrypt(bytes.NewReader(plain), name)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	return ct, ref
}

func TestRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 4096, 100003} {
		plain := make([]byte, n)
		rand.Read(plain)
		ct, ref := encrypt(t, plain, "report.pdf")
		if len(ct) != n+filecrypt.Overhead {
			t.Fatalf("len(ct) = %d, want %d", len(ct), n+filecrypt.Overhead)
		}
		if ref.Name != "report.pdf" || ref.Size != int64(n) || ref.BlobID != "" {
			t.Fatalf("ref = %+v", ref)
		}
		if ref.SHA256 != filecrypt.Hash(sha256.Sum256(ct)) {
			t.Fatal("ref.SHA256 is not the ciphertext hash")
		}
		if err := ref.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		got, err := filecrypt.Decrypt(ct, ref)
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatal("plaintext mismatch")
		}
	}

	// A fresh key and nonce per file.
	_, a := encrypt(t, []byte("same"), "a")
	_, b := encrypt(t, []byte("same"), "a")
	if a.Key == b.Key || a.SHA256 == b.SHA256 {
		t.Fatal("two encryptions share a key or ciphertext")
	}

	// The name passes through SafeName.
	_, ref := encrypt(t, []byte("x"), "../../etc/passwd")
	if ref.Name != "passwd" {
		t.Fatalf("Name = %q, want passwd", ref.Name)
	}
	if _, _, err := filecrypt.Encrypt(bytes.NewReader(nil), ".."); !errors.Is(err, filecrypt.ErrBadName) {
		t.Fatalf("Encrypt with bad name: %v, want ErrBadName", err)
	}
}

func TestRefJSON(t *testing.T) {
	_, ref := encrypt(t, []byte("hello"), "a.txt")
	b, err := json.Marshal(ref)
	if err != nil {
		t.Fatal(err)
	}
	var got filecrypt.Ref
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got != ref {
		t.Fatal("JSON round trip changed the ref")
	}
	if !strings.Contains(string(b), `"sha256":"`+hex.EncodeToString(ref.SHA256[:])+`"`) {
		t.Fatalf("sha256 is not lowercase hex: %s", b)
	}

	var k filecrypt.Key
	var h filecrypt.Hash
	good := strings.Repeat("A", 43) + "="
	if err := k.UnmarshalText([]byte(good)); err != nil {
		t.Fatalf("canonical key text rejected: %v", err)
	}
	for _, bad := range []string{"", strings.Repeat("A", 43), strings.Repeat("A", 42) + "B=", strings.Repeat("A", 48), strings.Repeat("_", 43) + "="} {
		if err := k.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("key text %q accepted", bad)
		}
	}
	for _, bad := range []string{"", strings.Repeat("0", 63), strings.Repeat("0", 65), strings.Repeat("A", 64), strings.Repeat("g", 64)} {
		if err := h.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("hash text %q accepted", bad)
		}
	}
}

// zeroReader yields n zero bytes without allocating them up front.
type zeroReader struct{ n int64 }

func (z *zeroReader) Read(p []byte) (int, error) {
	if z.n == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > z.n {
		p = p[:z.n]
	}
	clear(p)
	z.n -= int64(len(p))
	return len(p), nil
}

func TestEncryptExactlyMaxSize(t *testing.T) {
	ct, ref, err := filecrypt.Encrypt(&zeroReader{n: filecrypt.MaxSize}, "big.bin")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if ref.Size != filecrypt.MaxSize {
		t.Fatalf("Size = %d", ref.Size)
	}
	if _, err := filecrypt.Decrypt(ct, ref); err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
}

func TestEncryptTooLarge(t *testing.T) {
	r := &zeroReader{n: 1 << 40}
	_, _, err := filecrypt.Encrypt(r, "huge.bin")
	if !errors.Is(err, filecrypt.ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if read := int64(1<<40) - r.n; read > filecrypt.MaxSize+1 {
		t.Fatalf("read %d bytes, want at most MaxSize+1", read)
	}
	if _, _, err := filecrypt.Encrypt(&zeroReader{n: filecrypt.MaxSize + 1}, "big.bin"); !errors.Is(err, filecrypt.ErrTooLarge) {
		t.Fatalf("MaxSize+1: err = %v, want ErrTooLarge", err)
	}
}

func TestDecryptHashMismatch(t *testing.T) {
	ct, ref := encrypt(t, []byte("payload"), "a")
	ct[len(ct)-1] ^= 1
	if _, err := filecrypt.Decrypt(ct, ref); !errors.Is(err, filecrypt.ErrHashMismatch) {
		t.Fatalf("err = %v, want ErrHashMismatch", err)
	}
}

func TestDecryptWrongKey(t *testing.T) {
	ct, ref := encrypt(t, []byte("payload"), "a")
	_, other := encrypt(t, []byte("payload"), "a")
	ref.Key = other.Key
	if _, err := filecrypt.Decrypt(ct, ref); !errors.Is(err, filecrypt.ErrDecrypt) {
		t.Fatalf("err = %v, want ErrDecrypt", err)
	}
}

func TestDecryptShortInput(t *testing.T) {
	_, ref := encrypt(t, nil, "empty")
	for n := 0; n < filecrypt.Overhead; n++ {
		ct := make([]byte, n)
		r := ref
		r.SHA256 = sha256.Sum256(ct)
		if _, err := filecrypt.Decrypt(ct, r); err == nil {
			t.Fatalf("%d-byte input accepted", n)
		}
		// A ref claiming a negative size must not reach the length arithmetic.
		r.Size = -int64(filecrypt.Overhead - n)
		if _, err := filecrypt.Decrypt(ct, r); !errors.Is(err, filecrypt.ErrBadRef) {
			t.Fatalf("negative size: err = %v, want ErrBadRef", err)
		}
	}
}

func TestDecryptWrongVersion(t *testing.T) {
	ct, ref := encrypt(t, []byte("payload"), "a")
	ct[0] = 0x02
	ref.SHA256 = sha256.Sum256(ct)
	if _, err := filecrypt.Decrypt(ct, ref); !errors.Is(err, filecrypt.ErrDecrypt) {
		t.Fatalf("err = %v, want ErrDecrypt", err)
	}
}

func TestDecryptSizeMismatch(t *testing.T) {
	ct, ref := encrypt(t, []byte("payload"), "a")
	for _, d := range []int64{-1, 1} {
		r := ref
		r.Size += d
		if _, err := filecrypt.Decrypt(ct, r); !errors.Is(err, filecrypt.ErrHashMismatch) {
			t.Fatalf("size %+d: err = %v, want ErrHashMismatch", d, err)
		}
	}
	r := ref
	r.Size = filecrypt.MaxSize + 1
	if _, err := filecrypt.Decrypt(ct, r); !errors.Is(err, filecrypt.ErrBadRef) {
		t.Fatalf("oversize ref: err = %v, want ErrBadRef", err)
	}
}

func TestValidate(t *testing.T) {
	_, ref := encrypt(t, []byte("x"), "a.txt")
	for _, mod := range []func(*filecrypt.Ref){
		func(r *filecrypt.Ref) { r.Name = "" },
		func(r *filecrypt.Ref) { r.Name = "dir/a.txt" },
		func(r *filecrypt.Ref) { r.Size = -1 },
		func(r *filecrypt.Ref) { r.Size = filecrypt.MaxSize + 1 },
	} {
		r := ref
		mod(&r)
		if err := r.Validate(); !errors.Is(err, filecrypt.ErrBadRef) {
			t.Errorf("ref %+v: err = %v, want ErrBadRef", r, err)
		}
	}
}

func TestRefBadBlobIDRejected(t *testing.T) {
	_, ref := encrypt(t, []byte("x"), "a.txt")
	for _, id := range []string{"a b", "a\xffb", "blob/1", "<x>", strings.Repeat("b", 65)} {
		r := ref
		r.BlobID = id
		if err := r.Validate(); !errors.Is(err, filecrypt.ErrBadRef) {
			t.Errorf("blob ID %q: err = %v, want ErrBadRef", id, err)
		}
	}
	ref.BlobID = "blob_01-AZ"
	if err := ref.Validate(); err != nil {
		t.Fatalf("token blob ID: %v", err)
	}
}

// TestSafeNameFrozenTable checks that file names use the frozen character
// set of device names, private use and surrogate code points included.
func TestSafeNameFrozenTable(t *testing.T) {
	for _, in := range []string{"a\ue000.txt", "a\U000F0000.txt", "a\u0890.txt"} {
		if got, err := filecrypt.SafeName(in); !errors.Is(err, filecrypt.ErrBadName) {
			t.Errorf("SafeName(%+q) = %q, %v; want ErrBadName", in, got, err)
		}
	}
	if _, err := filecrypt.SafeName("a\u2065.txt"); err != nil {
		t.Errorf("unassigned code point: %v", err)
	}
}

func TestSafeName(t *testing.T) {
	ok := []struct{ in, want string }{
		{"../../etc/passwd", "passwd"},
		{"report.pdf", "report.pdf"},
		{"/abs/path/a b.txt", "a b.txt"},
		{"dir/", "dir"},
		{"Gr\u00fc\u00dfe.txt", "Gr\u00fc\u00dfe.txt"},
		{strings.Repeat("a", 255), strings.Repeat("a", 255)},
	}
	for _, c := range ok {
		got, err := filecrypt.SafeName(c.in)
		if err != nil || got != c.want {
			t.Errorf("SafeName(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	bad := []string{
		"", ".", "..", "/", "//", "a\\b", "a\x00b", "x\u202e.txt", "a\xffb",
		"a\nb", "a\u2028b", "a\u2029b", "\u200b", "dir/..",
		strings.Repeat("a", 256), strings.Repeat("\u00e9", 128),
	}
	for _, in := range bad {
		if got, err := filecrypt.SafeName(in); !errors.Is(err, filecrypt.ErrBadName) {
			t.Errorf("SafeName(%q) = %q, %v; want ErrBadName", in, got, err)
		}
	}
}
