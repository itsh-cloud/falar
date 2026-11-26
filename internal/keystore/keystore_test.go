package keystore_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/protocol/devicekey"
)

var now = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

func newKeys(t *testing.T) keystore.Keys {
	t.Helper()
	seed, err := devicekey.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := enc.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return keystore.Keys{Seed: seed, Enc: []keystore.StoredEnc{{Key: b, Created: now}}}
}

func store(t *testing.T) keystore.FileStore {
	return keystore.FileStore{Path: filepath.Join(t.TempDir(), "falar", "keys.json")}
}

func writeFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // WriteFile's mode is subject to umask
		t.Fatal(err)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	s := store(t)
	k, _, err := newKeys(t).Rotate(now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Save(k); err != nil {
		t.Fatalf("Save: %v", err)
	}
	fi, err := os.Stat(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v, want 0600", fi.Mode().Perm())
	}
	di, err := os.Stat(filepath.Dir(s.Path))
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v, want 0700", di.Mode().Perm())
	}

	data, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := k.Seed.MarshalText()
	if !bytes.HasPrefix(data, []byte(`{"v":1,"seed":"`+string(seed)+`","enc":[`)) {
		t.Fatalf("file format: %s", data)
	}
	if n := strings.Count(string(data), `"retired"`); n != 1 {
		t.Fatalf("%d retired fields, want 1 (the current key has none): %s", n, data)
	}

	got, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Seed != k.Seed || len(got.Enc) != 2 {
		t.Fatalf("loaded %+v", got)
	}
	for i := range k.Enc {
		if !bytes.Equal(got.Enc[i].Key, k.Enc[i].Key) || !got.Enc[i].Created.Equal(k.Enc[i].Created) || !got.Enc[i].Retired.Equal(k.Enc[i].Retired) {
			t.Fatalf("entry %d: got %+v, want %+v", i, got.Enc[i], k.Enc[i])
		}
	}
	want, _ := k.Current()
	cur, err := got.Current()
	if err != nil || !bytes.Equal(cur.Public(), want.Public()) {
		t.Fatalf("Current after load: %v", err)
	}

	// Saving again replaces the file.
	k2, _, _ := got.Rotate(now.Add(2 * time.Hour))
	if err := s.Save(k2); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Load(); err != nil || len(got.Enc) != 3 {
		t.Fatalf("second Load: %d entries, %v", len(got.Enc), err)
	}
}

func TestLoadRejectsGroupReadable(t *testing.T) {
	s := store(t)
	if err := s.Save(newKeys(t)); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o601, 0o700 | 0o010} {
		if err := os.Chmod(s.Path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Load(); !errors.Is(err, keystore.ErrInsecurePerms) {
			t.Errorf("mode %v: err = %v, want ErrInsecurePerms", mode, err)
		}
	}
	if err := os.Chmod(s.Path, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err != nil {
		t.Errorf("mode 0400: %v", err)
	}
}

func TestLoadRejectsSymlink(t *testing.T) {
	s := store(t)
	target := filepath.Join(t.TempDir(), "real.json")
	real := keystore.FileStore{Path: target}
	if err := real.Save(newKeys(t)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, s.Path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); !errors.Is(err, keystore.ErrInsecurePerms) {
		t.Fatalf("err = %v, want ErrInsecurePerms", err)
	}
}

func TestLoadRejectsNonRegular(t *testing.T) {
	s := store(t)
	if err := os.MkdirAll(s.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); !errors.Is(err, keystore.ErrInsecurePerms) {
		t.Fatalf("directory: err = %v, want ErrInsecurePerms", err)
	}
	// A FIFO must be refused without blocking on open.
	fifo := filepath.Join(filepath.Dir(s.Path), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (keystore.FileStore{Path: fifo}).Load(); !errors.Is(err, keystore.ErrInsecurePerms) {
		t.Fatalf("fifo: err = %v, want ErrInsecurePerms", err)
	}
}

func TestLoadRejectsOversize(t *testing.T) {
	s := store(t)
	writeFile(t, s.Path, bytes.Repeat([]byte(" "), keystore.MaxFile+1), 0o600)
	if _, err := s.Load(); !errors.Is(err, keystore.ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestLoadRejectsCorrupt(t *testing.T) {
	s := store(t)
	if err := s.Save(newKeys(t)); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	two := newKeys(t)
	two.Enc = append(two.Enc, newKeys(t).Enc[0]) // two current keys
	twoJSON, _ := json.Marshal(two)
	twoFile := strings.Replace(string(twoJSON), `{"seed"`, `{"v":1,"seed"`, 1)
	for name, data := range map[string]string{
		"empty":         "",
		"not json":      "keys",
		"version 2":     strings.Replace(string(good), `{"v":1,`, `{"v":2,`, 1),
		"no version":    strings.Replace(string(good), `"v":1,`, "", 1),
		"unknown field": strings.TrimSuffix(string(good), "}") + `,"x":1}`,
		"trailing":      string(good) + "{}",
		"no keys":       strings.SplitN(string(good), `"enc":`, 2)[0] + `"enc":[]}`,
		"null keys":     strings.SplitN(string(good), `"enc":`, 2)[0] + `"enc":null}`,
		"bad key":       strings.SplitN(string(good), `"enc":`, 2)[0] + `"enc":[{"key":"AAAA","created":"2026-11-20T12:00:00Z"}]}`,
		"two current":   twoFile,
	} {
		writeFile(t, s.Path, []byte(data), 0o600)
		if _, err := s.Load(); !errors.Is(err, keystore.ErrCorrupt) {
			t.Errorf("%s: err = %v, want ErrCorrupt", name, err)
		}
	}
	if err := s.Save(two); !errors.Is(err, keystore.ErrCorrupt) {
		t.Errorf("Save with two current keys: err = %v, want ErrCorrupt", err)
	}
}

// TestLoadNotReencoded loads a key file in a form json.Marshal would not
// write, as a later encoder might: it is decoded strictly, not compared.
func TestLoadNotReencoded(t *testing.T) {
	s := store(t)
	k := newKeys(t)
	if err := s.Save(k); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, good, "", "  "); err != nil {
		t.Fatal(err)
	}
	escaped := strings.Replace(indented.String(), `"seed"`, `"\u0073eed"`, 1)
	writeFile(t, s.Path, []byte(escaped+"\n"), 0o600)
	got, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Seed != k.Seed || len(got.Enc) != 1 || !bytes.Equal(got.Enc[0].Key, k.Enc[0].Key) {
		t.Fatal("loaded keys differ")
	}
}

func TestLoadMissing(t *testing.T) {
	if _, err := store(t).Load(); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestRotateKeepsOldForLookup(t *testing.T) {
	k := newKeys(t)
	old, err := k.Current()
	if err != nil {
		t.Fatal(err)
	}
	rotated, fresh, err := k.Rotate(now.Add(time.Hour))
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	cur, err := rotated.Current()
	if err != nil || !bytes.Equal(cur.Public(), fresh.Public()) {
		t.Fatalf("Current is not the new key: %v", err)
	}
	if bytes.Equal(fresh.Public(), old.Public()) {
		t.Fatal("Rotate reused the old key")
	}
	if len(rotated.Enc) != 2 || !rotated.Enc[0].Retired.Equal(now.Add(time.Hour)) || !rotated.Enc[1].Created.Equal(now.Add(time.Hour)) {
		t.Fatalf("rotated entries %+v", rotated.Enc)
	}
	for _, want := range []*devicekey.EncKey{old, fresh} {
		got, ok := rotated.Lookup(want.Public().KeyID())
		if !ok || !bytes.Equal(got.Public(), want.Public()) {
			t.Fatalf("Lookup(%x) = %v", want.Public().KeyID(), ok)
		}
	}
	if _, ok := rotated.Lookup(devicekey.KeyID{1}); ok {
		t.Fatal("Lookup of an unknown ID succeeded")
	}
	if _, _, err := k.Rotate(time.Time{}); err == nil {
		t.Fatal("Rotate at the zero time succeeded")
	}
}

func TestRotateDoesNotMutateReceiver(t *testing.T) {
	k := newKeys(t)
	spare := make([]keystore.StoredEnc, 1, 4) // spare capacity must not be shared with the copy
	copy(spare, k.Enc)
	k.Enc = spare
	before := bytes.Clone(k.Enc[0].Key)
	rotated, _, err := k.Rotate(now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(k.Enc) != 1 || !k.Enc[0].Retired.IsZero() || !bytes.Equal(k.Enc[0].Key, before) {
		t.Fatalf("receiver changed: %+v", k.Enc)
	}
	rotated.Enc[0].Key[0] ^= 1
	if !bytes.Equal(k.Enc[0].Key, before) {
		t.Fatal("rotated copy shares key bytes with the receiver")
	}
	if full := k.Enc[:2]; !full[1].Created.IsZero() {
		t.Fatal("Rotate wrote into the receiver's spare capacity")
	}
}

func keyID(t *testing.T, e keystore.StoredEnc) devicekey.KeyID {
	t.Helper()
	k, err := devicekey.ParseEncKey(e.Key)
	if err != nil {
		t.Fatal(err)
	}
	return k.Public().KeyID()
}

func TestWithoutDropsChosenRetired(t *testing.T) {
	const day = 24 * time.Hour
	k := newKeys(t)
	k, _, _ = k.Rotate(now.Add(-8 * day))
	k, _, _ = k.Rotate(now.Add(-7 * day))
	if len(k.Enc) != 3 {
		t.Fatalf("%d entries", len(k.Enc))
	}
	first, cur := keyID(t, k.Enc[0]), keyID(t, k.Enc[2])
	dropped := k.Enc[0]

	w := k.Without(func(id devicekey.KeyID) bool { return id == first })
	if len(w.Enc) != 2 || !bytes.Equal(w.Enc[0].Key, k.Enc[1].Key) || !w.Enc[1].Retired.IsZero() {
		t.Fatalf("entries %+v", w.Enc)
	}
	if _, ok := w.Lookup(first); ok {
		t.Fatal("dropped key still found")
	}
	if len(k.Enc) != 3 || !bytes.Equal(k.Enc[0].Key, dropped.Key) {
		t.Fatal("Without mutated the receiver")
	}
	w.Enc[0].Key[0] ^= 1
	if bytes.Equal(w.Enc[0].Key, k.Enc[1].Key) {
		t.Fatal("Without shares key bytes with the receiver")
	}
	// The current key is kept whatever drop says.
	if all := k.Without(func(devicekey.KeyID) bool { return true }); len(all.Enc) != 1 || keyID(t, all.Enc[0]) != cur {
		t.Fatalf("kept %+v", all.Enc)
	}
}

func TestSaveLeavesNoTempFiles(t *testing.T) {
	s := store(t)
	for range 3 {
		if err := s.Save(newKeys(t)); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(s.Path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "keys.json" {
		t.Fatalf("directory holds %v", entries)
	}

	// A failed rename cleans up too.
	blocked := keystore.FileStore{Path: filepath.Join(t.TempDir(), "keys.json")}
	if err := os.MkdirAll(filepath.Join(blocked.Path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := blocked.Save(newKeys(t)); err == nil {
		t.Fatal("Save over a non-empty directory succeeded")
	}
	entries, _ = os.ReadDir(filepath.Dir(blocked.Path))
	if len(entries) != 1 || entries[0].Name() != "keys.json" {
		t.Fatalf("directory holds %v after a failed Save", entries)
	}
}

func TestSaveRejectsWritableDir(t *testing.T) {
	s := store(t)
	if err := s.Save(newKeys(t)); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(s.Path)
	for _, mode := range []os.FileMode{0o770, 0o720, 0o702, 0o777} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if err := s.Save(newKeys(t)); !errors.Is(err, keystore.ErrInsecurePerms) {
			t.Errorf("Save in a %v directory: err = %v, want ErrInsecurePerms", mode, err)
		}
		if _, err := s.Load(); !errors.Is(err, keystore.ErrInsecurePerms) {
			t.Errorf("Load from a %v directory: err = %v, want ErrInsecurePerms", mode, err)
		}
	}
	// Readable by others is fine; the file itself is private.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(newKeys(t)); err != nil {
		t.Fatalf("Save in a 0755 directory: %v", err)
	}
	if _, err := s.Load(); err != nil {
		t.Fatalf("Load from a 0755 directory: %v", err)
	}
}

func TestSaveRemovesStaleTemp(t *testing.T) {
	s := store(t)
	dir := filepath.Dir(s.Path)
	stale := filepath.Join(dir, ".keys.json.123456.tmp")
	other := filepath.Join(dir, ".other.json.123456.tmp")
	writeFile(t, stale, []byte("old keys"), 0o600)
	writeFile(t, other, []byte("not ours"), 0o600)
	if err := s.Save(newKeys(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale temporary file still there: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("unrelated file removed: %v", err)
	}
}

func TestSaveKeepsSiblingStoreTemp(t *testing.T) {
	s := store(t)
	dir := filepath.Dir(s.Path)
	// A store at keys.json.v2.json names its temporary files like this.
	sibling := filepath.Join(dir, ".keys.json.v2.json.123456.tmp")
	notDigits := filepath.Join(dir, ".keys.json.12x4.tmp")
	empty := filepath.Join(dir, ".keys.json..tmp")
	own := filepath.Join(dir, ".keys.json.987654.tmp")
	for _, p := range []string{sibling, notDigits, empty, own} {
		writeFile(t, p, []byte("keys"), 0o600)
	}
	// A name os.CreateTemp itself picks for the store's pattern.
	f, err := os.CreateTemp(dir, ".keys.json.*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := s.Save(newKeys(t)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{sibling, notDigits, empty} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s removed: %v", filepath.Base(p), err)
		}
	}
	for _, p := range []string{own, f.Name()} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("own stale temporary file %s kept: %v", filepath.Base(p), err)
		}
	}
}

func TestNewJoinKey(t *testing.T) {
	k := newKeys(t)
	old, err := k.Current()
	if err != nil {
		t.Fatal(err)
	}
	seed := k.Seed
	pub, err := k.NewJoinKey()
	if err != nil {
		t.Fatal(err)
	}
	cur, err := k.Current()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cur.Public(), pub) || bytes.Equal(pub, old.Public()) {
		t.Fatal("the current key is not the new join key")
	}
	if len(k.Enc) != 1 || k.Seed != seed {
		t.Fatalf("%d keys after replacing the current one", len(k.Enc))
	}
	if _, ok := k.Lookup(old.Public().KeyID()); ok {
		t.Fatal("the replaced key is still stored")
	}
}
