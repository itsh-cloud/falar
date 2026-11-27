package keystore_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/xlink"
)

func newLink(t *testing.T) keystore.StoredLink {
	t.Helper()
	id, err := xlink.NewID()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := xlink.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	k := newKeys(t)
	return keystore.StoredLink{Link: id.String(), Seed: k.Seed, Enc: k.Enc, Secret: secret[:], Created: now}
}

func TestLinkKeysFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	ls := keystore.LinkStore{Path: filepath.Join(dir, "links.json")}
	if k, err := ls.Load(); err != nil || len(k.Links) != 0 {
		t.Fatalf("missing file: %+v %v", k, err)
	}
	a, b := newLink(t), newLink(t)
	b.Secret = nil
	k := keystore.LinkKeys{}.With(a).With(b)
	if err := ls.Save(k); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(ls.Path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode().Perm(), err)
	}
	got, err := ls.Load()
	if err != nil || len(got.Links) != 2 {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if g, ok := got.Get(a.Link); !ok || string(g.Secret) != string(a.Secret) || g.Seed != a.Seed || !g.Created.Equal(now) {
		t.Fatalf("link a: %+v %v", g, ok)
	}
	if g, ok := got.Get(b.Link); !ok || g.Secret != nil {
		t.Fatalf("link b: %+v %v", g, ok)
	}

	// A stale temporary file of each store survives a save of the other.
	keysTemp := filepath.Join(dir, ".keys.json.123.tmp")
	linksTemp := filepath.Join(dir, ".links.json.456.tmp")
	writeFile(t, keysTemp, []byte("x"), 0o600)
	if err := ls.Save(got.Without(b.Link)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keysTemp); err != nil {
		t.Fatalf("a save of links.json removed a temporary file of keys.json: %v", err)
	}
	writeFile(t, linksTemp, []byte("x"), 0o600)
	fs := keystore.FileStore{Path: filepath.Join(dir, "keys.json")}
	if err := fs.Save(newKeys(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(linksTemp); err != nil {
		t.Fatalf("a save of keys.json removed a temporary file of links.json: %v", err)
	}
	if got, err := ls.Load(); err != nil || len(got.Links) != 1 {
		t.Fatalf("after Without: %+v %v", got, err)
	}

	if err := os.Chmod(ls.Path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ls.Load(); !errors.Is(err, keystore.ErrInsecurePerms) {
		t.Fatalf("group-readable: %v", err)
	}
	if err := os.Chmod(ls.Path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "other.json")
	if err := os.Symlink(ls.Path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := (keystore.LinkStore{Path: link}).Load(); !errors.Is(err, keystore.ErrInsecurePerms) {
		t.Fatalf("symlink: %v", err)
	}
}

func TestLinkKeysRotatePrune(t *testing.T) {
	l := newLink(t)
	first, err := l.Current()
	if err != nil {
		t.Fatal(err)
	}
	r, second, err := l.Rotate(now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Enc) != 1 || len(r.Enc) != 2 {
		t.Fatalf("rotate changed the receiver or kept no old key: %d %d", len(l.Enc), len(r.Enc))
	}
	if cur, err := r.Current(); err != nil || cur.Public().KeyID() != second.Public().KeyID() {
		t.Fatalf("current after rotate: %v", err)
	}
	if _, ok := r.Lookup(first.Public().KeyID()); !ok {
		t.Fatal("the retired key is gone")
	}
	k := keystore.LinkKeys{}.With(r)
	kept := k.Prune(r.Link, func(devicekey.KeyID) bool { return false })
	if g, _ := kept.Get(r.Link); len(g.Enc) != 2 {
		t.Fatalf("prune dropping nothing: %d keys", len(g.Enc))
	}
	pruned := k.Prune(r.Link, func(id devicekey.KeyID) bool { return true })
	g, _ := pruned.Get(r.Link)
	if len(g.Enc) != 1 {
		t.Fatalf("prune dropping retired keys: %d keys", len(g.Enc))
	}
	if _, ok := g.Lookup(second.Public().KeyID()); !ok {
		t.Fatal("prune dropped the current key")
	}
	if g, _ := k.Get(r.Link); len(g.Enc) != 2 {
		t.Fatal("prune changed the receiver")
	}
	ls := keystore.LinkStore{Path: filepath.Join(t.TempDir(), "keys", "links.json")}
	dup := keystore.LinkKeys{Links: []keystore.StoredLink{r, r}}
	if err := ls.Save(dup); !errors.Is(err, keystore.ErrCorrupt) {
		t.Fatalf("a link twice: %v", err)
	}
}
