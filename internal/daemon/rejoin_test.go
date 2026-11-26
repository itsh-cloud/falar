package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

// rejoinNet is an account in which alpha plays a device that paired again;
// data is alpha's data directory.
func rejoinNet(t *testing.T, names ...string) (*testNet, string) {
	t.Helper()
	tn := newNet(t, names...)
	return tn, tn.nodes[0].dirs.Data
}

func oldDir(t *testing.T, data, name string) string {
	t.Helper()
	dir := filepath.Join(data, name)
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "keys", "keys.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func revokesOf(tn *testNet, id devicekey.ID) int {
	tn.relay.mu.Lock()
	defer tn.relay.mu.Unlock()
	n := 0
	for _, l := range tn.relay.links {
		if b, err := l.Body(); err == nil && revokes(b, id) {
			n++
		}
	}
	return n
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestRejoinRevokesOldID(t *testing.T) {
	t.Run("old ID in the chain", func(t *testing.T) {
		tn, data := rejoinNet(t, "alpha", "beta", "gamma")
		a, c := tn.nodes[0], tn.nodes[2]
		dir := oldDir(t, data, "rejoin-1764000000")
		if err := saveMetaJSON(a.d.store, MetaRejoinOld, RejoinOld{OldID: c.id, Dirs: []string{"rejoin-1764000000"},
			Genesis: tn.relay.chainState().Genesis()}); err != nil {
			t.Fatal(err)
		}
		a.d.rotationTick(bg)
		if _, ok := tn.relay.chainState().Device(c.id); ok {
			t.Fatal("the old ID is still active")
		}
		if exists(dir) {
			t.Fatal("the old state was not removed")
		}
		a.d.rotationTick(bg)
		if n := revokesOf(tn, c.id); n != 1 {
			t.Fatalf("%d revokes of the old ID", n)
		}
		if _, ok, _ := a.d.store.GetMeta(MetaRejoinOld); ok {
			t.Fatal("the rejoin record is still stored")
		}
	})
	t.Run("old ID absent", func(t *testing.T) {
		tn, data := rejoinNet(t, "alpha", "beta")
		a := tn.nodes[0]
		dir := oldDir(t, data, "rejoin-1764000001")
		absent := newSigner(t).ID()
		if err := saveMetaJSON(a.d.store, MetaRejoinOld, RejoinOld{OldID: absent, Dirs: []string{"rejoin-1764000001"}}); err != nil {
			t.Fatal(err)
		}
		a.d.rotationTick(bg)
		if !exists(dir) {
			t.Fatal("the old state was removed")
		}
		if ws := a.warnings(warnRejoinKept); len(ws) != 1 || ws[0].Subject != absent.String() {
			t.Fatalf("warnings %+v", ws)
		}
	})
	t.Run("carried targets and prior IDs", func(t *testing.T) {
		tn, _ := rejoinNet(t, "alpha", "beta", "gamma", "delta")
		a, b, c, dd := tn.nodes[0], tn.nodes[1], tn.nodes[2], tn.nodes[3]
		if err := saveMetaJSON(a.d.store, MetaRejoinOld, RejoinOld{OldID: c.id, Revoke: []devicekey.ID{dd.id}}); err != nil {
			t.Fatal(err)
		}
		if err := saveMetaJSON(a.d.store, MetaPriorIDs, []devicekey.ID{b.id}); err != nil {
			t.Fatal(err)
		}
		a.d.rotationTick(bg)
		st := tn.relay.chainState()
		for _, id := range []devicekey.ID{b.id, c.id, dd.id} {
			if _, ok := st.Device(id); ok {
				t.Fatalf("device %s is still active", id)
			}
		}
		if _, ok, _ := a.d.store.GetMeta(MetaPriorIDs); ok {
			t.Fatal("the prior IDs are still stored")
		}
	})
	t.Run("removes only rejoin directories", func(t *testing.T) {
		tn, data := rejoinNet(t, "alpha", "beta", "gamma")
		a, c := tn.nodes[0], tn.nodes[2]
		other := oldDir(t, data, "keys")
		target := t.TempDir()
		if err := os.Symlink(target, filepath.Join(data, "rejoin-1764000002")); err != nil {
			t.Fatal(err)
		}
		bad := oldDir(t, data, "rejoin-17a")
		if err := saveMetaJSON(a.d.store, MetaRejoinOld, RejoinOld{OldID: c.id,
			Dirs: []string{"keys", "../" + filepath.Base(data), "rejoin-1764000002", "rejoin-17a"}}); err != nil {
			t.Fatal(err)
		}
		a.d.rotationTick(bg)
		if !exists(other) || !exists(target) || !exists(bad) || !exists(filepath.Join(data, "rejoin-1764000002")) {
			t.Fatal("a directory a rejoin did not create was removed")
		}
	})
}

// TestRejoinStateOnStart checks what a device that paired again finds in
// the directories a rejoin leaves in place: its new database names no
// spooled file, so the spool is swept, and the files that landed in the
// session inboxes stay.
func TestRejoinStateOnStart(t *testing.T) {
	tn, data := rejoinNet(t, "alpha", "beta", "gamma")
	a, c := tn.nodes[0], tn.nodes[2]
	a.stop()
	if err := paths.EnsureDir(a.dirs.Spool()); err != nil {
		t.Fatal(err)
	}
	stale := writeFile(t, a.dirs.Spool(), randomHex(16)+"-0", []byte("old ciphertext"))
	session := filepath.Join(a.dirs.Inbox(), randomHex(16))
	if err := os.MkdirAll(session, 0o700); err != nil {
		t.Fatal(err)
	}
	landed := writeFile(t, session, "report.txt", []byte("landed"))
	partial := writeFile(t, session, ".falar-"+randomHex(8)+".part", []byte("partial"))
	dir := oldDir(t, data, "rejoin-1764000003")
	a.start()
	if err := saveMetaJSON(a.d.store, MetaRejoinOld, RejoinOld{OldID: c.id, Dirs: []string{"rejoin-1764000003"}}); err != nil {
		t.Fatal(err)
	}
	a.d.rotationTick(bg)
	eventually(t, "the old spool entry swept", func() bool { return !exists(stale) && !exists(partial) })
	if !exists(landed) {
		t.Fatal("a landed file was removed")
	}
	if exists(dir) {
		t.Fatal("the old state was not removed")
	}
}

func TestSettleRejoinInStop(t *testing.T) {
	tn, _ := rejoinNet(t, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	sa := a.register("/w")
	seq, _ := tn.head()
	ahead, err := chain.Append(tn.relay.chainState(), b.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: newEnc(t), Name: "delta", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.inject(a.id, b.seal(a, randomHex(16), sa.ID, 1, "claims ahead", seq+1, ahead.Hash()))
	eventually(t, "a claim stop", func() bool { return a.d.chain.Stops().Claims[b.id] != "" })
	if err := saveMetaJSON(a.d.store, MetaRejoinOld, RejoinOld{OldID: c.id}); err != nil {
		t.Fatal(err)
	}
	a.d.rotationTick(bg)
	if _, ok := tn.relay.chainState().Device(c.id); ok {
		t.Fatal("the old ID was not revoked in a stop")
	}
}

// keptKeyFile writes a key file of a new seed, or of seed when given, into
// the directory name under data, as a login that replaced it leaves it.
func keptKeyFile(t *testing.T, data, name string, seed *devicekey.Seed) string {
	t.Helper()
	dir := filepath.Join(data, name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	enc := newEncKey(t)
	b, err := enc.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	keys := keystore.Keys{Enc: []keystore.StoredEnc{{Key: b, Created: time.Now().UTC()}}}
	if seed != nil {
		keys.Seed = *seed
	} else if keys.Seed, err = devicekey.NewSeed(); err != nil {
		t.Fatal(err)
	}
	if err := (keystore.FileStore{Path: filepath.Join(dir, "keys.json")}).Save(keys); err != nil {
		t.Fatal(err)
	}
	return dir
}

// retainKey adds a retired key to n's keys and lists it in retained_keys.
func retainKey(t *testing.T, n *node) devicekey.KeyID {
	t.Helper()
	enc := newEncKey(t)
	b, err := enc.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	keys := n.d.currentKeys()
	keys.Enc = append(keys.Enc, keystore.StoredEnc{Key: b, Created: now, Retired: now})
	n.d.setKeys(keys)
	id := enc.Public().KeyID()
	if err := saveMetaJSON(n.d.store, MetaRetainedKeys, []string{keyName(id)}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRetainedKeysDeletedAfterPin(t *testing.T) {
	t.Run("pinned on another genesis", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta", "gamma")
		a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
		// gamma plays beta's old ID, revoked since.
		if _, err := a.d.revoke(bg, c.id); err != nil {
			t.Fatal(err)
		}
		eventually(t, "beta sees the revoke", func() bool { _, ok := b.d.chain.State().Device(c.id); return !ok })
		// beta's own genesis lost to alpha's.
		g, err := chain.NewGenesis(tn.account, newSigner(t), newEncKey(t).Public(), "beta", newSigner(t), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := b.d.store.RecordOwnLink(0, g); err != nil {
			t.Fatal(err)
		}
		if err := b.d.store.SetOwnLinkStatus(g.Hash(), store.OwnSuperseded); err != nil {
			t.Fatal(err)
		}
		oldSeed := c.keys.Seed
		gone := keptKeyFile(t, b.dirs.Data, KeysDirPrefix+"1764000000", &oldSeed)
		seed := a.keys.Seed
		kept := keptKeyFile(t, b.dirs.Data, KeysDirPrefix+"1764000001", &seed)
		empty := filepath.Join(b.dirs.Data, KeysDirPrefix+"1764000002")
		if err := os.Mkdir(empty, 0o700); err != nil {
			t.Fatal(err)
		}
		id := retainKey(t, b)
		b.d.settleRetained()
		if exists(empty) || strings.Contains(b.log.String(), "cannot read a kept key file") {
			t.Fatal("an empty kept key directory was not removed")
		}
		if exists(gone) || !exists(kept) {
			t.Fatalf("revoked key file removed %v, active one kept %v", !exists(gone), exists(kept))
		}
		if _, ok := b.d.currentKeys().Lookup(id); ok {
			t.Fatal("the retained key is kept")
		}
		if _, ok, _ := b.d.store.GetMeta(MetaRetainedKeys); ok {
			t.Fatal("the retained key list is kept")
		}
	})
	t.Run("pinned on its own genesis", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a := tn.nodes[0]
		dir := keptKeyFile(t, a.dirs.Data, KeysDirPrefix+"1764000000", nil)
		id := retainKey(t, a)
		a.d.settleRetained()
		if !exists(dir) {
			t.Fatal("the key file was removed")
		}
		if _, ok := a.d.currentKeys().Lookup(id); !ok {
			t.Fatal("the retained key was dropped")
		}
	})
}
