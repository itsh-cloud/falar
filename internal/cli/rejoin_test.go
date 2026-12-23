package cli

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"golang.org/x/sys/unix"
)

func right(sas string) (string, string) { return sas + "\n", sas }

// seeded is a relay whose account chain alpha (first) started.
func seeded(t *testing.T) (*cliRelay, *devicekey.Signer) {
	t.Helper()
	r := newCLIRelay(t)
	first := newSigner(t)
	r.seed(first)
	return r, first
}

// joined pairs the harness device into the account, approved by first.
func joined(t *testing.T, r *cliRelay, h *harness, first *devicekey.Signer) {
	t.Helper()
	if code, out := h.run(joinerInput(r, first, right), "login", "--name", "laptop"); code != 0 || !h.pinned() {
		t.Fatalf("join: %d\n%s", code, out)
	}
}

// deviceID is the ID of the harness device's stored keys.
func deviceID(t *testing.T, h *harness) devicekey.ID {
	t.Helper()
	keys, err := keystore.FileStore{Path: h.dirs.KeysFile()}.Load()
	if err != nil {
		t.Fatal(err)
	}
	return devicekey.NewSigner(keys.Seed).ID()
}

func deviceSigner(t *testing.T, h *harness) *devicekey.Signer {
	t.Helper()
	keys, err := keystore.FileStore{Path: h.dirs.KeysFile()}.Load()
	if err != nil {
		t.Fatal(err)
	}
	return devicekey.NewSigner(keys.Seed)
}

// rejoinDirs lists the directories rejoins created.
func rejoinDirs(t *testing.T, h *harness) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(h.dirs.Data, daemon.RejoinDirPrefix+"*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func storedRejoin(t *testing.T, h *harness) *daemon.RejoinOld {
	t.Helper()
	old, err := loadRejoinOld(h.store())
	if err != nil {
		t.Fatal(err)
	}
	return old
}

func setRejoin(t *testing.T, h *harness, old daemon.RejoinOld) {
	t.Helper()
	if err := saveMeta(h.store(), daemon.MetaRejoinOld, old); err != nil {
		t.Fatal(err)
	}
}

// lockFree reports whether the daemon lock can be taken now.
func lockFree(t *testing.T, h *harness) bool {
	t.Helper()
	f, err := os.OpenFile(h.dirs.DaemonLock(), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil
}

func chainHas(r *cliRelay, id devicekey.ID) (chain.Entry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.Device(id)
}

func genesisOf(r *cliRelay) chain.Hash {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.links[0].Hash()
}

func TestRejoinMovesStateAside(t *testing.T) {
	r, first := seeded(t)
	h := newHarness(t, r)
	joined(t, r, h, first)
	oldID := deviceID(t, h)

	h.term.answer("n")
	if code, out := h.run(nil, "login", "--rejoin"); code != 1 || len(rejoinDirs(t, h)) != 0 || deviceID(t, h) != oldID {
		t.Fatalf("declined rejoin: %d\n%s", code, out)
	}

	h.term.answer("y")
	shutdowns := h.shutdowns
	code, out := h.run(joinerInput(r, first, right), "login", "--rejoin")
	if code != 0 || !h.pinned() {
		t.Fatalf("rejoin: %d\n%s", code, out)
	}
	if h.shutdowns == shutdowns {
		t.Fatal("the daemon was not shut down")
	}
	dirs := rejoinDirs(t, h)
	if len(dirs) != 1 {
		t.Fatalf("rejoin directories %v", dirs)
	}
	fi, err := os.Stat(dirs[0])
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("rejoin directory mode %v %v", fi.Mode(), err)
	}
	for _, f := range []string{"keys/keys.json", "state.db"} {
		if _, err := os.Stat(filepath.Join(dirs[0], f)); err != nil {
			t.Fatalf("%s was not moved: %v", f, err)
		}
	}
	newID := deviceID(t, h)
	if newID == oldID {
		t.Fatal("the new keys have the old ID")
	}
	if e, ok := chainHas(r, newID); !ok || e.Name != "laptop" {
		t.Fatalf("new device entry %+v", e)
	}
	old := storedRejoin(t, h)
	if old == nil || old.OldID != oldID || old.Genesis != genesisOf(r) || len(old.Dirs) != 1 || old.Dirs[0] != filepath.Base(dirs[0]) {
		t.Fatalf("rejoin record %+v", old)
	}
	if !strings.Contains(out, "Restart the agent harness sessions") {
		t.Fatalf("no restart advice:\n%s", out)
	}
	if !lockFree(t, h) {
		t.Fatal("the daemon lock is still held")
	}
}

// TestRejoinMovesSpoolKeepsInbox checks that the old state's spooled
// ciphertext moves aside with its database, which names it, while the files
// that landed in the session inboxes stay where the user finds them.
func TestRejoinMovesSpoolKeepsInbox(t *testing.T) {
	r, first := seeded(t)
	h := newHarness(t, r)
	joined(t, r, h, first)
	spool := filepath.Join(h.dirs.Data, "spool")
	session := filepath.Join(h.dirs.Data, "inbox", randHex(16))
	for _, d := range []string{spool, session} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	spooled := randHex(16) + "-0"
	for _, f := range []string{filepath.Join(spool, spooled), filepath.Join(session, "report.txt")} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h.term.answer("y")
	if code, out := h.run(joinerInput(r, first, right), "login", "--rejoin"); code != 0 {
		t.Fatalf("rejoin: %d\n%s", code, out)
	}
	dirs := rejoinDirs(t, h)
	if len(dirs) != 1 {
		t.Fatalf("rejoin directories %v", dirs)
	}
	if _, err := os.Stat(filepath.Join(dirs[0], "spool", spooled)); err != nil {
		t.Fatalf("the spooled file did not move with the old state: %v", err)
	}
	if _, err := os.Stat(filepath.Join(spool, spooled)); err == nil {
		t.Fatal("the spooled file is still in the spool")
	}
	if _, err := os.Stat(filepath.Join(session, "report.txt")); err != nil {
		t.Fatalf("a landed file moved: %v", err)
	}
}

func TestRejoinRefusedWhileDaemonHoldsLock(t *testing.T) {
	if lockWait != 10*time.Second {
		t.Fatalf("lock wait %v", lockWait)
	}
	r, first := seeded(t)
	h := newHarness(t, r)
	joined(t, r, h, first)
	oldID := deviceID(t, h)
	f, err := os.OpenFile(h.dirs.DaemonLock(), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	lockWait = 300 * time.Millisecond
	t.Cleanup(func() { lockWait = 10 * time.Second })
	h.term.answer("y")
	code, out := h.run(nil, "login", "--rejoin")
	if code != 1 || !strings.Contains(out, "daemon still runs") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if len(rejoinDirs(t, h)) != 0 || deviceID(t, h) != oldID || !h.pinned() {
		t.Fatal("state moved while the daemon held its lock")
	}
}

// otherChain is a chain of another account's device with its own genesis.
func otherChain(t *testing.T) (*devicekey.Signer, *chain.State) {
	t.Helper()
	by := newSigner(t)
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	g, err := chain.NewGenesis(randHex(16), by, enc.Public(), "alpha", newSigner(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st, err := chain.Verify([]chain.Link{g}, chain.Pin{Genesis: g.Hash()}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return by, st
}

func TestRejoinRefusesOtherGenesis(t *testing.T) {
	r, _ := seeded(t)
	h := newHarness(t, r)
	setRejoin(t, h, daemon.RejoinOld{OldID: newSigner(t).ID(), Genesis: genesisOf(r)})
	by, other := otherChain(t)
	r.approveUntilSAS(by, other, func(string) {}, func(chain.Link) {})
	code, out := h.run(nil, "login", "--name", "laptop")
	if code != 1 || !strings.Contains(out, "offer is invalid") || h.pinned() {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	r.mu.Lock()
	appended := len(r.appended)
	r.mu.Unlock()
	if appended != 0 {
		t.Fatal("a rejoining device appended a link")
	}
}

func TestRejoinOnlyDeviceRefused(t *testing.T) {
	r := newCLIRelay(t)
	h := newHarness(t, r)
	if code, out := h.run(nil, "login", "--name", "laptop"); code != 0 {
		t.Fatalf("genesis: %d\n%s", code, out)
	}
	h.term.answer("y")
	code, out := h.run(nil, "login", "--rejoin")
	if code != 1 || !strings.Contains(out, "no other device") || !strings.Contains(out, "--rejoin --recover") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if len(rejoinDirs(t, h)) != 0 || h.shutdowns != 0 {
		t.Fatal("the only device moved its state")
	}
}

func TestRejoinAtMachineLimit(t *testing.T) {
	for _, end := range []string{"aborted", "expired"} {
		t.Run(end, func(t *testing.T) {
			r, first := seeded(t)
			h := newHarness(t, r)
			joined(t, r, h, first)
			oldID := deviceID(t, h)
			if end == "aborted" {
				r.abortNext()
			} else {
				r.mu.Lock()
				r.slot = 2 * time.Second
				r.mu.Unlock()
			}
			h.term.answer("y")
			code, out := h.run(nil, "login", "--rejoin")
			want := "if the account is at its machine limit, revoke this device's old ID " + shortID(oldID.String()) + " from another device, then run falar login again"
			if code != 1 || !strings.Contains(out, want) {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			r.mu.Lock()
			r.slot = 0
			for _, p := range r.pairings {
				if p.State == api.PairingCommitted {
					p.State = api.PairingExpired
				}
			}
			r.mu.Unlock()
			code, out = h.run(joinerInput(r, first, right), "login")
			if code != 0 || !h.pinned() || len(rejoinDirs(t, h)) != 1 {
				t.Fatalf("later login: %d, %d rejoin directories\n%s", code, len(rejoinDirs(t, h)), out)
			}
		})
	}
}

func TestRejoinGenesisKeptAfterFailedJoin(t *testing.T) {
	r, first := seeded(t)
	h := newHarness(t, r)
	joined(t, r, h, first)
	h.term.answer("y")
	in := joinerInput(r, first, func(sas string) (string, string) { return wrong(sas) + "\n", wrong(sas) })
	if code, out := h.run(in, "login", "--rejoin"); code != 1 {
		t.Fatalf("failed rejoin: %d\n%s", code, out)
	}
	r.mu.Lock()
	r.answer = func(res *api.LoginResult) { res.HasChain = false }
	appended := len(r.appended)
	r.mu.Unlock()
	by, other := otherChain(t)
	r.approveUntilSAS(by, other, func(string) {}, func(chain.Link) {})
	code, out := h.run(nil, "login")
	if code != 1 || !strings.Contains(out, "offer is invalid") || strings.Contains(h.term.output(), "Recovery string") {
		t.Fatalf("login after the failed join: %d\n%s", code, out)
	}
	r.mu.Lock()
	r.answer = nil
	if len(r.appended) != appended {
		t.Error("a genesis was appended")
	}
	r.mu.Unlock()
	code, out = h.run(joinerInput(r, first, right), "login", "--rejoin")
	if code != 0 || !h.pinned() || len(rejoinDirs(t, h)) != 1 {
		t.Fatalf("second --rejoin: %d, %d rejoin directories\n%s", code, len(rejoinDirs(t, h)), out)
	}
}

// TestRejoinContinuedKeepsName checks that a rejoin a later falar login
// continues keeps the old device's name as its default.
func TestRejoinContinuedKeepsName(t *testing.T) {
	r, first := seeded(t)
	h := newHarness(t, r)
	joined(t, r, h, first)
	h.term.answer("y")
	in := joinerInput(r, first, func(sas string) (string, string) { return wrong(sas) + "\n", wrong(sas) })
	if code, out := h.run(in, "login", "--rejoin"); code != 1 || len(rejoinDirs(t, h)) != 1 {
		t.Fatalf("failed rejoin: %d\n%s", code, out)
	}
	if code, out := h.run(joinerInput(r, first, right), "login"); code != 0 || !h.pinned() {
		t.Fatalf("continued rejoin: %d\n%s", code, out)
	}
	if e, ok := chainHas(r, deviceID(t, h)); !ok || e.Name != "laptop" {
		t.Fatalf("new device entry %v %q", ok, e.Name)
	}
}

// refusedRevoke records in the harness device's store a refused revoke of
// target, as an own link the relay refused.
func refusedRevoke(t *testing.T, r *cliRelay, h *harness, target devicekey.ID) {
	t.Helper()
	r.mu.Lock()
	st := r.state.Clone()
	r.mu.Unlock()
	l, err := chain.Append(st, deviceSigner(t, h), chain.Body{Type: chain.TypeRevoke, Target: &target}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := h.store()
	if err := s.RecordOwnLink(st.Seq()+1, l); err != nil {
		t.Fatal(err)
	}
	if err := s.SetOwnLinkStatus(l.Hash(), store.OwnRefused); err != nil {
		t.Fatal(err)
	}
}

func TestRejoinCarriesPendingRevoke(t *testing.T) {
	r, first := seeded(t)
	h := newHarness(t, r)
	joined(t, r, h, first)
	x := newSigner(t)
	enc, _ := devicekey.GenerateEncKey()
	r.appendBy(first, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: x.PublicKey(), Enc: enc.Public(), Name: "x", Kind: chain.KindDevice}})
	refusedRevoke(t, r, h, x.ID())
	h.term.answer("y")
	if code, out := h.run(joinerInput(r, first, right), "login", "--rejoin"); code != 0 {
		t.Fatalf("rejoin: %d\n%s", code, out)
	}
	if old := storedRejoin(t, h); old == nil || !slices.Contains(old.Revoke, x.ID()) {
		t.Fatalf("rejoin record %+v does not carry the refused revoke", old)
	}
}

func TestRejoinConfirmListsRevokes(t *testing.T) {
	r, first := seeded(t)
	h := newHarness(t, r)
	joined(t, r, h, first)
	oldID := deviceID(t, h)
	xs := newSigner(t)
	enc, _ := devicekey.GenerateEncKey()
	r.appendBy(first, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: xs.PublicKey(), Enc: enc.Public(), Name: "x", Kind: chain.KindDevice}})
	x := xs.ID()
	refusedRevoke(t, r, h, x)
	h.term.answer("n")
	if code, _ := h.run(nil, "login", "--rejoin"); code != 1 {
		t.Fatal("declined rejoin succeeded")
	}
	term := h.term.output()
	if !strings.Contains(term, "Its old ID "+shortID(oldID.String())+" is revoked") ||
		!strings.Contains(term, "It also revokes "+shortID(x.String())+",") {
		t.Fatalf("confirmation:\n%s", term)
	}
}

func TestUnfinishedRecoveryMovesNothing(t *testing.T) {
	r, _ := seeded(t)
	r.mu.Lock()
	r.slot = 2 * time.Second // a join that wrongly starts ends soon
	r.mu.Unlock()
	h := newHarness(t, r)
	if err := h.store().SetMeta(metaRecoverPending, "{}"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"login"}, {"login", "--rejoin"}} {
		h.term.answer("y")
		code, out := h.run(nil, args...)
		if code != 1 || !strings.Contains(out, "falar login --recover") {
			t.Fatalf("%v: exit %d:\n%s", args, code, out)
		}
	}
	if len(rejoinDirs(t, h)) != 0 || r.loginCount() != 0 {
		t.Fatal("an unfinished recovery did not stop the login")
	}
}

// TestTakeIdentityKeepsLiveKeys checks that an identity change keeps a key
// file at the live path at every step, and the replaced one private.
func TestTakeIdentityKeepsLiveKeys(t *testing.T) {
	h := newHarness(t, nil)
	dev, err := (&CLI{Dirs: h.dirs, Hostname: func() (string, error) { return "host", nil }}).loadDevice("laptop")
	if err != nil {
		t.Fatal(err)
	}
	l := &loginRun{c: &CLI{Dirs: h.dirs}, st: h.store(), dev: dev}
	prev := dev.signer.ID()
	// A Save that fails stands in for a crash before it.
	if err := l.takeIdentity(prev, keystore.Keys{}); err == nil {
		t.Fatal("invalid keys were saved")
	}
	if deviceID(t, h) != prev {
		t.Fatal("the live key file changed")
	}
	keys, err := newKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.takeIdentity(prev, keys); err != nil {
		t.Fatal(err)
	}
	if deviceID(t, h) == prev {
		t.Fatal("the new keys are not live")
	}
	kept, err := filepath.Glob(filepath.Join(h.dirs.Data, daemon.KeysDirPrefix+"*", "keys.json"))
	if err != nil || len(kept) == 0 {
		t.Fatalf("no kept key file: %v", err)
	}
	for _, f := range kept {
		k, err := keystore.FileStore{Path: f}.Load()
		if err != nil || devicekey.NewSigner(k.Seed).ID() != prev {
			t.Fatalf("kept key file %s: %v", f, err)
		}
		fi, err := os.Stat(f)
		di, derr := os.Stat(filepath.Dir(f))
		if err != nil || derr != nil || fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
			t.Fatalf("kept key file modes %v %v", fi.Mode(), di.Mode())
		}
	}
}

func TestReservedIDAdviceCompletes(t *testing.T) {
	for _, mid := range []bool{false, true} {
		name := "plain joiner"
		if mid {
			name = "mid-rejoin"
		}
		t.Run(name, func(t *testing.T) {
			r, first := seeded(t)
			h := newHarness(t, r)
			if mid {
				setRejoin(t, h, daemon.RejoinOld{OldID: newSigner(t).ID(), Genesis: genesisOf(r)})
			}
			snapshot := func() *chain.State {
				r.mu.Lock()
				defer r.mu.Unlock()
				return r.state.Clone()
			}
			// The first attempt's add is built but lands only during the
			// second attempt, after its SAS.
			pr, pw := io.Pipe()
			late := make(chan chain.Link, 1)
			r.approveUntilSAS(first, snapshot(), func(sas string) {
				go func() { _, _ = io.WriteString(pw, sas+"\n") }()
			}, func(add chain.Link) { late <- add })
			if code, out := h.run(pr, "login", "--name", "laptop"); code != 1 {
				t.Fatalf("first attempt: %d\n%s", code, out)
			}
			firstID := deviceID(t, h)
			add := <-late
			pr, pw = io.Pipe()
			r.approveUntilSAS(first, snapshot(), func(sas string) {
				go func() { _, _ = io.WriteString(pw, sas+"\n") }()
			}, func(chain.Link) {
				r.mu.Lock()
				defer r.mu.Unlock()
				if err := r.applyLocked(add); err != nil {
					t.Error(err)
				}
			})
			if code, out := h.run(pr, "login", "--name", "laptop"); code != 1 {
				t.Fatalf("second attempt: %d\n%s", code, out)
			}
			if _, ok := chainHas(r, firstID); !ok {
				t.Fatal("the late add did not land")
			}
			code, out := h.run(joinerInput(r, first, right), "login", "--name", "laptop")
			if code != 0 || !h.pinned() || !strings.Contains(out, "continues under the new ID") {
				t.Fatalf("third attempt: %d\n%s", code, out)
			}
			newID := deviceID(t, h)
			if _, ok := chainHas(r, newID); !ok || newID == firstID {
				t.Fatal("the device did not join under a new ID")
			}
			if len(rejoinDirs(t, h)) != 0 {
				t.Fatal("a new ID moved state aside")
			}
			s := h.store()
			prior, err := loadPriorIDs(s)
			if err != nil {
				t.Fatal(err)
			}
			old := storedRejoin(t, h)
			if mid {
				if old == nil || !slices.Contains(old.Revoke, firstID) || len(prior) != 0 {
					t.Fatalf("rejoin record %+v, prior IDs %v", old, prior)
				}
			} else if !slices.Equal(prior, []devicekey.ID{firstID}) {
				t.Fatalf("prior IDs %v", prior)
			}
		})
	}
}

func TestLoginStateTable(t *testing.T) {
	type setup int
	const (
		pinned setup = iota
		nothing
		rejoinOld
		recoverPending
		recoverReplace
		bothStored
		pinnedRejoinOld
	)
	cases := []struct {
		state   setup
		args    []string
		refused string // a text of the refusal; empty when the login proceeds
		moved   bool
		keep    []string // meta keys stored afterwards
	}{
		{pinned, []string{"login"}, "already set up", false, nil},
		{pinned, []string{"login", "--rejoin"}, "", true, []string{daemon.MetaRejoinOld}},
		{pinned, []string{"login", "--recover"}, "only together with --rejoin", false, nil},
		{nothing, []string{"login"}, "", false, nil},
		{nothing, []string{"login", "--rejoin"}, "not in an account yet", false, nil},
		{nothing, []string{"login", "--recover"}, "", false, nil},
		{rejoinOld, []string{"login"}, "", false, []string{daemon.MetaRejoinOld}},
		{rejoinOld, []string{"login", "--rejoin"}, "", false, []string{daemon.MetaRejoinOld}},
		{rejoinOld, []string{"login", "--recover"}, "", false, []string{daemon.MetaRejoinOld}},
		{recoverPending, []string{"login"}, "falar login --recover", false, []string{metaRecoverPending}},
		{recoverPending, []string{"login", "--rejoin"}, "falar login --recover", false, []string{metaRecoverPending}},
		{recoverPending, []string{"login", "--recover"}, "", false, []string{metaRecoverPending}},
		{recoverReplace, []string{"login"}, "falar login --recover", false, []string{metaRecoverReplace}},
		{recoverReplace, []string{"login", "--rejoin"}, "falar login --recover", false, []string{metaRecoverReplace}},
		{recoverReplace, []string{"login", "--recover"}, "", false, []string{metaRecoverReplace}},
		{bothStored, []string{"login"}, "falar login --recover", false, []string{daemon.MetaRejoinOld, metaRecoverPending}},
		{bothStored, []string{"login", "--rejoin"}, "falar login --recover", false, []string{daemon.MetaRejoinOld, metaRecoverPending}},
		{bothStored, []string{"login", "--recover"}, "", false, []string{daemon.MetaRejoinOld, metaRecoverPending}},
		{pinnedRejoinOld, []string{"login", "--rejoin"}, "", true, []string{daemon.MetaRejoinOld}},
	}
	names := []string{"pinned", "nothing stored", "rejoin_old", "recover_pending", "recover_replace", "both stored", "pinned over rejoin_old"}
	for _, c := range cases {
		t.Run(names[c.state]+" "+strings.Join(c.args[1:], " "), func(t *testing.T) {
			r, first := seeded(t)
			r.mu.Lock()
			r.slot = 2 * time.Second // a join that proceeds expires soon
			r.mu.Unlock()
			h := newHarness(t, r)
			earlier := daemon.RejoinOld{OldID: newSigner(t).ID(), Genesis: genesisOf(r), Revoke: []devicekey.ID{newSigner(t).ID()}, Dirs: []string{"rejoin-1"}}
			switch c.state {
			case pinned, pinnedRejoinOld:
				r.mu.Lock()
				r.slot = 0
				r.mu.Unlock()
				joined(t, r, h, first)
				r.mu.Lock()
				r.slot = 2 * time.Second
				r.mu.Unlock()
				if c.state == pinnedRejoinOld {
					setRejoin(t, h, earlier)
				}
			case rejoinOld:
				setRejoin(t, h, earlier)
			case recoverPending:
				_ = h.store().SetMeta(metaRecoverPending, "{}")
			case recoverReplace:
				_ = h.store().SetMeta(metaRecoverReplace, strings.Repeat("0", 64))
			case bothStored:
				setRejoin(t, h, earlier)
				_ = h.store().SetMeta(metaRecoverPending, "{}")
			}
			wrongString, _ := devicekey.NewSeed()
			h.term.secret = wrongString.RecoveryString()
			h.term.answer("y")
			code, out := h.run(nil, c.args...)
			if c.refused != "" && (code != 1 || !strings.Contains(out, c.refused)) {
				t.Fatalf("exit %d, want refused with %q:\n%s", code, c.refused, out)
			}
			if c.refused == "" && code == 2 {
				t.Fatalf("usage error:\n%s", out)
			}
			recovers := slices.Contains(c.args, "--recover")
			if c.refused == "" && recovers && !strings.Contains(out, "not the account's current recovery key") {
				t.Fatalf("the recovery did not run:\n%s", out)
			}
			if c.refused == "" && !recovers && !strings.Contains(out, "This device: ") {
				t.Fatalf("the join did not run:\n%s", out)
			}
			if moved := len(rejoinDirs(t, h)) > 0; moved != c.moved {
				t.Fatalf("moved %v, want %v", moved, c.moved)
			}
			s := h.store()
			for _, k := range []string{daemon.MetaRejoinOld, metaRecoverPending, metaRecoverReplace} {
				_, ok, err := s.GetMeta(k)
				if err != nil {
					t.Fatal(err)
				}
				if ok != slices.Contains(c.keep, k) {
					t.Fatalf("meta %s stored %v", k, ok)
				}
			}
			if c.state == pinnedRejoinOld {
				old := storedRejoin(t, h)
				if !slices.Contains(old.Revoke, earlier.OldID) || !slices.Contains(old.Revoke, earlier.Revoke[0]) ||
					!slices.Contains(old.Dirs, "rejoin-1") || len(old.Dirs) != 2 {
					t.Fatalf("rejoin record %+v does not carry the earlier one", old)
				}
			}
		})
	}
}

func TestStopTextsNameRejoin(t *testing.T) {
	h := newHarness(t, nil)
	h.daemon = &fakeDaemon{st: daemon.Status{State: daemon.StateRunning, Stops: daemon.Stops{Genesis: true, Fork: true, Self: true}}}
	code, out := h.run(nil, "status")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	var fork, self, genesis string
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.Contains(line, "fork"):
			fork = line
		case strings.Contains(line, "own record"):
			self = line
		case strings.Contains(line, "another chain"):
			genesis = line
		}
	}
	if !strings.Contains(fork, "falar login --rejoin") || !strings.Contains(self, "falar login --rejoin") {
		t.Fatalf("fork and self lines do not name the rejoin:\n%s", out)
	}
	if !strings.Contains(genesis, "falar devices on another device") || strings.Contains(genesis, "--rejoin") {
		t.Fatalf("genesis line:\n%s", out)
	}
}

// TestRejoinRecoverChangesNothingFirst checks that --rejoin --recover reads
// the string, verifies the chain and asks before it moves anything.
func TestRejoinRecoverChangesNothingFirst(t *testing.T) {
	unchanged := func(t *testing.T, h *harness, id devicekey.ID) {
		t.Helper()
		for _, f := range []string{h.dirs.KeysFile(), h.dirs.StateDB()} {
			if _, err := os.Stat(f); err != nil {
				t.Fatalf("%s is gone: %v", f, err)
			}
		}
		if len(rejoinDirs(t, h)) != 0 || deviceID(t, h) != id || !h.pinned() {
			t.Fatal("the device changed")
		}
	}
	t.Run("wrong string", func(t *testing.T) {
		r, first := seeded(t)
		h := newHarness(t, r)
		joined(t, r, h, first)
		id := deviceID(t, h)
		other, _ := devicekey.NewSeed()
		h.term.secret = other.RecoveryString()
		h.term.answer("y")
		if code, out := h.run(nil, "login", "--rejoin", "--recover"); code != 1 || !strings.Contains(out, "not the account's current recovery key") {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		unchanged(t, h, id)
	})
	t.Run("no", func(t *testing.T) {
		r, first := seeded(t)
		h := newHarness(t, r)
		joined(t, r, h, first)
		id := deviceID(t, h)
		h.term.secret = r.recovery.RecoveryString()
		h.term.answer("n")
		code, out := h.run(nil, "login", "--rejoin", "--recover")
		if code != 1 || !strings.Contains(out, "nothing was changed") {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		if !strings.Contains(h.term.output(), "earlier ID "+shortID(id.String())+" is revoked") {
			t.Fatalf("the old ID is not shown as revoked:\n%s", h.term.output())
		}
		unchanged(t, h, id)
	})
	t.Run("yes, keeping the devices", func(t *testing.T) {
		r, first := seeded(t)
		h := newHarness(t, r)
		joined(t, r, h, first)
		id := deviceID(t, h)
		h.term.secret = r.recovery.RecoveryString()
		h.term.answer("y")
		n := appendedCount(r)
		code, out := h.run(nil, "login", "--rejoin", "--recover", "--keep-devices")
		if code != 0 || !h.pinned() || len(rejoinDirs(t, h)) != 1 {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		if got := revokedSince(t, r, n); len(got) != 1 || got[0] != id {
			t.Fatalf("revoked %v, want only %s", got, id)
		}
		if e, ok := chainHas(r, deviceID(t, h)); !ok || e.Name != "laptop" {
			t.Fatalf("new device entry %v %q", ok, e.Name)
		}
		if _, ok := chainHas(r, first.ID()); !ok {
			t.Fatal("alpha is not kept")
		}
	})
}

func TestRejoinRefusedBelowAgent(t *testing.T) {
	r, first := seeded(t)
	h := newHarness(t, r)
	joined(t, r, h, first)
	id, shutdowns := deviceID(t, h), h.shutdowns
	h.admin.terminalErr = &daemonclient.Error{Status: http.StatusForbidden, Text: daemon.TextRefused}
	h.term.answer("n")
	code, out := h.run(nil, "login", "--rejoin")
	if code != 1 || !strings.Contains(out, daemon.TextRefused) {
		t.Fatalf("rejoin below an agent: %d\n%s", code, out)
	}
	if len(rejoinDirs(t, h)) != 0 || deviceID(t, h) != id || h.shutdowns != shutdowns {
		t.Fatal("a refused rejoin changed something")
	}
}

// TestRejoinDropsTypeahead: a yes here gives up this device's identity.
func TestRejoinDropsTypeahead(t *testing.T) {
	r, first := seeded(t)
	h := newHarness(t, r)
	joined(t, r, h, first)
	r.mu.Lock()
	r.slot = time.Second // a rejoin that wrongly starts ends soon
	r.mu.Unlock()
	h.term.typeahead = []string{"y"}
	if code, _ := h.run(nil, "login", "--rejoin"); code != 1 || len(rejoinDirs(t, h)) != 0 {
		t.Errorf("a y typed ahead confirmed: exit %d, moved aside %v", code, rejoinDirs(t, h))
	}
}
