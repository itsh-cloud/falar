package daemon

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
)

func TestConcurrentReadsHandOutOnce(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	const total = 60
	for i := range total {
		if _, err := a.d.store.StoreIn(store.Incoming{ID: randomHex(16), ToSession: sa.ID, FromSession: randomHex(16), FromDevice: b.id,
			SentAt: time.Now().UTC().Truncate(time.Second), ReceivedAt: time.Now().UTC().Truncate(time.Second), Text: "m" + string(rune('a'+i%26))}); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	seen := map[string]int{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for {
				res, err := a.d.read(bg, ReadReq{Session: sa.ID, Limit: 3})
				if err != nil {
					t.Error(err)
					return
				}
				if len(res.Messages) == 0 {
					return
				}
				mu.Lock()
				for _, m := range res.Messages {
					seen[m.ID]++
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(seen) != total {
		t.Fatalf("%d messages handed out, want %d", len(seen), total)
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("message %s handed out %d times", id, n)
		}
	}
}

func TestDaemonStartErrorLogged(t *testing.T) {
	account := randomHex(16)
	if log := startFailureLog(t, account, account, time.Now().Add(2*time.Hour)); !strings.Contains(log, "timed after this machine's clock") {
		t.Fatalf("daemon.log:\n%s", log)
	}
}

func TestDaemonRefusesMismatchedAccount(t *testing.T) {
	if log := startFailureLog(t, randomHex(16), randomHex(16), time.Now()); !strings.Contains(log, "another account") {
		t.Fatalf("daemon.log:\n%s", log)
	}
}

// startFailureLog sets up a device whose chain belongs to chainAccount and
// whose stored login names credsAccount, runs the daemon, which must fail
// to start, and returns its log.
func startFailureLog(t *testing.T, chainAccount, credsAccount string, linkTime time.Time) string {
	t.Helper()
	base := t.TempDir()
	dirs := paths.Dirs{Data: filepath.Join(base, "d"), Config: filepath.Join(base, "c"), Runtime: filepath.Join(base, "r")}
	for _, dir := range []string{dirs.Data, dirs.Config, dirs.Runtime} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	n := newNodeKeys(t, "alpha")
	if err := (keystore.FileStore{Path: dirs.KeysFile()}).Save(n.keys); err != nil {
		t.Fatal(err)
	}
	if err := paths.SaveCredentials(dirs, paths.Credentials{Relay: "http://127.0.0.1:9", Account: credsAccount, DeviceID: n.id, DeviceToken: newToken()}); err != nil {
		t.Fatal(err)
	}
	g, err := chain.NewGenesis(chainAccount, n.signer, n.enc.Public(), "alpha", newSigner(t), linkTime)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dirs.StateDB())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AppendLinks(0, []chain.Link{g}, pinOf([]chain.Link{g})); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	ctx, cancel := context.WithTimeout(bg, 10*time.Second)
	defer cancel()
	t.Chdir(t.TempDir()) // Run changes the working directory
	if err := Run(ctx, dirs); err == nil {
		t.Fatal("the daemon started")
	}
	b, err := os.ReadFile(dirs.DaemonLog())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRevokeRerunAfterPendingReportsDone(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	tn.relay.mu.Lock()
	tn.relay.appendHook = func() *sendAnswer { return &sendAnswer{code: api.CodeUnavailable} }
	tn.relay.mu.Unlock()
	if _, err := a.d.revoke(bg, b.id); err == nil {
		t.Fatal("the first revoke did not fail")
	}
	tn.relay.mu.Lock()
	tn.relay.appendHook = nil
	tn.relay.mu.Unlock()
	rv, err := a.d.revoke(bg, b.id)
	if err != nil || rv.Seq != 2 {
		t.Fatalf("rerun: %+v %v", rv, err)
	}
	if _, ok := a.d.chain.State().Device(b.id); ok {
		t.Fatal("beta is still active")
	}
}

func TestForeignPrefixNameReplacedInListings(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	sb := b.register("/w")
	tn.relay.mu.Lock()
	tn.relay.sessionsHook = func(list []api.Session) []api.Session {
		for i := range list {
			if list[i].ID == sb.ID {
				list[i].Name = "alpha/w"
			}
		}
		return list
	}
	tn.relay.mu.Unlock()
	a.d.dropPeers()
	want := "beta/" + sb.ID[:8]
	list, err := a.d.activePeers(bg)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if p.ID == sb.ID && p.Name != want {
			t.Fatalf("listed as %q, want %q", p.Name, want)
		}
	}
	send(t, b, sb.ID, sa.ID, "hello")
	eventually(t, "delivery", func() bool { return a.unread(sa.ID) == 1 })
	a.d.dropPeers()
	if ms := readAll(t, a, sa.ID); ms[0].FromSessionName != want {
		t.Fatalf("from_session_name %q, want %q", ms[0].FromSessionName, want)
	}
}

func TestWaitRetriedSoon(t *testing.T) {
	var clock testClock
	tn := newNetWith(t, func(c *config) {
		c.now = clock.now
		c.waitRetry = 100 * time.Millisecond
	}, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	seq, _ := tn.head()
	future, err := chain.Append(tn.relay.chainState(), b.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: newEnc(t), Name: "delta", Kind: chain.KindDevice}}, time.Now().Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendUnchecked(future)
	tn.relay.inject(a.id, b.seal(a, randomHex(16), sa.ID, 1, "after the future link", seq+1, future.Hash()))
	eventually(t, "the link to be held back", func() bool {
		a.d.chain.mu.Lock()
		defer a.d.chain.mu.Unlock()
		return a.d.chain.heldBack.Seq == seq+1
	})
	if a.unread(sa.ID) != 0 {
		t.Fatal("delivered while the link was held back")
	}
	clock.add(31 * time.Minute)
	eventually(t, "delivery after the link's time", func() bool { return a.unread(sa.ID) == 1 })
}

func TestDaemonReloadsAfterNewLogin(t *testing.T) {
	tn := newNet(t, "alpha")
	n := tn.nodes[0]
	n.stop()
	dirs := paths.Dirs{Data: filepath.Dir(n.dbPath), Config: t.TempDir(), Runtime: t.TempDir()}
	if err := (keystore.FileStore{Path: dirs.KeysFile()}).Save(n.keys); err != nil {
		t.Fatal(err)
	}
	creds := paths.Credentials{Relay: tn.relay.srv.URL, Account: tn.account, DeviceID: n.id, DeviceToken: n.token}
	if err := paths.SaveCredentials(dirs, creds); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(bg)
	done := make(chan error, 1)
	t.Chdir(t.TempDir()) // Run changes the working directory
	go func() { done <- Run(ctx, dirs) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("daemon: %v", err)
		}
	}()
	state := func() string {
		var st Status
		if code, _ := call(t, dirs.DaemonSocket(), "GET", "/status", nil, &st); code != 200 || (st.State == StateRunning && !st.Connected) {
			return ""
		}
		return st.State
	}
	eventually(t, "the daemon to connect", func() bool { return state() == StateRunning })

	tn.relay.mu.Lock()
	delete(tn.relay.tokens, n.token)
	tn.relay.mu.Unlock()
	tn.relay.srv.CloseClientConnections()
	eventually(t, "the token-revoked state", func() bool { return state() == StateTokenRevoked })

	creds.DeviceToken = tn.relay.addToken(n.id)
	if err := paths.SaveCredentials(dirs, creds); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the daemon to run with the new token", func() bool { return state() == StateRunning })
}

func TestDaemonTakesTokenStoredWhileRunning(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	n := tn.nodes[0]
	n.stop()
	// The device runs with a token the relay once refused, so isolated is
	// raised. Its links count as confirmed, leaving the token the only
	// condition.
	withStore := func(fn func(*store.Store) error) {
		t.Helper()
		st, err := store.Open(n.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := fn(st); err != nil {
			t.Fatal(err)
		}
	}
	withStore(func(st *store.Store) error {
		if err := st.SetTokenRefused(n.token, time.Now()); err != nil {
			return err
		}
		if err := st.SetMeta(store.MetaIsolationSince, "0"); err != nil {
			return err
		}
		if err := st.SetMeta(store.MetaConfirmFromSeq, "1"); err != nil {
			return err
		}
		_, err := st.RecordWarning(false, warnIsolated, n.id.String(), "isolated", time.Now())
		return err
	})
	dirs := paths.Dirs{Data: filepath.Dir(n.dbPath), Config: t.TempDir(), Runtime: t.TempDir()}
	if err := (keystore.FileStore{Path: dirs.KeysFile()}).Save(n.keys); err != nil {
		t.Fatal(err)
	}
	creds := paths.Credentials{Relay: tn.relay.srv.URL, Account: tn.account, DeviceID: n.id, DeviceToken: n.token}
	if err := paths.SaveCredentials(dirs, creds); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(bg)
	done := make(chan error, 1)
	t.Chdir(t.TempDir()) // Run changes the working directory
	go func() { done <- Run(ctx, dirs) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("daemon: %v", err)
		}
	}()
	eventually(t, "the daemon to connect", func() bool {
		var st Status
		code, _ := call(t, dirs.DaemonSocket(), "GET", "/status", nil, &st)
		return code == 200 && st.State == StateRunning && st.Connected
	})
	marked := func() (ok bool) {
		withStore(func(st *store.Store) (err error) {
			_, ok, err = st.TokenRefused()
			return err
		})
		return ok
	}
	if !marked() {
		t.Fatal("a sync with the refused token cleared its mark")
	}

	// A login replaces the token, and the relay keeps the open stream.
	tn.relay.revokeToken(n.id)
	creds.DeviceToken = tn.relay.addToken(n.id)
	if err := paths.SaveCredentials(dirs, creds); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a sync with the new token", func() bool { return !marked() })
	isolated := func() (raised bool) {
		withStore(func(st *store.Store) error {
			ws, err := st.Warnings(store.MaxWarnings + store.MaxRelayWarnings)
			for _, w := range ws {
				raised = raised || w.Kind == warnIsolated
			}
			return err
		})
		return raised
	}
	// The warning clears at the next uptime tick.
	for deadline := time.Now().Add(detectEvery + 10*time.Second); isolated(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("isolated is still raised")
		}
	}
}

func TestTokenRevokedStateText(t *testing.T) {
	lower := strings.ToLower(StateTokenRevoked)
	for _, bad := range []string{"remove", "delete", "data directory"} {
		if strings.Contains(lower, bad) {
			t.Errorf("the token-revoked state says %q: %s", bad, StateTokenRevoked)
		}
	}
	if !strings.Contains(StateTokenRevoked, "run falar login") {
		t.Errorf("the token-revoked state does not say to run falar login: %s", StateTokenRevoked)
	}
}

func TestRelayFailureLogBounded(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	_ = a.d.relayFailure(http.StatusBadGateway, "the session list is unavailable", errors.New(strings.Repeat("\u00e9", 600)))
	log := a.log.String()
	if !utf8.ValidString(log) || !strings.Contains(log, "[cut]") {
		t.Fatalf("log:\n%s", log)
	}
	if n := strings.Count(log, "\u00e9"); n > maxLogText/2 {
		t.Fatalf("%d bytes of error text logged", 2*n)
	}
}

func TestRevokeRerunSupersededReportsActualSeq(t *testing.T) {
	tn := newNet(t, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	tn.relay.mu.Lock()
	tn.relay.appendHook = func() *sendAnswer { return &sendAnswer{code: api.CodeUnavailable} }
	tn.relay.mu.Unlock()
	if _, err := a.d.revoke(bg, b.id); err == nil {
		t.Fatal("the first revoke did not fail")
	}
	// gamma takes the pending revoke's seq with another link and then
	// revokes beta itself.
	add, err := chain.Append(tn.relay.chainState(), c.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: newEnc(t), Name: "delta", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(add, false)
	rv, err := chain.Append(tn.relay.chainState(), c.signer, chain.Body{Type: chain.TypeRevoke, Target: &b.id}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(rv, false)
	tn.relay.mu.Lock()
	tn.relay.appendHook = nil
	tn.relay.mu.Unlock()

	got, err := a.d.revoke(bg, b.id)
	if err != nil || got.Seq != 4 {
		t.Fatalf("rerun: %+v %v, want gamma's revoke at seq 4", got, err)
	}
}

func TestRunWorksInDataDir(t *testing.T) {
	t.Chdir(t.TempDir())
	dirs := testDirs(t)
	ctx, cancel := context.WithCancel(bg)
	done := make(chan error, 1)
	go func() { done <- Run(ctx, dirs) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("daemon: %v", err)
		}
	}()
	want, err := filepath.EvalSymlinks(dirs.Data)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the daemon to work in its data directory", func() bool {
		var st Status
		code, _ := call(t, dirs.DaemonSocket(), "GET", "/status", nil, &st)
		wd, err := os.Getwd()
		return code == 200 && err == nil && wd == want && st.Version == Version
	})
}
