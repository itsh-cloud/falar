package daemonclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/paths"
)

// serveFake answers on the socket at path like a daemon would.
func serveFake(t *testing.T, path string) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Error(err)
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		st := daemon.Status{State: daemon.StateRunning, DeviceName: "alpha"}
		if r.URL.Query().Get("latest") == "1" {
			st.LatestVersion = "v0.4.0"
		}
		_ = json.NewEncoder(w).Encode(st)
	})
	mux.HandleFunc("POST /send", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(daemon.ErrorBody{Error: `no session named "x"`})
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

func TestDialStartsDaemon(t *testing.T) {
	d := paths.Dirs{Runtime: t.TempDir()}
	var starts atomic.Int64
	startDaemon = func() error {
		starts.Add(1)
		go func() {
			time.Sleep(300 * time.Millisecond)
			serveFake(t, d.DaemonSocket())
		}()
		return nil
	}
	t.Cleanup(func() { startDaemon = startDetached })

	c, err := Dial(d, false)
	if err != nil {
		t.Fatal(err)
	}
	if starts.Load() != 1 {
		t.Fatalf("started %d times", starts.Load())
	}
	st, err := c.Status(context.Background())
	if err != nil || st.State != daemon.StateRunning || st.DeviceName != "alpha" || st.LatestVersion != "v0.4.0" {
		t.Fatalf("status %+v %v", st, err)
	}
	if st, err := c.StatusDirs(context.Background()); err != nil || st.LatestVersion != "v0.4.0" {
		t.Fatalf("status with directories %+v %v", st, err)
	}
	_, err = c.Send(context.Background(), daemon.SendReq{To: "x"})
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusNotFound || !strings.Contains(e.Error(), "no session") {
		t.Fatalf("daemon error %v", err)
	}

	// A daemon that answers is not started again.
	if _, err := Dial(d, false); err != nil || starts.Load() != 1 {
		t.Fatalf("second dial: %v, %d starts", err, starts.Load())
	}

	// One that never comes up fails after the wait.
	quiet := paths.Dirs{Runtime: t.TempDir()}
	startDaemon = func() error { return nil }
	startWait = 300 * time.Millisecond
	t.Cleanup(func() { startWait = 5 * time.Second })
	if _, err := Dial(quiet, true); !errors.Is(err, ErrNoDaemon) {
		t.Fatalf("dial without a daemon: %v", err)
	}
}

func TestDialRunningStartsNothing(t *testing.T) {
	d := paths.Dirs{Runtime: t.TempDir()}
	var starts atomic.Int64
	startDaemon = func() error { starts.Add(1); return nil }
	t.Cleanup(func() { startDaemon = startDetached })
	if _, err := DialRunning(d); !errors.Is(err, ErrNoDaemon) || starts.Load() != 0 {
		t.Fatalf("dial without a daemon: %v, %d starts", err, starts.Load())
	}
	serveFake(t, d.DaemonSocket())
	c, err := DialRunning(d)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := c.Status(context.Background()); err != nil || st.DeviceName != "alpha" || starts.Load() != 0 {
		t.Fatalf("status %+v %v, %d starts", st, err, starts.Load())
	}
}

func TestDialWithinDeadline(t *testing.T) {
	d := paths.Dirs{Runtime: t.TempDir()}
	var starts atomic.Int64
	startDaemon = func() error { starts.Add(1); return nil }
	t.Cleanup(func() { startDaemon = startDetached })
	begin := time.Now()
	if _, err := DialWithin(d, begin.Add(400*time.Millisecond)); !errors.Is(err, ErrNoDaemon) {
		t.Fatalf("dial: %v", err)
	}
	if took := time.Since(begin); took > time.Second || starts.Load() != 1 {
		t.Fatalf("took %v, %d starts", took, starts.Load())
	}
}

func TestDaemonStartEnv(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "env")
	script := filepath.Join(dir, "falar")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nenv > '"+out+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	executable = func() (string, error) { return script, nil }
	t.Cleanup(func() { executable = os.Executable })
	t.Setenv("CLAUDE_CODE_MESSAGING_TOKEN", "secret-token")
	t.Setenv("CLAUDE_CODE_MESSAGING_SOCKET", "/tmp/s.sock")
	t.Setenv("FALAR_TRANSPORT", "poll")
	startWait = 2 * time.Second
	t.Cleanup(func() { startWait = 5 * time.Second })

	if _, err := Dial(paths.Dirs{Runtime: dir}, false); !errors.Is(err, ErrNoDaemon) {
		t.Fatalf("dial: %v", err)
	}
	env, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("the daemon did not start: %v", err)
	}
	lines := strings.Split(string(env), "\n")
	if slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, "CLAUDE_CODE_") }) ||
		!slices.Contains(lines, "FALAR_TRANSPORT=poll") || !slices.Contains(lines, "HOME="+os.Getenv("HOME")) {
		t.Fatalf("daemon environment:\n%s", env)
	}
}

// TestOldDaemon: a route the daemon does not serve is told apart from a
// 404 it answers itself.
func TestOldDaemon(t *testing.T) {
	d := paths.Dirs{Runtime: t.TempDir()}
	ln, err := net.Listen("unix", d.AdminSocket())
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+daemon.PathAccount, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"no such account"}`))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	c, err := Dial(d, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.TerminalCheck(context.Background()); !errors.Is(err, ErrOldDaemon) {
		t.Fatalf("a missing route: %v", err)
	}
	if _, err := c.Account(context.Background()); errors.Is(err, ErrOldDaemon) || err == nil || err.Error() != "no such account" {
		t.Fatalf("an answered 404: %v", err)
	}
}

func TestStartDetachedRunsSpawn(t *testing.T) {
	dir := t.TempDir()
	script, done := filepath.Join(dir, "falar"), filepath.Join(dir, "done")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n[ \"$*\" = 'daemon --spawn' ] || exit 1\nsleep 0.2\n: > '"+done+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	executable = func() (string, error) { return script, nil }
	t.Cleanup(func() { executable = os.Executable })
	if err := startDetached(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(done); err != nil {
		t.Fatalf("returned before the spawning process ended: %v", err)
	}
}

func TestSpawnDaemonDetaches(t *testing.T) {
	dir := t.TempDir()
	script, out := filepath.Join(dir, "falar"), filepath.Join(dir, "out")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$* $$ $(ps -o pgid= -p $$)\" > '"+out+".tmp'\nmv '"+out+".tmp' '"+out+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	executable = func() (string, error) { return script, nil }
	t.Cleanup(func() { executable = os.Executable })
	if err := SpawnDaemon(); err != nil {
		t.Fatal(err)
	}
	var got []string
	for range 100 {
		if b, err := os.ReadFile(out); err == nil {
			got = strings.Fields(string(b))
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The process group is the script's own: it leads a new session.
	if len(got) != 3 || got[0] != "daemon" || got[2] != got[1] {
		t.Fatalf("the daemon ran as %q", got)
	}
}

func TestDialRefusesOtherUID(t *testing.T) {
	d := paths.Dirs{Runtime: t.TempDir()}
	serveFake(t, d.DaemonSocket())
	serveFake(t, d.AdminSocket())
	var starts atomic.Int64
	startDaemon = func() error { starts.Add(1); return nil }
	t.Cleanup(func() { startDaemon = startDetached })
	c, err := Dial(d, false)
	if err != nil {
		t.Fatal(err)
	}

	peerCred = func(net.Conn) (daemon.Cred, error) { return daemon.Cred{UID: os.Getuid() + 1, PID: os.Getpid()}, nil }
	t.Cleanup(func() { peerCred = daemon.PeerCred })
	for name, dial := range map[string]func() (*Client, error){
		"Dial":        func() (*Client, error) { return Dial(d, false) },
		"Dial admin":  func() (*Client, error) { return Dial(d, true) },
		"DialRunning": func() (*Client, error) { return DialRunning(d) },
		"DialWithin":  func() (*Client, error) { return DialWithin(d, time.Now().Add(time.Second)) },
	} {
		if _, err := dial(); !errors.Is(err, ErrOtherUser) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := Shutdown(context.Background(), d); !errors.Is(err, ErrOtherUser) {
		t.Errorf("Shutdown: %v", err)
	}
	if starts.Load() != 0 {
		t.Errorf("%d starts", starts.Load())
	}
	// A client dialled before checks each new connection again.
	c.hc.CloseIdleConnections()
	if _, err := c.Status(context.Background()); !errors.Is(err, ErrOtherUser) {
		t.Errorf("status over a new connection: %v", err)
	}
}

func TestLinkRoutes(t *testing.T) {
	d := paths.Dirs{Runtime: t.TempDir()}
	ln, err := net.Listen("unix", d.AdminSocket())
	if err != nil {
		t.Fatal(err)
	}
	type call struct{ path, body string }
	var mu sync.Mutex
	var calls []call
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, call{r.Method + " " + r.URL.EscapedPath(), strings.TrimSpace(string(b))})
		mu.Unlock()
		var out any = daemon.LinkInfo{ID: "l1"}
		switch r.URL.Path {
		case daemon.PathLinks:
			out = []daemon.LinkInfo{{ID: "l1"}}
		case daemon.PathLinkInvite:
			out = daemon.LinkInvite{ID: "l1"}
		}
		_ = json.NewEncoder(w).Encode(out)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	c, err := Dial(d, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if ls, err := c.Links(ctx, daemon.LinksReq{Session: "s1"}); err != nil || len(ls) != 1 || ls[0].ID != "l1" {
		t.Fatalf("links %+v %v", ls, err)
	}
	if _, err := c.LinkInvite(ctx, daemon.LinkInviteReq{Session: "s1", Dir: "/w/proj", Label: "acme"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.LinkRedeem(ctx, daemon.LinkRedeemReq{Session: "s1", Dir: "/w/proj", Invite: "inv", Label: "acme", Wake: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.LinkAccept(ctx, "a/b c", daemon.LinkAcceptReq{Fingerprint: "fp", Files: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.LinkScope(ctx, "acme", daemon.LinkScope{Wake: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.LinkRevoke(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	want := []call{
		{"POST /links", `{"session":"s1"}`},
		{"POST /links/invite", `{"session":"s1","dir":"/w/proj","label":"acme"}`},
		{"POST /links/redeem", `{"session":"s1","dir":"/w/proj","invite":"inv","label":"acme","files":false,"wake":true}`},
		{"POST /links/a%2Fb%20c/accept", `{"fingerprint":"fp","files":true,"wake":false}`},
		{"POST /links/acme/scope", `{"files":false,"wake":true}`},
		{"POST /links/acme/revoke", ``},
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(calls, want) {
		t.Fatalf("calls\n%v\nwant\n%v", calls, want)
	}
}

func TestIdleConnectionsClose(t *testing.T) {
	old := idleTimeout
	t.Cleanup(func() { idleTimeout = old })
	idleTimeout = 20 * time.Millisecond
	d := paths.Dirs{Runtime: t.TempDir()}
	ln, err := net.Listen("unix", d.DaemonSocket())
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{}, 10)
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(daemon.Status{State: daemon.StateRunning})
	}), ConnState: func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closed <- struct{}{}
		}
	}}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	c := newClient(d.DaemonSocket())
	if _, err := c.Status(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the idle connection is still open")
	}
}
