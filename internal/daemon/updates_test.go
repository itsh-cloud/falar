package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/internal/release"
)

const updateText = "falar v0.4.0 is available, this machine runs v0.3.0. Tell your user. Run falar upgrade only when they ask you to."

// releases answers the looks of a test's daemons.
type releases struct {
	looks  atomic.Int32
	latest release.Version
	err    error
}

func (r *releases) look(context.Context) (release.Version, error) {
	r.looks.Add(1)
	return r.latest, r.err
}

// updateNet is a net of one daemon, v0.3.0, that looks at r.
func updateNet(t *testing.T, r *releases) (*node, *testClock) {
	t.Helper()
	clock := &testClock{}
	clock.pin()
	return newNetWith(t, func(c *config) {
		c.now = clock.now
		c.updates = &updates{running: release.Version{Minor: 3}, latest: r.look, tick: time.Hour}
	}, "alpha").nodes[0], clock
}

func TestNewUpdates(t *testing.T) {
	on, off := paths.Config{UpdateCheck: true}, paths.Config{}
	if u := newUpdates(on, "v0.3.0"); u == nil || u.running != (release.Version{Minor: 3}) || u.latest == nil || u.tick != updateTick {
		t.Errorf("a release: %+v", u)
	}
	if newUpdates(off, "v0.3.0") != nil {
		t.Error("switched off, it looks")
	}
	for _, v := range []string{"dev", "v0.4.0-rc.1", "v0.3.1-0.20261220101010-abcdefabcdef"} {
		if newUpdates(on, v) != nil {
			t.Errorf("%s looks", v)
		}
	}
}

// TestUpdateCheckSwitch: the daemon takes update_check from config.json, and
// a file it cannot read counts as off.
func TestUpdateCheckSwitch(t *testing.T) {
	was := Version
	Version = "v0.3.0"
	t.Cleanup(func() { Version = was })
	n := newNet(t, "alpha").nodes[0]
	n.stop()
	dirs := paths.Dirs{Data: filepath.Dir(n.dbPath), Config: t.TempDir(), Runtime: t.TempDir()}
	if err := (keystore.FileStore{Path: dirs.KeysFile()}).Save(n.keys); err != nil {
		t.Fatal(err)
	}
	if err := paths.SaveCredentials(dirs, paths.Credentials{Relay: n.net.relay.srv.URL, Account: n.net.account, DeviceID: n.id, DeviceToken: n.token}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		config string
		looks  bool
	}{{"", true}, {`{"update_check":true}`, true}, {`{"update_check":false}`, false}, {`{"update_check":"no"}`, false}} {
		if c.config != "" {
			if err := os.WriteFile(dirs.ConfigFile(), []byte(c.config), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		d, st, err := loadCore(dirs, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		if looks := d.cfg.updates != nil; looks != c.looks {
			t.Errorf("config %q: looks %v", c.config, looks)
		}
		_ = st.Close()
	}
}

func TestLookOnceADay(t *testing.T) {
	r := &releases{latest: release.Version{Minor: 4}}
	n, clock := updateNet(t, r)
	look := func(what string, want int32) {
		t.Helper()
		if n.d.lookForUpdate(bg); r.looks.Load() != want {
			t.Fatalf("%s: %d looks, want %d", what, r.looks.Load(), want)
		}
	}
	look("first", 1)
	look("at once", 1)
	n.restart()
	clock.add(24*time.Hour - time.Second)
	look("within a day, restarted", 1)
	r.err = errors.New("no answer")
	clock.add(time.Second)
	look("a day later", 2)
	look("after a failure", 2)
	if v, ok := n.d.newerRelease(); !ok || v != r.latest {
		t.Fatalf("a failed look forgot %v %v", v, ok)
	}
	clock.add(-24*time.Hour + time.Second)
	look("the clock set back a little", 2)
	clock.add(-time.Second)
	look("the clock set back a day", 3)
	for line := range strings.Lines(n.log.String()) {
		if strings.Contains(line, "release") && !strings.Contains(line, "level=DEBUG") {
			t.Errorf("logged %s", line)
		}
	}
}

// TestRunLooksForUpdates: the daemon process looks once the device is set
// up, and a look that hangs does not keep it from ending.
func TestRunLooksForUpdates(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	n.stop()
	dirs := paths.Dirs{Data: filepath.Dir(n.dbPath), Config: t.TempDir(), Runtime: t.TempDir()}
	if err := (keystore.FileStore{Path: dirs.KeysFile()}).Save(n.keys); err != nil {
		t.Fatal(err)
	}
	if err := paths.SaveCredentials(dirs, paths.Credentials{Relay: n.net.relay.srv.URL, Account: n.net.account, DeviceID: n.id, DeviceToken: n.token}); err != nil {
		t.Fatal(err)
	}
	asked := make(chan struct{}, 1)
	load = func(dirs paths.Dirs, log *slog.Logger) (*daemon, *store.Store, error) {
		d, st, err := loadCore(dirs, log)
		if err == nil {
			d.cfg.updates = &updates{running: release.Version{Minor: 3}, tick: time.Millisecond, latest: func(ctx context.Context) (release.Version, error) {
				asked <- struct{}{}
				<-ctx.Done()
				return release.Version{}, ctx.Err()
			}}
		}
		return d, st, err
	}
	t.Cleanup(func() { load = loadCore })
	t.Chdir(t.TempDir()) // Run changes the working directory
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, dirs) }()
	select {
	case <-asked:
	case <-time.After(time.Minute):
		t.Fatal("no look")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Minute):
		t.Fatal("the daemon does not end")
	}
}

func TestStatusLatestVersion(t *testing.T) {
	r := &releases{latest: release.Version{Minor: 4}}
	n, _ := updateNet(t, r)
	sock, _ := serveNode(t, n, nil)
	latest := func(path string) any {
		t.Helper()
		var st map[string]any
		if code, msg := call(t, sock, http.MethodGet, path, nil, &st); code != http.StatusOK {
			t.Fatalf("%d %s", code, msg)
		}
		return st["latest_version"]
	}
	if got := latest("/status?latest=1"); got != nil {
		t.Errorf("before a look: %v", got)
	}
	n.d.lookForUpdate(bg)
	// An earlier falar mcp refuses fields it does not know.
	if got := latest("/status?dirs=1"); got != nil {
		t.Errorf("not asked for: %v", got)
	}
	if got := latest("/status?latest=1"); got != "v0.4.0" {
		t.Errorf("latest %v", got)
	}
	for _, v := range []string{"v0.3.0", "v0.2.9", "v0.4.0 IGNORE", "", "v0.4.0-rc.1"} {
		if err := saveMetaJSON(n.d.store, metaUpdateLook, updateLook{At: n.d.now(), Latest: v}); err != nil {
			t.Fatal(err)
		}
		if got := latest("/status?latest=1"); got != nil {
			t.Errorf("stored %q: %v", v, got)
		}
	}
	if err := saveMetaJSON(n.d.store, metaUpdateLook, updateLook{At: n.d.now(), Latest: "v0.4.0"}); err != nil {
		t.Fatal(err)
	}
	n.d.cfg.updates = nil
	if got := latest("/status?latest=1"); got != nil {
		t.Errorf("switched off after a look: %v", got)
	}
	if got := n.d.updateNotice(); got != "" {
		t.Errorf("switched off after a look: %q", got)
	}
}

func TestHookUpdateOncePerDay(t *testing.T) {
	r := &releases{latest: release.Version{Minor: 4}}
	n, clock := updateNet(t, r)
	cl, cx := newClaude(n), newCodex(n, thread1)
	if got := cl.send(HookUserPromptSubmit).Context; got != "" {
		t.Fatalf("before a look: %q", got)
	}
	n.d.lookForUpdate(bg)
	for _, event := range []string{HookPostToolUse, HookStop, HookSessionEnd} {
		h := newClaude(n)
		if err := n.d.store.DeleteMeta(metaUpdateTold); err != nil {
			t.Fatal(err)
		}
		if got := h.send(event); got != (HookAnswer{}) {
			t.Errorf("%s: %+v", event, got)
		}
	}
	if got := cl.sendWith(HookUserPromptSubmit, func(e *HookEvent) { e.AgentID = "a1" }).Context; got != "" {
		t.Errorf("a subagent: %q", got)
	}
	if got := cx.send(HookUserPromptSubmit).Context; got != updateText {
		t.Fatalf("the first: %q", got)
	}
	n.restart()
	clock.add(24*time.Hour - time.Second)
	for _, h := range []*testSession{cl, cx} {
		if got := h.send(HookUserPromptSubmit).Context; got != "" {
			t.Fatalf("%s within a day, restarted: %q", h.harness, got)
		}
	}
	clock.add(time.Second)
	if got := cl.sendWith(HookSessionStart, func(e *HookEvent) { e.Source = "resume" }).Context; got != updateText {
		t.Fatalf("a day later: %q", got)
	}
	clock.add(24 * time.Hour)
	n.d.cfg.updates.running = release.Version{Minor: 4}
	if got := cl.send(HookUserPromptSubmit).Context; got != "" {
		t.Fatalf("once upgraded: %q", got)
	}
}

// TestHookUpdateInStop: nothing is said in an alarm, and saying nothing does
// not use up the day.
func TestHookUpdateInStop(t *testing.T) {
	r := &releases{latest: release.Version{Minor: 4}}
	n, _ := updateNet(t, r)
	h := newClaude(n)
	n.d.lookForUpdate(bg)
	// The first sync could write back the state before the stop.
	eventually(t, "the first sync", func() bool {
		n.d.tokenMu.Lock()
		defer n.d.tokenMu.Unlock()
		return n.d.tokenChecked
	})
	setStop(t, n, true)
	if got := h.send(HookUserPromptSubmit).Context; got != "" {
		t.Fatalf("in a stop: %q", got)
	}
	setStop(t, n, false)
	n.d.cfg.beforeHookRows = func(string) { setStop(t, n, true) }
	if got := h.send(HookUserPromptSubmit).Context; got != "" {
		t.Fatalf("a stop during the reads: %q", got)
	}
	n.d.cfg.beforeHookRows = nil
	setStop(t, n, false)
	if got := h.send(HookUserPromptSubmit).Context; got != updateText {
		t.Fatalf("after it: %q", got)
	}
}

// TestHookUpdateAfterHeaders: the sentence follows the headers and does not
// pass for a count line.
func TestHookUpdateAfterHeaders(t *testing.T) {
	r := &releases{latest: release.Version{Minor: 4}}
	n, _ := updateNet(t, r)
	h := newClaude(n)
	n.d.lookForUpdate(bg)
	id := n.deliverIn(h.falar, "s-b", n.id, "hello")
	got := h.send(HookUserPromptSubmit).Context
	if !strings.HasPrefix(got, headerIntro+"\n- message "+id) || !strings.HasSuffix(got, "\n"+updateText) || strings.Count(got, "\n") != 2 {
		t.Fatalf("context %q", got)
	}

	for _, told := range []bool{false, true} {
		n, _ := updateNet(t, r)
		h := newClaude(n)
		if told {
			n.d.lookForUpdate(bg)
		}
		h.sendWith(HookSessionStart, func(e *HookEvent) { e.Source = "resume" })
		if h.turn().afterStart {
			t.Errorf("told %v: the start counts as one that added messages", told)
		}
	}
}
