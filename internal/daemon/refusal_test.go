package daemon

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/internal/proctab"
	"falar.dev/falar/protocol/api"
)

// A command's chain in these tests: falar (50, terminal 9) below a shell
// (40) below what the case names.
var (
	cmdProc   = proctab.Proc{PID: 50, PPID: 40, Name: "falar", Start: 9, TTY: 9}
	shellProc = proctab.Proc{PID: 40, PPID: 30, Name: "sh", Start: 8, TTY: 9}
	initProc  = proctab.Proc{PID: 1, Name: "init"}
)

// refused runs the check for the process cmdProc in the table ps.
func refused(procs []sessionProc, ps ...proctab.Proc) bool {
	read := procTable(ps...)
	return refuses(proctab.Ancestors(read, cmdProc.PID, maxAncestry), procs, read)
}

func harnessProc(pid int, start int64) []sessionProc {
	return []sessionProc{{PID: pid, Start: start, Harness: true}}
}

func TestRefusesHarnessAncestor(t *testing.T) {
	node := proctab.Proc{PID: 30, PPID: 1, Name: "node", Start: 3}
	if !refused(harnessProc(30, 3), cmdProc, shellProc, node, initProc) {
		t.Fatal("a command below another harness's process was allowed")
	}
	if refused(nil, cmdProc, shellProc, node, initProc) {
		t.Fatal("a command below no session was refused")
	}
}

func TestRefusesMCPAncestor(t *testing.T) {
	mcp := proctab.Proc{PID: 30, PPID: 1, Name: "falar", Start: 3}
	if !refused([]sessionProc{{PID: 30, Start: 3}}, cmdProc, shellProc, mcp, initProc) {
		t.Fatal("a command below a session's falar mcp was allowed")
	}
}

func TestRefusesSharedTerminal(t *testing.T) {
	bash := proctab.Proc{PID: 30, PPID: 1, Name: "bash", Start: 3, TTY: 9}
	harness := proctab.Proc{PID: 70, PPID: 30, Name: "node", Start: 6, TTY: 9}
	if !refused(harnessProc(70, 6), cmdProc, shellProc, bash, initProc, harness) {
		t.Fatal("a command in the terminal of a live harness was allowed")
	}
	if refused(harnessProc(70, 5), cmdProc, shellProc, bash, initProc, harness) {
		t.Fatal("refused for a process that took an ended harness's PID")
	}
	if refused([]sessionProc{{PID: 70, Start: 6}}, cmdProc, shellProc, bash, initProc, harness) {
		t.Fatal("refused for the terminal of a falar mcp")
	}
}

func TestRefusesUnreadableHarnessTerminal(t *testing.T) {
	bash := proctab.Proc{PID: 30, PPID: 1, Name: "bash", Start: 3, TTY: 9}
	table := procTable(cmdProc, shellProc, bash, initProc)
	chain := proctab.Ancestors(table, cmdProc.PID, maxAncestry)
	denied := func(int) (proctab.Proc, error) { return proctab.Proc{}, errors.New("permission denied") }
	if !refuses(chain, harnessProc(70, 6), denied) {
		t.Fatal("allowed although the harness's terminal cannot be read")
	}
	if refuses(chain, harnessProc(70, 6), table) {
		t.Fatal("refused for a harness that has exited")
	}
}

func TestRefusesKnownHarnessName(t *testing.T) {
	for _, name := range []string{"claude", "codex"} {
		if !refused(nil, cmdProc, shellProc, proctab.Proc{PID: 30, PPID: 1, Name: name}, initProc) {
			t.Errorf("a command below %s was allowed", name)
		}
	}
}

func TestRefusalAllowsOtherTerminal(t *testing.T) {
	emulator := proctab.Proc{PID: 20, PPID: 1, Name: "kitty", Start: 1}
	harness := proctab.Proc{PID: 35, PPID: 20, Name: "claude", Start: 3, TTY: 8}
	shell := proctab.Proc{PID: 40, PPID: 20, Name: "zsh", Start: 8, TTY: 9}
	if refused(harnessProc(35, 3), cmdProc, shell, emulator, harness, initProc) {
		t.Fatal("a command in another tab of the terminal emulator was refused")
	}
}

func TestRefusalIgnoresSharedParents(t *testing.T) {
	manager := proctab.Proc{PID: 30, PPID: 1, Name: "systemd", Start: 3}
	if refused(append(harnessProc(30, 3), harnessProc(1, 0)...), cmdProc, shellProc, manager, initProc) {
		t.Error("refused because the user's service manager or PID 1 is a session's harness")
	}
	// Any other process of that name is a harness like every other.
	upper := proctab.Proc{PID: 20, PPID: 1, Name: "bash", Start: 2}
	manager.PPID = 20
	if !refused(harnessProc(30, 3), cmdProc, shellProc, manager, upper, initProc) {
		t.Error("a process named systemd below another one was ignored")
	}
	// PID 1 need not be readable.
	if refused(nil, cmdProc, shellProc, proctab.Proc{PID: 30, PPID: 1, Name: "bash"}) {
		t.Error("refused because PID 1 cannot be read")
	}
	if refused(nil, cmdProc, shellProc, proctab.Proc{PID: 30, PPID: 0, Name: "bash"}) {
		t.Error("refused below a process without a parent, as in a container")
	}
	if !refused(nil, cmdProc, shellProc, proctab.Proc{PID: 30, PPID: 1, Name: "bash"}, proctab.Proc{PID: 1, Name: "codex"}) {
		t.Error("a harness that is PID 1 was allowed")
	}
}

func TestRefusalStartTimeDiffers(t *testing.T) {
	node := proctab.Proc{PID: 30, PPID: 1, Name: "node", Start: 4}
	if refused(harnessProc(30, 3), cmdProc, shellProc, node, initProc) {
		t.Fatal("refused for a process that took an ended harness's PID")
	}
}

func TestRefusalZeroStartComparesPID(t *testing.T) {
	node := proctab.Proc{PID: 30, PPID: 1, Name: "node", Start: 4}
	if !refused(harnessProc(30, 0), cmdProc, shellProc, node, initProc) {
		t.Fatal("a session stored without a start time does not refuse")
	}
}

func TestRefusesIncompleteChain(t *testing.T) {
	if !refused(nil, cmdProc, shellProc, initProc) {
		t.Error("allowed although a parent cannot be read")
	}
	var deep []proctab.Proc
	for pid := 1000; pid > 1000-maxAncestry-5; pid-- {
		deep = append(deep, proctab.Proc{PID: pid, PPID: pid - 1, Name: "sh", TTY: 9})
	}
	if read := procTable(deep...); !refuses(proctab.Ancestors(read, 1000, maxAncestry), nil, read) {
		t.Error("allowed although the chain is longer than the walk")
	}
	noTTY := cmdProc
	noTTY.TTY = 0
	if !refused(nil, noTTY, shellProc, proctab.Proc{PID: 30, PPID: 1, Name: "bash"}, initProc) {
		t.Error("allowed without a controlling terminal")
	}
}

func TestRefusalUnreadablePeer(t *testing.T) {
	sv := newServer(nil)
	sv.procs = func(int) (proctab.Proc, error) { return proctab.Proc{}, errors.New("permission denied") }
	ctx := context.WithValue(context.Background(), peerKey{}, peerConn{peer: Cred{UID: os.Getuid(), PID: 50}})
	if err := sv.terminalCheck(ctx, nil); userText(err) != TextRefused {
		t.Fatalf("an unreadable process: %v", err)
	}
	if err := sv.terminalCheck(context.Background(), nil); userText(err) != TextRefused {
		t.Fatalf("no process: %v", err)
	}
}

// TestRefusesBelowDaemonAncestor: a daemon started from the agent's own
// shell, with or without a kernel session of its own, does not hide the
// harness above both.
func TestRefusesBelowDaemonAncestor(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	n.mustRegister(Register{HarnessPID: 800, HarnessStart: 7, Harness: "other"})
	for _, daemonParent := range []int{900, 800} {
		sv := newServer(nil)
		sv.procs = procTable(proctab.Proc{PID: os.Getpid(), PPID: daemonParent, Name: "falar", TTY: 9},
			proctab.Proc{PID: 900, PPID: 800, Name: "sh"}, proctab.Proc{PID: 800, PPID: 1, Name: "node", Start: 7})
		ctx := context.WithValue(context.Background(), peerKey{}, peerConn{peer: Cred{UID: os.Getuid(), PID: os.Getpid()}, start: new(int64)})
		if err := sv.terminalCheck(ctx, n.d); userText(err) != TextRefused {
			t.Errorf("daemon below %d: %v", daemonParent, err)
		}
	}
}

func TestTerminalCheckRoute(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	serve := func(core *daemon, top string) (sock, admin string) {
		sv := newServer(n.d.log)
		sv.core.Store(core)
		sv.procs = callerBelow(top)
		return serveSockets(t, sv)
	}
	check := func(sock string) (int, string) { return call(t, sock, http.MethodPost, PathTerminalCheck, nil, nil) }

	sock, admin := serve(n.d, "node")
	if code, msg := check(admin); code != http.StatusOK {
		t.Fatalf("no live session: %d %s", code, msg)
	}
	if code, _ := check(sock); code != http.StatusNotFound {
		t.Fatalf("on daemon.sock: %d", code)
	}
	ls := n.mustRegister(Register{HarnessPID: 800, HarnessStart: 7, Harness: "other"})
	if code, msg := check(admin); code != http.StatusForbidden || msg != TextRefused {
		t.Fatalf("below a live session: %d %s", code, msg)
	}
	_, bare := serve(nil, "node")
	if code, msg := check(bare); code != http.StatusOK {
		t.Fatalf("not set up: %d %s", code, msg)
	}
	_, bare = serve(nil, "claude")
	if code, msg := check(bare); code != http.StatusForbidden || msg != TextRefused {
		t.Fatalf("not set up, below claude: %d %s", code, msg)
	}
	s := n.stored(ls.ID)
	s.EndedAt, s.Status = n.d.nowSecond(), api.StatusOffline
	if err := n.d.store.UpsertSession(s); err != nil {
		t.Fatal(err)
	}
	if code, msg := check(admin); code != http.StatusOK {
		t.Fatalf("below an ended session: %d %s", code, msg)
	}
}

// TestRefusesAfterUserEnd: the agent of a session the user ended still
// runs, so its shell is refused as before. A later process with the
// harness's PID is not, nor is another terminal.
func TestRefusesAfterUserEnd(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	ls := n.mustRegister(Register{HarnessPID: 800, HarnessStart: 7, Harness: "other"})
	if _, err := n.d.endSession(bg, ls.ID); err != nil {
		t.Fatal(err)
	}
	procs, err := n.d.sessionProcs()
	if err != nil {
		t.Fatal(err)
	}
	below := func(start int64) bool {
		table := procTable(proctab.Proc{PID: 30, PPID: 800, Name: "sh", TTY: 9},
			proctab.Proc{PID: 800, PPID: 1, Name: "node", Start: start, TTY: 9}, proctab.Proc{PID: 1, Name: "init"})
		return refuses(proctab.Ancestors(table, 30, maxAncestry), procs, table)
	}
	if !below(7) || below(8) {
		t.Fatalf("refused below the ended session's harness: %v, below a later process: %v", below(7), below(8))
	}
	table := procTable(proctab.Proc{PID: 40, PPID: 1, Name: "bash", TTY: 9},
		proctab.Proc{PID: 800, PPID: 1, Name: "node", Start: 7, TTY: 9}, proctab.Proc{PID: 1, Name: "init"})
	if refuses(proctab.Ancestors(table, 40, maxAncestry), procs, table) {
		t.Fatal("refused in the ended session's terminal outside its harness")
	}
}

// TestUserOnlyWaitsForState: a request that arrives while the state loads
// must not pass a check that saw no sessions.
func TestUserOnlyWaitsForState(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	ls := n.mustRegister(Register{HarnessPID: 800, HarnessStart: 7, Harness: "other"})
	sv := newServer(n.d.log)
	table := callerBelow("node")
	var reads atomic.Int32
	sv.procs = func(pid int) (proctab.Proc, error) {
		if reads.Add(1) > 1 { // the first is of the new connection
			sv.core.Store(n.d)
		}
		return table(pid)
	}
	_, admin := serveSockets(t, sv)
	path := "/sessions/" + ls.ID + "/end"
	if code, msg := call(t, admin, http.MethodPost, path, nil, nil); code != http.StatusServiceUnavailable || msg != StateNotSetUp {
		t.Fatalf("while the state loads: %d %s", code, msg)
	}
	sv.core.Store(n.d)
	if code, msg := call(t, admin, http.MethodPost, path, nil, nil); code != http.StatusForbidden || !n.stored(ls.ID).EndedAt.IsZero() {
		t.Fatalf("once it is loaded: %d %s", code, msg)
	}
}

// setLoadWait makes the terminal check wait d for a load.
func setLoadWait(t *testing.T, d time.Duration) {
	t.Helper()
	was := loadWait
	loadWait = d
	t.Cleanup(func() { loadWait = was })
}

// TestTerminalCheckWaitsForLoad: a login asks nothing else, so during every
// load, the first or a later one, the check waits and refuses when that
// takes too long. It then answers by the daemon the load ended with.
func TestTerminalCheckWaitsForLoad(t *testing.T) {
	setLoadWait(t, 100*time.Millisecond)
	n := newNet(t, "alpha").nodes[0]
	n.mustRegister(Register{HarnessPID: 800, HarnessStart: 7, Harness: "other"})
	sv := newServer(n.d.log)
	sv.procs = callerBelow("node")
	_, admin := serveSockets(t, sv)
	check := func() int {
		code, _ := call(t, admin, http.MethodPost, PathTerminalCheck, nil, nil)
		return code
	}
	for _, what := range []string{"the first load", "a reload"} {
		sv.beginLoad()
		for range 3 {
			if code := check(); code != http.StatusForbidden {
				t.Fatalf("during %s: %d", what, code)
			}
		}
		sv.endLoad(n.d)
		if code := check(); code != http.StatusForbidden {
			t.Fatalf("below a live session after %s: %d", what, code)
		}
	}
	loadWait = time.Minute
	for _, c := range []struct {
		core *daemon
		want int
	}{{n.d, http.StatusForbidden}, {nil, http.StatusOK}} {
		sv.beginLoad()
		answer := make(chan int, 1)
		go func() { answer <- check() }()
		select {
		case code := <-answer:
			t.Fatalf("answered %d during the load", code)
		case <-time.After(100 * time.Millisecond):
		}
		sv.endLoad(c.core)
		if code := <-answer; code != c.want {
			t.Errorf("a check that waited, device set up %v: %d, want %d", c.core != nil, code, c.want)
		}
	}
}

// TestRequestsWaitForLoad: the sockets are open before the state is loaded. A
// request that comes in between waits for the load, instead of hearing that a
// device that is set up is not.
func TestRequestsWaitForLoad(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	sv := newServer(n.d.log)
	sv.procs = callerBelow("sh")
	local, admin := serveSockets(t, sv)
	for what, ask := range map[string]func() (int, string){
		"the state": func() (int, string) {
			var st Status
			code, msg := call(t, local, http.MethodGet, "/status", nil, &st)
			return code, cmp.Or(msg, st.State)
		},
		"a body":            func() (int, string) { return call(t, local, http.MethodPost, PathLinks, LinksReq{}, nil) },
		"an admin route":    func() (int, string) { return call(t, admin, http.MethodGet, "/devices", nil, nil) },
		"one for the user":  func() (int, string) { return call(t, admin, http.MethodGet, PathOps, nil, nil) },
		"one named by path": func() (int, string) { return call(t, admin, http.MethodPost, "/sessions/none/asking", nil, nil) },
	} {
		for _, core := range []*daemon{n.d, nil} {
			setLoadWait(t, time.Minute)
			sv.beginLoad()
			answer := make(chan string, 1)
			go func() { _, msg := ask(); answer <- msg }()
			select {
			case msg := <-answer:
				t.Errorf("%s, during the load: %q", what, msg)
				answer <- msg
			case <-time.After(100 * time.Millisecond):
			}
			sv.endLoad(core)
			if msg := <-answer; (msg == StateNotSetUp) != (core == nil) {
				t.Errorf("%s, after the load, set up %v: %q", what, core != nil, msg)
			}
		}
		setLoadWait(t, 10*time.Millisecond)
		sv.beginLoad()
		if code, msg := ask(); code != http.StatusServiceUnavailable || msg != TextLoading {
			t.Errorf("%s, in a load that takes too long: %d %q", what, code, msg)
		}
		sv.endLoad(n.d)
	}
}

// TestRunHoldsTerminalCheckInLoad: the running daemon answers the check
// after each load, of a device that is set up or not, and not during one, a
// reload for a new token included.
func TestRunHoldsTerminalCheckInLoad(t *testing.T) {
	setLoadWait(t, 5*time.Minute)
	n := newNet(t, "alpha").nodes[0]
	n.stop()
	setUp := paths.Dirs{Data: filepath.Dir(n.dbPath), Config: t.TempDir(), Runtime: t.TempDir()}
	if err := (keystore.FileStore{Path: setUp.KeysFile()}).Save(n.keys); err != nil {
		t.Fatal(err)
	}
	creds := paths.Credentials{Relay: n.net.relay.srv.URL, Account: n.net.account, DeviceID: n.id, DeviceToken: n.token}
	if err := paths.SaveCredentials(setUp, creds); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { load = loadCore })
	t.Chdir(t.TempDir()) // Run changes the working directory
	for what, dirs := range map[string]paths.Dirs{"set up": setUp, "not set up": testDirs(t)} {
		ctx, cancel := context.WithCancel(bg)
		// Each load announces itself and then waits to be let go.
		begun, let := make(chan struct{}), make(chan struct{})
		load = func(dirs paths.Dirs, log *slog.Logger) (*daemon, *store.Store, error) {
			select {
			case begun <- struct{}{}:
				<-let
			case <-ctx.Done():
			}
			return loadCore(dirs, log)
		}
		done := make(chan error, 1)
		go func() { done <- Run(ctx, dirs) }()
		held := func(which string) {
			t.Helper()
			<-begun
			answered := make(chan int, 1)
			go func() {
				code, _ := call(t, dirs.AdminSocket(), http.MethodPost, PathTerminalCheck, nil, nil)
				answered <- code
			}()
			select {
			case code := <-answered:
				t.Errorf("%s, %s: answered %d during the load", what, which, code)
				let <- struct{}{}
				return
			case <-time.After(200 * time.Millisecond):
			}
			let <- struct{}{}
			select {
			case <-answered:
			case <-time.After(time.Minute):
				t.Errorf("%s, %s: no answer after the load", what, which)
			}
		}
		held("the first load")
		if what == "set up" {
			creds.DeviceToken = n.net.relay.addToken(n.id)
			if err := paths.SaveCredentials(dirs, creds); err != nil {
				t.Fatal(err)
			}
		}
		held("the next load")
		cancel()
		if err := <-done; err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// TestSessionProcsListsEveryMCP: each falar mcp of a Codex session counts,
// not only the last one that registered.
func TestSessionProcsListsEveryMCP(t *testing.T) {
	n := newNetWith(t, withProcs(proctab.Proc{PID: 7101, Start: 1}, proctab.Proc{PID: 7102, Start: 2}), "alpha").nodes[0]
	for pid, start := range map[int]int64{7101: 1, 7102: 2} {
		n.mustRegister(Register{HarnessPID: 6000, Harness: api.HarnessCodex, HarnessSessionID: thread1, MCPPID: pid, MCPStart: start})
	}
	procs, err := n.d.sessionProcs()
	if err != nil {
		t.Fatal(err)
	}
	for pid, start := range map[int]int64{7101: 1, 7102: 2} {
		found := false
		for _, p := range procs {
			found = found || p.PID == pid && p.Start == start
		}
		if !found {
			t.Errorf("falar mcp %d is not listed: %+v", pid, procs)
		}
	}
}

// openAdminRoutes are the admin routes any caller of the user may use.
// Each only reads what is no secret of an operation, except the shutdown,
// which a login needs before it moves the state aside.
var openAdminRoutes = []string{
	"GET /account", "GET /devices", "GET /links/sessions", "GET /pairings", "GET /plan", "POST /devices/activity",
	"POST /devices/rotations", "POST /links", "POST /projects", "POST /projects/folder", "POST /shutdown", "POST /terminal/check",
}

// TestAdminRoutesRefuse walks every admin route: below a live harness each
// answers the refusal before anything else, or is one of openAdminRoutes.
func TestAdminRoutesRefuse(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	n.mustRegister(Register{HarnessPID: 800, HarnessStart: 7, Harness: "other"})
	sv := newServer(n.d.log)
	sv.core.Store(n.d)
	sv.procs = callerBelow("node")
	_, below := serveSockets(t, sv)
	_, clean := serveNode(t, newNet(t, "beta").nodes[0], nil)
	open := map[string]bool{}
	for _, r := range sv.adminRoutes() {
		if r.pattern == "POST /shutdown" {
			open[r.pattern] = r.open != ""
			continue // a success would end the test's daemon
		}
		method, path, _ := strings.Cut(r.pattern, " ")
		path = strings.ReplaceAll(path, "{id}", "none")
		if code, msg := call(t, below, method, path, struct{}{}, nil); code != http.StatusForbidden || msg != TextRefused {
			open[r.pattern] = true
			if r.open == "" {
				t.Errorf("%s below a live harness: %d %s", r.pattern, code, msg)
			}
		} else if r.open != "" && r.pattern != "POST "+PathTerminalCheck {
			t.Errorf("%s is open and was refused", r.pattern)
		}
		if code, msg := call(t, clean, method, path, struct{}{}, nil); code == 0 || msg == TextRefused {
			t.Errorf("%s in the user's own terminal: %d %s", r.pattern, code, msg)
		}
	}
	open["POST "+PathTerminalCheck] = true
	if got := slices.Sorted(maps.Keys(open)); !slices.Equal(got, openAdminRoutes) {
		t.Errorf("open routes %q, want %q", got, openAdminRoutes)
	}
}

// TestAdminRoutesOwnMCP walks every admin route as the falar mcp of a
// session, below its harness, with an operation it prepared: only the
// operation's view and a dialog's confirmation let it in.
func TestAdminRoutesOwnMCP(t *testing.T) {
	self, n := selfBelowClaude(t)
	n.mustRegister(Register{HarnessPID: 800, HarnessStart: 7, Harness: "other"})
	s := linkSession(t, n, t.TempDir()).ID
	ownedBy(t, n, s, self.PID, self.Start)
	op, err := n.d.prepareOp(bg, Cred{PID: self.PID}, OpPrepare{Session: s, Kind: OpLinkInvite, Params: OpParams{Label: "x"}})
	if err != nil {
		t.Fatal(err)
	}
	sv := newServer(n.d.log)
	sv.core.Store(n.d)
	sv.procs = callerBelow("node")
	_, admin := serveSockets(t, sv)
	letIn := func(id string) []string {
		var in []string
		for _, r := range sv.adminRoutes() {
			if r.open != "" {
				continue
			}
			method, path, _ := strings.Cut(r.pattern, " ")
			body := map[string]any{}
			if strings.HasSuffix(r.pattern, "/"+OpStepConfirm) && strings.Contains(r.pattern, PathOps) {
				body["dialog"] = true
			}
			code, msg := call(t, admin, method, strings.ReplaceAll(path, "{id}", id), body, nil)
			if code != http.StatusForbidden || msg != TextRefused {
				in = append(in, r.pattern)
			}
		}
		slices.Sort(in)
		return in
	}
	in := letIn(op.ID)
	want := []string{"GET /ops/{id}", "POST /ops/{id}/confirm"}
	if !slices.Equal(in, want) || !slices.Equal(slices.Sorted(maps.Keys(ownOpRoutes)), want) {
		t.Fatalf("let in at %q, want %q", in, want)
	}
	if _, ok := storedOp(t, n, op.ID); !ok {
		t.Fatal("a refused request ended the operation")
	}
	o, _ := storedOp(t, n, op.ID)
	o.ID, o.Code, o.Kind = "withdrawal", "W-0000", OpWithdraw
	if err := n.d.store.PutOp(o, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if in := letIn(o.ID); in != nil {
		t.Fatalf("let in at %q for a withdrawal", in)
	}
}

// TestRefusedRoutesDoNothing: a request straight to the socket from below
// a live harness leaves the links and the device list as they were.
func TestRefusedRoutesDoNothing(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.redeemed(false, false)
	fp := storedLink(t, p.nb, id).Fingerprint
	tn := newNet(t, "alpha", "gamma")
	serve := func(n *node) string {
		n.mustRegister(Register{HarnessPID: 800, HarnessStart: 7, Harness: "other"})
		sv := newServer(n.d.log)
		sv.core.Store(n.d)
		sv.procs = callerBelow("node")
		_, admin := serveSockets(t, sv)
		return admin
	}
	links, devices := serve(p.na), serve(tn.nodes[0])
	head, _ := tn.head()
	for _, c := range []struct {
		sock, path string
		body       any
	}{
		{links, PathLinkInvite, LinkInviteReq{Session: p.sa.ID, Dir: sessDir(p.na, p.sa.ID), Label: "another"}},
		{links, LinkPath(id, LinkStepAccept), LinkAcceptReq{Fingerprint: fp}},
		{links, LinkPath(id, LinkStepScope), LinkScope{Wake: true}},
		{links, LinkPath(id, LinkStepRevoke), nil},
		{links, LinkPath(id, LinkStepFingerprint), nil},
		{links, PathWithdraw, api.Withdraw{}},
		{devices, "/devices/" + tn.nodes[1].id.String() + "/revoke", nil},
	} {
		if code, msg := call(t, c.sock, http.MethodPost, c.path, c.body, nil); code != http.StatusForbidden || msg != TextRefused {
			t.Errorf("%s: %d %s", c.path, code, msg)
		}
	}
	all, err := p.na.d.store.XLinks()
	if err != nil || len(all) != 1 || all[0].State != "redeemed" || all[0].Pending != nil || all[0].Wake {
		t.Errorf("links after the refused requests: %+v %v", all, err)
	}
	if now, _ := tn.head(); now != head {
		t.Error("a refused revoke changed the device list")
	}
}

// TestCallerIsTheOpener: once the process that opened a connection is
// gone, a request over it is refused, whatever has its process ID now.
func TestCallerIsTheOpener(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	self := os.Getpid()
	opener := procTable(proctab.Proc{PID: self, PPID: 900, Name: "sh", TTY: 9, Start: 5}, proctab.Proc{PID: 900, PPID: 1, Name: "claude", Start: 4})
	successor := procTable(proctab.Proc{PID: self, PPID: 901, Name: "sh", TTY: 9, Start: 8}, proctab.Proc{PID: 901, PPID: 1, Name: "bash", Start: 7})
	var reused atomic.Bool
	sv := newServer(n.d.log)
	sv.procs = func(pid int) (proctab.Proc, error) {
		if reused.Load() {
			return successor(pid)
		}
		return opener(pid)
	}
	sv.core.Store(n.d)
	_, admin := serveSockets(t, sv)
	old := socketClient(admin)
	if code, msg := callOver(t, old, http.MethodPost, PathTerminalCheck, nil, nil); code != http.StatusForbidden {
		t.Fatalf("the opener itself: %d %s", code, msg)
	}
	reused.Store(true)
	if code, msg := callOver(t, old, http.MethodPost, PathTerminalCheck, nil, nil); code != http.StatusForbidden {
		t.Errorf("over the old connection: %d %s", code, msg)
	}
	if code, msg := call(t, admin, http.MethodPost, PathTerminalCheck, nil, nil); code != http.StatusOK {
		t.Errorf("the later process over a connection of its own: %d %s", code, msg)
	}
	sv = newServer(n.d.log)
	sv.core.Store(n.d)
	var tries atomic.Int32
	sv.procs = func(pid int) (proctab.Proc, error) {
		if tries.Add(1) == 1 {
			return proctab.Proc{}, errors.New("permission denied")
		}
		return successor(pid)
	}
	_, admin = serveSockets(t, sv)
	if code, msg := call(t, admin, http.MethodPost, PathTerminalCheck, nil, nil); code != http.StatusForbidden || msg != TextRefused {
		t.Errorf("an opener that could not be read: %d %s", code, msg)
	}
}

// TestOwnMCPIsTheOpener: the same for the falar mcp that prepared an
// operation, which the terminal check lets in to its view alone.
func TestOwnMCPIsTheOpener(t *testing.T) {
	self, n := selfBelowClaude(t)
	s := linkSession(t, n, t.TempDir()).ID
	ownedBy(t, n, s, self.PID, self.Start)
	op, err := n.d.prepareOp(bg, Cred{PID: self.PID}, OpPrepare{Session: s, Kind: OpLinkInvite, Params: OpParams{Label: "x"}})
	if err != nil {
		t.Fatal(err)
	}
	var start atomic.Int64
	sv := newServer(n.d.log)
	sv.core.Store(n.d)
	sv.procs = func(pid int) (proctab.Proc, error) {
		p, err := callerBelow("claude")(pid)
		p.Start += start.Load()
		return p, err
	}
	_, admin := serveSockets(t, sv)
	old := socketClient(admin)
	if code, msg := callOver(t, old, http.MethodGet, OpPath(op.ID, ""), nil, nil); code != http.StatusOK {
		t.Fatalf("the opener: %d %s", code, msg)
	}
	start.Store(1)
	if code, msg := callOver(t, old, http.MethodGet, OpPath(op.ID, ""), nil, nil); code != http.StatusForbidden {
		t.Errorf("over the old connection: %d %s", code, msg)
	}
}
