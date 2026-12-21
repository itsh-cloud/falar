package daemon

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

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
	ctx := context.WithValue(context.Background(), peerKey{}, Cred{UID: os.Getuid(), PID: 50})
	if err := sv.terminalCheck(ctx); userText(err) != TextRefused {
		t.Fatalf("an unreadable process: %v", err)
	}
	if err := sv.terminalCheck(context.Background()); userText(err) != TextRefused {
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
		sv.core.Store(n.d)
		sv.procs = procTable(proctab.Proc{PID: os.Getpid(), PPID: daemonParent, Name: "falar", TTY: 9},
			proctab.Proc{PID: 900, PPID: 800, Name: "sh"}, proctab.Proc{PID: 800, PPID: 1, Name: "node", Start: 7})
		ctx := context.WithValue(context.Background(), peerKey{}, Cred{UID: os.Getuid(), PID: os.Getpid()})
		if err := sv.terminalCheck(ctx); userText(err) != TextRefused {
			t.Errorf("daemon below %d: %v", daemonParent, err)
		}
	}
}

func TestTerminalCheckRoute(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	serve := func(core *daemon, top string) (sock, admin string) {
		sv := newServer(n.d.log)
		sv.core.Store(core)
		// The daemon and the caller are the test process.
		sv.procs = procTable(proctab.Proc{PID: os.Getpid(), PPID: 900, Name: "falar", TTY: 9},
			proctab.Proc{PID: 900, PPID: 800, Name: "sh"}, proctab.Proc{PID: 800, PPID: 1, Name: top, Start: 7})
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		dir := t.TempDir()
		socks := map[bool]string{}
		for _, isAdmin := range []bool{false, true} {
			socks[isAdmin] = filepath.Join(dir, map[bool]string{false: "d", true: "a"}[isAdmin])
			ln, err := sv.listen(socks[isAdmin])
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = sv.serve(ctx, ln, isAdmin) }()
		}
		return socks[false], socks[true]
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
