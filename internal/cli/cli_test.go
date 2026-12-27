package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/internal/release"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

type syncBuf struct {
	mu      sync.Mutex
	b       bytes.Buffer
	onWrite func(all string) // runs after each write with everything written
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	n, err := s.b.Write(p)
	var all string
	if s.onWrite != nil {
		all = s.b.String()
	}
	s.mu.Unlock()
	if s.onWrite != nil {
		s.onWrite(all)
	}
	return n, err
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type fakeAdmin struct {
	mu        sync.Mutex
	pairings  []api.PairingSummary
	approving daemon.Approving
	approved  []string
	confirmed []string
	codes     []string // the codes Confirm was given
	aborted   []string
	devices   []daemon.DeviceInfo
	choices   [][]devicekey.ID // choices of machines received
	choiceErr error
	abortErr  error
	revoked   []devicekey.ID
	// pairingsErr fails the pairing list.
	pairingsErr error

	rotations    []daemon.RotationInfo
	activity     daemon.ActivityReport
	activityReqs []daemon.ActivityReq

	// linkReqs records the link requests in order; invite and linkInfo
	// answer them.
	linkReqs []any
	invite   daemon.LinkInvite
	linkInfo daemon.LinkInfo
	sessions []daemon.LinkSession
	// links are the listed links; fingerprints answers LinkFingerprint by
	// link ID.
	links        []daemon.LinkInfo
	fingerprints map[string]string
	// fingerprintErr, when set, answers LinkFingerprint instead.
	fingerprintErr error
	acceptErr      error

	// account answers Account, unless accountErr is set; withdrawals
	// records the withdrawals in order, which withdrawErr refuses.
	account      api.Account
	accountErr   error
	accountReads int
	withdrawals  []api.Withdraw
	withdrawErr  error
	onWithdraw   func() // runs as each withdrawal arrives

	// planReads answers Plan in turn, its last entry again and again; without
	// one the relay has no plans. checkouts records the checkouts, which
	// checkoutErrs refuse in turn, and pageURL answers them and the portal.
	planReads    []planRead
	plans        int // reads of the plan
	checkouts    []api.PlanCheckout
	checkoutErrs []error
	portals      int
	pageURL      string

	// terminalErr answers TerminalCheck, which terminalChecks counts.
	terminalErr    error
	terminalChecks int
	ended          []string // sessions ended

	// ops are the waiting operations, listed as they are and found by
	// code; opReads counts the reads. confirms and declines record the
	// answers, which opResult and confirmErr answer.
	ops        []daemon.OpView
	opReads    int
	confirms   []opAnswer
	declines   []string
	opResult   daemon.OpResult
	confirmErr error
	asking     []string // sessions allowed to ask again
	// invites answers LinkInviteAgain by link ID.
	invites map[string]daemon.LinkInvite

	fakeProjects
}

// opAnswer is a confirmation of the operation id.
type opAnswer struct {
	id string
	r  daemon.OpConfirm
}

func (f *fakeAdmin) Ops(context.Context) ([]daemon.OpView, error) {
	f.opReads++
	return f.ops, nil
}
func (f *fakeAdmin) OpView(_ context.Context, ref string) (daemon.OpView, error) {
	f.opReads++
	for _, v := range f.ops {
		if v.Code == ref {
			return v, nil
		}
	}
	return daemon.OpView{}, &daemonclient.Error{Status: http.StatusNotFound, Text: "no such operation"}
}
func (f *fakeAdmin) ConfirmOp(_ context.Context, id string, r daemon.OpConfirm) (daemon.OpResult, error) {
	f.confirms = append(f.confirms, opAnswer{id, r})
	return f.opResult, f.confirmErr
}
func (f *fakeAdmin) DeclineOp(_ context.Context, id string, _ daemon.OpDecline) error {
	f.declines = append(f.declines, id)
	return nil
}
func (f *fakeAdmin) LinkInviteAgain(_ context.Context, link string) (daemon.LinkInvite, error) {
	inv, ok := f.invites[link]
	if f.terminalErr != nil || !ok {
		return daemon.LinkInvite{}, errors.New("refused")
	}
	return inv, nil
}
func (f *fakeAdmin) AllowAsking(_ context.Context, session string) error {
	f.asking = append(f.asking, session)
	return nil
}

func (f *fakeAdmin) Devices(context.Context) ([]daemon.DeviceInfo, error) { return f.devices, nil }
func (f *fakeAdmin) TerminalCheck(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.terminalChecks++
	return f.terminalErr
}
func (f *fakeAdmin) EndSession(_ context.Context, id string) (daemon.LocalSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ended = append(f.ended, id)
	return daemon.LocalSession{ID: id}, nil
}
func (f *fakeAdmin) Pairings(context.Context) ([]api.PairingSummary, error) {
	return f.pairings, f.pairingsErr
}
func (f *fakeAdmin) Approve(_ context.Context, id string) (daemon.Approving, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.approved = append(f.approved, id)
	return f.approving, nil
}
func (f *fakeAdmin) Confirm(_ context.Context, id string, r daemon.PairingConfirm) (daemon.Approved, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.confirmed = append(f.confirmed, id)
	f.codes = append(f.codes, r.SAS)
	return daemon.Approved{DeviceID: f.approving.JoinerID}, nil
}
func (f *fakeAdmin) Abort(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.aborted = append(f.aborted, id)
	return f.abortErr
}
func (f *fakeAdmin) Revoke(_ context.Context, id devicekey.ID) (daemon.Revoked, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = append(f.revoked, id)
	return daemon.Revoked{Seq: 4}, nil
}
func (f *fakeAdmin) Rotations(context.Context, devicekey.ID) ([]daemon.RotationInfo, error) {
	return f.rotations, nil
}
func (f *fakeAdmin) Activity(_ context.Context, r daemon.ActivityReq) (daemon.ActivityReport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.activityReqs = append(f.activityReqs, r)
	return f.activity, nil
}

type fakeDaemon struct {
	st    daemon.Status
	err   error
	peers []daemon.Peer
	calls int
	// onStatus, when set, answers Status instead.
	onStatus func(ctx context.Context) (daemon.Status, error)
}

func (f *fakeDaemon) Status(ctx context.Context) (daemon.Status, error) {
	f.calls++
	if f.onStatus != nil {
		return f.onStatus(ctx)
	}
	return f.st, f.err
}
func (f *fakeDaemon) StatusDirs(ctx context.Context) (daemon.Status, error) { return f.Status(ctx) }
func (f *fakeDaemon) PeersLastSeen(context.Context) ([]daemon.Peer, error) {
	f.calls++
	return f.peers, nil
}

type harness struct {
	daemon    *fakeDaemon
	t         *testing.T
	relay     *cliRelay
	dirs      paths.Dirs
	env       map[string]string
	starts    int
	startErr  error // StartDaemon's answer
	admin     *fakeAdmin
	term      *fakeTerm
	noTerm    bool             // the command runs without a controlling terminal
	http      *http.Client     // the CLI's HTTP client; nil is a plain one
	onOutput  func(all string) // sees the command's output after each write
	shutdowns int
	spawns    int
	hook      *fakeHook
	ppid      int
	procs     map[int]proc // the process table falar hook walks
	// exe is the falar binary falar setup finds, bins the harness
	// commands on its PATH; rec records the commands it runs.
	exe        string
	bins       map[string]bool
	rec        *recorder
	onShutdown func()
	// releases, build and runHere are what falar upgrade works with; output
	// runs commands in place of rec.
	releases *release.Source
	build    build
	runHere  func(ctx context.Context, name string, args ...string) error
	output   outputFunc
	// started records the programs StartDetached started, which browseErr
	// fails; adminErr fails a connection to the admin socket.
	started   [][]string
	browseErr error
	adminErr  func() error
	spin      bool // standard output shows spinners, as on a styled terminal
	// now and loc are the CLI's clock and time zone.
	now time.Time
	loc *time.Location
}

// proc is a process of a test's process table.
type proc struct {
	ppid int
	name string
}

// fakeTerm is the controlling terminal of a test. ReadLine answers from
// typeahead, then from answers in order and then with an empty line;
// ReadSecret with secret. Flush drops typeahead.
type fakeTerm struct {
	mu        sync.Mutex
	out       strings.Builder
	typeahead []string // lines typed before the next question
	answers   []string
	secret    string
	block     bool         // reads wait until their context ends
	onRead    func() error // runs before each read; an error fails the read
	lines     int
	secrets   int
	events    []string // "flush" and "read" in order
}

func (f *fakeTerm) Flush() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.typeahead = nil
	f.events = append(f.events, "flush")
	return nil
}

func (f *fakeTerm) Printf(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fmt.Fprintf(&f.out, format, args...)
}

func (f *fakeTerm) read(ctx context.Context, secret bool) (string, error) {
	f.mu.Lock()
	hook, block := f.onRead, f.block
	if secret {
		f.secrets++
	} else {
		f.lines++
	}
	f.events = append(f.events, "read")
	f.mu.Unlock()
	if hook != nil {
		if err := hook(); err != nil {
			return "", err
		}
	}
	if block {
		<-ctx.Done()
		return "", ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if secret {
		return f.secret, nil
	}
	if len(f.typeahead) > 0 {
		a := f.typeahead[0]
		f.typeahead = f.typeahead[1:]
		return a, nil
	}
	if len(f.answers) == 0 {
		return "", nil
	}
	a := f.answers[0]
	f.answers = f.answers[1:]
	return a, nil
}

func (f *fakeTerm) ReadLine(ctx context.Context) (string, error)   { return f.read(ctx, false) }
func (f *fakeTerm) ReadSecret(ctx context.Context) (string, error) { return f.read(ctx, true) }
func (f *fakeTerm) Close() error                                   { return nil }

func (f *fakeTerm) output() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.out.String()
}

// answer queues answers for the next reads.
func (f *fakeTerm) answer(lines ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers = append(f.answers, lines...)
}

func newHarness(t *testing.T, r *cliRelay) *harness {
	t.Helper()
	base := t.TempDir()
	d := paths.Dirs{Data: filepath.Join(base, "data"), Config: filepath.Join(base, "config"), Runtime: filepath.Join(base, "run")}
	for _, dir := range []string{d.Data, d.Config, d.Runtime} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h := &harness{t: t, relay: r, dirs: d, env: map[string]string{}, admin: &fakeAdmin{},
		daemon: &fakeDaemon{st: daemon.Status{State: daemon.StateRunning}}, term: &fakeTerm{}, now: testNow, loc: time.UTC}
	if r != nil {
		h.env["FALAR_RELAY"] = r.srv.URL
		h.env["FALAR_GITHUB_URL"] = r.github.URL
	}
	return h
}

func (h *harness) run(stdin io.Reader, args ...string) (int, string) {
	h.t.Helper()
	return h.runCtx(context.Background(), stdin, args...)
}

func (h *harness) runCtx(ctx context.Context, stdin io.Reader, args ...string) (int, string) {
	h.t.Helper()
	out := &syncBuf{onWrite: h.onOutput}
	code := h.runIO(ctx, stdin, out, out, args...)
	return code, out.String()
}

// runSplit runs a command and returns its standard output and standard
// error apart.
func (h *harness) runSplit(stdin io.Reader, args ...string) (code int, stdout, stderr string) {
	h.t.Helper()
	out, errOut := &syncBuf{onWrite: h.onOutput}, &syncBuf{}
	code = h.runIO(context.Background(), stdin, out, errOut, args...)
	return code, out.String(), errOut.String()
}

func (h *harness) runIO(ctx context.Context, stdin io.Reader, out, errOut io.Writer, args ...string) int {
	h.t.Helper()
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	h.term.mu.Lock()
	h.term.out.Reset()
	h.term.mu.Unlock()
	hc := h.http
	if hc == nil {
		hc = &http.Client{}
	}
	c := &CLI{
		In: stdin, Out: out, Err: errOut, Dirs: h.dirs,
		Getenv:      func(k string) string { return h.env[k] },
		HTTP:        hc,
		Hostname:    func() (string, error) { return "host", nil },
		StartDaemon: func() error { h.starts++; return h.startErr },
		SpawnDaemon: func() error { h.spawns++; return nil },
		Admin: func() (adminAPI, error) {
			if h.adminErr != nil {
				if err := h.adminErr(); err != nil {
					return nil, err
				}
			}
			return h.admin, nil
		},
		Daemon: func() (daemonAPI, error) { return h.daemon, nil },
		Terminal: func() (terminal, error) {
			if h.noTerm {
				return nil, errNoTerminal
			}
			return h.term, nil
		},
		ShutdownDaemon: func(context.Context) error {
			h.shutdowns++
			if h.onShutdown != nil {
				h.onShutdown()
			}
			return nil
		},
		Executable: func() (string, error) { return h.exe, nil },
		LookPath: func(name string) (string, error) {
			if !h.bins[name] {
				return "", exec.ErrNotFound
			}
			return "/usr/bin/" + name, nil
		},
		Parent: func(pid int) (int, string, error) {
			p, ok := h.procs[pid]
			if !ok {
				return 0, "", os.ErrNotExist
			}
			return p.ppid, p.name, nil
		},
		Getppid:  func() int { return h.ppid },
		Now:      func() time.Time { return h.now },
		Location: h.loc,
		Releases: h.releases, Build: h.build, RunHere: h.runHere,
		StartDetached: func(name string, args ...string) error {
			h.started = append(h.started, append([]string{name}, args...))
			return h.browseErr
		},
	}
	if h.hook != nil {
		c.HookDaemon = h.hook.dial
	}
	if h.rec != nil {
		c.RunCommand = h.rec.run
		c.CommandOutput = h.rec.output
	}
	if h.output != nil {
		c.CommandOutput = h.output
	}
	if h.spin {
		c.outSpin = &h.spin
	}
	return c.Run(ctx, args)
}

func (h *harness) store() *store.Store {
	h.t.Helper()
	s, err := store.Open(h.dirs.StateDB())
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = s.Close() })
	return s
}

func (h *harness) pinned() bool {
	h.t.Helper()
	s, err := store.Open(h.dirs.StateDB())
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	_, ok, err := s.Pin()
	if err != nil {
		h.t.Fatal(err)
	}
	return ok
}

var recoveryLine = regexp.MustCompile(`(?m)^Recovery string: (\S.*)$`)

func TestLoginGitHubFirstDeviceCreatesGenesis(t *testing.T) {
	r := newCLIRelay(t)
	h := newHarness(t, r)
	code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if !strings.Contains(out, "WDJB-MJHT") || !strings.Contains(out, "https://github.com/login/device") {
		t.Fatalf("no device flow instructions:\n%s", out)
	}
	m := recoveryLine.FindStringSubmatch(h.term.output())
	if m == nil || strings.Contains(out, m[1]) {
		t.Fatalf("no recovery string on the terminal, or one in the output:\n%s", out)
	}
	seed, err := devicekey.ParseRecoveryString(m[1])
	if err != nil {
		t.Fatal(err)
	}
	st := r.state.Clone()
	devs := st.Devices()
	if len(devs) != 2 || devs[0].Name != "laptop" || devs[1].ID != devicekey.NewSigner(seed).ID() {
		t.Fatalf("chain devices %+v", devs)
	}
	if !h.pinned() || h.starts != 1 {
		t.Fatalf("pinned %v, daemon starts %d", h.pinned(), h.starts)
	}
	creds, err := paths.LoadCredentials(h.dirs)
	if err != nil || creds.Relay != r.srv.URL || creds.DeviceID != devs[0].ID || creds.Account != r.account {
		t.Fatalf("credentials %+v %v", creds, err)
	}
}

func TestLoginEmail(t *testing.T) {
	r := newCLIRelay(t)
	h := newHarness(t, r)
	code, out := h.run(strings.NewReader("31415926\n\n"), "login", "--email", "a@example.org", "--name", "laptop")
	if code != 0 || !h.pinned() {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if strings.Contains(out, "WDJB") || strings.Contains(out, "31415926") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestLoginRefusesWhenPinned(t *testing.T) {
	r := newCLIRelay(t)
	h := newHarness(t, r)
	if code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop"); code != 0 {
		t.Fatalf("first login: %d\n%s", code, out)
	}
	code, out := h.run(nil, "login")
	if code != 1 || !strings.Contains(out, "already set up") {
		t.Fatalf("second login: %d\n%s", code, out)
	}
	if r.loginCount() != 1 {
		t.Fatal("the second login reached the relay")
	}
}

// joinerInput answers the code prompt once the approver knows the SAS.
func joinerInput(r *cliRelay, by *devicekey.Signer, lines func(sas string) (input, typed string)) io.Reader {
	pr, pw := io.Pipe()
	r.approveAs(by, func(sas string) string {
		in, typed := lines(sas)
		go func() { _, _ = io.WriteString(pw, in) }()
		return typed
	})
	return pr
}

func wrong(sas string) string {
	b := []byte(sas)
	b[0] = '0' + (b[0]-'0'+1)%10
	return string(b)
}

func TestLoginResumesAfterFailedPairing(t *testing.T) {
	r := newCLIRelay(t)
	first := newSigner(t)
	r.seed(first)
	h := newHarness(t, r)
	in := joinerInput(r, first, func(sas string) (string, string) { return wrong(sas) + "\n", wrong(sas) })
	code, out := h.run(in, "login", "--name", "laptop")
	if code != 1 || h.pinned() {
		t.Fatalf("first attempt: %d\n%s", code, out)
	}
	in = joinerInput(r, first, func(sas string) (string, string) { return sas + "\n", sas })
	code, out = h.run(in, "login", "--name", "laptop")
	if code != 0 || !h.pinned() {
		t.Fatalf("second attempt: %d\n%s", code, out)
	}
	if r.loginCount() != 1 {
		t.Fatalf("logged in %d times; the stored token was not reused", r.loginCount())
	}
	if st := r.state.Clone(); len(st.Devices()) != 3 {
		t.Fatal("the joiner is not in the chain")
	}
}

func TestJoinerKeyFreshPerAttempt(t *testing.T) {
	r := newCLIRelay(t)
	first := newSigner(t)
	r.seed(first)
	h := newHarness(t, r)
	var revealed []devicekey.EncPublic
	for _, attempt := range []struct {
		typed func(string) string
		end   string
	}{{wrong, api.PairingAborted}, {func(sas string) string { return sas }, api.PairingGranted}} {
		in := joinerInput(r, first, func(sas string) (string, string) { return attempt.typed(sas) + "\n", attempt.typed(sas) })
		h.run(in, "login", "--name", "laptop")
		id, st := r.pairingWith(attempt.end)
		if st.Reveal == nil {
			t.Fatalf("attempt %d revealed nothing", len(revealed)+1)
		}
		revealed = append(revealed, st.Reveal.Joiner.Enc)
		r.mu.Lock()
		delete(r.pairings, id)
		r.mu.Unlock()
	}
	if bytes.Equal(revealed[0], revealed[1]) {
		t.Fatal("both attempts committed to the same encryption key")
	}
	keys, err := keystore.FileStore{Path: h.dirs.KeysFile()}.Load()
	if err != nil {
		t.Fatal(err)
	}
	cur, err := keys.Current()
	if err != nil || !bytes.Equal(cur.Public(), revealed[1]) {
		t.Fatalf("the key store does not hold the second attempt's key: %v", err)
	}
	if !h.pinned() {
		t.Fatal("the second attempt did not join")
	}
}

func TestLoginResumesAfterLostGenesisAnswer(t *testing.T) {
	for _, fault := range []appendFault{appendFails, appendLosesAnswer} {
		r := newCLIRelay(t)
		h := newHarness(t, r)
		r.faults = []appendFault{fault}
		code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop")
		if code != 1 || h.pinned() {
			t.Fatalf("fault %d, first run: %d\n%s", fault, code, out)
		}
		code, out = h.run(nil, "login", "--name", "laptop")
		if code != 0 || !h.pinned() {
			t.Fatalf("fault %d, second run: %d\n%s", fault, code, out)
		}
		if len(r.appended) != 2 || !bytes.Equal(r.appended[0], r.appended[1]) {
			t.Fatalf("fault %d: the genesis was not resent identically", fault)
		}
		if strings.Contains(h.term.output(), "Recovery string") || r.loginCount() != 1 {
			t.Fatalf("fault %d: the second run started over:\n%s", fault, out)
		}
	}
}

// lostGenesis runs a first login whose genesis the relay stores without
// answering, and returns the device's ID and encryption key hash.
func lostGenesis(t *testing.T, r *cliRelay, h *harness) (devicekey.ID, devicekey.EncHash) {
	t.Helper()
	r.mu.Lock()
	r.faults = []appendFault{appendLosesAnswer}
	r.mu.Unlock()
	if code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop"); code != 1 || h.pinned() {
		t.Fatalf("first run: %d\n%s", code, out)
	}
	keys, err := keystore.FileStore{Path: h.dirs.KeysFile()}.Load()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := keys.Current()
	if err != nil {
		t.Fatal(err)
	}
	return devicekey.NewSigner(keys.Seed).ID(), enc.Public().Hash()
}

// keptGenesisKeys checks that the device still holds the keys its pending
// genesis names, and is not set up.
func keptGenesisKeys(t *testing.T, h *harness, id devicekey.ID, enc devicekey.EncHash, out string) {
	t.Helper()
	keys, err := keystore.FileStore{Path: h.dirs.KeysFile()}.Load()
	if err != nil {
		t.Fatal(err)
	}
	cur, err := keys.Current()
	if err != nil || devicekey.NewSigner(keys.Seed).ID() != id || cur.Public().Hash() != enc {
		t.Fatalf("the keys changed:\n%s", out)
	}
	if h.pinned() || strings.Contains(out, "set up") || strings.Contains(out, "This device: ") {
		t.Fatalf("the device went on:\n%s", out)
	}
	if seq, _, ok, err := h.store().PendingOwnLink(); err != nil || !ok || seq != 0 {
		t.Fatalf("the genesis is not pending: %v", err)
	}
}

// TestUnsettledGenesisKeepsKeys checks that a login refused with forbidden
// does not replace the keys of a genesis the relay may hold.
func TestUnsettledGenesisKeepsKeys(t *testing.T) {
	r := newCLIRelay(t)
	h := newHarness(t, r)
	var forbid atomic.Bool
	front(t, h, r, func(w http.ResponseWriter, req *http.Request) bool {
		if req.Method == http.MethodPost && strings.HasPrefix(req.URL.Path, "/v1/login/") && forbid.Load() {
			writeErr(w, api.CodeForbidden)
			return true
		}
		return false
	})
	id, enc := lostGenesis(t, r, h)
	r.mu.Lock()
	clear(r.tokens)
	r.mu.Unlock()
	forbid.Store(true)
	code, out := h.run(nil, "login", "--name", "laptop")
	if code != 1 || !strings.Contains(out, "the account this device created is not settled yet; run falar login again later") {
		t.Fatalf("second run: %d\n%s", code, out)
	}
	keptGenesisKeys(t, h, id, enc, out)
}

// TestGenesisFalseNotActive checks that a device_not_active answer to the
// chain read leaves the genesis pending: only another served genesis
// supersedes it.
func TestGenesisFalseNotActive(t *testing.T) {
	r := newCLIRelay(t)
	r.slot = 2 * time.Second // a wrongful join fails fast
	h := newHarness(t, r)
	// The run's first chain read checks the token; the second is the one
	// after the genesis append's conflict.
	var reads atomic.Int32
	reads.Store(-100)
	front(t, h, r, func(w http.ResponseWriter, req *http.Request) bool {
		if req.Method == http.MethodGet && req.URL.Path == api.PathChain && reads.Add(1) == 2 {
			writeErr(w, api.CodeDeviceNotActive)
			return true
		}
		return false
	})
	id, enc := lostGenesis(t, r, h)
	reads.Store(0)
	code, out := h.run(nil, "login", "--name", "laptop")
	if code != 1 || !strings.Contains(out, "run falar login again") {
		t.Fatalf("second run: %d\n%s", code, out)
	}
	keptGenesisKeys(t, h, id, enc, out)
	if code, out := h.run(nil, "login", "--name", "laptop"); code != 0 || !h.pinned() {
		t.Fatalf("third run: %d\n%s", code, out)
	}
}

// TestPinGenesisNamesSelf checks that a genesis naming another device key
// is never pinned.
func TestPinGenesisNamesSelf(t *testing.T) {
	r, _ := seeded(t)
	h := newHarness(t, r)
	dev, err := (&CLI{Dirs: h.dirs, Hostname: func() (string, error) { return "host", nil }}).loadDevice("laptop")
	if err != nil {
		t.Fatal(err)
	}
	l := &loginRun{c: &CLI{Dirs: h.dirs}, st: h.store(), dev: dev}
	r.mu.Lock()
	g := r.links[0]
	r.mu.Unlock()
	if err := l.pinGenesis(g); err == nil || h.pinned() {
		t.Fatalf("pinned another device's genesis: %v", err)
	}
}

// heldKeys returns every key file on the device: the current one and the
// ones a replacement kept.
func heldKeys(t *testing.T, h *harness) []keystore.Keys {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(h.dirs.Data, daemon.KeysDirPrefix+"*", "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	var out []keystore.Keys
	for _, f := range append(files, h.dirs.KeysFile()) {
		keys, err := keystore.FileStore{Path: f}.Load()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, keys)
	}
	return out
}

// TestFabricatedGenesisKeepsKeys checks that a genesis the relay made up,
// served after a lost genesis answer, destroys no key: the join it leads to
// and the used-ID path after it keep the old seed and the encryption key
// the device's own genesis names.
func TestFabricatedGenesisKeepsKeys(t *testing.T) {
	r := newCLIRelay(t)
	r.slot = 2 * time.Second
	h := newHarness(t, r)
	fakeEnc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	fake, err := chain.NewGenesis(r.account, newSigner(t), fakeEnc.Public(), "other", newSigner(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var lie atomic.Bool
	front(t, h, r, func(w http.ResponseWriter, req *http.Request) bool {
		if lie.Load() && req.Method == http.MethodGet && req.URL.Path == api.PathChain && req.URL.Query().Get(api.QueryFrom) == "0" {
			writeJSON(w, api.ChainPage{Links: []chain.Link{fake}, Seq: 0, Head: fake.Hash()})
			return true
		}
		return false
	})
	id, enc := lostGenesis(t, r, h)
	lie.Store(true)
	code, out := h.run(nil, "login", "--name", "laptop")
	if code != 1 || !strings.Contains(out, "Another device created this account first") {
		t.Fatalf("second run: %d\n%s", code, out)
	}
	seedKept, encKept := false, false
	for _, keys := range heldKeys(t, h) {
		seedKept = seedKept || devicekey.NewSigner(keys.Seed).ID() == id
		for _, e := range keys.Enc {
			k, err := devicekey.ParseEncKey(e.Key)
			encKept = encKept || err == nil && k.Public().Hash() == enc
		}
	}
	if !seedKept || !encKept {
		t.Fatalf("seed kept %v, genesis encryption key kept %v", seedKept, encKept)
	}
}

func TestLoginGenesisLostRaceJoins(t *testing.T) {
	r := newCLIRelay(t)
	other := newSigner(t)
	r.before = func(r *cliRelay) {
		r.mu.Unlock()
		r.seed(other)
		r.mu.Lock()
	}
	h := newHarness(t, r)
	in := io.MultiReader(strings.NewReader("\n"), joinerInput(r, other, func(sas string) (string, string) { return sas + "\n", sas }))
	code, out := h.run(in, "login", "--name", "laptop")
	if code != 0 || !h.pinned() || !regexp.MustCompile(`(?m)^This device: laptop \(([a-z2-7]{26})\)\n`+
		`On a device already in this account, run: falar devices approve ([a-z2-7]{26})$`).MatchString(out) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	s := h.store()
	if _, _, ok, _ := s.PendingOwnLink(); ok {
		t.Fatal("the lost genesis is still pending")
	}
	links, _ := s.Links()
	if len(links) != 2 || links[0].Hash() != r.links[0].Hash() {
		t.Fatal("the device did not take the winning chain")
	}
}

func TestLoginCredentialsOfOtherDeviceIgnored(t *testing.T) {
	r := newCLIRelay(t)
	h := newHarness(t, r)
	if err := paths.SaveCredentials(h.dirs, paths.Credentials{Relay: r.srv.URL, Account: r.account, DeviceID: devicekey.ID{9},
		DeviceToken: "fdt_" + strings.Repeat("A", 43)}); err != nil {
		t.Fatal(err)
	}
	code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop")
	if code != 0 || r.loginCount() != 1 {
		t.Fatalf("exit %d, %d logins:\n%s", code, r.loginCount(), out)
	}
	if c, _ := paths.LoadCredentials(h.dirs); c.DeviceID == (devicekey.ID{9}) {
		t.Fatal("the other device's credentials were kept")
	}
}

func TestJoinerAbortsOnWrongCode(t *testing.T) {
	r := newCLIRelay(t)
	first := newSigner(t)
	r.seed(first)
	h := newHarness(t, r)
	in := joinerInput(r, first, func(sas string) (string, string) { return wrong(sas) + "\n", wrong(sas) })
	code, out := h.run(in, "login", "--name", "laptop")
	if code != 1 || !strings.Contains(out, "does not match") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if _, st := r.pairingWith(api.PairingAborted); st.State != api.PairingAborted {
		t.Fatal("the pairing was not aborted")
	}
}

func TestJoinerRepromptsNonDigitCode(t *testing.T) {
	r := newCLIRelay(t)
	first := newSigner(t)
	r.seed(first)
	h := newHarness(t, r)
	in := joinerInput(r, first, func(sas string) (string, string) { return "12345\n12a456\n " + sas + "\n" + sas + "\n", sas })
	code, out := h.run(in, "login", "--name", "laptop")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if n := strings.Count(out, "Enter the 6-digit code shown on the approving device:"); n != 4 {
		t.Fatalf("prompted %d times:\n%s", n, out)
	}
}

func TestRelayMismatchRefused(t *testing.T) {
	r := newCLIRelay(t)
	h := newHarness(t, r)
	if err := paths.SaveCredentials(h.dirs, paths.Credentials{Relay: r.srv.URL, Account: r.account, DeviceID: devicekey.ID{9}, DeviceToken: "fdt_" + strings.Repeat("A", 43)}); err != nil {
		t.Fatal(err)
	}
	h.env["FALAR_RELAY"] = "https://relay.example"
	if code, out := h.run(nil, "login"); code != 1 || !strings.Contains(out, "relay") {
		t.Fatalf("FALAR_RELAY: %d\n%s", code, out)
	}
	delete(h.env, "FALAR_RELAY")
	if code, out := h.run(nil, "login", "--relay", "https://relay.example"); code != 1 || !strings.Contains(out, "relay") {
		t.Fatalf("--relay: %d\n%s", code, out)
	}
	if r.loginCount() != 0 {
		t.Fatal("a login reached the relay")
	}
}

func TestNoSecretsInCLIOutputRecoveryOnTerminal(t *testing.T) {
	r := newCLIRelay(t)
	h := newHarness(t, r)
	code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	term := h.term.output()
	m := recoveryLine.FindStringSubmatch(term)
	if m == nil || strings.Count(term, m[1]) != 1 || strings.Contains(out, m[1]) {
		t.Fatalf("the recovery string is not shown exactly once, on the terminal only:\n%s", out)
	}
	creds, err := paths.LoadCredentials(h.dirs)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{githubToken, creds.DeviceToken} {
		if strings.Contains(out, secret) {
			t.Fatalf("output holds a secret:\n%s", out)
		}
	}
}

func TestLoginRejectsMalformedLoginResult(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*api.LoginResult)
		want   string
	}{
		{"bad account", func(r *api.LoginResult) { r.Account = "acct\x1b[2J" }, "account"},
		{"foreign device ID", func(r *api.LoginResult) { r.DeviceID = devicekey.ID{9} }, "another device"},
		{"bad token", func(r *api.LoginResult) { r.DeviceToken = "token\nwith a line break" }, "token"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newCLIRelay(t)
			r.answer = c.change
			h := newHarness(t, r)
			code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop")
			if code != 1 || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			if strings.Contains(out, "\x1b") || strings.Contains(out, "line break") {
				t.Fatalf("relay text reached the output:\n%s", out)
			}
			if _, err := paths.LoadCredentials(h.dirs); !errors.Is(err, paths.ErrNoCredentials) {
				t.Fatalf("credentials were saved: %v", err)
			}
			if v, ok, _ := h.store().GetMeta(metaHasChain); ok {
				t.Fatalf("login state was saved: %q", v)
			}
		})
	}
}

func TestStoredCredentialsValidated(t *testing.T) {
	r := newCLIRelay(t)
	h := newHarness(t, r)
	if code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop"); code != 0 {
		t.Fatalf("login: %d\n%s", code, out)
	}
	creds, err := paths.LoadCredentials(h.dirs)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []paths.Credentials{
		{Relay: creds.Relay, Account: "x\x1b", DeviceID: creds.DeviceID, DeviceToken: creds.DeviceToken},
		{Relay: creds.Relay, Account: creds.Account, DeviceID: creds.DeviceID, DeviceToken: "fdt_short"},
	} {
		if err := paths.SaveCredentials(h.dirs, bad); err != nil {
			t.Fatal(err)
		}
		if _, err := paths.LoadCredentials(h.dirs); !errors.Is(err, paths.ErrBadCredentials) {
			t.Fatalf("%+v loaded: %v", bad, err)
		}
	}
}

func TestCLIEscapesRelayStrings(t *testing.T) {
	h := newHarness(t, nil)
	h.daemon = &fakeDaemon{st: daemon.Status{State: daemon.StateRunning, Account: "acct\x1b[31m", DeviceName: "laptop",
		Stops: daemon.Stops{Relay: "reason\x07"}}}
	code, out := h.run(nil, "status")
	if code != 0 || strings.ContainsAny(out, "\x1b\x07") {
		t.Fatalf("exit %d, output %q", code, out)
	}
	h.daemon.st.MoreWarnings = 6
	if code, out := h.run(nil, "status"); code != 0 || !strings.Contains(out, "\n  6 older warnings are not shown.\n") {
		t.Fatalf("more warnings: exit %d, output %q", code, out)
	}
	h.daemon.peers = []daemon.Peer{{ID: "id\x1b", Name: "n", Machine: "m", Status: "active\x1b", Harness: "codex"}}
	if code, out := h.run(nil, "sessions"); code != 0 || strings.Contains(out, "\x1b") {
		t.Fatalf("sessions: exit %d, output %q", code, out)
	}
	h.admin.devices = []daemon.DeviceInfo{{Name: "laptop", Kind: "full\x1b[2J"}}
	if code, out := h.run(nil, "devices"); code != 0 || strings.Contains(out, "\x1b") {
		t.Fatalf("devices: exit %d, output %q", code, out)
	}
	h.daemon.err = errors.New("relay said \x1b[2J")
	if code, out := h.run(nil, "status"); code != 1 || strings.Contains(out, "\x1b") {
		t.Fatalf("error: exit %d, output %q", code, out)
	}
}

func approveSetup(t *testing.T, n int) *harness {
	t.Helper()
	h := newHarness(t, nil)
	for i := range n {
		h.admin.pairings = append(h.admin.pairings, api.PairingSummary{ID: randHex(16), JoinerDevice: devicekey.ID{byte(i + 1)},
			State: api.PairingCommitted})
	}
	h.admin.approving = daemon.Approving{SAS: "482913", JoinerName: "delta", JoinerID: h.admin.pairings[n-1].JoinerDevice}
	return h
}

func TestApproveRequiresIDWhenSeveralPending(t *testing.T) {
	h := approveSetup(t, 2)
	code, out := h.run(nil, "devices", "approve")
	if code != 2 || len(h.admin.approved) != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, p := range h.admin.pairings {
		if !strings.Contains(out, "\n"+p.JoinerDevice.String()+"  ") {
			t.Fatalf("the pending devices are not listed:\n%s", out)
		}
	}
	if !strings.Contains(out, "falar: several devices are waiting; name the one to approve: falar devices approve ID\n") {
		t.Fatalf("no hint:\n%s", out)
	}
	second := h.admin.pairings[1]
	h.term.answer("y")
	code, out = h.run(nil, "devices", "approve", second.JoinerDevice.String())
	if code != 0 || len(h.admin.approved) != 1 || h.admin.approved[0] != second.ID || len(h.admin.confirmed) != 1 {
		t.Fatalf("exit %d, approved %v:\n%s", code, h.admin.approved, out)
	}
}

func TestLoginInterruptedAfterGenesisResumes(t *testing.T) {
	r := newCLIRelay(t)
	h := newHarness(t, r)
	interrupt := true
	pinnedHook = func() error {
		if interrupt {
			interrupt = false
			return errors.New("interrupted")
		}
		return nil
	}
	t.Cleanup(func() { pinnedHook = func() error { return nil } })
	if code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop"); code != 1 {
		t.Fatalf("interrupted login: %d\n%s", code, out)
	}
	code, out := h.run(nil, "login")
	if code != 0 || strings.Contains(h.term.output(), "Recovery string") {
		t.Fatalf("resumed login: %d\n%s", code, out)
	}
	r.mu.Lock()
	links := len(r.links)
	r.mu.Unlock()
	if links != 1 {
		t.Fatalf("the relay holds %d links", links)
	}
	if _, _, pending, err := h.store().PendingOwnLink(); err != nil || pending {
		t.Fatalf("the genesis is still pending: %v", err)
	}
}

func TestLoginPinnedDeviceTokenRefused(t *testing.T) {
	setup := func(t *testing.T) (*cliRelay, *harness, paths.Credentials) {
		r := newCLIRelay(t)
		h := newHarness(t, r)
		if code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop"); code != 0 {
			t.Fatalf("first login: %d\n%s", code, out)
		}
		creds, err := paths.LoadCredentials(h.dirs)
		if err != nil {
			t.Fatal(err)
		}
		r.mu.Lock()
		clear(r.tokens)
		r.mu.Unlock()
		return r, h, creds
	}
	t.Run("token refused", func(t *testing.T) {
		r, h, old := setup(t)
		code, out := h.run(nil, "login")
		if code != 0 || r.loginCount() != 2 || strings.Contains(h.term.output(), "Recovery string") {
			t.Fatalf("exit %d, %d logins:\n%s", code, r.loginCount(), out)
		}
		creds, err := paths.LoadCredentials(h.dirs)
		if err != nil || creds.DeviceID != old.DeviceID || creds.DeviceToken == old.DeviceToken {
			t.Fatalf("credentials %v: same device %v, new token %v", err, creds.DeviceID == old.DeviceID, creds.DeviceToken != old.DeviceToken)
		}
		if !h.pinned() {
			t.Fatal("the pin was lost")
		}
	})
	t.Run("login refused", func(t *testing.T) {
		r, h, old := setup(t)
		r.mu.Lock()
		r.refuse = api.CodeForbidden
		r.mu.Unlock()
		if code, out := h.run(nil, "login"); code != 1 || !strings.Contains(out, "refused this device's login") {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		if creds, err := paths.LoadCredentials(h.dirs); err != nil || creds != old {
			t.Fatalf("credentials changed: %v", err)
		}
	})
}

func TestLoginReplacesTokenRefusedOnce(t *testing.T) {
	setup := func(t *testing.T, refused string) (*cliRelay, *harness, paths.Credentials) {
		r := newCLIRelay(t)
		h := newHarness(t, r)
		if code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop"); code != 0 {
			t.Fatalf("first login: %d\n%s", code, out)
		}
		creds, err := paths.LoadCredentials(h.dirs)
		if err != nil {
			t.Fatal(err)
		}
		if refused == "" {
			refused = creds.DeviceToken
		}
		st, err := store.Open(h.dirs.StateDB())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.SetTokenRefused(refused, time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)); err != nil {
			t.Fatal(err)
		}
		return r, h, creds
	}
	t.Run("stored token", func(t *testing.T) {
		r, h, old := setup(t, "")
		starts := h.starts
		code, out := h.run(nil, "login")
		if code != 0 || r.loginCount() != 2 || h.starts != starts+1 ||
			!strings.Contains(out, "The relay no longer accepts this device's token (refused since 2026-11-20 09:00); logging in again.") {
			t.Fatalf("exit %d, %d logins, %d daemon starts:\n%s", code, r.loginCount(), h.starts-starts, out)
		}
		creds, err := paths.LoadCredentials(h.dirs)
		if err != nil || creds.DeviceID != old.DeviceID || creds.DeviceToken == old.DeviceToken {
			t.Fatalf("credentials %v: same device %v, new token %v", err, creds.DeviceID == old.DeviceID, creds.DeviceToken != old.DeviceToken)
		}
		if !h.pinned() {
			t.Fatal("the pin was lost")
		}
	})
	t.Run("another token", func(t *testing.T) {
		r, h, old := setup(t, "fdt_other")
		if code, out := h.run(nil, "login"); code != 1 || !strings.Contains(out, "already set up") || r.loginCount() != 1 {
			t.Fatalf("exit %d, %d logins:\n%s", code, r.loginCount(), out)
		}
		if creds, err := paths.LoadCredentials(h.dirs); err != nil || creds != old {
			t.Fatalf("credentials changed: %v", err)
		}
	})
}

// pinnedNoToken logs a device in, then makes the relay refuse its token.
func pinnedNoToken(t *testing.T) (*cliRelay, *harness, paths.Credentials) {
	t.Helper()
	r := newCLIRelay(t)
	h := newHarness(t, r)
	if code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop"); code != 0 {
		t.Fatalf("first login: %d\n%s", code, out)
	}
	creds, err := paths.LoadCredentials(h.dirs)
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	clear(r.tokens)
	r.mu.Unlock()
	return r, h, creds
}

func TestReloginOtherAccountRefused(t *testing.T) {
	r, h, old := pinnedNoToken(t)
	r.mu.Lock()
	r.answer = func(res *api.LoginResult) { res.Account = randHex(16) }
	r.mu.Unlock()
	if code, out := h.run(nil, "login"); code != 1 || !strings.Contains(out, "another account") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if creds, err := paths.LoadCredentials(h.dirs); err != nil || creds != old {
		t.Fatalf("credentials changed: %v", err)
	}
}

func TestPinnedLoginNeedsRelay(t *testing.T) {
	r, h, _ := pinnedNoToken(t)
	if err := os.Remove(h.dirs.CredentialsFile()); err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(paths.Config{Relay: r.srv.URL})
	if err := os.WriteFile(h.dirs.ConfigFile(), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	delete(h.env, "FALAR_RELAY")
	if code, out := h.run(nil, "login"); code != 1 || !strings.Contains(out, "--relay") || r.loginCount() != 1 {
		t.Fatalf("without a named relay: exit %d, %d logins:\n%s", code, r.loginCount(), out)
	}
	if code, out := h.run(nil, "login", "--relay", r.srv.URL); code != 0 || r.loginCount() != 2 {
		t.Fatalf("with --relay: exit %d:\n%s", code, out)
	}
}

func TestPinnedLoginRebindsMismatchedAccount(t *testing.T) {
	r := newCLIRelay(t)
	h := newHarness(t, r)
	if code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop"); code != 0 {
		t.Fatalf("first login: %d\n%s", code, out)
	}
	creds, err := paths.LoadCredentials(h.dirs)
	if err != nil {
		t.Fatal(err)
	}
	creds.Account = randHex(16)
	if err := paths.SaveCredentials(h.dirs, creds); err != nil {
		t.Fatal(err)
	}
	starts := h.starts
	code, out := h.run(nil, "login")
	if code != 0 || r.loginCount() != 2 || h.starts != starts+1 {
		t.Fatalf("exit %d, %d logins, %d daemon starts:\n%s", code, r.loginCount(), h.starts-starts, out)
	}
	if got, err := paths.LoadCredentials(h.dirs); err != nil || got.Account != r.account {
		t.Fatalf("stored account %q, want the chain's: %v", got.Account, err)
	}
}

func TestJoinRefusesGrantForOtherAccount(t *testing.T) {
	r := newCLIRelay(t)
	first := newSigner(t)
	r.seed(first)
	r.mu.Lock()
	r.answer = func(res *api.LoginResult) { res.Account = randHex(16) }
	r.mu.Unlock()
	h := newHarness(t, r)
	in := joinerInput(r, first, func(sas string) (string, string) { return sas + "\n", sas })
	code, out := h.run(in, "login", "--name", "laptop")
	if code != 1 || !strings.Contains(out, "grant is for another account") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if h.pinned() {
		t.Fatal("the other account's chain was pinned")
	}
}

func TestLoginForbiddenWording(t *testing.T) {
	r := newCLIRelay(t)
	h := newHarness(t, r)
	if code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop"); code != 0 {
		t.Fatalf("first login: %d\n%s", code, out)
	}
	r.mu.Lock()
	clear(r.tokens)
	r.refuse = api.CodeForbidden
	r.mu.Unlock()
	code, out := h.run(nil, "login")
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	lower := strings.ToLower(out)
	for _, bad := range []string{"was removed from", "remove falar", "remove the", "delete"} {
		if strings.Contains(lower, bad) {
			t.Errorf("states %q:\n%s", bad, out)
		}
	}
	for _, want := range []string{"falar devices", "falar login --rejoin", "another account"} {
		if !strings.Contains(out, want) {
			t.Errorf("does not say %q:\n%s", want, out)
		}
	}
}

func TestPromptInterrupted(t *testing.T) {
	t.Run("recovery string", func(t *testing.T) {
		r := newCLIRelay(t)
		h := newHarness(t, r)
		h.term.block = true
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		h.term.onRead = func() error { cancel(); return nil }
		code, out := h.runCtx(ctx, nil, "login", "--name", "laptop")
		if code != 130 || !strings.Contains(h.term.output(), "Press Enter") {
			t.Fatalf("exit %d:\n%s", code, out)
		}
	})
	t.Run("code re-prompt", func(t *testing.T) {
		r := newCLIRelay(t)
		first := newSigner(t)
		r.seed(first)
		h := newHarness(t, r)
		in := joinerInput(r, first, func(sas string) (string, string) { return "12a\n", sas })
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		h.onOutput = func(all string) {
			if strings.Count(all, codePrompt) == 2 {
				cancel()
			}
		}
		code, out := h.runCtx(ctx, in, "login", "--name", "laptop")
		if code != 130 || strings.Count(out, codePrompt) != 2 {
			t.Fatalf("exit %d:\n%s", code, out)
		}
	})
}

func TestJoinerOfferPhaseCap(t *testing.T) {
	r := newCLIRelay(t)
	first := newSigner(t)
	r.seed(first)
	r.mu.Lock()
	r.slot, r.padOffer = 3*time.Second, true
	r.mu.Unlock()
	r.approveAs(first, func(sas string) string { return sas })
	h := newHarness(t, r)
	code, out := h.run(nil, "login", "--name", "laptop")
	if code != 1 || !strings.Contains(out, "expired") || strings.Contains(out, codePrompt) {
		t.Fatalf("an offer read past the pre-reveal cap was taken: exit %d:\n%s", code, out)
	}
}

func TestJoinerReadsPaced(t *testing.T) {
	r := newCLIRelay(t)
	r.seed(newSigner(t))
	r.mu.Lock()
	r.slot, r.readNow = 3*time.Second, true
	r.mu.Unlock()
	h := newHarness(t, r)
	if code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop"); code != 1 || !strings.Contains(out, "expired") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	r.mu.Lock()
	reads := r.reads
	r.mu.Unlock()
	if reads > 5 {
		t.Fatalf("%d pairing reads in a 3-second slot", reads)
	}
	end := time.Now().Add(2 * time.Hour)
	if got := slotEnd(end, time.Now()); got.After(time.Now().Add(maxSlot)) {
		t.Fatalf("slot ends %v", got)
	}
}

func TestCLIErrorsEscaped(t *testing.T) {
	h := approveSetup(t, 1)
	h.admin.abortErr = errors.New("abort failed \x1b[2J\x1b]0;title\x07")
	code, out := h.run(nil, "devices", "approve")
	if code != 1 || !strings.Contains(out, "could not be aborted") || strings.ContainsAny(out, "\x1b\x07") {
		t.Fatalf("exit %d, output %q", code, out)
	}
}

func TestApproveDisplayOrder(t *testing.T) {
	h := approveSetup(t, 1)
	h.term.answer("y")
	if code, out := h.run(nil, "devices", "approve"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	out := h.term.output()
	lines := strings.Split(out, "\n")
	idx := func(prefix string) int {
		for i, l := range lines {
			if strings.HasPrefix(l, prefix) {
				return i
			}
		}
		t.Fatalf("no line %q:\n%s", prefix, out)
		return -1
	}
	code6, name, id, ask := idx("Code         482913"), idx("Device name  \"\u2068delta\u2069\""),
		idx("Device ID    "+h.admin.approving.JoinerID.String()), idx("Has the new device accepted the code? [y/N]")
	if lines[code6] != "Code         482913" || code6 >= name || name >= id || id >= ask {
		t.Fatalf("order code %d, name %d, id %d, question %d:\n%s", code6, name, id, ask, out)
	}
	if !strings.HasSuffix(out, "Device \"delta\" ("+shortID(h.admin.approving.JoinerID.String())+") was added.\n") {
		t.Fatalf("result:\n%s", out)
	}
}

func TestApproveAbortsOnNo(t *testing.T) {
	for _, answer := range []string{"n", "yes please", ""} {
		h := approveSetup(t, 1)
		h.term.answer(answer)
		code, out := h.run(nil, "devices", "approve")
		if code != 1 || len(h.admin.confirmed) != 0 || len(h.admin.aborted) != 1 {
			t.Fatalf("answer %q: exit %d, confirmed %v, aborted %v:\n%s", answer, code, h.admin.confirmed, h.admin.aborted, out)
		}
	}
}

func TestNameCombiningMarksCapped(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                     "plain",
		"e\u0301\u0302":             "e\u0301\u0302",
		"e\u0301\u0302\u0303\u0304": `e` + "\u0301\u0302" + `\u{303}\u{304}`,
		"a\u202eb":                  `a\u{202e}b`,
		"tab\there":                 `tab\u{9}here`,
		"\u0301start":               "\u0301start",
	} {
		if got := escape(in); got != want {
			t.Errorf("escape(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUsageExit2(t *testing.T) {
	h := newHarness(t, nil)
	for _, args := range [][]string{nil, {"bogus"}, {"login", "--bogus"}, {"login", "extra"}, {"devices", "approve", "a", "b"}, {"devices", "frob"}, {"status", "x"}, {"help", "bogus"}} {
		if code, out := h.run(nil, args...); code != 2 {
			t.Errorf("%q: exit %d:\n%s", args, code, out)
		}
	}
	if code, out := h.run(nil, "version"); code != 0 || out == "" {
		t.Fatalf("version: %d %q", code, out)
	}
}

func newSigner(t *testing.T) *devicekey.Signer {
	t.Helper()
	seed, err := devicekey.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	return devicekey.NewSigner(seed)
}

func TestActivityCommands(t *testing.T) {
	h := newHarness(t, nil)
	at := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	self, peer := devicekey.ID{1}, devicekey.ID{2}
	h.admin.devices = []daemon.DeviceInfo{{ID: self, Self: true, Kind: "device"}, {ID: peer, Kind: "device"}}
	h.admin.rotations = []daemon.RotationInfo{{Seq: 3, Time: at, LinkHash: chain.Hash{7}}, {Seq: 5, Time: at, NotAccepted: true, SignedHere: true}}
	code, out := h.run(nil, "devices", "rotations", self.String())
	if code != 0 || !strings.Contains(out, "\n      3  2026-11-23 10:00  07000000 00000000 00000000 00000000  NOT signed by this device\n") ||
		!strings.Contains(out, "signed here, not in the device list") {
		t.Fatalf("rotations: exit %d:\n%s", code, out)
	}

	h.admin.activity = daemon.ActivityReport{Device: self, Peer: peer, SentSince: at.Add(-48 * time.Hour), AsOf: at, From: at.Add(-24 * time.Hour),
		Days: []daemon.ActivityDay{{Day: at.Truncate(24 * time.Hour), SignedTo: 3, AcceptedFrom: 2}}}
	code, out = h.run(nil, "devices", "activity", peer.String())
	if code != 0 || !regexp.MustCompile(`\n2026-11-23 +3 +2\n`).MatchString(out) {
		t.Fatalf("activity: exit %d:\n%s", code, out)
	}
	if code, out := h.run(nil, "devices", "activity", peer.String(), "--entries", "--days", "31"); code != 2 {
		t.Fatalf("--days 31: exit %d:\n%s", code, out)
	}
	code, out = h.run(nil, "devices", "activity", peer.String(), "--entries", "--days", "1")
	if code != 0 || !strings.HasPrefix(out, "falar activity 1\n") || !strings.HasSuffix(out, "end\n") {
		t.Fatalf("entries: exit %d:\n%s", code, out)
	}
	if r := h.admin.activityReqs[len(h.admin.activityReqs)-1]; !r.Entries || r.Days != 1 || r.Device != peer {
		t.Fatalf("request %+v", r)
	}

	// A block printed by the peer for this device, with one line that
	// cannot be read: refused without echoing it.
	block := strings.Replace(out, "device "+self.String(), "device "+peer.String(), 1)
	block = strings.Replace(block, "peer "+peer.String(), "peer "+self.String(), 1)
	bad := strings.Replace(block, "end\n", "signed \x1b[2J hidden\nend\n", 1)
	code, out = h.run(strings.NewReader(bad), "devices", "activity", "compare", peer.String())
	if code != 1 || !strings.Contains(out, "1 line of the block cannot be read") || strings.Contains(out, "hidden") {
		t.Fatalf("compare of a bad block: exit %d:\n%q", code, out)
	}
	h.admin.activity.Entries = nil
	code, out = h.run(strings.NewReader(block), "devices", "activity", "compare", peer.String())
	if code != 0 || !strings.Contains(out, "No sign of a misused key") {
		t.Fatalf("compare: exit %d:\n%s", code, out)
	}
	if r := h.admin.activityReqs[len(h.admin.activityReqs)-1]; !r.Entries || r.Days != 0 || !r.From.Equal(at.Add(-24*time.Hour)) {
		t.Fatalf("compare asked for %+v, not the block's range", r)
	}
	const copyNote = "Copy the block from the other device's own terminal yourself, never through falar, " +
		"since falar messages from a device whose key is in question can be forged."
	if !strings.Contains(out, copyNote) {
		t.Fatalf("compare does not say how the block travels:\n%s", out)
	}

	// The peer's block lists an envelope as accepted from this device that
	// this device never signed.
	var buf strings.Builder
	err := daemon.WriteActivityBlock(&buf, daemon.ActivityReport{Device: peer, Peer: self, SentSince: at.Add(-48 * time.Hour), AsOf: at,
		From: at.Add(-24 * time.Hour), Entries: []daemon.ActivityEntry{{Dir: "accepted", SentAt: at.Add(-time.Hour), Lane: "text", Form: "text",
			ID: "0123456789abcdef0123456789abcdef"}}})
	if err != nil {
		t.Fatal(err)
	}
	code, out = h.run(strings.NewReader(buf.String()), "devices", "activity", "compare", peer.String())
	peerShort := shortID(peer.String())
	verdict := "Device " + peerShort + "'s block lists envelopes as accepted from this device that this device never signed (or signed differently); " +
		"if the block came unaltered from device " + peerShort + ", this device's key signed envelopes this device did not send."
	if code != 1 || !strings.Contains(out, verdict) || !strings.Contains(out, copyNote) {
		t.Fatalf("compare with an envelope this device never signed: exit %d:\n%s", code, out)
	}

	h.admin.activity.SentSince = at
	code, out = h.run(strings.NewReader(block), "devices", "activity", "compare", peer.String())
	if code != 1 || !strings.Contains(out, "nothing could be compared") || strings.Contains(out, "No sign") {
		t.Fatalf("compare over an empty range: exit %d:\n%s", code, out)
	}
	h.admin.activity.SentSince = at.Add(-48 * time.Hour)
	code, out = h.run(strings.NewReader(block), "devices", "activity", "compare", devicekey.ID{3}.String())
	if code != 1 || !strings.Contains(out, "no verdict") {
		t.Fatalf("compare with another device: exit %d:\n%s", code, out)
	}
}

func TestNoDaemonNamesLog(t *testing.T) {
	h := newHarness(t, nil)
	c := &CLI{Out: io.Discard, Dirs: h.dirs, Getenv: func(string) string { return "" },
		Daemon: func() (daemonAPI, error) { return nil, daemonclient.ErrNoDaemon }}
	var errOut strings.Builder
	c.Err = &errOut
	if code := c.Run(context.Background(), []string{"sessions"}); code != 1 ||
		errOut.String() != "falar: "+daemonclient.ErrNoDaemon.Error()+": "+h.dirs.DaemonLog()+"\n" {
		t.Fatalf("exit %d: %q", code, errOut.String())
	}
}
