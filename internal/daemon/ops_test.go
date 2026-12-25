package daemon

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/proctab"
	"falar.dev/falar/protocol/api"
)

// opPeer is the falar mcp of the sessions these tests prepare from, and
// strayPeer another running process of the user.
var (
	opPeer    = Cred{UID: os.Getuid(), PID: 7001}
	strayPeer = Cred{UID: os.Getuid(), PID: 7002}
)

const opPeerStart = 70

// opConfig runs a net's daemons on clock and a process table in which
// opPeer runs below Claude Code and strayPeer does not, both from the
// daemon's own executable.
func opConfig(clock *testClock) func(*config) {
	return func(c *config) {
		c.now = clock.now
		c.executable = func(int) (string, error) { return "falar", nil }
		c.procs = procTable(proctab.Proc{PID: opPeer.PID, PPID: 7000, Name: "falar", Start: opPeerStart},
			proctab.Proc{PID: 7000, PPID: 1, Name: "claude", Start: 60},
			proctab.Proc{PID: strayPeer.PID, PPID: 1, Name: "falar", Start: 71})
	}
}

// ownedBy makes the session id one of Claude Code whose falar mcp is the
// process pid, started at start.
func ownedBy(t *testing.T, n *node, id string, pid int, start int64) {
	t.Helper()
	s := n.stored(id)
	s.Harness, s.MCPPID, s.MCPStart, s.PermissionMode = api.HarnessClaudeCode, pid, start, "acceptEdits"
	if err := n.d.store.UpsertSession(s); err != nil {
		t.Fatal(err)
	}
}

func opSession(t *testing.T, n *node) string {
	t.Helper()
	id := linkSession(t, n, t.TempDir()).ID
	ownedBy(t, n, id, opPeer.PID, opPeerStart)
	return id
}

// newOpPair is a link pair whose sessions opPeer may prepare from.
func newOpPair(t *testing.T) (*linkPair, *testClock) {
	t.Helper()
	clock := &testClock{}
	p := newLinkPair(t, opConfig(clock))
	ownedBy(t, p.na, p.sa.ID, opPeer.PID, opPeerStart)
	ownedBy(t, p.nb, p.sb.ID, opPeer.PID, opPeerStart)
	return p, clock
}

func newOpNode(t *testing.T) (*node, string, *testClock) {
	t.Helper()
	clock := &testClock{}
	n := newNetWith(t, opConfig(clock), "alpha").nodes[0]
	return n, opSession(t, n), clock
}

func prepare(n *node, session, kind string, p OpParams) (OpPrepared, error) {
	return n.d.prepareOp(bg, opPeer, OpPrepare{Session: session, Kind: kind, Params: p})
}

func mustPrepare(t *testing.T, n *node, session, kind string, p OpParams) OpPrepared {
	t.Helper()
	op, err := prepare(n, session, kind, p)
	if err != nil {
		t.Fatalf("prepare %s: %v", kind, err)
	}
	return op
}

func storedOp(t *testing.T, n *node, id string) (store.Op, bool) {
	t.Helper()
	o, ok, err := n.d.store.Op(id)
	if err != nil {
		t.Fatal(err)
	}
	return o, ok
}

// refusedWith fails unless err is a refusal with status whose text holds
// text.
func refusedWith(t *testing.T, what string, err error, status int, text string) {
	t.Helper()
	var ue *userError
	if !errors.As(err, &ue) || ue.status != status || !strings.Contains(ue.text, text) {
		t.Errorf("%s: %v, want %d %q", what, err, status, text)
	}
}

func TestPrepareLinkKinds(t *testing.T) {
	p, _ := newOpPair(t)
	id := p.redeemed(false, false)
	check := func(n *node, session, kind string, params, want OpParams) {
		t.Helper()
		before := n.d.nowSecond()
		op := mustPrepare(t, n, session, kind, params)
		if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(op.ID) || !regexp.MustCompile(`^L-[0-9A-HJKMNP-TV-Z]{4}$`).MatchString(op.Code) ||
			op.PermissionMode != "acceptEdits" {
			t.Errorf("%s: %+v", kind, op)
		}
		if d := op.ExpiresAt.Sub(before); d < 10*time.Minute || d > 10*time.Minute+30*time.Second {
			t.Errorf("%s: expires in %v", kind, d)
		}
		o, ok := storedOp(t, n, op.ID)
		if !ok || o.Code != op.Code || o.Kind != kind || o.SessionID != session || o.Step != 0 {
			t.Fatalf("%s: stored %v %+v", kind, ok, o)
		}
		if got, err := opParams(o); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: parameters %s %v", kind, o.Params, err)
		}
		if d, err := n.d.opDigest(bg, o); err != nil || d != o.Digest || len(d) != 64 {
			t.Errorf("%s: digest %q, stored %q, %v", kind, d, o.Digest, err)
		}
		if err := n.d.store.DeleteOp(op.ID); err != nil {
			t.Fatal(err)
		}
	}
	all := OpParams{Label: "to gamma", Link: "to beta", Files: new(true), Wake: new(true), Device: "x"}
	check(p.na, p.sa.ID, OpLinkInvite, all, OpParams{Label: "to gamma"})
	check(p.nb, p.sb.ID, OpLinkRedeem, all, OpParams{Label: "to gamma", Files: new(true), Wake: new(true)})
	check(p.na, p.sa.ID, OpLinkAccept, all, OpParams{Link: "to beta"})
	check(p.nb, p.sb.ID, OpLinkRedeem, OpParams{Label: "to gamma"}, OpParams{Label: "to gamma", Files: new(false), Wake: new(false)})
	check(p.na, p.sa.ID, OpLinkScope, OpParams{Link: "to beta", Wake: new(true)}, OpParams{Link: "to beta", Files: new(false), Wake: new(true)})
	check(p.na, p.sa.ID, OpLinkRevoke, all, OpParams{Link: "to beta"})
	if l := storedLink(t, p.na, id); l.State != store.LinkRedeemed || l.Wake {
		t.Fatalf("a prepare changed the link: %+v", l)
	}
}

func TestPrepareScopeKeepsWhatIsLeftOut(t *testing.T) {
	p, _ := newOpPair(t)
	id := p.active(false, false)
	for _, c := range []struct{ files, wake *bool }{{new(true), nil}, {nil, new(true)}, {new(false), nil}, {nil, new(false)},
		{nil, nil}, {new(true), new(false)}, {new(false), new(true)}} {
		for _, now := range []LinkScope{{}, {Files: true}, {Wake: true}, {Files: true, Wake: true}} {
			l := storedLink(t, p.na, id)
			l.FilesIn, l.Wake = now.Files, now.Wake
			if err := p.na.d.store.UpdateLink(l); err != nil {
				t.Fatal(err)
			}
			op, err := p.na.d.checkOp(p.na.stored(p.sa.ID), OpLinkScope, OpParams{Link: "to beta", Files: c.files, Wake: c.wake}, p.na.d.nowSecond())
			if err != nil {
				t.Fatal(err)
			}
			want := OpParams{Link: "to beta", Files: &now.Files, Wake: &now.Wake}
			if c.files != nil {
				want.Files = c.files
			}
			if c.wake != nil {
				want.Wake = c.wake
			}
			if !reflect.DeepEqual(op, want) {
				t.Errorf("link %+v, files given %v, wake given %v: proposed files %v, wake %v", now, c.files != nil, c.wake != nil, *op.Files, *op.Wake)
			}
		}
	}
}

func TestPrepareChecksLikeTheHandler(t *testing.T) {
	p, clock := newOpPair(t)
	p.redeemed(false, false)
	other := opSession(t, p.na)
	noDir := opSession(t, p.na)
	s := p.na.stored(noDir)
	s.Dir = ""
	if err := p.na.d.store.UpsertSession(s); err != nil {
		t.Fatal(err)
	}
	try := func(what, session, kind string, params OpParams, status int, text string) {
		t.Helper()
		_, err := prepare(p.na, session, kind, params)
		refusedWith(t, what, err, status, text)
	}
	for _, kind := range []string{OpLinkInvite, OpLinkRedeem} {
		try(kind+" without a directory", noDir, kind, OpParams{Label: "x"}, http.StatusConflict, "has not reported its directory yet")
		try(kind+" with a used label", p.sa.ID, kind, OpParams{Label: "to beta"}, http.StatusConflict, `a link labelled "to beta" exists already`)
	}
	try("scope of files before the link is active", p.sa.ID, OpLinkScope, OpParams{Link: "to beta", Files: new(true)}, http.StatusConflict, "is not active yet")
	for _, kind := range []string{OpLinkAccept, OpLinkScope, OpLinkRevoke} {
		for _, label := range []string{"to beta", "to nobody", ""} {
			try(kind+" from another session", other, kind, OpParams{Link: label}, http.StatusNotFound, fmt.Sprintf("no link %q that this session holds", label))
		}
		try(kind+" by ID", p.sa.ID, kind, OpParams{Link: xlinksOf(t, p.na)[0].ID}, http.StatusNotFound, "that this session holds")
	}
	if _, err := prepare(p.nb, p.sb.ID, OpLinkAccept, OpParams{Link: "to alpha"}); userText(err) != `link "to alpha" is not waiting for an acceptance` {
		t.Errorf("accept on the redeemer's side: %v", err)
	}
	try("an unknown kind", p.sa.ID, "link_relabel", OpParams{Link: "to beta"}, http.StatusBadRequest, "unknown kind")
	if _, err := prepare(p.na, "nobody", OpLinkInvite, OpParams{Label: "x"}); !errors.Is(err, errUnknownSession) {
		t.Errorf("an unknown session: %v", err)
	}

	setStop(t, p.na, true)
	for kind, params := range map[string]OpParams{OpLinkInvite: {Label: "x"}, OpLinkRedeem: {Label: "x"}, OpLinkAccept: {Link: "to beta"}, OpLinkScope: {Link: "to beta"}} {
		if _, err := prepare(p.na, p.sa.ID, kind, params); !errors.Is(err, errStopped) {
			t.Errorf("%s in a stop: %v", kind, err)
		}
	}
	mustPrepare(t, p.na, p.sa.ID, OpLinkRevoke, OpParams{Link: "to beta"})
	setStop(t, p.na, false)

	clock.add(8 * 24 * time.Hour)
	try("accept of an expired invite", p.sa.ID, OpLinkAccept, OpParams{Link: "to beta"}, http.StatusConflict, "expired before it was accepted")
	if ops, err := p.na.d.store.Ops(); err != nil || len(ops) != 1 {
		t.Fatalf("refused prepares left %+v %v", ops, err)
	}
	if ev, err := p.na.d.store.OpEvents(other, time.Unix(0, 0)); err != nil || len(ev) != 0 {
		t.Fatalf("refused prepares counted: %+v %v", ev, err)
	}
}

func TestPrepareRefusesProposedLabel(t *testing.T) {
	n, s, _ := newOpNode(t)
	for _, label := range []string{"café", "a/b", strings.Repeat("z", 33), "", "a\nb", `say "hi"`, "a\u2028b"} {
		for _, kind := range []string{OpLinkInvite, OpLinkRedeem} {
			_, err := prepare(n, s, kind, OpParams{Label: label})
			refusedWith(t, fmt.Sprintf("%s %q", kind, label), err, http.StatusBadRequest,
				`a proposed label has 1 to 32 letters, digits, spaces, ".", "_" or "-"`)
		}
	}
	mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "to beta_2.x"})
	mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: strings.Repeat("z", 32)})
}

func TestPreparePeerMustBeSessionMCP(t *testing.T) {
	clock := &testClock{}
	n := newNetWith(t, func(c *config) {
		opConfig(clock)(c)
		c.procs = procTable(proctab.Proc{PID: 7001, Start: 70}, proctab.Proc{PID: 7002, Start: 71}, proctab.Proc{PID: 7101, Start: 1}, proctab.Proc{PID: 7102, Start: 2})
	}, "alpha").nodes[0]
	s := opSession(t, n)
	from := func(session string, pid int) error {
		_, err := n.d.prepareOp(bg, Cred{PID: pid}, OpPrepare{Session: session, Kind: OpLinkInvite, Params: OpParams{Label: "x"}})
		return err
	}
	const text = "this request does not come from the session's falar server"
	refusedWith(t, "another process", from(s, strayPeer.PID), http.StatusForbidden, text)
	ownedBy(t, n, s, 7001, 69)
	refusedWith(t, "a process that took the falar mcp's PID", from(s, 7001), http.StatusForbidden, text)
	ownedBy(t, n, s, 7001, 0)
	refusedWith(t, "a falar mcp without a start time", from(s, 7001), http.StatusForbidden, text)
	ownedBy(t, n, s, 6999, 70)
	refusedWith(t, "a falar mcp that has exited", from(s, 6999), http.StatusForbidden, text)
	ownedBy(t, n, s, 7001, 70)
	table := n.d.cfg.procs
	n.d.cfg.procs = func(int) (proctab.Proc, error) { return proctab.Proc{}, errors.New("too many open files") }
	refusedWith(t, "a falar mcp that cannot be read", from(s, 7001), http.StatusForbidden, text)
	n.d.cfg.procs = table
	if err := from(s, 7001); err != nil {
		t.Errorf("the session's falar mcp: %v", err)
	}

	var codex LocalSession
	for pid, start := range map[int]int64{7101: 1, 7102: 2} {
		codex = n.mustRegister(Register{HarnessPID: 6000, Harness: api.HarnessCodex, HarnessSessionID: thread1, MCPPID: pid, MCPStart: start, Workdir: t.TempDir()})
	}
	for _, pid := range []int{7101, 7102} {
		if err := from(codex.ID, pid); err != nil {
			t.Errorf("falar mcp %d of a Codex session: %v", pid, err)
		}
	}
	refusedWith(t, "a process of no session", from(codex.ID, 7001), http.StatusForbidden, text)
}

func TestPrepareOverSocket(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	sock, admin := serveNode(t, n, nil)
	self, err := proctab.Read(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	s := linkSession(t, n, t.TempDir()).ID
	req := OpPrepare{Session: s, Kind: OpLinkInvite, Params: OpParams{Label: "to beta"}}
	if code, msg := call(t, sock, http.MethodPost, PathOps, req, nil); code != http.StatusForbidden {
		t.Fatalf("a process that is not the session's falar mcp: %d %s", code, msg)
	}
	ownedBy(t, n, s, self.PID, self.Start)
	var op OpPrepared
	if code, msg := call(t, sock, http.MethodPost, PathOps, req, &op); code != http.StatusOK || op.Code == "" {
		t.Fatalf("prepare: %d %s %+v", code, msg, op)
	}
	if code, _ := call(t, admin, http.MethodPost, PathOps, req, nil); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
		t.Fatalf("prepare on the admin socket: %d", code)
	}
}

func TestPrepareLimits(t *testing.T) {
	n, s, clock := newOpNode(t)
	sessions := []string{s, opSession(t, n), opSession(t, n), opSession(t, n)}
	for i := range maxDeviceOps {
		mustPrepare(t, n, sessions[i/3], OpLinkInvite, OpParams{Label: "x"})
		if i == 2 {
			_, err := prepare(n, s, OpLinkInvite, OpParams{Label: "x"})
			refusedWith(t, "a fourth operation of one session", err, http.StatusTooManyRequests, "this session has 3 operations waiting for the user")
		}
	}
	_, err := prepare(n, sessions[3], OpLinkInvite, OpParams{Label: "x"})
	refusedWith(t, "an eleventh operation of the device", err, http.StatusTooManyRequests, "this device has 10 operations waiting for the user")
	// Expired operations no longer wait, swept or not.
	clock.add(opLife + time.Second)
	mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"})
}

func TestPrepareBudget(t *testing.T) {
	n, s, clock := newOpNode(t)
	for range maxOpsInBudget {
		op := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"})
		if err := n.d.store.DeleteOp(op.ID); err != nil {
			t.Fatal(err)
		}
	}
	_, err := prepare(n, s, OpLinkInvite, OpParams{Label: "x"})
	refusedWith(t, "a sixth prepare in an hour", err, http.StatusTooManyRequests, "this session prepared 5 operations in the last hour")
	mustPrepare(t, n, opSession(t, n), OpLinkInvite, OpParams{Label: "x"})
	clock.add(time.Hour + 2*time.Second)
	mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"})

	s = opSession(t, n)
	event := func(kind, event string) {
		t.Helper()
		if err := n.d.store.AddOpEvent(s, kind, event, n.d.nowSecond()); err != nil {
			t.Fatal(err)
		}
	}
	for kind, text := range map[string]string{OpWithdraw: "a withdrawal was prepared from this session in the last hour",
		OpDeviceApprove: "no device approval can be prepared now; ask your user to approve the device in a terminal"} {
		event(kind, store.OpPrepared)
		_, err := prepare(n, s, kind, OpParams{})
		refusedWith(t, "a second "+kind, err, http.StatusTooManyRequests, text)
	}
	event(OpLinkInvite, store.OpDeclined)
	const declined = "the user declined a link invite from this session less than 15 minutes ago"
	_, err = prepare(n, s, OpLinkInvite, OpParams{Label: "x"})
	refusedWith(t, "after a decline", err, http.StatusTooManyRequests, declined)
	mustPrepare(t, n, s, OpLinkRedeem, OpParams{Label: "x"})
	clock.add(opCooldown - 10*time.Second)
	_, err = prepare(n, s, OpLinkInvite, OpParams{Label: "x"})
	refusedWith(t, "just before the cool-down ends", err, http.StatusTooManyRequests, declined)
	clock.add(12 * time.Second)
	mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"})

	if err := n.d.store.SetOpStop(s, true, n.d.nowSecond()); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{OpLinkInvite, OpLinkRevoke, OpDeviceApprove, OpDeviceRevoke, OpWithdraw} {
		_, err := prepare(n, s, kind, OpParams{Label: "x"})
		refusedWith(t, kind+" after a stop", err, http.StatusForbidden, "The user turned off preparing operations for this session. "+
			"Only they turn it on again, with falar sessions allow-asking "+s+" in a terminal of their own.")
	}
}

func TestOpCodes(t *testing.T) {
	for kind, letter := range map[string]string{OpLinkInvite: "L", OpLinkRevoke: "L", OpDeviceApprove: "D", OpDeviceRevoke: "D", OpWithdraw: "W"} {
		code := newOpCode(kind)
		if got, err := ParseOpCode(" " + strings.ToLower(code) + "\n"); err != nil || got != code || code[:2] != letter+"-" {
			t.Errorf("%s: code %q parses to %q %v", kind, code, got, err)
		}
	}
	if got, err := ParseOpCode("l-k7q2"); err != nil || got != "L-K7Q2" {
		t.Errorf("l-k7q2: %q %v", got, err)
	}
	for _, s := range []string{"L-K7Q", "K7Q2", "L-K7Q22", "X-K7Q2", "L-K7QU", "LK7Q2", "", "-K7Q2", "LD-K7Q2"} {
		if got, err := ParseOpCode(s); err == nil {
			t.Errorf("%q parses to %q", s, got)
		}
	}
}

func TestOpsSurviveRestart(t *testing.T) {
	var next []string
	n := newNetWith(t, func(c *config) {
		opConfig(&testClock{})(c)
		c.opCode = func(string) string {
			code := next[0]
			next = next[1:]
			return code
		}
	}, "alpha").nodes[0]
	s := opSession(t, n)
	next = []string{"L-0001"}
	op := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"})
	n.restart()
	if o, ok, err := n.d.store.OpByCode("L-0001"); err != nil || !ok || o.ID != op.ID {
		t.Fatalf("after a restart: %+v %v %v", o, ok, err)
	}
	if err := n.d.store.DeleteOp(op.ID); err != nil {
		t.Fatal(err)
	}
	next = []string{"L-0001", "L-0002"}
	if again := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"}); again.Code != "L-0002" {
		t.Fatalf("code %s", again.Code)
	}
}

func TestSweepOps(t *testing.T) {
	clock := &testClock{}
	tn := newNetWith(t, opConfig(clock), "alpha")
	n := tn.nodes[0]
	s := opSession(t, n)
	op := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"})
	_, _, pairing := joinerFor(t, tn, "delta")
	_, _, waiting := joinerFor(t, tn, "gamma")
	now := n.d.nowSecond()
	for i, id := range []string{pairing, waiting} {
		o := store.Op{ID: id, Code: fmt.Sprintf("D-000%d", i), Kind: OpDeviceApprove, SessionID: s, Params: []byte("{}"), CreatedAt: now, ExpiresAt: now.Add(opLife)}
		if err := n.d.store.PutOp(o, now); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := n.d.store.AdvanceOp(pairing, 0, 1, pairing, "j"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	tn.relay.setPairing(pairing, api.PairingOffered, nil)
	n.d.sweepOps(bg)
	if _, ok := storedOp(t, n, op.ID); !ok {
		t.Fatal("an operation was swept before it expired")
	}
	clock.add(opLife + time.Second)
	n.d.sweepOps(bg)
	if ops, err := n.d.store.Ops(); err != nil || len(ops) != 0 {
		t.Fatalf("expired operations left: %+v %v", ops, err)
	}
	if st := tn.relay.pairing(pairing); st.State != api.PairingAborted {
		t.Fatalf("the started approval is %s", st.State)
	}
	if st := tn.relay.pairing(waiting); st.State == api.PairingAborted {
		t.Fatal("a pairing whose approval never started was aborted")
	}
}

// confirm runs op as falar confirm does, on the facts as they are now.
func confirm(t *testing.T, n *node, op OpPrepared, r OpConfirm) (OpResult, error) {
	t.Helper()
	r.Digest = mustView(t, n, op.ID).Digest
	return n.d.confirmOp(bg, strayPeer, op.ID, r)
}

func TestConfirmRunsTheHandler(t *testing.T) {
	p, _ := newOpPair(t)
	run := func(n *node, session, kind string, params OpParams, r OpConfirm) OpResult {
		t.Helper()
		op := mustPrepare(t, n, session, kind, params)
		res, err := confirm(t, n, op, r)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if _, ok := storedOp(t, n, op.ID); ok {
			t.Fatalf("%s: the operation is still there", kind)
		}
		return res
	}
	inv := run(p.na, p.sa.ID, OpLinkInvite, OpParams{Label: "to someone"}, OpConfirm{Label: "to beta"}).Invite
	if inv == nil || inv.Invite == "" || storedLink(t, p.na, inv.ID).Label != "to beta" {
		t.Fatalf("invite %+v", inv)
	}
	red := run(p.nb, p.sb.ID, OpLinkRedeem, OpParams{Label: "to alpha", Wake: new(true)}, OpConfirm{Invite: inv.Invite, Files: true}).Link
	if red == nil || red.Label != "to alpha" || red.State != LinkRedeemed || !red.FilesIn || red.Wake || red.Fingerprint == "" {
		t.Fatalf("redeemed %+v", red)
	}
	waitLinkState(t, p.na, inv.ID, store.LinkRedeemed)
	acc := run(p.na, p.sa.ID, OpLinkAccept, OpParams{Link: "to beta"}, OpConfirm{Fingerprint: red.Fingerprint, Wake: true}).Link
	if acc == nil || acc.State != LinkActive || acc.FilesIn || !acc.Wake {
		t.Fatalf("accepted %+v", acc)
	}
	sc := run(p.na, p.sa.ID, OpLinkScope, OpParams{Link: "to beta", Files: new(true), Wake: new(true)}, OpConfirm{Files: true, Wake: true}).Link
	if sc == nil || !sc.FilesIn || !sc.Wake {
		t.Fatalf("scope %+v", sc)
	}
	if end := run(p.na, p.sa.ID, OpLinkRevoke, OpParams{Link: "to beta"}, OpConfirm{}).Link; end == nil || end.State != LinkEnded {
		t.Fatalf("revoked %+v", end)
	}
	log := p.na.log.String() + p.nb.log.String()
	if !strings.Contains(log, "link ended") {
		t.Fatal("the end was not logged; the check below checks nothing")
	}
	for what, secret := range map[string]string{"invite": inv.Invite, "fingerprint": red.Fingerprint} {
		if strings.Contains(strings.ReplaceAll(log, "-", ""), strings.ReplaceAll(secret, "-", "")) {
			t.Errorf("a log holds the %s", what)
		}
	}
}

// TestScopeOtherThanShown: the user was shown the proposal, so nothing else
// runs, and the operation goes on waiting.
func TestScopeOtherThanShown(t *testing.T) {
	p, _ := newOpPair(t)
	id := p.active(false, false)
	op := mustPrepare(t, p.na, p.sa.ID, OpLinkScope, OpParams{Link: "to beta", Wake: new(true)})
	for _, r := range []OpConfirm{{}, {Files: true}, {Files: true, Wake: true}} {
		if _, err := confirm(t, p.na, op, r); !errors.Is(err, errOpNotShown) {
			t.Errorf("files %v, wake %v: %v", r.Files, r.Wake, err)
		}
	}
	if l := storedLink(t, p.na, id); l.FilesIn || l.Wake {
		t.Fatalf("the link changed: %+v", l)
	}
	if _, err := confirm(t, p.na, op, OpConfirm{Wake: true}); err != nil || !storedLink(t, p.na, id).Wake {
		t.Fatalf("the proposal itself: %v", err)
	}
}

func TestConfirmRunsOnce(t *testing.T) {
	n, s, _ := newOpNode(t)
	op := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "to beta"})
	r := OpConfirm{Digest: mustView(t, n, op.ID).Digest}
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := n.d.confirmOp(bg, strayPeer, op.ID, r)
			errs <- err
		}()
	}
	a, b := <-errs, <-errs
	if a == nil {
		a, b = b, a
	}
	if b != nil || !errors.Is(a, errNoOp) {
		t.Fatalf("two confirmations: %v, %v", a, b)
	}
	if links := xlinksOf(t, n); len(links) != 1 {
		t.Fatalf("%d links", len(links))
	}
}

// TestConfirmHandlerFindsNothing: once the operation is taken, a handler
// that finds its session gone must not answer like an operation that waits.
func TestConfirmHandlerFindsNothing(t *testing.T) {
	n, s, _ := newOpNode(t)
	op := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "to beta"})
	r := OpConfirm{Digest: mustView(t, n, op.ID).Digest}
	n.d.linkMu.Lock() // holds the handler back
	ended := make(chan error, 1)
	go func() {
		_, err := n.d.confirmOp(bg, strayPeer, op.ID, r)
		ended <- err
	}()
	eventually(t, "the operation to be taken", func() bool { _, ok := storedOp(t, n, op.ID); return !ok })
	if _, err := n.d.endSession(bg, s); err != nil {
		t.Error(err)
	}
	n.d.linkMu.Unlock()
	refusedWith(t, "a session that ended", <-ended, http.StatusConflict, "no live session")
}

func TestConfirmRefusesChangedFacts(t *testing.T) {
	p, clock := newOpPair(t)
	id := p.redeemed(false, false)
	accept := func() (OpPrepared, string) {
		t.Helper()
		op := mustPrepare(t, p.na, p.sa.ID, OpLinkAccept, OpParams{Link: "to beta"})
		return op, mustView(t, p.na, op.ID).Digest
	}
	fp := storedLink(t, p.nb, id).Fingerprint
	op, digest := accept()
	for _, d := range []string{"", digest[1:] + "0"} {
		_, err := p.na.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: d, Fingerprint: fp})
		refusedWith(t, "another digest", err, http.StatusConflict, "the facts shown are not this operation's; nothing was changed")
	}
	if _, ok := storedOp(t, p.na, op.ID); !ok {
		t.Fatal("the refusal of another digest deleted the operation")
	}
	setWake(t, p.na, id, true)
	_, err := p.na.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Fingerprint: fp})
	refusedWith(t, "changed facts", err, http.StatusConflict, "changed since it was prepared")
	if _, ok := storedOp(t, p.na, op.ID); ok {
		t.Fatal("changed facts kept the operation")
	}

	op, digest = accept()
	_, err = p.na.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Fingerprint: "ABCDE-FGHJK-MNPQR-STVWX"})
	refusedWith(t, "a mistyped fingerprint", err, http.StatusConflict, TextFingerprintMismatch)
	if _, ok := storedOp(t, p.na, op.ID); ok {
		t.Fatal("an operation that ran is still there")
	}
	if l := storedLink(t, p.na, id); l.State != store.LinkRedeemed || l.Pending != nil {
		t.Fatalf("the link after the refusals: %+v", l)
	}

	op, digest = accept()
	clock.add(opLife + time.Second)
	if _, err := p.na.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Fingerprint: fp}); !errors.Is(err, errNoOp) {
		t.Fatalf("an expired operation: %v", err)
	}
}

func TestConfirmLookupLimitedToHolder(t *testing.T) {
	p, _ := newOpPair(t)
	id := p.redeemed(false, false)
	op := mustPrepare(t, p.na, p.sa.ID, OpLinkRevoke, OpParams{Link: "to beta"})
	digest := mustView(t, p.na, op.ID).Digest
	other := opSession(t, p.na)
	l := storedLink(t, p.na, id)
	l.SessionName, l.Workdir = p.na.stored(other).Name, sessDir(p.na, other)
	if err := p.na.d.store.UpdateLink(l); err != nil {
		t.Fatal(err)
	}
	_, err := p.na.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest})
	refusedWith(t, "a link another session took over", err, http.StatusConflict, "changed since it was prepared")
	if _, ok := storedOp(t, p.na, op.ID); ok || storedLink(t, p.na, id).State != store.LinkRedeemed {
		t.Fatal("the operation ran or is still there")
	}
}

func TestConfirmDialogPeerMismatch(t *testing.T) {
	n, s, _ := newOpNode(t)
	op := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "to beta"})
	r := OpConfirm{Digest: mustView(t, n, op.ID).Digest, Dialog: true}
	_, err := n.d.confirmOp(bg, strayPeer, op.ID, r)
	refusedWith(t, "a dialog answer from another process", err, http.StatusForbidden, "this request does not come from the session's falar server")
	if _, ok := storedOp(t, n, op.ID); !ok || len(xlinksOf(t, n)) != 0 {
		t.Fatal("the refused answer ended or ran the operation")
	}
	if res, err := n.d.confirmOp(bg, opPeer, op.ID, r); err != nil || res.Invite == nil || res.Invite.ID == "" || res.Invite.ExpiresAt.IsZero() || res.Invite.Invite != "" {
		t.Fatalf("a dialog answer from the session's falar mcp: %+v %v", res, err)
	}
}

// TestDialogPeer: only the genuine falar mcp of a Claude Code session may
// see an operation's facts and bring a dialog's answer.
func TestDialogPeer(t *testing.T) {
	exes := map[int]string{}
	parent := proctab.Proc{PID: 7000, PPID: 1, Name: "claude", Start: 60}
	n := newNetWith(t, func(c *config) {
		opConfig(&testClock{})(c)
		c.procs = func(pid int) (proctab.Proc, error) {
			return procTable(proctab.Proc{PID: opPeer.PID, PPID: 7000, Name: "falar", Start: opPeerStart}, parent)(pid)
		}
		c.executable = func(pid int) (string, error) {
			if exes[pid] == "" {
				return "", errors.New("permission denied")
			}
			return exes[pid], nil
		}
	}, "alpha").nodes[0]
	for _, c := range []struct {
		what, harness, parent, exe, own string
		ok                              bool
	}{
		{"the genuine one", api.HarnessClaudeCode, "claude", "8:1", "8:1", true},
		{"another executable", api.HarnessClaudeCode, "claude", "8:2", "8:1", false},
		{"an executable that cannot be read", api.HarnessClaudeCode, "claude", "", "8:1", false},
		{"no executable can be read", api.HarnessClaudeCode, "claude", "", "", false},
		{"a parent that is not the harness", api.HarnessClaudeCode, "bash", "8:1", "8:1", false},
		{"a parent that is another harness", api.HarnessClaudeCode, "codex", "8:1", "8:1", false},
		{"a session of another harness", api.HarnessOther, "claude", "8:1", "8:1", false},
		{"a Codex session", api.HarnessCodex, "claude", "8:1", "8:1", false},
	} {
		id := opSession(t, n)
		s := n.stored(id)
		s.Harness = c.harness
		if err := n.d.store.UpsertSession(s); err != nil {
			t.Fatal(err)
		}
		parent.Name = c.parent
		exes[opPeer.PID], exes[os.Getpid()] = c.exe, c.own
		op := mustPrepare(t, n, id, OpLinkInvite, OpParams{Label: "l-" + randomHex(4)})
		o, _ := storedOp(t, n, op.ID)
		if got := n.d.checkOpPeer(o.SessionID, opPeer, n.d.dialogMCP) == nil; got != c.ok {
			t.Errorf("%s: let in %v, want %v", c.what, got, c.ok)
		}
		_, err := n.d.confirmOp(bg, opPeer, op.ID, OpConfirm{Digest: o.Digest, Dialog: true})
		if _, pending := storedOp(t, n, op.ID); pending == c.ok {
			t.Errorf("%s: still pending %v", c.what, pending)
		}
		if c.ok {
			if err != nil {
				t.Errorf("%s: %v", c.what, err)
			}
			continue
		}
		refusedWith(t, c.what, err, http.StatusForbidden, "this request does not come from the session's falar server")
		// Every harness may prepare and decline.
		if _, err := n.d.declineOp(bg, opPeer, op.ID, OpDecline{}); err != nil {
			t.Errorf("%s: decline: %v", c.what, err)
		}
	}
}

// selfBelowClaude is a device whose process table has the test process, the
// caller of every local request, below Claude Code.
func selfBelowClaude(t *testing.T) (proctab.Proc, *node) {
	t.Helper()
	self := proctab.Proc{PID: os.Getpid(), PPID: 7000, Name: "falar", Start: 5}
	n := newNetWith(t, func(c *config) {
		opConfig(&testClock{})(c)
		c.procs = procTable(self, proctab.Proc{PID: 7000, PPID: 1, Name: "claude", Start: 60})
	}, "alpha").nodes[0]
	return self, n
}

// TestConfirmRouteWaysIn: below a live harness a confirmation is refused
// unless it is a dialog answer from the operation's own falar mcp, and in
// the user's own terminal it runs without a dialog.
func TestConfirmRouteWaysIn(t *testing.T) {
	self, n := selfBelowClaude(t)
	own, other := linkSession(t, n, t.TempDir()).ID, linkSession(t, n, t.TempDir()).ID
	n.mustRegister(Register{HarnessPID: 800, HarnessStart: 7, Harness: "other"})
	serve := func(procs func(int) (proctab.Proc, error)) string {
		sv := newServer(n.d.log)
		sv.core.Store(n.d)
		sv.procs = procs
		_, admin := serveSockets(t, sv)
		return admin
	}
	below := serve(callerBelow("node"))
	clean := serve(procTable(proctab.Proc{PID: self.PID, PPID: 900, Name: "falar", TTY: 9}, proctab.Proc{PID: 900, PPID: 1, Name: "sh"}))
	op := func(session string) (id, digest string) {
		t.Helper()
		ownedBy(t, n, session, self.PID, self.Start)
		p, err := n.d.prepareOp(bg, Cred{PID: self.PID}, OpPrepare{Session: session, Kind: OpLinkInvite, Params: OpParams{Label: "l-" + randomHex(4)}})
		if err != nil {
			t.Fatal(err)
		}
		v, err := n.d.opView(bg, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		return p.ID, v.Digest
	}
	post := func(sock, id string, r OpConfirm) (int, string) {
		return call(t, sock, http.MethodPost, OpPath(id, OpStepConfirm), r, nil)
	}
	foreign, foreignDigest := op(other)
	ownedBy(t, n, other, 1, 1)
	for _, dialog := range []bool{false, true} {
		if code, msg := post(below, foreign, OpConfirm{Digest: foreignDigest, Dialog: dialog}); code != http.StatusForbidden || msg != TextRefused {
			t.Errorf("another session's operation, dialog %v: %d %s", dialog, code, msg)
		}
	}
	if code, msg := call(t, below, http.MethodGet, OpPath(foreign, ""), nil, nil); code != http.StatusForbidden || msg != TextRefused {
		t.Errorf("the view of another session's operation: %d %s", code, msg)
	}
	mine, digest := op(own)
	if code, msg := call(t, below, http.MethodGet, OpPath(mine, ""), nil, nil); code != http.StatusOK {
		t.Errorf("the view of the own operation: %d %s", code, msg)
	}
	// The session's own falar mcp, but not of Claude Code: the routes
	// refuse it like any other caller below the harness.
	was := n.stored(own)
	foreignHarness := was
	foreignHarness.Harness = api.HarnessOther
	if err := n.d.store.UpsertSession(foreignHarness); err != nil {
		t.Fatal(err)
	}
	if code, msg := call(t, below, http.MethodGet, OpPath(mine, ""), nil, nil); code != http.StatusForbidden || msg != TextRefused {
		t.Errorf("the view for another harness's falar mcp: %d %s", code, msg)
	}
	if code, msg := post(below, mine, OpConfirm{Digest: digest, Dialog: true}); code != http.StatusForbidden || msg != TextRefused {
		t.Errorf("a dialog answer from another harness's falar mcp: %d %s", code, msg)
	}
	if err := n.d.store.UpsertSession(was); err != nil {
		t.Fatal(err)
	}
	if code, msg := post(below, mine, OpConfirm{Digest: digest}); code != http.StatusForbidden || msg != TextRefused {
		t.Errorf("without a dialog below the harness: %d %s", code, msg)
	}
	if len(xlinksOf(t, n)) != 0 {
		t.Fatal("a refused confirmation ran")
	}
	if code, msg := post(below, mine, OpConfirm{Digest: digest, Dialog: true}); code != http.StatusOK {
		t.Errorf("a dialog answer from the own falar mcp: %d %s", code, msg)
	}
	if code, msg := post(clean, foreign, OpConfirm{Digest: foreignDigest, Dialog: true}); code != http.StatusForbidden || msg == TextRefused {
		t.Errorf("a dialog answer from a terminal: %d %s", code, msg)
	}
	if code, msg := post(clean, foreign, OpConfirm{Digest: foreignDigest}); code != http.StatusOK {
		t.Errorf("in the user's own terminal: %d %s", code, msg)
	}
}

func TestDeclineAndCancel(t *testing.T) {
	n, s, _ := newOpNode(t)
	declines := func(session string) int {
		t.Helper()
		ev, err := n.d.store.OpEvents(session, time.Unix(0, 0))
		if err != nil {
			t.Fatal(err)
		}
		c := 0
		for _, e := range ev {
			if e.Event == store.OpDeclined {
				c++
			}
		}
		return c
	}
	op := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"})
	for _, r := range []OpDecline{{}, {Stop: true}, {Cancel: true}} {
		_, err := n.d.declineOp(bg, strayPeer, op.ID, r)
		refusedWith(t, "a decline from another process", err, http.StatusForbidden, "falar server")
	}
	if _, err := n.d.declineOp(bg, opPeer, op.ID, OpDecline{Cancel: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := storedOp(t, n, op.ID); !ok || declines(s) != 0 {
		t.Fatalf("a closed dialog ended the operation or counted: %v, %d declines", ok, declines(s))
	}
	if _, err := n.d.declineOp(bg, opPeer, op.ID, OpDecline{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := storedOp(t, n, op.ID); ok || declines(s) != 1 {
		t.Fatalf("after a decline: %v, %d declines", ok, declines(s))
	}
	_, err := prepare(n, s, OpLinkInvite, OpParams{Label: "x"})
	refusedWith(t, "a prepare after a decline", err, http.StatusTooManyRequests, "the user declined a link invite")

	s = opSession(t, n)
	op = mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"})
	if _, err := n.d.adminDeclineOp(bg, op.ID, OpDecline{Cancel: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := storedOp(t, n, op.ID); ok || declines(s) != 1 {
		t.Fatalf("after a no in the terminal: %v, %d declines", ok, declines(s))
	}
	if _, err := n.d.adminDeclineOp(bg, op.ID, OpDecline{}); !errors.Is(err, errNoOp) {
		t.Fatalf("a second decline: %v", err)
	}

	s = opSession(t, n)
	op = mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"})
	if _, err := n.d.declineOp(bg, opPeer, op.ID, OpDecline{Stop: true, Cancel: true}); err != nil {
		t.Fatal(err)
	}
	if on, err := n.d.store.OpStopped(s); err != nil || !on {
		t.Fatalf("stopped %v %v", on, err)
	}
	if _, err := n.d.allowAsking("nobody"); !errors.Is(err, errUnknownSession) {
		t.Fatalf("allow asking for no session: %v", err)
	}
	// Another session's decline is no business of this one.
	other := opSession(t, n)
	if err := n.d.store.AddOpEvent(other, OpLinkInvite, store.OpDeclined, n.d.nowSecond()); err != nil {
		t.Fatal(err)
	}
	if _, err := n.d.allowAsking(s); err != nil {
		t.Fatal(err)
	}
	mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"}) // the kind just declined
	if declines(s) != 0 || declines(other) != 1 {
		t.Fatalf("%d declines left, %d of another session", declines(s), declines(other))
	}
}

// TestStopWhenOver: a stop that names its session holds when the operation
// has expired or is gone, and only for the caller's own session.
func TestStopWhenOver(t *testing.T) {
	n, s, clock := newOpNode(t)
	stopped := func(session string) bool {
		t.Helper()
		on, err := n.d.store.OpStopped(session)
		if err != nil {
			t.Fatal(err)
		}
		return on
	}
	op := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"})
	clock.add(11 * time.Minute)
	for _, r := range []OpDecline{{}, {Cancel: true}, {Session: s}, {Session: s, Cancel: true}, {Stop: true}} {
		if _, err := n.d.declineOp(bg, opPeer, op.ID, r); !errors.Is(err, errNoOp) || stopped(s) {
			t.Fatalf("%+v: %v, stopped %v", r, err, stopped(s))
		}
	}
	_, err := n.d.declineOp(bg, strayPeer, op.ID, OpDecline{Stop: true, Session: s})
	refusedWith(t, "a stop from another process", err, http.StatusForbidden, "falar server")
	other := n.mustRegister(Register{HarnessPID: 9901, Harness: "other"}).ID
	for _, session := range []string{other, "nobody"} {
		_, err := n.d.declineOp(bg, opPeer, op.ID, OpDecline{Stop: true, Session: session})
		refusedWith(t, "a stop of another session", err, http.StatusForbidden, "falar server")
	}
	if stopped(s) || stopped(other) {
		t.Fatal("a refused stop holds")
	}
	if _, err := n.d.declineOp(bg, opPeer, op.ID, OpDecline{Stop: true, Session: s}); !errors.Is(err, errNoOp) || !stopped(s) || stopped(other) {
		t.Fatalf("expired: %v, stopped %v", err, stopped(s))
	}
	s = opSession(t, n)
	if _, err := n.d.declineOp(bg, opPeer, "gone", OpDecline{Stop: true, Session: s}); !errors.Is(err, errNoOp) || !stopped(s) {
		t.Fatalf("gone: %v, stopped %v", err, stopped(s))
	}
}

func TestInviteAgain(t *testing.T) {
	p, clock := newOpPair(t)
	inv := p.invite("to beta")
	for _, ref := range []string{inv.ID, "to beta"} {
		if got, err := p.na.d.linkInvite(ref); err != nil || got != inv {
			t.Fatalf("%s: %+v %v, want %+v", ref, got, err, inv)
		}
	}
	none := func(what string, n *node, ref string) {
		t.Helper()
		_, err := n.d.linkInvite(ref)
		refusedWith(t, what, err, http.StatusConflict, "has no invite to show")
	}
	p.redeem(inv.Invite, "to alpha", false, false)
	none("on the redeemer's side", p.nb, inv.ID)
	waitLinkState(t, p.na, inv.ID, store.LinkRedeemed)
	none("a redeemed link", p.na, inv.ID)
	if _, err := p.na.d.revokeLink(bg, inv.ID); err != nil {
		t.Fatal(err)
	}
	none("an ended link", p.na, inv.ID)
	late := p.invite("late")
	clock.add(8 * 24 * time.Hour)
	none("an expired invite", p.na, late.ID)
}

// TestDialogPeerReads: the start time the session recorded has to be the
// caller's, and whatever cannot be read of the caller or its parent refuses.
func TestDialogPeerReads(t *testing.T) {
	unreadable := errors.New("too many open files")
	for _, c := range []struct {
		what  string
		start int64
		fail  func(pid, read int) bool // read counts the reads of pid
		ok    bool
	}{
		{"the genuine one", opPeerStart, func(int, int) bool { return false }, true},
		{"a process that took the falar mcp's PID", opPeerStart - 1, func(int, int) bool { return false }, false},
		{"a falar mcp without a start time", 0, func(int, int) bool { return false }, false},
		{"a process that cannot be read", opPeerStart, func(pid, _ int) bool { return pid == opPeer.PID }, false},
		{"a parent that cannot be read", opPeerStart, func(pid, _ int) bool { return pid == 7000 }, false},
		{"a process that cannot be read for its start time", opPeerStart, func(pid, read int) bool { return pid == opPeer.PID && read > 1 }, false},
	} {
		n, id, _ := newOpNode(t)
		op := mustPrepare(t, n, id, OpLinkInvite, OpParams{Label: "to beta"})
		o, _ := storedOp(t, n, op.ID)
		ownedBy(t, n, id, opPeer.PID, c.start)
		table, reads := n.d.cfg.procs, map[int]int{}
		n.d.cfg.procs = func(pid int) (proctab.Proc, error) {
			reads[pid]++
			if c.fail(pid, reads[pid]) {
				return proctab.Proc{}, unreadable
			}
			return table(pid)
		}
		if got := n.d.checkOpPeer(o.SessionID, opPeer, n.d.dialogMCP) == nil; got != c.ok {
			t.Errorf("%s: let in %v, want %v", c.what, got, c.ok)
		}
		if _, pending := storedOp(t, n, op.ID); !pending {
			t.Errorf("%s: the operation no longer waits", c.what)
		}
	}
}

// TestBudgetGivesBackWhatRan: only an operation the user confirmed and that
// ran frees its place in the hour.
func TestBudgetGivesBackWhatRan(t *testing.T) {
	p, clock := newOpPair(t)
	n, s := p.na, p.sa.ID
	id := p.redeemed(false, false)
	fp := storedLink(t, p.nb, id).Fingerprint
	counted := func() int {
		return opEvents(t, n, s, OpLinkAccept, store.OpPrepared) + opEvents(t, n, s, OpLinkScope, store.OpPrepared)
	}
	op := mustPrepare(t, n, s, OpLinkAccept, OpParams{Link: "to beta"})
	if _, err := confirm(t, n, op, OpConfirm{Fingerprint: "ABCDE-FGHJK-MNPQR-STVWX"}); err == nil || counted() != 1 {
		t.Fatalf("one that failed: %v, %d counted", err, counted())
	}
	op = mustPrepare(t, n, s, OpLinkAccept, OpParams{Link: "to beta"})
	if _, err := confirm(t, n, op, OpConfirm{Fingerprint: fp}); err != nil || counted() != 1 {
		t.Fatalf("one that ran: %v, %d counted", err, counted())
	}
	for i := range 2 * maxOpsInBudget {
		clock.add(time.Second)
		op := mustPrepare(t, n, s, OpLinkScope, OpParams{Link: "to beta", Wake: new(i%2 == 0)})
		if _, err := confirm(t, n, op, OpConfirm{Wake: i%2 == 0}); err != nil {
			t.Fatal(err)
		}
	}
	if counted() != 1 {
		t.Fatalf("%d counted after those that ran", counted())
	}
	op = mustPrepare(t, n, s, OpLinkScope, OpParams{Link: "to beta", Wake: new(true)}) // changed
	setWake(t, n, id, true)
	if _, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: "x"}); !errors.Is(err, errOpChanged) {
		t.Fatal(err)
	}
	mustPrepare(t, n, s, OpLinkScope, OpParams{Link: "to beta", Wake: new(true)}) // expired
	clock.add(opLife + time.Second)
	n.d.sweepOps(bg)
	op = mustPrepare(t, n, s, OpLinkScope, OpParams{Link: "to beta", Wake: new(true)})
	if _, err := n.d.declineOp(bg, opPeer, op.ID, OpDecline{}); err != nil {
		t.Fatal(err)
	}
	if counted() != 4 {
		t.Fatalf("%d counted, want the failed, changed, expired and declined one", counted())
	}
}

func TestOpWaits(t *testing.T) {
	p, clock := newOpPair(t)
	n, s := p.na, p.sa.ID
	p.redeemed(false, false)
	waits := func(what, session, ref string, want bool) {
		t.Helper()
		if got, err := n.d.opWaits(bg, opPeer, ref, OpWaitingReq{Session: session}); err != nil || got.Waiting != want {
			t.Errorf("%s: %+v %v", what, got, err)
		}
	}
	op := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"})
	waits("prepared", s, op.ID, true)
	other := opSession(t, n)
	waits("asked for another session", other, op.ID, false)
	waits("unknown", s, "nothing", false)
	for what, r := range map[string]OpWaitingReq{"another process": {Session: s}, "no session": {}, "an unknown session": {Session: "nobody"}} {
		peer := opPeer
		if what == "another process" {
			peer = strayPeer
		}
		_, err := n.d.opWaits(bg, peer, op.ID, r)
		refusedWith(t, what, err, http.StatusForbidden, "falar server")
	}
	if _, err := confirm(t, n, op, OpConfirm{}); err != nil {
		t.Fatal(err)
	}
	waits("confirmed", s, op.ID, false)
	op = mustPrepare(t, n, s, OpLinkRevoke, OpParams{Link: "to beta"})
	if _, err := n.d.adminDeclineOp(bg, op.ID, OpDecline{}); err != nil {
		t.Fatal(err)
	}
	waits("declined", s, op.ID, false)
	op = mustPrepare(t, n, s, OpLinkAccept, OpParams{Link: "to beta"})
	link, _, err := n.d.store.LinkByLabel("to beta")
	if err != nil {
		t.Fatal(err)
	}
	setWake(t, n, link.ID, true)
	waits("changed", s, op.ID, false)
	op = mustPrepare(t, n, s, OpLinkAccept, OpParams{Link: "to beta"})
	clock.add(opLife + time.Second)
	waits("expired", s, op.ID, false)
}

func TestOpWaitsOverSocket(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	sock, admin := serveNode(t, n, nil)
	self, err := proctab.Read(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	s := linkSession(t, n, t.TempDir()).ID
	ownedBy(t, n, s, self.PID, self.Start)
	var op OpPrepared
	if code, msg := call(t, sock, http.MethodPost, PathOps, OpPrepare{Session: s, Kind: OpLinkInvite, Params: OpParams{Label: "x"}}, &op); code != http.StatusOK {
		t.Fatal(code, msg)
	}
	var raw map[string]any
	if code, msg := call(t, sock, http.MethodPost, OpPath(op.ID, OpStepWaiting), OpWaitingReq{Session: s}, &raw); code != http.StatusOK || len(raw) != 1 || raw["waiting"] != true {
		t.Fatalf("%d %s %v", code, msg, raw)
	}
	if code, _ := call(t, admin, http.MethodPost, OpPath(op.ID, OpStepWaiting), OpWaitingReq{Session: s}, nil); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
		t.Fatalf("on the admin socket: %d", code)
	}
	ownedBy(t, n, s, self.PID, self.Start+1)
	if code, _ := call(t, sock, http.MethodPost, OpPath(op.ID, OpStepWaiting), OpWaitingReq{Session: s}, nil); code != http.StatusForbidden {
		t.Fatalf("from another process: %d", code)
	}
}

func TestRevokedLinkLog(t *testing.T) {
	n, s, _ := newOpNode(t)
	if _, err := confirm(t, n, mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"}), OpConfirm{}); err != nil {
		t.Fatal(err)
	}
	if _, err := confirm(t, n, mustPrepare(t, n, s, OpLinkRevoke, OpParams{Link: "x"}), OpConfirm{}); err != nil {
		t.Fatal(err)
	}
	if log := n.log.String(); !strings.Contains(log, "revoked by the user") || strings.Contains(log, "from a terminal") {
		t.Errorf("log:\n%s", log)
	}
}
