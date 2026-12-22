package daemon

import (
	"errors"
	"fmt"
	"net/http"
	"os"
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

// opConfig runs a net's daemons on clock and a process table that holds
// opPeer and strayPeer.
func opConfig(clock *testClock) func(*config) {
	return func(c *config) {
		c.now = clock.now
		c.procs = procTable(proctab.Proc{PID: opPeer.PID, PPID: 1, Name: "falar", Start: opPeerStart},
			proctab.Proc{PID: strayPeer.PID, PPID: 1, Name: "falar", Start: 71})
	}
}

// ownedBy makes the process pid, started at start, the falar mcp of the
// session id.
func ownedBy(t *testing.T, n *node, id string, pid int, start int64) {
	t.Helper()
	s := n.stored(id)
	s.MCPPID, s.MCPStart, s.PermissionMode = pid, start, "acceptEdits"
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
		if got, err := opParams(o); err != nil || got != want {
			t.Errorf("%s: parameters %+v %v, want %+v", kind, got, err, want)
		}
		if d, err := n.d.opDigest(o); err != nil || d != o.Digest || len(d) != 64 {
			t.Errorf("%s: digest %q, stored %q, %v", kind, d, o.Digest, err)
		}
		if err := n.d.store.DeleteOp(op.ID); err != nil {
			t.Fatal(err)
		}
	}
	all := OpParams{Label: "to gamma", Link: "to beta", Files: true, Wake: true, Device: "x"}
	check(p.na, p.sa.ID, OpLinkInvite, all, OpParams{Label: "to gamma"})
	check(p.nb, p.sb.ID, OpLinkRedeem, all, OpParams{Label: "to gamma", Files: true, Wake: true})
	check(p.na, p.sa.ID, OpLinkAccept, all, OpParams{Link: "to beta"})
	check(p.na, p.sa.ID, OpLinkScope, OpParams{Link: "to beta", Wake: true}, OpParams{Link: "to beta", Wake: true})
	check(p.na, p.sa.ID, OpLinkRevoke, all, OpParams{Link: "to beta"})
	if l := storedLink(t, p.na, id); l.State != store.LinkRedeemed || l.Wake {
		t.Fatalf("a prepare changed the link: %+v", l)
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
	try("scope of files before the link is active", p.sa.ID, OpLinkScope, OpParams{Link: "to beta", Files: true}, http.StatusConflict, "is not active yet")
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
		refusedWith(t, kind+" after a stop", err, http.StatusForbidden, "the user turned off preparing operations for this session")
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
