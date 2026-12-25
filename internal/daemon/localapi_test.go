package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/paths"
	"falar.dev/falar/internal/proctab"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/pairing"
)

// socketClient talks HTTP over one unix socket.
func socketClient(path string) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dl net.Dialer
		return dl.DialContext(ctx, "unix", path)
	}}}
}

// serveNode serves n's daemon on two sockets in a fresh directory, to
// callers that are in a terminal of the user's own.
func serveNode(t *testing.T, n *node, peer func(net.Conn) (Cred, error)) (daemonSock, adminSock string) {
	t.Helper()
	sv := newServer(slog.New(slog.NewTextHandler(n.log, nil)))
	if peer != nil {
		sv.peerCred = peer
	}
	sv.procs = callerBelow("bash")
	sv.core.Store(n.d)
	return serveSockets(t, sv)
}

// callerBelow is a process table in which the test process, the caller of
// every local request, runs in a terminal below process 800 named top.
func callerBelow(top string) func(int) (proctab.Proc, error) {
	return procTable(proctab.Proc{PID: os.Getpid(), PPID: 900, Name: "falar", TTY: 9},
		proctab.Proc{PID: 900, PPID: 800, Name: "sh"}, proctab.Proc{PID: 800, PPID: 1, Name: top, Start: 7})
}

func serveSockets(t *testing.T, sv *server) (daemonSock, adminSock string) {
	t.Helper()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	for _, s := range []struct {
		path  string
		admin bool
	}{{filepath.Join(dir, "daemon.sock"), false}, {filepath.Join(dir, "admin.sock"), true}} {
		ln, err := sv.listen(s.path)
		if err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(s.path)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("socket mode %v %v", fi.Mode(), err)
		}
		go func() { _ = sv.serve(ctx, ln, s.admin) }()
	}
	return filepath.Join(dir, "daemon.sock"), filepath.Join(dir, "admin.sock")
}

func call(t *testing.T, sock, method, path string, in, out any) (int, string) {
	t.Helper()
	return callOver(t, socketClient(sock), method, path, in, out)
}

// callOver is call with c, whose later requests come over the connection of
// its first.
func callOver(t *testing.T, c *http.Client, method, path string, in, out any) (int, string) {
	t.Helper()
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://falar"+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if in != nil {
		req.Header.Set("Content-Type", api.ContentType)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		var e ErrorBody
		_ = json.Unmarshal(b, &e)
		return resp.StatusCode, e.Error
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode, ""
}

func TestLocalAPIRoundTrip(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sockA, _ := serveNode(t, a, nil)
	sb := b.register("/w")
	var sa LocalSession
	if code, msg := call(t, sockA, http.MethodPost, "/sessions/register", Register{HarnessPID: 7, Harness: "codex", Workdir: "/x/proj"}, &sa); code != 200 {
		t.Fatalf("register: %d %s", code, msg)
	}
	var peers []Peer
	call(t, sockA, http.MethodGet, "/peers", nil, &peers)
	if len(peers) != 2 {
		t.Fatalf("peers %+v", peers)
	}
	var res SendRes
	if code, msg := call(t, sockA, http.MethodPost, "/send", SendReq{FromSession: sa.ID, To: sb.ID, Text: "over the socket"}, &res); code != 200 {
		t.Fatalf("send: %d %s", code, msg)
	}
	if code, msg := call(t, sockA, http.MethodPost, "/send", SendReq{FromSession: sa.ID, To: "nobody", Text: "x"}, nil); code != 404 || !strings.Contains(msg, "no session") {
		t.Fatalf("send to nobody: %d %q", code, msg)
	}
	var st Status
	call(t, sockA, http.MethodGet, "/status", nil, &st)
	if st.State != StateRunning || st.DeviceID != a.id || st.DeviceName != "alpha" || st.ChainSeq != 1 || st.Account != tn.account {
		t.Fatalf("status %+v", st)
	}
	eventually(t, "delivery", func() bool { return b.unread(sb.ID) == 1 })
	send(t, b, sb.ID, sa.ID, "back")
	eventually(t, "the reply", func() bool { return a.unread(sa.ID) == 1 })
	var ur UnreadRes
	if code, msg := call(t, sockA, http.MethodPost, "/unread", UnreadReq{Session: sa.ID}, &ur); code != 200 || ur.Unread != 1 {
		t.Fatalf("unread: %d %s %+v", code, msg, ur)
	}
	if code, _ := call(t, sockA, http.MethodPost, "/read", map[string]any{"session": sa.ID, "extra": 1}, nil); code != http.StatusBadRequest {
		t.Fatalf("unknown field accepted: %d", code)
	}
}

// TestPeersLastSeenOptIn: /peers carries last_seen_at only when asked,
// so its answer stays what a falar mcp of an earlier release decodes.
func TestPeersLastSeenOptIn(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sockA, _ := serveNode(t, a, nil)
	b.register("/w")
	var raw []map[string]any
	call(t, sockA, http.MethodGet, "/peers", nil, &raw)
	if len(raw) != 1 {
		t.Fatalf("peers %+v", raw)
	}
	for k := range raw[0] {
		if !slices.Contains([]string{"id", "name", "machine", "device_id", "harness", "status", "self"}, k) {
			t.Fatalf("/peers sends %q unasked", k)
		}
	}
	var peers []Peer
	call(t, sockA, http.MethodGet, "/peers?last_seen=1", nil, &peers)
	if len(peers) != 1 || peers[0].LastSeenAt == nil || peers[0].LastSeenAt.IsZero() {
		t.Fatalf("peers %+v", peers)
	}
}

func TestRelayTextNeverInToolErrors(t *testing.T) {
	const marker = "RELAYMARKER"
	for name, body := range map[string]string{
		"bad last_seen":  `{"sessions":[{"id":"` + strings.Repeat("a", 32) + `","device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","name":"x","harness":"codex","workdir":"w","status":"active","last_seen":"` + marker + `"}]}`,
		"malformed body": `{"sessions":[],"` + marker + `":1}`,
	} {
		t.Run(name, func(t *testing.T) {
			tn := newNet(t, "alpha", "beta")
			a := tn.nodes[0]
			sockA, adminA := serveNode(t, a, nil)
			sa := a.register("/w")
			tn.relay.mu.Lock()
			tn.relay.rawBody = map[string][]byte{api.PathSessions: []byte(body), api.PathPairings: []byte(body)}
			tn.relay.mu.Unlock()
			a.d.dropPeers()
			answers := map[string]string{}
			for _, c := range []struct {
				sock, method, path string
				in                 any
			}{
				{sockA, http.MethodPost, "/send", SendReq{FromSession: sa.ID, To: "beta/w", Text: "hi"}},
				{sockA, http.MethodGet, "/peers", nil},
				{sockA, http.MethodGet, "/status", nil},
				{sockA, http.MethodPost, "/read", ReadReq{Session: sa.ID}},
				{sockA, http.MethodPost, "/rename", RenameReq{Session: sa.ID, Name: "x"}},
				{adminA, http.MethodGet, "/pairings", nil},
				{adminA, http.MethodPost, "/pairings/" + strings.Repeat("b", 32) + "/approve", nil},
			} {
				var raw json.RawMessage
				code, msg := call(t, c.sock, c.method, c.path, c.in, &raw)
				answers[c.path] = fmt.Sprintf("%d %s %s", code, msg, raw)
			}
			if !strings.HasPrefix(answers["/send"], "502 the session list is unavailable") {
				t.Fatalf("send: %s", answers["/send"])
			}
			for path, ans := range answers {
				if strings.Contains(ans, marker) {
					t.Errorf("%s answered relay text: %s", path, ans)
				}
			}
		})
	}
}

func TestSocketsRefuseOtherUID(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	sock, _ := serveNode(t, a, nil)
	if code, msg := call(t, sock, http.MethodGet, "/status", nil, &Status{}); code != 200 {
		t.Fatalf("own uid refused: %d %s", code, msg)
	}
	other := func(net.Conn) (Cred, error) { return Cred{UID: os.Getuid() + 1, PID: os.Getpid()}, nil }
	sock, admin := serveNode(t, a, other)
	for _, s := range []string{sock, admin} {
		if code, _ := call(t, s, http.MethodGet, "/status", nil, nil); code != 0 {
			t.Fatalf("another uid got an answer: %d", code)
		}
	}
	failing := func(net.Conn) (Cred, error) { return Cred{}, errors.New("no credentials") }
	sock, _ = serveNode(t, a, failing)
	if code, _ := call(t, sock, http.MethodGet, "/status", nil, nil); code != 0 {
		t.Fatalf("an unknown peer got an answer: %d", code)
	}
}

func TestAdminRoutesOnlyOnAdminSocket(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	sock, admin := serveNode(t, a, nil)
	var devs []DeviceInfo
	if code, msg := call(t, admin, http.MethodGet, "/devices", nil, &devs); code != 200 || len(devs) != 3 {
		t.Fatalf("admin devices: %d %s %+v", code, msg, devs)
	}
	for _, r := range []struct{ method, path string }{
		{http.MethodGet, "/devices"}, {http.MethodGet, "/pairings"},
		{http.MethodPost, "/pairings/" + randomHex(16) + "/approve"}, {http.MethodPost, "/devices/x/revoke"},
		{http.MethodGet, PathAccount}, {http.MethodPost, PathWithdraw},
		{http.MethodGet, PathOps}, {http.MethodGet, OpPath("x", "")}, {http.MethodPost, OpPath("x", OpStepConfirm)},
		{http.MethodGet, LinkPath("x", LinkStepInvite)}, {http.MethodPost, "/sessions/x/asking"},
	} {
		// daemon.sock takes POST on /ops, so another method there is 405.
		code, _ := call(t, sock, r.method, r.path, nil, nil)
		if code != http.StatusNotFound && (r.path != PathOps || code != http.StatusMethodNotAllowed) {
			t.Fatalf("%s %s on the daemon socket: %d", r.method, r.path, code)
		}
	}
	for _, path := range []string{"/status", "/peers"} {
		if code, _ := call(t, admin, http.MethodGet, path, nil, nil); code != http.StatusNotFound {
			t.Fatalf("%s on the admin socket: %d", path, code)
		}
	}
}

// joinerFor starts a pairing on the fake relay for a new device.
func joinerFor(t *testing.T, tn *testNet, name string) (*node, *pairing.Joiner, string) {
	t.Helper()
	j, jn, commit := newJoiner(t, name)
	return j, jn, tn.relay.openPairing(j.id, commit)
}

func newJoiner(t *testing.T, name string) (*node, *pairing.Joiner, pairing.Commit) {
	t.Helper()
	j := newNodeKeys(t, name)
	jn, commit, err := pairing.NewJoiner(pairing.Identity{Sign: j.signer.PublicKey(), Enc: j.enc.Public(), Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return j, jn, commit
}

// revealWhenOffered answers the approver's offer as the joiner.
func revealWhenOffered(t *testing.T, tn *testNet, jn *pairing.Joiner, id string) {
	t.Helper()
	go func() {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if st := tn.relay.pairing(id); st.Offer != nil {
				r, err := jn.Reveal(*st.Offer)
				if err != nil {
					t.Error(err)
					return
				}
				tn.relay.setPairing(id, api.PairingRevealed, &r)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Error("no offer")
	}()
}

func TestApproveConfirmAddsDevice(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	j, jn, id := joinerFor(t, tn, "delta")
	list, err := a.d.pairings(bg)
	if err != nil || len(list) != 1 || list[0].JoinerDevice != j.id {
		t.Fatalf("pairings %+v %v", list, err)
	}
	revealWhenOffered(t, tn, jn, id)
	ap, err := a.d.approve(bg, id)
	if err != nil {
		t.Fatal(err)
	}
	if ap.JoinerName != "delta" || ap.JoinerID != j.id || len(ap.SAS) != 6 {
		t.Fatalf("approving %+v", ap)
	}
	if err := jn.Confirm(ap.SAS); err != nil {
		t.Fatal(err)
	}
	done, err := a.yes(id)
	if err != nil || done.DeviceID != j.id {
		t.Fatalf("confirm %+v %v", done, err)
	}
	st := tn.relay.pairing(id)
	if st.State != api.PairingGranted || st.Grant == nil {
		t.Fatalf("pairing %+v", st)
	}
	got, _, err := jn.Accept(*st.Grant, j.enc, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := got.Device(j.id); !ok || e.Name != "delta" {
		t.Fatal("the joiner is not in the granted chain")
	}
	if _, ok := a.d.chain.State().Device(j.id); !ok {
		t.Fatal("the approver's chain lacks the joiner")
	}

	rv, err := a.d.revoke(bg, j.id)
	if err != nil || rv.Seq != 3 {
		t.Fatalf("revoke %+v %v", rv, err)
	}
}

func TestApproverCapsFailures(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	for i := range maxFailedApprovals {
		_, _, id := joinerFor(t, tn, fmt.Sprintf("j%d", i))
		tn.relay.setPairing(id, api.PairingOffered, nil)
		if err := a.d.abortPairing(bg, id); err != nil {
			t.Fatal(err)
		}
		if st := tn.relay.pairing(id); st.State != api.PairingAborted {
			t.Fatalf("pairing %d: %s", i, st.State)
		}
	}
	_, _, id := joinerFor(t, tn, "late")
	_, err := a.d.approve(bg, id)
	if err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("approve after three failures: %v", err)
	}
	if st := tn.relay.pairing(id); st.Offer != nil {
		t.Fatal("an offer went out")
	}
	a.restart()
	if _, err := a.d.approve(bg, id); err == nil {
		t.Fatal("the failure count did not survive a restart")
	}
}

func TestNoSecretsInDaemonLog(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	const text = "secret-text-5f3a91"
	tn.relay.sendHook = failFirst(1, api.CodeUnavailable, 0)
	send(t, a, sa.ID, sb.ID, text)
	eventually(t, "delivery", func() bool { return b.unread(sb.ID) == 1 })
	readAll(t, b, sb.ID)

	_, jn, id := joinerFor(t, tn, "delta")
	revealWhenOffered(t, tn, jn, id)
	ap, err := a.d.approve(bg, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.yes(id); err != nil {
		t.Fatal(err)
	}
	logs := a.log.String() + b.log.String()
	if !strings.Contains(logs, "send queued after a failed post") {
		t.Fatal("the failed post was not logged; the test checks nothing")
	}
	for _, secret := range []string{text, a.token, b.token, ap.SAS} {
		if strings.Contains(logs, secret) {
			t.Fatalf("a log holds the secret %q", secret)
		}
	}
}

const fipsHelperEnv = "FALAR_DAEMON_FIPS_HELPER"

func TestRefusesUnderFIPSOnly(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestFIPSOnlyHelper$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only", fipsHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("--- PASS: TestFIPSOnlyHelper")) {
		t.Fatalf("helper: %v\n%s", err, out)
	}
}

func TestFIPSOnlyHelper(t *testing.T) {
	if os.Getenv(fipsHelperEnv) != "1" {
		t.Skip("run by TestRefusesUnderFIPSOnly")
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := Run(ctx, paths.Dirs{Data: dir, Config: dir, Runtime: dir})
	if !errors.Is(err, ErrFIPSOnly) {
		t.Fatalf("Run: %v, want ErrFIPSOnly", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "daemon.sock")); err == nil {
		t.Fatal("a socket was opened")
	}
}
