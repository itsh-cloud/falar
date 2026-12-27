// Package daemonclient talks to the local falar daemon over its unix
// sockets and starts the daemon when it is not running.
package daemonclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"syscall"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

// ErrNoDaemon means the daemon did not answer, even after a start.
var ErrNoDaemon = errors.New("the falar daemon is not running and did not start; see its log")

// ErrOtherUser means a daemon socket is served by a process of another
// user, or one whose user cannot be told. Such a socket is never used.
var ErrOtherUser = errors.New("the falar daemon socket is not served by this user")

// ErrOldDaemon means the running daemon does not know the route.
var ErrOldDaemon = errors.New("the running falar daemon is older than this command; restart it by running falar setup again")

// Error is a failed request; Text is the daemon's client-side text.
type Error struct {
	Status int
	Text   string
}

func (e *Error) Error() string { return e.Text }

// startWait is how long Dial waits for a daemon it started.
var startWait = 5 * time.Second

// startDaemon starts the daemon in the background. Tests replace it.
var startDaemon = startDetached

// executable locates the falar binary to run. Tests replace it.
var executable = os.Executable

// startDetached runs "falar daemon --spawn", which starts the daemon and
// exits, so the daemon is never a child of the caller.
func startDetached() error {
	cmd, err := falarCommand("daemon", "--spawn")
	if err != nil {
		return err
	}
	return cmd.Run()
}

// SpawnDaemon starts "falar daemon" in a session of its own and returns
// without waiting for it.
func SpawnDaemon() error {
	cmd, err := falarCommand("daemon")
	if err != nil {
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// falarCommand is this executable with args, without input or output. It
// gets only daemon.AllowedEnv of the caller's environment: a harness's own
// secrets must not outlive it.
func falarCommand(args ...string) (*exec.Cmd, error) {
	exe, err := executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, args...) // nil streams are the null device
	cmd.Env = daemon.AllowedEnv(os.Environ())
	return cmd, nil
}

// Client is a connection to one of the daemon's sockets.
type Client struct {
	hc *http.Client
}

// Dial connects to the daemon socket, or the admin socket when admin is
// set, starting the daemon when nothing answers and waiting up to 5 seconds
// for it.
func Dial(d paths.Dirs, admin bool) (*Client, error) {
	path := d.DaemonSocket()
	if admin {
		path = d.AdminSocket()
	}
	return dial(path, time.Now().Add(startWait))
}

// DialWithin connects to the daemon socket, starting the daemon when
// nothing answers and waiting for it until deadline.
func DialWithin(d paths.Dirs, deadline time.Time) (*Client, error) {
	return dial(d.DaemonSocket(), deadline)
}

// DialRunning connects to the daemon socket of a running daemon; it never
// starts one.
func DialRunning(d paths.Dirs) (*Client, error) {
	path := d.DaemonSocket()
	if err := probe(path, time.Now().Add(time.Second)); err != nil {
		if errors.Is(err, ErrOtherUser) {
			return nil, err
		}
		return nil, ErrNoDaemon
	}
	return newClient(path), nil
}

func dial(path string, deadline time.Time) (*Client, error) {
	err := probe(path, deadline)
	if err == nil {
		return newClient(path), nil
	}
	if errors.Is(err, ErrOtherUser) {
		return nil, err
	}
	if err := startDaemon(); err != nil {
		return nil, fmt.Errorf("start the falar daemon: %w", err)
	}
	for time.Now().Before(deadline) {
		time.Sleep(min(100*time.Millisecond, time.Until(deadline)))
		switch err := probe(path, deadline); {
		case err == nil:
			return newClient(path), nil
		case errors.Is(err, ErrOtherUser):
			return nil, err
		}
	}
	return nil, ErrNoDaemon
}

// peerCred is daemon.PeerCred; tests replace it.
var peerCred = daemon.PeerCred

// dialSocket connects to the unix socket at path and keeps the connection
// only when a process of this user serves it.
func dialSocket(ctx context.Context, path string) (net.Conn, error) {
	var dl net.Dialer
	c, err := dl.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	if peer, err := peerCred(c); err != nil || peer.UID != os.Getuid() {
		_ = c.Close()
		return nil, ErrOtherUser
	}
	return c, nil
}

// probe connects to the socket at path once, within a second and before
// deadline.
func probe(path string, deadline time.Time) error {
	if limit := time.Now().Add(time.Second); limit.Before(deadline) {
		deadline = limit
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	c, err := dialSocket(ctx, path)
	if err != nil {
		return err
	}
	return c.Close()
}

// idleTimeout is how long an unused connection stays open. falar mcp makes
// a client per dialog, whose connections nothing else would close.
var idleTimeout = 90 * time.Second

func newClient(path string) *Client {
	return &Client{hc: &http.Client{Transport: &http.Transport{
		IdleConnTimeout: idleTimeout,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialSocket(ctx, path)
		},
	}}}
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://falar"+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", api.ContentType)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		var e daemon.ErrorBody
		if err := api.Decode(resp.Body, daemon.MaxLocalSmall, &e); err != nil || e.Error == "" {
			if resp.StatusCode == http.StatusNotFound {
				return ErrOldDaemon
			}
			return &Error{Status: resp.StatusCode, Text: fmt.Sprintf("the falar daemon answered %d", resp.StatusCode)}
		}
		return &Error{Status: resp.StatusCode, Text: e.Error}
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, daemon.MaxLocalSmall))
		return nil
	}
	return api.Decode(resp.Body, daemon.MaxLocalResponse, out)
}

// call sends one request and returns its decoded answer.
func call[T any](ctx context.Context, c *Client, method, path string, in any) (T, error) {
	var out T
	err := c.do(ctx, method, path, in, &out)
	return out, err
}

// Status asks for the latest release too; a daemon of an earlier release
// leaves it out.
func (c *Client) Status(ctx context.Context) (daemon.Status, error) {
	return call[daemon.Status](ctx, c, http.MethodGet, "/status?latest=1", nil)
}

// StatusDirs is Status with each session's directory; a daemon of an
// earlier release leaves it out.
func (c *Client) StatusDirs(ctx context.Context) (daemon.Status, error) {
	return call[daemon.Status](ctx, c, http.MethodGet, "/status?dirs=1&latest=1", nil)
}

// EndSession ends a live session of this device on the admin socket.
func (c *Client) EndSession(ctx context.Context, id string) (daemon.LocalSession, error) {
	return call[daemon.LocalSession](ctx, c, http.MethodPost, "/sessions/"+url.PathEscape(id)+"/end", nil)
}

// HookEvent passes one harness hook event to the daemon.
func (c *Client) HookEvent(ctx context.Context, e daemon.HookEvent) (daemon.HookAnswer, error) {
	return call[daemon.HookAnswer](ctx, c, http.MethodPost, daemon.PathHookEvent, e)
}

// WakeWait waits, up to the daemon's limit, until session should be woken.
func (c *Client) WakeWait(ctx context.Context, w daemon.WakeWait) (daemon.WakeAnswer, error) {
	return call[daemon.WakeAnswer](ctx, c, http.MethodPost, daemon.PathSessionsWake, w)
}

func (c *Client) Register(ctx context.Context, r daemon.Register) (daemon.LocalSession, error) {
	return call[daemon.LocalSession](ctx, c, http.MethodPost, projects("/sessions/register"), r)
}

// PeersLastSeen lists the account's sessions with each one's last contact;
// a daemon of an earlier release leaves it out.
func (c *Client) PeersLastSeen(ctx context.Context) ([]daemon.Peer, error) {
	return call[[]daemon.Peer](ctx, c, http.MethodGet, "/peers?last_seen=1", nil)
}

func (c *Client) Send(ctx context.Context, r daemon.SendReq) (daemon.SendRes, error) {
	return call[daemon.SendRes](ctx, c, http.MethodPost, "/send", r)
}

func (c *Client) Read(ctx context.Context, r daemon.ReadReq) (daemon.ReadRes, error) {
	return call[daemon.ReadRes](ctx, c, http.MethodPost, projects("/read"), r)
}

func (c *Client) Wait(ctx context.Context, r daemon.WaitReq) (daemon.ReadRes, error) {
	return call[daemon.ReadRes](ctx, c, http.MethodPost, projects("/wait"), r)
}

// Sent lists the text messages a session sent, or the one r.ID names, with
// their delivery status.
func (c *Client) Sent(ctx context.Context, r daemon.SentReq) (daemon.SentRes, error) {
	return call[daemon.SentRes](ctx, c, http.MethodPost, projects("/sent"), r)
}

// Unread counts the unread messages of a session.
func (c *Client) Unread(ctx context.Context, session string) (int, error) {
	out, err := call[daemon.UnreadRes](ctx, c, http.MethodPost, projects("/unread"), daemon.UnreadReq{Session: session})
	return out.Unread, err
}

func (c *Client) Rename(ctx context.Context, r daemon.RenameReq) (daemon.LocalSession, error) {
	return call[daemon.LocalSession](ctx, c, http.MethodPost, "/rename", r)
}

func (c *Client) Devices(ctx context.Context) ([]daemon.DeviceInfo, error) {
	return call[[]daemon.DeviceInfo](ctx, c, http.MethodGet, "/devices", nil)
}

func (c *Client) Pairings(ctx context.Context) ([]api.PairingSummary, error) {
	return call[[]api.PairingSummary](ctx, c, http.MethodGet, "/pairings", nil)
}

func (c *Client) Approve(ctx context.Context, id string) (daemon.Approving, error) {
	return call[daemon.Approving](ctx, c, http.MethodPost, "/pairings/"+url.PathEscape(id)+"/approve", nil)
}

// Confirm adds the device of the approval that showed the code r names.
func (c *Client) Confirm(ctx context.Context, id string, r daemon.PairingConfirm) (daemon.Approved, error) {
	return call[daemon.Approved](ctx, c, http.MethodPost, "/pairings/"+url.PathEscape(id)+"/confirm", r)
}

func (c *Client) Abort(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/pairings/"+url.PathEscape(id)+"/abort", nil, nil)
}

func (c *Client) Revoke(ctx context.Context, id devicekey.ID) (daemon.Revoked, error) {
	return call[daemon.Revoked](ctx, c, http.MethodPost, "/devices/"+id.String()+"/revoke", nil)
}

// Rotations lists the rotate links of device id.
func (c *Client) Rotations(ctx context.Context, id devicekey.ID) ([]daemon.RotationInfo, error) {
	return call[[]daemon.RotationInfo](ctx, c, http.MethodPost, "/devices/rotations", daemon.RotationsReq{Device: id})
}

// Activity reports the envelopes this device signed to and accepted from
// r.Device.
func (c *Client) Activity(ctx context.Context, r daemon.ActivityReq) (daemon.ActivityReport, error) {
	return call[daemon.ActivityReport](ctx, c, http.MethodPost, "/devices/activity", r)
}

// Links lists the links of this device, or those r.Session holds; only the
// admin socket gives fingerprints.
func (c *Client) Links(ctx context.Context, r daemon.LinksReq) ([]daemon.LinkInfo, error) {
	return call[[]daemon.LinkInfo](ctx, c, http.MethodPost, daemon.PathLinks, r)
}

// TerminalCheck asks the admin socket whether this process may confirm on
// its terminal; the daemon refuses one an agent may be running.
func (c *Client) TerminalCheck(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, daemon.PathTerminalCheck, nil, nil)
}

// LinkFingerprint reads the fingerprint of link, one this side redeemed, on
// the admin socket.
func (c *Client) LinkFingerprint(ctx context.Context, link string) (daemon.LinkFingerprint, error) {
	return call[daemon.LinkFingerprint](ctx, c, http.MethodPost, daemon.LinkPath(link, daemon.LinkStepFingerprint), nil)
}

// LinkSessions lists the live sessions with their directories on the
// admin socket.
func (c *Client) LinkSessions(ctx context.Context) ([]daemon.LinkSession, error) {
	return call[[]daemon.LinkSession](ctx, c, http.MethodGet, daemon.PathLinkSessions, nil)
}

// LinkInvite creates an invite for a session on the admin socket.
func (c *Client) LinkInvite(ctx context.Context, r daemon.LinkInviteReq) (daemon.LinkInvite, error) {
	return call[daemon.LinkInvite](ctx, c, http.MethodPost, daemon.PathLinkInvite, r)
}

// LinkRedeem redeems an invite for a session on the admin socket.
func (c *Client) LinkRedeem(ctx context.Context, r daemon.LinkRedeemReq) (daemon.LinkInfo, error) {
	return call[daemon.LinkInfo](ctx, c, http.MethodPost, daemon.PathLinkRedeem, r)
}

// LinkAccept accepts the redemption of link, an ID or a label.
func (c *Client) LinkAccept(ctx context.Context, link string, r daemon.LinkAcceptReq) (daemon.LinkInfo, error) {
	return call[daemon.LinkInfo](ctx, c, http.MethodPost, daemon.LinkPath(link, daemon.LinkStepAccept), r)
}

// LinkScope sets this side's inbound scope of link.
func (c *Client) LinkScope(ctx context.Context, link string, s daemon.LinkScope) (daemon.LinkInfo, error) {
	return call[daemon.LinkInfo](ctx, c, http.MethodPost, daemon.LinkPath(link, daemon.LinkStepScope), s)
}

// LinkRevoke ends link.
func (c *Client) LinkRevoke(ctx context.Context, link string) (daemon.LinkInfo, error) {
	return call[daemon.LinkInfo](ctx, c, http.MethodPost, daemon.LinkPath(link, daemon.LinkStepRevoke), nil)
}

// PrepareOp prepares an operation for the user to confirm. Only the falar
// mcp of the session r names may.
func (c *Client) PrepareOp(ctx context.Context, r daemon.OpPrepare) (daemon.OpPrepared, error) {
	return call[daemon.OpPrepared](ctx, c, http.MethodPost, daemon.PathOps, r)
}

// DeclineOp ends an operation the user did not confirm: on the daemon
// socket for the falar mcp that prepared it, on the admin socket for the
// user's own terminal.
func (c *Client) DeclineOp(ctx context.Context, id string, r daemon.OpDecline) error {
	return c.do(ctx, http.MethodPost, daemon.OpPath(id, daemon.OpStepDecline), r, nil)
}

// OpWaits reports whether an operation of session still waits for the user,
// for the session's own falar mcp.
func (c *Client) OpWaits(ctx context.Context, session, id string) (bool, error) {
	w, err := call[daemon.OpWaiting](ctx, c, http.MethodPost, daemon.OpPath(id, daemon.OpStepWaiting), daemon.OpWaitingReq{Session: session})
	return w.Waiting, err
}

// Ops lists the operations that wait for the user on the admin socket.
func (c *Client) Ops(ctx context.Context) ([]daemon.OpView, error) {
	return call[[]daemon.OpView](ctx, c, http.MethodGet, daemon.PathOps, nil)
}

// OpView reads the facts of the operation ref, an ID or a code, on the
// admin socket.
func (c *Client) OpView(ctx context.Context, ref string) (daemon.OpView, error) {
	return call[daemon.OpView](ctx, c, http.MethodGet, daemon.OpPath(ref, ""), nil)
}

// ConfirmOp runs an operation with what the user entered, on the admin
// socket.
func (c *Client) ConfirmOp(ctx context.Context, id string, r daemon.OpConfirm) (daemon.OpResult, error) {
	return call[daemon.OpResult](ctx, c, http.MethodPost, daemon.OpPath(id, daemon.OpStepConfirm), r)
}

// LinkInviteAgain reads the invite of link again while nobody has redeemed
// it, on the admin socket.
func (c *Client) LinkInviteAgain(ctx context.Context, link string) (daemon.LinkInvite, error) {
	return call[daemon.LinkInvite](ctx, c, http.MethodGet, daemon.LinkPath(link, daemon.LinkStepInvite), nil)
}

// AllowAsking lets a session prepare operations again, on the admin
// socket.
func (c *Client) AllowAsking(ctx context.Context, session string) error {
	return c.do(ctx, http.MethodPost, "/sessions/"+url.PathEscape(session)+"/asking", nil, nil)
}

// Account reads the account's ID and stored email address on the admin
// socket.
func (c *Client) Account(ctx context.Context) (api.Account, error) {
	return call[api.Account](ctx, c, http.MethodGet, daemon.PathAccount, nil)
}

// Withdraw sends the account's withdrawal from its contract on the admin
// socket.
func (c *Client) Withdraw(ctx context.Context, w api.Withdraw) (api.Withdrawn, error) {
	return call[api.Withdrawn](ctx, c, http.MethodPost, daemon.PathWithdraw, w)
}

// Plan reads the account's plan on the admin socket.
func (c *Client) Plan(ctx context.Context) (api.Plan, error) {
	return call[api.Plan](ctx, c, http.MethodGet, daemon.PathPlan, nil)
}

// PlanCheckout opens a payment page for an offer on the admin socket.
func (c *Client) PlanCheckout(ctx context.Context, r api.PlanCheckout) (api.PlanPage, error) {
	return call[api.PlanPage](ctx, c, http.MethodPost, daemon.PathPlanCheckout, r)
}

// PlanMachines replaces the choice of the machines that stay active, on the
// admin socket.
func (c *Client) PlanMachines(ctx context.Context, keep []devicekey.ID) error {
	_, err := call[struct{}](ctx, c, http.MethodPost, daemon.PathPlanMachines, api.PlanMachines{Keep: keep})
	return err
}

// PlanPortal opens the account's customer page on the admin socket.
func (c *Client) PlanPortal(ctx context.Context) (api.PlanPage, error) {
	return call[api.PlanPage](ctx, c, http.MethodPost, daemon.PathPlanPortal, struct{}{})
}
