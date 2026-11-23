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

// startDetached runs "falar daemon" from this executable in a session of
// its own, so it outlives the caller.
func startDetached() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = null.Close() }()
	cmd := exec.Command(exe, "daemon")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = null, null, null
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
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
	if answers(path) {
		return newClient(path), nil
	}
	if err := startDaemon(); err != nil {
		return nil, fmt.Errorf("start the falar daemon: %w", err)
	}
	deadline := time.Now().Add(startWait)
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		if answers(path) {
			return newClient(path), nil
		}
	}
	return nil, ErrNoDaemon
}

func answers(path string) bool {
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func newClient(path string) *Client {
	return &Client{hc: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dl net.Dialer
			return dl.DialContext(ctx, "unix", path)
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

func (c *Client) Status(ctx context.Context) (daemon.Status, error) {
	return call[daemon.Status](ctx, c, http.MethodGet, "/status", nil)
}

func (c *Client) Register(ctx context.Context, r daemon.Register) (daemon.LocalSession, error) {
	return call[daemon.LocalSession](ctx, c, http.MethodPost, "/sessions/register", r)
}

func (c *Client) Peers(ctx context.Context) ([]daemon.Peer, error) {
	return call[[]daemon.Peer](ctx, c, http.MethodGet, "/peers", nil)
}

func (c *Client) Send(ctx context.Context, r daemon.SendReq) (daemon.SendRes, error) {
	return call[daemon.SendRes](ctx, c, http.MethodPost, "/send", r)
}

func (c *Client) Read(ctx context.Context, r daemon.ReadReq) (daemon.ReadRes, error) {
	return call[daemon.ReadRes](ctx, c, http.MethodPost, "/read", r)
}

func (c *Client) Wait(ctx context.Context, r daemon.WaitReq) (daemon.ReadRes, error) {
	return call[daemon.ReadRes](ctx, c, http.MethodPost, "/wait", r)
}

// Sent lists the text messages a session sent, or the one r.ID names, with
// their delivery status.
func (c *Client) Sent(ctx context.Context, r daemon.SentReq) (daemon.SentRes, error) {
	return call[daemon.SentRes](ctx, c, http.MethodPost, "/sent", r)
}

// Unread counts the unread messages of a session.
func (c *Client) Unread(ctx context.Context, session string) (int, error) {
	out, err := call[daemon.UnreadRes](ctx, c, http.MethodPost, "/unread", daemon.UnreadReq{Session: session})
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

func (c *Client) Confirm(ctx context.Context, id string) (daemon.Approved, error) {
	return call[daemon.Approved](ctx, c, http.MethodPost, "/pairings/"+url.PathEscape(id)+"/confirm", nil)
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
