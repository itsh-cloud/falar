package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"time"

	"falar.dev/falar/internal/daemon"
)

const (
	// postTimeout bounds one post to the inbox socket, which closes a
	// connection that has not sent a complete line within 30 seconds.
	postTimeout = 10 * time.Second
	minBackoff  = time.Second
	maxBackoff  = 30 * time.Second
)

// waker is the part of the daemon client the wake loop uses.
type waker interface {
	WakeWait(context.Context, daemon.WakeWait) (daemon.WakeAnswer, error)
}

// wakeLoop waits in the daemon for wakes of session and posts each as a
// notice to Claude Code's inbox socket, until ctx ends. Without both the
// socket and its token it does nothing. A failed post is not retried: the
// daemon decides when to wake again.
func wakeLoop(ctx context.Context, c waker, session, socket, token string,
	post func(socket, token, notice string) error, sleep func(context.Context, time.Duration) bool) {
	if socket == "" || token == "" {
		return
	}
	backoff := minBackoff
	for ctx.Err() == nil {
		a, err := c.WakeWait(ctx, daemon.WakeWait{Session: session})
		if err != nil {
			if ctx.Err() != nil || !sleep(ctx, backoff) {
				return
			}
			backoff = min(2*backoff, maxBackoff)
			continue
		}
		backoff = minBackoff
		if a.Wake && a.Unread > 0 {
			_ = post(socket, token, daemon.WakeNotice(a.Unread))
		}
	}
}

// sleepCtx waits for d and reports whether ctx is still live.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

type inboxAuth struct {
	Type  string `json:"type"`
	Token string `json:"token"`
}

type inboxMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type inboxUser struct {
	Type    string       `json:"type"`
	Message inboxMessage `json:"message"`
}

// postNotice writes notice to the inbox socket as Claude Code's peer
// messages arrive: an auth line with token, then one user line. The socket
// must be served by this user, since the token goes to it.
func postNotice(socket, token, notice string) error {
	auth, err := json.Marshal(inboxAuth{Type: "auth", Token: token})
	if err != nil {
		return err
	}
	msg, err := json.Marshal(inboxUser{Type: "user", Message: inboxMessage{Role: "user", Content: notice}})
	if err != nil {
		return err
	}
	c, err := net.DialTimeout("unix", socket, postTimeout)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if peer, err := daemon.PeerCred(c); err != nil || peer.UID != os.Getuid() {
		return errors.New("mcpserver: the inbox socket is not served by this user")
	}
	if err := c.SetDeadline(time.Now().Add(postTimeout)); err != nil {
		return err
	}
	_, err = c.Write(append(append(append(auth, '\n'), msg...), '\n'))
	return err
}
