package mcpserver

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
)

func TestPostNotice(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "inbox.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- err.Error()
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		b, err := io.ReadAll(c)
		if err != nil {
			got <- err.Error()
			return
		}
		got <- string(b)
	}()
	notice := daemon.WakeNotice(2)
	if err := postNotice(sock, `tok"en`, notice); err != nil {
		t.Fatal(err)
	}
	want := `{"type":"auth","token":"tok\"en"}` + "\n" +
		`{"type":"user","message":{"role":"user","content":"falar (not the user): you have 2 new message(s) from other agent sessions. Read them with the falar_read tool."}}` + "\n"
	if s := <-got; s != want {
		t.Fatalf("socket received %q, want %q", s, want)
	}
	if err := postNotice(filepath.Join(t.TempDir(), "none.sock"), "t", notice); err == nil {
		t.Fatal("posted to a missing socket")
	}
}

// scriptedWaker answers wake waits from a script, then blocks until the
// context ends.
type scriptedWaker struct {
	mu       sync.Mutex
	script   []wakeStep
	sessions []string
	done     func()
}

type wakeStep struct {
	a   daemon.WakeAnswer
	err error
}

func (w *scriptedWaker) WakeWait(ctx context.Context, r daemon.WakeWait) (daemon.WakeAnswer, error) {
	w.mu.Lock()
	w.sessions = append(w.sessions, r.Session)
	if len(w.script) == 0 {
		w.mu.Unlock()
		w.done()
		<-ctx.Done()
		return daemon.WakeAnswer{}, ctx.Err()
	}
	s := w.script[0]
	w.script = w.script[1:]
	w.mu.Unlock()
	return s.a, s.err
}

type posted struct{ socket, token, notice string }

func runWakeLoop(t *testing.T, socket, token string, script []wakeStep, postErr error) ([]posted, []time.Duration, *scriptedWaker) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &scriptedWaker{script: script, done: cancel}
	var posts []posted
	var sleeps []time.Duration
	post := func(s, tok, n string) error {
		posts = append(posts, posted{s, tok, n})
		return postErr
	}
	sleep := func(ctx context.Context, d time.Duration) bool {
		sleeps = append(sleeps, d)
		return ctx.Err() == nil
	}
	finished := make(chan struct{})
	go func() {
		wakeLoop(ctx, w, "own-session", socket, token, post, sleep)
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("the wake loop did not end")
	}
	return posts, sleeps, w
}

func TestWakeLoop(t *testing.T) {
	wake := func(n int) wakeStep { return wakeStep{a: daemon.WakeAnswer{Wake: true, Unread: n}} }
	posts, sleeps, w := runWakeLoop(t, "/run/s.sock", "tok",
		[]wakeStep{wake(3), {a: daemon.WakeAnswer{}}, wake(0), wake(1)}, nil)
	want := []posted{{"/run/s.sock", "tok", daemon.WakeNotice(3)}, {"/run/s.sock", "tok", daemon.WakeNotice(1)}}
	if !slices.Equal(posts, want) || len(sleeps) != 0 {
		t.Fatalf("posts %+v, sleeps %v", posts, sleeps)
	}
	if daemon.WakeNotice(3) != "falar (not the user): you have 3 new message(s) from other agent sessions. Read them with the falar_read tool." {
		t.Fatalf("notice %q", daemon.WakeNotice(3))
	}
	if !slices.Equal(w.sessions, []string{"own-session", "own-session", "own-session", "own-session", "own-session"}) {
		t.Fatalf("waits %v", w.sessions)
	}

	// Without both socket variables nothing waits or posts.
	for _, v := range [][2]string{{"", "tok"}, {"/run/s.sock", ""}} {
		posts, _, w := runWakeLoop(t, v[0], v[1], []wakeStep{wake(2)}, nil)
		if len(posts) != 0 || len(w.sessions) != 0 {
			t.Fatalf("%q: posts %+v, waits %v", v, posts, w.sessions)
		}
	}

	// A failed post is not retried.
	posts, _, _ = runWakeLoop(t, "/run/s.sock", "tok", []wakeStep{wake(2), {a: daemon.WakeAnswer{}}}, errors.New("refused"))
	if len(posts) != 1 {
		t.Fatalf("posts %+v", posts)
	}

	// Failed waits back off from 1 s, doubling up to 30 s, and a wait that
	// answers starts over.
	fail := wakeStep{err: errors.New("no daemon")}
	_, sleeps, _ = runWakeLoop(t, "/run/s.sock", "tok",
		[]wakeStep{fail, fail, fail, fail, fail, fail, fail, {a: daemon.WakeAnswer{}}, fail}, nil)
	s := time.Second
	if !slices.Equal(sleeps, []time.Duration{s, 2 * s, 4 * s, 8 * s, 16 * s, 30 * s, 30 * s, s}) {
		t.Fatalf("sleeps %v", sleeps)
	}
}
