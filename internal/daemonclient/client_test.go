package daemonclient

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/paths"
)

// serveFake answers on the socket at path like a daemon would.
func serveFake(t *testing.T, path string) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Error(err)
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(daemon.Status{State: daemon.StateRunning, DeviceName: "alpha"})
	})
	mux.HandleFunc("POST /send", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(daemon.ErrorBody{Error: `no session named "x"`})
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

func TestDialStartsDaemon(t *testing.T) {
	d := paths.Dirs{Runtime: t.TempDir()}
	var starts atomic.Int64
	startDaemon = func() error {
		starts.Add(1)
		go func() {
			time.Sleep(300 * time.Millisecond)
			serveFake(t, d.DaemonSocket())
		}()
		return nil
	}
	t.Cleanup(func() { startDaemon = startDetached })

	c, err := Dial(d, false)
	if err != nil {
		t.Fatal(err)
	}
	if starts.Load() != 1 {
		t.Fatalf("started %d times", starts.Load())
	}
	st, err := c.Status(context.Background())
	if err != nil || st.State != daemon.StateRunning || st.DeviceName != "alpha" {
		t.Fatalf("status %+v %v", st, err)
	}
	_, err = c.Send(context.Background(), daemon.SendReq{To: "x"})
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusNotFound || !strings.Contains(e.Error(), "no session") {
		t.Fatalf("daemon error %v", err)
	}

	// A daemon that answers is not started again.
	if _, err := Dial(d, false); err != nil || starts.Load() != 1 {
		t.Fatalf("second dial: %v, %d starts", err, starts.Load())
	}

	// One that never comes up fails after the wait.
	quiet := paths.Dirs{Runtime: t.TempDir()}
	startDaemon = func() error { return nil }
	startWait = 300 * time.Millisecond
	t.Cleanup(func() { startWait = 5 * time.Second })
	if _, err := Dial(quiet, true); !errors.Is(err, ErrNoDaemon) {
		t.Fatalf("dial without a daemon: %v", err)
	}
}
