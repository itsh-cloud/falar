package daemonclient

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/api"
)

// The plan is read again by one client over a daemon that restarts.
func TestPlanRoutes(t *testing.T) {
	d := paths.Dirs{Runtime: t.TempDir()}
	var mu sync.Mutex
	var calls []string
	serve := func() *http.Server {
		ln, err := net.Listen("unix", d.AdminSocket())
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			calls = append(calls, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(b)))
			mu.Unlock()
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(api.Plan{Plan: api.PlanPro})
				return
			}
			_ = json.NewEncoder(w).Encode(api.PlanPage{URL: "page"})
		})}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		return srv
	}
	srv := serve()
	c, err := Dial(d, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if p, err := c.Plan(ctx); err != nil || p.Plan != api.PlanPro {
		t.Fatalf("plan %+v %v", p, err)
	}
	_ = srv.Close()
	if _, err := c.Plan(ctx); err == nil {
		t.Fatal("a stopped daemon answered")
	}
	serve()
	if p, err := c.Plan(ctx); err != nil || p.Plan != api.PlanPro {
		t.Fatalf("after the restart: %+v %v", p, err)
	}
	if p, err := c.PlanCheckout(ctx, api.PlanCheckout{Plan: api.PlanPro, Interval: api.IntervalYear}); err != nil || p.URL != "page" {
		t.Fatalf("checkout %+v %v", p, err)
	}
	if p, err := c.PlanPortal(ctx); err != nil || p.URL != "page" {
		t.Fatalf("portal %+v %v", p, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"GET /plan", "GET /plan", `POST /plan/checkout {"plan":"pro","interval":"year"}`, "POST /plan/portal {}"}; !slices.Equal(calls, want) {
		t.Fatalf("calls %q, want %q", calls, want)
	}
}
