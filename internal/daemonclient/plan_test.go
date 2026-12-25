package daemonclient

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/api"
)

func TestPlanRoutes(t *testing.T) {
	d := paths.Dirs{Runtime: t.TempDir()}
	ln, err := net.Listen("unix", d.AdminSocket())
	if err != nil {
		t.Fatal(err)
	}
	calls := make(chan string, 3)
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls <- strings.TrimSpace(r.Method + " " + r.URL.Path + " " + string(b))
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(api.Plan{Plan: api.PlanPro})
			return
		}
		_ = json.NewEncoder(w).Encode(api.PlanPage{URL: "page"})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	c, err := Dial(d, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if p, err := c.Plan(ctx); err != nil || p.Plan != api.PlanPro {
		t.Fatalf("plan %+v %v", p, err)
	}
	if p, err := c.PlanCheckout(ctx, api.PlanCheckout{Plan: api.PlanPro, Interval: api.IntervalYear}); err != nil || p.URL != "page" {
		t.Fatalf("checkout %+v %v", p, err)
	}
	if p, err := c.PlanPortal(ctx); err != nil || p.URL != "page" {
		t.Fatalf("portal %+v %v", p, err)
	}
	got := []string{<-calls, <-calls, <-calls}
	if want := []string{"GET /plan", `POST /plan/checkout {"plan":"pro","interval":"year"}`, "POST /plan/portal {}"}; !slices.Equal(got, want) {
		t.Fatalf("calls %q, want %q", got, want)
	}
}
