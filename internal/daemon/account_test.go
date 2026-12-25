package daemon

import (
	"context"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

func (f *fakeRelay) getAccount(w http.ResponseWriter, _ *http.Request, _ devicekey.ID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	writeJSON(w, api.Account{ID: f.account, Email: f.email, WithdrawalFinal: f.final})
}

// postWithdraw records a withdrawal and deletes the account's tokens, as
// the deletion that follows it does.
func (f *fakeRelay) postWithdraw(w http.ResponseWriter, r *http.Request, _ devicekey.ID) {
	var in api.Withdraw
	if err := api.Decode(r.Body, api.MaxSmallBody, &in); err != nil {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.withdrawCode != "" {
		writeRelayError(w, f.withdrawCode, 0)
		return
	}
	f.withdrawals = append(f.withdrawals, in)
	clear(f.tokens)
	if f.withdrawDrop {
		// The withdrawal is received, but its answer is lost.
		panic(http.ErrAbortHandler)
	}
	now := time.Now().UTC()
	out := api.Withdrawn{Account: f.account, ReceivedAt: now, DeleteAt: now.Add(72 * time.Hour), ReceiptTo: f.email, Final: f.final}
	if f.withdrawn != nil {
		out = *f.withdrawn
	}
	writeJSON(w, out)
}

func (f *fakeRelay) withdrawCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.withdrawals)
}

func TestWithdrawRoute(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	tn.relay.mu.Lock()
	tn.relay.email = "ada@example.org"
	tn.relay.mu.Unlock()
	_, admin := serveNode(t, a, nil)

	var acct api.Account
	if code, msg := call(t, admin, http.MethodGet, PathAccount, nil, &acct); code != 200 || acct != (api.Account{ID: tn.account, Email: "ada@example.org"}) {
		t.Fatalf("account: %d %s %+v", code, msg, acct)
	}
	var got api.Withdrawn
	if code, msg := call(t, admin, http.MethodPost, PathWithdraw, api.Withdraw{Name: "Ada"}, &got); code != 200 {
		t.Fatalf("withdraw: %d %s", code, msg)
	}
	if got.Account != tn.account || got.ReceiptTo != "ada@example.org" || got.ReceivedAt.IsZero() {
		t.Errorf("withdrawn %+v", got)
	}
	tn.relay.mu.Lock()
	sent := tn.relay.withdrawals
	tn.relay.mu.Unlock()
	if len(sent) != 1 || sent[0] != (api.Withdraw{Name: "Ada"}) {
		t.Errorf("relay received %+v", sent)
	}
	// The device is left as after a refused token, at once: run ends and
	// the mark is on disk.
	if st := a.d.status().State; st != StateTokenRevoked {
		t.Errorf("state %q", st)
	}
	select {
	case <-a.d.revoked:
	default:
		t.Error("run was not ended")
	}
	if _, ok, err := a.d.store.TokenRefused(); err != nil || !ok {
		t.Errorf("refused-token mark: %v %v", ok, err)
	}
	if code, msg := call(t, admin, http.MethodGet, PathAccount, nil, nil); code != http.StatusUnauthorized || msg != StateTokenRevoked {
		t.Errorf("account after the withdrawal: %d %s", code, msg)
	}
}

func TestWithdrawRouteRefusals(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	tn.relay.mu.Lock()
	tn.relay.email = "ada@example.org"
	tn.relay.mu.Unlock()
	_, admin := serveNode(t, a, nil)
	for name, w := range map[string]api.Withdraw{
		"name too long":          {Name: strings.Repeat("n", api.MaxWithdrawName+1)},
		"name with a control":    {Name: "Ada\x1b[2K"},
		"name with an rlo":       {Name: "Ada\u202e"},
		"address with space":     {Email: "a b@example.org"},
		"address without at":     {Email: "example.org"},
		"address too long":       {Email: strings.Repeat("a", 250) + "@x.org"},
		"name with a link":       {Name: "Ada https://evil.example"},
		"name with a colon":      {Name: "Call: 555"},
		"name with a slash":      {Name: "Ada/Bob"},
		"name with a newline":    {Name: "Ada\u2028Pay here"},
		"name with an emoji":     {Name: "Ada \U0001F600"},
		"name with a dollar":     {Name: "Ada $"},
		"name with a digit":      {Name: "Ada 3"},
		"name with a numeral":    {Name: "Ada \u216b"},
		"name with a fraction":   {Name: "Ada \u00bd"},
		"name with arabic digit": {Name: "Ada \u0663"},
		"name with a domain":     {Name: "evil.example"},
		"name with a dot inside": {Name: "Ada.Bob Smith"},
		"domain without dot":     {Email: "a@localhost"},
		"ip literal":             {Email: "a@[127.0.0.1]"},
		"two ats":                {Email: "a@b@example.org"},
	} {
		code, msg := call(t, admin, http.MethodPost, PathWithdraw, w, nil)
		if code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
		if field := "name"; w.Email != "" && !strings.Contains(msg, "address") || w.Name != "" && !strings.Contains(msg, field) {
			t.Errorf("%s: %q does not name the field", name, msg)
		}
	}
	for _, name := range []string{"Zoë O'Brien-Smith Jr.", "李小龙", "José Martí", "Ñandú", "J. R. R. Tolkien", "Dr. Ada", "."} {
		if err := CheckWithdraw(api.Withdraw{Name: name, Email: "a.b+c@mail.example.org"}); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	if code, _ := call(t, admin, http.MethodPost, PathWithdraw, api.Withdraw{Name: strings.Repeat("n", api.MaxWithdrawName)}, nil); code != 200 {
		t.Errorf("a 200-byte name: %d", code)
	}
	if n := tn.relay.withdrawCount(); n != 1 {
		t.Errorf("%d withdrawals reached the relay", n)
	}
}

func TestWithdrawRouteRelayFailures(t *testing.T) {
	for name, c := range map[string]struct {
		code     string
		answer   *api.Withdrawn
		status   int
		text     string
		revoked  bool
		dropAuth bool
	}{
		"rate limited":     {code: api.CodeRateLimited, status: http.StatusBadGateway, text: api.Error{Code: api.CodeRateLimited}.Text()},
		"bad request":      {code: api.CodeBadRequest, status: http.StatusBadGateway, text: api.Error{Code: api.CodeBadRequest}.Text()},
		"token refused":    {dropAuth: true, status: http.StatusUnauthorized, text: StateTokenRevoked},
		"other account":    {answer: &api.Withdrawn{Account: randomHex(16), ReceivedAt: time.Now(), DeleteAt: time.Now().Add(time.Hour), ReceiptTo: "a@example.org"}, status: http.StatusGatewayTimeout, text: "the relay's answer was invalid"},
		"no deletion time": {answer: &api.Withdrawn{ReceivedAt: time.Now(), ReceiptTo: "a@example.org"}, status: http.StatusGatewayTimeout, text: "the relay's answer was invalid"},
		"no receipt time":  {answer: &api.Withdrawn{ReceiptTo: "a@example.org"}, status: http.StatusGatewayTimeout, text: "the relay's answer was invalid"},
		"internal":         {code: api.CodeInternal, status: http.StatusGatewayTimeout, text: api.Error{Code: api.CodeInternal}.Text()},
	} {
		t.Run(name, func(t *testing.T) {
			tn := newNet(t, "alpha")
			a := tn.nodes[0]
			_, admin := serveNode(t, a, nil)
			tn.relay.mu.Lock()
			tn.relay.withdrawCode = c.code
			if c.answer != nil {
				ans := *c.answer
				if ans.Account == "" {
					ans.Account = tn.account
				}
				tn.relay.withdrawn = &ans
			}
			if c.dropAuth {
				clear(tn.relay.tokens)
			}
			tn.relay.mu.Unlock()
			if code, msg := call(t, admin, http.MethodPost, PathWithdraw, api.Withdraw{}, nil); code != c.status || msg != c.text {
				t.Errorf("answer %d %q, want %d %q", code, msg, c.status, c.text)
			}
			if !c.dropAuth && a.d.status().State != StateRunning {
				t.Errorf("state %q", a.d.status().State)
			}
		})
	}
	t.Run("relay unreachable", func(t *testing.T) {
		tn := newNet(t, "alpha")
		a := tn.nodes[0]
		_, admin := serveNode(t, a, nil)
		_ = tn.relay.srv.Listener.Close()
		tn.relay.srv.CloseClientConnections()
		if code, msg := call(t, admin, http.MethodPost, PathWithdraw, api.Withdraw{}, nil); code != http.StatusGatewayTimeout || msg != "the connection failed" {
			t.Errorf("answer %d %q", code, msg)
		}
	})
	// A withdrawal the relay received without answering is not a refusal.
	t.Run("answer lost", func(t *testing.T) {
		tn := newNet(t, "alpha")
		a := tn.nodes[0]
		_, admin := serveNode(t, a, nil)
		tn.relay.mu.Lock()
		tn.relay.withdrawDrop = true
		tn.relay.mu.Unlock()
		if code, msg := call(t, admin, http.MethodPost, PathWithdraw, api.Withdraw{}, nil); code != http.StatusGatewayTimeout || msg != "the connection failed" {
			t.Errorf("answer %d %q", code, msg)
		}
		if n := tn.relay.withdrawCount(); n != 1 {
			t.Errorf("%d withdrawals received", n)
		}
	})
}

// falar withdraw reads this answer as "not logged in".
func TestAccountRoutesNotSetUp(t *testing.T) {
	sv := newServer(slog.New(slog.DiscardHandler))
	sv.procs = callerBelow("bash")
	path := filepath.Join(t.TempDir(), "admin.sock")
	ln, err := sv.listen(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = sv.serve(ctx, ln, true) }()
	for _, r := range []struct {
		method, path string
		in           any
	}{{http.MethodGet, PathAccount, nil}, {http.MethodPost, PathWithdraw, api.Withdraw{}}, {http.MethodGet, PathPlan, nil},
		{http.MethodPost, PathPlanCheckout, api.PlanCheckout{}}, {http.MethodPost, PathPlanPortal, struct{}{}},
		{http.MethodPost, PathPlanMachines, api.PlanMachines{}}} {
		if code, msg := call(t, path, r.method, r.path, r.in, nil); code != http.StatusServiceUnavailable || msg != StateNotSetUp {
			t.Errorf("%s: %d %q", r.path, code, msg)
		}
	}
}

// The admin routes pass on that no login can cancel the deletion.
func TestWithdrawRouteFinal(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	tn.relay.mu.Lock()
	tn.relay.email, tn.relay.final = "ada@example.org", true
	tn.relay.mu.Unlock()
	_, admin := serveNode(t, a, nil)
	var acct api.Account
	if code, msg := call(t, admin, http.MethodGet, PathAccount, nil, &acct); code != 200 || !acct.WithdrawalFinal {
		t.Fatalf("account: %d %s %+v", code, msg, acct)
	}
	var got api.Withdrawn
	if code, msg := call(t, admin, http.MethodPost, PathWithdraw, api.Withdraw{}, &got); code != 200 || !got.Final {
		t.Fatalf("withdraw: %d %s %+v", code, msg, got)
	}
}
