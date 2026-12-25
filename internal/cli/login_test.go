package cli

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/api"
)

const (
	privacyLines = "Before you log in: how falar handles personal data\n  https://falar.dev/privacy\n"
	termsText    = "Beta terms, version beta-1\n\nSection 1 of the terms.\n"
	termsQ       = "Do you agree to the terms? [y/N/t] "
	declined     = "the terms were not accepted; nothing was changed"
	limitsText   = "falar is a free beta. It is unfinished.\n\n  1. No availability is guaranteed.\n"
	limitsQ      = "Do you accept these limits? [y/N] "
	limitsNo     = `Nothing was created. You can run "falar login" again at any time.`
	withdrawLine = `You can withdraw from this contract within 14 days: run "falar withdraw". Details: the section on the right of withdrawal in the terms.` + "\n"
)

// termsBlock is what the terminal shows before the terms question for
// cfg, after the limits question.
func termsBlock(cfg api.Config) string {
	return "To continue you need to agree to the terms, version " + cfg.TermsVersion + ":\n" +
		"  " + cfg.TermsURL + "\n" +
		"  (German original and English translation; you can save or print them there)\n" +
		"  Consumers have a 14-day right of withdrawal, explained in their section on the right of withdrawal. To withdraw online: falar withdraw\n" +
		"  A copy of the terms is mailed to your account's address.\n" +
		"Type t to read the terms here.\n"
}

// serveTerms starts an https server for the terms text and makes the
// terms fetch trust it. handler nil serves termsText at /terms/beta-1.txt.
func serveTerms(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	if handler == nil {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /terms/beta-1.txt", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(termsText))
		})
		handler = mux
	}
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	old := termsTransport
	termsTransport = srv.Client().Transport
	t.Cleanup(func() { termsTransport = old })
	return srv
}

// termsRelay is a relay in closed beta that requires the terms version
// beta-1, served by an https terms server.
func termsRelay(t *testing.T) (*cliRelay, *httptest.Server) {
	t.Helper()
	srv := serveTerms(t, nil)
	r := newCLIRelay(t)
	r.cfg.ClosedBeta = true
	r.cfg.TermsVersion = "beta-1"
	r.cfg.TermsURL = srv.URL + "/terms/beta-1"
	r.cfg.TermsBy = "Example Operator"
	r.cfg.BetaLimits = limitsText
	r.cfg.PrivacyURL = "https://falar.dev/privacy"
	r.terms = "beta-1"
	return r, srv
}

func (r *cliRelay) loginRequests() []loginReq {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]loginReq(nil), r.requests...)
}

// login runs falar login by email, or with GitHub when email is false.
func (h *harness) login(email bool) (int, string) {
	if email {
		return h.run(strings.NewReader("31415926\n"), "login", "--name", "laptop", "--email", "a@example.org")
	}
	return h.run(strings.NewReader("\n"), "login", "--name", "laptop")
}

func TestLoginPrivacyLink(t *testing.T) {
	for _, email := range []bool{true, false} {
		for _, privacy := range []bool{true, false} {
			r := newCLIRelay(t)
			if privacy {
				r.cfg.PrivacyURL = "https://falar.dev/privacy"
			}
			h := newHarness(t, r)
			code, out := h.login(email)
			if code != 0 {
				t.Fatalf("email %v, privacy %v: exit %d:\n%s", email, privacy, code, out)
			}
			if privacy != strings.HasPrefix(out, privacyLines) || !privacy && strings.Contains(out, "personal data") {
				t.Errorf("email %v, privacy %v: output:\n%s", email, privacy, out)
			}
		}
	}
}

func TestEmailLoginClosedBetaLine(t *testing.T) {
	for _, beta := range []bool{true, false} {
		r := newCLIRelay(t)
		r.cfg.ClosedBeta = beta
		h := newHarness(t, r)
		code, out := h.run(strings.NewReader("31415926\n"), "login", "--email", "a@example.org", "--name", "laptop")
		if code != 0 {
			t.Fatalf("closed beta %v: exit %d:\n%s", beta, code, out)
		}
		want := "A login code was sent to a@example.org.\n"
		if beta {
			want = "If this address is invited, a code is on its way. falar takes new accounts by invitation only at the moment: https://falar.dev\n"
		}
		if !strings.HasPrefix(out, want+"Enter the code from the email: ") {
			t.Errorf("closed beta %v: output:\n%s", beta, out)
		}
	}
}

func TestLoginTermsPrompt(t *testing.T) {
	t.Run("email", func(t *testing.T) {
		r, _ := termsRelay(t)
		h := newHarness(t, r)
		h.term.answer("y", "t", "y")
		code, out := h.run(strings.NewReader("31415926\n"), "login", "--email", "a@example.org", "--name", "laptop")
		if code != 0 || !h.pinned() {
			t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
		}
		term := h.term.output()
		if !strings.HasPrefix(term, limitsText+limitsQ+termsBlock(r.cfg)+termsQ+termsText+termsQ) {
			t.Errorf("terminal:\n%s", term)
		}
		reqs := r.loginRequests()
		if len(reqs) != 2 || reqs[0].terms != "" || reqs[1].terms != "beta-1" ||
			reqs[1].loginID != reqs[0].loginID || reqs[1].code != "31415926" || reqs[0].code != "31415926" {
			t.Errorf("login requests %+v", reqs)
		}
		if !strings.Contains(out, "You agreed to the terms, version beta-1: "+r.cfg.TermsURL+"\n"+withdrawLine) {
			t.Errorf("no confirmation:\n%s", out)
		}
	})
	t.Run("github", func(t *testing.T) {
		r, _ := termsRelay(t)
		h := newHarness(t, r)
		h.term.answer("y", "y")
		code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop")
		if code != 0 || !h.pinned() {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		// A device without a chain asks before the device flow, so the
		// first login carries the version and one GitHub code is enough.
		if n := strings.Count(out, "enter the code WDJB-MJHT"); n != 1 {
			t.Errorf("%d device flows:\n%s", n, out)
		}
		if n, m := strings.Count(h.term.output(), termsQ), strings.Count(h.term.output(), limitsQ); n != 1 || m != 1 {
			t.Errorf("asked %d times, limits %d times", n, m)
		}
		reqs := r.loginRequests()
		if len(reqs) != 1 || reqs[0].token != githubToken || reqs[0].terms != "beta-1" {
			t.Errorf("login requests %+v", reqs)
		}
		if !strings.Contains(out, "You agreed to the terms, version beta-1: "+r.cfg.TermsURL+"\n"+withdrawLine) {
			t.Errorf("no confirmation:\n%s", out)
		}
	})
	t.Run("asked twice", func(t *testing.T) {
		r, _ := termsRelay(t)
		r.terms = "beta-2"
		h := newHarness(t, r)
		h.term.answer("y", "y")
		code, out := h.run(strings.NewReader("31415926\n"), "login", "--email", "a@example.org", "--name", "laptop")
		if code != 1 || !strings.Contains(out, api.Error{Code: api.CodeTermsRequired}.Text()) {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		if n := len(r.loginRequests()); n != 2 {
			t.Errorf("%d login requests, want 2", n)
		}
		if n := strings.Count(h.term.output(), termsQ); n != 1 {
			t.Errorf("asked %d times", n)
		}
	})
	t.Run("asked twice, github", func(t *testing.T) {
		r, _ := termsRelay(t)
		r.terms = "beta-2"
		h := newHarness(t, r)
		h.term.answer("y", "y")
		code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop")
		if code != 1 || !strings.Contains(out, api.Error{Code: api.CodeTermsRequired}.Text()) {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		if n := len(r.loginRequests()); n != 1 {
			t.Errorf("%d login requests, want 1", n)
		}
		if n := strings.Count(h.term.output(), termsQ); n != 1 {
			t.Errorf("asked %d times", n)
		}
	})
}

func TestLoginTermsDeclined(t *testing.T) {
	for _, answer := range []string{"n", "N", ""} {
		for _, email := range []bool{true, false} {
			r, _ := termsRelay(t)
			h := newHarness(t, r)
			h.term.answer("y", answer)
			code, out := h.login(email)
			if code != 1 || !strings.Contains(out, declined) {
				t.Fatalf("answer %q, email %v: exit %d:\n%s", answer, email, code, out)
			}
			// A GitHub login asks before the device flow, so a no sends no request.
			want := 0
			if email {
				want = 1
			}
			if n := len(r.loginRequests()); n != want || len(r.ghTokens) != 0 {
				t.Errorf("answer %q, email %v: %d login requests, %d device flows", answer, email, n, len(r.ghTokens))
			}
			if _, err := paths.LoadCredentials(h.dirs); err == nil {
				t.Errorf("answer %q, email %v: credentials stored", answer, email)
			}
		}
	}
}

// The limits question comes before the terms with its own answer; only y
// goes on, and a no ends the login before a request carries the terms.
func TestLoginLimitsDeclined(t *testing.T) {
	for _, answer := range []string{"n", "N", "", "yes", "t"} {
		for _, email := range []bool{true, false} {
			r, _ := termsRelay(t)
			h := newHarness(t, r)
			h.term.answer(answer, "y")
			code, out := h.login(email)
			if code != 1 || strings.Contains(out, "falar:") {
				t.Fatalf("answer %q, email %v: exit %d:\n%s", answer, email, code, out)
			}
			if term := h.term.output(); term != limitsText+limitsQ+limitsNo+"\n" {
				t.Errorf("answer %q, email %v: terminal:\n%s", answer, email, term)
			}
			want := 0
			if email {
				want = 1
			}
			reqs := r.loginRequests()
			if len(reqs) != want || len(r.ghTokens) != 0 {
				t.Errorf("answer %q, email %v: %d login requests, %d device flows", answer, email, len(reqs), len(r.ghTokens))
			}
			for _, req := range reqs {
				if req.terms != "" {
					t.Errorf("answer %q, email %v: a request carried the terms", answer, email)
				}
			}
			if _, err := paths.LoadCredentials(h.dirs); err == nil {
				t.Errorf("answer %q, email %v: credentials stored", answer, email)
			}
		}
	}
}

// An account that accepted an older version is asked about the limits again
// with the new version.
func TestLoginNewVersionAsksLimits(t *testing.T) {
	r, h, _ := pinnedNoToken(t)
	srv := serveTerms(t, nil)
	r.mu.Lock()
	r.cfg.TermsVersion = "beta-1"
	r.cfg.TermsURL = srv.URL + "/terms/beta-1"
	r.cfg.TermsBy = "Example Operator"
	r.cfg.BetaLimits = limitsText
	r.terms = "beta-1"
	r.mu.Unlock()
	h.term.answer("y", "y")
	code, out := h.run(strings.NewReader("\n"), "login")
	if code != 0 || !strings.Contains(out, withdrawLine) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if term := h.term.output(); !strings.HasPrefix(term, limitsText+limitsQ+termsBlock(r.cfg)+termsQ) {
		t.Errorf("terminal:\n%s", term)
	}
}

// A login during a withdrawal's grace period is asked the limits and terms
// again, since the relay answers terms_required, and says when it cancelled
// the deletion.
func TestLoginCancelsWithdrawal(t *testing.T) {
	const cancelled = "The deletion that was scheduled after your withdrawal is cancelled. Your account and its data stay. " +
		"Your earlier contract ended with the withdrawal; what you just agreed to is a new contract. " +
		"If you withdraw again within the next 30 days, a login can no longer stop the deletion (see the section on termination in the terms).\n" +
		`Run "falar login" on each of your other machines as well.` + "\n"
	for _, cancel := range []bool{true, false} {
		r, h, _ := pinnedNoToken(t)
		srv := serveTerms(t, nil)
		r.mu.Lock()
		r.cfg.TermsVersion = "beta-1"
		r.cfg.TermsURL = srv.URL + "/terms/beta-1"
		r.cfg.TermsBy = "Example Operator"
		r.cfg.BetaLimits = limitsText
		r.terms = "beta-1"
		r.answer = func(res *api.LoginResult) { res.WithdrawalCancelled = cancel }
		r.mu.Unlock()
		h.term.answer("y", "y")
		code, out := h.run(strings.NewReader("\n"), "login")
		agreed := "You agreed to the terms, version beta-1: " + r.cfg.TermsURL + "\n"
		if code != 0 || cancel != strings.Contains(out, agreed+cancelled+withdrawLine) || !cancel && !strings.Contains(out, agreed+withdrawLine) {
			t.Fatalf("cancel %v: exit %d:\n%s", cancel, code, out)
		}
		if term := h.term.output(); !strings.HasPrefix(term, limitsText+limitsQ+termsBlock(r.cfg)+termsQ) {
			t.Errorf("cancel %v: terminal:\n%s", cancel, term)
		}
	}
}

// Without a terms version a login neither asks nor points to a withdrawal.
func TestLoginNoTermsNoWithdrawLine(t *testing.T) {
	h := newHarness(t, newCLIRelay(t))
	code, out := h.login(true)
	if code != 0 || strings.Contains(out, "withdraw") || strings.Contains(h.term.output(), limitsQ) {
		t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
}

func TestLoginTermsNoTerminal(t *testing.T) {
	r, _ := termsRelay(t)
	h := newHarness(t, r)
	h.noTerm = true
	code, out := h.run(strings.NewReader("31415926\ny\n"), "login", "--email", "a@example.org", "--name", "laptop")
	if code != 1 || !strings.Contains(out, "accepting the terms needs a terminal; run falar login in one") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if n := len(r.loginRequests()); n != 1 {
		t.Errorf("%d login requests", n)
	}
	h = newHarness(t, r)
	h.noTerm = true
	code, out = h.run(strings.NewReader("\n"), "login", "--name", "laptop")
	if code != 1 || !strings.Contains(out, "accepting the terms needs a terminal") || len(r.ghTokens) != 0 {
		t.Fatalf("github: exit %d, %d device flows:\n%s", code, len(r.ghTokens), out)
	}
}

// A device that already has a chain logs in without the prompt while its
// account has accepted the relay's version.
func TestLoginTermsKnownDeviceNotAsked(t *testing.T) {
	r, h, _ := pinnedNoToken(t)
	srv := serveTerms(t, nil)
	r.mu.Lock()
	r.cfg.TermsVersion = "beta-1"
	r.cfg.TermsURL = srv.URL + "/terms/beta-1"
	r.cfg.TermsBy = "Example Operator"
	r.cfg.BetaLimits = limitsText
	r.mu.Unlock()
	if code, out := h.run(strings.NewReader("\n"), "login"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if strings.Contains(h.term.output(), termsQ) {
		t.Errorf("asked on a known device:\n%s", h.term.output())
	}
	reqs := r.loginRequests()
	if len(reqs) == 0 || reqs[len(reqs)-1].terms != "" {
		t.Errorf("login requests %+v", reqs)
	}
}

func TestLoginTermsNoAutoAnswer(t *testing.T) {
	r, _ := termsRelay(t)
	h := newHarness(t, r)
	for _, k := range []string{"FALAR_TERMS", "FALAR_ACCEPT_TERMS", "FALAR_YES", "YES", "CI"} {
		h.env[k] = "y"
	}
	code, out := h.run(strings.NewReader("31415926\ny\ny\n"), "login", "--email", "a@example.org", "--name", "laptop")
	if code != 1 || !strings.HasSuffix(h.term.output(), limitsNo+"\n") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, flag := range []string{"--yes", "-y", "--accept-terms", "--terms=beta-1"} {
		if code, out := h.run(nil, "login", flag); code != 2 {
			t.Errorf("%s: exit %d:\n%s", flag, code, out)
		}
	}
}

func TestLoginTermsFlushesInput(t *testing.T) {
	r, _ := termsRelay(t)
	h := newHarness(t, r)
	h.term.typeahead = []string{"y"}
	code, out := h.run(strings.NewReader("31415926\n"), "login", "--email", "a@example.org", "--name", "laptop")
	if code != 1 || !strings.HasSuffix(h.term.output(), limitsNo+"\n") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if ev := h.term.events; len(ev) < 2 || ev[0] != "flush" || ev[1] != "read" {
		t.Errorf("terminal events %v, want a flush before the read", ev)
	}
}

func TestTermsConfigInvalid(t *testing.T) {
	valid := api.Config{TermsVersion: "beta-1", TermsURL: "https://falar.dev/terms/beta-1", TermsBy: "Example Operator",
		BetaLimits: limitsText, PrivacyURL: "https://falar.dev/privacy"}
	if err := checkTermsConfig(valid); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	if err := checkTermsConfig(api.Config{}); err != nil {
		t.Fatalf("empty config: %v", err)
	}
	long33 := strings.Repeat("a", 33)
	bad := map[string]func(*api.Config){
		"version with a space":   func(c *api.Config) { c.TermsVersion, c.TermsURL = "beta 1", "https://falar.dev/terms/beta 1" },
		"version with a slash":   func(c *api.Config) { c.TermsVersion, c.TermsURL = "a/b", "https://falar.dev/terms/a/b" },
		"version too long":       func(c *api.Config) { c.TermsVersion, c.TermsURL = long33, "https://falar.dev/terms/"+long33 },
		"version not ascii":      func(c *api.Config) { c.TermsVersion, c.TermsURL = "bêta", "https://falar.dev/terms/bêta" },
		"terms url http":         func(c *api.Config) { c.TermsURL = "http://falar.dev/terms/beta-1" },
		"terms url userinfo":     func(c *api.Config) { c.TermsURL = "https://u:p@falar.dev/terms/beta-1" },
		"terms url query":        func(c *api.Config) { c.TermsURL = "https://falar.dev/terms/beta-1?x=1" },
		"terms url empty query":  func(c *api.Config) { c.TermsURL = "https://falar.dev/terms/beta-1?" },
		"terms url fragment":     func(c *api.Config) { c.TermsURL = "https://falar.dev/terms/beta-1#x" },
		"terms url other end":    func(c *api.Config) { c.TermsURL = "https://falar.dev/terms/beta-2" },
		"terms url partial end":  func(c *api.Config) { c.TermsURL = "https://falar.dev/terms/xbeta-1" },
		"terms url missing":      func(c *api.Config) { c.TermsURL = "" },
		"privacy url http":       func(c *api.Config) { c.PrivacyURL = "http://falar.dev/privacy" },
		"privacy url userinfo":   func(c *api.Config) { c.PrivacyURL = "https://u@falar.dev/privacy" },
		"privacy url query":      func(c *api.Config) { c.PrivacyURL = "https://falar.dev/privacy?x" },
		"privacy url fragment":   func(c *api.Config) { c.PrivacyURL = "https://falar.dev/privacy#x" },
		"privacy url no version": func(c *api.Config) { *c = api.Config{PrivacyURL: "http://falar.dev/privacy"} },
		"terms by too long":      func(c *api.Config) { c.TermsBy = strings.Repeat("o", 201) },
		"terms by newline":       func(c *api.Config) { c.TermsBy = "Example Operator\n" },
		"terms by escape":        func(c *api.Config) { c.TermsBy = "Example \x1b[2KOperator" },
		"terms by empty":         func(c *api.Config) { c.TermsBy = "" },
		"limits missing":         func(c *api.Config) { c.BetaLimits = "" },
		"limits blank":           func(c *api.Config) { c.BetaLimits = " \n\t\n" },
	}
	for name, change := range bad {
		cfg := valid
		change(&cfg)
		if err := checkTermsConfig(cfg); err == nil || err.Error() != "the relay's terms settings are invalid" {
			t.Errorf("%s: %v", name, err)
		}
	}
	long := valid
	long.TermsBy = strings.Repeat("o", 200)
	if err := checkTermsConfig(long); err != nil {
		t.Errorf("200-byte operator: %v", err)
	}

	r, _ := termsRelay(t)
	r.cfg.TermsURL = "http://falar.dev/terms/beta-1"
	h := newHarness(t, r)
	h.term.answer("y")
	code, out := h.run(strings.NewReader("31415926\n"), "login", "--email", "a@example.org", "--name", "laptop")
	if code != 1 || !strings.Contains(out, "the relay's terms settings are invalid") || strings.Contains(out, "Enter the code") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if h.term.output() != "" || len(r.loginRequests()) != 0 {
		t.Errorf("prompted or logged in: %q, %d requests", h.term.output(), len(r.loginRequests()))
	}
}

func TestTermsTextHostile(t *testing.T) {
	hostile := "one\x1b[2Kgone\n\x1b]52;c;ZXZpbA==\x07\ncarriage\rreturn\nnul\x00byte\r\n"
	srv := serveTerms(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(hostile))
	}))
	cfg := api.Config{TermsVersion: "beta-1", TermsURL: srv.URL + "/terms/beta-1", TermsBy: "Example Operator", BetaLimits: limitsText}
	term := &fakeTerm{answers: []string{"y", "t", "n"}}
	ok, err := (&CLI{}).askTerms(context.Background(), term, cfg, limitsDeclined)
	if ok || err != nil {
		t.Fatalf("askTerms: %v %v", ok, err)
	}
	out := term.output()
	for i := 0; i < len(out); i++ {
		if b := out[i]; b < 0x20 && b != '\n' || b == 0x7f {
			t.Fatalf("raw control byte %#x in:\n%q", b, out)
		}
	}
	want := termsQ + `one\u{1b}[2Kgone` + "\n" + `\u{1b}]52;c;ZXZpbA==\u{7}` + "\n" + `carriage\u{d}return` + "\n" + `nul\u{0}byte` + "\n" + termsQ
	if !strings.Contains(out, want) {
		t.Errorf("terminal:\n%s\nwant it to contain:\n%s", out, want)
	}
}

func TestLimitsTextHostile(t *testing.T) {
	hostile := "one\x1b[2Kgone\n\x1b]52;c;ZXZpbA==\x07\ncarriage\rreturn\r\n"
	cfg := api.Config{TermsVersion: "beta-1", TermsURL: "https://falar.dev/terms/beta-1", TermsBy: "Example Operator", BetaLimits: hostile}
	term := &fakeTerm{answers: []string{"n"}}
	if ok, err := (&CLI{}).askTerms(context.Background(), term, cfg, limitsDeclined); ok || !errors.Is(err, errShown) {
		t.Fatalf("askTerms: %v %v", ok, err)
	}
	want := `one\u{1b}[2Kgone` + "\n" + `\u{1b}]52;c;ZXZpbA==\u{7}` + "\n" + `carriage\u{d}return` + "\n" + limitsQ + limitsNo + "\n"
	if out := term.output(); out != want {
		t.Errorf("terminal:\n%q\nwant:\n%q", out, want)
	}
}

func TestTermsFetchLimits(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a\n", 128<<10)))
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", 256<<10+1)))
	})
	mux.HandleFunc("/to-http", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+"/ok", http.StatusFound)
	})
	mux.HandleFunc("/to-https", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ok", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/gone", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "gone", http.StatusNotFound)
	})
	mux.HandleFunc("/empty", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	// It never answers: a handler that returned once the fetch gave up
	// could still hand that fetch an empty 200.
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		panic(http.ErrAbortHandler)
	})
	srv := serveTerms(t, mux)
	old := termsTimeout
	termsTimeout = 200 * time.Millisecond
	t.Cleanup(func() { termsTimeout = old })
	ctx := context.Background()

	if lines, err := fetchTermsText(ctx, srv.URL+"/ok"); err != nil || len(lines) != 128<<10 {
		t.Fatalf("256 KiB text: %d lines, %v", len(lines), err)
	}
	for _, path := range []string{"/big", "/to-http", "/to-https", "/gone", "/empty", "/slow"} {
		start := time.Now()
		if lines, err := fetchTermsText(ctx, srv.URL+path); err == nil {
			t.Errorf("%s: %d lines, no error", path, len(lines))
		}
		if d := time.Since(start); d > 3*time.Second || path == "/slow" && d < termsTimeout {
			t.Errorf("%s: took %v", path, d)
		}
	}

	t.Run("not the CLI client", func(t *testing.T) {
		r, terms := termsRelay(t)
		h := newHarness(t, r)
		var seen atomic.Int32
		h.http = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Host == strings.TrimPrefix(terms.URL, "https://") {
				seen.Add(1)
				return nil, errors.New("the terms fetch used the CLI's client")
			}
			return http.DefaultTransport.RoundTrip(req)
		})}
		h.term.answer("y", "t", "y")
		code, out := h.run(strings.NewReader("31415926\n"), "login", "--email", "a@example.org", "--name", "laptop")
		if code != 0 || seen.Load() != 0 || !strings.Contains(h.term.output(), termsText) {
			t.Fatalf("exit %d, %d requests through the CLI's client:\n%s\nterminal:\n%s", code, seen.Load(), out, h.term.output())
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLoginNotInvited(t *testing.T) {
	for _, email := range []bool{true, false} {
		r := newCLIRelay(t)
		r.refuse = api.CodeNotInvited
		h := newHarness(t, r)
		code, out := h.login(email)
		if code != 1 || !strings.Contains(out, "falar: falar takes new accounts by invitation only at the moment. Ask for an invite at https://falar.dev.\n") {
			t.Fatalf("email %v: exit %d:\n%s", email, code, out)
		}
		if _, err := os.Stat(h.dirs.CredentialsFile()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("email %v: credentials file: %v", email, err)
		}
	}
}

func TestLoginEmailRequired(t *testing.T) {
	r := newCLIRelay(t)
	r.refuse = api.CodeEmailRequired
	h := newHarness(t, r)
	code, out := h.login(false)
	want := "falar: GitHub reports no verified primary email address for this account. Verify one at GitHub, or log in with an email code.\n"
	if code != 1 || !strings.HasSuffix(out, want) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if _, err := os.Stat(h.dirs.CredentialsFile()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("credentials file: %v", err)
	}
}

func TestLoginShowsWaits(t *testing.T) {
	const github = "enter the code WDJB-MJHT\nWaiting for you to enter the code on GitHub.\nLogged in with GitHub.\n"
	t.Run("first device", func(t *testing.T) {
		h := newHarness(t, newCLIRelay(t))
		code, out := h.run(strings.NewReader("\n"), "login", "--name", "laptop")
		if code != 0 || !strings.Contains(out, github) {
			t.Fatalf("exit %d:\n%s", code, out)
		}
	})
	join := func(t *testing.T, spin bool) string {
		t.Helper()
		r := newCLIRelay(t)
		first := newSigner(t)
		r.seed(first)
		h := newHarness(t, r)
		if h.spin = spin; spin {
			h.env["CLICOLOR_FORCE"] = "1"
		}
		in := joinerInput(r, first, func(sas string) (string, string) { return sas + "\n", sas })
		code, out := h.run(in, "login", "--name", "laptop")
		if code != 0 || !h.pinned() {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		return out
	}
	t.Run("joining device", func(t *testing.T) {
		out := join(t, false)
		for _, want := range []string{github,
			"\nWaiting for another device to approve this one.\nAnother device is approving this one.\n" + codePrompt +
				"Waiting for the approving device to confirm.\nThis device is set up as \"laptop\".\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("no %q:\n%s", want, out)
			}
		}
	})
	t.Run("spinner", func(t *testing.T) {
		out := join(t, true)
		// Every spinner is erased before the next output.
		const erase = "\r\x1b[2K"
		got := spinLine.ReplaceAllString(out, "")
		for _, want := range []string{
			"\x1b[1mWDJB-MJHT\x1b[m\n" + erase + "\x1b[32m✓ Logged in with GitHub.\x1b[m\n",
			"\n" + erase + "\x1b[32m✓ Another device is approving this one.\x1b[m\n",
			"\x1b[1m" + codePrompt + "\x1b[m" + erase + "\x1b[32m✓ This device is set up as",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("no %q:\n%q", want, got)
			}
		}
		if n := strings.Count(got, "\r"); n != 3 || strings.Contains(got, "Waiting") {
			t.Errorf("%d carriage returns:\n%q", n, got)
		}
		for _, text := range []string{"Waiting for you to enter the code on GitHub", "Waiting for another device to approve this one",
			"Waiting for the approving device to confirm"} {
			if !strings.Contains(out, "\x1b[2m"+text+"\x1b[m") {
				t.Errorf("no spinner for %q", text)
			}
		}
	})
}

// TestLoginNewAccountRefusedBelowAgent: a login that asks for the terms or
// shows a first recovery string stops at the daemon's refusal before it
// asks or shows anything, and only at that.
func TestLoginNewAccountRefusedBelowAgent(t *testing.T) {
	refusal := &daemonclient.Error{Status: http.StatusForbidden, Text: daemon.TextRefused}
	for _, email := range []bool{true, false} {
		r, _ := termsRelay(t)
		h := newHarness(t, r)
		h.admin.terminalErr = refusal
		h.term.answer("y", "y", "y")
		code, out := h.login(email)
		if code != 1 || !strings.Contains(out, daemon.TextRefused) || h.term.output() != "" || h.term.lines != 0 {
			t.Errorf("terms, email %v: exit %d:\n%s\nterminal:\n%s", email, code, out, h.term.output())
		}
		for _, req := range r.loginRequests() {
			if req.terms != "" {
				t.Errorf("email %v: the terms were accepted: %+v", email, req)
			}
		}
		if _, err := paths.LoadCredentials(h.dirs); err == nil || len(r.ghTokens) != 0 {
			t.Errorf("email %v: logged in", email)
		}
		h.admin.terminalErr = errors.New("the falar daemon is not reachable")
		if code, out := h.login(email); code != 0 || !h.pinned() {
			t.Errorf("email %v, without a daemon: exit %d:\n%s", email, code, out)
		}
	}

	r := newCLIRelay(t)
	h := newHarness(t, r)
	h.admin.terminalErr = refusal
	code, out := h.login(true)
	if code != 1 || !strings.Contains(out, daemon.TextRefused) || h.term.output() != "" || h.term.lines != 0 || h.pinned() {
		t.Fatalf("a first recovery string: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	if n := appendedCount(r); n != 0 {
		t.Fatalf("%d links appended", n)
	}
}

// TestRecoverTermsRefusedBelowAgent: a recovery stops the daemon before it
// logs in, so the refusal it asked for earlier still holds at the terms.
func TestRecoverTermsRefusedBelowAgent(t *testing.T) {
	r, first := seeded(t)
	h := newHarness(t, r)
	joined(t, r, h, first)
	srv := serveTerms(t, nil)
	r.mu.Lock()
	r.cfg.TermsVersion, r.cfg.TermsURL = "beta-1", srv.URL+"/terms/beta-1"
	r.cfg.TermsBy, r.cfg.BetaLimits, r.terms = "Example Operator", limitsText, "beta-1"
	r.mu.Unlock()
	h.admin.terminalErr = &daemonclient.Error{Status: http.StatusForbidden, Text: daemon.TextRefused}
	h.onShutdown = func() { h.admin.terminalErr = errors.New("the falar daemon is not reachable") }
	h.term.secret = r.recovery.RecoveryString()
	h.term.answer("y", "y", "y")
	id, n := deviceID(t, h), appendedCount(r)
	code, out := h.run(nil, "login", "--rejoin", "--recover")
	if code != 1 || !strings.Contains(out, daemon.TextRefused) || strings.Contains(h.term.output(), limitsQ) {
		t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	if deviceID(t, h) != id || appendedCount(r) != n || len(rejoinDirs(t, h)) != 0 {
		t.Fatal("a refused recovery changed something")
	}
}

// TestLoginWaitsForDaemon: a login returns once the daemon that runs has
// loaded it, and also when that never happens.
func TestLoginWaitsForDaemon(t *testing.T) {
	oldWait, oldPoll := loadedWait, loadedPoll
	t.Cleanup(func() { loadedWait, loadedPoll = oldWait, oldPoll })
	loadedPoll = time.Millisecond
	for name, c := range map[string]struct {
		wait   time.Duration
		answer func(ctx context.Context, asked int) (daemon.Status, error)
		asked  int // 0 for any number
	}{
		"loaded at the fourth look": {time.Minute, func(_ context.Context, asked int) (daemon.Status, error) {
			return daemon.Status{State: []string{daemon.StateNotSetUp, daemon.StateTokenRevoked, daemon.StateNotSetUp, daemon.StateRunning}[asked-1]}, nil
		}, 4},
		"never loaded": {50 * time.Millisecond, func(context.Context, int) (daemon.Status, error) {
			return daemon.Status{State: daemon.StateNotSetUp}, nil
		}, 0},
		"no answer": {50 * time.Millisecond, func(ctx context.Context, _ int) (daemon.Status, error) {
			<-ctx.Done()
			return daemon.Status{}, ctx.Err()
		}, 1},
		"gone": {time.Minute, func(context.Context, int) (daemon.Status, error) { return daemon.Status{}, daemonclient.ErrNoDaemon }, 1},
	} {
		loadedWait = c.wait
		h := newHarness(t, newCLIRelay(t))
		asked := 0
		h.daemon.onStatus = func(ctx context.Context) (daemon.Status, error) { asked++; return c.answer(ctx, asked) }
		code, out := h.login(true)
		if code != 0 || h.starts != 1 || !strings.HasSuffix(out, "This device is set up as \"laptop\".\n") {
			t.Errorf("%s: exit %d, %d starts:\n%s", name, code, h.starts, out)
		}
		if asked == 0 || c.asked != 0 && asked != c.asked {
			t.Errorf("%s: asked %d times", name, asked)
		}
	}
}

func TestLoginWithoutDaemon(t *testing.T) {
	h := newHarness(t, newCLIRelay(t))
	h.startErr = errors.New("no such file")
	code, out := h.login(true)
	if code != 0 || h.daemon.calls != 0 || !strings.HasSuffix(out, "falar: the daemon did not start: no such file\n") {
		t.Errorf("exit %d, asked %d times:\n%s", code, h.daemon.calls, out)
	}
}
