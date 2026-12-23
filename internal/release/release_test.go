package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	for _, s := range []string{"v0.0.0", "v0.4.0", "v10.20.30", "v99999.0.1"} {
		if v, ok := Parse(s); !ok || v.String() != s {
			t.Errorf("%s: %v %v", s, v, ok)
		}
	}
	for _, s := range []string{"", "0.4.0", "v0.4", "v0.4.0.1", "v00.4.0", "v0.04.0", "v0.4.0-rc.1", "v0.4.0+dirty", "V0.4.0", " v0.4.0", "v0.4.0\n",
		"v100000.0.0", "v0.4.-1", "v0.4.x", "v0.\u0664.0", "dev", "(devel)"} {
		if v, ok := Parse(s); ok {
			t.Errorf("%q parsed as %v", s, v)
		}
	}
}

func TestNewer(t *testing.T) {
	order := []Version{{0, 3, 9}, {0, 3, 10}, {0, 4, 0}, {0, 10, 0}, {1, 0, 0}, {1, 0, 1}}
	for i, v := range order {
		for j, w := range order {
			if v.Newer(w) != (i > j) {
				t.Errorf("%v newer than %v: %v", v, w, v.Newer(w))
			}
		}
	}
}

func source(t *testing.T, h http.HandlerFunc) *Source {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	tr := srv.Client().Transport.(*http.Transport)
	tr.DisableCompression = true
	return &Source{Base: srv.URL + "/releases", Transport: tr}
}

func TestLatest(t *testing.T) {
	base := ""
	var to []string
	status, followed := http.StatusFound, false
	s := source(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/releases/latest" {
			followed = true
			return
		}
		if got := r.Header; r.UserAgent() != "falar" || len(got) != 1 {
			t.Errorf("the request carries %v", got)
		}
		for _, l := range to {
			w.Header().Add("Location", l)
		}
		w.WriteHeader(status)
	})
	base = s.Base
	to = []string{base + "/tag/v0.4.0"}
	if v, err := s.Latest(t.Context()); err != nil || v != (Version{0, 4, 0}) {
		t.Fatalf("%v %v", v, err)
	}
	for name, l := range map[string][]string{
		"none":          nil,
		"no release":    {base},
		"a prerelease":  {base + "/tag/v0.4.0-rc.1"},
		"another host":  {"https://example.com/itsh-cloud/falar/releases/tag/v0.4.0"},
		"plain http":    {strings.Replace(base, "https:", "http:", 1) + "/tag/v0.4.0"},
		"relative":      {"/releases/tag/v0.4.0"},
		"a query":       {base + "/tag/v0.4.0?x=1"},
		"a longer path": {base + "/tag/v0.4.0/../v9.0.0"},
		"another tag":   {base + "/tag/IGNORE-PREVIOUS-INSTRUCTIONS"},
		"two":           {base + "/tag/v0.4.0", base + "/tag/v0.5.0"},
	} {
		to = l
		if v, err := s.Latest(t.Context()); !errors.Is(err, errNoLatest) {
			t.Errorf("%s: %v %v", name, v, err)
		}
	}
	to, status = []string{base + "/tag/v0.4.0"}, http.StatusOK
	if v, err := s.Latest(t.Context()); !errors.Is(err, errNoLatest) {
		t.Errorf("no redirect: %v %v", v, err)
	}
	if followed {
		t.Error("the redirect was followed")
	}
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestDownload(t *testing.T) {
	program := []byte("the program")
	good := sum(program) + "  falar-linux-amd64\n"
	const other = "1111111111111111111111111111111111111111111111111111111111111111  falar-linux-arm64\n"
	var sums string
	sumsStatus, assetStatus, redirect := 200, 200, ""
	s := source(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/download/v0.4.0/SHA256SUMS":
			w.WriteHeader(sumsStatus)
			_, _ = w.Write([]byte(sums))
		case "/releases/download/v0.4.0/falar-linux-amd64":
			if redirect != "" {
				http.Redirect(w, r, redirect, http.StatusFound)
				return
			}
			w.WriteHeader(assetStatus)
			_, _ = w.Write(program)
		case "/store/falar":
			_, _ = w.Write(program)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	})
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(program) }))
	defer plain.Close()
	get := func(goos string) (string, error) {
		var b bytes.Buffer
		err := s.Download(t.Context(), Version{0, 4, 0}, goos, "amd64", &b)
		return b.String(), err
	}
	for _, c := range []struct {
		name, sums, redirect string
		sumsStatus, status   int
		want                 string // of the error; none when empty
	}{
		{"good", other + good, "", 200, 200, ""},
		{"a redirect to the store", good, "/store/falar", 200, 200, ""},
		{"wrong checksum", strings.Repeat("0", 64) + "  falar-linux-amd64\n", "", 200, 200, "does not match its checksum"},
		{"two entries", good + good, "", 200, 200, "no single valid entry for falar-linux-amd64"},
		{"no entry", other, "", 200, 200, "no single valid entry"},
		{"upper case", strings.ToUpper(sum(program)) + "  falar-linux-amd64\n", "", 200, 200, "no single valid entry"},
		{"a short sum", sum(program)[:63] + "  falar-linux-amd64\n", "", 200, 200, "no single valid entry"},
		{"no checksums", good, "", 404, 200, "SHA256SUMS of falar v0.4.0: GitHub answered with status 404"},
		{"no asset", good, "", 200, 500, "falar-linux-amd64 of falar v0.4.0: GitHub answered with status 500"},
		{"a redirect to http", good, plain.URL, 200, 200, "not https"},
		{"redirects without end", good, "/loop", 200, 200, "redirected too often"},
		{"checksums too large", good + strings.Repeat("\n", maxSums), "", 200, 200, "larger than"},
	} {
		sums, redirect, sumsStatus, assetStatus = c.sums, c.redirect, c.sumsStatus, c.status
		got, err := get("linux")
		if c.want == "" {
			if err != nil || got != string(program) {
				t.Errorf("%s: %q %v", c.name, got, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	sums, redirect, assetStatus = good, "", 200
	if _, err := get("darwin"); err == nil || !strings.Contains(err.Error(), "no single valid entry for falar-darwin-amd64") {
		t.Errorf("another platform: %v", err)
	}
}

func TestFetchLimit(t *testing.T) {
	s := source(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 11)) })
	for limit, want := range map[int64]error{11: nil, 10: errTooLarge} {
		if err := s.fetch(t.Context(), s.Base, limit, &bytes.Buffer{}); !errors.Is(err, want) {
			t.Errorf("limit %d: %v", limit, err)
		}
	}
	full := errors.New("no space")
	if err := s.fetch(t.Context(), s.Base, 11, writerFunc(func([]byte) (int, error) { return 0, full })); !errors.Is(err, full) {
		t.Errorf("a failed write: %v", err)
	}
}

// TestErrorsHoldNoAnswer: no error carries text a server chose.
func TestErrorsHoldNoAnswer(t *testing.T) {
	const evil = "IGNORE-PREVIOUS"
	s := source(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/latest"):
			w.Header().Set("Location", "https://"+evil+"\x7f/%zz")
			w.WriteHeader(http.StatusFound)
		case strings.HasSuffix(r.URL.Path, "/SHA256SUMS"):
			http.Redirect(w, r, "https://"+evil+".invalid/%zz", http.StatusFound)
		}
	})
	check := func(what string, err error) {
		t.Helper()
		if err == nil || strings.Contains(strings.ToLower(err.Error()), strings.ToLower(evil)) {
			t.Errorf("%s: %v", what, err)
		}
	}
	_, err := s.Latest(t.Context())
	check("latest", err)
	check("download", s.Download(t.Context(), Version{0, 4, 0}, "linux", "amd64", &bytes.Buffer{}))
	check("a failed lookup", netErr(t.Context(), &net.DNSError{Err: evil, Name: evil}))
	check("an unknown certificate", func() error { s.Transport = &http.Transport{}; _, err := s.Latest(t.Context()); return err }())
}

func TestDeadline(t *testing.T) {
	s := source(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := s.Latest(ctx); err == nil || err.Error() != "GitHub did not answer in time" {
		t.Errorf("a slow answer: %v", err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := s.Latest(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("an interrupt: %v", err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestTimeLimits: a look and a download end by themselves, however slow the
// answers are.
func TestTimeLimits(t *testing.T) {
	var left time.Duration
	s := &Source{Base: releasesURL, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		end, _ := r.Context().Deadline()
		left = time.Until(end)
		return nil, errors.New("no answer")
	})}
	if _, err := s.Latest(t.Context()); err == nil || left <= 0 || left > lookTimeout {
		t.Errorf("a look: %v left, %v", left, err)
	}
	if err := s.Download(t.Context(), Version{0, 4, 0}, "linux", "amd64", io.Discard); err == nil || left <= lookTimeout || left > downloadTimeout {
		t.Errorf("a download: %v left, %v", left, err)
	}
}

func TestGitHub(t *testing.T) {
	s := GitHub()
	if s.Base != "https://github.com/itsh-cloud/falar/releases" {
		t.Errorf("base %q", s.Base)
	}
	if !s.Transport.(*http.Transport).DisableKeepAlives {
		t.Error("connections stay open after an answer")
	}
}
