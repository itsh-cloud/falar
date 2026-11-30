// Package install tests install.sh, the release's install script.
package install

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// tools are the commands install.sh may run besides the stubbed ones.
var tools = []string{"curl", "mktemp", "mkdir", "chmod", "cp", "mv", "rm", "awk", "basename"}

var allAssets = []string{"falar-linux-amd64", "falar-linux-arm64", "falar-darwin-amd64", "falar-darwin-arm64"}

// env is a release served over https and a PATH of real tools plus stubs
// for uname and the hash tools. The hash stubs log their calls and print
// the true sum of the asset they are given.
type env struct {
	t      *testing.T
	dir    string // FALAR_INSTALL_DIR
	bin    string // the stubs and tools
	log    string // the stubs append each call here
	marker string // a served binary that runs creates this file with a builtin, as PATH has no touch
	vars   []string
	// uname answers uname -s and uname -m; sumTool is "sha256sum",
	// "shasum", "none" or "empty" (a sha256sum that prints nothing).
	uname   [2]string
	sumTool string

	mu    sync.Mutex
	paths []string // the request paths the server saw
}

// newEnv serves names (all four binaries when nil) and sums as
// SHA256SUMS ("" for the true sums).
func newEnv(t *testing.T, names []string, sums string) *env {
	t.Helper()
	base := t.TempDir()
	e := &env{t: t, dir: filepath.Join(base, "home", ".local", "bin"), bin: filepath.Join(base, "bin"),
		log: filepath.Join(base, "calls"), marker: filepath.Join(base, "ran"), uname: [2]string{"Linux", "x86_64"}, sumTool: "sha256sum"}
	if names == nil {
		names = allAssets
	}
	binary := []byte("#!/bin/sh\n: > '" + e.marker + "'\n")
	var trueSums strings.Builder
	for _, n := range names {
		trueSums.WriteString(sum(binary) + "  " + n + "\n")
	}
	if sums == "" {
		sums = trueSums.String()
	}
	if err := os.MkdirAll(e.bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.bin, "sums"), []byte(trueSums.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range tools {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s is not installed", name)
		}
		if err := os.Symlink(p, filepath.Join(e.bin, name)); err != nil {
			t.Fatal(err)
		}
	}

	serve := func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.paths = append(e.paths, r.URL.Path)
		e.mu.Unlock()
		name := r.PathValue("name")
		switch {
		case name == "SHA256SUMS":
			_, _ = w.Write([]byte(sums))
		case slices.Contains(names, name):
			_, _ = w.Write(binary)
		default:
			http.NotFound(w, r)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /download/v0.1.0/{name}", serve)
	mux.HandleFunc("GET /latest/download/{name}", serve)
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	ca := filepath.Join(base, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	e.vars = []string{"HOME=" + filepath.Join(base, "home"), "FALAR_INSTALL_DIR=" + e.dir, "FALAR_DOWNLOAD_URL=" + srv.URL,
		"CURL_CA_BUNDLE=" + ca}
	return e
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (e *env) stub(name, body string) {
	e.t.Helper()
	logCall := `echo "$(basename "$0") $*" >> '` + e.log + "'\n"
	if err := os.WriteFile(filepath.Join(e.bin, name), []byte("#!/bin/sh\n"+logCall+body), 0o755); err != nil {
		e.t.Fatal(err)
	}
}

// run runs script with PATH set to pathFirst (if any) and the stubs and
// tools. It returns the exit code and the output.
func (e *env) run(script, pathFirst string) (int, string) {
	e.t.Helper()
	e.stub("uname", `case "$1" in -s) echo `+e.uname[0]+";; -m) echo "+e.uname[1]+";; esac\n")
	for _, tool := range []string{"sha256sum", "shasum"} {
		_ = os.Remove(filepath.Join(e.bin, tool))
	}
	hash := `f="$1"; [ "$1" = -a ] && f="$3"` + "\n" +
		`awk -v n="$(basename "$f")" -v f="$f" '$2 == n { print $1 "  " f }' '` + filepath.Join(e.bin, "sums") + "'\n"
	switch e.sumTool {
	case "sha256sum", "shasum":
		e.stub(e.sumTool, hash)
	case "empty":
		e.stub("sha256sum", "")
	}
	path := e.bin
	if pathFirst != "" {
		path = pathFirst + ":" + path
	}
	cmd := exec.Command("/bin/sh", script)
	cmd.Env = append([]string{"PATH=" + path}, e.vars...)
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), string(out)
	}
	if err != nil {
		e.t.Fatal(err)
	}
	return 0, string(out)
}

func (e *env) requests() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.paths)
}

func (e *env) calls() []string {
	b, _ := os.ReadFile(e.log)
	return strings.Fields(strings.ReplaceAll(string(b), " ", "_"))
}

// nothingInstalled fails the test when the install directory holds
// anything or a downloaded binary ran.
func (e *env) nothingInstalled() {
	e.t.Helper()
	entries, err := os.ReadDir(e.dir)
	if len(entries) > 0 || err != nil && !os.IsNotExist(err) {
		e.t.Errorf("install directory: %v %v", entries, err)
	}
	if _, err := os.Stat(e.marker); err == nil {
		e.t.Error("the downloaded binary ran")
	}
}

func TestInstallOK(t *testing.T) {
	e := newEnv(t, nil, "")
	code, out := e.run("install.sh", "")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	fi, err := os.Stat(filepath.Join(e.dir, "falar"))
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("installed binary: %v %v", fi, err)
	}
	if entries, _ := os.ReadDir(e.dir); len(entries) != 1 {
		t.Errorf("install directory holds %v", entries)
	}
	if !strings.Contains(out, "falar login") || !strings.Contains(out, "falar setup") || !strings.Contains(out, "PATH") {
		t.Errorf("output:\n%s", out)
	}
	if got := e.requests(); !slices.Equal(got, []string{"/latest/download/SHA256SUMS", "/latest/download/falar-linux-amd64"}) {
		t.Errorf("requests %q", got)
	}
	if _, err := os.Stat(e.marker); err == nil {
		t.Error("the installed binary ran")
	}

	// A pinned version comes from its release, replaces the binary, and a
	// directory on PATH gets no hint.
	e.vars = append(e.vars, "FALAR_VERSION=v0.1.0")
	code, out = e.run("install.sh", e.dir)
	if code != 0 || strings.Contains(out, "PATH") {
		t.Fatalf("pinned version: exit %d:\n%s", code, out)
	}
	if got := e.requests()[2:]; !slices.Equal(got, []string{"/download/v0.1.0/SHA256SUMS", "/download/v0.1.0/falar-linux-amd64"}) {
		t.Errorf("requests %q", got)
	}
	if entries, _ := os.ReadDir(e.dir); len(entries) != 1 {
		t.Errorf("install directory holds %v", entries)
	}
}

func TestInstallChecksumMismatch(t *testing.T) {
	e := newEnv(t, nil, strings.Repeat("0", 64)+"  falar-linux-amd64\n")
	code, out := e.run("install.sh", "")
	if code == 0 || !strings.Contains(out, "checksum mismatch") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	e.nothingInstalled()
}

func TestInstallChecksumTools(t *testing.T) {
	t.Run("shasum only", func(t *testing.T) {
		e := newEnv(t, nil, "")
		e.sumTool = "shasum"
		if code, out := e.run("install.sh", ""); code != 0 {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		if !slices.ContainsFunc(e.calls(), func(c string) bool { return strings.HasPrefix(c, "shasum_-a_256_") }) {
			t.Errorf("calls %q", e.calls())
		}
	})
	binary := func(e *env) string {
		b, _ := os.ReadFile(filepath.Join(e.bin, "sums"))
		return strings.Fields(string(b))[0]
	}
	for _, c := range []struct {
		name, tool string
		sums       func(hash string) string
	}{
		{"no tool", "none", nil},
		{"tool prints nothing", "empty", nil},
		{"no line", "sha256sum", func(h string) string { return h + "  falar-linux-arm64\n" }},
		{"two lines", "sha256sum", func(h string) string { return h + "  falar-linux-amd64\n" + h + "  falar-linux-amd64\n" }},
		{"upper-case hash", "sha256sum", func(h string) string { return strings.ToUpper(h) + "  falar-linux-amd64\n" }},
		{"short hash", "sha256sum", func(h string) string { return h[:63] + "  falar-linux-amd64\n" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, nil, "")
			if c.sums != nil {
				e = newEnv(t, nil, c.sums(binary(e)))
			}
			e.sumTool = c.tool
			if code, out := e.run("install.sh", ""); code == 0 {
				t.Fatalf("exit 0:\n%s", out)
			}
			e.nothingInstalled()
		})
	}
}

func TestInstallTruncated(t *testing.T) {
	full, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(full), "\n")
	if len(lines) < 2 || lines[len(lines)-2] != "main \"$@\"\n" || lines[len(lines)-1] != "" {
		t.Fatal(`install.sh does not end with the line main "$@"`)
	}
	e := newEnv(t, nil, "")
	cut := filepath.Join(t.TempDir(), "cut.sh")
	for n := 1; n < len(lines)-1; n++ {
		if err := os.WriteFile(cut, []byte(strings.Join(lines[:n], "")), 0o644); err != nil {
			t.Fatal(err)
		}
		e.run(cut, "")
		if len(e.requests()) != 0 || len(e.calls()) != 0 {
			t.Fatalf("cut after line %d: requests %q, calls %q", n, e.requests(), e.calls())
		}
		e.nothingInstalled()
	}
}

func TestInstallUnsupported(t *testing.T) {
	for _, u := range [][2]string{{"FreeBSD", "amd64"}, {"Linux", "i686"}, {"Darwin", "i386"}} {
		e := newEnv(t, nil, "")
		e.uname = u
		code, out := e.run("install.sh", "")
		if code == 0 || !strings.Contains(out, "unsupported platform") || len(e.requests()) != 0 {
			t.Fatalf("%v: exit %d, requests %q:\n%s", u, code, e.requests(), out)
		}
		e.nothingInstalled()
	}
}

func TestInstallNoMacBuild(t *testing.T) {
	for _, arch := range []string{"arm64", "x86_64"} {
		e := newEnv(t, []string{"falar-linux-amd64", "falar-linux-arm64"}, "")
		e.uname = [2]string{"Darwin", arch}
		code, out := e.run("install.sh", "")
		if code == 0 || !strings.Contains(out, "no macOS build in this release yet") {
			t.Fatalf("%s: exit %d:\n%s", arch, code, out)
		}
		e.nothingInstalled()
	}
}

func TestInstallNoSudo(t *testing.T) {
	script, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(script), "sudo") {
		t.Error("install.sh mentions sudo")
	}
	for u, asset := range map[[2]string]string{
		{"Linux", "aarch64"}: "falar-linux-arm64", {"Linux", "arm64"}: "falar-linux-arm64", {"Linux", "amd64"}: "falar-linux-amd64",
		{"Darwin", "arm64"}: "falar-darwin-arm64", {"Darwin", "x86_64"}: "falar-darwin-amd64",
	} {
		e := newEnv(t, nil, "")
		e.uname = u
		if code, out := e.run("install.sh", ""); code != 0 {
			t.Fatalf("%v: exit %d:\n%s", u, code, out)
		}
		if got := e.requests(); len(got) != 2 || got[1] != "/latest/download/"+asset {
			t.Errorf("%v: requests %q, want %s", u, got, asset)
		}
		if _, err := os.Stat(e.marker); err == nil {
			t.Errorf("%v: the installed binary ran", u)
		}
	}
}
