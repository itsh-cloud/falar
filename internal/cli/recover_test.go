package cli

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

var newRecoveryLine = regexp.MustCompile(`(?m)^New recovery string: (\S.*)$`)

// recoverable is an account of alpha (first) and beta with one enrollment
// key, whose recovery string the harness terminal answers with.
func recoverable(t *testing.T) (*cliRelay, *harness, *devicekey.Signer) {
	t.Helper()
	r, first := seeded(t)
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	r.appendBy(first, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: newSigner(t).PublicKey(), Enc: enc.Public(), Name: "beta", Kind: chain.KindDevice}})
	r.appendBy(first, chain.Body{Type: chain.TypeEnroll, Enroll: &chain.Enrollment{Key: newSigner(t).PublicKey(),
		ExpiresAt: time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second), MaxDevices: 1}})
	h := newHarness(t, r)
	h.term.secret = r.recovery.RecoveryString()
	return r, h, first
}

func bodies(t *testing.T, payloads [][]byte) []chain.Body {
	t.Helper()
	var out []chain.Body
	for _, p := range payloads {
		b, err := chain.Link{Payload: p}.Body()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

func appendedSince(r *cliRelay, n int) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.appended[n:]...)
}

func appendedCount(r *cliRelay) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.appended)
}

// recoveryKey is the active recovery entry of the relay's chain.
func recoveryKey(r *cliRelay) devicekey.ID {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.state.Devices() {
		if e.Kind == chain.KindRecovery {
			return e.ID
		}
	}
	return devicekey.ID{}
}

func seedOf(t *testing.T, line string) devicekey.Seed {
	t.Helper()
	s, err := devicekey.ParseRecoveryString(line)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRecoverRevokesThenAdds(t *testing.T) {
	r, h, first := recoverable(t)
	r.mu.Lock()
	var beta devicekey.ID
	for _, e := range r.state.Devices() {
		if e.Name == "beta" {
			beta = e.ID
		}
	}
	enrollment := r.state.Enrollments()[0].ID
	oldRecovery := devicekey.NewSigner(r.recovery).ID()
	r.mu.Unlock()
	n := appendedCount(r)
	var recordedBeforePost bool
	r.onAppend = func(l chain.Link) {
		if b, err := l.Body(); err == nil && b.Type == chain.TypeAdd && b.Device.Kind == chain.KindRecovery {
			own, err := h.store().IsOwnLink(l.Hash())
			recordedBeforePost = err == nil && own
		}
	}
	h.term.onRead = func() error {
		if strings.Contains(h.term.output(), "New recovery string") {
			if own, err := h.store().OwnLinks(); err != nil || len(own) != 0 {
				t.Error("an own link was recorded before the new string was confirmed")
			}
		}
		return nil
	}
	h.term.answer("y")
	code, out := h.run(nil, "login", "--recover", "--name", "gamma")
	if code != 0 || !h.pinned() {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	self := deviceID(t, h)
	got := bodies(t, appendedSince(r, n))
	if len(got) != 5 {
		t.Fatalf("%d links appended", len(got))
	}
	for i, want := range []devicekey.ID{enrollment, first.ID(), beta} {
		if got[i].Type != chain.TypeRevoke || *got[i].Target != want || got[i].Signer != oldRecovery {
			t.Fatalf("link %d: %+v", i, got[i])
		}
	}
	if b := got[3]; b.Type != chain.TypeAdd || b.Signer != oldRecovery || devicekey.IDFromSignKey(b.Device.Sign) != self {
		t.Fatalf("self-add %+v", b)
	}
	if b := got[4]; b.Type != chain.TypeAdd || b.Device.Kind != chain.KindRecovery || b.Signer != self {
		t.Fatalf("replacement %+v", b)
	}
	if !recordedBeforePost {
		t.Fatal("the replacement was posted before it was recorded")
	}
	m := newRecoveryLine.FindStringSubmatch(h.term.output())
	if m == nil || strings.Contains(out, m[1]) {
		t.Fatalf("the new string is not on the terminal only:\n%s", out)
	}
	if recoveryKey(r) != devicekey.NewSigner(seedOf(t, m[1])).ID() {
		t.Fatal("the shown string is not the recovery key")
	}
	if _, ok, _ := h.store().GetMeta(metaRecoverReplace); ok {
		t.Fatal("the replacement is still unsettled")
	}
}

func TestRecoverPrebuildRefusesBeforePosting(t *testing.T) {
	t.Run("name", func(t *testing.T) {
		r, h, _ := recoverable(t)
		dev, err := (&CLI{Dirs: h.dirs, Hostname: func() (string, error) { return "host", nil }}).loadDevice("gamma")
		if err != nil {
			t.Fatal(err)
		}
		dev.name = `ga"mma`
		r.mu.Lock()
		st := r.state.Clone()
		r.mu.Unlock()
		rec := &recovery{l: &loginRun{dev: dev}, st: st}
		if _, err := rec.build(devicekey.NewSigner(r.recovery)); !errors.Is(err, chain.ErrName) || !strings.Contains(err.Error(), "nothing was sent") {
			t.Fatalf("build: %v", err)
		}
	})
	t.Run("encryption key", func(t *testing.T) {
		r, h, first := recoverable(t)
		dev, err := (&CLI{Dirs: h.dirs, Hostname: func() (string, error) { return "host", nil }}).loadDevice("gamma")
		if err != nil {
			t.Fatal(err)
		}
		// Another device holds this device's encryption key, so the
		// self-add after the revokes cannot build.
		r.appendBy(first, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: newSigner(t).PublicKey(), Enc: dev.enc.Public(), Name: "delta", Kind: chain.KindDevice}})
		n := appendedCount(r)
		h.term.answer("y")
		code, out := h.run(nil, "login", "--recover", "--name", "gamma")
		if code != 1 || !strings.Contains(out, "nothing was sent") {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		if appendedCount(r) != n {
			t.Fatal("a link was posted")
		}
	})
}

func TestRecoverKeepDevices(t *testing.T) {
	r, h, first := recoverable(t)
	n := appendedCount(r)
	h.term.answer("y")
	code, out := h.run(nil, "login", "--recover", "--keep-devices", "--name", "gamma")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	term := h.term.output()
	if !strings.Contains(term, "\nID        NAME") || !strings.Contains(term, "ADDED\n"+shortID(first.ID().String())+"  ") ||
		!strings.Contains(term, "revoked since may be in it") {
		t.Fatalf("the kept devices are not listed with a warning:\n%s", term)
	}
	for _, b := range bodies(t, appendedSince(r, n)) {
		if b.Type == chain.TypeRevoke {
			t.Fatal("a device was revoked")
		}
	}
	if _, ok := chainHas(r, first.ID()); !ok {
		t.Fatal("alpha is not kept")
	}
	// The accepted replacement is this device's own link, which it
	// announces to every other active device.
	s := h.store()
	v, ok, err := s.GetMeta(store.MetaAnnounceSeq)
	r.mu.Lock()
	head := r.state.Seq()
	r.mu.Unlock()
	if err != nil || !ok || v != strconv.FormatUint(head, 10) {
		t.Fatalf("position to announce %q %v, want %d", v, err, head)
	}
}

func TestRecoverWrongString(t *testing.T) {
	r, h, _ := recoverable(t)
	other, _ := devicekey.NewSeed()
	h.term.secret = other.RecoveryString()
	n := appendedCount(r)
	h.term.answer("y")
	code, out := h.run(nil, "login", "--recover")
	if code != 1 || !strings.Contains(out, "this recovery string is not the account's current recovery key") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if appendedCount(r) != n || h.pinned() {
		t.Fatal("something was appended")
	}
}

func TestRecoverNeedsTerminal(t *testing.T) {
	t.Run("no terminal", func(t *testing.T) {
		r, h, _ := recoverable(t)
		h.noTerm = true
		code, out := h.run(strings.NewReader(r.recovery.RecoveryString()+"\n"), "login", "--recover")
		if code != 1 || !strings.Contains(out, "run it in a terminal") || r.loginCount() != 0 {
			t.Fatalf("exit %d:\n%s", code, out)
		}
	})
	t.Run("not echoed", func(t *testing.T) {
		r, h, _ := recoverable(t)
		h.term.answer("y")
		if code, out := h.run(nil, "login", "--recover"); code != 0 {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		secret := r.recovery.RecoveryString()
		if h.term.secrets != 1 || strings.Contains(h.term.output(), secret) {
			t.Fatalf("the recovery string was read %d times with echo off, or shown", h.term.secrets)
		}
	})
}

func TestRecoverResumesPendingLink(t *testing.T) {
	r, h, _ := recoverable(t)
	n := appendedCount(r)
	r.mu.Lock()
	r.faults = []appendFault{0, appendFails}
	r.mu.Unlock()
	h.term.answer("y")
	if code, out := h.run(nil, "login", "--recover"); code != 1 || !strings.Contains(out, "run falar login --recover again") {
		t.Fatalf("interrupted recovery: %d\n%s", code, out)
	}
	stored := appendedSince(r, n)
	if len(stored) != 2 {
		t.Fatalf("%d links posted", len(stored))
	}
	if _, ok, _ := h.store().GetMeta(metaRecoverPending); !ok {
		t.Fatal("no pending recovery link")
	}
	// Link times are whole seconds: only a second later would a link built
	// again differ from the stored one.
	time.Sleep(1100 * time.Millisecond)
	h.term.answer("y")
	code, out := h.run(nil, "login", "--recover")
	if code != 0 || !h.pinned() {
		t.Fatalf("resumed recovery: %d\n%s", code, out)
	}
	resent := appendedSince(r, n+2)
	if len(resent) == 0 || !bytes.Equal(resent[0], stored[1]) {
		t.Fatal("the stored link was not resent first")
	}
	t.Run("relay moved the position", func(t *testing.T) {
		r, h, _ := recoverable(t)
		r.mu.Lock()
		r.faults = []appendFault{0, appendFails}
		r.mu.Unlock()
		h.term.answer("y")
		if code, _ := h.run(nil, "login", "--recover"); code != 1 {
			t.Fatal("the interrupted recovery succeeded")
		}
		// The relay serves the chain without the first revoke.
		r.mu.Lock()
		r.links = r.links[:len(r.links)-1]
		st, err := chain.Verify(r.links, chain.Pin{Genesis: r.links[0].Hash()}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		r.state = st
		r.mu.Unlock()
		n := appendedCount(r)
		h.term.answer("y")
		code, out := h.run(nil, "login", "--recover")
		if code != 1 || !strings.Contains(out, "no longer holds the position") || appendedCount(r) != n {
			t.Fatalf("exit %d:\n%s", code, out)
		}
	})
}

func TestRecoverReplacementAnswerLost(t *testing.T) {
	// The fifth append is the replacement: three revokes and the self-add
	// come first.
	interrupted := func(t *testing.T, fault appendFault) (*cliRelay, *harness, string, string) {
		t.Helper()
		r, h, _ := recoverable(t)
		r.mu.Lock()
		r.faults = []appendFault{0, 0, 0, 0, fault}
		r.mu.Unlock()
		h.term.answer("y")
		code, out := h.run(nil, "login", "--recover", "--name", "gamma")
		if code != 0 || !h.pinned() {
			t.Fatalf("recovery: %d\n%s", code, out)
		}
		m := newRecoveryLine.FindStringSubmatch(h.term.output())
		if m == nil {
			t.Fatal("no new string shown")
		}
		h.daemon = &fakeDaemon{st: daemon.Status{State: daemon.StateRunning}}
		return r, h, m[1], out
	}
	t.Run("accepted", func(t *testing.T) {
		r, h, shown, out := interrupted(t, appendLosesAnswer)
		if !strings.Contains(out, "has not confirmed the new recovery string") {
			t.Fatalf("output:\n%s", out)
		}
		code, out := h.run(nil, "login")
		if code != 1 || !strings.Contains(out, "installed") || !strings.Contains(out, "already set up") {
			t.Fatalf("second login: %d\n%s", code, out)
		}
		if _, ok, _ := h.store().GetMeta(metaRecoverReplace); ok {
			t.Fatal("the replacement is still unsettled")
		}
		if recoveryKey(r) != devicekey.NewSigner(seedOf(t, shown)).ID() {
			t.Fatal("the string shown earlier is not the recovery key")
		}
	})
	t.Run("seq taken", func(t *testing.T) {
		r, h, shown, _ := interrupted(t, appendFails)
		enc, _ := devicekey.GenerateEncKey()
		r.appendBy(devicekey.NewSigner(r.recovery), chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
			Sign: newSigner(t).PublicKey(), Enc: enc.Public(), Name: "delta", Kind: chain.KindDevice}})
		code, out := h.run(nil, "login")
		if code != 1 || !strings.Contains(out, "was not installed") {
			t.Fatalf("second login: %d\n%s", code, out)
		}
		m := newRecoveryLine.FindStringSubmatch(h.term.output())
		if m == nil || m[1] == shown {
			t.Fatal("no new string shown again")
		}
		if recoveryKey(r) != devicekey.NewSigner(seedOf(t, m[1])).ID() {
			t.Fatal("the new string is not the recovery key")
		}
	})
	t.Run("refused", func(t *testing.T) {
		_, h, _, out := interrupted(t, appendRefused)
		if !strings.Contains(out, "is not installed") || !strings.Contains(out, "earlier recovery string is still the account's recovery key") ||
			!strings.Contains(out, "this device cannot sign further links") ||
			!strings.Contains(out, "run falar login --rejoin --recover with the earlier recovery string") {
			t.Fatalf("output:\n%s", out)
		}
		code, out := h.run(nil, "status")
		if code != 0 || !strings.Contains(out, "earlier recovery string is still the account's recovery key") {
			t.Fatalf("status: %d\n%s", code, out)
		}
	})
}

func TestRecoverHoldsDaemonLock(t *testing.T) {
	check := func(t *testing.T, r *cliRelay, h *harness) {
		h.term.onRead = func() error {
			// Every read after the recovery string's: the string itself
			// is read before the daemon is stopped.
			h.term.mu.Lock()
			after := h.term.secrets > 0 && h.term.lines > 0
			h.term.mu.Unlock()
			if after && lockFree(t, h) {
				t.Error("the daemon lock is free during the recovery")
			}
			return nil
		}
		r.onAppend = func(chain.Link) {
			if lockFree(t, h) {
				t.Error("the daemon lock is free at an append")
			}
		}
	}
	t.Run("recovery", func(t *testing.T) {
		r, h, _ := recoverable(t)
		check(t, r, h)
		h.term.answer("y")
		if code, out := h.run(nil, "login", "--recover"); code != 0 {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		if h.shutdowns == 0 || !lockFree(t, h) {
			t.Fatal("the daemon was not shut down, or its lock is still held")
		}
	})
	t.Run("re-issue", func(t *testing.T) {
		r, h, _ := recoverable(t)
		r.mu.Lock()
		r.faults = []appendFault{0, 0, 0, 0, appendFails}
		r.mu.Unlock()
		h.term.answer("y")
		if code, out := h.run(nil, "login", "--recover"); code != 0 {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		enc, _ := devicekey.GenerateEncKey()
		r.appendBy(devicekey.NewSigner(r.recovery), chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
			Sign: newSigner(t).PublicKey(), Enc: enc.Public(), Name: "delta", Kind: chain.KindDevice}})
		shutdowns := h.shutdowns
		check(t, r, h)
		if code, out := h.run(nil, "login"); !strings.Contains(out, "was not installed") {
			t.Fatalf("re-issue: %d\n%s", code, out)
		}
		if h.shutdowns == shutdowns || !lockFree(t, h) {
			t.Fatal("the re-issue did not shut the daemon down, or its lock is still held")
		}
	})
}

// TestReplacementAcceptedByDaemon checks the replacement the daemon's sync
// accepted after a lost answer: status does not warn, and the next login
// reports it installed.
func TestReplacementAcceptedByDaemon(t *testing.T) {
	r, h, _ := recoverable(t)
	r.mu.Lock()
	r.faults = []appendFault{0, 0, 0, 0, appendLosesAnswer}
	r.mu.Unlock()
	h.term.answer("y")
	if code, out := h.run(nil, "login", "--recover", "--name", "gamma"); code != 0 {
		t.Fatalf("recovery: %d\n%s", code, out)
	}
	// What the daemon's sync does once the relay's chain holds the link.
	_, l, ok, err := h.store().PendingOwnLink()
	if err != nil || !ok {
		t.Fatalf("no pending replacement: %v", err)
	}
	if err := h.store().AcceptOwnLink(l.Hash()); err != nil {
		t.Fatal(err)
	}
	h.daemon = &fakeDaemon{st: daemon.Status{State: daemon.StateRunning}}
	if code, out := h.run(nil, "status"); code != 0 || strings.Contains(out, "not installed") {
		t.Fatalf("status: %d\n%s", code, out)
	}
	code, out := h.run(nil, "login")
	if code != 1 || !strings.Contains(out, "The new recovery string is installed.") {
		t.Fatalf("login: %d\n%s", code, out)
	}
	if _, ok, _ := h.store().GetMeta(metaRecoverReplace); ok {
		t.Fatal("the replacement record is kept")
	}
}

// front puts a relay in front of r for the harness device: answer serves a
// request itself and reports true, or leaves it to r.
func front(t *testing.T, h *harness, r *cliRelay, answer func(w http.ResponseWriter, req *http.Request) bool) {
	t.Helper()
	target, err := url.Parse(r.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !answer(w, req) {
			proxy.ServeHTTP(w, req)
		}
	}))
	t.Cleanup(srv.Close)
	h.env["FALAR_RELAY"] = srv.URL
}

// replacementInterrupted runs a recovery whose replacement the relay does
// not store, and returns the string it showed.
func replacementInterrupted(t *testing.T, r *cliRelay, h *harness) string {
	t.Helper()
	r.mu.Lock()
	r.faults = []appendFault{0, 0, 0, 0, appendFails}
	r.mu.Unlock()
	h.term.answer("y")
	if code, out := h.run(nil, "login", "--recover", "--name", "gamma"); code != 0 {
		t.Fatalf("recovery: %d\n%s", code, out)
	}
	m := newRecoveryLine.FindStringSubmatch(h.term.output())
	if m == nil {
		t.Fatal("no new string shown")
	}
	h.daemon = &fakeDaemon{st: daemon.Status{State: daemon.StateRunning}}
	return m[1]
}

// shownStrings counts the new recovery strings the last run showed.
func shownStrings(h *harness) int {
	return len(newRecoveryLine.FindAllString(h.term.output(), -1))
}

// TestReplacementFakeSuperseded checks that a conflict answer and a served
// page with another link at the replacement's seq do not supersede it: only
// the chain verified from the pin does.
func TestReplacementFakeSuperseded(t *testing.T) {
	r, h, _ := recoverable(t)
	var conflict, fake atomic.Bool
	var fakeFrom atomic.Int64
	front(t, h, r, func(w http.ResponseWriter, req *http.Request) bool {
		switch {
		case req.URL.Path != api.PathChain:
		case req.Method == http.MethodPost && conflict.CompareAndSwap(true, false):
			writeErr(w, api.CodeChainConflict)
			return true
		case req.Method == http.MethodGet && req.URL.Query().Get(api.QueryFrom) == strconv.FormatInt(fakeFrom.Load(), 10) && fake.Load():
			r.mu.Lock()
			p := api.ChainPage{Links: []chain.Link{r.links[0]}, Seq: r.state.Seq() + 1, Head: r.state.Head()}
			r.mu.Unlock()
			writeJSON(w, p)
			return true
		}
		return false
	})
	shown := replacementInterrupted(t, r, h)
	r.mu.Lock()
	fakeFrom.Store(int64(len(r.links)))
	r.mu.Unlock()
	conflict.Store(true)
	fake.Store(true)
	if _, out := h.run(nil, "login"); !strings.Contains(out, replacementUnconfirmed) || shownStrings(h) != 0 {
		t.Fatalf("second login:\n%s", out)
	}
	fake.Store(false)
	if code, out := h.run(nil, "login"); code != 1 || !strings.Contains(out, "The new recovery string is installed.") || shownStrings(h) != 0 {
		t.Fatalf("third login: %d\n%s", code, out)
	}
	if recoveryKey(r) != devicekey.NewSigner(seedOf(t, shown)).ID() {
		t.Fatal("the shown string is not the recovery key")
	}
}

// TestReissueBlockedByOwnLink checks that a re-issue the store would refuse
// shows no string and names the cause.
func TestReissueBlockedByOwnLink(t *testing.T) {
	r, h, _ := recoverable(t)
	replacementInterrupted(t, r, h)
	enc, _ := devicekey.GenerateEncKey()
	r.appendBy(devicekey.NewSigner(r.recovery), chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: enc.Public(), Name: "delta", Kind: chain.KindDevice}})
	// What the daemon leaves: the replacement superseded, then a rotate of
	// its own recorded and not yet answered.
	s := h.store()
	before, _, _ := s.GetMeta(metaRecoverReplace)
	own, err := s.OwnLinks()
	if err != nil || len(own) != 1 {
		t.Fatalf("own links: %v %d", err, len(own))
	}
	if err := s.SetOwnLinkStatus(own[0].Link.Hash(), store.OwnSuperseded); err != nil {
		t.Fatal(err)
	}
	next, _ := devicekey.GenerateEncKey()
	nh := next.Public().Hash()
	r.mu.Lock()
	rot, err := chain.Append(r.state, deviceSigner(t, h), chain.Body{Type: chain.TypeRotate, EncHash: &nh}, time.Now())
	r.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := rot.Body()
	if err := s.RecordOwnLink(b.Seq, rot); err != nil {
		t.Fatal(err)
	}
	starts := h.starts
	code, out := h.run(nil, "login")
	if h.starts == starts || !lockFree(t, h) {
		t.Fatal("the daemon was not started again to settle its own link")
	}
	if code != 1 || !strings.Contains(out, "A new one cannot be issued yet, since a change this device signed is not settled") ||
		!strings.Contains(out, "the earlier recovery string still holds") {
		t.Fatalf("login: %d\n%s", code, out)
	}
	if n := shownStrings(h); n != 0 {
		t.Fatalf("%d strings shown", n)
	}
	if v, _, _ := h.store().GetMeta(metaRecoverReplace); v != before {
		t.Fatal("the replacement record changed")
	}
}

// TestReissueRecordAtomic checks that a re-issue whose record fails after
// its string was shown leaves neither its record nor its link, and says the
// string is not installed.
func TestReissueRecordAtomic(t *testing.T) {
	r, h, _ := recoverable(t)
	replacementInterrupted(t, r, h)
	enc, _ := devicekey.GenerateEncKey()
	r.appendBy(devicekey.NewSigner(r.recovery), chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: enc.Public(), Name: "delta", Kind: chain.KindDevice}})
	before, _, _ := h.store().GetMeta(metaRecoverReplace)
	// A pending own link recorded while the new string is on the screen
	// makes the record fail.
	var injected *chain.Link
	h.term.onRead = func() error {
		if shownStrings(h) != 1 || injected != nil {
			return nil
		}
		next, _ := devicekey.GenerateEncKey()
		nh := next.Public().Hash()
		r.mu.Lock()
		rot, err := chain.Append(r.state, deviceSigner(t, h), chain.Body{Type: chain.TypeRotate, EncHash: &nh}, time.Now())
		r.mu.Unlock()
		if err == nil {
			err = h.store().RecordOwnLink(1000, rot)
		}
		if err != nil {
			t.Error(err)
		}
		injected = &rot
		return nil
	}
	code, out := h.run(nil, "login")
	if code != 1 || !strings.Contains(out, "the new recovery string just shown is not installed, and the earlier recovery string still holds") {
		t.Fatalf("login: %d\n%s", code, out)
	}
	if v, _, _ := h.store().GetMeta(metaRecoverReplace); v != before {
		t.Fatal("the replacement record changed")
	}
	own, err := h.store().OwnLinks()
	if err != nil || len(own) != 2 {
		t.Fatalf("own links %d %v", len(own), err)
	}
	for _, o := range own {
		if oh := o.Link.Hash(); hex.EncodeToString(oh[:]) != before && oh != injected.Hash() {
			t.Fatal("the new replacement was recorded")
		}
	}
}

// TestRecoverSelfAddAtMachineLimit checks that a self-add the relay refuses
// at the machine limit stays stored and the text names the way out.
func TestRecoverSelfAddAtMachineLimit(t *testing.T) {
	r, h, _ := recoverable(t)
	r.mu.Lock()
	r.faults = []appendFault{appendLimit}
	r.mu.Unlock()
	h.term.answer("y")
	code, out := h.run(nil, "login", "--recover", "--keep-devices", "--name", "gamma")
	if code != 1 || !strings.Contains(out, "The account is at its machine limit: revoke a device of the account from another device") ||
		strings.Contains(out, "again later") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if _, ok, _ := h.store().GetMeta(metaRecoverPending); !ok {
		t.Fatal("the refused self-add is not kept")
	}
}

// selfAddedBy adds the harness device's stored keys to the relay's chain,
// signed by by, and returns its ID.
func selfAddedBy(t *testing.T, r *cliRelay, h *harness, by *devicekey.Signer) devicekey.ID {
	t.Helper()
	dev, err := (&CLI{Dirs: h.dirs, Hostname: func() (string, error) { return "host", nil }}).loadDevice("gamma")
	if err != nil {
		t.Fatal(err)
	}
	r.appendBy(by, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: dev.signer.PublicKey(), Enc: dev.enc.Public(), Name: "gamma", Kind: chain.KindDevice}})
	return dev.signer.ID()
}

func revokedSince(t *testing.T, r *cliRelay, n int) []devicekey.ID {
	t.Helper()
	var out []devicekey.ID
	for _, b := range bodies(t, appendedSince(r, n)) {
		if b.Type == chain.TypeRevoke {
			out = append(out, *b.Target)
		}
	}
	return out
}

// TestRecoverActiveFromOtherAdd checks that a device whose ID another
// device added before the recovery recovers under a new ID, with the full
// plan and its earlier ID revoked.
func TestRecoverActiveFromOtherAdd(t *testing.T) {
	r, h, first := recoverable(t)
	r.mu.Lock()
	var beta devicekey.ID
	for _, e := range r.state.Devices() {
		if e.Name == "beta" {
			beta = e.ID
		}
	}
	enrollment := r.state.Enrollments()[0].ID
	r.mu.Unlock()
	prev := selfAddedBy(t, r, h, first)
	n := appendedCount(r)
	h.term.answer("y")
	code, out := h.run(nil, "login", "--recover", "--name", "gamma")
	if code != 0 || !h.pinned() {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	got := revokedSince(t, r, n)
	for _, id := range []devicekey.ID{enrollment, first.ID(), beta, prev} {
		if !slices.Contains(got, id) {
			t.Fatalf("%s not revoked; revoked %v", id, got)
		}
		if _, ok := chainHas(r, id); ok {
			t.Fatalf("%s still active", id)
		}
	}
	self := deviceID(t, h)
	if _, ok := chainHas(r, self); self == prev || !ok {
		t.Fatal("this device is not in the chain under a new ID")
	}
	if !strings.Contains(h.term.output(), "earlier ID "+shortID(prev.String())+" is revoked") {
		t.Fatalf("the earlier ID is not listed:\n%s", h.term.output())
	}
}

func TestRecoverActiveKeepDevices(t *testing.T) {
	r, h, first := recoverable(t)
	prev := selfAddedBy(t, r, h, first)
	n := appendedCount(r)
	h.term.answer("y")
	code, out := h.run(nil, "login", "--recover", "--keep-devices", "--name", "gamma")
	if code != 0 || !h.pinned() {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if got := revokedSince(t, r, n); len(got) != 1 || got[0] != prev {
		t.Fatalf("revoked %v, want only %s", got, prev)
	}
	if _, ok := chainHas(r, first.ID()); !ok {
		t.Fatal("alpha is not kept")
	}
}

// TestRecoverEncKeyNotHeld checks that a self-add naming an encryption key
// the key store does not hold is never pinned.
func TestRecoverEncKeyNotHeld(t *testing.T) {
	r, h, _ := recoverable(t)
	h.term.onRead = func() error {
		if strings.Contains(h.term.output(), "New recovery string") {
			return errors.New("closed")
		}
		return nil
	}
	h.term.answer("y")
	if code, out := h.run(nil, "login", "--recover", "--name", "gamma"); code != 1 || h.pinned() {
		t.Fatalf("interrupted recovery: %d\n%s", code, out)
	}
	h.term.onRead = nil
	ks := keystore.FileStore{Path: h.dirs.KeysFile()}
	keys, err := ks.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.NewJoinKey(); err != nil {
		t.Fatal(err)
	}
	if err := ks.Save(keys); err != nil {
		t.Fatal(err)
	}
	n := appendedCount(r)
	code, out := h.run(nil, "login", "--recover", "--name", "gamma")
	if code != 1 || !strings.Contains(out, "names another encryption key") || h.pinned() {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if appendedCount(r) != n || shownStrings(h) != 0 {
		t.Fatal("the recovery went on")
	}
}

// TestReissueRefusedBelowAgent: a login that would show a new recovery
// string without asking for the old one stops at the daemon's refusal, and
// only at that, since a login also has to work without a daemon.
func TestReissueRefusedBelowAgent(t *testing.T) {
	r, h, _ := recoverable(t)
	replacementInterrupted(t, r, h)
	enc, _ := devicekey.GenerateEncKey()
	r.appendBy(devicekey.NewSigner(r.recovery), chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: newSigner(t).PublicKey(), Enc: enc.Public(), Name: "delta", Kind: chain.KindDevice}})
	before, _, _ := h.store().GetMeta(metaRecoverReplace)
	key, shutdowns := recoveryKey(r), h.shutdowns
	h.admin.terminalErr = &daemonclient.Error{Status: http.StatusForbidden, Text: daemon.TextRefused}
	code, out := h.run(nil, "login")
	if code != 1 || !strings.Contains(out, daemon.TextRefused) || shownStrings(h) != 0 {
		t.Fatalf("login below an agent: %d, %d strings shown\n%s", code, shownStrings(h), out)
	}
	if v, _, _ := h.store().GetMeta(metaRecoverReplace); v != before || recoveryKey(r) != key || h.shutdowns != shutdowns {
		t.Fatal("a refused login changed something")
	}
	h.admin.terminalErr = errors.New("the falar daemon is not reachable")
	if code, out := h.run(nil, "login"); shownStrings(h) != 1 || recoveryKey(r) == key {
		t.Fatalf("login without a daemon: %d, %d strings shown\n%s", code, shownStrings(h), out)
	}
}
