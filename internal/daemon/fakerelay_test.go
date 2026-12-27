package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/pairing"
	"falar.dev/falar/protocol/xlink"
)

// sendAnswer overrides the fake relay's answer to a send. With store set the
// envelope is queued before the error is returned, as when an answer is
// lost. Without a code, drop accepts the envelope and queues nothing, and
// substitute accepts it and queues the substitute instead.
type sendAnswer struct {
	code       string
	retryAfter int
	store      bool
	drop       bool
	substitute *envelope.Envelope
}

type fakePairing struct {
	summary api.PairingSummary
	state   api.PairingState
}

// fakeRelay serves the relay endpoints the daemon uses, in memory, with SSE
// as the delivery transport.
type fakeRelay struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	changed  chan struct{} // closed and replaced on every change
	account  string
	tokens   map[string]devicekey.ID
	links    []chain.Link
	state    *chain.State
	sessions map[string]api.Session
	queues   map[devicekey.ID][]api.Event
	heads    map[devicekey.ID]uint64
	sentIDs  map[string]bool              // from device and message ID
	events   map[devicekey.ID][]api.Event // chain, sessions and pairing events, append only
	acked    map[devicekey.ID]uint64
	pairings map[string]*fakePairing
	sends    int                  // session envelopes posted
	controls map[devicekey.ID]int // control envelopes accepted, by sender
	gets     int                  // GET /v1/chain requests

	sendHook     func(from devicekey.ID, e envelope.Envelope) *sendAnswer // session envelopes
	controlHook  func(from devicekey.ID, e envelope.Envelope) *sendAnswer // control envelopes
	ackHook      func(dev devicekey.ID, upTo uint64)
	sessionsHook func([]api.Session) []api.Session
	chainFails   int                // so many reads of the chain are refused
	sessionsCut  int                // how many more lists break off halfway
	putHook      func(api.Session)  // runs before a session update is stored
	rawBody      map[string][]byte  // GET path to a raw answer body
	readyDelay   time.Duration      // before each stream's ready
	grantHook    func() *sendAnswer // a non-nil answer refuses a grant
	offerHook    func() *sendAnswer // a non-nil answer refuses an offer
	appendHook   func() *sendAnswer // a non-nil answer refuses a chain append
	grants       int
	pairingGets  int
	pairingNow   bool // pairing reads answer at once instead of waiting

	clock        func() time.Time // nil: time.Now; the time links are applied at
	keys         map[devicekey.EncHash]uploadedKey
	trace        []string // key uploads and accepted rotates, with the key saves nodes report
	noKeyRotates int      // rotate links refused because their key was never uploaded
	putKeyHook   func() *sendAnswer
	getKeyHook   func(devicekey.EncHash) (devicekey.EncPublic, *sendAnswer)
	blobs        *fakeBlobs
	xl           *fakeLinks // shared by the relays of linked test accounts
	projects     *fakeProjects

	email        string         // the account's stored address
	withdrawals  []api.Withdraw // withdrawals received, in order
	withdrawCode string         // an error code every withdrawal answers
	withdrawn    *api.Withdrawn // replaces the answer to a withdrawal
	withdrawDrop bool           // a withdrawal is received, then its connection dropped
	final        bool           // no login can cancel the account's next withdrawal

	paused  map[devicekey.ID]bool // devices the account's plan leaves out
	refused map[string]int        // requests a paused device was refused, by method and path
	choices []api.PlanMachines    // choices of machines received, in order

	plan      *api.Plan          // the account's plan; without one the relay has no plan routes
	planCode  string             // an error code every checkout and portal request answers
	pageURL   string             // answers them otherwise
	checkouts []api.PlanCheckout // checkouts received, in order
}

type uploadedKey struct {
	owner devicekey.ID
	enc   devicekey.EncPublic
}

func newFakeRelay(t *testing.T, account string, links []chain.Link) *fakeRelay {
	t.Helper()
	st, err := chain.Verify(links, chain.Pin{Genesis: links[0].Hash()}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRelay{
		t: t, changed: make(chan struct{}), account: account, tokens: map[string]devicekey.ID{},
		links: slices.Clone(links), state: st, sessions: map[string]api.Session{},
		queues: map[devicekey.ID][]api.Event{}, heads: map[devicekey.ID]uint64{}, sentIDs: map[string]bool{},
		events: map[devicekey.ID][]api.Event{}, acked: map[devicekey.ID]uint64{}, pairings: map[string]*fakePairing{},
		keys: map[devicekey.EncHash]uploadedKey{}, controls: map[devicekey.ID]int{}, blobs: newFakeBlobs(), xl: newFakeLinks(), projects: newFakeProjects(),
		paused: map[devicekey.ID]bool{}, refused: map[string]int{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+api.PathChain, f.auth(f.getChain))
	mux.HandleFunc("POST "+api.PathChain, f.auth(f.postChain))
	mux.HandleFunc("PUT "+api.PathSessions+"/{id}", f.auth(f.putSession))
	mux.HandleFunc("GET "+api.PathSessions, f.auth(f.getSessions))
	mux.HandleFunc("POST "+api.PathMessages, f.auth(f.postMessage))
	mux.HandleFunc("GET "+api.PathEvents, f.auth(f.sse))
	mux.HandleFunc("GET "+api.PathPoll, f.auth(f.poll))
	mux.HandleFunc("POST "+api.PathAck, f.auth(f.postAck))
	mux.HandleFunc("GET "+api.PathPairings, f.auth(f.getPairings))
	mux.HandleFunc("GET "+api.PathPairings+"/{id}", f.auth(f.getPairing))
	mux.HandleFunc("POST "+api.PathPairings+"/{id}/{step}", f.auth(f.pairingStep))
	mux.HandleFunc("PUT "+api.PathKeys, f.auth(f.putKey))
	mux.HandleFunc("GET "+api.PathKeys+"/{hash}", f.auth(f.getKey))
	mux.HandleFunc("POST "+api.PathBlobs, f.auth(f.blobs.put))
	mux.HandleFunc("GET "+api.PathBlobs+"/{id}", f.auth(f.blobs.get))
	mux.HandleFunc("DELETE "+api.PathBlobs+"/{id}", f.auth(f.blobs.del))
	mux.HandleFunc("GET "+api.PathAccount, f.auth(f.getAccount))
	mux.HandleFunc("POST "+api.PathWithdraw, f.auth(f.postWithdraw))
	f.planRoutes(mux)
	f.linkRoutes(mux)
	f.projectRoutes(mux)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newToken() string { return "fdt_" + randomBase64url(32) }

// revokeToken makes the relay refuse dev's tokens.
func (f *fakeRelay) revokeToken(dev devicekey.ID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for tok, id := range f.tokens {
		if id == dev {
			delete(f.tokens, tok)
		}
	}
}

func (f *fakeRelay) addToken(dev devicekey.ID) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	tok := newToken()
	f.tokens[tok] = dev
	return tok
}

// restoreToken has the relay accept tok for dev again.
func (f *fakeRelay) restoreToken(tok string, dev devicekey.ID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens[tok] = dev
}

// bump wakes every waiting stream and poll. Callers hold f.mu.
func (f *fakeRelay) bump() {
	close(f.changed)
	f.changed = make(chan struct{})
}

// broadcast adds an event for every active device. Callers hold f.mu.
func (f *fakeRelay) broadcast(ev api.Event) {
	for _, e := range f.state.Devices() {
		f.events[e.ID] = append(f.events[e.ID], ev)
	}
	f.bump()
}

func writeRelayError(w http.ResponseWriter, code string, retryAfter int) {
	w.Header().Set("Content-Type", api.ContentType)
	w.WriteHeader(api.HTTPStatus(code))
	_ = json.NewEncoder(w).Encode(api.ErrorBody{Error: api.Error{Code: code, RetryAfter: retryAfter}})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", api.ContentType)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeRelay) auth(h func(http.ResponseWriter, *http.Request, devicekey.ID)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		raw, ok := f.rawBody[r.URL.Path]
		f.mu.Unlock()
		if ok && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", api.ContentType)
			_, _ = w.Write(raw)
			return
		}
		const prefix = "Bearer "
		a := r.Header.Get("Authorization")
		f.mu.Lock()
		dev, ok := f.tokens[a[min(len(prefix), len(a)):]]
		f.mu.Unlock()
		if !ok || len(a) < len(prefix) {
			writeRelayError(w, api.CodeUnauthorized, 0)
			return
		}
		if !f.refusesPaused(w, r, dev) {
			h(w, r, dev)
		}
	}
}

func (f *fakeRelay) getChain(w http.ResponseWriter, r *http.Request, _ devicekey.ID) {
	from, _ := strconv.ParseUint(r.URL.Query().Get(api.QueryFrom), 10, 64)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets++
	if f.chainFails > 0 {
		f.chainFails--
		writeRelayError(w, api.CodeUnavailable, 0)
		return
	}
	p := api.ChainPage{Seq: f.state.Seq(), Head: f.state.Head()}
	if from < uint64(len(f.links)) {
		p.Links = slices.Clone(f.links[from:])
	}
	writeJSON(w, p)
}

func (f *fakeRelay) postChain(w http.ResponseWriter, r *http.Request, _ devicekey.ID) {
	var a api.Append
	if err := api.Decode(r.Body, api.MaxAppendBody, &a); err != nil {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var ans *sendAnswer
	if f.appendHook != nil {
		if ans = f.appendHook(); ans != nil && !ans.store {
			writeRelayError(w, ans.code, ans.retryAfter)
			return
		}
	}
	if a.Seq != uint64(len(f.links)) {
		writeRelayError(w, api.CodeChainConflict, 0)
		return
	}
	b, err := a.Link.Body()
	if err == nil && b.Type == chain.TypeRotate {
		if k, ok := f.keys[*b.EncHash]; !ok || k.owner != b.Signer {
			f.noKeyRotates++
			writeRelayError(w, api.CodeBadRequest, 0)
			return
		}
	}
	if err := f.state.Apply(a.Link, f.nowLocked()); err != nil {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	f.links = append(f.links, a.Link)
	if b.Type == chain.TypeRotate {
		f.trace = append(f.trace, "rotate "+shortHash(*b.EncHash))
	}
	if ans != nil {
		// The answer is lost: the link is in the chain, but no event tells
		// the devices until the next change.
		writeRelayError(w, ans.code, ans.retryAfter)
		return
	}
	f.broadcast(api.Event{Type: api.EventChain, ChainSeq: f.state.Seq(), ChainHead: f.state.Head()})
	writeJSON(w, api.Appended{Seq: f.state.Seq(), Head: f.state.Head()})
}

func shortHash(h devicekey.EncHash) string { return hex.EncodeToString(h[:4]) }

// nowLocked is the relay's clock. Callers hold f.mu.
func (f *fakeRelay) nowLocked() time.Time {
	if f.clock != nil {
		return f.clock()
	}
	return time.Now()
}

func (f *fakeRelay) setClock(c func() time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clock = c
}

func (f *fakeRelay) note(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trace = append(f.trace, s)
}

// takeTrace returns the trace and starts a new one.
func (f *fakeRelay) takeTrace() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.trace
	f.trace = nil
	return out
}

func (f *fakeRelay) setAppendHook(h func() *sendAnswer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.appendHook = h
}

func (f *fakeRelay) setKeyHooks(put func() *sendAnswer, get func(devicekey.EncHash) (devicekey.EncPublic, *sendAnswer)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.putKeyHook, f.getKeyHook = put, get
}

// dropKeys deletes the uploaded keys no rotate link names, as the relay
// does 24 hours after their upload.
func (f *fakeRelay) dropKeys() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for h := range f.keys {
		if !f.state.EncReserved(h) {
			delete(f.keys, h)
		}
	}
}

func (f *fakeRelay) keyRefusals() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.noKeyRotates
}

func (f *fakeRelay) putKey(w http.ResponseWriter, r *http.Request, dev devicekey.ID) {
	var u api.KeyUpload
	if err := api.Decode(r.Body, api.MaxKeyBody, &u); err != nil {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	if _, err := u.Enc.HPKE(); err != nil {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var ans *sendAnswer
	if f.putKeyHook != nil {
		if ans = f.putKeyHook(); ans != nil && !ans.store {
			writeRelayError(w, ans.code, ans.retryAfter)
			return
		}
	}
	h := u.Enc.Hash()
	if k, ok := f.keys[h]; ok && k.owner != dev {
		writeRelayError(w, api.CodeConflict, 0)
		return
	}
	f.keys[h] = uploadedKey{owner: dev, enc: u.Enc}
	f.trace = append(f.trace, "put "+shortHash(h))
	if ans != nil {
		writeRelayError(w, ans.code, ans.retryAfter)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeRelay) getKey(w http.ResponseWriter, r *http.Request, _ devicekey.ID) {
	var h devicekey.EncHash
	if err := h.UnmarshalText([]byte(r.PathValue("hash"))); err != nil {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getKeyHook != nil {
		k, ans := f.getKeyHook(h)
		switch {
		case ans != nil:
			writeRelayError(w, ans.code, ans.retryAfter)
			return
		case k != nil:
			writeJSON(w, api.KeyAnswer{Enc: k})
			return
		}
	}
	k, ok := f.keys[h]
	if e, active := f.state.Device(k.owner); !ok || !active || e.EncHash != h {
		writeRelayError(w, api.CodeNotFound, 0)
		return
	}
	writeJSON(w, api.KeyAnswer{Enc: k.enc})
}

// appendUnchecked adds a link to the served chain without applying it, as
// for a link timed in the future.
func (f *fakeRelay) appendUnchecked(l chain.Link) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.links = append(f.links, l)
}

// appendLink adds a link as if another device had appended it.
func (f *fakeRelay) appendLink(l chain.Link, announce bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.state.Apply(l, f.nowLocked()); err != nil {
		f.t.Fatal(err)
	}
	f.links = append(f.links, l)
	if announce {
		f.broadcast(api.Event{Type: api.EventChain, ChainSeq: f.state.Seq(), ChainHead: f.state.Head()})
	}
}

func (f *fakeRelay) chainState() *chain.State {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state.Clone()
}

func (f *fakeRelay) putSession(w http.ResponseWriter, r *http.Request, dev devicekey.ID) {
	var u api.SessionUpdate
	if err := api.Decode(r.Body, api.MaxSessionBody, &u); err != nil {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	id := r.PathValue("id")
	s := api.Session{ID: id, DeviceID: dev, Name: u.Name, Harness: u.Harness, Workdir: u.Workdir, Status: u.Status,
		LastSeen: time.Now().UTC().Truncate(time.Second)}
	if api.ValidSession(s) != nil {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	f.mu.Lock()
	hook := f.putHook
	f.mu.Unlock()
	if hook != nil {
		hook(s)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if old, ok := f.sessions[id]; ok && old.DeviceID != dev {
		writeRelayError(w, api.CodeConflict, 0)
		return
	}
	f.sessions[id] = s
	f.broadcast(api.Event{Type: api.EventSessions})
	writeJSON(w, s)
}

func (f *fakeRelay) setPutHook(h func(api.Session)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.putHook = h
}

func (f *fakeRelay) session(id string) (api.Session, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[id]
	return s, ok
}

func (f *fakeRelay) getSessions(w http.ResponseWriter, _ *http.Request, _ devicekey.ID) {
	f.mu.Lock()
	list := make([]api.Session, 0, len(f.sessions))
	for _, s := range f.sessions {
		list = append(list, s)
	}
	hook, cut := f.sessionsHook, f.sessionsCut > 0
	if cut {
		f.sessionsCut--
	}
	f.mu.Unlock()
	slices.SortFunc(list, func(a, b api.Session) int { return compareStrings(a.ID, b.ID) })
	if hook != nil {
		list = hook(list)
	}
	if cut {
		w.Header().Set("Content-Type", api.ContentType)
		_, _ = w.Write([]byte(`{"sessions":[`))
		_ = http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	}
	writeJSON(w, api.SessionList{Sessions: list})
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func (f *fakeRelay) postMessage(w http.ResponseWriter, r *http.Request, dev devicekey.ID) {
	var s api.Send
	if err := api.Decode(r.Body, api.MaxSendBody, &s); err != nil {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	peek, err := envelope.PeekHeader(s.Envelope)
	if err != nil {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	control := envelope.IsControl(peek)
	f.mu.Lock()
	hook := f.sendHook
	if control {
		hook = f.controlHook
	} else {
		f.sends++
	}
	f.mu.Unlock()
	var ans *sendAnswer
	if hook != nil {
		ans = hook(dev, s.Envelope)
	}
	if ans != nil && ans.code != "" && !ans.store {
		writeRelayError(w, ans.code, ans.retryAfter)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key, ok := f.state.MessageSender(dev)
	if !ok {
		writeRelayError(w, api.CodeDeviceNotActive, 0)
		return
	}
	h, err := envelope.VerifySender(s.Envelope, key)
	if err != nil || h.FromDevice != dev || h.Account != f.account {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	_, active := f.state.MessageSender(h.ToDevice)
	if control && !active {
		writeRelayError(w, api.CodeDeviceNotActive, 0)
		return
	}
	if to, ok := f.sessions[h.ToSession]; !control && (!ok || to.DeviceID != h.ToDevice || !active) {
		writeRelayError(w, api.CodeNotFound, 0)
		return
	}
	dup := dev.String() + h.ID
	if f.sentIDs[dup] {
		writeJSON(w, api.Sent{ID: h.ID, Duplicate: true})
		return
	}
	f.sentIDs[dup] = true
	if control {
		f.controls[dev]++
	}
	switch {
	case ans != nil && ans.substitute != nil:
		f.queueLocked(h.ToDevice, *ans.substitute)
	case ans == nil || !ans.drop:
		f.queueLocked(h.ToDevice, s.Envelope)
	}
	if ans != nil && ans.code != "" {
		writeRelayError(w, ans.code, ans.retryAfter)
		return
	}
	writeJSON(w, api.Sent{ID: h.ID})
}

// queueLocked queues e for dev. Callers hold f.mu.
func (f *fakeRelay) queueLocked(dev devicekey.ID, e envelope.Envelope) {
	f.heads[dev]++
	f.queues[dev] = append(f.queues[dev], api.Event{Type: api.EventMessage, Seq: f.heads[dev], Envelope: &e})
	f.bump()
}

// inject queues an envelope for dev without any check.
func (f *fakeRelay) inject(dev devicekey.ID, e envelope.Envelope) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queueLocked(dev, e)
}

func (f *fakeRelay) sendCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sends
}

// controlCount is how many control envelopes the relay accepted from dev.
func (f *fakeRelay) controlCount(dev devicekey.ID) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.controls[dev]
}

func (f *fakeRelay) setControlHook(h func(devicekey.ID, envelope.Envelope) *sendAnswer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.controlHook = h
}

func (f *fakeRelay) ackedUpTo(dev devicekey.ID) uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.acked[dev]
}

func (f *fakeRelay) postAck(w http.ResponseWriter, r *http.Request, dev devicekey.ID) {
	var a api.Ack
	if err := api.Decode(r.Body, api.MaxAckFrame, &a); err != nil {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	f.mu.Lock()
	hook := f.ackHook
	f.mu.Unlock()
	if hook != nil {
		hook(dev, a.UpTo)
	}
	f.mu.Lock()
	if a.UpTo > f.acked[dev] {
		f.acked[dev] = a.UpTo
	}
	f.queues[dev] = slices.DeleteFunc(f.queues[dev], func(e api.Event) bool { return e.Seq <= a.UpTo })
	f.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeRelay) sse(w http.ResponseWriter, r *http.Request, dev devicekey.ID) {
	sent, _ := strconv.ParseUint(r.URL.Query().Get(api.QueryAfter), 10, 64)
	fl, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	write := func(ev api.Event) bool {
		b, _ := json.Marshal(ev)
		_, err := fmt.Fprintf(w, "data: %s\n\n", b)
		fl.Flush()
		return err == nil
	}
	f.mu.Lock()
	pos := len(f.events[dev])
	f.mu.Unlock()
	ready := false
	for {
		f.mu.Lock()
		ch := f.changed
		var out []api.Event
		for _, e := range f.queues[dev] {
			if e.Seq > sent {
				out = append(out, e)
				sent = e.Seq
			}
		}
		out = append(out, f.events[dev][pos:]...)
		pos = len(f.events[dev])
		head := f.heads[dev]
		delay := f.readyDelay
		paused := f.paused[dev]
		f.mu.Unlock()
		if paused {
			return
		}
		if !ready {
			for _, e := range out {
				if !write(e) {
					return
				}
			}
			out = nil
			time.Sleep(delay)
			out = append(out, api.Event{Type: api.EventReady, Seq: head})
			ready = true
		}
		for _, e := range out {
			if !write(e) {
				return
			}
		}
		select {
		case <-ch:
		case <-r.Context().Done():
			return
		case <-time.After(10 * time.Second):
			if !write(api.Event{Type: api.EventHeartbeat}) {
				return
			}
		}
	}
}

// poll answers a long poll: only ready when after is above the queue head,
// else the queued envelopes above after, ending with ready, after waiting
// for one when none are queued.
func (f *fakeRelay) poll(w http.ResponseWriter, r *http.Request, dev devicekey.ID) {
	after, _ := strconv.ParseUint(r.URL.Query().Get(api.QueryAfter), 10, 64)
	deadline := time.After(time.Second)
	for {
		f.mu.Lock()
		head, ch, paused := f.heads[dev], f.changed, f.paused[dev]
		var out []api.Event
		for _, e := range f.queues[dev] {
			if e.Seq > after {
				out = append(out, e)
			}
		}
		f.mu.Unlock()
		switch {
		case paused:
			writeJSON(w, api.Poll{Events: []api.Event{}})
			return
		case after > head:
			writeJSON(w, api.Poll{Events: []api.Event{{Type: api.EventReady, Seq: head}}})
			return
		case len(out) > 0:
			writeJSON(w, api.Poll{Events: append(out, api.Event{Type: api.EventReady, Seq: head})})
			return
		}
		select {
		case <-ch:
		case <-deadline:
			writeJSON(w, api.Poll{Events: []api.Event{}})
			return
		case <-r.Context().Done():
			return
		}
	}
}

// setPairing applies a joiner step: a reveal or an abort.
func (f *fakeRelay) setPairing(id, state string, r *pairing.Reveal) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.pairings[id]
	p.state.State, p.summary.State = state, state
	if r != nil {
		p.state.Reveal = r
	}
	f.broadcast(api.Event{Type: api.EventPairing, PairingID: id})
}

func (f *fakeRelay) getPairings(w http.ResponseWriter, _ *http.Request, _ devicekey.ID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var list []api.PairingSummary
	for _, p := range f.pairings {
		if p.state.State != api.PairingAborted && p.state.State != api.PairingGranted {
			list = append(list, p.summary)
		}
	}
	writeJSON(w, api.PairingList{Pairings: list})
}

func (f *fakeRelay) getPairing(w http.ResponseWriter, r *http.Request, _ devicekey.ID) {
	wait, _ := strconv.Atoi(r.URL.Query().Get(api.QueryWait))
	f.mu.Lock()
	f.pairingGets++
	if f.pairingNow {
		wait = 0
	}
	f.mu.Unlock()
	deadline := time.After(time.Duration(wait) * time.Second)
	id := r.PathValue("id")
	f.mu.Lock()
	p, ok := f.pairings[id]
	if !ok {
		f.mu.Unlock()
		writeRelayError(w, api.CodeNotFound, 0)
		return
	}
	start := p.state.State
	for p.state.State == start && wait > 0 {
		ch := f.changed
		f.mu.Unlock()
		select {
		case <-ch:
		case <-deadline:
			wait = 0
		case <-r.Context().Done():
			return
		}
		f.mu.Lock()
	}
	st := p.state
	f.mu.Unlock()
	writeJSON(w, st)
}

func (f *fakeRelay) pairingStep(w http.ResponseWriter, r *http.Request, self devicekey.ID) {
	f.mu.Lock()
	p, ok := f.pairings[r.PathValue("id")]
	f.mu.Unlock()
	if !ok {
		writeRelayError(w, api.CodeNotFound, 0)
		return
	}
	var next string
	switch r.PathValue("step") {
	case api.StepOffer:
		var o api.PairingOffer
		if api.Decode(r.Body, api.MaxPairingBody, &o) != nil {
			writeRelayError(w, api.CodeBadRequest, 0)
			return
		}
		f.mu.Lock()
		hook := f.offerHook
		f.mu.Unlock()
		if hook != nil {
			if ans := hook(); ans != nil {
				writeRelayError(w, ans.code, ans.retryAfter)
				return
			}
		}
		f.mu.Lock()
		p.state.Offer = &o.Offer
		f.mu.Unlock()
		next = api.PairingOffered
	case api.StepGrant:
		var g api.PairingGrant
		if api.Decode(r.Body, api.MaxGrantBody(chain.MaxChainBytes, chain.MaxLinks), &g) != nil {
			writeRelayError(w, api.CodeBadRequest, 0)
			return
		}
		f.mu.Lock()
		f.grants++
		hook := f.grantHook
		f.mu.Unlock()
		if hook != nil {
			if ans := hook(); ans != nil {
				writeRelayError(w, ans.code, ans.retryAfter)
				return
			}
		}
		f.mu.Lock()
		p.state.Grant = &g.Grant
		f.mu.Unlock()
		next = api.PairingGranted
	case api.StepAbort:
		// Only the joiner and the approver whose offer stands may.
		f.mu.Lock()
		stranger := p.state.State == api.PairingCommitted && self != p.summary.JoinerDevice
		f.mu.Unlock()
		if stranger {
			writeRelayError(w, api.CodeForbidden, 0)
			return
		}
		next = api.PairingAborted
	default:
		writeRelayError(w, api.CodeNotFound, 0)
		return
	}
	f.setPairing(p.summary.ID, next, nil)
	w.WriteHeader(http.StatusNoContent)
}

func randomBase64url(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// syncBuffer is a log sink safe for the daemon's goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// node is one device of a test account with its daemon.
type node struct {
	t      *testing.T
	net    *testNet
	name   string
	signer *devicekey.Signer
	enc    *devicekey.EncKey
	keys   keystore.Keys
	id     devicekey.ID
	dbPath string
	dirs   paths.Dirs
	token  string
	log    *syncBuffer
	d      *daemon
	stop   func()

	keyMu    sync.Mutex
	saveHook func() error // runs after a save is stored; an error reports it failed
	linkKeys keystore.LinkKeys
	projKeys keystore.LinkKeys
}

// nodeLinkKeys is a node's link key file, kept in the node.
type nodeLinkKeys struct{ n *node }

func (k nodeLinkKeys) Save(keys keystore.LinkKeys) error {
	k.n.keyMu.Lock()
	defer k.n.keyMu.Unlock()
	k.n.linkKeys = keys
	return nil
}

func (n *node) storedLinkKeys() keystore.LinkKeys {
	n.keyMu.Lock()
	defer n.keyMu.Unlock()
	return n.linkKeys
}

// nodeKeys is a node's key store: it keeps the saved keys in the node, so
// a restart loads them, and reports each save to the relay's trace.
type nodeKeys struct{ n *node }

func (k nodeKeys) Save(keys keystore.Keys) error {
	k.n.keyMu.Lock()
	k.n.keys = keys
	hook := k.n.saveHook
	k.n.keyMu.Unlock()
	k.n.net.relay.note("save")
	if hook != nil {
		return hook()
	}
	return nil
}

func (n *node) storedKeys() keystore.Keys {
	n.keyMu.Lock()
	defer n.keyMu.Unlock()
	return n.keys
}

func (n *node) setSaveHook(h func() error) {
	n.keyMu.Lock()
	defer n.keyMu.Unlock()
	n.saveHook = h
}

type testNet struct {
	t        *testing.T
	relay    *fakeRelay
	account  string
	nodes    []*node
	tweak    func(*config)
	recovery *devicekey.Signer // the account's recovery entry
}

func newNodeKeys(t *testing.T, name string) *node {
	t.Helper()
	seed, err := devicekey.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := enc.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	s := devicekey.NewSigner(seed)
	return &node{t: t, name: name, signer: s, enc: enc, id: s.ID(), log: &syncBuffer{},
		keys: keystore.Keys{Seed: seed, Enc: []keystore.StoredEnc{{Key: b, Created: time.Now().UTC()}}}}
}

// newNet builds an account whose first named device created the chain and
// added the others, and starts a daemon for each device.
func newNet(t *testing.T, names ...string) *testNet {
	t.Helper()
	return newNetWith(t, nil, names...)
}

func newNetWith(t *testing.T, tweak func(*config), names ...string) *testNet {
	t.Helper()
	account := randomHex(16)
	nodes := make([]*node, len(names))
	for i, n := range names {
		nodes[i] = newNodeKeys(t, n)
	}
	first := nodes[0]
	recovery := newSigner(t)
	g, err := chain.NewGenesis(account, first.signer, first.enc.Public(), first.name, recovery, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st := new(chain.State)
	if err := st.Apply(g, time.Now()); err != nil {
		t.Fatal(err)
	}
	links := []chain.Link{g}
	for _, n := range nodes[1:] {
		l, err := chain.Append(st, first.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
			Sign: n.signer.PublicKey(), Enc: n.enc.Public(), Name: n.name, Kind: chain.KindDevice}}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Apply(l, time.Now()); err != nil {
			t.Fatal(err)
		}
		links = append(links, l)
	}
	tn := &testNet{t: t, relay: newFakeRelay(t, account, links), account: account, nodes: nodes, tweak: tweak, recovery: recovery}
	for _, n := range nodes {
		n.net = tn
		n.token = tn.relay.addToken(n.id)
		n.dirs = testDirs(t)
		n.dbPath = n.dirs.StateDB()
		s, err := store.Open(n.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AppendLinks(0, links, pinOf(links)); err != nil {
			t.Fatal(err)
		}
		// These devices have kept their signed record for a day.
		if err := s.SetMeta(store.MetaSentSince, strconv.FormatInt(time.Now().Add(-24*time.Hour).Unix(), 10)); err != nil {
			t.Fatal(err)
		}
		if n == first {
			for i, l := range links {
				if err := s.RecordOwnLink(uint64(i), l); err != nil {
					t.Fatal(err)
				}
				if err := s.SetOwnLinkStatus(l.Hash(), store.OwnAccepted); err != nil {
					t.Fatal(err)
				}
			}
		}
		_ = s.Close()
		n.start()
	}
	return tn
}

// start opens the node's store and runs its daemon until the test ends or
// stop is called.
func (n *node) start() {
	n.t.Helper()
	s, err := store.Open(n.dbPath)
	if err != nil {
		n.t.Fatal(err)
	}
	rc, err := relay.New(n.net.relay.srv.URL, n.token, n.net.relay.srv.Client())
	if err != nil {
		n.t.Fatal(err)
	}
	cfg := config{
		dirs: n.dirs, store: s, relay: rc, keys: n.storedKeys(), keySaver: nodeKeys{n},
		linkKeys: n.storedLinkKeys(), linkKeySaver: nodeLinkKeys{n},
		projectKeys: n.storedProjectKeys(), projectKeySaver: nodeProjectKeys{n},
		projectSyncGap: 20 * time.Millisecond, projectListGap: 50 * time.Millisecond, projectTick: 30 * time.Millisecond, listReadGap: time.Millisecond,
		creds:      paths.Credentials{Relay: n.net.relay.srv.URL, Account: n.net.account, DeviceID: n.id, DeviceToken: n.token},
		log:        slog.New(slog.NewTextHandler(n.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
		transports: []relay.Transport{relay.TransportSSE},
		retryBase:  20 * time.Millisecond,
		tick:       20 * time.Millisecond,
		ackEvery:   50 * time.Millisecond,
		pidAlive:   func(int) bool { return true },
		// The test host's interfaces come and go.
		watchNet: func(ctx context.Context, _ func()) { <-ctx.Done() },
		// Tests never run a real codex; wakeNet records the runs instead.
		codexQueue: func(context.Context, string, string, string, string) error { return errors.New("no codex in tests") },
	}
	if n.net.tweak != nil {
		n.net.tweak(&cfg)
	}
	d, err := newDaemon(cfg)
	if err != nil {
		n.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.run(ctx)
	}()
	n.d = d
	stopped := false
	n.stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		<-done
		_ = s.Close()
	}
	n.t.Cleanup(n.stop)
}

var nextPID atomic.Int64

func (n *node) register(workdir string) LocalSession {
	n.t.Helper()
	ls, err := n.d.register(context.Background(), Register{HarnessPID: int(1000 + nextPID.Add(1)), Harness: api.HarnessCodex, Workdir: workdir})
	if err != nil {
		n.t.Fatal(err)
	}
	return ls
}

func (n *node) unread(session string) int {
	n.t.Helper()
	c, err := n.d.store.UnreadCount(session)
	if err != nil {
		n.t.Fatal(err)
	}
	return c
}

func (n *node) warnings(kind string) []store.Warning {
	n.t.Helper()
	ws, err := n.d.store.Warnings(store.MaxWarnings + store.MaxRelayWarnings)
	if err != nil {
		n.t.Fatal(err)
	}
	return slices.DeleteFunc(ws, func(w store.Warning) bool { return w.Kind != kind })
}

// seal builds an envelope from n to session to of node to, claiming the
// relay's current chain head unless head is given.
func (n *node) seal(to *node, fromSession, toSession string, counter uint64, text string, seq uint64, head chain.Hash) envelope.Envelope {
	n.t.Helper()
	return n.sealMsg(to, fromSession, toSession, counter, envelope.Message{Text: text}, seq, head, time.Now())
}

// sealMsg seals m from n to node to's initial key with the given header
// fields.
func (n *node) sealMsg(to *node, fromSession, toSession string, counter uint64, m envelope.Message, seq uint64, head chain.Hash, sentAt time.Time) envelope.Envelope {
	n.t.Helper()
	id, err := envelope.NewID()
	if err != nil {
		n.t.Fatal(err)
	}
	h := envelope.Header{ID: id, Account: n.net.account, FromSession: fromSession, ToSession: toSession,
		Counter: counter, ChainSeq: seq, ChainHead: envelope.Hash(head), SentAt: sentAt.UTC().Truncate(time.Second)}
	e, err := envelope.Seal(n.signer, to.id, to.enc.Public(), h, m)
	if err != nil {
		n.t.Fatal(err)
	}
	return e
}

func (tn *testNet) head() (uint64, chain.Hash) {
	s := tn.relay.chainState()
	return s.Seq(), s.Head()
}

// newPair is newNetWith for two devices with a session each.
func newPair(t *testing.T, tweak func(*config)) (tn *testNet, a *node, sa LocalSession, b *node, sb LocalSession) {
	t.Helper()
	tn = newNetWith(t, tweak, "alpha", "beta")
	a, b = tn.nodes[0], tn.nodes[1]
	return tn, a, a.register("/w"), b, b.register("/w")
}

// knows waits until n can send to session id.
func (n *node) knows(id string) {
	n.t.Helper()
	eventually(n.t, "the session in "+n.name+"'s list", func() bool {
		_, err := n.d.resolve(bg, id)
		return err == nil
	})
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	within(t, 30*time.Second, what, cond)
}

func within(t *testing.T, limit time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// openPairing starts a pairing as the joiner joiner would.
func (f *fakeRelay) openPairing(joiner devicekey.ID, c pairing.Commit) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := randomHex(16)
	f.pairings[id] = waitingPairing(id, joiner, c)
	f.broadcast(api.Event{Type: api.EventPairing, PairingID: id})
	return id
}

// waitingPairing is pairing id before a device has offered to joiner.
func waitingPairing(id string, joiner devicekey.ID, c pairing.Commit) *fakePairing {
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(10 * time.Minute)
	return &fakePairing{
		summary: api.PairingSummary{ID: id, JoinerDevice: joiner, Commit: c, State: api.PairingCommitted, CreatedAt: now, ExpiresAt: exp},
		state:   api.PairingState{ID: id, State: api.PairingCommitted, Commit: &c, ExpiresAt: exp},
	}
}

// setExpiry moves the end of pairing id.
func (f *fakeRelay) setExpiry(id string, at time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	at = at.UTC().Truncate(time.Second)
	f.pairings[id].summary.ExpiresAt, f.pairings[id].state.ExpiresAt = at, at
}

func (f *fakeRelay) pairing(id string) api.PairingState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pairings[id].state
}

func (f *fakeRelay) chainGets() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gets
}

// testClock is a daemon clock the test moves forward. It follows the wall
// clock until pin, and after that only add moves it.
type testClock struct{ off, pinned atomic.Int64 }

func (c *testClock) now() time.Time {
	base := time.Now()
	if p := c.pinned.Load(); p != 0 {
		base = time.Unix(0, p)
	}
	return base.Add(time.Duration(c.off.Load()))
}

func (c *testClock) add(d time.Duration)   { c.off.Add(int64(d)) }
func (c *testClock) pin()                  { c.pinned.Store(time.Now().UnixNano()) }
func withClock(c *testClock) func(*config) { return func(cfg *config) { cfg.now = c.now } }

func (n *node) restart() {
	n.t.Helper()
	n.stop()
	n.start()
}

// linkAnswer overrides the fake relay's answer to a link request: code
// refuses it, after handling it when stored is set; lost handles it and
// then drops the connection; down drops the connection without handling
// it.
type linkAnswer struct {
	code       string
	limit      string
	retryAfter int
	stored     bool
	lost       bool
	down       bool
}

// fakeLink is one link as the fake relay holds it; st has no Role.
type fakeLink struct {
	st                 api.LinkState
	inviter, redeemer  devicekey.ID
	invRelay, redRelay *fakeRelay
	invSign, redSign   ed25519.PublicKey
}

// fakeLinks holds the links of every account whose relay shares it.
type fakeLinks struct {
	mu    sync.Mutex
	links map[string]*fakeLink
	hook  func(step string, dev devicekey.ID) *linkAnswer
	posts map[string]int       // by step
	reads map[string]int       // GET of a link's state, by link
	lists map[devicekey.ID]int // GET of the link list, by device
	sent  map[string]bool      // link, sending role and envelope ID
	heads []xlink.Header       // of the envelopes queued, in order
	quiet bool                 // no xlink events

	blobs                   map[string]linkBlob
	blobGets, blobDels, ups int
	upGate                  chan struct{}      // while set, link blob uploads wait for it to close
	upRefuse                func(n int) string // the error code for the n-th upload, if any
}

func newFakeLinks() *fakeLinks {
	return &fakeLinks{links: map[string]*fakeLink{}, posts: map[string]int{}, reads: map[string]int{}, lists: map[devicekey.ID]int{}, sent: map[string]bool{},
		blobs: map[string]linkBlob{}}
}

const linkStepCreate = "create"

func (f *fakeRelay) linkRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST "+api.PathLinks, f.auth(f.linkPost(linkStepCreate)))
	mux.HandleFunc("GET "+api.PathLinks, f.auth(f.linkList))
	mux.HandleFunc("GET "+api.PathLinks+"/{id}", f.auth(f.linkGet))
	mux.HandleFunc("GET "+api.PathLinks+"/{id}/offer", f.auth(f.linkOffer))
	for _, step := range []string{api.LinkStepRedeem, api.LinkStepAccept, api.LinkStepAnnounce, api.LinkStepEnd, api.LinkStepMessages} {
		mux.HandleFunc("POST "+api.LinkStepPath("{id}", step), f.auth(f.linkPost(step)))
	}
	f.linkBlobRoutes(mux)
}

// linkSet returns the link set the relay serves.
func (f *fakeRelay) linkSet() *fakeLinks {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.xl
}

// shareLinks makes the relays of a and b serve one link set.
func shareLinks(a, b *testNet) {
	xl := a.relay.linkSet()
	b.relay.mu.Lock()
	b.relay.xl = xl
	b.relay.mu.Unlock()
}

func (f *fakeRelay) active(dev devicekey.ID) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.state.MessageSender(dev)
	return ok
}

// linkEvent adds ev for dev. Callers do not hold f.mu.
func (f *fakeRelay) linkEvent(dev devicekey.ID, ev api.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events[dev] = append(f.events[dev], ev)
	f.bump()
}

func (xl *fakeLinks) setHook(h func(step string, dev devicekey.ID) *linkAnswer) {
	xl.mu.Lock()
	defer xl.mu.Unlock()
	xl.hook = h
}

func (xl *fakeLinks) postCount(step string) int {
	xl.mu.Lock()
	defer xl.mu.Unlock()
	return xl.posts[step]
}

func (xl *fakeLinks) listCount(dev devicekey.ID) int {
	xl.mu.Lock()
	defer xl.mu.Unlock()
	return xl.lists[dev]
}

func (xl *fakeLinks) readCount(id string) int {
	xl.mu.Lock()
	defer xl.mu.Unlock()
	return xl.reads[id]
}

// state returns the relay's state of link id, without a role.
func (xl *fakeLinks) state(id string) (api.LinkState, bool) {
	xl.mu.Lock()
	defer xl.mu.Unlock()
	l, ok := xl.links[id]
	if !ok {
		return api.LinkState{}, false
	}
	return l.st, true
}

// edit changes the relay's link id under its lock.
func (xl *fakeLinks) edit(id string, fn func(*fakeLink)) {
	xl.mu.Lock()
	defer xl.mu.Unlock()
	fn(xl.links[id])
}

// endByRelay ends link id with the relay's reason, as for a removed device.
func (xl *fakeLinks) endByRelay(id, reason string) {
	xl.mu.Lock()
	l := xl.links[id]
	l.st.State, l.st.EndReason = api.LinkEnded, reason
	cp := snap(l)
	xl.mu.Unlock()
	xl.notify(cp, devicekey.ID{})
}

// snap copies l for use outside the link set's lock.
func snap(l *fakeLink) *fakeLink {
	cp := *l
	return &cp
}

// notify sends an xlink event to the endpoints of l other than from.
func (xl *fakeLinks) notify(l *fakeLink, from devicekey.ID) {
	xl.mu.Lock()
	quiet := xl.quiet
	xl.mu.Unlock()
	if quiet {
		return
	}
	ev := api.Event{Type: api.EventLink, LinkID: l.st.ID}
	if l.inviter != from && l.invRelay != nil {
		l.invRelay.linkEvent(l.inviter, ev)
	}
	if l.redeemer != from && l.redRelay != nil {
		l.redRelay.linkEvent(l.redeemer, ev)
	}
}

// role is dev's role on l through relay f, or "".
func (l *fakeLink) role(f *fakeRelay, dev devicekey.ID) xlink.Role {
	switch {
	case l.invRelay == f && l.inviter == dev:
		return xlink.RoleInviter
	case l.redRelay == f && l.redeemer == dev:
		return xlink.RoleRedeemer
	}
	return ""
}

func hijackClose(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if c, _, err := hj.Hijack(); err == nil {
			_ = c.Close()
		}
	}
}

func writeLinkError(w http.ResponseWriter, a linkAnswer) {
	w.Header().Set("Content-Type", api.ContentType)
	w.WriteHeader(api.HTTPStatus(a.code))
	_ = json.NewEncoder(w).Encode(api.ErrorBody{Error: api.Error{Code: a.code, RetryAfter: a.retryAfter, Limit: a.limit}})
}

func (f *fakeRelay) linkList(w http.ResponseWriter, _ *http.Request, dev devicekey.ID) {
	xl := f.linkSet()
	xl.mu.Lock()
	xl.lists[dev]++
	out := api.LinkList{Links: []api.LinkState{}}
	for _, l := range xl.links {
		if r := l.role(f, dev); r != "" {
			st := l.st
			st.Role = r
			out.Links = append(out.Links, st)
		}
	}
	xl.mu.Unlock()
	writeJSON(w, out)
}

func (f *fakeRelay) linkGet(w http.ResponseWriter, r *http.Request, dev devicekey.ID) {
	xl := f.linkSet()
	xl.mu.Lock()
	xl.reads[r.PathValue("id")]++
	l, ok := xl.links[r.PathValue("id")]
	var st api.LinkState
	if ok {
		st = l.st
		st.Role = l.role(f, dev)
	}
	xl.mu.Unlock()
	if !ok || st.Role == "" {
		writeRelayError(w, api.CodeNotFound, 0)
		return
	}
	writeJSON(w, st)
}

func (f *fakeRelay) linkOffer(w http.ResponseWriter, r *http.Request, _ devicekey.ID) {
	xl := f.linkSet()
	xl.mu.Lock()
	l, ok := xl.links[r.PathValue("id")]
	var out api.LinkOffer
	code := ""
	switch {
	case !ok:
		code = api.CodeNotFound
	case l.invRelay.account == f.account:
		code = api.CodeForbidden
	case l.st.State != api.LinkInvited:
		code = api.CodeConflict
	case !time.Now().Before(l.st.ExpiresAt):
		code = api.CodeExpired
	default:
		out = api.LinkOffer{Offer: l.st.Offer, Enc: l.st.Inviter.Enc}
	}
	xl.mu.Unlock()
	if code != "" {
		writeRelayError(w, code, 0)
		return
	}
	writeJSON(w, out)
}

// linkPost serves a link request of step through the hook, then handles
// it under the link set's lock.
func (f *fakeRelay) linkPost(step string) func(http.ResponseWriter, *http.Request, devicekey.ID) {
	return func(w http.ResponseWriter, r *http.Request, dev devicekey.ID) {
		xl := f.linkSet()
		xl.mu.Lock()
		xl.posts[step]++
		hook := xl.hook
		xl.mu.Unlock()
		var ans *linkAnswer
		if hook != nil {
			ans = hook(step, dev)
		}
		if ans != nil && ans.down {
			hijackClose(w)
			return
		}
		if ans != nil && ans.code != "" && !ans.lost && !ans.stored {
			writeLinkError(w, *ans)
			return
		}
		if !f.active(dev) {
			writeRelayError(w, api.CodeDeviceNotActive, 0)
			return
		}
		out, code, notify := f.linkHandle(xl, step, r, dev)
		if notify != nil {
			xl.notify(notify, dev)
		}
		switch {
		case ans != nil && ans.lost:
			hijackClose(w)
		case ans != nil && ans.stored:
			writeLinkError(w, *ans)
		case code != "":
			writeRelayError(w, code, 0)
		case out != nil:
			writeJSON(w, out)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

// linkHandle applies one link request and returns the answer, an error
// code, or the link whose other endpoint to notify.
func (f *fakeRelay) linkHandle(xl *fakeLinks, step string, r *http.Request, dev devicekey.ID) (any, string, *fakeLink) {
	xl.mu.Lock()
	defer xl.mu.Unlock()
	if step == linkStepCreate {
		var in api.LinkCreate
		if api.Decode(r.Body, api.MaxLinkBody, &in) != nil {
			return nil, api.CodeBadRequest, nil
		}
		o, err := xlink.PeekOffer(in.Offer)
		if err != nil {
			return nil, api.CodeBadRequest, nil
		}
		if _, err := xlink.VerifyOffer(in.Offer, o.Sign); err != nil || in.Enc.Hash() != o.EncHash {
			return nil, api.CodeBadRequest, nil
		}
		id := o.Link.String()
		if xl.links[id] != nil {
			return nil, api.CodeConflict, nil
		}
		xl.links[id] = &fakeLink{st: api.LinkState{ID: id, State: api.LinkInvited, ExpiresAt: o.ExpiresAt, Offer: in.Offer,
			Inviter: api.LinkEndpoint{Enc: in.Enc}}, inviter: dev, invRelay: f, invSign: o.Sign}
		return api.LinkCreated{ID: id, ExpiresAt: o.ExpiresAt}, "", nil
	}
	l, ok := xl.links[r.PathValue("id")]
	if !ok {
		return nil, api.CodeNotFound, nil
	}
	role := l.role(f, dev)
	switch step {
	case api.LinkStepMessages:
		out, code := f.linkMessage(xl, l, role, r)
		return out, code, nil
	case api.LinkStepRedeem:
		var in api.LinkRedeem
		if api.Decode(r.Body, api.MaxLinkBody, &in) != nil {
			return nil, api.CodeBadRequest, nil
		}
		switch {
		case l.invRelay.account == f.account:
			return nil, api.CodeForbidden, nil
		case l.st.State == api.LinkInvited && !time.Now().Before(l.st.ExpiresAt):
			return nil, api.CodeExpired, nil
		case l.st.State == api.LinkInvited:
			l.st.Redeem, l.st.Redeemer.Enc, l.st.State = in.Sealed, in.Enc, api.LinkRedeemed
			l.redeemer, l.redRelay = dev, f
			return nil, "", snap(l)
		case l.st.State == api.LinkRedeemed && role == xlink.RoleRedeemer && bytes.Equal(l.st.Redeem, in.Sealed):
			return nil, "", nil
		}
		return nil, api.CodeConflict, nil
	case api.LinkStepAccept:
		var in api.LinkAccept
		if api.Decode(r.Body, api.MaxLinkBody, &in) != nil {
			return nil, api.CodeBadRequest, nil
		}
		if role != xlink.RoleInviter {
			return nil, api.CodeNotFound, nil
		}
		a, err := xlink.VerifyAccept(in.Accept, l.invSign)
		if err != nil || a.Link.String() != l.st.ID {
			return nil, api.CodeBadRequest, nil
		}
		switch {
		case l.st.State == api.LinkRedeemed:
			acc := in.Accept
			l.st.Accept, l.redSign, l.st.State = &acc, a.Redeemer, api.LinkActive
			return nil, "", snap(l)
		case l.st.State == api.LinkActive && sameRecord(l.st.Accept, in.Accept):
			return nil, "", nil
		}
		return nil, api.CodeConflict, nil
	case api.LinkStepAnnounce:
		var in api.LinkAnnounce
		if api.Decode(r.Body, api.MaxLinkBody, &in) != nil {
			return nil, api.CodeBadRequest, nil
		}
		if role == "" || l.st.State != api.LinkActive {
			return nil, api.CodeNotFound, nil
		}
		sign, ep := l.invSign, &l.st.Inviter
		if role == xlink.RoleRedeemer {
			sign, ep = l.redSign, &l.st.Redeemer
		}
		a, err := xlink.VerifyAnnounce(in.Announce, sign)
		if err != nil || a.Role != role || in.Enc.Hash() != a.EncHash {
			return nil, api.CodeBadRequest, nil
		}
		var seq uint64
		if ep.Announce != nil {
			prev, _ := xlink.VerifyAnnounce(*ep.Announce, sign)
			seq = prev.Seq
		}
		switch {
		case a.Seq == seq+1:
			rec := in.Announce
			ep.Announce, ep.Enc = &rec, in.Enc
			return nil, "", snap(l)
		case sameRecord(ep.Announce, in.Announce):
			return nil, "", nil
		}
		return nil, api.CodeConflict, nil
	case api.LinkStepEnd:
		var in api.LinkEnd
		if api.Decode(r.Body, api.MaxLinkBody, &in) != nil {
			return nil, api.CodeBadRequest, nil
		}
		if role == "" {
			return nil, api.CodeNotFound, nil
		}
		if l.st.State == api.LinkEnded {
			return nil, "", nil
		}
		e, err := xlink.PeekEnd(in.End)
		if err != nil {
			return nil, api.CodeBadRequest, nil
		}
		if role == xlink.RoleInviter && l.st.State == api.LinkInvited {
			delete(xl.links, l.st.ID)
			return nil, "", nil
		}
		rec := in.End
		l.st.State, l.st.End, l.st.EndReason = api.LinkEnded, &rec, e.Reason
		for id, b := range xl.blobs {
			if b.link == l.st.ID {
				delete(xl.blobs, id)
			}
		}
		return nil, "", snap(l)
	}
	return nil, api.CodeNotFound, nil
}
