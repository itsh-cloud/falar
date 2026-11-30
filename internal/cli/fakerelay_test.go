package cli

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/pairing"
)

type appendFault int

const (
	appendFails       appendFault = iota + 1 // 503, nothing stored
	appendLosesAnswer                        // stored, then 503
	appendRefused                            // 400, nothing stored
	appendLimit                              // limit_reached, nothing stored
)

// cliRelay is an in-memory relay for the login and pairing flows, with a
// GitHub device flow beside it.
type cliRelay struct {
	t      *testing.T
	srv    *httptest.Server
	github *httptest.Server

	mu       sync.Mutex
	changed  chan struct{}
	account  string
	tokens   map[string]devicekey.ID
	links    []chain.Link
	state    *chain.State
	logins   int
	appended [][]byte // payloads of every append received
	faults   []appendFault
	before   func(r *cliRelay) // runs at the next append, under the lock
	pairings map[string]*api.PairingState
	joiners  map[string]devicekey.ID
	emailIDs map[string]string      // login ID to code
	answer   func(*api.LoginResult) // changes the next login answers
	slot     time.Duration          // pairing length; 0 is 10 minutes
	reads    int                    // pairing reads
	readNow  bool                   // pairing reads answer at once
	refuse   string                 // an error code every login answers
	padOffer bool                   // pairing reads with an offer carry a chain-sized grant
	recovery devicekey.Seed         // the recovery seed seed used
	onAppend func(chain.Link)       // runs at every append, under the lock
	cfg      api.Config             // the GET /v1/config answer
	terms    string                 // the terms version every login must carry; "" is none
	requests []loginReq             // every login request, in order
	ghTokens []string               // the device flow's tokens, in order
	ghUsed   map[string]bool        // tokens a login sent; the relay revokes each
}

// loginReq is one GitHub login or email finish the relay received.
type loginReq struct {
	token, loginID, code, terms string
}

const githubToken = "gho_test_9c2e"

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newCLIRelay(t *testing.T) *cliRelay {
	t.Helper()
	r := &cliRelay{t: t, changed: make(chan struct{}), account: randHex(16), tokens: map[string]devicekey.ID{},
		state: new(chain.State), pairings: map[string]*api.PairingState{}, joiners: map[string]devicekey.ID{}, emailIDs: map[string]string{},
		cfg: api.Config{GitHubClientID: "client-1", EmailLogin: true}, ghUsed: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+api.PathConfig, func(w http.ResponseWriter, _ *http.Request) {
		r.mu.Lock()
		cfg := r.cfg
		r.mu.Unlock()
		writeJSON(w, cfg)
	})
	mux.HandleFunc("POST "+api.PathLoginGitHub, r.loginGitHub)
	mux.HandleFunc("POST "+api.PathEmailStart, r.emailStart)
	mux.HandleFunc("POST "+api.PathEmailFinish, r.emailFinish)
	mux.HandleFunc("GET "+api.PathChain, r.auth(r.getChain))
	mux.HandleFunc("POST "+api.PathChain, r.auth(r.postChain))
	mux.HandleFunc("POST "+api.PathPairings, r.auth(r.startPairing))
	mux.HandleFunc("GET "+api.PathPairings+"/{id}", r.auth(r.getPairing))
	mux.HandleFunc("POST "+api.PathPairings+"/{id}/{step}", r.auth(r.pairingStep))
	r.srv = httptest.NewServer(mux)
	t.Cleanup(r.srv.Close)

	gh := http.NewServeMux()
	gh.HandleFunc("POST /login/device/code", func(w http.ResponseWriter, req *http.Request) {
		if req.FormValue("client_id") != "client-1" || req.FormValue("scope") != "user:email" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]any{"device_code": "dc", "user_code": "WDJB-MJHT", "verification_uri": "https://github.com/login/device",
			"expires_in": 900, "interval": 1})
	})
	gh.HandleFunc("POST /login/oauth/access_token", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		tok := githubToken
		if n := len(r.ghTokens); n > 0 {
			tok += "_" + strconv.Itoa(n+1)
		}
		r.ghTokens = append(r.ghTokens, tok)
		r.mu.Unlock()
		writeJSON(w, map[string]any{"access_token": tok, "token_type": "bearer", "scope": "user:email"})
	})
	r.github = httptest.NewServer(gh)
	t.Cleanup(r.github.Close)
	return r
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", api.ContentType)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", api.ContentType)
	w.WriteHeader(api.HTTPStatus(code))
	_ = json.NewEncoder(w).Encode(api.ErrorBody{Error: api.Error{Code: code}})
}

func (r *cliRelay) bump() {
	close(r.changed)
	r.changed = make(chan struct{})
}

func (r *cliRelay) register(w http.ResponseWriter, h api.DeviceHello, credential []byte, terms string) {
	if h.Verify(credential) != nil {
		writeErr(w, api.CodeUnauthorized)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refuse != "" {
		writeErr(w, r.refuse)
		return
	}
	if r.terms != "" && terms != r.terms {
		writeErr(w, api.CodeTermsRequired)
		return
	}
	r.logins++
	id := devicekey.IDFromSignKey(h.Sign)
	if _, active := r.state.Device(id); !active && r.everAddedLocked(id) {
		writeErr(w, api.CodeForbidden)
		return
	}
	tok := "fdt_" + base64.RawURLEncoding.EncodeToString([]byte(randHex(16)))
	r.tokens[tok] = id
	res := api.LoginResult{Account: r.account, DeviceID: id, DeviceToken: tok, HasChain: len(r.links) > 0, ChainSeq: r.state.Seq()}
	if r.answer != nil {
		r.answer(&res)
	}
	writeJSON(w, res)
}

func (r *cliRelay) loginGitHub(w http.ResponseWriter, req *http.Request) {
	var in api.GitHubLogin
	if api.Decode(req.Body, api.MaxLoginBody, &in) != nil {
		writeErr(w, api.CodeUnauthorized)
		return
	}
	r.mu.Lock()
	r.requests = append(r.requests, loginReq{token: in.GitHubToken, terms: in.Terms})
	valid := slices.Contains(r.ghTokens, in.GitHubToken) && !r.ghUsed[in.GitHubToken]
	r.ghUsed[in.GitHubToken] = true
	r.mu.Unlock()
	if !valid {
		writeErr(w, api.CodeUnauthorized)
		return
	}
	r.register(w, in.Device, api.GitHubCredential(in.GitHubToken), in.Terms)
}

func (r *cliRelay) emailStart(w http.ResponseWriter, req *http.Request) {
	var in api.EmailStart
	if api.Decode(req.Body, api.MaxLoginBody, &in) != nil {
		writeErr(w, api.CodeBadRequest)
		return
	}
	id := randHex(16)
	r.mu.Lock()
	r.emailIDs[id] = "31415926"
	r.mu.Unlock()
	writeJSON(w, api.EmailStarted{LoginID: id, ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(10 * time.Minute)})
}

func (r *cliRelay) emailFinish(w http.ResponseWriter, req *http.Request) {
	var in api.EmailFinish
	if api.Decode(req.Body, api.MaxLoginBody, &in) != nil {
		writeErr(w, api.CodeBadRequest)
		return
	}
	r.mu.Lock()
	r.requests = append(r.requests, loginReq{loginID: in.LoginID, code: in.Code, terms: in.Terms})
	code, ok := r.emailIDs[in.LoginID]
	r.mu.Unlock()
	if !ok || code != in.Code {
		writeErr(w, api.CodeInvalidCode)
		return
	}
	r.register(w, in.Device, api.EmailCredential(in.LoginID, in.Code), in.Terms)
}

func (r *cliRelay) auth(h func(http.ResponseWriter, *http.Request, devicekey.ID)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		const p = "Bearer "
		a := req.Header.Get("Authorization")
		r.mu.Lock()
		id, ok := r.tokens[a[min(len(p), len(a)):]]
		r.mu.Unlock()
		if !ok {
			writeErr(w, api.CodeUnauthorized)
			return
		}
		h(w, req, id)
	}
}

// everAddedLocked reports whether a link of the chain added id.
func (r *cliRelay) everAddedLocked(id devicekey.ID) bool {
	for _, l := range r.links {
		if b, err := l.Body(); err == nil && b.Device != nil && devicekey.IDFromSignKey(b.Device.Sign) == id {
			return true
		}
	}
	return false
}

// getChain serves the chain to every registered device, unpaired ones
// included.
func (r *cliRelay) getChain(w http.ResponseWriter, req *http.Request, _ devicekey.ID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	from, _ := strconv.ParseUint(req.URL.Query().Get(api.QueryFrom), 10, 64)
	p := api.ChainPage{Seq: r.state.Seq(), Head: r.state.Head()}
	if from < uint64(len(r.links)) {
		p.Links = slices.Clone(r.links[from:])
	}
	writeJSON(w, p)
}

func (r *cliRelay) postChain(w http.ResponseWriter, req *http.Request, _ devicekey.ID) {
	var a api.Append
	if api.Decode(req.Body, api.MaxAppendBody, &a) != nil {
		writeErr(w, api.CodeBadRequest)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.appended = append(r.appended, a.Link.Payload)
	if r.onAppend != nil {
		r.onAppend(a.Link)
	}
	if r.before != nil {
		hook := r.before
		r.before = nil
		hook(r)
	}
	var fault appendFault
	if len(r.faults) > 0 {
		fault, r.faults = r.faults[0], r.faults[1:]
	}
	switch fault {
	case appendFails:
		writeErr(w, api.CodeUnavailable)
		return
	case appendRefused:
		writeErr(w, api.CodeBadRequest)
		return
	case appendLimit:
		writeErr(w, api.CodeLimitReached)
		return
	}
	if a.Seq != uint64(len(r.links)) {
		writeErr(w, api.CodeChainConflict)
		return
	}
	if err := r.applyLocked(a.Link); err != nil {
		writeErr(w, api.CodeBadRequest)
		return
	}
	if fault == appendLosesAnswer {
		writeErr(w, api.CodeUnavailable)
		return
	}
	writeJSON(w, api.Appended{Seq: r.state.Seq(), Head: r.state.Head()})
}

func (r *cliRelay) applyLocked(l chain.Link) error {
	if err := r.state.Apply(l, time.Now()); err != nil {
		return err
	}
	r.links = append(r.links, l)
	if b, err := l.Body(); err == nil && b.Type == chain.TypeRevoke {
		for tok, id := range r.tokens {
			if id == *b.Target {
				delete(r.tokens, tok)
			}
		}
	}
	r.bump()
	return nil
}

// seed gives the account a chain started by first.
func (r *cliRelay) seed(first *devicekey.Signer) {
	r.t.Helper()
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		r.t.Fatal(err)
	}
	seed, _ := devicekey.NewSeed()
	g, err := chain.NewGenesis(r.account, first, enc.Public(), "alpha", devicekey.NewSigner(seed), time.Now())
	if err != nil {
		r.t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recovery = seed
	if err := r.applyLocked(g); err != nil {
		r.t.Fatal(err)
	}
}

func (r *cliRelay) startPairing(w http.ResponseWriter, req *http.Request, dev devicekey.ID) {
	var in api.PairingStart
	if api.Decode(req.Body, api.MaxPairingBody, &in) != nil {
		writeErr(w, api.CodeBadRequest)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, active := r.state.Device(dev); active {
		writeErr(w, api.CodeForbidden)
		return
	}
	id := randHex(16)
	slot := r.slot
	if slot == 0 {
		slot = 10 * time.Minute
	}
	exp := time.Now().UTC().Truncate(time.Second).Add(slot)
	c := in.Commit
	r.pairings[id] = &api.PairingState{ID: id, State: api.PairingCommitted, Commit: &c, ExpiresAt: exp}
	r.joiners[id] = dev
	r.bump()
	writeJSON(w, api.PairingCreated{ID: id, ExpiresAt: exp})
}

func (r *cliRelay) getPairing(w http.ResponseWriter, req *http.Request, _ devicekey.ID) {
	wait, _ := strconv.Atoi(req.URL.Query().Get(api.QueryWait))
	r.mu.Lock()
	r.reads++
	if r.readNow {
		wait = 0
	}
	deadline := time.After(time.Duration(wait) * time.Second)
	p, ok := r.pairings[req.PathValue("id")]
	if !ok {
		r.mu.Unlock()
		writeErr(w, api.CodeNotFound)
		return
	}
	start := p.State
	for p.State == start && wait > 0 {
		ch := r.changed
		r.mu.Unlock()
		select {
		case <-ch:
		case <-deadline:
			wait = 0
		case <-req.Context().Done():
			return
		}
		r.mu.Lock()
	}
	st := *p
	if r.padOffer && st.Offer != nil {
		st.Grant = &pairing.Grant{Sealed: make([]byte, 200<<10), Sig: make([]byte, 64)}
	}
	r.mu.Unlock()
	writeJSON(w, st)
}

func (r *cliRelay) pairingStep(w http.ResponseWriter, req *http.Request, _ devicekey.ID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.pairings[req.PathValue("id")]
	if !ok {
		writeErr(w, api.CodeNotFound)
		return
	}
	switch req.PathValue("step") {
	case api.StepReveal:
		var in api.PairingReveal
		if api.Decode(req.Body, api.MaxPairingBody, &in) != nil {
			writeErr(w, api.CodeBadRequest)
			return
		}
		p.Reveal, p.State = &in.Reveal, api.PairingRevealed
	case api.StepAbort:
		p.State = api.PairingAborted
	default:
		writeErr(w, api.CodeNotFound)
		return
	}
	r.bump()
	w.WriteHeader(http.StatusNoContent)
}

// pairingWith waits for a pairing in state and returns a copy; an empty ID
// when none gets there.
func (r *cliRelay) pairingWith(state string) (string, api.PairingState) {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		for id, p := range r.pairings {
			if p.State == state {
				st := *p
				r.mu.Unlock()
				return id, st
			}
		}
		r.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	return "", api.PairingState{}
}

func (r *cliRelay) setPairing(id string, f func(*api.PairingState)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(r.pairings[id])
	r.bump()
}

// approveAs plays the approving device: it offers, waits for the reveal,
// passes the SAS to typeCode, and when the joiner typed it right adds the
// joiner and sends the grant.
func (r *cliRelay) approveAs(by *devicekey.Signer, typed func(sas string) string) {
	go func() {
		id, st := r.pairingWith(api.PairingCommitted)
		if id == "" {
			return
		}
		r.mu.Lock()
		state := r.state.Clone()
		r.mu.Unlock()
		ap, offer, err := pairing.NewApprover(by, pairing.Identity{Sign: by.PublicKey(), Name: "alpha"}, state, *st.Commit)
		if err != nil {
			r.t.Error(err)
			return
		}
		r.setPairing(id, func(p *api.PairingState) { p.Offer, p.State = &offer, api.PairingOffered })
		if _, st = r.pairingWith(api.PairingRevealed); st.Reveal == nil {
			return
		}
		sas, err := ap.Check(*st.Reveal)
		if err != nil {
			r.t.Error(err)
			return
		}
		if typed(sas) != sas {
			return
		}
		r.mu.Lock()
		cur := r.state.Clone()
		r.mu.Unlock()
		add, err := ap.AddLink(cur, time.Now())
		if err != nil {
			r.t.Error(err)
			return
		}
		r.mu.Lock()
		err = r.applyLocked(add)
		links := slices.Clone(r.links)
		r.mu.Unlock()
		if err != nil {
			r.t.Error(err)
			return
		}
		g, err := ap.Grant(links, time.Now())
		if err != nil {
			r.t.Error(err)
			return
		}
		r.setPairing(id, func(p *api.PairingState) { p.Grant, p.State = &g, api.PairingGranted })
	}()
}

// appendBy appends the link by builds from b, as another device would.
func (r *cliRelay) appendBy(by *devicekey.Signer, b chain.Body) chain.Link {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	l, err := chain.Append(r.state, by, b, time.Now())
	if err == nil {
		err = r.applyLocked(l)
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return l
}

// abortNext aborts the next pairing that opens, as an approver at its
// machine limit does.
func (r *cliRelay) abortNext() {
	go func() {
		if id, _ := r.pairingWith(api.PairingCommitted); id != "" {
			r.setPairing(id, func(p *api.PairingState) { p.State = api.PairingAborted })
		}
	}()
}

// approveUntilSAS plays an approving device up to the SAS: it offers from
// state, waits for the reveal and passes the SAS to typed. Then it runs
// then with the add link it would append, and aborts the pairing.
func (r *cliRelay) approveUntilSAS(by *devicekey.Signer, state *chain.State, typed func(sas string), then func(add chain.Link)) {
	go func() {
		id, st := r.pairingWith(api.PairingCommitted)
		if id == "" {
			return
		}
		ap, offer, err := pairing.NewApprover(by, pairing.Identity{Sign: by.PublicKey(), Name: "alpha"}, state, *st.Commit)
		if err != nil {
			r.t.Error(err)
			return
		}
		r.setPairing(id, func(p *api.PairingState) { p.Offer, p.State = &offer, api.PairingOffered })
		if _, st = r.pairingWith(api.PairingRevealed); st.Reveal == nil {
			return
		}
		sas, err := ap.Check(*st.Reveal)
		if err != nil {
			r.setPairing(id, func(p *api.PairingState) { p.State = api.PairingAborted })
			return
		}
		typed(sas)
		add, err := ap.AddLink(state, time.Now())
		if err != nil {
			r.t.Error(err)
			return
		}
		then(add)
		r.setPairing(id, func(p *api.PairingState) { p.State = api.PairingAborted })
	}()
}

func (r *cliRelay) loginCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.logins
}
