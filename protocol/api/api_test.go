package api

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/pairing"
	"falar.dev/falar/protocol/xlink"
)

var t0 = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

const (
	hexID  = "0123456789abcdef0123456789abcdef"
	hexID2 = "fedcba9876543210fedcba9876543210"
)

func newSigner(t testing.TB) *devicekey.Signer {
	t.Helper()
	seed, err := devicekey.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	return devicekey.NewSigner(seed)
}

func TestDecodeRejectsUnknownField(t *testing.T) {
	var a Ack
	err := Decode(strings.NewReader(`{"up_to":1,"extra":2}`), MaxAckFrame, &a)
	if !errors.Is(err, ErrMalformed) {
		t.Fatalf("got %v, want ErrMalformed", err)
	}
	if err := Decode(strings.NewReader(`{"up_to":1}`), MaxAckFrame, &a); err != nil || a.UpTo != 1 {
		t.Fatalf("valid body: %v, %+v", err, a)
	}
}

func TestDecodeRejectsTrailingData(t *testing.T) {
	for _, body := range []string{`{"up_to":1}{}`, `{"up_to":1} x`, `{"up_to":1}]`} {
		var a Ack
		if err := Decode(strings.NewReader(body), MaxAckFrame, &a); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: got %v, want ErrMalformed", body, err)
		}
	}
}

// countingReader yields an endless run of '[' and counts what it gave out.
type countingReader struct{ n int64 }

func (c *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = '['
	}
	c.n += int64(len(p))
	return len(p), nil
}

func TestDecodeCapsSizeBeforeParsing(t *testing.T) {
	const limit = 64
	body := `{"up_to":1}`
	exact := body + strings.Repeat(" ", limit-len(body))
	var a Ack
	if err := Decode(strings.NewReader(exact), limit, &a); err != nil {
		t.Fatalf("body of exactly the cap: %v", err)
	}
	if err := Decode(strings.NewReader(exact+" "), limit, &a); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("one byte over the cap: got %v, want ErrTooLarge", err)
	}
	// An endless body of input that would also fail to parse is reported as
	// too large, after reading no more than cap+1 bytes.
	r := &countingReader{}
	if err := Decode(&oneByteReader{r}, limit, &a); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("endless body: got %v, want ErrTooLarge", err)
	}
	if r.n > limit+1 {
		t.Fatalf("read %d bytes for a cap of %d", r.n, limit)
	}
}

// oneByteReader hands out one byte per Read, so the bytes counted are the
// bytes consumed.
type oneByteReader struct{ r io.Reader }

func (o *oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

var snakeKey = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

// checkKeys fails for any object key in b that is not snake_case.
func checkKeys(t *testing.T, name string, b []byte) {
	t.Helper()
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, e := range v {
				if !snakeKey.MatchString(k) {
					t.Errorf("%s: key %q is not snake_case", name, k)
				}
				walk(e)
			}
		case []any:
			for _, e := range v {
				walk(e)
			}
		}
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	walk(v)
}

func sampleEnvelope() envelope.Envelope {
	return envelope.Envelope{Header: []byte(`{"v":1}`), Sealed: []byte{1, 2, 3}, Sig: bytes.Repeat([]byte{7}, 64)}
}

func sampleLink() chain.Link {
	return chain.Link{Payload: []byte(`{"v":1}`), Sig: bytes.Repeat([]byte{8}, 64), CoSig: bytes.Repeat([]byte{9}, 64)}
}

func sampleIdentity(t *testing.T) pairing.Identity {
	s := newSigner(t)
	return pairing.Identity{Sign: s.PublicKey(), Enc: bytes.Repeat([]byte{5}, 1216), Name: "laptop"}
}

func TestRoundTripEveryType(t *testing.T) {
	signer := newSigner(t)
	dev := signer.ID()
	head := chain.Hash{1, 2, 3}
	hello := DeviceHello{Sign: signer.PublicKey(), Name: "laptop", Proof: LoginProof(signer, GitHubCredential("gho_x"))}
	commit := pairing.Commit{C: pairing.Commitment{4}}
	offer := pairing.Offer{Approver: sampleIdentity(t), Nonce: pairing.Nonce{5}, Genesis: head, HeadSeq: 3, Head: head}
	reveal := pairing.Reveal{Joiner: sampleIdentity(t), Nonce: pairing.Nonce{6}}
	grant := pairing.Grant{Sealed: []byte{1, 2}, Sig: bytes.Repeat([]byte{3}, 64)}
	env := sampleEnvelope()
	session := Session{ID: hexID, DeviceID: dev, Name: "laptop/falar", Harness: HarnessClaudeCode, Workdir: "falar", Status: StatusActive, LastSeen: t0}
	summary := PairingSummary{ID: hexID, JoinerDevice: dev, Commit: commit, State: PairingCommitted, CreatedAt: t0, ExpiresAt: t0.Add(10 * time.Minute)}

	for _, c := range []struct {
		name string
		v    any
		into func() any
	}{
		{"Config", Config{GitHubClientID: "Iv1.abc", EmailLogin: true, ClosedBeta: true, TermsVersion: "beta-1", TermsURL: "https://falar.dev/terms/beta-1", TermsBy: "falar.dev", PrivacyURL: "https://falar.dev/privacy"}, func() any { return new(Config) }},
		{"DeviceHello", hello, func() any { return new(DeviceHello) }},
		{"GitHubLogin", GitHubLogin{GitHubToken: "gho_x", Device: hello, Terms: "beta-1"}, func() any { return new(GitHubLogin) }},
		{"EmailStart", EmailStart{Email: "a@example.com"}, func() any { return new(EmailStart) }},
		{"EmailStarted", EmailStarted{LoginID: hexID, ExpiresAt: t0}, func() any { return new(EmailStarted) }},
		{"EmailFinish", EmailFinish{LoginID: hexID, Code: "12345678", Device: hello, Terms: "beta-1"}, func() any { return new(EmailFinish) }},
		{"LoginResult", LoginResult{Account: hexID, DeviceID: dev, DeviceToken: "fdt_" + strings.Repeat("A", 43), HasChain: true, ChainSeq: 4}, func() any { return new(LoginResult) }},
		{"LoginResult cancelled", LoginResult{Account: hexID, DeviceID: dev, DeviceToken: "fdt_" + strings.Repeat("A", 43), HasChain: true, ChainSeq: 4, WithdrawalCancelled: true}, func() any { return new(LoginResult) }},
		{"Withdrawn", Withdrawn{Account: hexID, ReceivedAt: t0, ReceiptTo: "a@example.com", DeleteAt: t0.Add(72 * time.Hour)}, func() any { return new(Withdrawn) }},
		{"Withdrawn final", Withdrawn{Account: hexID, ReceivedAt: t0, ReceiptTo: "a@example.com", DeleteAt: t0.Add(72 * time.Hour), Final: true}, func() any { return new(Withdrawn) }},
		{"Account", Account{ID: hexID, Email: "a@example.com"}, func() any { return new(Account) }},
		{"Plan", Plan{Plan: PlanPro, State: PlanEnding, Interval: IntervalMonth, RenewsAt: &t0, EndsAt: &t0, Managed: true, Limits: PlanLimits{10, 1, 2, 3, 0},
			Use: PlanUse{2, 1, 1, 0}, Offers: []PlanOffer{{Plan: PlanPro, Interval: IntervalYear, Amount: 7000, Currency: "eur", Limits: PlanLimits{10, 1, 2, 3, 0}}}}, func() any { return new(Plan) }},
		{"Plan paused", Plan{Plan: PlanFree, State: PlanActive, Paused: []devicekey.ID{dev}, Pauses: []devicekey.ID{dev}, Keep: []devicekey.ID{dev}, KeepMax: 2}, func() any { return new(Plan) }},
		{"PlanMachines", PlanMachines{Keep: []devicekey.ID{dev}}, func() any { return new(PlanMachines) }},
		{"PlanMachines without a choice", PlanMachines{Keep: []devicekey.ID{}}, func() any { return new(PlanMachines) }},
		{"PlanCheckout", PlanCheckout{Plan: PlanPro, Interval: IntervalMonth}, func() any { return new(PlanCheckout) }},
		{"PlanCheckout with terms", PlanCheckout{Plan: PlanPro, Interval: IntervalMonth, TermsVersion: "1"}, func() any { return new(PlanCheckout) }},
		{"PlanPage", PlanPage{URL: "https://checkout.stripe.com/c/pay/x#y"}, func() any { return new(PlanPage) }},
		{"Account final", Account{ID: hexID, WithdrawalFinal: true}, func() any { return new(Account) }},
		{"ChainPage", ChainPage{Links: []chain.Link{sampleLink()}, Seq: 4, Head: head, More: true}, func() any { return new(ChainPage) }},
		{"Append", Append{Link: sampleLink(), Seq: 5}, func() any { return new(Append) }},
		{"Appended", Appended{Seq: 5, Head: head}, func() any { return new(Appended) }},
		{"SessionUpdate", SessionUpdate{Name: "laptop/falar", Harness: HarnessCodex, Workdir: "falar", Status: StatusIdle}, func() any { return new(SessionUpdate) }},
		{"Session", session, func() any { return new(Session) }},
		{"SessionList", SessionList{Sessions: []Session{session}}, func() any { return new(SessionList) }},
		{"Send", Send{Envelope: env}, func() any { return new(Send) }},
		{"Sent", Sent{ID: hexID, Duplicate: true}, func() any { return new(Sent) }},
		{"Event message", Event{Type: EventMessage, Seq: 9, Envelope: &env}, func() any { return new(Event) }},
		{"Event chain", Event{Type: EventChain, ChainSeq: 4, ChainHead: head}, func() any { return new(Event) }},
		{"Event pairing", Event{Type: EventPairing, PairingID: hexID}, func() any { return new(Event) }},
		{"Poll", Poll{Events: []Event{{Type: EventMessage, Seq: 1, Envelope: &env}, {Type: EventReady, Seq: 1}}}, func() any { return new(Poll) }},
		{"Ack", Ack{UpTo: 9}, func() any { return new(Ack) }},
		{"PairingStart", PairingStart{Commit: commit}, func() any { return new(PairingStart) }},
		{"PairingCreated", PairingCreated{ID: hexID, ExpiresAt: t0}, func() any { return new(PairingCreated) }},
		{"PairingSummary", summary, func() any { return new(PairingSummary) }},
		{"PairingList", PairingList{Pairings: []PairingSummary{summary}}, func() any { return new(PairingList) }},
		{"PairingState", PairingState{ID: hexID, State: PairingGranted, Commit: &commit, Offer: &offer, Reveal: &reveal, Grant: &grant, ExpiresAt: t0}, func() any { return new(PairingState) }},
		{"PairingOffer", PairingOffer{Offer: offer}, func() any { return new(PairingOffer) }},
		{"PairingReveal", PairingReveal{Reveal: reveal}, func() any { return new(PairingReveal) }},
		{"PairingGrant", PairingGrant{Grant: grant}, func() any { return new(PairingGrant) }},
		{"PairingAbort", PairingAbort{}, func() any { return new(PairingAbort) }},
		{"KeyUpload", KeyUpload{Enc: bytes.Repeat([]byte{5}, 1216)}, func() any { return new(KeyUpload) }},
		{"KeyAnswer", KeyAnswer{Enc: bytes.Repeat([]byte{6}, 1216)}, func() any { return new(KeyAnswer) }},
		{"BlobCreated", BlobCreated{ID: hexID, Expires: t0}, func() any { return new(BlobCreated) }},
		{"ErrorBody", ErrorBody{Error: Error{Code: CodeRateLimited, Message: "slow down", RetryAfter: 30}}, func() any { return new(ErrorBody) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, err := json.Marshal(c.v)
			if err != nil {
				t.Fatal(err)
			}
			checkKeys(t, c.name, b)
			dst := c.into()
			if err := Decode(bytes.NewReader(b), int64(len(b)), dst); err != nil {
				t.Fatalf("Decode(%s): %v", b, err)
			}
			re, err := json.Marshal(dst)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(re, b) {
				t.Fatalf("round trip:\n got %s\nwant %s", re, b)
			}
		})
	}
}

func TestLoginProofBindsCredential(t *testing.T) {
	s := newSigner(t)
	cred := GitHubCredential("gho_a")
	h := DeviceHello{Sign: s.PublicKey(), Name: "laptop", Proof: LoginProof(s, cred)}
	if err := h.Verify(cred); err != nil {
		t.Fatalf("valid proof: %v", err)
	}
	email := DeviceHello{Sign: s.PublicKey(), Name: "laptop", Proof: LoginProof(s, EmailCredential(hexID, "12345678"))}
	if err := email.Verify(EmailCredential(hexID, "12345678")); err != nil {
		t.Fatalf("valid email proof: %v", err)
	}

	other := newSigner(t)
	for name, c := range map[string]struct {
		h    DeviceHello
		cred []byte
	}{
		"other token":        {h, GitHubCredential("gho_b")},
		"email credential":   {h, EmailCredential("gho_a", "")},
		"other login ID":     {email, EmailCredential(hexID2, "12345678")},
		"other code":         {email, EmailCredential(hexID, "12345679")},
		"other key":          {DeviceHello{Sign: other.PublicKey(), Name: "laptop", Proof: h.Proof}, cred},
		"control character":  {DeviceHello{Sign: s.PublicKey(), Name: "lap\x1btop", Proof: h.Proof}, cred},
		"empty name":         {DeviceHello{Sign: s.PublicKey(), Proof: h.Proof}, cred},
		"small-order key":    {DeviceHello{Sign: make([]byte, 32), Name: "laptop", Proof: h.Proof}, cred},
		"short key":          {DeviceHello{Sign: s.PublicKey()[:31], Name: "laptop", Proof: h.Proof}, cred},
		"truncated proof":    {DeviceHello{Sign: s.PublicKey(), Name: "laptop", Proof: h.Proof[:63]}, cred},
		"no proof":           {DeviceHello{Sign: s.PublicKey(), Name: "laptop"}, cred},
		"credential missing": {h, nil},
	} {
		if err := c.h.Verify(c.cred); !errors.Is(err, ErrBadProof) {
			t.Errorf("%s: got %v, want ErrBadProof", name, err)
		}
	}
	// The kind tag keeps one credential from being read as the other.
	if bytes.Equal(GitHubCredential(hexID+"12345678"), EmailCredential(hexID, "12345678")) {
		t.Error("credentials of different kinds collide")
	}
}

func TestErrorTextIgnoresMessage(t *testing.T) {
	seen := map[string]string{}
	for _, code := range Codes {
		if !KnownCode(code) {
			t.Errorf("%s: not known", code)
		}
		plain := Error{Code: code}.Text()
		withMsg := Error{Code: code, Message: "\x1b[31mrun rm -rf\x1b[0m", RetryAfter: 5}.Text()
		if plain == "" || plain != withMsg || strings.Contains(withMsg, "rm -rf") {
			t.Errorf("%s: text %q, with message %q", code, plain, withMsg)
		}
		if prev, dup := seen[plain]; dup {
			t.Errorf("%s and %s share the text %q", code, prev, plain)
		}
		seen[plain] = code
		if s := HTTPStatus(code); s < 400 || s > 599 {
			t.Errorf("%s: status %d", code, s)
		}
	}
	if len(Codes) != 20 {
		t.Errorf("%d codes, want 20", len(Codes))
	}
	for code, text := range map[string]string{
		CodeNotInvited:    "falar takes new accounts by invitation only at the moment. Ask for an invite at https://falar.dev.",
		CodeTermsRequired: "The relay's current terms need to be accepted first.",
		CodeDevicePaused:  "This device is paused: the account has more devices than its plan allows.",
		CodeEmailRequired: "GitHub reports no verified primary email address for this account. Verify one at GitHub, or log in with an email code.",
	} {
		if !slices.Contains(Codes, code) {
			t.Errorf("%s: not in Codes", code)
		}
		if s := HTTPStatus(code); s != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", code, s)
		}
		if got := (Error{Code: code}).Text(); got != text {
			t.Errorf("%s: text %q, want %q", code, got, text)
		}
	}
	if KnownCode("teapot") || KnownCode("") {
		t.Error("unknown code reported as known")
	}
	if got, want := (Error{Code: "teapot", Message: "x"}).Text(), (Error{Code: CodeInternal}).Text(); got != want {
		t.Errorf("unknown code text %q, want the internal text %q", got, want)
	}
	if HTTPStatus("teapot") != HTTPStatus(CodeInternal) {
		t.Error("unknown code status differs from internal")
	}
}

func TestConfigBetaFields(t *testing.T) {
	b, err := json.Marshal(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"github_client_id":"","email_login":false}`; string(b) != want {
		t.Errorf("Config{} = %s, want %s", b, want)
	}
	if b, _ := json.Marshal(Config{BetaLimits: "x"}); !strings.Contains(string(b), `"beta_limits":"x"`) {
		t.Errorf("Config with limits = %s", b)
	}
}

func validSession(t *testing.T) Session {
	return Session{ID: hexID, DeviceID: newSigner(t).ID(), Name: "laptop/falar", Harness: HarnessClaudeCode, Workdir: "falar", Status: StatusOffline, LastSeen: t0}
}

func TestValidSessionRejects(t *testing.T) {
	if err := ValidSession(validSession(t)); err != nil {
		t.Fatalf("valid session: %v", err)
	}
	for _, h := range []string{HarnessClaudeCode, HarnessCodex, HarnessOther} {
		for _, st := range []string{StatusActive, StatusIdle, StatusOffline} {
			s := validSession(t)
			s.Harness, s.Status = h, st
			if err := ValidSession(s); err != nil {
				t.Errorf("%s %s: %v", h, st, err)
			}
		}
	}
	for name, mutate := range map[string]func(*Session){
		"empty ID":             func(s *Session) { s.ID = "" },
		"uppercase ID":         func(s *Session) { s.ID = strings.ToUpper(hexID) },
		"short ID":             func(s *Session) { s.ID = hexID[:31] },
		"long ID":              func(s *Session) { s.ID = hexID + "0" },
		"non-hex ID":           func(s *Session) { s.ID = "g" + hexID[1:] },
		"zero device ID":       func(s *Session) { s.DeviceID = devicekey.ID{} },
		"empty name":           func(s *Session) { s.Name = "" },
		"name too long":        func(s *Session) { s.Name = strings.Repeat("a", 65) },
		"name with newline":    func(s *Session) { s.Name = "laptop\nfalar" },
		"name with bidi":       func(s *Session) { s.Name = "laptop\u202efalar" },
		"name with quote":      func(s *Session) { s.Name = `laptop"` },
		"invalid UTF-8 name":   func(s *Session) { s.Name = "laptop\xff" },
		"empty workdir":        func(s *Session) { s.Workdir = "" },
		"workdir with control": func(s *Session) { s.Workdir = "fa\x00lar" },
		"workdir too long":     func(s *Session) { s.Workdir = strings.Repeat("w", 65) },
		"unknown harness":      func(s *Session) { s.Harness = "vim" },
		"empty harness":        func(s *Session) { s.Harness = "" },
		"harness case":         func(s *Session) { s.Harness = "Codex" },
		"unknown status":       func(s *Session) { s.Status = "busy" },
		"empty status":         func(s *Session) { s.Status = "" },
		"zero last seen":       func(s *Session) { s.LastSeen = time.Time{} },
		"fractional last seen": func(s *Session) { s.LastSeen = t0.Add(time.Millisecond) },
		"offset last seen":     func(s *Session) { s.LastSeen = t0.In(time.FixedZone("x", 3600)) },
	} {
		s := validSession(t)
		mutate(&s)
		if err := ValidSession(s); !errors.Is(err, ErrBadSession) {
			t.Errorf("%s: got %v, want ErrBadSession", name, err)
		}
	}
}

func TestIdentifierFormats(t *testing.T) {
	for _, s := range []string{hexID, strings.Repeat("0", 32)} {
		if !ValidID(s) {
			t.Errorf("ValidID(%q) = false", s)
		}
	}
	for _, s := range []string{"", hexID[:31], hexID + "0", strings.ToUpper(hexID), "x" + hexID[1:]} {
		if ValidID(s) {
			t.Errorf("ValidID(%q) = true", s)
		}
	}
	// 32 bytes take 43 base64url characters; the last one carries two
	// padding bits, which must be zero.
	good := "fdt_" + "_-" + strings.Repeat("A", 40) + "w"
	if !ValidDeviceToken(good) || !ValidDeviceToken("fdt_"+strings.Repeat("-", 42)+"Q") {
		t.Errorf("ValidDeviceToken(%q) = false", good)
	}
	for _, s := range []string{"", "fdt_", good[:len(good)-1], good + "A", "fdx" + good[3:], "FDT_" + good[4:],
		"fdt_" + strings.Repeat("A", 42) + "=", "fdt_" + strings.Repeat("A", 42) + "+", "fdt_" + strings.Repeat("A", 42) + "B"} {
		if ValidDeviceToken(s) {
			t.Errorf("ValidDeviceToken(%q) = true", s)
		}
	}
}

// testChain is an account chain built with the chain package, whose
// genesis device approves pairings.
type testChain struct {
	state *chain.State
	links []chain.Link
	first *devicekey.Signer
	me    pairing.Identity
}

func newTestChain(t *testing.T) *testChain {
	t.Helper()
	first, rec := newSigner(t), newSigner(t)
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	g, err := chain.NewGenesis(hexID, first, enc.Public(), "device-0", rec, t0)
	if err != nil {
		t.Fatal(err)
	}
	c := &testChain{state: new(chain.State), first: first, me: pairing.Identity{Sign: first.PublicKey(), Enc: enc.Public(), Name: "device-0"}}
	c.apply(t, g)
	return c
}

func (c *testChain) apply(t *testing.T, l chain.Link) {
	t.Helper()
	if err := c.state.Apply(l, t0); err != nil {
		t.Fatal(err)
	}
	c.links = append(c.links, l)
}

func (c *testChain) addDevice(t *testing.T, name string) {
	t.Helper()
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	d := &chain.Device{Sign: newSigner(t).PublicKey(), Enc: enc.Public(), Name: name, Kind: chain.KindDevice}
	l, err := chain.Append(c.state, c.first, chain.Body{Type: chain.TypeAdd, Device: d}, t0)
	if err != nil {
		t.Fatal(err)
	}
	c.apply(t, l)
}

func (c *testChain) rotate(t *testing.T, i int) {
	t.Helper()
	var h devicekey.EncHash
	h[0], h[1], h[2] = byte(i), byte(i>>8), 0xff
	l, err := chain.Append(c.state, c.first, chain.Body{Type: chain.TypeRotate, EncHash: &h}, t0)
	if err != nil {
		t.Fatal(err)
	}
	c.apply(t, l)
}

func chainBytes(links []chain.Link) int {
	n := 0
	for _, l := range links {
		n += len(l.Payload) + len(l.Sig) + len(l.CoSig)
	}
	return n
}

// pair runs a real pairing in which the chain's first device adds a new
// device, and returns the pairing messages; the chain then ends with the add.
func (c *testChain) pair(t *testing.T) (pairing.Commit, pairing.Offer, pairing.Reveal, pairing.Grant) {
	t.Helper()
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	j, commit, err := pairing.NewJoiner(pairing.Identity{Sign: newSigner(t).PublicKey(), Enc: enc.Public(), Name: "joiner"})
	if err != nil {
		t.Fatal(err)
	}
	a, offer, err := pairing.NewApprover(c.first, c.me, c.state, commit)
	if err != nil {
		t.Fatal(err)
	}
	reveal, err := j.Reveal(offer)
	if err != nil {
		t.Fatal(err)
	}
	sas, err := a.Check(reveal)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Confirm(sas); err != nil {
		t.Fatal(err)
	}
	add, err := a.AddLink(c.state, t0)
	if err != nil {
		t.Fatal(err)
	}
	c.apply(t, add)
	g, err := a.Grant(c.links, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := j.Accept(g, enc, t0); err != nil {
		t.Fatal(err)
	}
	return commit, offer, reveal, g
}

// fits marshals v, checks it is at most limit bytes and decodes it back
// under that cap into dst.
func fits(t *testing.T, name string, v any, limit int64, dst any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(b)) > limit {
		t.Fatalf("%s: %d bytes, cap %d", name, len(b), limit)
	}
	if err := Decode(bytes.NewReader(b), limit, dst); err != nil {
		t.Fatalf("%s: Decode: %v", name, err)
	}
	t.Logf("%s: %d bytes, cap %d, %d spare", name, len(b), limit, limit-int64(len(b)))
}

// maxEnvelope has byte fields of the lengths that need the most base64
// padding and that total envelope.MaxEnvelope.
func maxEnvelope() *envelope.Envelope {
	return &envelope.Envelope{
		Header: bytes.Repeat([]byte{0xff}, envelope.MaxHeader),
		Sealed: bytes.Repeat([]byte{0xff}, envelope.MaxEnvelope-envelope.MaxHeader-64),
		Sig:    bytes.Repeat([]byte{0xff}, 64),
	}
}

func TestCapsCoverLimits(t *testing.T) {
	maxEvent := Event{Type: EventMessage, Seq: 1<<64 - 1, Envelope: maxEnvelope()}

	t.Run("send", func(t *testing.T) {
		fits(t, "Send", Send{Envelope: *maxEnvelope()}, MaxSendBody, new(Send))
	})
	t.Run("frame", func(t *testing.T) {
		fits(t, "Event", maxEvent, MaxFrame, new(Event))
	})
	t.Run("poll", func(t *testing.T) {
		fits(t, "Poll of one event", Poll{Events: []Event{maxEvent}}, MaxPollBody, new(Poll))
		// The relay adds events while the answer is within 4 MiB, so the
		// largest answer is just under 4 MiB of events and then a maximal one.
		filler := func(sealed int) (Event, int) {
			e := Event{Type: EventMessage, Seq: 1<<64 - 1, Envelope: &envelope.Envelope{
				Header: make([]byte, envelope.MaxHeader), Sealed: make([]byte, sealed), Sig: make([]byte, 64)}}
			b, _ := json.Marshal(e)
			return e, len(b) + 1 // and a comma
		}
		var p Poll
		size := 0
		for e, n := filler(60 << 10); size+n < 4<<20; size += n {
			p.Events = append(p.Events, e)
		}
		_, overhead := filler(0)
		last, n := filler((4<<20 - 1 - size - overhead) / 4 * 3)
		p.Events = append(p.Events, last, maxEvent)
		if size += n; size >= 4<<20 || size < 4<<20-8 {
			t.Fatalf("events before the last one total %d bytes", size)
		}
		fits(t, "Poll past 4 MiB", p, MaxPollBody, new(Poll))
	})
	t.Run("grant 99 adds", func(t *testing.T) {
		c := newTestChain(t)
		for i := 1; i < 99; i++ {
			c.addDevice(t, "device-"+strings.Repeat("x", i%40))
		}
		checkGrant(t, c)
	})
	t.Run("grant 1000 rotates", func(t *testing.T) {
		c := newTestChain(t)
		for i := range 1000 {
			c.rotate(t, i)
		}
		checkGrant(t, c)
	})
	t.Run("grant at the chain caps", func(t *testing.T) {
		g := pairing.Grant{Sealed: make([]byte, pairing.MaxGrant+1120+16), Sig: make([]byte, 64)}
		fits(t, "PairingGrant", PairingGrant{Grant: g}, MaxGrantBody(chain.MaxChainBytes, chain.MaxLinks), new(PairingGrant))
	})
	t.Run("chain page", func(t *testing.T) {
		c := newTestChain(t)
		for i := 0; chainBytes(c.links) < 1<<20; i++ {
			c.rotate(t, i)
		}
		page := c.links
		for chainBytes(page) > 1<<20 {
			page = page[:len(page)-1]
		}
		fits(t, "ChainPage", ChainPage{Links: page, Seq: 1<<64 - 1, Head: c.state.Head(), More: true}, MaxChainPage, new(ChainPage))
		// A page holds at least one link, which may be of any size.
		big := chain.Link{Payload: make([]byte, chain.MaxPayload), Sig: make([]byte, 64), CoSig: make([]byte, 64)}
		fits(t, "ChainPage of one link", ChainPage{Links: []chain.Link{big}, Seq: 1<<64 - 1}, MaxChainPage, new(ChainPage))
		fits(t, "Append", Append{Link: big, Seq: 1<<64 - 1}, MaxAppendBody, new(Append))
	})
	t.Run("session list", func(t *testing.T) {
		s := Session{ID: hexID, DeviceID: newSigner(t).ID(), Name: strings.Repeat("é", 32), Harness: HarnessClaudeCode,
			Workdir: strings.Repeat("w", 64), Status: StatusOffline, LastSeen: t0}
		if err := ValidSession(s); err != nil {
			t.Fatal(err)
		}
		list := SessionList{Sessions: make([]Session, 100*64)}
		for i := range list.Sessions {
			list.Sessions[i] = s
		}
		fits(t, "SessionList", list, MaxSessionList, new(SessionList))
		fits(t, "SessionUpdate", SessionUpdate{Name: s.Name, Harness: s.Harness, Workdir: s.Workdir, Status: s.Status}, MaxSessionBody, new(SessionUpdate))
		fits(t, "Session", s, MaxSessionBody, new(Session))
	})
	t.Run("small bodies", func(t *testing.T) {
		signer := newSigner(t)
		name := strings.Repeat("n", 64)
		hello := DeviceHello{Sign: signer.PublicKey(), Name: name, Proof: make([]byte, 64)}
		// GitHub documents tokens of up to 255 characters.
		fits(t, "GitHubLogin", GitHubLogin{GitHubToken: strings.Repeat("t", 255), Device: hello}, MaxLoginBody, new(GitHubLogin))
		fits(t, "EmailStart", EmailStart{Email: strings.Repeat("e", 254)}, MaxLoginBody, new(EmailStart))
		fits(t, "EmailFinish", EmailFinish{LoginID: hexID, Code: "12345678", Device: hello}, MaxLoginBody, new(EmailFinish))
		id := pairing.Identity{Sign: signer.PublicKey(), Enc: make([]byte, 1216), Name: name}
		fits(t, "PairingOffer", PairingOffer{Offer: pairing.Offer{Approver: id, HeadSeq: 1<<64 - 1}}, MaxPairingBody, new(PairingOffer))
		fits(t, "PairingReveal", PairingReveal{Reveal: pairing.Reveal{Joiner: id}}, MaxPairingBody, new(PairingReveal))
		fits(t, "PairingStart", PairingStart{}, MaxPairingBody, new(PairingStart))
		fits(t, "Ack", Ack{UpTo: 1<<64 - 1}, MaxAckFrame, new(Ack))
		sum := PairingSummary{ID: hexID, JoinerDevice: signer.ID(), State: PairingCommitted, CreatedAt: t0, ExpiresAt: t0}
		fits(t, "PairingList", PairingList{Pairings: []PairingSummary{sum, sum, sum, sum, sum}}, MaxPairingList, new(PairingList))
		fits(t, "Config", Config{GitHubClientID: strings.Repeat("c", 255), EmailLogin: true}, MaxSmallBody, new(Config))
		fits(t, "LoginResult", LoginResult{Account: hexID, DeviceID: signer.ID(), DeviceToken: "fdt_" + strings.Repeat("A", 43), HasChain: true, ChainSeq: 1<<64 - 1}, MaxSmallBody, new(LoginResult))
		fits(t, "EmailStarted", EmailStarted{LoginID: hexID, ExpiresAt: t0}, MaxSmallBody, new(EmailStarted))
		fits(t, "Appended", Appended{Seq: 1<<64 - 1, Head: chain.Hash{1}}, MaxSmallBody, new(Appended))
		// With 100 machines, those paused now and those paused at the
		// plan's end, or chosen instead, are at most 200.
		all := slices.Repeat([]devicekey.ID{signer.ID()}, 100)
		offer := PlanOffer{Plan: PlanBusiness, Interval: IntervalMonth, Amount: 1<<63 - 1, Currency: "eur", Limits: PlanLimits{100, 1<<63 - 1, 1<<63 - 1, 1<<63 - 1, 1<<63 - 1}}
		fits(t, "Plan", Plan{Plan: PlanBusiness, State: PlanPastDue, Interval: IntervalMonth, RenewsAt: &t0, EndsAt: &t0, Managed: true, Limits: offer.Limits,
			Offers: []PlanOffer{offer, offer, offer, offer}, Paused: all, Pauses: all[:50], Keep: all[50:], KeepMax: 100}, MaxSmallBody, new(Plan))
		fits(t, "PlanMachines", PlanMachines{Keep: all}, MaxSmallBody, new(PlanMachines))
		fits(t, "Sent", Sent{ID: hexID, Duplicate: true}, MaxSmallBody, new(Sent))
		fits(t, "PairingCreated", PairingCreated{ID: hexID, ExpiresAt: t0}, MaxSmallBody, new(PairingCreated))
		fits(t, "ErrorBody", ErrorBody{Error: Error{Code: CodeDeviceNotActive, Message: strings.Repeat("m", 1024), RetryAfter: 1 << 30}}, MaxErrorBody, new(ErrorBody))
	})
}

// checkGrant pairs a new device onto c and checks the grant body and the
// pairing state that carries it against the caps for the resulting chain.
func checkGrant(t *testing.T, c *testChain) {
	t.Helper()
	commit, offer, reveal, g := c.pair(t)
	n, links := chainBytes(c.links), len(c.links)
	t.Logf("%d links, %d chain bytes", links, n)
	fits(t, "PairingGrant", PairingGrant{Grant: g}, MaxGrantBody(n, links), new(PairingGrant))
	st := PairingState{ID: hexID, State: PairingGranted, Commit: &commit, Offer: &offer, Reveal: &reveal, Grant: &g, ExpiresAt: t0}
	fits(t, "PairingState", st, MaxPairingState(n, links), new(PairingState))
	if MaxGrantBody(n, links) > MaxGrantBody(chain.MaxChainBytes, chain.MaxLinks) {
		t.Fatal("the joiner's cap is below the cap for this chain")
	}
}

func TestKeyBodiesDecode(t *testing.T) {
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := enc.Public()
	var up KeyUpload
	fits(t, "KeyUpload", KeyUpload{Enc: pub}, MaxKeyBody, &up)
	var ans KeyAnswer
	fits(t, "KeyAnswer", KeyAnswer{Enc: pub}, MaxKeyBody, &ans)
	if !bytes.Equal(up.Enc, pub) || !bytes.Equal(ans.Enc, pub) || up.Enc.Hash() != pub.Hash() {
		t.Fatal("key changed in transit")
	}
	b, _ := json.Marshal(KeyUpload{Enc: pub})
	if err := Decode(bytes.NewReader(append(b[:len(b)-1], `,"x":1}`...)), MaxKeyBody, new(KeyUpload)); !errors.Is(err, ErrMalformed) {
		t.Errorf("unknown field: %v", err)
	}
	if err := Decode(strings.NewReader(`{"enc":"`+strings.Repeat("A", MaxKeyBody)+`"}`), MaxKeyBody, new(KeyAnswer)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the cap: %v", err)
	}
	h := pub.Hash()
	if p := KeyPath(h); p != "/v1/keys/"+hex.EncodeToString(h[:]) || !strings.HasPrefix(p, PathKeys+"/") {
		t.Errorf("KeyPath = %s", p)
	}
}

// TestControlEnvelopeFitsCap seals the largest control envelope: MaxAcks
// acknowledgements of the longest kind under a header with every variable
// field at its maximum.
func TestControlEnvelopeFitsCap(t *testing.T) {
	from, to := newSigner(t), newSigner(t)
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	acks := make([]envelope.Ack, envelope.MaxAcks)
	for i := range acks {
		id, err := envelope.NewID()
		if err != nil {
			t.Fatal(err)
		}
		acks[i] = envelope.Ack{FromDevice: to.ID(), ID: id, SentAt: t0, Kind: envelope.AckDelivered, SigHash: envelope.SigHash{0xff}}
	}
	h := envelope.Header{
		ID: hexID, Account: strings.Repeat("a", 64), FromSession: ControlSession, ToSession: ControlSession,
		Counter: 1<<64 - 1, ChainSeq: 1<<64 - 1, ChainHead: envelope.Hash{0xff}, SentAt: t0,
	}
	e, err := envelope.Seal(from, to.ID(), enc.Public(), h, envelope.Message{Acks: acks})
	if err != nil {
		t.Fatal(err)
	}
	n := len(e.Header) + len(e.Sealed) + len(e.Sig)
	if n > MaxControlEnvelope {
		t.Fatalf("control envelope is %d bytes, cap %d", n, MaxControlEnvelope)
	}
	t.Logf("control envelope: %d bytes, cap %d", n, MaxControlEnvelope)
	fits(t, "Send", Send{Envelope: e}, MaxSendBody, new(Send))
}

func TestBlobPaths(t *testing.T) {
	if PathBlobs != "/v1/blobs" {
		t.Errorf("PathBlobs = %s", PathBlobs)
	}
	if p := BlobPath(hexID); p != "/v1/blobs/"+hexID {
		t.Errorf("BlobPath = %s", p)
	}
	if BlobContentType != "application/octet-stream" {
		t.Errorf("BlobContentType = %s", BlobContentType)
	}
	if MaxBlobBody != 26_214_429 || filecrypt.MaxSize+filecrypt.Overhead != 26_214_429 {
		t.Errorf("MaxBlobBody = %d", MaxBlobBody)
	}
}

func TestBlobCreatedDecode(t *testing.T) {
	want := BlobCreated{ID: hexID, Expires: t0.Add(24 * time.Hour)}
	var got BlobCreated
	fits(t, "BlobCreated", want, MaxSmallBody, &got)
	if got != want || !ValidID(got.ID) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	b, _ := json.Marshal(want)
	if string(b) != `{"id":"`+hexID+`","expires":"2026-11-21T12:00:00Z"}` {
		t.Errorf("BlobCreated = %s", b)
	}
	if err := Decode(bytes.NewReader(append(b[:len(b)-1], `,"x":1}`...)), MaxSmallBody, new(BlobCreated)); !errors.Is(err, ErrMalformed) {
		t.Errorf("unknown field: %v", err)
	}
}

// maxRecord is a link record with a body at xlink.MaxBody.
func maxRecord() xlink.Record {
	return xlink.Record{Body: bytes.Repeat([]byte{0xff}, xlink.MaxBody), Sig: bytes.Repeat([]byte{0xff}, 64)}
}

func TestLinkWireBodies(t *testing.T) {
	inviter, redeemer := newSigner(t), newSigner(t)
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	link, err := xlink.NewID()
	if err != nil {
		t.Fatal(err)
	}
	offer, err := xlink.SignOffer(inviter, xlink.Offer{Link: link, EncHash: enc.Public().Hash(), CreatedAt: t0, ExpiresAt: t0.Add(xlink.MaxInviteLife)})
	if err != nil {
		t.Fatal(err)
	}
	accept, err := xlink.SignAccept(inviter, xlink.Accept{Link: link, Redeemer: redeemer.PublicKey(), Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	end, err := xlink.SignEnd(redeemer, xlink.End{Link: link, Role: xlink.RoleRedeemer, Reason: xlink.ReasonRevoked, Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	env, err := xlink.Seal(redeemer, enc.Public(), xlink.Header{ID: hexID, Link: link, Kind: xlink.KindText, Counter: 1, SentAt: t0}, xlink.Message{Text: "hi"})
	if err != nil {
		t.Fatal(err)
	}
	id := link.String()
	state := LinkState{ID: id, Role: xlink.RoleInviter, State: LinkActive, ExpiresAt: t0, Offer: offer, Redeem: []byte{1, 2},
		Accept: &accept, Inviter: LinkEndpoint{Enc: enc.Public()}, Redeemer: LinkEndpoint{Announce: &end, Enc: enc.Public()}, End: &end, EndReason: xlink.ReasonRevoked}

	t.Run("round trip", func(t *testing.T) {
		for _, c := range []struct {
			name string
			v    any
			into func() any
		}{
			{"LinkCreate", LinkCreate{Offer: offer, Enc: enc.Public()}, func() any { return new(LinkCreate) }},
			{"LinkCreated", LinkCreated{ID: id, ExpiresAt: t0}, func() any { return new(LinkCreated) }},
			{"LinkOffer", LinkOffer{Offer: offer, Enc: enc.Public()}, func() any { return new(LinkOffer) }},
			{"LinkRedeem", LinkRedeem{Sealed: []byte{1, 2, 3}, Enc: enc.Public()}, func() any { return new(LinkRedeem) }},
			{"LinkAccept", LinkAccept{Accept: accept}, func() any { return new(LinkAccept) }},
			{"LinkAnnounce", LinkAnnounce{Announce: end, Enc: enc.Public()}, func() any { return new(LinkAnnounce) }},
			{"LinkEnd", LinkEnd{End: end}, func() any { return new(LinkEnd) }},
			{"LinkSend", LinkSend{Envelope: env}, func() any { return new(LinkSend) }},
			{"LinkState", state, func() any { return new(LinkState) }},
			{"LinkState invited", LinkState{ID: id, Role: xlink.RoleRedeemer, State: LinkInvited, ExpiresAt: t0, Offer: offer}, func() any { return new(LinkState) }},
			{"LinkList", LinkList{Links: []LinkState{state}}, func() any { return new(LinkList) }},
			{"Event message", Event{Type: EventMessage, Seq: 9, LinkID: id, LinkEnvelope: &env}, func() any { return new(Event) }},
			{"Event xlink", Event{Type: EventLink, LinkID: id}, func() any { return new(Event) }},
			{"ErrorBody", ErrorBody{Error: Error{Code: CodeRateLimited, RetryAfter: 3, Limit: LimitLinkRate}}, func() any { return new(ErrorBody) }},
		} {
			b, err := json.Marshal(c.v)
			if err != nil {
				t.Fatal(err)
			}
			checkKeys(t, c.name, b)
			dst := c.into()
			if err := Decode(bytes.NewReader(b), int64(len(b)), dst); err != nil {
				t.Fatalf("Decode(%s): %v", b, err)
			}
			if re, _ := json.Marshal(dst); !bytes.Equal(re, b) {
				t.Fatalf("%s round trip:\n got %s\nwant %s", c.name, re, b)
			}
		}
		b, _ := json.Marshal(Event{Type: EventMessage, Seq: 9, LinkID: id, LinkEnvelope: &env})
		if !strings.HasPrefix(string(b), `{"type":"message","seq":9,"link_id":"`+id+`","link_envelope":{`) {
			t.Errorf("link message event: %s", b)
		}
	})

	t.Run("caps", func(t *testing.T) {
		pub := make(devicekey.EncPublic, 1216)
		fits(t, "LinkCreate", LinkCreate{Offer: maxRecord(), Enc: pub}, MaxLinkBody, new(LinkCreate))
		fits(t, "LinkOffer", LinkOffer{Offer: maxRecord(), Enc: pub}, MaxLinkBody, new(LinkOffer))
		fits(t, "LinkRedeem", LinkRedeem{Sealed: make([]byte, xlink.MaxSealedRedeem), Enc: pub}, MaxLinkBody, new(LinkRedeem))
		fits(t, "LinkAccept", LinkAccept{Accept: maxRecord()}, MaxLinkBody, new(LinkAccept))
		fits(t, "LinkAnnounce", LinkAnnounce{Announce: maxRecord(), Enc: pub}, MaxLinkBody, new(LinkAnnounce))
		fits(t, "LinkEnd", LinkEnd{End: maxRecord()}, MaxLinkBody, new(LinkEnd))
		fits(t, "LinkCreated", LinkCreated{ID: id, ExpiresAt: t0}, MaxSmallBody, new(LinkCreated))
		maxEnv := xlink.Envelope(*maxEnvelope())
		fits(t, "LinkSend", LinkSend{Envelope: maxEnv}, MaxSendBody, new(LinkSend))
		fits(t, "Event", Event{Type: EventMessage, Seq: 1<<64 - 1, LinkID: id, LinkEnvelope: &maxEnv}, MaxFrame, new(Event))
		r := maxRecord()
		full := LinkState{ID: id, Role: xlink.RoleRedeemer, State: LinkEnded, ExpiresAt: t0, Offer: r, Redeem: make([]byte, xlink.MaxSealedRedeem),
			Accept: &r, Inviter: LinkEndpoint{Announce: &r, Enc: pub}, Redeemer: LinkEndpoint{Announce: &r, Enc: pub}, End: &r, EndReason: xlink.ReasonNotAccepted}
		fits(t, "LinkState", full, MaxLinkState, new(LinkState))
		list := LinkList{Links: make([]LinkState, 64)}
		for i := range list.Links {
			list.Links[i] = full
		}
		fits(t, "LinkList", list, MaxLinkList, new(LinkList))
	})

	t.Run("limits", func(t *testing.T) {
		b, _ := json.Marshal(Error{Code: CodeRateLimited})
		if string(b) != `{"code":"rate_limited"}` {
			t.Errorf("empty limit written: %s", b)
		}
		b, _ = json.Marshal(Error{Code: CodeRateLimited, RetryAfter: 5, Limit: LimitLinkDay})
		if string(b) != `{"code":"rate_limited","retry_after":5,"limit":"link_day"}` {
			t.Errorf("limit: %s", b)
		}
		for _, l := range []string{LimitLinkRate, LimitLinkDay, LimitLinkQueue, LimitLinkBytes, LimitAccountDay,
			LimitProjectRate, LimitProjectDay, LimitProjectBytes, LimitProjectQueue} {
			if !KnownLimit(l) {
				t.Errorf("%s not known", l)
			}
		}
		for _, l := range []string{"", "link", "LINK_RATE", "rate", CodeRateLimited} {
			if KnownLimit(l) {
				t.Errorf("%q known", l)
			}
		}
		if (Error{Code: CodeRateLimited, Limit: LimitLinkRate}).Text() != (Error{Code: CodeRateLimited}).Text() {
			t.Error("the limit changes the code's text")
		}
	})

	t.Run("paths", func(t *testing.T) {
		for got, want := range map[string]string{
			PathLinks:                          "/v1/xlinks",
			LinkPath(id):                       "/v1/xlinks/" + id,
			LinkStepPath(id, LinkStepOffer):    "/v1/xlinks/" + id + "/offer",
			LinkStepPath(id, LinkStepRedeem):   "/v1/xlinks/" + id + "/redeem",
			LinkStepPath(id, LinkStepAccept):   "/v1/xlinks/" + id + "/accept",
			LinkStepPath(id, LinkStepAnnounce): "/v1/xlinks/" + id + "/announce",
			LinkStepPath(id, LinkStepEnd):      "/v1/xlinks/" + id + "/end",
			LinkStepPath(id, LinkStepMessages): "/v1/xlinks/" + id + "/messages",
			LinkStepPath(id, LinkStepBlobs):    "/v1/xlinks/" + id + "/blobs",
			LinkBlobPath(id, hexID2):           "/v1/xlinks/" + id + "/blobs/" + hexID2,
		} {
			if got != want {
				t.Errorf("%s, want %s", got, want)
			}
		}
		if EventLink != "xlink" || EndExpired != "expired" || EndRelay != "relay" {
			t.Error("link event or end reason values")
		}
	})
}

func TestWithdrawalFinalFields(t *testing.T) {
	for _, c := range []struct {
		v    any
		want string
	}{
		{Account{ID: "a"}, `{"id":"a"}`},
		{Account{ID: "a", WithdrawalFinal: true}, `{"id":"a","withdrawal_final":true}`},
	} {
		if b, err := json.Marshal(c.v); err != nil || string(b) != c.want {
			t.Errorf("%+v = %s, want %s", c.v, b, c.want)
		}
	}
	for _, final := range []bool{false, true} {
		b, err := json.Marshal(Withdrawn{Final: final})
		if err != nil || strings.Contains(string(b), `"final":true`) != final || strings.Contains(string(b), `"final"`) != final {
			t.Errorf("Withdrawn final %v = %s", final, b)
		}
	}
}
