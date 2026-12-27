// Package relay is the client side of the wire contract in protocol/api:
// one method per endpoint, and a delivery stream that falls back from
// WebSocket to server-sent events to long polling.
//
// Every answer is decoded with api.Decode under its cap. Relay errors
// surface as *APIError, whose text is the client's own sentence for the
// code; the relay's message is kept, sanitised, for logs only.
package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/pairing"
)

const (
	// defaultRequestTimeout bounds requests when New is given no client; it
	// covers a pairing read that waits api.MaxWait.
	defaultRequestTimeout = 60 * time.Second
	// maxMessage is the most of a relay error message kept for logs.
	maxMessage = 200
	// maxRetryAfter caps the wait a relay can ask for.
	maxRetryAfter = time.Hour
)

var (
	ErrInsecureURL = errors.New("relay: URL must be https, or http to a loopback IP address")
	ErrBadToken    = errors.New("relay: malformed device token")
	ErrBadID       = errors.New("relay: malformed ID")
	// ErrKeyMismatch means the relay answered a key request with a key whose
	// hash is not the one requested.
	ErrKeyMismatch = errors.New("relay: the served encryption key does not match the requested hash")
)

// Client calls the relay's API as one device.
type Client struct {
	base  url.URL
	token string
	// hc never follows redirects: the API has none, and following one could
	// send the token elsewhere or downgrade to plain HTTP.
	hc *http.Client
	// long is hc without an overall timeout, for streams and long polls,
	// which are bounded by their own deadlines.
	long *http.Client
	// blobs is long for the blob transfers. Unless New was given a client,
	// they have connections of their own, whose pings wait longer.
	blobs *http.Client
	// tr is the transport of hc and long, nil when New was given a client
	// with another one.
	tr      *transport
	timing  timing
	dropped atomic.Int64
	// answered is when the relay last answered, in unix nanoseconds.
	answered atomic.Int64
	onPaused func()
	// onConnected is called each time a stream connects.
	onConnected func()
}

// New returns a client for the relay at base, authenticating with token
// (empty before login). base must be https, or http to a loopback IP
// literal for tests and local relays. With a nil hc the client has
// transports of its own, which drop connections that died without closing.
func New(base, token string, hc *http.Client) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("relay: base URL: %w", err)
	}
	if err := checkBase(u); err != nil {
		return nil, err
	}
	if token != "" && !api.ValidDeviceToken(token) {
		return nil, ErrBadToken
	}
	var blobTransport *transport
	if hc == nil {
		std := http.DefaultTransport.(*http.Transport)
		hc = &http.Client{Timeout: defaultRequestTimeout, Transport: newTransport(std, pingIdle, pingTimeout)}
		blobTransport = newTransport(std, blobPingIdle, blobPingTimeout)
	}
	short := *hc
	short.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	long := short
	long.Timeout = 0
	blobs := long
	if blobTransport != nil {
		blobs.Transport = blobTransport
	}
	tr, _ := hc.Transport.(*transport)
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawPath = ""
	return &Client{base: *u, token: token, hc: &short, long: &long, blobs: &blobs, tr: tr, timing: defaultTiming}, nil
}

// OnPaused has f called on each answer to a request that says this device is
// paused. The stream reports its own in Err. It is set before the first
// request.
func (c *Client) OnPaused(f func()) { c.onPaused = f }

// OnConnected has f called each time a stream of this client connects. f
// must not block. It is set before the first stream.
func (c *Client) OnConnected(f func()) { c.onConnected = f }

// LastAnswer returns when the relay last answered anything: an HTTP answer
// of any status, or a stream frame. It is zero before the first answer.
func (c *Client) LastAnswer() time.Time {
	if n := c.answered.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return time.Time{}
}

func (c *Client) noteAnswer() {
	c.answered.Store(time.Now().UnixNano())
}

func checkBase(u *url.URL) error {
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("relay: base URL must be scheme and host, optionally a path: %q", u.Redacted())
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil && ip.IsLoopback() {
			return nil
		}
	}
	return ErrInsecureURL
}

// APIError is an error answer of the relay. Error returns the client's
// fixed text for Code. Code is "internal" for a code the client does not
// know or an answer without a valid error body. RetryAfter is capped at one
// hour. Limit names the cap a link send ran into, set only to a value
// api.KnownLimit takes. Message is the relay's free text without control
// and format characters, cut to 200 bytes; it is for logs only.
type APIError struct {
	Status     int
	Code       string
	RetryAfter time.Duration
	Limit      string
	Message    string
}

func (e *APIError) Error() string { return api.Error{Code: e.Code}.Text() }

// ErrorCode returns the code of the *APIError in err's chain, and "" when
// err is not a relay answer, such as a failure to reach the relay.
func ErrorCode(err error) string {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}

// refusal is readAPIError for the answer to a request.
func (c *Client) refusal(resp *http.Response) *APIError {
	e := readAPIError(resp)
	if e.Code == api.CodeDevicePaused && c.onPaused != nil {
		c.onPaused()
	}
	return e
}

func readAPIError(resp *http.Response) *APIError {
	e := &APIError{Status: resp.StatusCode, Code: api.CodeInternal}
	var body api.ErrorBody
	if api.Decode(resp.Body, api.MaxErrorBody, &body) != nil {
		return e
	}
	if api.KnownCode(body.Error.Code) {
		e.Code = body.Error.Code
	}
	if api.KnownLimit(body.Error.Limit) {
		e.Limit = body.Error.Limit
	}
	e.Message = sanitize(body.Error.Message)
	if n := body.Error.RetryAfter; n > 0 {
		e.RetryAfter = maxRetryAfter
		if n < int(maxRetryAfter/time.Second) {
			e.RetryAfter = time.Duration(n) * time.Second
		}
	}
	return e
}

func sanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.In(r, unicode.Cc, unicode.Cf) {
			return -1
		}
		return r
	}, s)
	if len(s) <= maxMessage {
		return s
	}
	cut := maxMessage
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func (c *Client) url(path string, q url.Values) string {
	u := c.base
	u.Path += path
	u.RawQuery = q.Encode()
	return u.String()
}

func (c *Client) newRequest(ctx context.Context, method, path string, q url.Values, auth bool, in any) (*http.Request, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, fmt.Errorf("relay: encode %s: %w", path, err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url(path, q), body)
	if err != nil {
		return nil, fmt.Errorf("relay: %s %s: %w", method, path, err)
	}
	if in != nil {
		req.Header.Set("Content-Type", api.ContentType)
	}
	if auth {
		c.setAuth(req.Header)
	}
	return req, nil
}

// setAuth adds the device token to h, when the client has one, and the
// optional parts of the protocol this client understands.
func (c *Client) setAuth(h http.Header) {
	h.Set(api.HeaderFeatures, api.FeatureProjects)
	if c.token != "" {
		h.Set("Authorization", "Bearer "+c.token)
	}
}

// call sends one request and decodes a success answer into out under limit;
// a nil out ignores the answer's body.
func (c *Client) call(ctx context.Context, hc *http.Client, method, path string, q url.Values, auth bool, in any, limit int64, out any) error {
	req, err := c.newRequest(ctx, method, path, q, auth, in)
	if err != nil {
		return err
	}
	return c.do(hc, req, path, limit, out)
}

// do sends req, a request to path, and reads its answer as call does.
func (c *Client) do(hc *http.Client, req *http.Request, path string, limit int64, out any) error {
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("relay: %s %s: %w", req.Method, path, err)
	}
	c.noteAnswer()
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return c.refusal(resp)
	}
	if out == nil {
		return nil
	}
	if err := api.Decode(resp.Body, limit, out); err != nil {
		return fmt.Errorf("relay: answer to %s %s: %w", req.Method, path, err)
	}
	return nil
}

func (c *Client) get(ctx context.Context, path string, q url.Values, limit int64, out any) error {
	return c.call(ctx, c.hc, http.MethodGet, path, q, true, nil, limit, out)
}

func (c *Client) post(ctx context.Context, path string, in any, limit int64, out any) error {
	return c.call(ctx, c.hc, http.MethodPost, path, nil, true, in, limit, out)
}

func (c *Client) Config(ctx context.Context) (api.Config, error) {
	var out api.Config
	err := c.call(ctx, c.hc, http.MethodGet, api.PathConfig, nil, false, nil, api.MaxSmallBody, &out)
	return out, err
}

func (c *Client) LoginGitHub(ctx context.Context, in api.GitHubLogin) (api.LoginResult, error) {
	var out api.LoginResult
	err := c.call(ctx, c.hc, http.MethodPost, api.PathLoginGitHub, nil, false, in, api.MaxSmallBody, &out)
	return out, err
}

func (c *Client) EmailStart(ctx context.Context, email string) (api.EmailStarted, error) {
	var out api.EmailStarted
	err := c.call(ctx, c.hc, http.MethodPost, api.PathEmailStart, nil, false, api.EmailStart{Email: email}, api.MaxSmallBody, &out)
	return out, err
}

func (c *Client) EmailFinish(ctx context.Context, in api.EmailFinish) (api.LoginResult, error) {
	var out api.LoginResult
	err := c.call(ctx, c.hc, http.MethodPost, api.PathEmailFinish, nil, false, in, api.MaxSmallBody, &out)
	return out, err
}

// Account reads the caller's account: its ID and stored email address.
func (c *Client) Account(ctx context.Context) (api.Account, error) {
	var out api.Account
	err := c.get(ctx, api.PathAccount, nil, api.MaxSmallBody, &out)
	return out, err
}

// Withdraw sends the account's withdrawal from its contract; the relay
// deletes the account.
func (c *Client) Withdraw(ctx context.Context, in api.Withdraw) (api.Withdrawn, error) {
	var out api.Withdrawn
	err := c.post(ctx, api.PathWithdraw, in, api.MaxSmallBody, &out)
	return out, err
}

// Plan reads the account's plan, its limits and what the relay sells it.
func (c *Client) Plan(ctx context.Context) (api.Plan, error) {
	var out api.Plan
	err := c.get(ctx, api.PathPlan, nil, api.MaxSmallBody, &out)
	return out, err
}

// PlanCheckout opens a payment page for an offer.
func (c *Client) PlanCheckout(ctx context.Context, in api.PlanCheckout) (api.PlanPage, error) {
	var out api.PlanPage
	err := c.post(ctx, api.PathPlanCheckout, in, api.MaxSmallBody, &out)
	return out, err
}

// PlanPortal opens the account's customer page.
func (c *Client) PlanPortal(ctx context.Context) (api.PlanPage, error) {
	var out api.PlanPage
	err := c.post(ctx, api.PathPlanPortal, struct{}{}, api.MaxSmallBody, &out)
	return out, err
}

// PlanMachines replaces the user's choice of the machines that stay active
// when the plan allows fewer than the account has. An empty choice removes it.
func (c *Client) PlanMachines(ctx context.Context, keep []devicekey.ID) error {
	if keep == nil {
		keep = []devicekey.ID{} // the relay takes a list, not null
	}
	return c.post(ctx, api.PathPlanMachines, api.PlanMachines{Keep: keep}, 0, nil)
}

func (c *Client) Chain(ctx context.Context, from uint64) (api.ChainPage, error) {
	var out api.ChainPage
	err := c.get(ctx, api.PathChain, url.Values{api.QueryFrom: {strconv.FormatUint(from, 10)}}, api.MaxChainPage, &out)
	return out, err
}

func (c *Client) Append(ctx context.Context, l chain.Link, seq uint64) (api.Appended, error) {
	var out api.Appended
	err := c.post(ctx, api.PathChain, api.Append{Link: l, Seq: seq}, api.MaxSmallBody, &out)
	return out, err
}

// PutSession creates or updates a session of this device. An answer that
// is not a valid session record is an error wrapping api.ErrBadSession.
func (c *Client) PutSession(ctx context.Context, id string, u api.SessionUpdate) (api.Session, error) {
	var out api.Session
	if !api.ValidID(id) {
		return out, ErrBadID
	}
	if err := c.call(ctx, c.hc, http.MethodPut, api.SessionPath(id), nil, true, u, api.MaxSessionBody, &out); err != nil {
		return out, err
	}
	if err := api.ValidSession(out); err != nil {
		return api.Session{}, fmt.Errorf("relay: session answer: %w", err)
	}
	return out, nil
}

// Sessions lists the account's sessions. Records that are not valid are
// dropped and counted for Dropped.
func (c *Client) Sessions(ctx context.Context) ([]api.Session, error) {
	var list api.SessionList
	if err := c.get(ctx, api.PathSessions, nil, api.MaxSessionList, &list); err != nil {
		return nil, err
	}
	out := list.Sessions[:0]
	for _, s := range list.Sessions {
		if api.ValidSession(s) != nil {
			c.dropped.Add(1)
			continue
		}
		out = append(out, s)
	}
	return out, nil
}

// Dropped returns how many invalid session records Sessions dropped since
// the previous call of Dropped.
func (c *Client) Dropped() int {
	return int(c.dropped.Swap(0))
}

// PutKey uploads this device's next encryption key.
func (c *Client) PutKey(ctx context.Context, k devicekey.EncPublic) error {
	return c.call(ctx, c.hc, http.MethodPut, api.PathKeys, nil, true, api.KeyUpload{Enc: k}, 0, nil)
}

// Key fetches the encryption key with hash h. A served key whose bytes hash
// to anything else gives ErrKeyMismatch.
func (c *Client) Key(ctx context.Context, h devicekey.EncHash) (devicekey.EncPublic, error) {
	var out api.KeyAnswer
	if err := c.get(ctx, api.KeyPath(h), nil, api.MaxKeyBody, &out); err != nil {
		return nil, err
	}
	if out.Enc.Hash() != h {
		return nil, ErrKeyMismatch
	}
	return out.Enc, nil
}

func (c *Client) Send(ctx context.Context, e envelope.Envelope) (api.Sent, error) {
	var out api.Sent
	err := c.post(ctx, api.PathMessages, api.Send{Envelope: e}, api.MaxSmallBody, &out)
	return out, err
}

// Ack acknowledges every queued message up to upTo.
func (c *Client) Ack(ctx context.Context, upTo uint64) error {
	return c.post(ctx, api.PathAck, api.Ack{UpTo: upTo}, 0, nil)
}

// StartPairing opens a pairing as the joiner. An answer whose ID is not in
// the format of api.ValidID is an error wrapping ErrBadID.
func (c *Client) StartPairing(ctx context.Context, cm pairing.Commit) (api.PairingCreated, error) {
	var out api.PairingCreated
	if err := c.post(ctx, api.PathPairings, api.PairingStart{Commit: cm}, api.MaxSmallBody, &out); err != nil {
		return out, err
	}
	if !api.ValidID(out.ID) {
		return api.PairingCreated{}, fmt.Errorf("relay: pairing answer: %w", ErrBadID)
	}
	return out, nil
}

func (c *Client) Pairings(ctx context.Context) ([]api.PairingSummary, error) {
	var out api.PairingList
	err := c.get(ctx, api.PathPairings, nil, api.MaxPairingList, &out)
	return out.Pairings, err
}

// Pairing reads a pairing's state, waiting up to wait (whole seconds, at
// most api.MaxWait) for it to change. chainBytes and links size the cap of
// the answer as api.MaxPairingState does; a joiner passes the chain caps.
func (c *Client) Pairing(ctx context.Context, id string, wait time.Duration, chainBytes, links int) (api.PairingState, error) {
	var out api.PairingState
	if !api.ValidID(id) {
		return out, ErrBadID
	}
	wait = min(max(wait, 0), api.MaxWait).Truncate(time.Second)
	ctx, cancel := context.WithTimeout(ctx, wait+c.timing.silence)
	defer cancel()
	q := url.Values{api.QueryWait: {strconv.Itoa(int(wait / time.Second))}}
	err := c.call(ctx, c.long, http.MethodGet, api.PairingPath(id), q, true, nil, api.MaxPairingState(chainBytes, links), &out)
	return out, err
}

func (c *Client) pairingStep(ctx context.Context, id, step string, in any) error {
	if !api.ValidID(id) {
		return ErrBadID
	}
	return c.post(ctx, api.PairingStepPath(id, step), in, 0, nil)
}

func (c *Client) Offer(ctx context.Context, id string, o pairing.Offer) error {
	return c.pairingStep(ctx, id, api.StepOffer, api.PairingOffer{Offer: o})
}

func (c *Client) Reveal(ctx context.Context, id string, r pairing.Reveal) error {
	return c.pairingStep(ctx, id, api.StepReveal, api.PairingReveal{Reveal: r})
}

func (c *Client) Grant(ctx context.Context, id string, g pairing.Grant) error {
	return c.pairingStep(ctx, id, api.StepGrant, api.PairingGrant{Grant: g})
}

func (c *Client) Abort(ctx context.Context, id string) error {
	return c.pairingStep(ctx, id, api.StepAbort, api.PairingAbort{})
}
