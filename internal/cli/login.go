package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/names"
	"falar.dev/falar/protocol/pairing"
	"golang.org/x/oauth2"
)

const (
	defaultGitHub = "https://github.com"
	codePrompt    = "Enter the 6-digit code shown on the approving device: "
	// metaHasChain keeps whether the account had a chain at the last
	// login, for a login that resumes with stored credentials.
	metaHasChain = "login_has_chain"
)

// device is this device's keys and name during a login.
type device struct {
	signer *devicekey.Signer
	enc    *devicekey.EncKey
	name   string
}

// login sets this device up: it logs in to the relay and then creates the
// account's chain or joins it by pairing. A login that failed part way can
// be run again and resumes with the same keys.
func (c *CLI) login(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(c.Err)
	email := fs.String("email", "", "log in with a code sent to this address instead of GitHub")
	name := fs.String("name", "", "this device's name (default: the host name)")
	relayFlag := fs.String("relay", "", "the relay URL")
	if err := fs.Parse(args); err != nil {
		return usagef("")
	}
	if fs.NArg() > 0 {
		return usagef("login takes no arguments")
	}
	relayURL, err := c.relayURL(*relayFlag)
	if err != nil {
		return err
	}
	st, err := store.Open(c.Dirs.StateDB())
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	pin, pinned, err := st.Pin()
	if err != nil {
		return err
	}
	dev, err := c.loadDevice(*name)
	if err != nil {
		return err
	}

	l := &loginRun{c: c, st: st, dev: dev, relayURL: relayURL, email: *email,
		explicitRelay: *relayFlag != "" || c.Getenv("FALAR_RELAY") != ""}
	if pinned {
		return l.loginPinned(ctx, pin)
	}
	if err := l.session(ctx); err != nil {
		return err
	}
	settled, err := l.settleGenesis(ctx)
	if err != nil {
		return err
	}
	if !settled {
		hasChain, _, err := st.GetMeta(metaHasChain)
		if err != nil {
			return err
		}
		if hasChain == "1" {
			err = l.join(ctx)
		} else {
			err = l.createGenesis(ctx)
		}
		if err != nil {
			return err
		}
	}
	return l.done()
}

// loginPinned runs a login on a device already in an account. It settles a
// genesis an interrupted login left pending, and logs in again for the same
// device, keeping its keys and chain, when the relay refuses the stored
// token or refused it once.
func (l *loginRun) loginPinned(ctx context.Context, pin chain.Pin) error {
	if seq, g, pending, err := l.st.PendingOwnLink(); err != nil {
		return err
	} else if pending && seq == 0 && g.Hash() == pin.Genesis {
		if err := l.st.SetOwnLinkStatus(g.Hash(), store.OwnAccepted); err != nil {
			return err
		}
		return l.done()
	}
	links, err := l.st.Links()
	if err != nil {
		return err
	}
	g, err := links[0].Body()
	if err != nil {
		return err
	}
	l.account = g.Account
	creds, err := paths.LoadCredentials(l.c.Dirs)
	switch {
	case errors.Is(err, paths.ErrNoCredentials):
		// Without a stored login the relay is not known; the configured
		// default may not be the relay this device's chain lives on.
		if !l.explicitRelay {
			return errors.New("this device is in an account but has no stored login: name its relay with --relay or FALAR_RELAY")
		}
	case err != nil:
		return err
	case creds.DeviceID == l.dev.signer.ID() && creds.Account != l.account:
		// The daemon refuses such a login; logging in again binds it to
		// the chain's account or refuses.
		l.c.printf("The stored login is for another account, not the one this device's chain belongs to; logging in again.\n")
		return l.loginAgain(ctx)
	case creds.DeviceID == l.dev.signer.ID():
		// The daemon keeps the isolation condition of a refused token
		// until another token syncs, even when the relay accepts the
		// refused one again.
		refused, ok, err := l.st.TokenRefused()
		if err != nil {
			return err
		}
		if ok && refused.Mark == store.TokenMark(creds.DeviceToken) {
			l.c.printf("The relay refused this device's token at %s; logging in again to replace it.\n", refused.At.Format(time.RFC3339))
			return l.loginAgain(ctx)
		}
		rc, err := relay.New(creds.Relay, creds.DeviceToken, l.c.HTTP)
		if err != nil {
			return err
		}
		switch _, err := rc.Chain(ctx, 0); {
		case err == nil:
			return errors.New("already set up: this device is in an account")
		case !isCode(err, api.CodeUnauthorized):
			return err
		}
	}
	l.c.printf("The relay does not accept this device's token; logging in again.\n")
	return l.loginAgain(ctx)
}

// loginAgain logs a pinned device in again and starts the daemon.
func (l *loginRun) loginAgain(ctx context.Context) error {
	if err := l.logIn(ctx); err != nil {
		if isCode(err, api.CodeForbidden) {
			// The relay's refusal is unauthenticated: it says only that
			// this device is not in the chain of the account the login
			// reached, which may be another account's.
			return fmt.Errorf("the relay refused this device's login: the device is not in the device chain of the account the login reached, "+
				"or the login used another account's identity. Check with falar devices on another device of the account. "+
				"If this device was removed, move falar's data directory (%s) aside, then run falar login", escape(l.c.Dirs.Data))
		}
		return err
	}
	return l.done()
}

// done reports the device as set up and starts the daemon.
func (l *loginRun) done() error {
	l.c.printf("This device is set up as %q.\n", escape(l.dev.name))
	if err := l.c.StartDaemon(); err != nil {
		_, _ = fmt.Fprintln(l.c.Err, "falar: the daemon did not start:", escape(err.Error()))
	}
	return nil
}

// relayURL picks the relay: a flag, then FALAR_RELAY, then config.json.
// Once this device logged in, it stays with that relay.
func (c *CLI) relayURL(flagValue string) (string, error) {
	want := flagValue
	if want == "" {
		want = c.Getenv("FALAR_RELAY")
	}
	creds, err := paths.LoadCredentials(c.Dirs)
	switch {
	case err == nil:
		if want != "" && want != creds.Relay {
			return "", fmt.Errorf("this device logged in to the relay %s; --relay and FALAR_RELAY must name the same relay", escape(creds.Relay))
		}
		return creds.Relay, nil
	case !errors.Is(err, paths.ErrNoCredentials):
		return "", err
	case want != "":
		return want, nil
	}
	cfg, err := paths.LoadConfig(c.Dirs)
	if err != nil {
		return "", err
	}
	return cfg.Relay, nil
}

// loadDevice loads the key store, or creates it on a first login.
func (c *CLI) loadDevice(name string) (device, error) {
	ks := keystore.FileStore{Path: c.Dirs.KeysFile()}
	keys, err := ks.Load()
	if errors.Is(err, keystore.ErrNotFound) {
		keys, err = newKeys()
		if err == nil {
			err = ks.Save(keys)
		}
	}
	if err != nil {
		return device{}, err
	}
	enc, err := keys.Current()
	if err != nil {
		return device{}, err
	}
	if name == "" {
		name = c.defaultName()
	}
	if names.ValidName(name) != nil {
		return device{}, usagef("invalid device name")
	}
	return device{signer: devicekey.NewSigner(keys.Seed), enc: enc, name: name}, nil
}

func newKeys() (keystore.Keys, error) {
	seed, err := devicekey.NewSeed()
	if err != nil {
		return keystore.Keys{}, err
	}
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		return keystore.Keys{}, err
	}
	b, err := enc.Bytes()
	if err != nil {
		return keystore.Keys{}, err
	}
	return keystore.Keys{Seed: seed, Enc: []keystore.StoredEnc{{Key: b, Created: time.Now().UTC()}}}, nil
}

// defaultName is the host name up to its first dot, when it is a valid
// name.
func (c *CLI) defaultName() string {
	h, err := c.Hostname()
	if err != nil {
		return "device"
	}
	h, _, _ = strings.Cut(h, ".")
	if names.ValidName(h) != nil {
		return "device"
	}
	return h
}

// loginRun is the state of one login.
type loginRun struct {
	c        *CLI
	st       *store.Store
	dev      device
	relayURL string
	email    string
	creds    paths.Credentials
	rc       *relay.Client
	// account is the pinned chain's account, which a new login must
	// answer with; empty before the device has a chain.
	account       string
	explicitRelay bool // the relay came from --relay or FALAR_RELAY
}

// session gets a working device token: the stored one when it belongs to
// this device and the relay still accepts it, else a new login.
func (l *loginRun) session(ctx context.Context) error {
	creds, err := paths.LoadCredentials(l.c.Dirs)
	if err == nil && creds.DeviceID == l.dev.signer.ID() && api.ValidDeviceToken(creds.DeviceToken) {
		rc, err := relay.New(creds.Relay, creds.DeviceToken, l.c.HTTP)
		if err != nil {
			return err
		}
		_, err = rc.Chain(ctx, 0)
		if err == nil || !isCode(err, api.CodeUnauthorized) && isAnswer(err) {
			l.creds, l.rc = creds, rc
			return nil
		}
		if !isAnswer(err) {
			return err
		}
	}
	return l.logIn(ctx)
}

func isCode(err error, code string) bool {
	return relay.ErrorCode(err) == code
}

// isAnswer reports whether err is an answer of the relay, as opposed to a
// failure to reach it.
func isAnswer(err error) bool {
	var ae *relay.APIError
	return errors.As(err, &ae)
}

// logIn logs this device in with GitHub or an emailed code and stores the
// new credentials.
func (l *loginRun) logIn(ctx context.Context) error {
	anon, err := relay.New(l.relayURL, "", l.c.HTTP)
	if err != nil {
		return err
	}
	var res api.LoginResult
	if l.email != "" {
		res, err = l.emailLogin(ctx, anon)
	} else {
		res, err = l.githubLogin(ctx, anon)
	}
	if err != nil {
		return err
	}
	if res.DeviceID != l.dev.signer.ID() {
		return errors.New("the relay answered the login for another device")
	}
	creds := paths.Credentials{Relay: l.relayURL, Account: res.Account, DeviceID: res.DeviceID, DeviceToken: res.DeviceToken}
	if err := creds.Check(); err != nil {
		return fmt.Errorf("the relay's login answer is invalid: %w", err)
	}
	if l.account != "" && res.Account != l.account {
		return errors.New("the relay answered the login for another account, not the one this device's chain belongs to; nothing was saved")
	}
	l.creds = creds
	if err := paths.SaveCredentials(l.c.Dirs, l.creds); err != nil {
		return err
	}
	hasChain := "0"
	if res.HasChain {
		hasChain = "1"
	}
	if err := l.st.SetMeta(metaHasChain, hasChain); err != nil {
		return err
	}
	l.rc, err = relay.New(l.relayURL, res.DeviceToken, l.c.HTTP)
	return err
}

func (l *loginRun) hello(credential []byte) api.DeviceHello {
	return api.DeviceHello{Sign: l.dev.signer.PublicKey(), Name: l.dev.name, Proof: api.LoginProof(l.dev.signer, credential)}
}

func (l *loginRun) githubLogin(ctx context.Context, rc *relay.Client) (api.LoginResult, error) {
	cfg, err := rc.Config(ctx)
	if err != nil {
		return api.LoginResult{}, err
	}
	if cfg.GitHubClientID == "" {
		return api.LoginResult{}, errors.New("this relay does not offer GitHub login; use --email")
	}
	base := defaultGitHub
	if v := l.c.Getenv("FALAR_GITHUB_URL"); v != "" {
		if !loopbackURL(v) {
			return api.LoginResult{}, errors.New("FALAR_GITHUB_URL must point to a loopback address")
		}
		base = strings.TrimSuffix(v, "/")
	}
	oc := oauth2.Config{
		ClientID: cfg.GitHubClientID,
		Endpoint: oauth2.Endpoint{DeviceAuthURL: base + "/login/device/code", TokenURL: base + "/login/oauth/access_token",
			AuthStyle: oauth2.AuthStyleInParams},
		Scopes: []string{"user:email"},
	}
	octx := context.WithValue(ctx, oauth2.HTTPClient, l.c.HTTP)
	da, err := oc.DeviceAuth(octx)
	if err != nil {
		return api.LoginResult{}, fmt.Errorf("GitHub login: %w", err)
	}
	l.c.printf("To log in with GitHub, open %s and enter the code %s\n", escape(da.VerificationURI), escape(da.UserCode))
	tok, err := oc.DeviceAccessToken(octx, da)
	if err != nil {
		return api.LoginResult{}, fmt.Errorf("GitHub login: %w", err)
	}
	return rc.LoginGitHub(ctx, api.GitHubLogin{GitHubToken: tok.AccessToken, Device: l.hello(api.GitHubCredential(tok.AccessToken))})
}

func loopbackURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && ip.IsLoopback()
}

func (l *loginRun) emailLogin(ctx context.Context, rc *relay.Client) (api.LoginResult, error) {
	started, err := rc.EmailStart(ctx, l.email)
	if err != nil {
		return api.LoginResult{}, err
	}
	l.c.printf("A login code was sent to %s.\nEnter the code from the email: ", escape(l.email))
	code, err := l.c.readLine(ctx)
	if err != nil {
		return api.LoginResult{}, errors.New("no code was entered")
	}
	code = strings.TrimSpace(code)
	return rc.EmailFinish(ctx, api.EmailFinish{LoginID: started.LoginID, Code: code, Device: l.hello(api.EmailCredential(started.LoginID, code))})
}

// relogin logs in again with the same keys after the relay refused the
// stored token.
func (l *loginRun) relogin(ctx context.Context) error {
	l.c.printf("The relay no longer accepts this device's token; logging in again.\n")
	return l.logIn(ctx)
}

// settleGenesis finishes a genesis link recorded by an earlier run. It
// reports whether the device is now pinned; false with no error means
// there is no such link or another genesis won, and the device joins.
func (l *loginRun) settleGenesis(ctx context.Context) (bool, error) {
	seq, g, pending, err := l.st.PendingOwnLink()
	if err != nil || !pending || seq != 0 {
		return false, err
	}
	for range 2 {
		_, err := l.rc.Append(ctx, g, 0)
		switch {
		case err == nil:
			return true, l.pinGenesis(g)
		case isCode(err, api.CodeUnauthorized):
			if err := l.relogin(ctx); err != nil {
				return false, err
			}
			continue
		case !isCode(err, api.CodeChainConflict):
			return false, fmt.Errorf("the relay did not confirm the account's first link (%w); run falar login again", err)
		}
		page, err := l.rc.Chain(ctx, 0)
		switch {
		case err == nil && len(page.Links) > 0 && page.Links[0].Hash() == g.Hash():
			return true, l.pinGenesis(g)
		case isCode(err, api.CodeDeviceNotActive) || isCode(err, api.CodeForbidden):
			// Another device created the account's chain first.
			if err := l.st.SetOwnLinkStatus(g.Hash(), store.OwnSuperseded); err != nil {
				return false, err
			}
			if err := l.st.SetMeta(metaHasChain, "1"); err != nil {
				return false, err
			}
			l.c.printf("Another device created this account first; this device joins it instead.\n")
			return false, nil
		case isCode(err, api.CodeUnauthorized):
			if err := l.relogin(ctx); err != nil {
				return false, err
			}
		case err != nil:
			return false, fmt.Errorf("cannot read the account's chain (%w); run falar login again", err)
		default:
			return false, errors.New("the relay holds a chain this device cannot verify; run falar login again")
		}
	}
	return false, errors.New("the relay keeps refusing this device's token")
}

// pinGenesis stores the accepted genesis and pins it, then marks it
// accepted. In that order an interrupted login leaves a pinned chain with
// the genesis still pending, which the next login settles, instead of an
// accepted genesis without a pin, which would make it create another.
func (l *loginRun) pinGenesis(g chain.Link) error {
	if _, err := chain.Verify([]chain.Link{g}, chain.Pin{Genesis: g.Hash()}, time.Now()); err != nil {
		return err
	}
	if err := l.st.AppendLinks(0, []chain.Link{g}, chain.Pin{Genesis: g.Hash(), Head: g.Hash()}); err != nil {
		return err
	}
	if err := pinnedHook(); err != nil {
		return err
	}
	return l.st.SetOwnLinkStatus(g.Hash(), store.OwnAccepted)
}

// pinnedHook runs between pinning the genesis and marking it accepted, so
// tests can interrupt a login there.
var pinnedHook = func() error { return nil }

// createGenesis creates the account's chain with a new recovery key.
func (l *loginRun) createGenesis(ctx context.Context) error {
	seed, err := devicekey.NewSeed()
	if err != nil {
		return err
	}
	l.c.printf("\nThis is the first device of the account. Write down its recovery string and keep it offline:\n"+
		"it can recover the account when every device is lost, and it is shown only now.\n\n"+
		"Recovery string: %s\n\nPress Enter once it is written down. ", seed.RecoveryString())
	if _, err := l.c.readLine(ctx); err != nil {
		return errors.New("no confirmation was entered; run falar login again")
	}
	g, err := chain.NewGenesis(l.creds.Account, l.dev.signer, l.dev.enc.Public(), l.dev.name, devicekey.NewSigner(seed), time.Now())
	if err != nil {
		return err
	}
	if err := l.st.RecordOwnLink(0, g); err != nil {
		return err
	}
	pinned, err := l.settleGenesis(ctx)
	if err != nil || pinned {
		return err
	}
	return l.join(ctx)
}

// join pairs this device with a device already in the account.
func (l *loginRun) join(ctx context.Context) error {
	jn, commit, err := pairing.NewJoiner(pairing.Identity{Sign: l.dev.signer.PublicKey(), Enc: l.dev.enc.Public(), Name: l.dev.name})
	if err != nil {
		return err
	}
	created, err := l.rc.StartPairing(ctx, commit)
	if err != nil {
		return err
	}
	id := l.dev.signer.ID()
	l.c.printf("This device: %s\nOn a device already in this account, run: falar devices approve %s\n", id, id)
	if err := l.pair(ctx, jn, created); err != nil {
		if aerr := l.rc.Abort(context.WithoutCancel(ctx), created.ID); aerr != nil && !isAnswer(aerr) {
			_, _ = fmt.Fprintln(l.c.Err, "falar: the pairing could not be aborted on the relay:", escape(aerr.Error()))
		}
		return fmt.Errorf("%w; start again with falar login", err)
	}
	return nil
}

func (l *loginRun) pair(ctx context.Context, jn *pairing.Joiner, created api.PairingCreated) error {
	offered, err := l.waitPairing(ctx, created, api.PairingOffered)
	if err != nil {
		return err
	}
	reveal, err := jn.Reveal(*offered.Offer)
	if err != nil {
		return fmt.Errorf("the approving device's offer is invalid: %w", err)
	}
	if err := l.rc.Reveal(ctx, created.ID, reveal); err != nil {
		return err
	}
	var code string
	for !sixDigits(code) {
		l.c.printf("%s", codePrompt)
		if code, err = l.c.readLine(ctx); err != nil {
			return errors.New("no code was entered")
		}
	}
	if err := jn.Confirm(code); err != nil {
		return errors.New("the code does not match the approving device's code; the pairing was aborted")
	}
	l.c.printf("Waiting for the approving device to confirm.\n")
	granted, err := l.waitPairing(ctx, created, api.PairingGranted)
	if err != nil {
		return err
	}
	st, links, err := jn.Accept(*granted.Grant, l.dev.enc, time.Now())
	if err != nil {
		return errors.New("the chain the approving device sent does not verify")
	}
	if st.Account() != l.creds.Account {
		return errors.New("the relay's grant is for another account, not the one the login answered; nothing was saved")
	}
	return l.st.AppendLinks(0, links, chain.Pin{Genesis: st.Genesis(), Seq: st.Seq(), Head: st.Head()})
}

func sixDigits(s string) bool {
	if len(s) != 6 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// maxSlot caps the pairing expiry the relay supplies, and pairingReadGap
// spaces the pairing reads that return no change.
const (
	maxSlot        = 10 * time.Minute
	pairingReadGap = time.Second
)

// slotEnd is when a pairing created now ends: the relay's expiry, but no
// later than maxSlot from now.
func slotEnd(expires, now time.Time) time.Time {
	if end := now.Add(maxSlot); end.Before(expires) {
		return end
	}
	return expires
}

// waitPairing waits until the pairing reaches state with its message.
func (l *loginRun) waitPairing(ctx context.Context, p api.PairingCreated, state string) (api.PairingState, error) {
	// Until the reveal is sent no answer carries a grant, so it is read
	// under the cap of the small pairing messages.
	chainBytes, links := 0, 0
	if state == api.PairingGranted {
		chainBytes, links = chain.MaxChainBytes, chain.MaxLinks
	}
	end := slotEnd(p.ExpiresAt, time.Now())
	for time.Now().Before(end) {
		read := time.Now()
		ps, err := l.rc.Pairing(ctx, p.ID, api.MaxWait, chainBytes, links)
		if err != nil {
			if ctx.Err() != nil || isAnswer(err) {
				return api.PairingState{}, err
			}
			if err := sleepCtx(ctx, time.Second); err != nil {
				return api.PairingState{}, err
			}
			continue
		}
		switch {
		case ps.State == api.PairingAborted:
			return api.PairingState{}, errors.New("the pairing was aborted")
		case ps.State == api.PairingExpired:
			return api.PairingState{}, errors.New("the pairing expired")
		case state == api.PairingOffered && ps.Offer != nil:
			return ps, nil
		case state == api.PairingGranted && ps.State == api.PairingGranted && ps.Grant != nil:
			return ps, nil
		}
		if err := sleepCtx(ctx, pairingReadGap-time.Since(read)); err != nil {
			return api.PairingState{}, err
		}
	}
	return api.PairingState{}, errors.New("the pairing expired")
}

// sleepCtx waits for d, or returns ctx's error when ctx ends first.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
