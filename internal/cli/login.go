package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon"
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
// be run again and resumes with the same keys. --rejoin pairs the device
// again as a new device of its account, and --recover adds it with the
// account's recovery string. What runs depends on the stored state, as
// follows; on an unpinned device an unfinished recovery takes precedence.
//
//	state                        login               --rejoin             --recover
//	pinned                       log in again        move aside, join     only with --rejoin
//	unpinned, nothing stored     join or genesis     refused              recovery
//	unpinned, rejoin_old         join its genesis    as login             recovery of its genesis
//	unpinned, recovery stored    refused             refused              continue the recovery
func (c *CLI) login(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	email := fs.String("email", "", "log in with a code sent to this address instead of GitHub")
	name := fs.String("name", "", "this device's name (default: the host name)")
	relayFlag := fs.String("relay", "", "the relay URL")
	rejoin := fs.Bool("rejoin", false, "pair this device again as a new device of its account")
	recov := fs.Bool("recover", false, "add this device to its account with the recovery string, read from the terminal")
	keep := fs.Bool("keep-devices", false, "with --recover, keep the account's other devices")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return c.help([]string{"login"})
	} else if err != nil {
		return usagef("%s", err.Error())
	}
	if fs.NArg() > 0 {
		return usagef("login takes no arguments")
	}
	if *keep && !*recov {
		return usagef("--keep-devices goes only with --recover")
	}
	relayURL, err := c.relayURL(*relayFlag)
	if err != nil {
		return err
	}
	st, err := store.Open(c.Dirs.StateDB())
	if err != nil {
		return err
	}
	pin, pinned, err := st.Pin()
	if err != nil {
		_ = st.Close()
		return err
	}
	l := &loginRun{c: c, st: st, relayURL: relayURL, email: *email, name: *name,
		explicitRelay: *relayFlag != "" || c.Getenv("FALAR_RELAY") != ""}
	defer func() {
		l.releaseDaemon()
		_ = l.st.Close()
	}()
	if l.dev, err = c.loadDevice(*name); err != nil {
		return err
	}
	if pinned {
		if *recov && !*rejoin {
			return errors.New("this device is in an account; recovery runs only together with --rejoin, which first moves this device's state aside")
		}
		if l.account, err = pinnedAccount(l.st); err != nil {
			return err
		}
		if err := l.settlePinned(ctx); err != nil {
			return err
		}
		switch {
		case !*rejoin:
			return l.loginPinned(ctx, pin)
		case *recov:
			return l.rejoinRecover(ctx, pin, *keep)
		}
		if err := l.rejoinPinned(ctx, pin); err != nil {
			return err
		}
	}
	return l.loginUnpinned(ctx, *rejoin, *recov, *keep)
}

// pinnedAccount returns the account of the chain st has pinned.
func pinnedAccount(st *store.Store) (string, error) {
	links, err := st.Links()
	if err != nil {
		return "", err
	}
	g, err := links[0].Body()
	if err != nil {
		return "", err
	}
	return g.Account, nil
}

// loginUnpinned runs a login on a device without a pin, by the table at
// login.
func (l *loginRun) loginUnpinned(ctx context.Context, rejoin, recov, keep bool) error {
	old, err := loadRejoinOld(l.st)
	if err != nil {
		return err
	}
	l.old = old
	if old != nil && l.name == "" && names.ValidName(old.Name) == nil {
		l.dev.name = old.Name
	}
	recovering := false
	for _, k := range []string{metaRecoverPending, metaRecoverReplace} {
		_, ok, err := l.st.GetMeta(k)
		if err != nil {
			return err
		}
		recovering = recovering || ok
	}
	switch {
	case recov:
		return l.recover(ctx, keep)
	case recovering:
		return errors.New("a recovery of this device is unfinished; run falar login --recover to continue it")
	case rejoin && old == nil:
		return errors.New("this device is not in an account yet; run falar login")
	}
	if err := l.sessionOrNewID(ctx); err != nil {
		return err
	}
	if err := l.joinOrCreate(ctx); err != nil {
		return err
	}
	return l.done(ctx)
}

// joinOrCreate puts an unpinned device into its account's chain. It
// settles a genesis an earlier run recorded, creates the chain when the
// account has none, and joins it otherwise. A device with a rejoin record
// only joins.
func (l *loginRun) joinOrCreate(ctx context.Context) error {
	if l.old != nil {
		return l.join(ctx)
	}
	settled, err := l.settleGenesis(ctx)
	if err != nil || settled {
		return err
	}
	hasChain, _, err := l.st.GetMeta(metaHasChain)
	if err != nil {
		return err
	}
	if hasChain != "1" {
		return l.createGenesis(ctx)
	}
	return l.join(ctx)
}

// sessionOrNewID gets a working device token. A relay that refuses this
// device's login with forbidden holds its ID as revoked, so the device
// continues under a new ID.
func (l *loginRun) sessionOrNewID(ctx context.Context) error {
	err := l.session(ctx)
	if isCode(err, api.CodeForbidden) {
		return l.newIdentity(ctx)
	}
	return err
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
		return l.done(ctx)
	}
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
		l.c.printf("%s\n", l.c.outStyles().warn("The stored login is for another account, not the one this device's chain belongs to; logging in again."))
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
			l.c.printf("%s\n", l.c.outStyles().warn(fmt.Sprintf("The relay no longer accepts this device's token (refused since %s); logging in again.", l.c.stamp(refused.At))))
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
	l.c.printf("%s\n", l.c.outStyles().warn("The relay no longer accepts this device's token; logging in again."))
	return l.loginAgain(ctx)
}

// loginAgain logs a pinned device in again and starts the daemon.
func (l *loginRun) loginAgain(ctx context.Context) error {
	if err := l.logIn(ctx); err != nil {
		if isCode(err, api.CodeForbidden) {
			// The relay's refusal is unauthenticated: it says only that
			// this device is not in the chain of the account the login
			// reached, which may be another account's.
			return errors.New("the relay refused this device's login: the device is not in the device chain of the account the login reached, " +
				"or the login used another account's identity. Check with falar devices on another device of the account. " +
				"If this device was removed, run falar login --rejoin to pair it again as a new device")
		}
		return err
	}
	return l.done(ctx)
}

// done reports the device as set up, gives the daemon lock back, starts the
// daemon and waits until it knows the login.
func (l *loginRun) done(ctx context.Context) error {
	l.releaseDaemon()
	l.c.printf("%s\n", l.c.outStyles().ok(fmt.Sprintf("This device is set up as %q.", escape(l.dev.name))))
	if err := l.c.StartDaemon(); err != nil {
		_, _ = fmt.Fprintln(l.c.Err, l.c.errStyles().bad("falar: the daemon did not start: "+escape(err.Error())))
		return nil
	}
	l.c.awaitLogin(ctx)
	return nil
}

// How long and how often a login asks whether the daemon has loaded it.
var (
	loadedWait = 5 * time.Second
	loadedPoll = 100 * time.Millisecond
)

// awaitLogin waits until the running daemon has loaded what a login stored.
// One that ran before looks for it only every 2 seconds, and until then
// says that this device is not set up or that its token is refused. The
// login holds whatever the daemon does, so this gives up without a word.
func (c *CLI) awaitLogin(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, loadedWait)
	defer cancel()
	d, err := c.Daemon()
	for err == nil {
		var st daemon.Status
		st, err = d.Status(ctx)
		if err == nil && st.State != daemon.StateNotSetUp && st.State != daemon.StateTokenRevoked {
			return
		}
		if err == nil {
			err = sleepCtx(ctx, loadedPoll)
		}
	}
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
	name     string // --name; empty for the default
	relayURL string
	email    string
	creds    paths.Credentials
	rc       *relay.Client
	// account is the pinned chain's account, which a new login must
	// answer with; empty before the device has a chain.
	account       string
	explicitRelay bool // the relay came from --relay or FALAR_RELAY
	// old is the stored rejoin record: the device joins only its genesis
	// and never creates one.
	old *daemon.RejoinOld
	// unlock releases the daemon lock this login holds; nil when none.
	unlock func()
	// asked is set once refusal asked the daemon, which answered refused.
	asked   bool
	refused error
}

// refusal is the daemon's refusal of a login an agent may be running, nil
// without one. No other answer counts, since a login also has to work
// without a daemon. It asks once, so the answer still holds after this
// login has stopped the daemon.
func (l *loginRun) refusal(ctx context.Context) error {
	if !l.asked {
		l.asked = true
		if err := l.c.checkTerminal(ctx); refusedCaller(err) {
			l.refused = err
		}
	}
	return l.refused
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
	hasChain, err := l.authenticate(ctx)
	if err != nil {
		return err
	}
	return l.saveLogin(hasChain)
}

// authenticate logs this device in and keeps the new credentials in memory
// only. It reports whether the account has a chain.
func (l *loginRun) authenticate(ctx context.Context) (bool, error) {
	anon, err := relay.New(l.relayURL, "", l.c.HTTP)
	if err != nil {
		return false, err
	}
	cfg, err := anon.Config(ctx)
	if err != nil {
		return false, err
	}
	if err := checkTermsConfig(cfg); err != nil {
		return false, err
	}
	if cfg.PrivacyURL != "" {
		l.c.printf("Before you log in: how falar handles personal data\n  %s\n", l.c.outStyles().link(escape(cfg.PrivacyURL)))
	}
	var res api.LoginResult
	if l.email != "" {
		res, err = l.emailLogin(ctx, anon, cfg)
	} else {
		res, err = l.githubLogin(ctx, anon, cfg)
	}
	if err != nil {
		return false, err
	}
	if res.DeviceID != l.dev.signer.ID() {
		return false, errors.New("the relay answered the login for another device")
	}
	creds := paths.Credentials{Relay: l.relayURL, Account: res.Account, DeviceID: res.DeviceID, DeviceToken: res.DeviceToken}
	if err := creds.Check(); err != nil {
		return false, fmt.Errorf("the relay's login answer is invalid: %w", err)
	}
	if l.account != "" && res.Account != l.account {
		return false, errors.New("the relay answered the login for another account, not the one this device's chain belongs to; nothing was saved")
	}
	rc, err := relay.New(l.relayURL, res.DeviceToken, l.c.HTTP)
	if err != nil {
		return false, err
	}
	l.creds, l.rc = creds, rc
	return res.HasChain, nil
}

// saveLogin stores the credentials authenticate got.
func (l *loginRun) saveLogin(hasChain bool) error {
	if err := paths.SaveCredentials(l.c.Dirs, l.creds); err != nil {
		return err
	}
	v := "0"
	if hasChain {
		v = "1"
	}
	return l.st.SetMeta(metaHasChain, v)
}

func (l *loginRun) hello(credential []byte) api.DeviceHello {
	return api.DeviceHello{Sign: l.dev.signer.PublicKey(), Name: l.dev.name, Proof: api.LoginProof(l.dev.signer, credential)}
}

// loginWithTerms runs login without a terms version. If the relay answers
// terms_required and cfg names a version, it asks the user and, on yes,
// runs login once more with that version. With askFirst it asks before the
// first login instead, which then carries the version: the relay ignores a
// version the account accepted before.
func (l *loginRun) loginWithTerms(ctx context.Context, cfg api.Config, askFirst bool, login func(terms string) (api.LoginResult, error)) (api.LoginResult, error) {
	if !askFirst || cfg.TermsVersion == "" {
		res, err := login("")
		if !isCode(err, api.CodeTermsRequired) || cfg.TermsVersion == "" {
			if err == nil {
				l.deletionCancelled(res)
			}
			return res, err
		}
	}
	if err := l.acceptTerms(ctx, cfg); err != nil {
		return api.LoginResult{}, err
	}
	res, err := login(cfg.TermsVersion)
	if err != nil {
		return api.LoginResult{}, err
	}
	l.c.printf("%s\n", l.c.outStyles().ok(fmt.Sprintf("You agreed to the terms, version %s: %s", escape(cfg.TermsVersion), escape(cfg.TermsURL))))
	l.deletionCancelled(res)
	l.c.printf("You can withdraw from this contract within 14 days: run \"falar withdraw\". Details: the section on the right of withdrawal in the terms.\n")
	return res, nil
}

// deletionCancelled says so when the login cancelled the deletion a
// withdrawal scheduled. The relay cleared every token of the account, so
// each other machine logs in again too.
func (l *loginRun) deletionCancelled(res api.LoginResult) {
	if !res.WithdrawalCancelled {
		return
	}
	l.c.printf("%s\n%s\n", l.c.outStyles().ok("The deletion that was scheduled after your withdrawal is cancelled. Your account and its data stay. "+
		"Your earlier contract ended with the withdrawal; what you just agreed to is a new contract. "+
		"If you withdraw again within the next 30 days, a login can no longer stop the deletion (see the section on termination in the terms)."),
		`Run "falar login" on each of your other machines as well.`)
}

// acceptTerms asks on the terminal whether the user agrees to the terms of
// cfg. Only the user concludes the contract, so the daemon's refusal stops
// it.
func (l *loginRun) acceptTerms(ctx context.Context, cfg api.Config) error {
	term, err := l.c.terminal()
	if err != nil {
		return errTermsNoTerminal
	}
	defer func() { _ = term.Close() }()
	if err := l.refusal(ctx); err != nil {
		return err
	}
	ok, err := l.c.askTerms(ctx, term, cfg)
	if err != nil {
		return err
	}
	if !ok {
		return errTermsDeclined
	}
	return nil
}

// githubLogin runs GitHub's device flow and logs in with its token. The
// relay revokes every token it is sent, so a login retried after
// terms_required runs the device flow again. A device without a chain asks
// about the terms before the device flow, so one flow is enough.
func (l *loginRun) githubLogin(ctx context.Context, rc *relay.Client, cfg api.Config) (api.LoginResult, error) {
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
	login := func(terms string) (api.LoginResult, error) {
		da, err := oc.DeviceAuth(octx)
		if err != nil {
			return api.LoginResult{}, fmt.Errorf("GitHub login: %w", err)
		}
		st := l.c.outStyles()
		l.c.printf("To log in with GitHub, open %s and enter the code %s\n", st.link(escape(da.VerificationURI)), st.hi(escape(da.UserCode)))
		p := l.c.waiting("Waiting for you to enter the code on GitHub")
		tok, err := oc.DeviceAccessToken(octx, da)
		if err != nil {
			p.end("")
			return api.LoginResult{}, fmt.Errorf("GitHub login: %w", err)
		}
		p.set("Logging in")
		res, err := rc.LoginGitHub(ctx, api.GitHubLogin{GitHubToken: tok.AccessToken, Device: l.hello(api.GitHubCredential(tok.AccessToken)), Terms: terms})
		if err != nil {
			p.end("")
			return res, err
		}
		p.end("Logged in with GitHub.")
		return res, nil
	}
	return l.loginWithTerms(ctx, cfg, l.account == "", login)
}

func loopbackURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && ip.IsLoopback()
}

// emailLogin logs in with a mailed code. After terms_required the relay
// takes the same code once more, with the terms accepted.
func (l *loginRun) emailLogin(ctx context.Context, rc *relay.Client, cfg api.Config) (api.LoginResult, error) {
	started, err := rc.EmailStart(ctx, l.email)
	if err != nil {
		return api.LoginResult{}, err
	}
	if cfg.ClosedBeta {
		l.c.printf("If this address is invited, a code is on its way. falar takes new accounts by invitation only at the moment: https://falar.dev\n")
	} else {
		l.c.printf("A login code was sent to %s.\n", escape(l.email))
	}
	l.c.printf("%s", l.c.outStyles().ask("Enter the code from the email: "))
	code, err := l.c.readLine(ctx)
	if err != nil {
		return api.LoginResult{}, errors.New("no code was entered")
	}
	code = strings.TrimSpace(code)
	device := l.hello(api.EmailCredential(started.LoginID, code))
	return l.loginWithTerms(ctx, cfg, false, func(terms string) (api.LoginResult, error) {
		return rc.EmailFinish(ctx, api.EmailFinish{LoginID: started.LoginID, Code: code, Device: device, Terms: terms})
	})
}

// relogin logs in again with the same keys after the relay refused the
// stored token.
func (l *loginRun) relogin(ctx context.Context) error {
	l.c.printf("%s\n", l.c.outStyles().warn("The relay no longer accepts this device's token; logging in again."))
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
		case err == nil && len(page.Links) > 0 && l.otherGenesis(page.Links[0]):
			// Only a served genesis that verifies on its own proves that
			// another device created the account's chain first; any other
			// answer leaves this one pending, since joining replaces the
			// keys it names.
			if err := l.st.SetOwnLinkStatus(g.Hash(), store.OwnSuperseded); err != nil {
				return false, err
			}
			if err := l.st.SetMeta(metaHasChain, "1"); err != nil {
				return false, err
			}
			l.c.printf("%s\n", l.c.outStyles().warn("Another device created this account first; this device joins it instead."))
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

// otherGenesis reports whether g is a genesis of the login's account that
// verifies on its own.
func (l *loginRun) otherGenesis(g chain.Link) bool {
	st, err := chain.Verify([]chain.Link{g}, chain.Pin{Genesis: g.Hash()}, time.Now())
	return err == nil && st.Account() == l.creds.Account
}

// pinGenesis stores the accepted genesis and pins it, then marks it
// accepted. In that order an interrupted login leaves a pinned chain with
// the genesis still pending, which the next login settles, instead of an
// accepted genesis without a pin, which would make it create another.
func (l *loginRun) pinGenesis(g chain.Link) error {
	st, err := chain.Verify([]chain.Link{g}, chain.Pin{Genesis: g.Hash()}, time.Now())
	if err != nil {
		return err
	}
	if _, ok := st.Device(l.dev.signer.ID()); !ok {
		return errors.New("the account's first link does not name this device's key; nothing was pinned")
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

// createGenesis creates the account's chain with a new recovery key. The
// recovery string goes only to the terminal, and not to one an agent may be
// using.
func (l *loginRun) createGenesis(ctx context.Context) error {
	term, err := l.c.terminal()
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	if err := l.refusal(ctx); err != nil {
		return err
	}
	seed, err := devicekey.NewSeed()
	if err != nil {
		return err
	}
	l.c.printf("This is the first device of the account; its recovery string is shown on the terminal.\n")
	st := termStyles(term)
	term.Printf("\n%s\n"+
		"it can recover the account when every device is lost, and it is shown only now.\n\n"+
		"%s\n\n%s", st.warn("Write down the account's recovery string and keep it offline:"),
		st.secret("Recovery string:", seed.RecoveryString()), st.ask("Press Enter once it is written down. "))
	if _, err := term.ReadLine(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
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

// join pairs this device with a device already in the account. A device
// with a rejoin record joins only its genesis. A relay that refuses the
// pairing with forbidden holds this device's ID as active from an earlier
// attempt's late add, so the device continues under a new ID once.
func (l *loginRun) join(ctx context.Context) error {
	jn, created, err := l.startPairing(ctx)
	if isCode(err, api.CodeForbidden) {
		if err := l.newIdentity(ctx); err != nil {
			return err
		}
		jn, created, err = l.startPairing(ctx)
	}
	if err != nil {
		return err
	}
	id := l.dev.signer.ID()
	st := l.c.outStyles()
	l.c.printf("This device: %s (%s)\nOn a device already in this account, run: %s\n", st.hi(escape(l.dev.name)), st.hi(id.String()),
		st.hi("falar devices approve "+id.String()))
	if err := l.pair(ctx, jn, created); err != nil {
		if aerr := l.rc.Abort(context.WithoutCancel(ctx), created.ID); aerr != nil && !isAnswer(aerr) {
			_, _ = fmt.Fprintln(l.c.Err, l.c.errStyles().bad("falar: the pairing could not be aborted on the relay: "+escape(aerr.Error())))
		}
		if l.old != nil && (errors.Is(err, errPairingAborted) || errors.Is(err, errPairingExpired)) {
			return fmt.Errorf("%w; if the account is at its machine limit, revoke this device's old ID %s from another device, then run falar login again", err, shortID(l.old.OldID.String()))
		}
		return fmt.Errorf("%w; start again with falar login", err)
	}
	return nil
}

// startPairing opens a pairing attempt with a new encryption key.
func (l *loginRun) startPairing(ctx context.Context) (*pairing.Joiner, api.PairingCreated, error) {
	if err := l.newJoinKey(); err != nil {
		return nil, api.PairingCreated{}, err
	}
	jn, commit, err := pairing.NewJoiner(pairing.Identity{Sign: l.dev.signer.PublicKey(), Enc: l.dev.enc.Public(), Name: l.dev.name})
	if err != nil {
		return nil, api.PairingCreated{}, err
	}
	if l.old != nil {
		jn.RequireGenesis(l.old.Genesis)
	}
	created, err := l.rc.StartPairing(ctx, commit)
	return jn, created, err
}

// newJoinKey gives this device a new encryption key for the next pairing
// attempt and saves it before the Commit names it, so no key an earlier
// attempt revealed is committed to again. While the store holds a genesis
// link of this device's own, the replaced key is kept as a retired key and
// listed in meta retained_keys: the relay answer that led to the join may
// be false, and the genesis names the key.
func (l *loginRun) newJoinKey() error {
	if err := l.genesisUnsettled(); err != nil {
		return err
	}
	ks := keystore.FileStore{Path: l.c.Dirs.KeysFile()}
	keys, err := ks.Load()
	if err != nil {
		return err
	}
	ownGenesis, err := l.ownGenesis()
	if err != nil {
		return err
	}
	if ownGenesis {
		var retained []string
		if v, ok, err := l.st.GetMeta(daemon.MetaRetainedKeys); err != nil {
			return err
		} else if ok {
			if err := json.Unmarshal([]byte(v), &retained); err != nil {
				return fmt.Errorf("the stored retained keys are invalid: %w", err)
			}
		}
		cur, err := keys.Current()
		if err != nil {
			return err
		}
		id := cur.Public().KeyID()
		if err := saveMeta(l.st, daemon.MetaRetainedKeys, append(retained, hex.EncodeToString(id[:]))); err != nil {
			return err
		}
		if keys, _, err = keys.Rotate(time.Now()); err != nil {
			return err
		}
	} else if _, err := keys.NewJoinKey(); err != nil {
		return err
	}
	if err := ks.Save(keys); err != nil {
		return err
	}
	enc, err := keys.Current()
	if err != nil {
		return err
	}
	l.dev.enc = enc
	return nil
}

// ownGenesis reports whether the store holds an own link at seq 0, of any
// status.
func (l *loginRun) ownGenesis() (bool, error) {
	own, err := l.st.OwnLinks()
	if err != nil {
		return false, err
	}
	return len(own) > 0 && own[0].Seq == 0, nil
}

func (l *loginRun) pair(ctx context.Context, jn *pairing.Joiner, created api.PairingCreated) error {
	p := l.c.waiting("Waiting for another device to approve this one")
	offered, err := l.waitPairing(ctx, created, api.PairingOffered)
	if err != nil {
		p.end("")
		return err
	}
	p.end("Another device is approving this one.")
	reveal, err := jn.Reveal(*offered.Offer)
	if err != nil {
		return fmt.Errorf("the approving device's offer is invalid: %w", err)
	}
	if err := l.rc.Reveal(ctx, created.ID, reveal); err != nil {
		return err
	}
	var code string
	for !sixDigits(code) {
		l.c.printf("%s", l.c.outStyles().ask(codePrompt))
		if code, err = l.c.readLine(ctx); err != nil {
			return errors.New("no code was entered")
		}
	}
	if err := jn.Confirm(code); err != nil {
		return errors.New("the code does not match the approving device's code; the pairing was aborted")
	}
	p = l.c.waiting("Waiting for the approving device to confirm")
	granted, err := l.waitPairing(ctx, created, api.PairingGranted)
	p.end("")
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

// errGenesisUnsettled ends a login that would replace keys a genesis of
// this device's own names, while the relay may hold that genesis.
var errGenesisUnsettled = errors.New("the account this device created is not settled yet; run falar login again later")

// genesisUnsettled returns errGenesisUnsettled while the store holds an
// own link at seq 0 that is not known to be superseded. A superseded one
// lost a creation race, and its device must still be able to join.
func (l *loginRun) genesisUnsettled() error {
	own, err := l.st.OwnLinks()
	if err != nil {
		return err
	}
	for _, o := range own {
		if o.Seq == 0 && o.Status != store.OwnSuperseded {
			return errGenesisUnsettled
		}
	}
	return nil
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
			return api.PairingState{}, errPairingAborted
		case ps.State == api.PairingExpired:
			return api.PairingState{}, errPairingExpired
		case state == api.PairingOffered && ps.Offer != nil:
			return ps, nil
		case state == api.PairingGranted && ps.State == api.PairingGranted && ps.Grant != nil:
			return ps, nil
		}
		if err := sleepCtx(ctx, pairingReadGap-time.Since(read)); err != nil {
			return api.PairingState{}, err
		}
	}
	return api.PairingState{}, errPairingExpired
}

var (
	errPairingAborted = errors.New("the pairing was aborted")
	errPairingExpired = errors.New("the pairing expired")
)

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
