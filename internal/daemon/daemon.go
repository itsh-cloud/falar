package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"golang.org/x/sys/unix"
)

const (
	metaCursor = "relay_cursor"

	maintainEvery = 10 * time.Minute
	livenessEvery = 30 * time.Second
	// chainSyncGap is the least time between two chain syncs that chain
	// events trigger.
	chainSyncGap = time.Second
	// warnLogGap is the least time between two log lines of one warning
	// kind after the line of a new warning row.
	warnLogGap = time.Minute
	// maxSenderSyncs bounds the unknown senders a sync is remembered for.
	maxSenderSyncs = 1024
)

// relayDriven are the warning kinds an unauthenticated relay can cause at
// will: they come before a signature is verified or from relay answers.
// They are stored apart from alarms so they cannot evict them.
var relayDriven = map[string]bool{
	warnBadEnvelope: true, warnBadSignature: true, warnHeldFull: true, warnSendRefused: true, warnSessionsInval: true,
}

// config is what a daemon runs with. Zero durations and nil functions take
// their defaults.
type config struct {
	store      *store.Store
	relay      *relay.Client
	creds      paths.Credentials
	keys       keystore.Keys
	log        *slog.Logger
	transports []relay.Transport // nil: the relay client's order
	now        func() time.Time
	pidAlive   func(int) bool
	waitTimer  func(time.Duration) <-chan time.Time
	retryBase  time.Duration // first outbox backoff
	tick       time.Duration // outbox poll interval
	waitRetry  time.Duration // first chain sync after a Wait verdict
}

// daemon is the running state of one device's daemon.
type daemon struct {
	cfg     config
	store   *store.Store
	relay   *relay.Client
	chain   *ChainMgr
	signer  *devicekey.Signer
	keys    keystore.Keys
	account string
	self    devicekey.ID
	log     *slog.Logger
	now     func() time.Time

	revoked   chan struct{} // closed when the relay refuses the token
	revokeOne sync.Once
	wake      chan struct{} // nudges the sender loop
	chainWake chan struct{} // asks the chain sync loop for a sync
	recvMu    sync.Mutex    // one receive path at a time: the stream or a held retry
	sessMu    sync.Mutex    // serialises session registration
	approveMu sync.Mutex    // one approval step at a time
	readMu    sync.Mutex    // hands each message out once across read and wait

	mu           sync.Mutex
	state        string
	stream       *relay.Stream
	cancelStream context.CancelFunc
	skipping     bool // a message was left unconsumed; the rest wait for a replay
	arrived      chan struct{}
	peerCache    []Peer
	peersAt      time.Time
	recent       map[[sha256.Size]byte]time.Time
	senderSyncs  map[devicekey.ID]time.Time
	approvals    map[string]*approval
	warnLogged   map[string]time.Time // kind to its last log line
	waitBackoff  time.Duration        // next delay of a sync after a Wait verdict
	waitPending  bool                 // a sync after a Wait verdict is scheduled
}

func newDaemon(cfg config) (*daemon, error) {
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.pidAlive == nil {
		cfg.pidAlive = pidAlive
	}
	if cfg.waitTimer == nil {
		cfg.waitTimer = time.After
	}
	if cfg.retryBase == 0 {
		cfg.retryBase = 2 * time.Second
	}
	if cfg.tick == 0 {
		cfg.tick = time.Second
	}
	if cfg.waitRetry == 0 {
		cfg.waitRetry = 30 * time.Second
	}
	if cfg.log == nil {
		cfg.log = slog.New(slog.DiscardHandler)
	}
	signer := devicekey.NewSigner(cfg.keys.Seed)
	if signer.ID() != cfg.creds.DeviceID {
		return nil, errors.New("the key store does not belong to the logged-in device; run falar login")
	}
	if _, err := cfg.keys.Current(); err != nil {
		return nil, err
	}
	cm, err := newChainMgr(cfg.store, cfg.relay, signer.ID(), cfg.now)
	if err != nil {
		return nil, err
	}
	if cm.State().Account() != cfg.creds.Account {
		return nil, errors.New("the stored login is for another account, not the one this device's chain belongs to; run falar login")
	}
	return &daemon{
		cfg: cfg, store: cfg.store, relay: cfg.relay, chain: cm, signer: signer, keys: cfg.keys,
		account: cfg.creds.Account, self: signer.ID(), log: cfg.log, now: cfg.now,
		revoked: make(chan struct{}), wake: make(chan struct{}, 1), chainWake: make(chan struct{}, 1), state: StateRunning, arrived: make(chan struct{}),
		recent: map[[sha256.Size]byte]time.Time{}, senderSyncs: map[devicekey.ID]time.Time{},
		approvals: map[string]*approval{}, warnLogged: map[string]time.Time{},
	}, nil
}

// markRevoked records that the relay refused the device token.
func (d *daemon) markRevoked() {
	d.setState(StateTokenRevoked)
	d.revokeOne.Do(func() { close(d.revoked) })
}

// run serves the relay side until ctx ends or the relay refuses the token:
// the delivery stream, the outbox, and the periodic sync, session check
// and purge.
func (d *daemon) run(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-d.revoked:
			cancel()
		case <-ctx.Done():
		}
	}()
	var wg sync.WaitGroup
	wg.Go(func() { d.streamLoop(ctx) })
	wg.Go(func() { d.senderLoop(ctx) })
	wg.Go(func() { d.maintain(ctx) })
	wg.Go(func() { d.chainSyncLoop(ctx) })
	wg.Wait()
}

// scheduleWaitSync schedules a chain sync after a Wait verdict, waiting
// cfg.waitRetry and twice as long after each further Wait, up to the
// maintenance interval.
func (d *daemon) scheduleWaitSync() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.waitPending {
		return
	}
	delay := max(d.waitBackoff, d.cfg.waitRetry)
	d.waitBackoff = min(2*delay, maintainEvery)
	d.waitPending = true
	time.AfterFunc(delay, func() {
		d.mu.Lock()
		d.waitPending = false
		d.mu.Unlock()
		d.requestChainSync()
	})
}

// requestChainSync asks for a chain sync; requests made while one waits
// are folded into it.
func (d *daemon) requestChainSync() {
	select {
	case d.chainWake <- struct{}{}:
	default:
	}
}

// chainSyncLoop runs the syncs chain events ask for, at most one per
// chainSyncGap, so a relay sending chain events cannot drive syncs at its
// own rate.
func (d *daemon) chainSyncLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.chainWake:
		}
		if err := d.syncChain(ctx); err != nil && ctx.Err() == nil {
			d.log.Warn("chain sync failed", "err", err)
		}
		if !sleepCtx(ctx, chainSyncGap) {
			return
		}
	}
}

func (d *daemon) maintain(ctx context.Context) {
	d.maintenance(ctx)
	full := time.NewTicker(maintainEvery)
	defer full.Stop()
	live := time.NewTicker(livenessEvery)
	defer live.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-full.C:
			d.maintenance(ctx)
		case <-live.C:
			d.checkSessions(ctx)
		}
	}
}

// maintenance syncs the chain, registers the live sessions with the relay
// again and purges expired local data.
func (d *daemon) maintenance(ctx context.Context) {
	if err := d.chain.ResendRefused(ctx); err != nil && ctx.Err() == nil {
		d.log.Warn("cannot resend a refused link", "err", err)
	}
	if err := d.syncChain(ctx); err != nil && ctx.Err() == nil {
		d.log.Warn("chain sync failed", "err", err)
	}
	d.reRegister(ctx)
	if err := d.store.Purge(d.now()); err != nil {
		d.log.Warn("purge failed", "err", err)
	}
}

// syncChain syncs the chain, then retries held envelopes and resumes a
// paused stream once nothing stops it.
func (d *daemon) syncChain(ctx context.Context) error {
	if err := d.chain.Sync(ctx); err != nil {
		return err
	}
	d.retryHeld(ctx)
	d.checkLateAdd()
	d.mu.Lock()
	skipping, cancel := d.skipping, d.cancelStream
	d.mu.Unlock()
	if skipping && cancel != nil && !d.chain.Stops().Any() {
		cancel() // the stream loop starts again from the cursor
	}
	return nil
}

func (d *daemon) setState(s string) {
	d.mu.Lock()
	d.state = s
	d.mu.Unlock()
}

// nowSecond is the current time in UTC whole seconds, as the store and the
// wire keep it.
func (d *daemon) nowSecond() time.Time {
	return d.now().UTC().Truncate(time.Second)
}

func (d *daemon) cursor() uint64 {
	v, ok, err := d.store.GetMeta(metaCursor)
	if err != nil || !ok {
		return 0
	}
	n, _ := strconv.ParseUint(v, 10, 64)
	return n
}

// loadMetaJSON decodes the JSON value stored under key into v, leaving v
// as it is when there is none. what names the value in a decode error.
func loadMetaJSON(st *store.Store, key, what string, v any) error {
	s, ok, err := st.GetMeta(key)
	if err != nil || !ok {
		return err
	}
	if err := json.Unmarshal([]byte(s), v); err != nil {
		return fmt.Errorf("daemon: stored %s: %w", what, err)
	}
	return nil
}

func saveMetaJSON(st *store.Store, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return st.SetMeta(key, string(b))
}

// warn records a warning. It logs when the warning's row is new and
// otherwise at most once per kind per warnLogGap, so repeated warnings
// cannot grow the log at the relay's pace.
func (d *daemon) warn(kind, subject, detail string) {
	now := d.now()
	created, err := d.store.RecordWarning(relayDriven[kind], kind, subject, detail, now)
	if err != nil {
		d.log.Error("cannot store a warning", "kind", kind, "err", err)
	}
	d.mu.Lock()
	last, logged := d.warnLogged[kind]
	show := created || !logged || now.Sub(last) >= warnLogGap
	if show {
		d.warnLogged[kind] = now
	}
	d.mu.Unlock()
	if show {
		d.log.Warn(detail, "kind", kind, "subject", subject)
	}
}

// userError is an error the local APIs show as is.
type userError struct {
	status int
	text   string
}

func (e *userError) Error() string { return e.text }

func userErr(status int, format string, args ...any) error {
	return &userError{status: status, text: fmt.Sprintf(format, args...)}
}

// relayFailure logs a failed relay call and returns what for the local
// APIs, followed only by the documented text of the relay's error code:
// transport, decode and TLS errors can carry relay-chosen text.
func (d *daemon) relayFailure(status int, what string, err error) error {
	d.log.Warn(what, "err", cutForLog(err.Error()))
	if code := relay.ErrorCode(err); code != "" {
		return userErr(status, "%s: %s", what, api.Error{Code: code}.Text())
	}
	return userErr(status, "%s", what)
}

// maxLogText caps the error text relayFailure logs: the text can come from
// the relay, which must not choose how much of the log it fills.
const maxLogText = 512

// cutForLog cuts s to at most maxLogText bytes on a UTF-8 boundary and marks
// the cut.
func cutForLog(s string) string {
	if len(s) <= maxLogText {
		return s
	}
	cut := maxLogText
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + " [cut]"
}

var (
	errUnknownSession = userErr(http.StatusNotFound, "unknown session")
	errStopped        = userErr(http.StatusConflict, "falar is stopped by a chain alarm: messages are paused; run falar status")
)

// status reports the daemon's state for /status.
func (d *daemon) status() Status {
	st := d.chain.State()
	d.mu.Lock()
	state, s := d.state, d.stream
	d.mu.Unlock()
	out := Status{State: state, Account: d.account, DeviceID: d.self, DeviceName: d.deviceName(),
		ChainSeq: st.Seq(), Stops: d.chain.Stops(), Warnings: []Warning{}}
	if s != nil && state == StateRunning {
		out.Transport = string(s.Transport())
		out.Connected = out.Transport != ""
	}
	if ws, err := d.store.Warnings(statusWarnings); err == nil {
		for _, w := range ws {
			out.Warnings = append(out.Warnings, Warning{Kind: w.Kind, Subject: w.Subject, Count: w.Count,
				FirstAt: w.FirstAt, LastAt: w.LastAt, Detail: w.Detail})
		}
	}
	if live, err := d.store.ListSessions(); err == nil {
		for _, ls := range live {
			if n, err := d.store.UnreadCount(ls.ID); err == nil {
				out.Unread += n
			}
		}
	}
	return out
}

// statusWarnings is how many warnings /status returns.
const statusWarnings = 20

var (
	// ErrFIPSOnly means the process runs with GODEBUG=fips140=only, which
	// disables the X25519 key exchange messages are sealed with.
	ErrFIPSOnly = errors.New("falar cannot run with GODEBUG=fips140=only: message encryption needs X25519, which that mode disables")
	// ErrRunning means another daemon holds the lock.
	ErrRunning = errors.New("another falar daemon is running for this user")

	errNotReady = errors.New("daemon: not set up")
)

const setupPoll = 2 * time.Second

// Run is the daemon process: it holds the daemon lock, serves both sockets
// and, once the device is set up, the relay connection, until ctx ends.
func Run(ctx context.Context, dirs paths.Dirs) error {
	if err := fipsCheck(); err != nil {
		return ErrFIPSOnly
	}
	lock, err := os.OpenFile(dirs.DaemonLock(), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return ErrRunning
	}
	logf, err := openRotatingLog(dirs.DaemonLog(), maxLogSize)
	if err != nil {
		return err
	}
	defer func() { _ = logf.Close() }()
	log := slog.New(slog.NewTextHandler(logf, nil))

	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()
	sv := newServer(log)
	for _, s := range []struct {
		path  string
		admin bool
	}{{dirs.DaemonSocket(), false}, {dirs.AdminSocket(), true}} {
		ln, err := sv.listen(s.path)
		if err != nil {
			return err
		}
		wg.Go(func() {
			if err := sv.serve(ctx, ln, s.admin); err != nil {
				log.Error("local socket failed", "socket", s.path, "err", err)
			}
		})
	}
	for {
		d, st, err := loadCore(dirs, log)
		switch {
		case err == nil:
			log.Info("daemon running", "device", d.self.String())
			sv.core.Store(d)
			d.run(ctx)
			if ctx.Err() == nil {
				// The token was refused: keep answering with that state until
				// a login stores another token, then start over with it.
				waitNewToken(ctx, dirs, d.cfg.creds.DeviceToken)
			}
			sv.core.Store(nil)
			if err := st.Close(); err != nil || ctx.Err() != nil {
				return err
			}
			continue
		case !errors.Is(err, errNotReady):
			log.Error("the daemon cannot start", "err", err)
			return err
		}
		if !sleepCtx(ctx, setupPoll) {
			return nil
		}
	}
}

// waitNewToken returns once the stored credentials hold a token other than
// old, or ctx ends.
func waitNewToken(ctx context.Context, dirs paths.Dirs, old string) {
	for sleepCtx(ctx, setupPoll) {
		if c, err := paths.LoadCredentials(dirs); err == nil && c.DeviceToken != old {
			return
		}
	}
}

// loadCore builds the daemon from the files login writes. errNotReady means
// some are still missing.
func loadCore(dirs paths.Dirs, log *slog.Logger) (*daemon, *store.Store, error) {
	creds, err := paths.LoadCredentials(dirs)
	if errors.Is(err, paths.ErrNoCredentials) {
		return nil, nil, errNotReady
	}
	if err != nil {
		return nil, nil, err
	}
	if env := os.Getenv("FALAR_RELAY"); env != "" && env != creds.Relay {
		return nil, nil, fmt.Errorf("FALAR_RELAY is %s, but this device logged in to %s", env, creds.Relay)
	}
	keys, err := keystore.FileStore{Path: dirs.KeysFile()}.Load()
	if errors.Is(err, keystore.ErrNotFound) {
		return nil, nil, errNotReady
	}
	if err != nil {
		return nil, nil, err
	}
	st, err := store.Open(dirs.StateDB())
	if err != nil {
		return nil, nil, err
	}
	if _, ok, err := st.Pin(); err != nil || !ok {
		_ = st.Close()
		if err == nil {
			err = errNotReady
		}
		return nil, nil, err
	}
	rc, err := relay.New(creds.Relay, creds.DeviceToken, nil)
	if err != nil {
		_ = st.Close()
		return nil, nil, err
	}
	d, err := newDaemon(config{store: st, relay: rc, creds: creds, keys: keys, log: log})
	if err != nil {
		_ = st.Close()
		return nil, nil, err
	}
	return d, st, nil
}

// fipsCheck fails when the encryption keys cannot be used, as under
// GODEBUG=fips140=only.
func fipsCheck() error {
	k, err := devicekey.GenerateEncKey()
	if err != nil {
		return err
	}
	b, err := k.Bytes()
	if err != nil {
		return err
	}
	k2, err := devicekey.ParseEncKey(b)
	if err != nil {
		return err
	}
	_, err = k2.Public().HPKE()
	return err
}
