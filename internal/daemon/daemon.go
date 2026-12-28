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
	"falar.dev/falar/internal/proctab"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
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

// Version is reported by /status; the command sets it.
var Version = "dev"

// relayDriven are the warning kinds an unauthenticated relay can cause at
// will: they come before a signature is verified or from relay answers.
// They are stored apart from alarms so they cannot evict them.
var relayDriven = map[string]bool{
	warnBadEnvelope: true, warnBadSignature: true, warnHeldFull: true, warnSendRefused: true, warnSessionsInval: true,
	warnKeyUnavailable: true, warnControlRefused: true, warnFileMismatch: true,
	warnLinkEndedRelay: true, warnLinkKeyMismatch: true, warnLinkBadRedemption: true,
	warnLinkBadEnvelope: true, warnLinkDropped: true, warnLinkClock: true, warnLinkGap: true,
	warnProjectEndedRelay: true, warnProjectKeyMismatch: true, warnProjectBadRedemption: true,
	warnProjectBadEnvelope: true, warnProjectDropped: true, warnProjectClock: true, warnProjectGap: true,
}

// config is what a daemon runs with. Zero durations and nil functions take
// their defaults.
type config struct {
	dirs     paths.Dirs
	store    *store.Store
	relay    *relay.Client
	creds    paths.Credentials
	keys     keystore.Keys
	keySaver keySaver
	// linkKeys and linkKeySaver are the link key file's keys and writer.
	linkKeys     keystore.LinkKeys
	linkKeySaver linkKeySaver
	// projectKeys and projectKeySaver are those of the project key file.
	projectKeys     keystore.LinkKeys
	projectKeySaver linkKeySaver
	log             *slog.Logger
	transports      []relay.Transport // nil: the relay client's order
	now             func() time.Time
	pidAlive        func(int) bool
	procs           func(int) (proctab.Proc, error) // nil: proctab.Read
	executable      func(int) (string, error)       // nil: proctab.Executable
	waitTimer       func(time.Duration) <-chan time.Time
	retryBase       time.Duration // first outbox backoff
	tick            time.Duration // outbox poll interval
	waitRetry       time.Duration // first chain sync after a Wait verdict
	// rotateEvery is the encryption key rotation interval.
	rotateEvery   time.Duration
	ackEvery      time.Duration // acknowledgement flush interval
	detectEvery   time.Duration // uptime tick, and the most one tick adds
	pauseRetry    time.Duration // between the stream tries of a paused device
	announceDelay time.Duration // from an own link's acceptance to its announcement
	// projectSyncGap, projectListGap, projectTick and listReadGap pace the
	// project loops; zero: the constants of those names.
	projectSyncGap time.Duration
	projectListGap time.Duration
	projectTick    time.Duration
	listReadGap    time.Duration

	// noticePick returns a number below n, where a text begins with what it
	// tells; nil: a random one.
	noticePick func(n int) int

	// releaseSpread bounds the random delay from a reconnect to the release
	// of what waits out its own backoff.
	releaseSpread time.Duration
	// watchNet calls its function after a change of network until its
	// context ends; nil: watchNetwork.
	watchNet func(context.Context, func())

	// tokenRefused reads the refused-token mark; nil: the store's.
	tokenRefused func() (store.TokenRefusal, bool, error)
	// freeSpace returns the bytes free for the user on the file system of
	// a path; nil: statfs.
	freeSpace func(string) (uint64, error)
	// afterTemp runs once a received file's temporary copy is written; an
	// error ends that landing.
	afterTemp func(string) error

	// wakeBypass lets sessions in bypass mode be woken (config.json
	// wake_bypass_sessions).
	wakeBypass bool
	// codexQueue queues notice on a Codex thread; nil: codex queue in the
	// data directory.
	codexQueue func(ctx context.Context, bin, codexHome, thread, notice string) error
	// afterFunc runs f after d; nil: time.AfterFunc.
	afterFunc func(d time.Duration, f func())
	// beforeWakeRows and beforeHookRows run in checkWake and answerHook
	// between the first stop check and the reads of the unread rows; nil
	// outside tests.
	beforeWakeRows func(session string)
	beforeHookRows func(session string)
	// hookBudget bounds a hook answer; zero: 3 s.
	hookBudget time.Duration
	// opCode draws the code of an operation of kind; nil: newOpCode.
	opCode func(kind string) string
	// opProjects is what prepared operations use of projects; nil: this
	// daemon's. Only tests set it.
	opProjects projectOps
	// updates looks for new releases; nil: this daemon does not.
	updates *updates
}

// daemon is the running state of one device's daemon.
type daemon struct {
	cfg     config
	store   *store.Store
	relay   *relay.Client
	chain   *ChainMgr
	signer  *devicekey.Signer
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
	rotateMu  sync.Mutex    // one key store writer: rotation or pruning

	// tokenMu orders the writes of the refused-token mark.
	tokenMu      sync.Mutex
	tokenRefused bool // the relay refused this daemon's token
	tokenChecked bool // the mark was checked against this daemon's token

	announceWake chan struct{} // asks for an announcement
	pauseCheck   chan struct{} // asks a paused device's stream loop for a try
	pauseMu      sync.Mutex    // one change of the pause at a time
	files        fileState
	releases     *releaser

	keyMu sync.Mutex
	keys  keystore.Keys

	// linkMu serialises link setup, sync and ends; linkKeyMu guards every
	// load and save of the link key file.
	linkMu    sync.Mutex
	linkKeyMu sync.Mutex
	linkKeys  keystore.LinkKeys
	linkSyncs *dirtySet // links an xlink event asks to sync

	// projMu serialises what is stored of projects and is never held over a
	// request; projRequests has the lock for that (holdRequests).
	// projKeyMu guards every load and save of the project key file.
	projMu     sync.Mutex
	projKeyMu  sync.Mutex
	projKeys   keystore.LinkKeys
	projPicked map[string]uint64 // free sessions picked, with the list they were picked from; under projMu
	projSyncs  *dirtySet         // projects to read again
	projLists  *dirtySet         // project/member pairs whose session list is new

	projWake, projListWake, projUpWake, projDropWake chan struct{} // nudge the project loops

	projStateMu  sync.Mutex
	projStates   map[string]*projectStatements
	projRead     map[string]projectKnown // where each project's statements were last read in full
	projSynced   map[string]time.Time
	projTried    map[string]time.Time     // when askKnown last asked for each project
	projChain    chain.Hash               // the chain's head at the last sync of the projects
	projStopped  bool                     // a stop held up a sync
	projRetries  map[string]projectRetry  // by the key in projSyncs or projLists
	projTimers   uint64                   // numbers the timers of projRetries
	projAsked    map[string]time.Time     // until when the relay asked to wait, by request (relayWait)
	projReads    uint64                   // state reads begun, which numbers them
	projTaken    map[string]uint64        // the last read taken in of each project
	projHolds    map[string]strangerHold  // stops of the stream since then
	projRequests map[string]chan struct{} // the request lock of each project
	projFull     map[string]time.Time     // when warnFull last warned, by its key; under projMu
	projUnread   map[string]uint64        // reads up to this one began before the last news of the own side
	projDue      map[string]time.Time     // when the next wait for a proof runs out, by the clock of now
	projProved   map[string]relayConn     // where each project's own proof was last posted
	projConn     relayConn                // the last connection the projects were synced for
	projWaited   map[string]time.Time     // when each session's falar mcp last waited for a wake; under turnMu

	opMu     sync.Mutex // one prepare at a time, so its limits hold
	updateMu sync.Mutex // one update notice at a time

	mu           sync.Mutex
	state        string
	stream       *relay.Stream
	cancelStream context.CancelFunc
	pausedSince  time.Time // zero while this device is not paused
	resumedAt    time.Time // the end of the last pause
	skipping     bool      // a message was left unconsumed; the rest wait for a replay
	arrived      chan struct{}
	peerCache    []Peer
	peersAt      time.Time
	recent       map[[sha256.Size]byte]time.Time
	senderSyncs  map[devicekey.ID]time.Time
	approvals    map[string]*approval
	approving    map[string]bool      // pairings an approve runs for
	warnLogged   map[string]time.Time // kind or logThrottled message to its last log line
	waitBackoff  time.Duration        // next delay of a sync after a Wait verdict
	waitPending  bool                 // a sync after a Wait verdict is scheduled
	holdPending  bool                 // a sync that ends a stop of the stream is scheduled
	// raised maps kind and subject to the last record raise made.
	raised     map[string]raisedWarning
	lastTick   time.Time // the previous uptime tick
	lastAnswer time.Time // the relay client's answer time at that tick
	// keyRetry maps a device to the earliest next fetch of its key for
	// its acknowledgements.
	keyRetry map[devicekey.ID]time.Time

	pushes *dirtySet // sessions to report to the relay
	wakes  *dirtySet // sessions to check for a wake
	// mcpPIDs holds, per Codex session, the falar mcp processes that
	// registered for it in this run with their start times, under sessMu.
	mcpPIDs map[string]map[int]int64

	turnMu      sync.Mutex
	turns       map[string]*turn             // by session
	wakeWaiters map[string][]chan WakeAnswer // by session
}

func newDaemon(cfg config) (*daemon, error) {
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.pidAlive == nil {
		cfg.pidAlive = pidAlive
	}
	if cfg.procs == nil {
		cfg.procs = proctab.Read
	}
	if cfg.executable == nil {
		cfg.executable = proctab.Executable
	}
	if cfg.waitTimer == nil {
		cfg.waitTimer = time.After
	}
	if cfg.tokenRefused == nil {
		cfg.tokenRefused = cfg.store.TokenRefused
	}
	if cfg.freeSpace == nil {
		cfg.freeSpace = statfsFree
	}
	if cfg.codexQueue == nil {
		cfg.codexQueue = codexQueue(cfg.dirs.Data)
	}
	if cfg.hookBudget == 0 {
		cfg.hookBudget = hookBudget
	}
	if cfg.opCode == nil {
		cfg.opCode = newOpCode
	}
	if cfg.afterFunc == nil {
		cfg.afterFunc = func(d time.Duration, f func()) { time.AfterFunc(d, f) }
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
	if cfg.rotateEvery == 0 {
		cfg.rotateEvery = rotateEvery
	}
	if cfg.ackEvery == 0 {
		cfg.ackEvery = ackFlushEvery
	}
	if cfg.detectEvery == 0 {
		cfg.detectEvery = detectEvery
	}
	if cfg.announceDelay == 0 {
		cfg.announceDelay = announceDelay
	}
	if cfg.pauseRetry == 0 {
		cfg.pauseRetry = pauseRetry
	}
	if cfg.releaseSpread == 0 {
		cfg.releaseSpread = releaseSpread
	}
	if cfg.watchNet == nil {
		cfg.watchNet = watchNetwork
	}
	if cfg.noticePick == nil {
		cfg.noticePick = randomPick
	}
	if cfg.projectSyncGap == 0 {
		cfg.projectSyncGap = projectSyncGap
	}
	if cfg.projectListGap == 0 {
		cfg.projectListGap = projectListGap
	}
	if cfg.projectTick == 0 {
		cfg.projectTick = projectTick
	}
	if cfg.listReadGap == 0 {
		cfg.listReadGap = listReadGap
	}
	if cfg.keySaver == nil || cfg.linkKeySaver == nil || cfg.projectKeySaver == nil {
		return nil, errors.New("daemon: no key store")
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
	d := &daemon{
		cfg: cfg, store: cfg.store, relay: cfg.relay, chain: cm, signer: signer, keys: cfg.keys, linkKeys: cfg.linkKeys, linkSyncs: newDirtySet(),
		account: cfg.creds.Account, self: signer.ID(), log: cfg.log, now: cfg.now,
		revoked: make(chan struct{}), wake: make(chan struct{}, 1), chainWake: make(chan struct{}, 1), announceWake: make(chan struct{}, 1),
		pauseCheck: make(chan struct{}, 1),
		state:      StateRunning, arrived: make(chan struct{}),
		recent: map[[sha256.Size]byte]time.Time{}, senderSyncs: map[devicekey.ID]time.Time{},
		approvals: map[string]*approval{}, approving: map[string]bool{}, warnLogged: map[string]time.Time{}, raised: map[string]raisedWarning{},
		keyRetry: map[devicekey.ID]time.Time{}, files: newFileState(), releases: newReleaser(),
		pushes: newDirtySet(), wakes: newDirtySet(), mcpPIDs: map[string]map[int]int64{}, turns: map[string]*turn{},
		wakeWaiters: map[string][]chan WakeAnswer{},
		projKeys:    cfg.projectKeys, projPicked: map[string]uint64{}, projSyncs: newDirtySet(), projLists: newDirtySet(),
		projWake: make(chan struct{}, 1), projListWake: make(chan struct{}, 1), projUpWake: make(chan struct{}, 1), projDropWake: make(chan struct{}, 1),
		projStates: map[string]*projectStatements{}, projRead: map[string]projectKnown{}, projSynced: map[string]time.Time{}, projTried: map[string]time.Time{}, projRetries: map[string]projectRetry{},
		projAsked: map[string]time.Time{}, projFull: map[string]time.Time{}, projUnread: map[string]uint64{}, projDue: map[string]time.Time{}, projTaken: map[string]uint64{}, projHolds: map[string]strangerHold{}, projRequests: map[string]chan struct{}{}, projProved: map[string]relayConn{},
		projWaited: map[string]time.Time{},
	}
	if err := d.loadPause(); err != nil {
		return nil, err
	}
	cfg.relay.OnPaused(d.beginPause)
	cfg.relay.OnConnected(d.releaseSoon)
	cm.beforeResend = d.reuploadKey
	cm.onAccepted = d.requestAnnounce
	if err := d.hashPendingFingerprints(); err != nil {
		return nil, err
	}
	return d, nil
}

// markRevoked records that the relay refused the device token.
func (d *daemon) markRevoked() {
	d.tokenMu.Lock()
	d.tokenRefused = true
	if err := d.store.SetTokenRefused(d.cfg.creds.DeviceToken, d.now()); err != nil {
		d.log.Error("cannot record the refused token", "err", err)
	}
	d.tokenMu.Unlock()
	d.setState(StateTokenRevoked)
	d.revokeOne.Do(func() { close(d.revoked) })
}

// tokenAccepted clears the refused-token mark after a successful sync,
// unless the mark names this daemon's own token or this daemon saw its
// token refused. The mark is kept on disk so isolation counts it from a
// restart's first tick, and only a success with another token clears it,
// so a relay that takes the refused token back for a while cannot. A
// daemon runs with one token, so one check is enough.
func (d *daemon) tokenAccepted() {
	d.tokenMu.Lock()
	defer d.tokenMu.Unlock()
	if d.tokenRefused || d.tokenChecked {
		return
	}
	r, ok, err := d.cfg.tokenRefused()
	if err == nil && ok && r.Mark != store.TokenMark(d.cfg.creds.DeviceToken) {
		err = d.store.DeleteMeta(store.MetaTokenRefused)
	}
	if err != nil {
		d.log.Error("cannot clear the refused token", "err", err)
		return
	}
	d.tokenChecked = true
}

// run serves the relay side until ctx ends or the relay refuses the token:
// the delivery stream and the watch for changes of network, the outbox,
// acknowledgements, announcements, key rotation, file uploads and
// downloads, and the periodic sync, session check and purge.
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
	wg.Go(func() { d.cfg.watchNet(ctx, d.networkChanged) })
	wg.Go(func() { d.senderLoop(ctx) })
	wg.Go(func() { d.maintain(ctx) })
	wg.Go(func() { d.chainSyncLoop(ctx) })
	wg.Go(func() { d.rotationLoop(ctx) })
	wg.Go(func() { d.ackLoop(ctx) })
	wg.Go(func() { d.announceLoop(ctx) })
	wg.Go(func() { d.uploadLoop(ctx) })
	wg.Go(func() { d.fetchLoop(ctx) })
	wg.Go(func() { d.pushes.drain(ctx, d.pushStored) })
	wg.Go(func() { d.wakes.drain(ctx, func(_ context.Context, id string) { d.checkWake(id) }) })
	wg.Go(func() {
		d.linkSyncs.drain(ctx, func(ctx context.Context, id string) {
			if err := d.syncLink(ctx, id); err != nil && ctx.Err() == nil {
				d.log.Warn("link sync failed", "link", id, "err", cutForLog(err.Error()))
			}
		})
	})
	wg.Go(func() { d.projSyncs.drainEach(ctx, d.syncProjectEvent) })
	wg.Go(func() { d.projectDropLoop(ctx) })
	wg.Go(func() { d.listReadLoop(ctx) })
	wg.Go(func() { d.projectLoop(ctx) })
	wg.Go(func() { d.projectListLoop(ctx) })
	wg.Go(func() { d.projectUploadLoop(ctx) })
	wg.Wait()
}

// tickEvery runs fn every interval until ctx ends.
func tickEvery(ctx context.Context, interval time.Duration, fn func()) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fn()
		}
	}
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

// endHoldSoon schedules the chain sync that has a stopped stream start again,
// always after cfg.waitRetry, unlike scheduleWaitSync.
func (d *daemon) endHoldSoon() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.holdPending {
		return
	}
	d.holdPending = true
	d.cfg.afterFunc(d.cfg.waitRetry, func() {
		d.mu.Lock()
		d.holdPending = false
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
			d.mu.Lock()
			skipping := d.skipping
			d.mu.Unlock()
			if skipping {
				d.endHoldSoon() // nothing else may ask for a long time
			}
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
	d.cleanLinkKeys()
	if err := d.syncLinks(ctx); err != nil && ctx.Err() == nil {
		d.log.Warn("link sync failed", "err", cutForLog(err.Error()))
	}
	d.cleanProjectKeys()
	if err := d.syncProjects(ctx); err != nil && ctx.Err() == nil {
		d.log.Warn("project sync failed", "err", cutForLog(err.Error()))
	}
	d.readListsSoon()
	var active []devicekey.ID
	for _, e := range d.chain.State().Devices() {
		active = append(active, e.ID)
	}
	if err := d.store.Purge(d.now(), active); err != nil {
		d.log.Warn("purge failed", "err", err)
	}
	if err := d.store.ExpireSigned(d.now()); err != nil {
		d.log.Warn("cannot expire messages", "err", err)
	}
	d.sweepOps(ctx)
}

// syncChain syncs the chain, then clears the warnings about revoked
// devices, retries held envelopes, seals held text and resumes a paused
// stream once nothing stops it.
func (d *daemon) syncChain(ctx context.Context) error {
	if err := d.chain.Sync(ctx); err != nil {
		return err
	}
	d.tokenAccepted() // a sync reads the chain with the token
	d.clearRevoked()
	d.retryHeld(ctx)
	d.flushHeld(ctx)
	d.checkLateAdd()
	d.syncProjectsOnChain()
	d.mu.Lock()
	skipping, cancel := d.skipping, d.cancelStream
	d.mu.Unlock()
	if skipping && cancel != nil && !d.chain.Stops().Any() {
		d.endHolds()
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

// logThrottled logs msg with err at most once per warnLogGap, for failures
// that repeat at a loop's pace.
func (d *daemon) logThrottled(msg string, err error) {
	now := d.now()
	d.mu.Lock()
	last, logged := d.warnLogged[msg]
	show := !logged || now.Sub(last) >= warnLogGap
	if show {
		d.warnLogged[msg] = now
	}
	d.mu.Unlock()
	if show {
		d.log.Error(msg, "err", err)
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
	if refusedPaused(err) || errors.Is(err, errPaused) {
		return errPaused
	}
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
	errUserEnded      = userErr(http.StatusGone, "the user ended this session with falar sessions end, so it can no longer use falar; do not try another way")
	errStopped        = userErr(http.StatusConflict, "%s", TextStopped)
)

// status reports the daemon's state for /status.
func (d *daemon) status() Status {
	st := d.chain.State()
	d.mu.Lock()
	state, s := d.state, d.stream
	if state == StateRunning && !d.pausedSince.IsZero() {
		state = StatePaused
	}
	d.mu.Unlock()
	out := Status{State: state, Account: d.account, DeviceID: d.self, DeviceName: d.deviceName(),
		ChainSeq: st.Seq(), Stops: d.chain.Stops(), Warnings: []Warning{}, Version: Version, Sessions: []LocalSessionInfo{}}
	if v, ok := d.newerRelease(); ok {
		out.LatestVersion = v.String()
	}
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
	if n, err := d.store.WarningCount(); err == nil {
		out.MoreWarnings = max(n-len(out.Warnings), 0)
	}
	if links, err := d.store.XLinks(); err == nil {
		for _, l := range links {
			if l.State != store.LinkEnded {
				out.Links++
			}
		}
	}
	if live, err := d.store.ListSessions(); err == nil {
		for _, ls := range live {
			if n, err := d.store.UnreadCount(ls.ID); err == nil {
				out.Unread += n
			}
			d.turnMu.Lock()
			wake := d.wakeMode(ls)
			d.turnMu.Unlock()
			out.Sessions = append(out.Sessions, LocalSessionInfo{ID: ls.ID, Name: ls.Name, Harness: ls.Harness,
				Status: ls.Status, HookSeen: ls.HookSeenAt, Wake: wake, Dir: ls.Dir})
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

// load is loadCore; tests replace it.
var load = loadCore

// Run is the daemon process: it holds the daemon lock, serves both sockets
// and, once the device is set up, the relay connection, until ctx ends. It
// works in the data directory, so it holds no directory of whoever started
// it.
func Run(ctx context.Context, dirs paths.Dirs) error {
	if err := fipsCheck(); err != nil {
		return ErrFIPSOnly
	}
	if err := os.Chdir(dirs.Data); err != nil {
		return err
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
	sv.shutdown = cancel
	sv.beginLoad()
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
		sv.beginLoad()
		d, st, err := load(dirs, log)
		switch {
		case err == nil:
			log.Info("daemon running", "device", d.self.String())
			sv.endLoad(d)
			// Detection, key pruning and the look for a new release run
			// outside run, so they go on while the relay refuses the token.
			dctx, dcancel := context.WithCancel(ctx)
			var detect sync.WaitGroup
			detect.Go(func() { d.detectLoop(dctx) })
			detect.Go(func() { d.pruneLoop(dctx) })
			detect.Go(func() { d.updateLoop(dctx) })
			// A login that stores another token ends run as well: the
			// relay then refuses the old token on every request, while a
			// stream opened with it may stay up.
			rctx, rcancel := context.WithCancel(ctx)
			go func() {
				waitNewToken(rctx, dirs, d.cfg.creds.DeviceToken)
				rcancel()
			}()
			d.run(rctx)
			rcancel()
			if ctx.Err() == nil {
				// The token was refused or replaced: keep answering with that
				// state until a login stores another token, then start over
				// with it.
				waitNewToken(ctx, dirs, d.cfg.creds.DeviceToken)
			}
			sv.beginLoad()
			dcancel()
			detect.Wait()
			if err := st.Close(); err != nil || ctx.Err() != nil {
				return err
			}
			continue
		case !errors.Is(err, errNotReady):
			log.Error("the daemon cannot start", "err", err)
			return err
		}
		sv.endLoad(nil)
		if !sleepCtx(ctx, setupPoll) {
			return nil
		}
	}
}

// waitNewToken returns once the stored credentials hold a token other than
// old, or ctx ends.
func waitNewToken(ctx context.Context, dirs paths.Dirs, old string) {
	for {
		if c, err := paths.LoadCredentials(dirs); err == nil && c.DeviceToken != old {
			return
		}
		if !sleepCtx(ctx, setupPoll) {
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
	ks := keystore.FileStore{Path: dirs.KeysFile()}
	keys, err := ks.Load()
	if errors.Is(err, keystore.ErrNotFound) {
		return nil, nil, errNotReady
	}
	if err != nil {
		return nil, nil, err
	}
	lks := keystore.LinkStore{Path: dirs.LinkKeysFile()}
	linkKeys, err := lks.Load()
	if err != nil {
		return nil, nil, err
	}
	pks := keystore.LinkStore{Path: dirs.ProjectKeysFile()}
	projectKeys, err := pks.Load()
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
	rotation, err := rotationInterval(creds.Relay, os.Getenv(envRotation))
	if err != nil {
		_ = st.Close()
		return nil, nil, err
	}
	rc, err := relay.New(creds.Relay, creds.DeviceToken, nil)
	if err != nil {
		_ = st.Close()
		return nil, nil, err
	}
	// An unreadable config.json only keeps bypass-mode sessions asleep and
	// the daemon from looking for new releases.
	conf, err := paths.LoadConfig(dirs)
	if err != nil {
		log.Warn("cannot read config.json; sessions in bypass mode are not woken, and falar does not look for new releases", "err", err)
	}
	d, err := newDaemon(config{dirs: dirs, store: st, relay: rc, creds: creds, keys: keys, keySaver: ks, linkKeys: linkKeys, linkKeySaver: lks,
		projectKeys: projectKeys, projectKeySaver: pks, log: log, rotateEvery: rotation,
		wakeBypass: conf.WakeBypassSessions, updates: newUpdates(conf, Version)})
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
