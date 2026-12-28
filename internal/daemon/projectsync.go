package daemon

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/names"
	"falar.dev/falar/protocol/project"
	"falar.dev/falar/protocol/xlink"
)

const warnProjectKeyMismatch = "project_key_mismatch"

// projectSyncGap is the least time between two reads of one project's state
// that events of the relay ask for.
const projectSyncGap = time.Second

// relayConn names one connection to the relay. What the relay told over an
// earlier one says nothing of the time in between, so the statements of a
// project count as known only when they were read on the one that is up.
type relayConn struct {
	stream *relay.Stream
	n      uint64
}

// projectConn returns the connection that is up, or ok false.
func (d *daemon) projectConn() (c relayConn, ok bool) {
	d.mu.Lock()
	s := d.stream
	d.mu.Unlock()
	if s == nil {
		return relayConn{}, false
	}
	n, up := s.Connection()
	return relayConn{s, n}, up
}

// connected reports whether the relay's stream is up.
func (d *daemon) connected() bool {
	_, up := d.projectConn()
	return up
}

// syncProjectsSoon asks for a sync of every project that has not ended.
func (d *daemon) syncProjectsSoon() {
	ps, err := d.store.Projects()
	if err != nil {
		d.log.Error("cannot read projects", "err", err)
		return
	}
	for _, p := range ps {
		if p.State != store.ProjectEnded {
			d.projSyncs.add(p.ID)
		}
	}
}

// syncProjectsOnConn asks for a sync of the projects when the connection is
// one they were not synced for, or with ready set in any case. A poll that
// finds nothing sends no ready event.
func (d *daemon) syncProjectsOnConn(ready bool) {
	conn, up := d.projectConn()
	d.projStateMu.Lock()
	due := ready || up && conn != d.projConn
	if up && conn != d.projConn {
		// What failed without a network says nothing of the new connection.
		for key, r := range d.projRetries {
			r.delay = 0
			d.projRetries[key] = r
		}
	}
	if due {
		d.projConn = conn
	}
	d.projStateMu.Unlock()
	if due {
		d.syncProjectsSoon()
	}
}

// projectKnown is what a complete read of a project's statements holds for: the
// connection, since events may have been missed before it, and the head of the
// account's chain, since a revocation takes machines out of the projects.
type projectKnown struct {
	conn relayConn
	head chain.Hash
	// stale says that this machine learned something since that can make a
	// remove due (readAgain).
	stale bool
}

// knownNow reports whether every statement of project id was read on the
// connection that is up, under the newest chain, after the last news of the own
// side and after the last wait for a proof ran out. A relay that refuses reads
// puts off the remove a read would lead to, so this machine sends nothing until
// then.
func (d *daemon) knownNow(id string) bool {
	conn, up := d.projectConn()
	head := d.chain.Head()
	d.projStateMu.Lock()
	at, ok := d.projRead[id]
	due, waits := d.projDue[id]
	d.projStateMu.Unlock()
	return up && ok && at == projectKnown{conn: conn, head: head} && (!waits || d.now().Before(due))
}

// readAgain has project id read once more before anything is sealed for it. A read
// that began already does not count.
func (d *daemon) readAgain(id string) {
	d.projStateMu.Lock()
	d.projUnread[id] = d.projReads
	d.staleRead(id)
	d.projStateMu.Unlock()
	d.projSyncs.add(id)
}

// staleRead has the last read of project id count no more. The caller holds
// projStateMu.
func (d *daemon) staleRead(id string) {
	if at, ok := d.projRead[id]; ok {
		at.stale = true
		d.projRead[id] = at
	}
}

// askKnown asks for a sync of project id, whose statements a loop or a send
// needs. The loops ask again and again, a relay that has trouble answers once.
func (d *daemon) askKnown(id string) {
	d.projStateMu.Lock()
	wait := time.Since(d.projTried[id]) < d.cfg.retryBase
	if !wait {
		d.projTried[id] = time.Now()
	}
	d.projStateMu.Unlock()
	if !wait {
		d.projSyncs.add(id)
	}
}

// projectRequestLimit bounds one request of a sync.
const projectRequestLimit = 15 * time.Second

// limited makes one request of a sync.
func limited[T any](ctx context.Context, request func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, projectRequestLimit)
	defer cancel()
	return request(ctx)
}

func limitedStep(ctx context.Context, request func(context.Context) error) error {
	_, err := limited(ctx, func(ctx context.Context) (struct{}, error) { return struct{}{}, request(ctx) })
	return err
}

// holdRequests takes the request lock of project id, which whoever changes the
// project over several requests holds: a sync, a rotation and the steps of the
// user. It comes before projMu, and sending, sealing, receiving and the
// session lists never take it.
func (d *daemon) holdRequests(ctx context.Context, id string) (release func(), err error) {
	d.projStateMu.Lock()
	lock, ok := d.projRequests[id]
	if !ok {
		lock = make(chan struct{}, 1)
		d.projRequests[id] = lock
	}
	d.projStateMu.Unlock()
	select {
	case lock <- struct{}{}:
		return func() { <-lock }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// errProjectMoved is the outcome of a request whose project changed meanwhile,
// so that the answer counts for nothing.
var errProjectMoved = errors.New("daemon: the project changed during a request")

// answered runs take with the stored project under projMu when it still is
// what the request p.Pending was posted for.
func (d *daemon) answered(p store.Project, take func(cur store.Project) error) error {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	cur, ok, err := d.store.Project(p.ID)
	if err != nil {
		return err
	}
	if !ok || (cur.State == store.ProjectEnded) != (p.State == store.ProjectEnded) || !bytes.Equal(cur.OwnSign, p.OwnSign) || !bytes.Equal(cur.Pending, p.Pending) {
		return errProjectMoved
	}
	return take(cur)
}

// syncProjectsOnChain syncs the projects once the account's chain has
// changed: a revoked machine leaves them, a new one or a new key needs a
// card, and a join may name a machine that is known only now. It also syncs
// them after a stop, in which a sync leaves things undone.
func (d *daemon) syncProjectsOnChain() {
	head := d.chain.State().Head()
	d.projStateMu.Lock()
	resumed := d.projStopped && !d.chain.Stops().Any()
	due := d.projChain != head || resumed
	d.projChain = head
	if resumed {
		d.projStopped = false
	}
	d.projStateMu.Unlock()
	if due {
		d.syncProjectsSoon()
	}
	if resumed {
		d.readListsSoon()
	}
}

var errNotKnown = errors.New("daemon: the project's statements wait for the relay")

// syncAfterStop has the projects synced once no stop holds them.
func (d *daemon) syncAfterStop() {
	d.projStateMu.Lock()
	d.projStopped = true
	d.projStateMu.Unlock()
}

// projectRetry is the next try of a request about a project after one that
// failed.
type projectRetry struct {
	delay   time.Duration
	pending bool
	set     *dirtySet
	timer   uint64    // the one that is pending
	due     time.Time // when it fires
	began   time.Time // the last run
	from    time.Time // a connect after it makes a pending retry due
}

// beginAsk notes that the work on key begins, which a pending retry would only
// do again.
func (d *daemon) beginAsk(key string) {
	d.projStateMu.Lock()
	defer d.projStateMu.Unlock()
	r := d.projRetries[key]
	r.pending, r.began = false, time.Now()
	d.projRetries[key] = r
}

// askAgain adds key to set, one of the project sets, once more, after at least
// wait, which the relay asked for, and twice as long after each further time,
// up to the maintenance interval: no event may come that asks for it.
func (d *daemon) askAgain(set *dirtySet, key string, wait time.Duration) {
	d.projStateMu.Lock()
	defer d.projStateMu.Unlock()
	r := d.projRetries[key]
	from := r.began
	if wait > 0 {
		from = time.Now().Add(wait)
	}
	delay := max(r.delay, d.cfg.retryBase)
	if d.armAsk(set, key, max(delay, wait), from) {
		r = d.projRetries[key]
		r.delay = min(2*delay, maintainEvery)
		d.projRetries[key] = r
	}
}

// askAt adds key to set after wait, which the relay asked for.
func (d *daemon) askAt(set *dirtySet, key string, wait time.Duration) {
	d.projStateMu.Lock()
	defer d.projStateMu.Unlock()
	d.armAsk(set, key, wait, time.Now().Add(wait))
}

// armAsk has the retry of key pending after wait, unless one is earlier, and
// reports whether it did. Of several waits the shortest counts: what has to wait
// longer sees to that itself (relayWait). The caller holds projStateMu.
func (d *daemon) armAsk(set *dirtySet, key string, wait time.Duration, from time.Time) bool {
	r := d.projRetries[key]
	due := time.Now().Add(wait)
	if r.pending && !due.Before(r.due) {
		return false
	}
	d.projTimers++
	n := d.projTimers
	r.pending, r.set, r.timer, r.due, r.from = true, set, n, due, from
	d.projRetries[key] = r
	d.cfg.afterFunc(wait, func() {
		d.projStateMu.Lock()
		r := d.projRetries[key]
		due := r.pending && r.timer == n
		if due {
			r.pending = false
			d.projRetries[key] = r
		}
		d.projStateMu.Unlock()
		if due {
			set.add(key)
		}
	})
	return true
}

// releaseAsks has the work that waits out its own backoff since before at done
// now. What the sync of the new connection has begun does not wait any more.
func (d *daemon) releaseAsks(at time.Time) {
	d.projStateMu.Lock()
	defer d.projStateMu.Unlock()
	for key, r := range d.projRetries {
		if r.pending && r.from.Before(at) {
			r.pending, r.delay = false, 0
			d.projRetries[key] = r
			r.set.add(key)
		}
	}
}

// heedRelay notes the wait the relay asked for in err, the outcome of request,
// so that no sync asked for meanwhile, as by a new connection, cuts it short.
func (d *daemon) heedRelay(request string, err error) {
	var ae *relay.APIError
	if !errors.As(err, &ae) || ae.RetryAfter <= 0 {
		return
	}
	d.projStateMu.Lock()
	d.projAsked[request] = time.Now().Add(ae.RetryAfter)
	d.projStateMu.Unlock()
}

// relayWait is how long the relay asked to wait with request from now on.
func (d *daemon) relayWait(request string) time.Duration {
	d.projStateMu.Lock()
	defer d.projStateMu.Unlock()
	wait := time.Until(d.projAsked[request])
	if wait <= 0 {
		delete(d.projAsked, request)
	}
	return wait
}

// The kinds of requests in the keys of projAsked, after the project's ID.
// Each keeps to its own retry_after, noted where the request is made, and
// holds up no other:
//   - requestRead: the state, and with accountProjects the account's list
//   - " " and the step of a stored request: redeem, accept, join, leave,
//     announce or end; the proof of a member is posted as a join
//   - requestStatements and requestCards
//
// The key of a session list that is read is the one in projLists. What a
// person asks for is tried at once whatever is noted.
const (
	requestRead       = " read"
	requestStatements = " statements"
	requestCards      = " cards"
)

// syncStep runs a step of a sync of project id that makes requests of kind.
// While the relay asked to wait with those, or with a read the step needs, it
// is left to a later sync.
func (d *daemon) syncStep(id, kind string, step func() error) error {
	wait := d.relayWait(id + kind)
	if wait <= 0 {
		err := step()
		if err == nil {
			return nil
		}
		var held *readHeldError
		if errors.As(err, &held) {
			wait = held.wait
		} else if wait = d.relayWait(id + kind); wait <= 0 {
			return err
		}
		d.log.Info("a step of a project sync waits for the relay", "project", id, "step", strings.TrimSpace(kind), "err", cutForLog(err.Error()))
	}
	d.askAt(d.projSyncs, id, wait)
	return nil
}

// readHeldError is the outcome of a read within a step while the relay asked
// to wait with reads. It does not count for the step's own requests.
type readHeldError struct{ wait time.Duration }

func (e *readHeldError) Error() string {
	return fmt.Sprintf("daemon: the relay asked to wait %v with reading projects", e.wait.Round(time.Second))
}

// readForStep makes the read key stands for within a step.
func readForStep[T any](ctx context.Context, d *daemon, key string, read func(context.Context) (T, error)) (out T, err error) {
	if wait := d.relayWait(key); wait > 0 {
		return out, &readHeldError{wait}
	}
	out, err = limited(ctx, read)
	d.heedRelay(key, err)
	if wait := d.relayWait(key); err != nil && wait > 0 {
		return out, &readHeldError{wait}
	}
	return out, err
}

func (d *daemon) stateForStep(ctx context.Context, id string) (api.ProjectState, error) {
	return readForStep(ctx, d, id+requestRead, func(ctx context.Context) (api.ProjectState, error) { return d.relay.Project(ctx, id) })
}

func (d *daemon) listForStep(ctx context.Context) ([]api.ProjectEntry, error) {
	return readForStep(ctx, d, accountProjects+requestRead, d.relay.Projects)
}

// settleAsk has the work on key of set that ended with err done again, unless
// the relay refused it for good.
func (d *daemon) settleAsk(set *dirtySet, key string, err error) {
	var ae *relay.APIError
	var held *readHeldError
	switch {
	case errors.As(err, &held):
		d.askAt(set, key, held.wait)
	case err == nil:
		d.projStateMu.Lock()
		if !d.projRetries[key].pending {
			delete(d.projRetries, key)
		}
		d.projStateMu.Unlock()
	case errors.Is(err, errStopped):
		d.syncAfterStop()
	case errors.Is(err, errPaused): // the end of the pause asks for it
	case settledRefusal(err):
	case errors.As(err, &ae):
		d.askAgain(set, key, ae.RetryAfter)
	default:
		d.askAgain(set, key, 0)
	}
}

// settledRefusal reports whether err is an answer of the relay that a repeat
// would get again.
func settledRefusal(err error) bool {
	switch relay.ErrorCode(err) {
	case "", api.CodeUnavailable, api.CodeInternal, api.CodeRateLimited:
		return false
	}
	return true
}

// projectEvent asks for the sync the relay's event about project id calls for.
func (d *daemon) projectEvent(id string) {
	if _, ok, err := d.store.Project(id); err == nil && !ok {
		id = accountProjects
	}
	d.projSyncs.add(id)
}

func (d *daemon) syncProjectEvent(ctx context.Context, id string) {
	if d.paused() {
		return
	}
	d.projStateMu.Lock()
	wait := d.cfg.projectSyncGap - time.Since(d.projSynced[id])
	d.projStateMu.Unlock()
	if wait > 0 && !sleepCtx(ctx, wait) {
		return
	}
	d.beginAsk(id)
	p, ok, err := d.store.Project(id)
	switch {
	case err != nil:
	case id == accountProjects:
		err = d.syncAccountProjects(ctx)
	default:
		if !ok || p.State == store.ProjectEnded {
			d.projSyncs.add(accountProjects)
		}
		err = d.syncProject(ctx, id)
	}
	d.projStateMu.Lock()
	d.projSynced[id] = time.Now()
	d.projStateMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	d.settleAsk(d.projSyncs, id, err)
	if err != nil {
		d.log.Warn("project sync failed", "project", id, "err", cutForLog(err.Error()))
	}
}

// accountProjects stands in projSyncs for the list of the account's projects
// this machine is not in, which is read once for many events.
const accountProjects = ""

// syncProjects syncs every stored project and the list of the others.
func (d *daemon) syncProjects(ctx context.Context) error {
	if d.paused() {
		return nil // the end of the pause asks for it
	}
	ps, err := d.store.Projects()
	if err != nil {
		return err
	}
	errs := make([]error, len(ps)+1)
	var wg sync.WaitGroup
	for i, p := range ps {
		wg.Go(func() { errs[i] = d.syncProject(ctx, p.ID) })
	}
	errs[len(ps)] = d.syncAccountProjects(ctx)
	wg.Wait()
	return errors.Join(errs...)
}

// readWaits reports whether the relay asked to wait with the reads of a sync of
// id, and has it synced after that.
func (d *daemon) readWaits(id string) bool {
	wait := d.relayWait(id + requestRead)
	if wait > 0 {
		d.askAt(d.projSyncs, id, wait)
	}
	return wait > 0
}

func (d *daemon) syncAccountProjects(ctx context.Context) error {
	if d.readWaits(accountProjects) {
		return nil
	}
	return d.syncKnownProjects(ctx)
}

func (d *daemon) syncProject(ctx context.Context, id string) error {
	release, err := d.holdRequests(ctx, id)
	if err != nil {
		return err
	}
	defer release()
	return d.syncProjectHeld(ctx, id)
}

// syncProjectHeld resends what the relay has not taken of project id, then
// reads its state and acts on it. The caller holds the request lock.
func (d *daemon) syncProjectHeld(ctx context.Context, id string) error {
	p, ok, err := d.store.Project(id)
	if err != nil || !ok {
		return err
	}
	statements := func() error {
		return d.syncStep(id, requestStatements, func() error { return d.postStatements(ctx, id) })
	}
	var unsettled error
	if p.Pending != nil {
		req, err := decodeProjectRequest(p.Pending)
		if err != nil {
			return err
		}
		unsettled = d.syncStep(id, " "+req.Step, func() error { return d.resendProject(ctx, p) })
		if unsettled != nil && relay.ErrorCode(unsettled) == "" && !errors.Is(unsettled, errPaused) {
			return unsettled
		}
		if p, ok, err = d.store.Project(id); err != nil || !ok {
			return err
		}
	}
	if p.State == store.ProjectEnded {
		return errors.Join(unsettled, statements())
	}
	if d.readWaits(id) {
		return errors.Join(unsettled, statements())
	}
	read, err := d.readProject(ctx, id, nil)
	switch {
	case err != nil && d.readWaits(id):
		return errors.Join(unsettled, statements())
	case err != nil:
		return err
	}
	if unsettled != nil {
		d.settleAsk(d.projSyncs, id, unsettled)
	}
	if read.posts {
		// Each of these waits for its own turn when the relay does not take it.
		// Only the cards, which let others join and judge the proof, wait for it.
		serr := statements()
		proven := false
		perr := d.syncStep(id, " "+api.ProjectStepJoin, func() (err error) { proven, err = d.postProof(ctx, id, read); return err })
		errs := []error{serr, perr, d.syncStep(id, " "+api.ProjectStepAnnounce, func() error { return d.announceProject(ctx, id) })}
		if proven {
			errs = append(errs, d.syncStep(id, requestCards, func() error { return d.postCards(ctx, id) }))
		}
		return errors.Join(errs...)
	}
	if unsettled == nil {
		d.endProjectIfExpired(id)
	}
	return nil
}

// projectRead is one read of a project's state from the relay.
type projectRead struct {
	n     uint64 // reads are numbered as they begin
	at    time.Time
	known projectKnown
	state api.ProjectState
	posts bool // this machine is a member and may owe the relay something
}

// readProject reads the state of project id and takes it in. The rest of a
// sync, what this machine has to post, is left to the caller or to one it asks
// for. then runs in the same section as the taking, and only on a state that
// holds everything known here. A read that a later one overtook is dropped.
func (d *daemon) readProject(ctx context.Context, id string, then func(p store.Project) error) (projectRead, error) {
	asked, ok, err := d.store.Project(id)
	if err != nil || !ok || asked.State == store.ProjectEnded {
		return projectRead{}, err
	}
	before, err := d.projectState(asked)
	if err != nil {
		return projectRead{}, err
	}
	var read projectRead
	read.at = d.now()
	read.known.conn, _ = d.projectConn()
	read.known.head = d.chain.Head()
	d.projStateMu.Lock()
	d.projReads++
	read.n = d.projReads
	d.projStateMu.Unlock()
	read.state, err = limited(ctx, func(ctx context.Context) (api.ProjectState, error) { return d.relay.Project(ctx, id) })
	d.heedRelay(id+requestRead, err)
	switch {
	case relay.ErrorCode(err) == api.CodeNotFound && asked.State == store.ProjectRedeeming:
		return read, nil // the relay never took this redemption
	case noProjectRelay(err):
		return read, d.projectMissing(ctx, asked)
	case err != nil:
		return read, err
	}

	d.projMu.Lock()
	defer d.projMu.Unlock()
	p, ok, err := d.store.Project(id)
	if err != nil || !ok || p.State == store.ProjectEnded {
		return read, err
	}
	d.projStateMu.Lock()
	overtaken := read.n < d.projTaken[id]
	d.projStateMu.Unlock()
	if overtaken || p.State != asked.State || !bytes.Equal(p.OwnSign, asked.OwnSign) {
		return read, errProjectMoved
	}
	now, err := d.projectState(p)
	if err != nil {
		return read, err
	}
	// A message may have brought statements since the read began.
	complete := now.top == before.top
	if !complete {
		d.projSyncs.add(id)
	}
	if read.posts, err = d.applyProjectState(p, read, complete); err != nil {
		return read, err
	}
	d.projStateMu.Lock()
	d.projTaken[id] = read.n
	delete(d.projHolds, id)
	d.projStateMu.Unlock()
	if then == nil {
		return read, nil
	}
	if !complete {
		return read, errProjectMoved
	}
	if p, _, err = d.store.Project(id); err != nil {
		return read, err
	}
	return read, then(p)
}

// syncRefused asks for a read of project id when err says that the relay does
// not have the project or this machine in it as expected. Requests of a sync
// never ask, and a repeated one only once, so no answer keeps the reads going.
func (d *daemon) syncRefused(id string, err error) {
	switch relay.ErrorCode(err) {
	case api.CodeNotFound, api.CodeForbidden, api.CodeProjectPaused:
		d.projSyncs.add(id)
	}
}

// projectMissing ends p, which the relay does not have, once the relay's
// list shows that it knows projects at all: one that went back to an earlier
// release must not end them.
func (d *daemon) projectMissing(ctx context.Context, p store.Project) error {
	list, err := d.listForStep(ctx)
	if err != nil {
		return err
	}
	for _, e := range list {
		if e.ID == p.ID {
			return nil
		}
	}
	return d.answered(p, func(p store.Project) error {
		if p.State != store.ProjectActive && p.State != store.ProjectJoining && !d.now().Before(p.ExpiresAt) {
			d.endProject(p, endExpired, "the invite expired")
			return nil
		}
		d.warnProjectEnd(p, warnProjectEndedRelay, endMissing)
		d.endProject(p, endMissing, "the relay no longer has the project")
		return nil
	})
}

func (d *daemon) warnProjectEnd(p store.Project, kind, reason string) {
	d.warn(kind, p.ID, fmt.Sprintf("project %q: %s", p.Label, projectEndTexts[reason]))
}

// endProjectIfExpired is endIfExpired for a project.
func (d *daemon) endProjectIfExpired(id string) {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	p, ok, err := d.store.Project(id)
	if err != nil || !ok || p.State == store.ProjectActive || p.State == store.ProjectJoining || p.State == store.ProjectEnded || d.now().Before(p.ExpiresAt) {
		return
	}
	if p.Pending != nil {
		if req, err := decodeProjectRequest(p.Pending); err != nil || req.Step == api.ProjectStepRedeem || req.Step == api.ProjectStepAccept {
			return
		}
	}
	d.endProject(p, endExpiredHere, "the invite expired")
}

// resendProject posts p's pending request and settles what the relay
// answered, as resendLocked does for a link. The caller holds the request lock
// and not projMu.
func (d *daemon) resendProject(ctx context.Context, p store.Project) error {
	if p.Pending == nil {
		return nil
	}
	req, err := decodeProjectRequest(p.Pending)
	if err != nil {
		return err
	}
	if req.Step != api.ProjectStepEnd {
		if err := d.blocked(); err != nil {
			return err
		}
	}
	post := func(request func(context.Context) error) {
		err = limitedStep(ctx, request)
		d.heedRelay(p.ID+" "+req.Step, err)
	}
	switch req.Step {
	case api.ProjectStepRedeem:
		post(func(ctx context.Context) error { return d.relay.RedeemProject(ctx, p.ID, *req.Redeem) })
	case api.ProjectStepAccept:
		post(func(ctx context.Context) error { return d.relay.AcceptProject(ctx, p.ID, *req.Accept) })
	case api.ProjectStepJoin:
		// The join stays pending until a member added this machine: the relay
		// takes the same one again and again.
		post(func(ctx context.Context) error { return d.relay.JoinProject(ctx, p.ID, *req.Join) })
		return err
	case stepLeave:
		return d.leaveJoin(ctx, p)
	case api.ProjectStepAnnounce:
		post(func(ctx context.Context) error { return d.relay.AnnounceProject(ctx, p.ID, *req.Announce) })
	case api.ProjectStepEnd:
		post(func(ctx context.Context) error { return d.relay.EndProject(ctx, p.ID, *req.End) })
	default:
		return fmt.Errorf("daemon: stored project request of step %q", req.Step)
	}
	code := relay.ErrorCode(err)
	switch {
	case err == nil:
		return d.answered(p, func(cur store.Project) error { return d.projectRequestTaken(cur, req) })
	case req.Step == api.ProjectStepEnd:
		if code == api.CodeNotFound && d.stillThere(ctx, p.ID) {
			return errStillThere
		}
		if code == api.CodeNotFound || code == api.CodeBadRequest {
			return d.answered(p, func(cur store.Project) error {
				cur.Pending = nil
				return d.store.UpdateProject(cur, devicekey.KeyID{})
			})
		}
	case code == api.CodeNotFound && d.stillThere(ctx, p.ID):
		return errStillThere
	case req.Step == api.ProjectStepRedeem && projectRedeemRefusals[code].reason != "":
		return errors.Join(err, d.answered(p, func(cur store.Project) error {
			d.endProject(cur, projectRedeemRefusals[code].reason, "the relay refused the redemption")
			return nil
		}))
	case code == api.CodeConflict || code == api.CodeNotFound || code == api.CodeBadRequest:
		return d.settleProject(ctx, p, req, err)
	}
	return err
}

// leaveJoin takes this machine's open join of the project p back, which has
// ended here. When a member added it before, it signs its own remove.
func (d *daemon) leaveJoin(ctx context.Context, p store.Project) error {
	signer, err := d.projectSigner(p.ID)
	if err != nil {
		return err
	}
	if !bytes.Equal(signer.PublicKey(), p.OwnSign) {
		return errors.New("daemon: the stored keys of a project are not those of its membership")
	}
	err = limitedStep(ctx, func(ctx context.Context) error { return d.relay.LeaveProjectJoin(ctx, p.ID) })
	d.heedRelay(p.ID+" "+stepLeave, err)
	var ps api.ProjectState
	switch relay.ErrorCode(err) {
	case api.CodeNotFound:
		if d.noProjectsThere(ctx) {
			return err
		}
	case api.CodeConflict:
		if ps, err = d.stateForStep(ctx, p.ID); err != nil {
			return err
		}
		if ps.State == api.ProjectActive && ps.End == nil && ps.Offer == nil {
			return errors.New("daemon: the relay does not show the project this machine was added to")
		}
	default:
		if err != nil {
			return err
		}
	}
	err = d.answered(p, func(p store.Project) error {
		if ps.State == api.ProjectActive && ps.End == nil {
			for _, s := range ps.Sides {
				if s.Side.Valid() {
					if _, err := d.mergeStatements(p, s.Side, s.Statements); err != nil {
						return err
					}
				}
			}
			if err := d.signRemovals(p, p.Self()); err != nil {
				return err
			}
		}
		if p.State != store.ProjectEnded {
			// The daemon stopped between storing the leave and the end.
			if !d.closeProject(p, endLeft, "the user gave up joining", d.nowSecond()) {
				return errors.New("daemon: the end of a project was not stored")
			}
			var err error
			if p, _, err = d.store.Project(p.ID); err != nil {
				return err
			}
		}
		p.Pending = nil
		return d.store.UpdateProject(p, devicekey.KeyID{})
	})
	return err // the statements are a step of their own
}

// settleProject is settleRefused for a project. An announcement the relay
// refused is made again on top of the one it holds.
func (d *daemon) settleProject(ctx context.Context, p store.Project, req projectRequest, refusal error) error {
	ps, err := d.stateForStep(ctx, p.ID)
	if err != nil && relay.ErrorCode(err) != api.CodeNotFound {
		return err
	}
	if err != nil && d.stillThere(ctx, p.ID) {
		return errStillThere
	}
	held := false
	aerr := d.answered(p, func(p store.Project) error {
		switch {
		case err == nil && ownProjectRecordHeld(p, ps, req):
			held = true
			return d.projectRequestTaken(p, req)
		case err == nil && req.Step != api.ProjectStepRedeem && (ps.State == api.ProjectEnded || ps.End != nil):
			d.projectEndedThere(p, ps)
		case req.Step == api.ProjectStepRedeem:
			d.endProject(p, endUsed, "the relay holds another redemption")
		case req.Step == api.ProjectStepAnnounce:
			// Not a reason to end: the state read that follows finds out whether
			// this machine is still a member. A machine on restored data continues
			// from the number of the newest announcement it signed.
			p.Pending = nil
			if held := ownAnnouncement(p, ps); held.Seq > p.OwnSeq {
				p.OwnSeq = held.Seq
			}
			p.FreshKey = true
			return d.store.UpdateProject(p, devicekey.KeyID{})
		default:
			d.warnProjectEnd(p, warnProjectEndedRelay, endRefused)
			d.endProject(p, endRefused, "the relay refused a stored request")
		}
		return nil
	})
	if held {
		return aerr
	}
	return errors.Join(refusal, aerr)
}

// ownAnnouncement is the newest announcement of this machine ps holds, zero
// when there is none.
func ownAnnouncement(p store.Project, ps api.ProjectState) project.Announce {
	for _, m := range membersOf(ps, p.Side) {
		if m.ID != p.Self() || m.Announce == nil {
			continue
		}
		if a, err := project.VerifyAnnounce(*m.Announce, p.OwnSign); err == nil && a.Project.String() == p.ID {
			return a
		}
	}
	return project.Announce{}
}

func membersOf(ps api.ProjectState, side project.Side) []api.ProjectMember {
	for _, s := range ps.Sides {
		if s.Side == side {
			return s.Members
		}
	}
	return nil
}

func ownProjectRecordHeld(p store.Project, ps api.ProjectState, req projectRequest) bool {
	switch req.Step {
	case api.ProjectStepRedeem:
		return len(ps.Redeem) > 0 && bytes.Equal(ps.Redeem, req.Redeem.Sealed)
	case api.ProjectStepAccept:
		return sameRecord(ps.Accept, req.Accept.Accept)
	case api.ProjectStepAnnounce:
		for _, m := range membersOf(ps, p.Side) {
			if m.ID == p.Self() {
				return sameRecord(m.Announce, req.Announce.Announce)
			}
		}
	}
	return false
}

// projectRequestTaken records that the relay took req, the pending request
// of p. The caller holds projMu.
func (d *daemon) projectRequestTaken(p store.Project, req projectRequest) error {
	p.Pending = nil
	switch req.Step {
	case api.ProjectStepRedeem:
		p.State = store.ProjectRedeemed
	case api.ProjectStepAccept:
		p.State = store.ProjectActive
		d.clearLinkWarning(warnProjectPending, p.ID)
	case api.ProjectStepAnnounce:
		a, err := project.VerifyAnnounce(req.Announce.Announce, p.OwnSign)
		if err != nil {
			return err
		}
		if a.KeySince.After(p.OwnKeySince) {
			p.FreshKey = false
		}
		p.OwnSeq, p.OwnKeySince = a.Seq, a.KeySince
		if err := d.store.ReplaceProjectKeys(p.ID, devicekey.KeyID(a.EncHash[:8]), d.nowSecond()); err != nil {
			return err
		}
	}
	if err := d.store.UpdateProject(p, devicekey.KeyID{}); err != nil {
		return err
	}
	if sl, ok := d.currentProjectKeys().Get(p.ID); ok && sl.Secret != nil && req.Step == api.ProjectStepAccept {
		sl.Secret = nil
		if err := d.updateProjectKeys(func(k keystore.LinkKeys) keystore.LinkKeys { return k.With(sl) }); err != nil {
			d.log.Error("cannot delete the invite secret of a project", "project", p.ID, "err", err)
		}
	}
	wakeUp(d.projWake)
	return nil
}

// projectAnnouncement signs the announcement of p with files as what it lets
// in and next, when not nil, as its new key, and returns the request to
// store.
func (d *daemon) projectAnnouncement(p store.Project, files bool, next *devicekey.EncKey) ([]byte, error) {
	sl, ok := d.currentProjectKeys().Get(p.ID)
	if !ok {
		return nil, errProjectKeysMissing
	}
	now := d.nowSecond()
	key, since := next, now
	if key == nil {
		var err error
		if key, err = sl.Current(); err != nil {
			return nil, err
		}
		since = p.OwnKeySince
	}
	pub := key.Public()
	rec, err := project.SignAnnounce(devicekey.NewSigner(sl.Seed), project.Announce{Project: p.PID(), Side: p.Side, Seq: p.OwnSeq + 1,
		EncHash: pub.Hash(), KeySince: since, Files: files, Time: now})
	if err != nil {
		return nil, err
	}
	return projectRequest{Step: api.ProjectStepAnnounce, Announce: &api.ProjectAnnounce{Announce: rec, Enc: pub}}.encode(), nil
}

// announceProject posts the announcement p owes: the first one, one with a
// fresh key after a pause, or one with a new key every linkRotateEvery.
func (d *daemon) announceProject(ctx context.Context, id string) error {
	p, err := d.prepareAnnouncement(id)
	if err != nil {
		return err
	}
	return d.resendProject(ctx, p)
}

// prepareAnnouncement signs and stores the announcement project id owes and
// returns the project with it, or without a pending request when it owes none.
func (d *daemon) prepareAnnouncement(id string) (store.Project, error) {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	none := store.Project{ID: id}
	p, ok, err := d.store.Project(id)
	if err != nil || !ok {
		return none, err
	}
	now := d.nowSecond()
	fresh := d.needsFreshKey(p)
	first := p.OwnSeq == 0 && !fresh
	if p.State != store.ProjectActive || p.Pending != nil || d.blocked() != nil ||
		!first && !fresh && now.Before(p.OwnKeySince.Add(linkRotateEvery)) {
		return none, nil
	}
	var next *devicekey.EncKey
	var key devicekey.KeyID
	if !first {
		// A key made in the second of the last one would not count as newer.
		if !now.After(p.OwnKeySince) {
			now = p.OwnKeySince.Add(time.Second)
			if wait := now.Sub(d.now()); wait > 0 {
				d.cfg.afterFunc(wait, func() { d.projSyncs.add(p.ID) })
				return none, nil
			}
		}
		sl, ok := d.currentProjectKeys().Get(p.ID)
		if !ok {
			return none, errProjectKeysMissing
		}
		rotated, enc, err := sl.Rotate(now)
		if err != nil {
			return none, err
		}
		if err := d.updateProjectKeys(func(k keystore.LinkKeys) keystore.LinkKeys { return k.With(rotated) }); err != nil {
			return none, err
		}
		next, key = enc, enc.Public().KeyID()
	}
	if p.Pending, err = d.projectAnnouncement(p, p.FilesIn, next); err != nil {
		return none, err
	}
	return p, d.store.UpdateProject(p, key)
}

// needsFreshKey reports whether p's key is from before a pause, of the project
// or of this machine: it may be too old for the other side, so a new one is
// announced before anything else goes out.
func (d *daemon) needsFreshKey(p store.Project) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return p.FreshKey || p.OwnKeySince.Before(d.resumedAt)
}

// rotateProjects replaces the keys of projects that are due. The caller
// holds rotateMu.
func (d *daemon) rotateProjects(ctx context.Context) {
	ps, err := d.store.Projects()
	if err != nil {
		d.log.Error("cannot read projects", "err", err)
		return
	}
	for _, p := range ps {
		release, err := d.holdRequests(ctx, p.ID)
		if err != nil {
			return
		}
		err = d.syncStep(p.ID, " "+api.ProjectStepAnnounce, func() error { return d.announceProject(ctx, p.ID) })
		release()
		if err != nil && ctx.Err() == nil {
			d.log.Warn("project key rotation failed", "project", p.ID, "err", cutForLog(err.Error()))
		}
	}
}

// pruneProjectKeys is pruneLinkKeys for projects.
func (d *daemon) pruneProjectKeys() {
	now := d.now()
	for _, sl := range d.currentProjectKeys().Links {
		drop := map[devicekey.KeyID]bool{}
		for _, e := range sl.Enc {
			if e.Retired.IsZero() {
				continue
			}
			k, err := devicekey.ParseEncKey(e.Key)
			if err != nil {
				continue
			}
			id := k.Public().KeyID()
			at, err := d.store.ProjectKeyReplaced(sl.Link, id)
			if err != nil {
				d.log.Error("cannot read the project key record", "err", err)
				return
			}
			end := later(e.Created.Add(linkMaxKeyAge), at)
			if !at.IsZero() && !now.Before(end.Add(keyRetention)) {
				drop[id] = true
			}
		}
		if len(drop) == 0 {
			continue
		}
		if err := d.updateProjectKeys(func(k keystore.LinkKeys) keystore.LinkKeys {
			return k.Prune(sl.Link, func(id devicekey.KeyID) bool { return drop[id] })
		}); err != nil {
			d.log.Error("cannot delete retired project keys", "project", sl.Link, "err", err)
		}
	}
}

// applyProjectState takes what read shows of p, and complete says whether that
// is every statement known here. It reports whether this machine is a member
// that may owe the relay something. The caller holds projMu.
func (d *daemon) applyProjectState(p store.Project, read projectRead, complete bool) (posts bool, err error) {
	ps := read.state
	if ps.ID != p.ID || ps.Side != p.Side {
		return false, errors.New("daemon: the relay served the state of another project or side")
	}
	if p.Pending != nil {
		if req, err := decodeProjectRequest(p.Pending); err == nil && ownProjectRecordHeld(p, ps, req) {
			if err := d.projectRequestTaken(p, req); err != nil {
				return false, err
			}
			var ok bool
			if p, ok, err = d.store.Project(p.ID); err != nil || !ok {
				return false, err
			}
		}
	}
	if ps.State == api.ProjectEnded || ps.End != nil {
		d.projectEndedThere(p, ps)
		return false, nil
	}
	member := ps.Offer != nil // any other device gets no records
	switch {
	case p.State == store.ProjectRedeeming:
		return false, nil
	case p.Side == project.SideInviter && p.State != store.ProjectActive && p.State != store.ProjectJoining && len(ps.Redeem) > 0:
		// Only an own acceptance the relay took makes the project active.
		d.checkProjectRedemption(p, ps)
		return false, nil
	case p.Side == project.SideRedeemer && p.State == store.ProjectRedeemed && ps.Accept != nil:
		var ok bool
		if p, ok = d.checkProjectAcceptance(p, *ps.Accept); !ok {
			return false, nil
		}
	case p.State == store.ProjectJoining && !member:
		return false, nil // no member has added this machine yet
	case p.State == store.ProjectActive && !member:
		d.warnProjectEnd(p, warnProjectRemoved, endRemoved)
		d.endProject(p, endRemoved, "the relay no longer counts this machine as a member")
		return false, nil
	}
	if p.State != store.ProjectActive && p.State != store.ProjectJoining || ps.State != api.ProjectActive {
		return false, nil
	}
	return d.takeProjectMembers(p, read, complete)
}

// checkProjectRedemption is checkRedemption for a project.
func (d *daemon) checkProjectRedemption(p store.Project, ps api.ProjectState) {
	sl, ok := d.currentProjectKeys().Get(p.ID)
	if !ok || len(sl.Secret) != len(project.Secret{}) {
		return
	}
	pinned := p.Roots[project.SideRedeemer]
	r, err := project.OpenRedeem(project.Secret(sl.Secret), p.PID(), ps.Redeem)
	switch {
	case err != nil && pinned == nil:
		d.warn(warnProjectBadRedemption, p.ID, fmt.Sprintf("project %q: %s; it was ended", p.Label, projectEndTexts[endBadRedemption]))
		d.endProject(p, endBadRedemption, "a redemption did not open")
		return
	case err != nil:
		d.warn(warnProjectBadRedemption, p.ID, fmt.Sprintf("project %q: the relay served a redemption that does not open with the invite's secret; it was ignored", p.Label))
		return
	case bytes.Equal(r.Sign, p.OwnSign):
		return
	case pinned != nil && !bytes.Equal(r.Sign, pinned):
		d.warn(warnProjectSecondRedemption, p.ID, fmt.Sprintf(
			"the invite to project %q was redeemed twice, so someone other than the person you sent it to holds it; the project link was ended", p.Label))
		d.endProject(p, endSecondRedemption, "a second redemption opened")
		return
	case pinned != nil:
		return
	}
	p.Roots[project.SideRedeemer] = ed25519.PublicKey(bytes.Clone(r.Sign))
	p.Fingerprint = xlink.FingerprintHash(project.Fingerprint(p.PID(), p.OwnSign, r.Sign, project.Secret(sl.Secret)))
	p.State = store.ProjectRedeemed
	if err := d.store.UpdateProject(p, devicekey.KeyID{}); err != nil {
		d.log.Error("cannot store a redemption", "project", p.ID, "err", err)
		return
	}
	d.warn(warnProjectPending, p.ID, fmt.Sprintf(
		"the invite to project %q was redeemed: ask the other person for the fingerprint their terminal showed, over a second channel such as a call, then run falar project accept %s in a terminal",
		p.Label, p.ID))
}

// checkProjectAcceptance is checkAcceptance for a project.
func (d *daemon) checkProjectAcceptance(p store.Project, rec project.Record) (store.Project, bool) {
	a, err := project.VerifyAccept(rec, p.Roots[project.SideInviter])
	if err != nil || a.Project.String() != p.ID {
		d.log.Warn("the relay served an acceptance that does not verify", "project", p.ID)
		return p, false
	}
	if !bytes.Equal(a.Redeemer, p.OwnSign) {
		d.warnProjectEnd(p, warnProjectEnded, endNotAccepted)
		d.endProject(p, endNotAccepted, "the acceptance names another redemption")
		return p, false
	}
	p.State = store.ProjectActive
	if err := d.store.UpdateProject(p, devicekey.KeyID{}); err != nil {
		d.log.Error("cannot store an acceptance", "project", p.ID, "err", err)
		return p, false
	}
	return p, true
}

// projectEndedThere ends p, which the relay shows ended. An end that a
// machine ever on the other side signed is the other side's, one that a live
// machine of the own side signed the account's own, and anything else the
// relay's: a removed machine ends nothing here, so its end is only there
// because the relay took it.
func (d *daemon) projectEndedThere(p store.Project, ps api.ProjectState) {
	if ps.EndReason == api.EndExpired && p.State != store.ProjectActive {
		d.endProject(p, endExpired, "the invite expired")
		return
	}
	e, signed := d.verifiedEnd(p, ps.End)
	reason := endRelay
	switch {
	case signed && e.Side == p.Side && d.liveHere(p, e.By):
		reason = endRevoked
	case signed && e.Side == p.Side:
		d.warnProjectEnd(p, warnProjectEndedRelay, reason)
	case signed && e.Reason == project.ReasonMisbehaved:
		reason = endPeerMisbehaved
		d.warnProjectEnd(p, warnProjectEnded, reason)
	case signed:
		reason = endPeer
		d.warnProjectEnd(p, warnProjectEnded, reason)
	default:
		d.warnProjectEnd(p, warnProjectEndedRelay, reason)
	}
	p.Pending = nil // the relay has the end
	d.closeProject(p, reason, "the relay shows it ended", d.nowSecond())
}

// liveHere reports whether id is a live member of the own side.
func (d *daemon) liveHere(p store.Project, id project.MemberID) bool {
	st, err := d.projectState(p)
	return err == nil && st.sets[p.Side].Live[id] != nil
}

// verifiedEnd returns the end in rec when a machine that was ever in p signed
// it.
func (d *daemon) verifiedEnd(p store.Project, rec *project.Record) (project.End, bool) {
	if rec == nil {
		return project.End{}, false
	}
	e, err := project.PeekEnd(*rec)
	if err != nil || e.Project.String() != p.ID {
		return project.End{}, false
	}
	st, err := d.projectState(p)
	if err != nil || st.signers[e.Side][e.By] == nil {
		return project.End{}, false
	}
	_, err = project.VerifyEnd(*rec, st.signers[e.Side][e.By])
	return e, err == nil
}

// postCards posts a card for each other active device of the verified chain
// that has none for its current key, so each of them can join p, also one
// that is added or changes its key later.
func (d *daemon) postCards(ctx context.Context, id string) error {
	p, ok, err := d.store.Project(id)
	if err != nil || !ok || p.State != store.ProjectActive {
		return err
	}
	have, err := d.store.ProjectCards(p.ID)
	if err != nil {
		return err
	}
	card := project.Card{Project: p.PID(), Side: p.Side, Label: p.Label, Roots: [2][]byte{p.Roots[0], p.Roots[1]},
		Folder: cmp.Or(baseName(p.Folder), p.Label), Time: d.nowSecond()}
	var in api.ProjectCards
	sent := map[devicekey.ID]devicekey.EncHash{}
	for _, e := range d.chain.State().Devices() {
		if e.Kind != chain.KindDevice || e.ID == d.self || have[e.ID] == e.EncHash {
			continue
		}
		key, err := limited(ctx, func(ctx context.Context) (devicekey.EncPublic, error) { return d.recipientKey(ctx, e) })
		if err != nil {
			d.log.Warn("cannot get a device's key for a project card", "device", e.ID.String(), "err", cutForLog(err.Error()))
			continue
		}
		sealed, err := project.SealCard(d.signer, key, card)
		if err != nil {
			return err
		}
		in.Cards = append(in.Cards, api.ProjectCard{Device: e.ID, Sealed: sealed})
		sent[e.ID] = e.EncHash
	}
	if len(in.Cards) == 0 {
		return nil
	}
	err = limitedStep(ctx, func(ctx context.Context) error { return d.relay.PostProjectCards(ctx, p.ID, in) })
	d.heedRelay(p.ID+requestCards, err)
	if err != nil {
		return err
	}
	return d.store.PutProjectCards(p.ID, sent)
}

// baseName is the last element of a shown folder when it is a valid name.
func baseName(folder string) string {
	b := folder[strings.LastIndexByte(folder, '/')+1:]
	if names.ValidName(b) != nil {
		return ""
	}
	return b
}
