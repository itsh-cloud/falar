package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"golang.org/x/sys/unix"
)

// lockWait is how long a login waits for the daemon to release its lock.
var lockWait = 10 * time.Second

// stopDaemon asks a running daemon to exit and takes its lock, so no
// daemon appends links or opens the device's files until the login
// releases it. A daemon started meanwhile finds the lock held and exits.
func (l *loginRun) stopDaemon(ctx context.Context) error {
	if l.unlock != nil {
		return nil
	}
	_ = l.refusal(ctx) // asked while the daemon still answers
	f, err := l.c.takeDaemonLock(ctx)
	if err != nil {
		return err
	}
	l.unlock = func() { _ = f.Close() }
	return nil
}

// takeDaemonLock asks a running daemon to exit and takes its lock once it
// has; closing the file releases the lock.
func (c *CLI) takeDaemonLock(ctx context.Context) (*os.File, error) {
	if c.ShutdownDaemon != nil {
		// The lock below is what counts: a daemon that did not answer
		// either is not running or still holds it.
		_ = c.ShutdownDaemon(ctx)
	}
	f, err := os.OpenFile(c.Dirs.DaemonLock(), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(lockWait)
	for unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("the falar daemon still runs after %s; stop it, then run the command again", plural(int(lockWait/time.Second), "second", "seconds"))
		}
		if err := sleepCtx(ctx, 100*time.Millisecond); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}

// releaseDaemon gives the daemon lock back.
func (l *loginRun) releaseDaemon() {
	if l.unlock != nil {
		l.unlock()
		l.unlock = nil
	}
}

// loadRejoinOld returns the stored rejoin record, if any.
func loadRejoinOld(st *store.Store) (*daemon.RejoinOld, error) {
	v, ok, err := st.GetMeta(daemon.MetaRejoinOld)
	if err != nil || !ok {
		return nil, err
	}
	var old daemon.RejoinOld
	if err := json.Unmarshal([]byte(v), &old); err != nil {
		return nil, fmt.Errorf("the stored rejoin record is invalid: %w", err)
	}
	return &old, nil
}

func saveMeta(st *store.Store, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return st.SetMeta(key, string(b))
}

func loadPriorIDs(st *store.Store) ([]devicekey.ID, error) {
	v, ok, err := st.GetMeta(daemon.MetaPriorIDs)
	if err != nil || !ok {
		return nil, err
	}
	var ids []devicekey.ID
	if err := json.Unmarshal([]byte(v), &ids); err != nil {
		return nil, fmt.Errorf("the stored prior IDs are invalid: %w", err)
	}
	return ids, nil
}

// addTarget appends id to ids unless it is there already or is self.
func addTarget(ids []devicekey.ID, id, self devicekey.ID) []devicekey.ID {
	if id == self || slices.Contains(ids, id) {
		return ids
	}
	return append(ids, id)
}

// otherDevices returns the device entries of s other than self, without
// the recovery entry.
func otherDevices(s *chain.State, self devicekey.ID) []chain.Entry {
	var out []chain.Entry
	for _, e := range s.Devices() {
		if e.Kind == chain.KindDevice && e.ID != self {
			out = append(out, e)
		}
	}
	return out
}

// rejoinPinned moves a pinned device's state aside so it can pair again as
// a new device in the same account. The new store holds the rejoin record,
// which carries what the old state still owed: its old ID, the targets of
// its pending or refused own revokes, and an earlier rejoin's targets and
// directories and prior IDs. Another active device must be there to
// approve the new one.
func (l *loginRun) rejoinPinned(ctx context.Context, pin chain.Pin) error {
	term, err := l.c.terminal()
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	if err := l.refusal(ctx); err != nil {
		return err
	}
	st, err := l.storedChain(pin)
	if err != nil {
		return err
	}
	if len(otherDevices(st, l.dev.signer.ID())) == 0 {
		return errors.New("no other device is in the account to approve this one; " +
			"to pair it again without one, run falar login --rejoin --recover with the account's recovery string")
	}
	if err := l.stopDaemon(ctx); err != nil {
		return err
	}
	old, err := l.oldRecord(st, pin.Genesis)
	if err != nil {
		return err
	}
	sty := termStyles(term)
	term.Printf("%s\nIts old ID %s is revoked once the new device has joined.\n",
		sty.warn("This device leaves its current identity and pairs again as a new device in the same account."), sty.hi(shortID(old.OldID.String())))
	for _, id := range old.Revoke {
		term.Printf("It also revokes %s, which an earlier identity of this device had not revoked yet.\n", sty.hi(shortID(id.String())))
	}
	ok, err := confirmOn(ctx, term, "Continue?")
	if err != nil || !ok {
		l.restartDaemon()
		if err != nil {
			return err
		}
		return errors.New("nothing was changed")
	}
	if err := l.leaveIdentity(old); err != nil {
		return err
	}
	dev, err := l.c.loadDevice(old.Name)
	if err != nil {
		return err
	}
	l.dev = dev
	l.creds, l.rc = paths.Credentials{}, nil
	l.continuesAs()
	return nil
}

// rejoinRecover moves a pinned device's state aside and recovers it into
// its account as a new device. It reads the recovery string, verifies the
// relay's chain from it and gets the user's answer before anything moves,
// so a wrong string or a "no" leaves the device as it was. The new
// identity and its login stay in memory until the answer; the plan
// revokes the old ID, also when keep is set.
func (l *loginRun) rejoinRecover(ctx context.Context, pin chain.Pin, keep bool) error {
	term, rec, err := l.recoveryString(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	if err := l.stopDaemon(ctx); err != nil {
		return err
	}
	r, hasChain, plan, err := l.prepareRejoinRecover(ctx, term, pin, rec, keep)
	if err != nil {
		l.restartDaemon()
		return err
	}
	if err := l.leaveIdentity(l.old); err != nil {
		return err
	}
	if err := (keystore.FileStore{Path: l.c.Dirs.KeysFile()}).Save(*r.keys); err != nil {
		return err
	}
	if err := l.saveLogin(hasChain); err != nil {
		return err
	}
	l.continuesAs()
	return r.apply(ctx, term, plan)
}

// prepareRejoinRecover does the part of rejoinRecover that changes nothing
// on this device: the new identity in memory, its login, the verified
// chain, the plan and the user's answer.
func (l *loginRun) prepareRejoinRecover(ctx context.Context, term terminal, pin chain.Pin, rec *devicekey.Signer, keep bool) (*recovery, bool, []chain.Link, error) {
	st, err := l.storedChain(pin)
	if err != nil {
		return nil, false, nil, err
	}
	old, err := l.oldRecord(st, pin.Genesis)
	if err != nil {
		return nil, false, nil, err
	}
	l.old = old
	l.dev.name = old.Name
	r := &recovery{l: l, keep: keep, prev: []devicekey.ID{old.OldID}}
	if err := r.newIdentity(); err != nil {
		return nil, false, nil, err
	}
	l.creds, l.rc = paths.Credentials{}, nil
	hasChain, err := l.authenticate(ctx)
	if err != nil {
		return nil, false, nil, err
	}
	if err := r.read(ctx, rec); err != nil {
		return nil, false, nil, err
	}
	plan, err := r.build(rec)
	if err != nil {
		return nil, false, nil, err
	}
	if err := r.confirm(ctx, term, plan); err != nil {
		return nil, false, nil, err
	}
	return r, hasChain, plan, nil
}

// storedChain verifies this device's stored chain against its pin.
func (l *loginRun) storedChain(pin chain.Pin) (*chain.State, error) {
	links, err := l.st.Links()
	if err != nil {
		return nil, err
	}
	st, err := chain.Verify(links, pin, time.Now())
	if err != nil {
		return nil, fmt.Errorf("this device's stored chain does not verify: %w", err)
	}
	return st, nil
}

// restartDaemon gives the daemon lock back and starts the daemon again,
// after a rejoin that changed nothing.
func (l *loginRun) restartDaemon() {
	l.releaseDaemon()
	if l.c.StartDaemon != nil {
		_ = l.c.StartDaemon()
	}
}

// leaveIdentity moves this device's state aside and opens a new store that
// holds old, the rejoin record.
func (l *loginRun) leaveIdentity(old *daemon.RejoinOld) error {
	dir, err := l.moveAside()
	if err != nil {
		return err
	}
	old.Dirs = append(old.Dirs, dir)
	l.c.printf("%s\n", l.c.outStyles().dim(fmt.Sprintf("This device's old state is in %s until its old ID is revoked.", escape(filepath.Join(l.c.Dirs.Data, dir)))))
	st, err := store.Open(l.c.Dirs.StateDB())
	if err != nil {
		return err
	}
	l.st = st
	if err := saveMeta(l.st, daemon.MetaRejoinOld, old); err != nil {
		return err
	}
	l.old = old
	return nil
}

func (l *loginRun) continuesAs() {
	l.c.printf("%s\n", l.c.outStyles().warn(fmt.Sprintf("This device continues as the new device %s. Restart the agent harness sessions running on it, "+
		"so they reach the daemon under its new identity.", shortID(l.dev.signer.ID().String()))))
}

// oldRecord builds the rejoin record of this device's identity in the
// current store, whose verified chain is st, read before anything moves.
// The name is --name, else the identity's name in st.
func (l *loginRun) oldRecord(st *chain.State, genesis chain.Hash) (*daemon.RejoinOld, error) {
	self := l.dev.signer.ID()
	old := &daemon.RejoinOld{OldID: self, Genesis: genesis, Name: l.name}
	if e, ok := st.Device(self); ok && old.Name == "" {
		old.Name = e.Name
	}
	own, err := l.st.OwnLinks()
	if err != nil {
		return nil, err
	}
	for _, o := range own {
		if o.Status != store.OwnPending && o.Status != store.OwnRefused {
			continue
		}
		if b, err := o.Link.Body(); err == nil && b.Type == chain.TypeRevoke && b.Target != nil {
			old.Revoke = addTarget(old.Revoke, *b.Target, self)
		}
	}
	earlier, err := loadRejoinOld(l.st)
	if err != nil {
		return nil, err
	}
	if earlier != nil {
		old.Revoke = addTarget(old.Revoke, earlier.OldID, self)
		for _, id := range earlier.Revoke {
			old.Revoke = addTarget(old.Revoke, id, self)
		}
		old.Dirs = append(old.Dirs, earlier.Dirs...)
	}
	prior, err := loadPriorIDs(l.st)
	if err != nil {
		return nil, err
	}
	for _, id := range prior {
		old.Revoke = addTarget(old.Revoke, id, self)
	}
	return old, nil
}

// moveAside moves the keys, the database and the file spool into a new
// directory rejoin-<unix time> in the data directory and returns its name.
// The database goes first: an interruption then leaves the old keys with
// a fresh database, which pairs as a used ID and revokes it.
func (l *loginRun) moveAside() (string, error) {
	if err := l.st.Close(); err != nil {
		return "", err
	}
	data := l.c.Dirs.Data
	name, err := newDataDir(data, daemon.RejoinDirPrefix)
	if err != nil {
		return "", err
	}
	db := filepath.Base(l.c.Dirs.StateDB())
	keys := filepath.Dir(l.c.Dirs.KeysFile())
	for _, from := range []string{db, db + "-wal", db + "-shm", "spool", filepath.Base(keys)} {
		err := os.Rename(filepath.Join(data, from), filepath.Join(data, name, from))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("cannot move this device's state aside: %w", err)
		}
	}
	return name, nil
}

// newDataDir creates a new directory prefix<unix time> with mode 0700 in
// data and returns its name.
func newDataDir(data, prefix string) (string, error) {
	for n := time.Now().Unix(); ; n++ {
		name := prefix + strconv.FormatInt(n, 10)
		err := os.Mkdir(filepath.Join(data, name), 0o700)
		if err == nil {
			return name, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
}

// newIdentity gives a device that cannot pair under its ID a new seed and
// encryption key in place, then logs in under the new ID. An unpinned
// device has signed nothing the chain holds, so nothing moves.
func (l *loginRun) newIdentity(ctx context.Context) error {
	if err := l.genesisUnsettled(); err != nil {
		return err
	}
	keys, err := newKeys()
	if err != nil {
		return err
	}
	prev := l.dev.signer.ID()
	if err := l.takeIdentity(prev, keys); err != nil {
		return err
	}
	l.c.printf("%s\n", l.c.outStyles().warn(fmt.Sprintf("The relay does not let this device pair under its ID %s. It continues under the new ID %s "+
		"and revokes the old one once it has joined.", shortID(prev.String()), shortID(l.dev.signer.ID().String()))))
	return l.session(ctx)
}

// takeIdentity stores keys as this device's keys in place of the identity
// prev and switches to them. prev is recorded as a revoke target before the
// keys change, so it is revoked once this device is pinned. The replaced
// key file is moved into a new keys-<unix time> directory, never
// overwritten: the relay answer that led here may be false, and prev's
// keys may be the only ones a genesis of this device names. A hard link
// keeps it there while Save replaces the live path atomically, so the live
// path exists at every step. The daemon deletes it once a pin shows it
// unused.
func (l *loginRun) takeIdentity(prev devicekey.ID, keys keystore.Keys) error {
	if l.old != nil {
		l.old.Revoke = addTarget(l.old.Revoke, prev, devicekey.ID{})
		if err := saveMeta(l.st, daemon.MetaRejoinOld, l.old); err != nil {
			return err
		}
	} else {
		prior, err := loadPriorIDs(l.st)
		if err != nil {
			return err
		}
		if err := saveMeta(l.st, daemon.MetaPriorIDs, addTarget(prior, prev, devicekey.ID{})); err != nil {
			return err
		}
	}
	dir, err := newDataDir(l.c.Dirs.Data, daemon.KeysDirPrefix)
	if err != nil {
		return err
	}
	file := l.c.Dirs.KeysFile()
	if err := os.Link(file, filepath.Join(l.c.Dirs.Data, dir, filepath.Base(file))); err != nil {
		return fmt.Errorf("cannot keep this device's replaced keys: %w", err)
	}
	if err := (keystore.FileStore{Path: file}).Save(keys); err != nil {
		return err
	}
	enc, err := keys.Current()
	if err != nil {
		return err
	}
	l.dev.signer, l.dev.enc = devicekey.NewSigner(keys.Seed), enc
	l.creds, l.rc = paths.Credentials{}, nil
	return nil
}
