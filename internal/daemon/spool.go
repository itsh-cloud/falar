package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
)

const (
	// fileRetryBase and fileRetryMax pace the retries of an upload or a
	// download: 30 seconds, doubling to 10 minutes.
	fileRetryBase = 30 * time.Second
	fileRetryMax  = 10 * time.Minute
	// fileDeadline is how long a send waits for its uploads, and a received
	// file for its download, before it fails.
	fileDeadline = 2 * time.Hour
	// fileBlobLife is how long after a send was queued its uploaded files
	// may still be sealed: the relay keeps a blob 24 hours from its upload.
	fileBlobLife = 23 * time.Hour

	errFilesHeld = "the recipient's encryption key is out of date; files are not held, send them again later"
)

// spoolLimit is the most ciphertext the spool holds.
var spoolLimit int64 = 1 << 30

// uploadRefusals fail a send with files at once.
var uploadRefusals = map[string]bool{api.CodeTooLarge: true, api.CodeLimitReached: true, api.CodeForbidden: true}

var errSpoolGone = errors.New("daemon: a spooled file is missing or changed")

// fileState is what the file loops share with the requests that feed them.
type fileState struct {
	sendWake  chan struct{}
	fetchWake chan struct{}
	// spoolMu keeps the spool sweep from removing a file a send is
	// spooling before its row is committed.
	spoolMu sync.Mutex
}

func newFileState() fileState {
	return fileState{sendWake: make(chan struct{}, 1), fetchWake: make(chan struct{}, 1)}
}

func wakeUp(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// fileBackoff is the wait after the attempts-th failed transfer of a file,
// which failed with err: the schedule's, or the relay's retry_after when
// that is longer. A connect after from may cut it short: from is when the
// attempt began, or when the retry_after is over. A transfer that moved
// bytes waits in full, since the relay counts each one.
func fileBackoff(attempts int, err error, began time.Time, moved bool) (wait time.Duration, from time.Time) {
	wait = min(fileRetryBase<<min(max(attempts-1, 0), 10), fileRetryMax)
	var ae *relay.APIError
	switch {
	case moved:
		return wait, time.Now().Add(wait)
	case errors.As(err, &ae) && ae.RetryAfter > 0:
		return max(wait, ae.RetryAfter), time.Now().Add(ae.RetryAfter)
	}
	return wait, began
}

// checkText checks a message's text; it may be empty only beside files.
func checkText(text string, files bool) error {
	switch {
	case text == "" && !files:
		return userErr(http.StatusBadRequest, "the message is empty")
	case len(text) > envelope.MaxText:
		return userErr(http.StatusBadRequest, "the message is longer than %d bytes", envelope.MaxText)
	case !utf8.ValidString(text):
		return userErr(http.StatusBadRequest, "the message is not valid UTF-8")
	}
	return nil
}

// queueFileSend queues f for the upload loop: a send with files, or a
// text-only send behind one, sealed in order after it.
func (d *daemon) queueFileSend(f store.FileSend) (SendRes, error) {
	err := d.store.Update(func(tx *store.Tx) error { return tx.QueueFileSend(f) })
	if errors.Is(err, store.ErrQueuedBehindFull) {
		to := "device " + f.ToDevice.String()
		if f.Link != "" {
			to = fmt.Sprintf("link %q", d.linkLabel(f.Link))
		}
		return SendRes{}, userErr(http.StatusConflict, "%d messages or %d MiB of text already wait behind files for %s; this message was not sent",
			store.MaxQueuedBehind, store.MaxQueuedBehindBytes>>20, to)
	}
	if err != nil {
		return SendRes{}, err
	}
	wakeUp(d.files.sendWake)
	return SendRes{ID: f.ID, Queued: true, Status: SendQueued}, nil
}

// sendFiles checks the files and the recipient, encrypts each file into
// the spool and queues the send. The upload loop sends it.
func (d *daemon) sendFiles(ctx context.Context, r SendReq, from store.Session) (SendRes, error) {
	if len(r.Files) > envelope.MaxFiles {
		return SendRes{}, userErr(http.StatusBadRequest, "a message carries at most %d files", envelope.MaxFiles)
	}
	if err := checkText(r.Text, true); err != nil {
		return SendRes{}, err
	}
	files := make([]sendFile, 0, len(r.Files))
	defer func() {
		for _, f := range files {
			_ = f.f.Close()
		}
	}()
	for _, p := range r.Files {
		f, err := d.openSendFile(p)
		if err != nil {
			return SendRes{}, err
		}
		files = append(files, f)
	}
	d.touch(from)
	var to Peer
	var link string
	if r.Link != "" {
		l, err := d.fileLink(r.Link, from)
		if err != nil {
			return SendRes{}, err
		}
		link = l.ID
	} else {
		var err error
		if to, err = d.fileRecipient(ctx, r.To); err != nil {
			return SendRes{}, err
		}
	}
	id, err := envelope.NewID()
	if err != nil {
		return SendRes{}, err
	}

	d.files.spoolMu.Lock()
	defer d.files.spoolMu.Unlock()
	if err := d.spoolRoom(files); err != nil {
		return SendRes{}, err
	}
	out, sums, err := d.spool(id, files)
	if err != nil {
		return SendRes{}, err
	}
	dupInput := []byte(from.ID + "\x00" + to.ID + "\x00" + link + "\x00" + r.Text)
	for _, s := range sums {
		dupInput = append(dupInput, s[:]...)
	}
	key := sha256.Sum256(dupInput)
	if !d.reserve(key, d.nowSecond()) {
		d.removeSpool(out)
		return SendRes{}, userErr(http.StatusConflict, "duplicate message: the same files and text went to this session less than 30 seconds ago")
	}
	res, err := d.queueFileSend(store.FileSend{ID: id, FromSession: from.ID, Link: link, ToDevice: to.DeviceID, ToSession: to.ID,
		Text: r.Text, CreatedAt: d.nowSecond(), Files: out})
	if err != nil {
		d.release(key)
		d.removeSpool(out)
	}
	return res, err
}

// fileRecipient resolves the session a send with files names and checks
// that files can be sealed to its device now.
func (d *daemon) fileRecipient(ctx context.Context, ref string) (Peer, error) {
	to, err := d.resolve(ctx, ref)
	if err != nil {
		return Peer{}, err
	}
	entry, ok := d.chain.State().Device(to.DeviceID)
	if !ok || entry.Kind != chain.KindDevice {
		return Peer{}, userErr(http.StatusConflict, "recipient device revoked")
	}
	_, reason, err := d.textKey(ctx, entry)
	if err != nil {
		return Peer{}, err
	}
	if reason != "" {
		return Peer{}, userErr(http.StatusConflict, "%s", errFilesHeld)
	}
	return to, d.stillSealable(d.chain.State(), entry, false)
}

// fileLink resolves the link a send with files names and checks that the
// session from may send files over it now.
func (d *daemon) fileLink(ref string, from store.Session) (store.Link, error) {
	d.linkMu.Lock()
	defer d.linkMu.Unlock()
	l, err := d.sendableLink(ref, from)
	if err != nil {
		return store.Link{}, err
	}
	if !l.PeerFiles {
		return store.Link{}, userErr(http.StatusConflict, textNoPeerFiles, l.Label)
	}
	return l, nil
}

// spoolRoom refuses files when their ciphertext would take the spool past
// spoolLimit, or its file system has less than minFreeSpace free.
func (d *daemon) spoolRoom(files []sendFile) error {
	dir := d.cfg.dirs.Spool()
	if err := paths.EnsureDir(dir); err != nil {
		return err
	}
	var size int64
	for _, f := range files {
		fi, err := f.f.Stat()
		if err != nil {
			return userErr(http.StatusBadRequest, "%s cannot be read", f.path)
		}
		size += fi.Size() + filecrypt.Overhead
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var used int64
	for _, e := range entries {
		if fi, err := e.Info(); err == nil {
			used += fi.Size()
		}
	}
	if used+size > spoolLimit {
		return userErr(http.StatusInsufficientStorage, "falar's spool holds %d MiB of files still to be sent and takes at most %d MiB; send these files once those are sent",
			used>>20, spoolLimit>>20)
	}
	if free, err := d.cfg.freeSpace(dir); err == nil && free < minFreeSpace {
		return userErr(http.StatusInsufficientStorage, "less than %d MiB of disk space is free for falar's spool; the files were not sent", minFreeSpace>>20)
	}
	return nil
}

// spool encrypts each file into the spool directory and returns their
// rows and the SHA-256 of each plaintext. On an error it leaves nothing in
// the spool.
func (d *daemon) spool(id string, files []sendFile) ([]store.OutFile, [][sha256.Size]byte, error) {
	dir := d.cfg.dirs.Spool()
	if err := paths.EnsureDir(dir); err != nil {
		return nil, nil, err
	}
	var out []store.OutFile
	var sums [][sha256.Size]byte
	for i, f := range files {
		o, sum, err := spoolOne(dir, fmt.Sprintf("%s-%d", id, i), i, f)
		if err != nil {
			d.removeSpool(out)
			return nil, nil, err
		}
		out, sums = append(out, o), append(sums, sum)
	}
	return out, sums, nil
}

func spoolOne(dir, name string, idx int, f sendFile) (store.OutFile, [sha256.Size]byte, error) {
	plain, err := io.ReadAll(io.LimitReader(f.f, filecrypt.MaxSize+1))
	if err != nil {
		return store.OutFile{}, [sha256.Size]byte{}, userErr(http.StatusBadRequest, "%s cannot be read", f.path)
	}
	if len(plain) > filecrypt.MaxSize {
		return store.OutFile{}, [sha256.Size]byte{}, userErr(http.StatusBadRequest, "%s is larger than %d MiB", f.path, filecrypt.MaxSize>>20)
	}
	ct, ref, err := filecrypt.Encrypt(bytes.NewReader(plain), f.name)
	if err != nil {
		return store.OutFile{}, [sha256.Size]byte{}, err
	}
	if err := writeNew(filepath.Join(dir, name), ct); err != nil {
		return store.OutFile{}, [sha256.Size]byte{}, err
	}
	o := store.OutFile{Idx: idx, Name: ref.Name, Size: ref.Size, SHA256: ref.SHA256, Key: ref.Key, Spool: name}
	return o, sha256.Sum256(plain), nil
}

// writeNew creates path, which must not exist and is never followed as a
// symlink, with mode 0600, and writes and syncs b. A failed write leaves
// no file.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

// removeSpool removes the spooled ciphertext of files.
func (d *daemon) removeSpool(files []store.OutFile) {
	for _, o := range files {
		if o.Spool != "" {
			d.removeSpooled(o.Spool)
		}
	}
}

func (d *daemon) removeSpooled(name string) {
	if err := os.Remove(filepath.Join(d.cfg.dirs.Spool(), name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		d.log.Error("cannot remove a spooled file", "err", err)
	}
}

// spoolName is the form of a spooled file's name: its message ID and the
// file's index.
var spoolName = regexp.MustCompile(`^[0-9a-f]{32}-[0-4]$`)

// sweepSpool removes spooled files no waiting send names, as after a crash
// between spooling and queueing. It removes only names of spoolName's
// form, and nothing when the spool is not a private directory.
func (d *daemon) sweepSpool() {
	d.files.spoolMu.Lock()
	defer d.files.spoolMu.Unlock()
	if err := paths.EnsureDir(d.cfg.dirs.Spool()); err != nil {
		d.log.Error("the spool is not swept", "err", err)
		return
	}
	entries, err := os.ReadDir(d.cfg.dirs.Spool())
	if err != nil {
		d.log.Error("cannot read the spool", "err", err)
		return
	}
	names, err := d.store.SpoolNames()
	if err != nil {
		d.log.Error("cannot read the spooled files", "err", err)
		return
	}
	keep := map[string]bool{}
	for _, n := range names {
		keep[n] = true
	}
	for _, e := range entries {
		if spoolName.MatchString(e.Name()) && !keep[e.Name()] {
			d.removeSpooled(e.Name())
		}
	}
}

// uploadLoop uploads the files of queued sends, one at a time, and seals
// each send once its files are uploaded.
func (d *daemon) uploadLoop(ctx context.Context) {
	d.sweepSpool()
	retry := map[string]fileRetry{}
	t := time.NewTicker(d.cfg.tick)
	defer t.Stop()
	for {
		d.flushFileSends(ctx, retry)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.files.sendWake:
		case at := <-d.releases.uploads:
			releaseUploads(retry, at)
		}
	}
}

// fileRetry is when a send's next upload is due after failed attempts.
type fileRetry struct {
	attempts int
	next     time.Time
	from     time.Time // a connect after it makes the upload due
}

// flushFileSends moves the oldest waiting send of each pair of sessions
// forward until none moves. In a stop or a pause nothing moves.
func (d *daemon) flushFileSends(ctx context.Context, retry map[string]fileRetry) {
	for ctx.Err() == nil && d.blocked() == nil {
		heads, err := d.store.FileSendHeads()
		if err != nil {
			d.logThrottled("cannot read the queued file sends", err)
			return
		}
		moved := false
		for _, f := range heads {
			if ctx.Err() != nil || d.blocked() != nil {
				return
			}
			if d.stepFileSend(ctx, f, retry) {
				delete(retry, f.ID)
				moved = true
			}
		}
		if !moved {
			return
		}
	}
}

// stepFileSend uploads the next file of f, or seals f once every file is
// uploaded, and reports whether f moved: a file uploaded, or f sealed,
// held or failed.
func (d *daemon) stepFileSend(ctx context.Context, f store.FileSend, retry map[string]fileRetry) bool {
	if f.Link != "" && d.linkGone(f.Link) {
		return d.failFileSend(ctx, f, textLinkEndedSend)
	}
	now := d.now()
	// The machine was paused or off for that long.
	if now.Sub(f.CreatedAt) >= envelope.Freshness {
		return d.failFileSend(ctx, f, "the message could not be sent within 7 days")
	}
	next := slices.IndexFunc(f.Files, func(o store.OutFile) bool { return o.BlobID == "" })
	if next < 0 {
		if f.Link != "" {
			return d.sealLinkFileSend(ctx, f)
		}
		return d.sealFileSend(ctx, f)
	}
	if now.Sub(d.waitingSince(f.CreatedAt)) >= fileDeadline {
		return d.failFileSend(ctx, f, "the files could not be uploaded within 2 hours")
	}
	if r, ok := retry[f.ID]; ok && now.Before(r.next) {
		return false
	}
	began := time.Now()
	id, err := d.uploadFile(ctx, f.Link, f.Files[next])
	if err == nil {
		if err := d.store.SetFileBlob(f.ID, f.Files[next].Idx, id); err != nil {
			d.log.Error("cannot record an uploaded file", "err", err)
			return false
		}
		return true
	}
	if ctx.Err() != nil || refusedPaused(err) {
		return false
	}
	if f.Link != "" && d.linkGone(f.Link) {
		return d.failFileSend(ctx, f, textLinkEndedSend)
	}
	code := relay.ErrorCode(err)
	switch {
	case uploadRefusals[code]:
		return d.failFileSend(ctx, f, d.uploadRefusal(ctx, code, f.Files[next].Size))
	case errors.Is(err, errSpoolGone):
		return d.failFileSend(ctx, f, "a file of this message is no longer in the spool")
	}
	r := retry[f.ID]
	r.attempts++
	wait, from := fileBackoff(r.attempts, err, began, errors.Is(err, relay.ErrTransferCut))
	r.next, r.from = d.now().Add(wait), from
	retry[f.ID] = r
	d.logThrottled("cannot upload a file", errors.New(cutForLog(err.Error())))
	return false
}

// linkGone reports whether link id is missing or has ended; a failed read
// reports false.
func (d *daemon) linkGone(id string) bool {
	l, ok, err := d.store.Link(id)
	return err == nil && (!ok || l.State == store.LinkEnded)
}

// openSpooled opens the ciphertext of o.
func (d *daemon) openSpooled(o store.OutFile) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(d.cfg.dirs.Spool(), o.Spool), os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errSpoolGone
	}
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() != o.Size+filecrypt.Overhead {
		_ = f.Close()
		return nil, errSpoolGone
	}
	return f, nil
}

// uploadFile uploads a spooled file, on link when it is set, and returns
// its blob ID.
func (d *daemon) uploadFile(ctx context.Context, link string, o store.OutFile) (string, error) {
	f, err := d.openSpooled(o)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	size := o.Size + filecrypt.Overhead
	if link != "" {
		created, err := d.relay.PutLinkBlob(ctx, link, f, size)
		return created.ID, err
	}
	created, err := d.relay.PutBlob(ctx, f, size)
	return created.ID, err
}

// sealFileSend checks the recipient again, as flushHeld does, then seals f
// with its files' references, behind the text held for the recipient. A
// revoked recipient fails f; a held key fails a send with files and holds
// a text-only one; a stop or a key that changed meanwhile leaves f for the
// next pass. It reports whether f moved.
func (d *daemon) sealFileSend(ctx context.Context, f store.FileSend) bool {
	if len(f.Files) > 0 && d.now().Sub(d.waitingSince(f.CreatedAt)) >= fileBlobLife {
		return d.failFileSend(ctx, f, "the files expired on the relay before the message could be sent")
	}
	entry, ok := d.chain.State().Device(f.ToDevice)
	if !ok || entry.Kind != chain.KindDevice {
		return d.failFileSend(ctx, f, "recipient device revoked")
	}
	key, reason, err := d.textKey(ctx, entry)
	if err != nil {
		d.logThrottled("cannot get a device's key", err)
		return false
	}
	cur := d.chain.State()
	if err := d.stillSealable(cur, entry, reason == ""); err != nil {
		if c, ok := cur.Device(entry.ID); errors.Is(err, errStopped) || (ok && c.Kind == chain.KindDevice) {
			return false
		}
		return d.failFileSend(ctx, f, err.Error())
	}
	now := d.nowSecond()
	if reason != "" {
		if len(f.Files) > 0 {
			return d.failFileSend(ctx, f, errFilesHeld)
		}
		h := store.HeldOut{ID: f.ID, FromSession: f.FromSession, ToDevice: f.ToDevice, ToSession: f.ToSession, Text: f.Text,
			CreatedAt: f.CreatedAt, Reason: reason}
		err := d.updateFiles(func(tx *store.Tx) error {
			if err := tx.TakeFileSend(f.ID); err != nil {
				return err
			}
			if err := tx.ExpireHeldOut(now); err != nil {
				return err
			}
			return tx.HoldOut(h)
		})
		switch {
		case errors.Is(err, store.ErrHeldOutFull):
			return d.failFileSend(ctx, f, fmt.Sprintf("%d messages or %d MiB of text are already held for the recipient's device until its encryption key can be used",
				store.MaxHeldOut, store.MaxHeldOutBytes>>20))
		case err != nil:
			d.log.Error("cannot hold a queued message", "id", f.ID, "err", err)
			return false
		}
		return true
	}
	refs := make([]filecrypt.Ref, len(f.Files))
	for i, o := range f.Files {
		refs[i] = o.Ref()
	}
	err = d.updateFiles(func(tx *store.Tx) error {
		if _, err := d.sealHeld(tx, cur, f.ToDevice, key, now); err != nil {
			return err
		}
		o := store.Outgoing{ID: f.ID, ToDevice: f.ToDevice, ToSession: f.ToSession, Lane: store.LaneText, CreatedAt: now, NextTry: now}
		if _, err := d.queueSealed(tx, cur, key, o, f.FromSession, store.FormText, envelope.Message{Text: f.Text, Files: refs}); err != nil {
			return err
		}
		return tx.TakeFileSend(f.ID)
	})
	if err != nil {
		d.log.Error("cannot seal a queued message", "id", f.ID, "err", err)
		return false
	}
	d.removeSpool(f.Files)
	d.wakeSender()
	return true
}

// failFileSend marks f failed for reason, erases its text and file keys,
// removes its spooled files and deletes the blobs it uploaded. It reports
// whether the failure was recorded.
func (d *daemon) failFileSend(ctx context.Context, f store.FileSend, reason string) bool {
	if err := d.updateFiles(func(tx *store.Tx) error { return tx.FailFileSend(f.ID, reason) }); err != nil {
		d.logThrottled("cannot record a failed send", err)
		return false
	}
	d.log.Info("a send with files failed", "id", f.ID, "reason", reason)
	d.removeSpool(f.Files)
	for _, o := range f.Files {
		if o.BlobID != "" {
			d.dropBlob(ctx, f.Link, o.BlobID)
		}
	}
	return true
}

// updateFiles runs fn in one transaction and checkpoints after it, so
// erased file keys and taken text leave the WAL too. A failed checkpoint
// is only logged.
func (d *daemon) updateFiles(fn func(*store.Tx) error) error {
	err, cerr := d.store.UpdateHeld(fn)
	if cerr != nil {
		d.logThrottled("cannot checkpoint the database after erasing file keys", cerr)
	}
	return err
}

// deleteBlob deletes a blob the daemon no longer needs. The relay deletes
// it after 24 hours anyway, so a failure is only logged.
func (d *daemon) deleteBlob(ctx context.Context, id string) {
	dctx, cancel := context.WithTimeout(ctx, postTimeout)
	defer cancel()
	if err := d.relay.DeleteBlob(dctx, id); err != nil && relay.ErrorCode(err) != api.CodeNotFound && ctx.Err() == nil {
		d.logThrottled("cannot delete a blob", errors.New(cutForLog(err.Error())))
	}
}
