package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/filecrypt"
)

const (
	warnFileMismatch = "file_mismatch"

	// minFreeSpace is the free disk space below which downloads wait.
	minFreeSpace = 1 << 30
	// maxNameTries is how many local names a landing file tries: name,
	// then name-2 to name-99.
	maxNameTries = 99
	// maxNameBytes is the longest file name most file systems take.
	maxNameBytes = 255

	tempPrefix = ".falar-"
	tempSuffix = ".part"
)

var (
	errNoFreeName  = errors.New("daemon: no free name for a received file")
	errNotRecorded = errors.New("daemon: cannot record a landed file")
	errBadSession  = errors.New("daemon: a received file names no valid session")
)

// sendFile is a file a send request names, opened for reading.
type sendFile struct {
	f    *os.File
	path string // as the request gave it
	name string // the name the recipient sees
}

// openSendFile opens a file to send: an absolute path that, once its
// symlinks are resolved, is outside falar's directories or inside its
// inbox, and is a regular file. A FIFO or device is opened without
// blocking and refused by its type.
func (d *daemon) openSendFile(p string) (sendFile, error) {
	if !filepath.IsAbs(p) {
		return sendFile{}, userErr(http.StatusBadRequest, "file paths must be absolute: %q is not", p)
	}
	name, err := filecrypt.SafeName(p)
	if err != nil {
		return sendFile{}, userErr(http.StatusBadRequest, "the name of %s cannot be sent", p)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return sendFile{}, userErr(http.StatusBadRequest, "%s cannot be read", p)
	}
	if d.inOwnDirs(real) {
		return sendFile{}, userErr(http.StatusForbidden, "%s is in falar's own directories and cannot be sent", p)
	}
	f, err := os.OpenFile(real, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return sendFile{}, userErr(http.StatusBadRequest, "%s cannot be read", p)
	}
	if err := d.checkOpened(p, f); err != nil {
		_ = f.Close()
		return sendFile{}, err
	}
	return sendFile{f: f, path: p, name: name}, nil
}

// checkOpened refuses f, opened from path p, unless it is a regular file
// that is none of falar's secret files and not too large to send.
func (d *daemon) checkOpened(p string, f *os.File) error {
	fi, err := f.Stat()
	switch {
	case err != nil:
		return userErr(http.StatusBadRequest, "%s cannot be read", p)
	case !fi.Mode().IsRegular():
		return userErr(http.StatusBadRequest, "%s is not a regular file", p)
	case d.isSecretFile(fi):
		return userErr(http.StatusForbidden, "%s is in falar's own directories and cannot be sent", p)
	case fi.Size() > filecrypt.MaxSize:
		return userErr(http.StatusBadRequest, "%s is larger than %d MiB", p, filecrypt.MaxSize>>20)
	}
	return nil
}

// isSecretFile reports whether fi is falar's key store, link or project keys,
// credentials or database.
func (d *daemon) isSecretFile(fi os.FileInfo) bool {
	db := d.cfg.dirs.StateDB()
	for _, p := range []string{d.cfg.dirs.KeysFile(), d.cfg.dirs.LinkKeysFile(), d.cfg.dirs.ProjectKeysFile(), d.cfg.dirs.CredentialsFile(), db, db + "-wal", db + "-shm"} {
		if sfi, err := os.Stat(p); err == nil && os.SameFile(fi, sfi) {
			return true
		}
	}
	return false
}

// inOwnDirs reports whether real, a path with its symlinks resolved, is in
// falar's data, config or runtime directory, comparing it and each of its
// parents with them by identity. The inbox is excepted only while it is a
// real directory, not a symlink.
func (d *daemon) inOwnDirs(real string) bool {
	var own []os.FileInfo
	for _, dir := range []string{d.cfg.dirs.Data, d.cfg.dirs.Config, d.cfg.dirs.Runtime} {
		if fi, err := os.Stat(dir); dir != "" && err == nil {
			own = append(own, fi)
		}
	}
	inbox, err := os.Lstat(d.cfg.dirs.Inbox())
	if err != nil || !inbox.IsDir() {
		inbox = nil
	}
	for dir := real; ; {
		if fi, err := os.Stat(dir); err == nil {
			if inbox != nil && os.SameFile(fi, inbox) {
				return false
			}
			for _, o := range own {
				if os.SameFile(fi, o) {
					return true
				}
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// fetchLoop downloads received files one at a time and lands them in the
// inbox. It removes temporary files a crash left behind first.
func (d *daemon) fetchLoop(ctx context.Context) {
	d.sweepInbox()
	t := time.NewTicker(d.cfg.tick)
	defer t.Stop()
	for {
		d.fetchFiles(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.files.fetchWake:
		case at := <-d.releases.fetches:
			d.releaseFetches(at)
		}
	}
}

// fetchFiles fetches each due file once. Nothing is fetched in a stop, in a
// pause or
// while free disk space is below minFreeSpace.
func (d *daemon) fetchFiles(ctx context.Context) {
	if d.blocked() != nil || !d.diskRoom() {
		return
	}
	due, err := d.store.PendingFiles(d.now())
	if err != nil {
		d.logThrottled("cannot read the files waiting to land", err)
		return
	}
	for _, p := range due {
		if ctx.Err() != nil || d.blocked() != nil || !d.diskRoom() {
			return
		}
		d.fetchFile(ctx, p)
	}
}

// diskRoom reports whether the data directory's file system has room for
// received files.
func (d *daemon) diskRoom() bool {
	n, err := d.cfg.freeSpace(d.cfg.dirs.Data)
	if err != nil {
		d.logThrottled("cannot read the free disk space", err)
		return true
	}
	if n < minFreeSpace {
		d.logThrottled("received files wait for free disk space", fmt.Errorf("%d bytes free, %d needed", n, minFreeSpace))
		return false
	}
	return true
}

func statfsFree(path string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil // the field types differ by platform
}

// fetchFile downloads, checks and lands one received file, or schedules
// its next try, or fails it.
func (d *daemon) fetchFile(ctx context.Context, p store.PendingFile) {
	now := d.now()
	if p.Link != "" {
		// The scope is checked again right before the download.
		l, ok, err := d.store.Link(p.Link)
		if err != nil {
			d.logThrottled("cannot read a link", err)
			return
		}
		switch {
		case !ok || l.State == store.LinkEnded:
			d.failFile(ctx, p, "the link ended before the file could be downloaded", false)
			return
		case !l.FilesIn:
			d.failFile(ctx, p, store.FilesRefused, true)
			return
		}
	}
	if p.Project != "" {
		switch err := d.projectFileOK(p); {
		case d.fileRefused(ctx, p, err):
			return
		case err != nil:
			d.logThrottled("cannot read a project", err)
			return
		}
	}
	if now.Sub(d.waitingSince(p.ReceivedAt)) >= fileDeadline {
		d.failFile(ctx, p, "the file could not be downloaded within 2 hours", true)
		return
	}
	if p.Project != "" && d.relayWait(requestBlobs) > 0 {
		return
	}
	var ct []byte
	var err error
	began := time.Now()
	switch {
	case p.Project != "":
		ct, err = d.relay.GetProjectBlob(ctx, p.Project, p.Ref.BlobID, p.Ref.Size+filecrypt.Overhead)
	case p.Link != "":
		ct, err = d.relay.GetLinkBlob(ctx, p.Link, p.Ref.BlobID, p.Ref.Size+filecrypt.Overhead)
	default:
		ct, err = d.relay.GetBlob(ctx, p.Ref.BlobID, p.Ref.Size+filecrypt.Overhead)
	}
	if p.Project != "" {
		d.heedBlobs(err)
		if p.Attempts == 0 {
			d.syncRefused(p.Project, err)
		}
	}
	switch {
	case err == nil:
	case ctx.Err() != nil, refusedPaused(err):
		return
	case errors.Is(err, relay.ErrBlobTooLarge):
		d.fileMismatch(ctx, p)
		return
	case errors.Is(err, relay.ErrBadID):
		d.failFile(ctx, p, "the sender named an invalid blob for this file", false)
		return
	case relay.ErrorCode(err) == api.CodeNotFound:
		d.failFile(ctx, p, "the relay no longer holds the file", false)
		return
	default:
		d.retryFile(p, began, err, errors.Is(err, relay.ErrTransferCut))
		return
	}
	plain, err := filecrypt.Decrypt(ct, p.Ref)
	if err != nil {
		d.fileMismatch(ctx, p)
		return
	}
	err, cerr := d.land(p, plain)
	switch {
	case d.fileRefused(ctx, p, err):
		return
	case errors.Is(err, errNoFreeName):
		base := localName(p.Ref.Name)
		d.failFile(ctx, p, fmt.Sprintf("the inbox already holds %s and every numbered name up to %s", base, numbered(base, maxNameTries)), true)
		return
	case errors.Is(err, errBadSession):
		d.failFile(ctx, p, "the message names no valid session", true)
		return
	case errors.Is(err, errNotRecorded):
		d.log.Error("cannot record a landed file", "err", err)
		return
	case err != nil:
		d.retryFile(p, began, err, true)
		return
	}
	d.fileCheckpointFailed(cerr)
	d.dropFile(ctx, p)
	d.notifyArrival()
	d.fileReader(p)
}

// fileRefusal says why a file may not be taken any more, and whether its blob
// is to be deleted.
type fileRefusal struct {
	reason string
	drop   bool
}

func (r *fileRefusal) Error() string { return r.reason }

// projectFileOK returns a fileRefusal when nothing of p's project or sender is
// taken any more, or p's message is gone.
func (d *daemon) projectFileOK(p store.PendingFile) error {
	pr, ok, err := d.store.Project(p.Project)
	switch {
	case err != nil:
		return err
	case !ok || pr.State != store.ProjectActive:
		return &fileRefusal{"the project link ended before the file could be downloaded", false}
	case !pr.FilesIn:
		return &fileRefusal{store.FilesRefused, true}
	}
	st, err := d.projectState(pr)
	if err != nil {
		return err
	}
	if !st.accepts(pr.Side, p.Member) {
		return &fileRefusal{"the machine that sent the file is no longer in the project", false}
	}
	// A message whose file waits has not been read, so without readers it is gone.
	if sids, err := d.store.ProjectRowSIDs(p.Row); err != nil {
		return err
	} else if len(sids) == 0 {
		return &fileRefusal{"the message of the file was deleted", true}
	}
	return nil
}

// fileRefused fails p when err is a fileRefusal, and reports whether it is.
func (d *daemon) fileRefused(ctx context.Context, p store.PendingFile, err error) bool {
	var r *fileRefusal
	if !errors.As(err, &r) {
		return false
	}
	d.failFile(ctx, p, r.reason, r.drop)
	return true
}

// fileReader asks for a wake check of the session that reads p's message.
func (d *daemon) fileReader(p store.PendingFile) {
	if p.Project != "" {
		d.projectFileReaders(p)
		return
	}
	if p.Link == "" {
		d.wakes.add(p.ToSession)
		return
	}
	if l, ok, err := d.store.Link(p.Link); err == nil && ok {
		if h, ok := d.linkHolder(l); ok {
			d.wakes.add(h.ID)
		}
	}
}

// retryFile schedules the next try of p after one that began at began. moved
// says whether bytes of the file arrived.
func (d *daemon) retryFile(p store.PendingFile, began time.Time, err error, moved bool) {
	wait, from := fileBackoff(p.Attempts+1, err, began, moved)
	d.releases.files.set(fileKey{p.Row, p.Idx}, true, from)
	if err := d.store.RetryFile(p.Row, p.Idx, ceilSecond(d.now().Add(wait))); err != nil {
		d.log.Error("cannot reschedule a file", "err", err)
	}
	d.logThrottled("cannot fetch a received file", errors.New(cutForLog(err.Error())))
}

// fileMismatch fails a file whose blob is not the ciphertext its reference
// describes. The reference came signed and encrypted from the sender, so
// the relay served other bytes.
func (d *daemon) fileMismatch(ctx context.Context, p store.PendingFile) {
	from := "device " + p.FromDevice.String()
	if p.Project != "" {
		from = fmt.Sprintf("project %q", d.projectLabel(p.Project))
	}
	if p.Link != "" {
		from = fmt.Sprintf("link %q", d.linkLabel(p.Link))
	}
	d.warn(warnFileMismatch, "relay", fmt.Sprintf("a file from %s did not match what its sender sent and was not saved; the relay may have altered it", from))
	d.failFile(ctx, p, "the file did not match what its sender sent and was not saved", true)
}

// failFile fails a received file for reason, erasing its key, and deletes
// its blob when deleteBlob is set. The message becomes readable once its
// other files have landed or failed.
func (d *daemon) failFile(ctx context.Context, p store.PendingFile, reason string, deleteBlob bool) {
	err, cerr := d.store.FailFile(p.Row, p.Idx, reason)
	if err != nil {
		d.log.Error("cannot record a failed file", "err", err)
		return
	}
	d.fileCheckpointFailed(cerr)
	if deleteBlob {
		d.dropFile(ctx, p)
	}
	d.notifyArrival()
	d.fileReader(p)
}

// fileCheckpointFailed logs a checkpoint that failed after a received
// file's update committed; the next checkpoint moves its key out.
func (d *daemon) fileCheckpointFailed(err error) {
	if err != nil {
		d.logThrottled("cannot checkpoint the database after erasing file keys", err)
	}
}

// land writes plain to p's session inbox under the local form of its name and
// records it as landed; checkpointErr is LandFile's. The bytes go to a new
// temporary file first, which is synced and then hard-linked to the first
// free name, so no existing file or symlink is ever written through or
// replaced, and the final name never holds a partial file. The name is
// recorded before the link, so a landing after a crash that finds it
// holding these bytes takes it as landed. A project's file is checked once
// more under projMu, held until it is recorded: whoever was blocked or removed
// during the download leaves no file.
func (d *daemon) land(p store.PendingFile, plain []byte) (err, checkpointErr error) {
	sub := p.ToSession
	switch {
	case p.Project != "":
		if !isLinkID(p.Project) {
			return errBadSession, nil
		}
		sub = "project-" + p.Project
	case p.Link != "":
		if !isLinkID(p.Link) {
			return errBadSession, nil
		}
		sub = "link-" + p.Link
	case !api.ValidID(p.ToSession):
		return errBadSession, nil
	}
	dir := filepath.Join(d.cfg.dirs.Inbox(), sub)
	for _, dd := range []string{d.cfg.dirs.Inbox(), dir} {
		if err := paths.EnsureDir(dd); err != nil {
			return err, nil
		}
	}
	if path := filepath.Join(dir, p.LocalName); p.LocalName != "" && holds(path, plain) {
		return d.recordLanding(p, func() (string, string, error) { return p.LocalName, path, nil })
	}
	var r [8]byte
	_, _ = rand.Read(r[:]) // crypto/rand.Read never fails
	tmp := filepath.Join(dir, tempPrefix+hex.EncodeToString(r[:])+tempSuffix)
	if err := writeNew(tmp, plain); err != nil {
		return err, nil
	}
	defer func() { _ = os.Remove(tmp) }()
	if d.cfg.afterTemp != nil {
		if err := d.cfg.afterTemp(tmp); err != nil {
			return err, nil
		}
	}
	return d.recordLanding(p, func() (string, string, error) { return d.linkFree(p, dir, tmp) })
}

// recordLanding has place put p's file under its name, and records where.
func (d *daemon) recordLanding(p store.PendingFile, place func() (name, path string, err error)) (err, checkpointErr error) {
	if p.Project != "" {
		d.projMu.Lock()
		defer d.projMu.Unlock()
		if err := d.projectFileOK(p); err != nil {
			return err, nil
		}
	}
	name, path, err := place()
	if err != nil {
		return err, nil
	}
	if err, checkpointErr = d.store.LandFile(p.Row, p.Idx, name, path); err != nil {
		return fmt.Errorf("%w: %w", errNotRecorded, err), nil
	}
	return nil, checkpointErr
}

// linkFree links tmp to the first free name in dir for p's file.
func (d *daemon) linkFree(p store.PendingFile, dir, tmp string) (name, path string, err error) {
	base := localName(p.Ref.Name)
	for i := 1; i <= maxNameTries; i++ {
		local := numbered(base, i)
		path := filepath.Join(dir, local)
		if _, err := os.Lstat(path); err == nil {
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", "", err
		}
		if err := d.store.SetLocalName(p.Row, p.Idx, local); err != nil {
			return "", "", err
		}
		err := os.Link(tmp, path)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", "", err
		}
		syncDir(dir)
		return local, path, nil
	}
	return "", "", errNoFreeName
}

// holds reports whether path is a regular file, not a symlink, holding
// exactly plain.
func holds(path string, plain []byte) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() != int64(len(plain)) {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(len(plain))+1))
	return err == nil && bytes.Equal(b, plain)
}

// syncDir makes a new directory entry durable; a failure leaves the file
// landed, so it is ignored.
func syncDir(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = f.Sync()
	_ = f.Close()
}

// localName is the name a received file lands under: every character
// other than a letter, a digit, '.', '_' or '-' becomes '_', and so does a
// leading '.' or '-', so the name is never hidden or read as an option.
func localName(name string) string {
	var b strings.Builder
	for i, r := range name {
		switch {
		case i == 0 && (r == '.' || r == '-'):
			b.WriteByte('_')
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// numbered is the i-th candidate for base: base itself, then
// "stem-i.ext", within maxNameBytes. The stem is shortened first, down to
// one character so the name never starts with '-', then the extension.
func numbered(base string, i int) string {
	if i == 1 {
		return base
	}
	ext := filepath.Ext(base)
	stem, num := strings.TrimSuffix(base, ext), "-"+strconv.Itoa(i)
	if stem == "" {
		stem = "_"
	}
	for len(stem)+len(num)+len(ext) > maxNameBytes && utf8.RuneCountInString(stem) > 1 {
		stem = trimLastRune(stem)
	}
	for len(stem)+len(num)+len(ext) > maxNameBytes && ext != "" {
		ext = trimLastRune(ext)
	}
	return stem + num + ext
}

func trimLastRune(s string) string {
	_, n := utf8.DecodeLastRuneInString(s)
	return s[:len(s)-n]
}

// sweepInbox removes the temporary files that landings interrupted by a
// crash left in the session inboxes.
func (d *daemon) sweepInbox() {
	sessions, err := os.ReadDir(d.cfg.dirs.Inbox())
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			d.log.Error("cannot read the inbox", "err", err)
		}
		return
	}
	for _, s := range sessions {
		if !s.IsDir() {
			continue
		}
		dir := filepath.Join(d.cfg.dirs.Inbox(), s.Name())
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Type().IsRegular() && strings.HasPrefix(e.Name(), tempPrefix) && strings.HasSuffix(e.Name(), tempSuffix) {
				if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
					d.log.Error("cannot remove a partial received file", "err", err)
				}
			}
		}
	}
}
