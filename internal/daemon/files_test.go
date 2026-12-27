package daemon

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/filecrypt"
)

// fakeBlobs is the fake relay's blob store.
type fakeBlobs struct {
	mu      sync.Mutex
	data    map[string][]byte
	gets    int
	started int                // uploads whose body was read
	putHook func() *sendAnswer // a non-nil answer refuses an upload
	// getHook may block, replace the served bytes or refuse a download.
	getHook func(b []byte) ([]byte, *sendAnswer)
	putGate chan struct{} // while set, uploads wait for it to close
	// While set, a transfer breaks off in the middle of the file.
	cutPuts, cutGets atomic.Bool
}

func newFakeBlobs() *fakeBlobs { return &fakeBlobs{data: map[string][]byte{}} }

func (b *fakeBlobs) put(w http.ResponseWriter, r *http.Request, _ devicekey.ID) {
	if r.Header.Get("Content-Type") != api.BlobContentType || r.ContentLength < 0 || r.ContentLength > api.MaxBlobBody {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	b.mu.Lock()
	hook, gate := b.putHook, b.putGate
	b.mu.Unlock()
	if hook != nil {
		if ans := hook(); ans != nil {
			writeRelayError(w, ans.code, ans.retryAfter)
			return
		}
	}
	if b.cutPuts.Load() {
		_, _ = io.CopyN(io.Discard, r.Body, r.ContentLength/2)
		panic(http.ErrAbortHandler)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil || int64(len(body)) != r.ContentLength {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	b.mu.Lock()
	b.started++
	b.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-r.Context().Done():
			return
		}
	}
	id := randomHex(16)
	b.mu.Lock()
	b.data[id] = body
	b.mu.Unlock()
	w.Header().Set("Content-Type", api.ContentType)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(api.BlobCreated{ID: id, Expires: time.Now().UTC().Truncate(time.Second).Add(24 * time.Hour)})
}

func (b *fakeBlobs) get(w http.ResponseWriter, r *http.Request, _ devicekey.ID) {
	b.mu.Lock()
	body, ok := b.data[r.PathValue("id")]
	hook := b.getHook
	b.gets++
	b.mu.Unlock()
	if !ok {
		writeRelayError(w, api.CodeNotFound, 0)
		return
	}
	if hook != nil {
		var ans *sendAnswer
		if body, ans = hook(slices.Clone(body)); ans != nil {
			writeRelayError(w, ans.code, ans.retryAfter)
			return
		}
	}
	w.Header().Set("Content-Type", api.BlobContentType)
	if b.cutGets.Load() {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body[:len(body)/2])
		_ = http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	}
	_, _ = w.Write(body)
}

func (b *fakeBlobs) del(w http.ResponseWriter, r *http.Request, _ devicekey.ID) {
	b.mu.Lock()
	delete(b.data, r.PathValue("id"))
	b.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (b *fakeBlobs) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.data)
}

func (b *fakeBlobs) startedCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.started
}

func (b *fakeBlobs) getCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.gets
}

func (b *fakeBlobs) setHooks(put func() *sendAnswer, get func([]byte) ([]byte, *sendAnswer)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.putHook, b.getHook = put, get
}

// holdUploads makes uploads wait until the returned function is called.
func (b *fakeBlobs) holdUploads() func() {
	gate := make(chan struct{})
	b.mu.Lock()
	b.putGate = gate
	b.mu.Unlock()
	return func() {
		b.mu.Lock()
		b.putGate = nil
		b.mu.Unlock()
		close(gate)
	}
}

// holdDownloads makes downloads wait until the returned function is
// called, then serve what serve makes of the bytes.
func (b *fakeBlobs) holdDownloads(serve func([]byte) []byte) func() {
	gate := make(chan struct{})
	b.setHooks(nil, func(body []byte) ([]byte, *sendAnswer) {
		<-gate
		if serve != nil {
			body = serve(body)
		}
		return body, nil
	})
	var once sync.Once
	return func() { once.Do(func() { close(gate) }) }
}

// testDirs makes a node's private data, config and runtime directories.
func testDirs(t *testing.T) paths.Dirs {
	t.Helper()
	root := t.TempDir()
	d := paths.Dirs{Data: filepath.Join(root, "data"), Config: filepath.Join(root, "config"), Runtime: filepath.Join(root, "data", "run")}
	for _, dir := range []string{d.Data, d.Config, d.Runtime} {
		if err := paths.EnsureDir(dir); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

// writeFile writes b to name in dir and returns its path.
func writeFile(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func sendFiles(t *testing.T, n *node, from, to, text string, files ...string) SendRes {
	t.Helper()
	res, err := n.d.send(bg, SendReq{FromSession: from, To: to, Text: text, Files: files})
	if err != nil {
		t.Fatalf("send %v: %v", files, err)
	}
	return res
}

func sendFilesErr(t *testing.T, n *node, from, to string, files ...string) string {
	t.Helper()
	_, err := n.d.send(bg, SendReq{FromSession: from, To: to, Files: files})
	var ue *userError
	if !errors.As(err, &ue) {
		t.Fatalf("send %v: %v, want a refusal", files, err)
	}
	return ue.text
}

// sentRow returns how session from lists its message id.
func sentRow(t *testing.T, n *node, from, id string) SentMessage {
	t.Helper()
	res, err := n.d.sent(bg, SentReq{Session: from, ID: id})
	if err != nil || len(res.Messages) != 1 {
		t.Fatalf("sent %v %+v", err, res)
	}
	return res.Messages[0]
}

// waitSpoolEmpty waits for failFileSend to remove the spool, which it does
// after it stores the failure.
func waitSpoolEmpty(t *testing.T, n *node) {
	t.Helper()
	eventually(t, "the spool emptied", func() bool { return len(dirNames(t, n.dirs.Spool())) == 0 })
}

func fileKeys(t *testing.T, n *node) int {
	t.Helper()
	k, err := n.d.store.FileKeys()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// dbQuery runs one query on n's database next to its daemon.
func dbQuery(t *testing.T, n *node, query string, dst ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", n.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.QueryRow(query).Scan(dst...); err != nil {
		t.Fatal(err)
	}
}

// dbExec runs one statement on n's database next to its daemon.
func dbExec(t *testing.T, n *node, query string) {
	t.Helper()
	db, err := sql.Open("sqlite", n.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(query); err != nil {
		t.Fatal(err)
	}
}

// dbContains reports whether n's database files hold marker.
func dbContains(t *testing.T, n *node, marker []byte) bool {
	t.Helper()
	for _, p := range []string{n.dbPath, n.dbPath + "-wal", n.dbPath + "-journal"} {
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, marker) {
			return true
		}
	}
	return false
}

// setStop sets or clears a fork stop on n. Clearing repeats until no sync
// that copied the stop before writes it back.
func setStop(t *testing.T, n *node, on bool) {
	t.Helper()
	m := n.d.chain
	set := func() {
		m.mu.Lock()
		m.stops.Fork = on
		m.mu.Unlock()
	}
	set()
	if !on {
		eventually(t, "the stop to clear", func() bool { set(); return !m.Stops().Any() })
		wakeUp(n.d.files.sendWake)
		wakeUp(n.d.files.fetchWake)
	}
}

func inboxDir(n *node, session string) string { return filepath.Join(n.dirs.Inbox(), session) }

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// fileEnded waits until n holds no received file waiting to land. It
// reads through the daemon's own connection: a reader on another one
// would block the checkpoint that follows.
func fileEnded(t *testing.T, n *node) {
	t.Helper()
	eventually(t, "the file to land or fail", func() bool {
		due, err := n.d.store.PendingFiles(time.Now().Add(100 * 365 * 24 * time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return len(due) == 0
	})
}

// keyErased waits until n's database files no longer hold key, which the
// checkpoint after the commit that erased it removes.
func keyErased(t *testing.T, n *node, key []byte, what string) {
	t.Helper()
	eventually(t, what, func() bool { return !dbContains(t, n, key) })
}

// readOne waits until session holds one unread message and reads it.
func readOne(t *testing.T, n *node, session string) InMessage {
	t.Helper()
	eventually(t, "a readable message", func() bool { return n.unread(session) == 1 })
	ms := readAll(t, n, session)
	if len(ms) != 1 {
		t.Fatalf("messages %+v", ms)
	}
	return ms[0]
}

func TestSendFileRoundTrip(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	content := randomBytes(t, 100<<10)
	src := writeFile(t, t.TempDir(), "report.txt", content)

	release := tn.relay.blobs.holdUploads()
	res := sendFiles(t, a, sa.ID, sb.ID, "here it is", src)
	if res.Status != SendQueued || !res.Queued || res.ID == "" {
		t.Fatalf("result %+v", res)
	}
	if tn.relay.blobs.count() != 0 {
		t.Fatal("the upload finished before the send answered")
	}
	if row := sentRow(t, a, sa.ID, res.ID); row.Status != string(store.SignedUploading) {
		t.Fatalf("listed %+v", row)
	}
	release()

	fileEnded(t, b)
	if fileKeys(t, b) != 0 {
		t.Fatal("the recipient keeps the file key")
	}
	m := readOne(t, b, sb.ID)
	want := filepath.Join(inboxDir(b, sb.ID), "report.txt")
	if m.Text != "here it is" || len(m.Files) != 1 || m.Files[0] != (InFile{Name: "report.txt", Size: int64(len(content)), Path: want}) {
		t.Fatalf("message %+v", m)
	}
	got, err := os.ReadFile(want)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("landed %d bytes, %v", len(got), err)
	}
	if fi, err := os.Lstat(want); err != nil || fi.Mode() != 0o600 {
		t.Fatalf("mode %v, %v", fi.Mode(), err)
	}
	eventually(t, "the blob deleted", func() bool { return tn.relay.blobs.count() == 0 })
	if names := dirNames(t, a.dirs.Spool()); len(names) != 0 {
		t.Fatalf("spool %v", names)
	}
	if fileKeys(t, a) != 0 || fileKeys(t, b) != 0 {
		t.Fatal("file keys are kept")
	}
	if row := sentRow(t, a, sa.ID, res.ID); row.Status == string(store.SignedUploading) || row.Error != "" {
		t.Fatalf("listed %+v", row)
	}
}

func TestSendFileRefusedForHeldKey(t *testing.T) {
	heldKey := func(t *testing.T, tn *testNet) {
		t.Helper()
		a, b := tn.nodes[0], tn.nodes[1]
		if err := b.d.rotate(bg); err != nil {
			t.Fatal(err)
		}
		a.seesKey(b.id, currentHash(t, b.storedKeys()))
		tn.relay.setKeyHooks(nil, notFoundKey)
	}
	t.Run("at queue time", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		heldKey(t, tn)
		src := writeFile(t, t.TempDir(), "a.txt", []byte("a"))
		if got := sendFilesErr(t, a, sa.ID, sb.ID, src); got != errFilesHeld {
			t.Fatalf("refusal %q", got)
		}
		if names := dirNames(t, a.dirs.Spool()); len(names) != 0 {
			t.Fatalf("spool %v", names)
		}
	})
	t.Run("at seal time", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		release := tn.relay.blobs.holdUploads()
		res := sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "a.txt", []byte("a")))
		heldKey(t, tn)
		release()
		eventually(t, "the send to fail", func() bool { return sentRow(t, a, sa.ID, res.ID).Status == string(store.SignedFailed) })
		if row := sentRow(t, a, sa.ID, res.ID); row.Error != errFilesHeld {
			t.Fatalf("listed %+v", row)
		}
		waitSpoolEmpty(t, a)
		if names := dirNames(t, a.dirs.Spool()); len(names) != 0 || fileKeys(t, a) != 0 {
			t.Fatalf("spool %v, keys %d", names, fileKeys(t, a))
		}
		eventually(t, "the blob deleted", func() bool { return tn.relay.blobs.count() == 0 })
	})
}

func TestSendFileRefusesFalarDirs(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	out := t.TempDir()
	link := filepath.Join(out, "innocent.txt")
	if err := os.Symlink(a.dbPath, link); err != nil {
		t.Fatal(err)
	}
	// A hard link has its own path outside falar's directories.
	if err := paths.EnsureDir(filepath.Dir(a.dirs.KeysFile())); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Dir(a.dirs.KeysFile()), filepath.Base(a.dirs.KeysFile()), []byte("secret"))
	hard := filepath.Join(out, "notes.txt")
	if err := os.Link(a.dirs.KeysFile(), hard); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Dir(a.dirs.LinkKeysFile()), filepath.Base(a.dirs.LinkKeysFile()), []byte("link secrets"))
	hardLinks := filepath.Join(out, "links.txt")
	if err := os.Link(a.dirs.LinkKeysFile(), hardLinks); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Dir(a.dirs.ProjectKeysFile()), filepath.Base(a.dirs.ProjectKeysFile()), []byte("project secrets"))
	hardProjects := filepath.Join(out, "projects.txt")
	if err := os.Link(a.dirs.ProjectKeysFile(), hardProjects); err != nil {
		t.Fatal(err)
	}
	rejoin := filepath.Join(a.dirs.Data, "rejoin-1764100000")
	if err := paths.EnsureDir(rejoin); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(out, "pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := paths.EnsureDir(filepath.Join(a.dirs.Inbox(), sa.ID)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, want string
	}{
		{a.dbPath, "falar's own directories"},
		{writeFile(t, a.dirs.Config, "config.json", []byte("{}")), "falar's own directories"},
		{writeFile(t, a.dirs.Runtime, "x", []byte("x")), "falar's own directories"},
		{link, "falar's own directories"},
		{hard, "falar's own directories"},
		{hardProjects, "falar's own directories"},
		{hardLinks, "falar's own directories"},
		{writeFile(t, rejoin, "keys.json", []byte("old keys")), "falar's own directories"},
		{out, "not a regular file"},
		{fifo, "not a regular file"},
		{"relative.txt", "must be absolute"},
	} {
		if got := sendFilesErr(t, a, sa.ID, sb.ID, c.path); !strings.Contains(got, c.want) {
			t.Errorf("%s: refusal %q, want %q", c.path, got, c.want)
		}
	}
	inboxed := writeFile(t, filepath.Join(a.dirs.Inbox(), sa.ID), "received.txt", []byte("forward me"))
	if res := sendFiles(t, a, sa.ID, sb.ID, "", inboxed); res.Status != SendQueued {
		t.Fatalf("result %+v", res)
	}
	if m := readOne(t, b, sb.ID); len(m.Files) != 1 || m.Files[0].Path == "" {
		t.Fatalf("message %+v", m)
	}
}

// TestSendFileInboxSymlinkRefused: an inbox that is a symlink to the data
// directory does not make the data directory's files sendable.
func TestSendFileInboxSymlinkRefused(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	a.stop()
	if err := os.RemoveAll(a.dirs.Inbox()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(a.dirs.Data, a.dirs.Inbox()); err != nil {
		t.Fatal(err)
	}
	a.start()
	writeFile(t, a.dirs.Data, "daemon.log", []byte("log"))
	if got := sendFilesErr(t, a, sa.ID, sb.ID, filepath.Join(a.dirs.Inbox(), "daemon.log")); !strings.Contains(got, "falar's own directories") {
		t.Fatalf("refusal %q", got)
	}
}

func TestSendFileQuotaFails(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	tn.relay.blobs.setHooks(func() *sendAnswer { return &sendAnswer{code: api.CodeTooLarge} }, nil)
	marker := "text-of-a-failed-send-5c1e"
	res := sendFiles(t, a, sa.ID, sb.ID, marker, writeFile(t, t.TempDir(), "big.bin", randomBytes(t, 1000)))
	eventually(t, "the send to fail", func() bool { return sentRow(t, a, sa.ID, res.ID).Status == string(store.SignedFailed) })
	want := "the relay refused a file: " + api.Error{Code: api.CodeTooLarge}.Text()
	if row := sentRow(t, a, sa.ID, res.ID); row.Error != want {
		t.Fatalf("listed %+v", row)
	}
	waitSpoolEmpty(t, a)
	if names := dirNames(t, a.dirs.Spool()); len(names) != 0 || fileKeys(t, a) != 0 {
		t.Fatalf("spool %v, keys %d", names, fileKeys(t, a))
	}
	keyErased(t, a, []byte(marker), "the failed send's text to be erased")
}

// TestFileSendFailRecorded: a failure the store cannot record leaves the
// send waiting, so the upload loop does not count it as moved.
func TestFileSendFailRecorded(t *testing.T) {
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	tn.relay.setClock(clk.now)
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	tn.relay.blobs.setHooks(func() *sendAnswer { return &sendAnswer{code: api.CodeUnavailable} }, nil)
	res := sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "f.txt", []byte("f")))
	dbExec(t, a, "CREATE TRIGGER no_fail BEFORE UPDATE OF error ON file_sends BEGIN SELECT RAISE(ABORT, 'disk full'); END")
	clk.add(fileDeadline + time.Minute)
	heads, err := a.d.store.FileSendHeads()
	if err != nil || len(heads) != 1 {
		t.Fatalf("heads %+v %v", heads, err)
	}
	if a.d.stepFileSend(bg, heads[0], map[string]fileRetry{}) {
		t.Fatal("a failure the store did not record counts as a move")
	}
	if row := sentRow(t, a, sa.ID, res.ID); row.Status != string(store.SignedUploading) {
		t.Fatalf("listed %+v", row)
	}
}

func TestFileSendExpiresBeforeSeal(t *testing.T) {
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	tn.relay.setClock(clk.now)
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	release := tn.relay.blobs.holdUploads()
	res := sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "f.txt", []byte("f")))
	eventually(t, "the upload to start", func() bool { return tn.relay.blobs.startedCount() == 1 })
	setStop(t, a, true)
	release()
	eventually(t, "the upload", func() bool { return tn.relay.blobs.count() == 1 })
	posts := tn.relay.sendCount()
	clk.add(fileBlobLife)
	setStop(t, a, false)
	eventually(t, "the send to fail", func() bool { return sentRow(t, a, sa.ID, res.ID).Status == string(store.SignedFailed) })
	if row := sentRow(t, a, sa.ID, res.ID); row.Error != "the files expired on the relay before the message could be sent" {
		t.Fatalf("listed %+v", row)
	}
	if tn.relay.sendCount() != posts {
		t.Fatal("a message with expired files was sealed")
	}
	eventually(t, "the blob deleted", func() bool { return tn.relay.blobs.count() == 0 })
}

func TestSendFileSpoolBounded(t *testing.T) {
	t.Run("spool full", func(t *testing.T) {
		old := spoolLimit
		spoolLimit = 100
		t.Cleanup(func() { spoolLimit = old })
		tn := newNet(t, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		t.Cleanup(tn.relay.blobs.holdUploads())
		dir := t.TempDir()
		sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, dir, "a.bin", randomBytes(t, 60)))
		if got := sendFilesErr(t, a, sa.ID, sb.ID, writeFile(t, dir, "b.bin", randomBytes(t, 20))); !strings.Contains(got, "spool") {
			t.Fatalf("refusal %q", got)
		}
	})
	t.Run("disk full", func(t *testing.T) {
		tweak := func(cfg *config) { cfg.freeSpace = func(string) (uint64, error) { return minFreeSpace - 1, nil } }
		tn := newNetWith(t, tweak, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		if got := sendFilesErr(t, a, sa.ID, sb.ID, writeFile(t, t.TempDir(), "a.bin", []byte("a"))); !strings.Contains(got, "free") {
			t.Fatalf("refusal %q", got)
		}
		if names := dirNames(t, a.dirs.Spool()); len(names) != 0 {
			t.Fatalf("spool %v", names)
		}
	})
}

func TestSpoolSweepSafe(t *testing.T) {
	stale := randomHex(16) + "-0"
	t.Run("own names only", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a := tn.nodes[0]
		if err := paths.EnsureDir(a.dirs.Spool()); err != nil {
			t.Fatal(err)
		}
		writeFile(t, a.dirs.Spool(), stale, []byte("stale"))
		writeFile(t, a.dirs.Spool(), "notes.txt", []byte("not falar's"))
		a.restart()
		eventually(t, "the stale file removed", func() bool { return slices.Equal(dirNames(t, a.dirs.Spool()), []string{"notes.txt"}) })
	})
	t.Run("symlinked spool", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a := tn.nodes[0]
		a.stop()
		elsewhere := t.TempDir()
		writeFile(t, elsewhere, stale, []byte("someone else's"))
		if err := os.RemoveAll(a.dirs.Spool()); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(elsewhere, a.dirs.Spool()); err != nil {
			t.Fatal(err)
		}
		a.start()
		time.Sleep(300 * time.Millisecond)
		if names := dirNames(t, elsewhere); !slices.Equal(names, []string{stale}) {
			t.Fatalf("the sweep followed the symlink: %v", names)
		}
	})
}

func TestSendFileDuplicateKey(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	dir := t.TempDir()
	one, two := writeFile(t, dir, "one.txt", []byte("one")), writeFile(t, dir, "two.txt", []byte("two"))
	sendFiles(t, a, sa.ID, sb.ID, "", one)
	sendFiles(t, a, sa.ID, sb.ID, "", two)
	if got := sendFilesErr(t, a, sa.ID, sb.ID, one); !strings.Contains(got, "duplicate") {
		t.Fatalf("refusal %q", got)
	}
	eventually(t, "both messages at b", func() bool { return b.unread(sb.ID) == 2 })
	var names []string
	for _, m := range readAll(t, b, sb.ID) {
		for _, f := range m.Files {
			names = append(names, f.Name)
		}
	}
	if !slices.Equal(names, []string{"one.txt", "two.txt"}) {
		t.Fatalf("files %v", names)
	}
}

func TestTextAfterFileKeepsOrder(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	release := tn.relay.blobs.holdUploads()
	sendFiles(t, a, sa.ID, sb.ID, "first", writeFile(t, t.TempDir(), "f.txt", []byte("f")))
	posts := tn.relay.sendCount()
	if res := send(t, a, sa.ID, sb.ID, "second"); res.Status != SendQueued || !res.Queued {
		t.Fatalf("result %+v", res)
	}
	time.Sleep(200 * time.Millisecond)
	if tn.relay.sendCount() != posts {
		t.Fatal("the text went ahead of the file")
	}
	release()
	eventually(t, "both messages at b", func() bool { return b.unread(sb.ID) == 2 })
	if got := texts(readAll(t, b, sb.ID)); !slices.Equal(got, []string{"first", "second"}) {
		t.Fatalf("texts %q", got)
	}
}

func TestFileSendRecheckedAtSeal(t *testing.T) {
	// queue holds the upload of a file send and queues a text-only send
	// behind it.
	queue := func(t *testing.T) (*testNet, LocalSession, LocalSession, SendRes, SendRes, func()) {
		t.Helper()
		tn := newNet(t, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		release := tn.relay.blobs.holdUploads()
		f := sendFiles(t, a, sa.ID, sb.ID, "file", writeFile(t, t.TempDir(), "f.txt", []byte("f")))
		txt := send(t, a, sa.ID, sb.ID, "text")
		if txt.Status != SendQueued {
			t.Fatalf("result %+v", txt)
		}
		return tn, sa, sb, f, txt, release
	}
	t.Run("revoked", func(t *testing.T) {
		tn, sa, _, f, txt, release := queue(t)
		a, b := tn.nodes[0], tn.nodes[1]
		posts := tn.relay.sendCount()
		if _, err := a.d.revoke(bg, b.id); err != nil {
			t.Fatal(err)
		}
		release()
		for _, id := range []string{f.ID, txt.ID} {
			eventually(t, "the send to fail", func() bool { return sentRow(t, a, sa.ID, id).Status == string(store.SignedFailed) })
			if row := sentRow(t, a, sa.ID, id); row.Error != "recipient device revoked" {
				t.Fatalf("listed %+v", row)
			}
		}
		if tn.relay.sendCount() != posts {
			t.Fatal("a message was sealed to a revoked device")
		}
	})
	t.Run("stopped", func(t *testing.T) {
		tn, sa, sb, f, txt, release := queue(t)
		a, b := tn.nodes[0], tn.nodes[1]
		posts := tn.relay.sendCount()
		eventually(t, "the upload to start", func() bool { return tn.relay.blobs.startedCount() == 1 })
		setStop(t, a, true)
		release()
		eventually(t, "the upload", func() bool { return tn.relay.blobs.count() == 1 })
		time.Sleep(300 * time.Millisecond)
		if tn.relay.sendCount() != posts {
			t.Fatal("a message was sealed in a stop")
		}
		if s1, s2 := sentRow(t, a, sa.ID, f.ID), sentRow(t, a, sa.ID, txt.ID); s1.Status != string(store.SignedUploading) || s2.Status != string(store.SignedQueued) {
			t.Fatalf("listed %+v %+v", s1, s2)
		}
		setStop(t, a, false)
		eventually(t, "both messages at b", func() bool { return b.unread(sb.ID) == 2 })
		if got := texts(readAll(t, b, sb.ID)); !slices.Equal(got, []string{"file", "text"}) {
			t.Fatalf("texts %q", got)
		}
	})
	t.Run("held key", func(t *testing.T) {
		tn, sa, _, f, txt, release := queue(t)
		a, b := tn.nodes[0], tn.nodes[1]
		if err := b.d.rotate(bg); err != nil {
			t.Fatal(err)
		}
		a.seesKey(b.id, currentHash(t, b.storedKeys()))
		tn.relay.setKeyHooks(nil, notFoundKey)
		release()
		eventually(t, "the file send to fail", func() bool { return sentRow(t, a, sa.ID, f.ID).Status == string(store.SignedFailed) })
		eventually(t, "the text to be held", func() bool { return sentRow(t, a, sa.ID, txt.ID).Status == string(store.SignedHeld) })
		if held := heldRows(t, a, b.id); len(held) != 1 || held[0].ID != txt.ID || held[0].Text != "text" {
			t.Fatalf("held %+v", held)
		}
	})
}

// fileNet sends one file named name with content from a session on alpha
// to one on beta, and returns beta's session.
func fileNet(t *testing.T, name string, content []byte, tweak func(*config)) (*testNet, LocalSession) {
	t.Helper()
	tn := newNetWith(t, tweak, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), name, content))
	return tn, sb
}

func TestFileTamperedNotLanded(t *testing.T) {
	other, _, err := filecrypt.Encrypt(bytes.NewReader([]byte("other file")), "other.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		serve func([]byte) []byte
	}{
		{"changed byte", func(b []byte) []byte { b[len(b)-1] ^= 1; return b }},
		{"truncated", func(b []byte) []byte { return b[:len(b)-1] }},
		{"too long", func(b []byte) []byte { return append(b, 0) }},
		{"another blob", func([]byte) []byte { return other }},
	} {
		t.Run(c.name, func(t *testing.T) {
			tn := newNet(t, "alpha", "beta")
			a, b := tn.nodes[0], tn.nodes[1]
			sa, sb := a.register("/w"), b.register("/w")
			tn.relay.blobs.setHooks(nil, func(b []byte) ([]byte, *sendAnswer) { return c.serve(b), nil })
			sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "other.txt", []byte("real file")))
			fileEnded(t, b)
			if fileKeys(t, b) != 0 {
				t.Fatal("the key is kept")
			}
			m := readOne(t, b, sb.ID)
			if len(m.Files) != 1 || m.Files[0].Path != "" || !strings.Contains(m.Files[0].Error, "did not match") {
				t.Fatalf("message %+v", m)
			}
			if names := dirNames(t, inboxDir(b, sb.ID)); len(names) != 0 {
				t.Fatalf("inbox %v", names)
			}
			if ws := b.warnings(warnFileMismatch); len(ws) != 1 || !relayDriven[warnFileMismatch] {
				t.Fatalf("warnings %+v", ws)
			}
		})
	}
}

func TestFileLandsBesideExisting(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	for _, d := range []string{b.dirs.Inbox(), inboxDir(b, sb.ID)} {
		if err := paths.EnsureDir(d); err != nil {
			t.Fatal(err)
		}
	}
	existing := writeFile(t, inboxDir(b, sb.ID), "notes.txt", []byte("mine"))
	sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "notes.txt", []byte("theirs")))
	m := readOne(t, b, sb.ID)
	if len(m.Files) != 1 || m.Files[0].Path != filepath.Join(inboxDir(b, sb.ID), "notes-2.txt") || m.Files[0].Name != "notes.txt" {
		t.Fatalf("message %+v", m)
	}
	if got, _ := os.ReadFile(existing); string(got) != "mine" {
		t.Fatalf("existing file %q", got)
	}
	if got, _ := os.ReadFile(m.Files[0].Path); string(got) != "theirs" {
		t.Fatalf("landed %q", got)
	}
}

func TestFileNeverFollowsSymlink(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	for _, d := range []string{b.dirs.Inbox(), inboxDir(b, sb.ID)} {
		if err := paths.EnsureDir(d); err != nil {
			t.Fatal(err)
		}
	}
	target := writeFile(t, t.TempDir(), "target", []byte("untouched"))
	link := filepath.Join(inboxDir(b, sb.ID), "notes.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "notes.txt", []byte("theirs")))
	m := readOne(t, b, sb.ID)
	if len(m.Files) != 1 || m.Files[0].Path != filepath.Join(inboxDir(b, sb.ID), "notes-2.txt") {
		t.Fatalf("message %+v", m)
	}
	if got, _ := os.ReadFile(target); string(got) != "untouched" {
		t.Fatalf("target %q", got)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("link %v %v", fi, err)
	}
}

func TestFileLocalNameSafe(t *testing.T) {
	tn, sb := fileNet(t, "$(x).txt", []byte("x"), nil)
	m := readOne(t, tn.nodes[1], sb.ID)
	if len(m.Files) != 1 || m.Files[0].Name != "$(x).txt" || filepath.Base(m.Files[0].Path) != "__x_.txt" {
		t.Fatalf("message %+v", m)
	}
	for name, want := range map[string]string{".bashrc": "_bashrc", "-rf": "_rf", "a b;c": "a_b_c", "résumé.pdf": "résumé.pdf", "x\u202ey": "x_y"} {
		if got := localName(name); got != want {
			t.Errorf("localName(%q) = %q, want %q", name, got, want)
		}
	}
	if got := numbered(strings.Repeat("é", 127)+".txt", 99); len(got) > maxNameBytes || !strings.HasSuffix(got, "-99.txt") {
		t.Errorf("numbered long name: %d bytes, %q", len(got), got[len(got)-8:])
	}
	long := "a." + strings.Repeat("b", 252)
	if n, err := filecrypt.SafeName(long); err != nil || n != long {
		t.Fatalf("SafeName(%q) = %q, %v", long, n, err)
	}
	for _, i := range []int{1, 2, 9, 10, 99} {
		if got := numbered(localName(long), i); len(got) > maxNameBytes || got[0] == '-' || got[0] == '.' {
			t.Errorf("numbered(%d): %d bytes, starting %q", i, len(got), got[:4])
		}
	}
}

// pendingAttempts returns the attempts and next try, as seconds after the
// message arrived, of the one received file of n.
func pendingAttempts(t *testing.T, n *node) (attempts int, after int64, state string) {
	t.Helper()
	dbQuery(t, n, `SELECT f.attempts, f.next_try - i.received_at, f.state FROM inbox_files f JOIN inbox i ON i.row = f.row`,
		&attempts, &after, &state)
	return attempts, after, state
}

func TestFileFetchRetriesThenFails(t *testing.T) {
	t.Run("schedule", func(t *testing.T) {
		clk := &testClock{}
		unavailable := func(b []byte) ([]byte, *sendAnswer) { return nil, &sendAnswer{code: api.CodeUnavailable} }
		tn := newNetWith(t, withClock(clk), "alpha", "beta")
		tn.relay.setClock(clk.now)
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		tn.relay.blobs.setHooks(nil, unavailable)
		sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "f.txt", []byte("f")))
		eventually(t, "a first failed fetch", func() bool {
			var n int
			dbQuery(t, b, "SELECT count(*) FROM inbox_files WHERE attempts = 1", &n)
			return n == 1
		})
		if n, after, _ := pendingAttempts(t, b); n != 1 || after < 30 || after > 32 {
			t.Fatalf("attempts %d, next try after %d s", n, after)
		}
		clk.add(31 * time.Second)
		eventually(t, "a second failed fetch", func() bool { n, _, _ := pendingAttempts(t, b); return n == 2 })
		if _, after, _ := pendingAttempts(t, b); after < 91 || after > 94 {
			t.Fatalf("next try after %d s", after)
		}
		gets := tn.relay.blobs.getCount()
		time.Sleep(200 * time.Millisecond)
		if tn.relay.blobs.getCount() != gets {
			t.Fatal("a fetch before its time")
		}
		clk.add(2 * time.Hour)
		m := readOne(t, b, sb.ID)
		if len(m.Files) != 1 || m.Files[0].Error != "the file could not be downloaded within 2 hours" {
			t.Fatalf("message %+v", m)
		}
		eventually(t, "the blob deleted", func() bool { return tn.relay.blobs.count() == 0 })
	})
	t.Run("not found", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		tn.relay.blobs.setHooks(nil, func([]byte) ([]byte, *sendAnswer) { return nil, &sendAnswer{code: api.CodeNotFound} })
		sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "f.txt", []byte("f")))
		m := readOne(t, b, sb.ID)
		if len(m.Files) != 1 || m.Files[0].Error != "the relay no longer holds the file" || tn.relay.blobs.getCount() != 1 {
			t.Fatalf("message %+v after %d fetches", m, tn.relay.blobs.getCount())
		}
	})
}

// TestFileEndSurvivesBusyCheckpoint: a landing whose checkpoint a reader
// blocks is still a landing, so the blob is deleted.
func TestFileEndSurvivesBusyCheckpoint(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	release := tn.relay.blobs.holdDownloads(nil)
	t.Cleanup(release)
	sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "f.txt", []byte("f")))
	eventually(t, "the message at b", func() bool {
		var n int
		dbQuery(t, b, "SELECT count(*) FROM inbox_files", &n)
		return n == 1
	})
	db, err := sql.Open("sqlite", b.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	reader, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Rollback() })
	var n int
	if err := reader.QueryRow("SELECT count(*) FROM inbox").Scan(&n); err != nil {
		t.Fatal(err)
	}
	release()
	eventually(t, "the blob deleted", func() bool { return tn.relay.blobs.count() == 0 })
	if b.unread(sb.ID) != 1 {
		t.Fatal("the landed message is not readable")
	}
}

func TestFileLandedOnceAfterCrash(t *testing.T) {
	for _, c := range []struct {
		name, existing, want string
	}{
		{"same bytes", "content", "f.txt"},
		{"other bytes", "someone else's", "f-2.txt"},
	} {
		t.Run(c.name, func(t *testing.T) {
			clk := &testClock{}
			tn, sb := func() (*testNet, LocalSession) {
				tn := newNetWith(t, withClock(clk), "alpha", "beta")
				tn.relay.setClock(clk.now)
				a, b := tn.nodes[0], tn.nodes[1]
				sa, sb := a.register("/w"), b.register("/w")
				tn.relay.blobs.setHooks(nil, func([]byte) ([]byte, *sendAnswer) { return nil, &sendAnswer{code: api.CodeUnavailable} })
				sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "f.txt", []byte("content")))
				return tn, sb
			}()
			b := tn.nodes[1]
			eventually(t, "a failed fetch", func() bool {
				var n int
				dbQuery(t, b, "SELECT count(*) FROM inbox_files WHERE attempts = 1", &n)
				return n == 1
			})
			// A crash after the link and before the landing was recorded.
			b.stop()
			dbExec(t, b, "UPDATE inbox_files SET local_name = 'f.txt'")
			for _, d := range []string{b.dirs.Inbox(), inboxDir(b, sb.ID)} {
				if err := paths.EnsureDir(d); err != nil {
					t.Fatal(err)
				}
			}
			writeFile(t, inboxDir(b, sb.ID), "f.txt", []byte(c.existing))
			tn.relay.blobs.setHooks(nil, nil)
			b.start()
			clk.add(time.Minute)
			m := readOne(t, b, sb.ID)
			if len(m.Files) != 1 || filepath.Base(m.Files[0].Path) != c.want {
				t.Fatalf("message %+v", m)
			}
			want := []string{"f.txt"}
			if c.want != "f.txt" {
				want = []string{c.want, "f.txt"}
			}
			if names := dirNames(t, inboxDir(b, sb.ID)); !slices.Equal(names, want) {
				t.Fatalf("inbox %v", names)
			}
		})
	}
}

func TestFileFetchWaits(t *testing.T) {
	var free atomic.Uint64
	free.Store(minFreeSpace - 1)
	// Only downloads, which check the data directory, see the low space.
	tweak := func(cfg *config) {
		cfg.freeSpace = func(dir string) (uint64, error) {
			if filepath.Base(dir) == "spool" {
				return minFreeSpace, nil
			}
			return free.Load(), nil
		}
	}
	tn, sb := fileNet(t, "f.txt", []byte("f"), tweak)
	b := tn.nodes[1]
	eventually(t, "the message at b", func() bool {
		var n int
		dbQuery(t, b, "SELECT count(*) FROM inbox_files", &n)
		return n == 1
	})
	time.Sleep(200 * time.Millisecond)
	if tn.relay.blobs.getCount() != 0 {
		t.Fatal("a fetch with too little free disk space")
	}
	setStop(t, b, true)
	free.Store(minFreeSpace)
	wakeUp(b.d.files.fetchWake)
	time.Sleep(200 * time.Millisecond)
	if tn.relay.blobs.getCount() != 0 {
		t.Fatal("a fetch in a stop")
	}
	setStop(t, b, false)
	if m := readOne(t, b, sb.ID); len(m.Files) != 1 || m.Files[0].Path == "" {
		t.Fatalf("message %+v", m)
	}
}

func TestFileKeyErased(t *testing.T) {
	outKey := func(t *testing.T, n *node) []byte {
		t.Helper()
		var k []byte
		dbQuery(t, n, "SELECT key FROM out_files", &k)
		return k
	}
	inKey := func(t *testing.T, n *node) []byte {
		t.Helper()
		var k []byte
		eventually(t, "the received file", func() bool {
			var n2 int
			dbQuery(t, n, "SELECT count(*) FROM inbox_files", &n2)
			return n2 == 1
		})
		dbQuery(t, n, "SELECT key FROM inbox_files", &k)
		return k
	}
	t.Run("sealed and landed", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		releaseUp := tn.relay.blobs.holdUploads()
		releaseDown := tn.relay.blobs.holdDownloads(nil)
		t.Cleanup(releaseDown)
		sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "f.txt", []byte("f")))
		sent := outKey(t, a)
		if len(sent) != 32 || !dbContains(t, a, sent) {
			t.Fatal("the spooled file's key is not stored")
		}
		releaseUp()
		received := inKey(t, b)
		if !bytes.Equal(received, sent) {
			t.Fatal("the received key differs")
		}
		keyErased(t, a, sent, "the sender to erase the key after sealing")
		releaseDown()
		fileEnded(t, b)
		keyErased(t, b, received, "the recipient to erase the key after landing")
	})
	t.Run("failed", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		sa, sb := a.register("/w"), b.register("/w")
		release := tn.relay.blobs.holdDownloads(func(b []byte) []byte { b[0] ^= 1; return b })
		t.Cleanup(release)
		sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "f.txt", []byte("f")))
		received := inKey(t, b)
		release()
		fileEnded(t, b)
		keyErased(t, b, received, "the recipient to erase the key of a failed file")
		if m := readOne(t, b, sb.ID); len(m.Files) != 1 || m.Files[0].Error == "" {
			t.Fatalf("message %+v", m)
		}
	})
}

func TestMessageWaitsForFiles(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sa2, sb := a.register("/w"), a.register("/w2"), b.register("/w")
	release := tn.relay.blobs.holdDownloads(nil)
	t.Cleanup(release)
	sendFiles(t, a, sa.ID, sb.ID, "with a file", writeFile(t, t.TempDir(), "f.txt", []byte("f")))
	send(t, a, sa.ID, sb.ID, "after the file")
	send(t, a, sa2.ID, sb.ID, "from another session")
	eventually(t, "all three at b", func() bool {
		var n int
		dbQuery(t, b, "SELECT count(*) FROM inbox", &n)
		return n == 3
	})
	if n := b.unread(sb.ID); n != 1 {
		t.Fatalf("unread %d", n)
	}
	if got := texts(readAll(t, b, sb.ID)); !slices.Equal(got, []string{"from another session"}) {
		t.Fatalf("texts %q", got)
	}

	done := make(chan ReadRes, 1)
	go func() {
		res, err := b.d.wait(bg, WaitReq{Session: sb.ID, Seconds: 30})
		if err != nil {
			t.Error(err)
		}
		done <- res
	}()
	select {
	case res := <-done:
		t.Fatalf("the wait returned %+v before the file landed", res)
	case <-time.After(300 * time.Millisecond):
	}
	release()
	select {
	case res := <-done:
		if got := texts(res.Messages); !slices.Equal(got, []string{"with a file", "after the file"}) || res.Messages[0].Files[0].Path == "" {
			t.Fatalf("messages %+v", res.Messages)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the wait did not wake when the file landed")
	}
}

func TestPartialFileNotLanded(t *testing.T) {
	clk := &testClock{}
	var crash atomic.Bool
	crash.Store(true)
	var mu sync.Mutex
	var tmpPath string
	var tmpBytes []byte
	tweak := func(cfg *config) {
		cfg.now = clk.now
		cfg.afterTemp = func(p string) error {
			if !crash.Load() {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			mu.Lock()
			tmpPath, tmpBytes = p, b
			mu.Unlock()
			return errors.New("crashed")
		}
	}
	tn, sb := fileNet(t, "f.txt", []byte("content"), tweak)
	tn.relay.setClock(clk.now)
	b := tn.nodes[1]
	eventually(t, "a landing to start", func() bool { mu.Lock(); defer mu.Unlock(); return tmpPath != "" })
	b.stop()
	// The crash left the temporary file and nothing else.
	mu.Lock()
	p, content := tmpPath, tmpBytes
	mu.Unlock()
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if names := dirNames(t, inboxDir(b, sb.ID)); !slices.Equal(names, []string{filepath.Base(p)}) {
		t.Fatalf("inbox %v", names)
	}
	crash.Store(false)
	b.start()
	eventually(t, "the temporary file removed", func() bool { _, err := os.Lstat(p); return errors.Is(err, os.ErrNotExist) })
	clk.add(time.Minute)
	if m := readOne(t, b, sb.ID); len(m.Files) != 1 || filepath.Base(m.Files[0].Path) != "f.txt" {
		t.Fatalf("message %+v", m)
	}
	if got, _ := os.ReadFile(filepath.Join(inboxDir(b, sb.ID), "f.txt")); string(got) != "content" {
		t.Fatalf("landed %q", got)
	}
}
