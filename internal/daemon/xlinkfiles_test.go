package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/xlink"
)

// linkBlob is a blob uploaded on a link.
type linkBlob struct {
	link     string
	uploader devicekey.ID
	data     []byte
}

// linkBlobRoutes serves the link blob routes: only the other endpoint
// downloads, and it or the uploader deletes.
func (f *fakeRelay) linkBlobRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST "+api.LinkStepPath("{id}", api.LinkStepBlobs), f.auth(f.linkBlobPut))
	mux.HandleFunc("GET "+api.LinkBlobPath("{id}", "{blob}"), f.auth(f.linkBlobGet))
	mux.HandleFunc("DELETE "+api.LinkBlobPath("{id}", "{blob}"), f.auth(f.linkBlobDel))
}

// linkEndpoint returns link id when dev is one of its endpoints, and the
// other endpoint's device. The caller holds xl.mu.
func (f *fakeRelay) linkEndpoint(xl *fakeLinks, id string, dev devicekey.ID) (*fakeLink, devicekey.ID, bool) {
	l, ok := xl.links[id]
	if !ok || l.st.State != api.LinkActive {
		return nil, devicekey.ID{}, false
	}
	switch l.role(f, dev) {
	case xlink.RoleInviter:
		return l, l.redeemer, true
	case xlink.RoleRedeemer:
		return l, l.inviter, true
	}
	return nil, devicekey.ID{}, false
}

func (f *fakeRelay) linkBlobPut(w http.ResponseWriter, r *http.Request, dev devicekey.ID) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	xl := f.linkSet()
	xl.mu.Lock()
	gate, refuse := xl.upGate, xl.upRefuse
	xl.ups++
	n := xl.ups
	xl.mu.Unlock()
	if refuse != nil {
		if code := refuse(n); code != "" {
			writeRelayError(w, code, 0)
			return
		}
	}
	if gate != nil {
		select {
		case <-gate:
		case <-r.Context().Done():
			return
		}
	}
	xl.mu.Lock()
	_, _, ok := f.linkEndpoint(xl, r.PathValue("id"), dev)
	id := randomHex(16)
	if ok {
		xl.blobs[id] = linkBlob{link: r.PathValue("id"), uploader: dev, data: body}
	}
	xl.mu.Unlock()
	if !ok {
		writeRelayError(w, api.CodeNotFound, 0)
		return
	}
	w.Header().Set("Content-Type", api.ContentType)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(api.BlobCreated{ID: id, Expires: time.Now().UTC().Truncate(time.Second).Add(24 * time.Hour)})
}

func (f *fakeRelay) linkBlobGet(w http.ResponseWriter, r *http.Request, dev devicekey.ID) {
	xl := f.linkSet()
	xl.mu.Lock()
	_, other, ok := f.linkEndpoint(xl, r.PathValue("id"), dev)
	b, found := xl.blobs[r.PathValue("blob")]
	serve := ok && found && b.link == r.PathValue("id") && b.uploader == other
	if serve {
		xl.blobGets++
	}
	xl.mu.Unlock()
	if !serve {
		writeRelayError(w, api.CodeNotFound, 0)
		return
	}
	w.Header().Set("Content-Type", api.BlobContentType)
	_, _ = w.Write(b.data)
}

func (f *fakeRelay) linkBlobDel(w http.ResponseWriter, r *http.Request, dev devicekey.ID) {
	xl := f.linkSet()
	xl.mu.Lock()
	_, other, ok := f.linkEndpoint(xl, r.PathValue("id"), dev)
	b, found := xl.blobs[r.PathValue("blob")]
	del := ok && found && b.link == r.PathValue("id") && (b.uploader == other || b.uploader == dev)
	if del {
		delete(xl.blobs, r.PathValue("blob"))
		xl.blobDels++
	}
	xl.mu.Unlock()
	if !del {
		writeRelayError(w, api.CodeNotFound, 0)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// holdUploads makes link blob uploads wait until the returned function is
// called.
func (xl *fakeLinks) holdUploads() func() {
	gate := make(chan struct{})
	xl.mu.Lock()
	xl.upGate = gate
	xl.mu.Unlock()
	return func() {
		xl.mu.Lock()
		xl.upGate = nil
		xl.mu.Unlock()
		close(gate)
	}
}

func (xl *fakeLinks) blobCount() (stored, gets, dels int) {
	xl.mu.Lock()
	defer xl.mu.Unlock()
	return len(xl.blobs), xl.blobGets, xl.blobDels
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *linkPair) sendFiles(n *node, s LocalSession, link, text string, files ...string) (SendRes, error) {
	return n.d.send(context.Background(), SendReq{FromSession: s.ID, Link: link, Text: text, Files: files})
}

func TestLinkFileTransfer(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(true, true)
	f1 := writeTemp(t, "notes.txt", "hello file")
	if _, err := p.sendFiles(p.na, p.sa, id, "with a file", f1); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the file to land", func() bool { return p.nb.unread(p.sb.ID) == 1 })
	ms := readLink(t, p.nb, p.sb)
	if len(ms) != 1 || len(ms[0].Files) != 1 || ms[0].Files[0].Error != "" {
		t.Fatalf("read %+v", ms)
	}
	want := filepath.Join(p.nb.dirs.Inbox(), "link-"+id, "notes.txt")
	if ms[0].Files[0].Path != want {
		t.Fatalf("landed at %q, want %q", ms[0].Files[0].Path, want)
	}
	if b, err := os.ReadFile(want); err != nil || string(b) != "hello file" {
		t.Fatalf("landed bytes %q %v", b, err)
	}
	eventually(t, "the blob deleted", func() bool { n, _, dels := p.xl.blobCount(); return n == 0 && dels == 1 })
}

func TestLinkFileSendNeedsPeerScope(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(true, false)
	f1 := writeTemp(t, "a.txt", "x")
	_, err := p.sendFiles(p.na, p.sa, id, "", f1)
	if userText(err) != `link "to beta": the other side does not accept files over this link` {
		t.Fatalf("send: %v", err)
	}
	if entries, _ := os.ReadDir(p.na.dirs.Spool()); len(entries) != 0 {
		t.Fatal("files were spooled")
	}
}

func TestLinkFilesRefusedDeletesBlobs(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(true, false)
	// The sender still believes files are allowed.
	l := storedLink(t, p.na, id)
	l.PeerFiles = true
	if err := p.na.d.store.UpdateLink(l); err != nil {
		t.Fatal(err)
	}
	if _, err := p.sendFiles(p.na, p.sa, id, "two files", writeTemp(t, "a.txt", "a"), writeTemp(t, "b.txt", "b")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the message", func() bool { return p.nb.unread(p.sb.ID) == 1 })
	ms := readLink(t, p.nb, p.sb)
	if len(ms) != 1 || len(ms[0].Files) != 2 || ms[0].Files[0].Error != store.FilesRefused || ms[0].Files[1].Error != store.FilesRefused {
		t.Fatalf("read %+v", ms)
	}
	eventually(t, "the blobs deleted", func() bool { n, gets, _ := p.xl.blobCount(); return n == 0 && gets == 0 })
}

func TestLinkScopeNarrowedInFlight(t *testing.T) {
	var full atomic.Bool
	full.Store(true)
	p := newLinkPair(t, func(c *config) {
		c.freeSpace = func(path string) (uint64, error) {
			if full.Load() && !strings.HasSuffix(path, "spool") {
				return 0, nil
			}
			return 1 << 40, nil
		}
	})
	id := p.active(false, true)
	if _, err := p.sendFiles(p.na, p.sa, id, "", writeTemp(t, "a.txt", "a")); err != nil {
		t.Fatal(err)
	}
	// The receiver stores the file while files are on, then turns them
	// off before the download, which waits for disk space here.
	eventually(t, "the file stored", func() bool {
		ps, _ := p.nb.d.store.PendingFiles(time.Now().Add(time.Hour))
		return len(ps) == 1
	})
	if _, err := p.nb.d.scopeLink(context.Background(), id, LinkScope{Files: false}); err != nil {
		t.Fatal(err)
	}
	full.Store(false)
	wakeUp(p.nb.d.files.fetchWake)
	eventually(t, "the file failed", func() bool { return p.nb.unread(p.sb.ID) == 1 })
	ms := readLink(t, p.nb, p.sb)
	if len(ms) != 1 || ms[0].Files[0].Error != store.FilesRefused {
		t.Fatalf("read %+v", ms)
	}
	eventually(t, "the blob deleted", func() bool { n, gets, _ := p.xl.blobCount(); return n == 0 && gets == 0 })

	// Sent while the peer allowed files, arriving after it turned them off.
	l := storedLink(t, p.na, id)
	l.PeerFiles = true
	if err := p.na.d.store.UpdateLink(l); err != nil {
		t.Fatal(err)
	}
	if _, err := p.sendFiles(p.na, p.sa, id, "late", writeTemp(t, "b.txt", "b")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the late message", func() bool { return p.nb.unread(p.sb.ID) == 1 })
	if ms := readLink(t, p.nb, p.sb); ms[0].Files[0].Error != store.FilesRefused {
		t.Fatalf("late file %+v", ms)
	}
}

func TestLinkTextWaitsBehindFiles(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(true, true)
	release := p.xl.holdUploads()
	if _, err := p.sendFiles(p.na, p.sa, id, "files first", writeTemp(t, "a.txt", "a")); err != nil {
		t.Fatal(err)
	}
	res, err := p.send(p.na, p.sa, id, "text after")
	if err != nil || res.Status != SendQueued {
		t.Fatalf("text behind files: %+v %v", res, err)
	}
	if waiting, _ := p.na.d.store.LinkFileSendWaiting(p.sa.ID, id); !waiting {
		t.Fatal("the text does not wait")
	}
	// Nothing waits for another link, or for a device session.
	if waiting, _ := p.na.d.store.LinkFileSendWaiting(p.sa.ID, randomHex(16)); waiting {
		t.Fatal("another link waits")
	}
	if waiting, _ := p.na.d.store.FileSendWaiting(p.sa.ID, p.sa.ID); waiting {
		t.Fatal("a device session waits")
	}
	release()
	eventually(t, "both", func() bool { return p.nb.unread(p.sb.ID) == 2 })
	ms := readLink(t, p.nb, p.sb)
	if len(ms) != 2 || ms[0].Text != "files first" || ms[1].Text != "text after" || len(ms[1].Files) != 0 {
		t.Fatalf("order %+v", ms)
	}
}

func TestLinkQueuedBehindCapPerLink(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	a, b := randomHex(16), randomHex(16)
	now := time.Now().UTC().Truncate(time.Second)
	queue := func(f store.FileSend) error {
		return s.Update(func(tx *store.Tx) error { return tx.QueueFileSend(f) })
	}
	for i := range store.MaxQueuedBehind {
		if err := queue(store.FileSend{ID: randomHex(16), FromSession: "s", Link: a, Text: "t", CreatedAt: now.Add(time.Duration(i))}); err != nil {
			t.Fatal(err)
		}
	}
	if err := queue(store.FileSend{ID: randomHex(16), FromSession: "s", Link: a, Text: "over", CreatedAt: now}); err != store.ErrQueuedBehindFull {
		t.Fatalf("over the cap: %v", err)
	}
	if err := queue(store.FileSend{ID: randomHex(16), FromSession: "s", Link: b, Text: "other link", CreatedAt: now}); err != nil {
		t.Fatalf("another link: %v", err)
	}
	var dev devicekey.ID
	dev[0] = 1
	if err := queue(store.FileSend{ID: randomHex(16), FromSession: "s", ToDevice: dev, ToSession: "x", Text: "device", CreatedAt: now}); err != nil {
		t.Fatalf("a device: %v", err)
	}
}

func TestLinkFileSendFailsOnEnd(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(true, true)

	// The relay refuses the second file of an active link's send.
	p.xl.mu.Lock()
	p.xl.upRefuse = func(n int) string {
		if n == 2 {
			return api.CodeTooLarge
		}
		return ""
	}
	p.xl.mu.Unlock()
	refused, err := p.sendFiles(p.na, p.sa, id, "refused", writeTemp(t, "a.txt", "a"), writeTemp(t, "b.txt", "b"))
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the refused send failed", func() bool {
		return sentStatus(t, p.na, p.sa, refused.ID).Status == string(store.SignedFailed)
	})
	eventually(t, "its uploaded blob deleted", func() bool { n, _, dels := p.xl.blobCount(); return n == 0 && dels == 1 })
	if l := storedLink(t, p.na, id); l.State != store.LinkActive {
		t.Fatalf("a refused upload ended the link: %+v", l)
	}
	p.xl.mu.Lock()
	p.xl.upRefuse = nil
	p.xl.mu.Unlock()

	release := p.xl.holdUploads()
	res, err := p.sendFiles(p.na, p.sa, id, "doomed", writeTemp(t, "a.txt", "a"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.nb.d.revokeLink(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	waitLinkState(t, p.na, id, store.LinkEnded)
	release()
	eventually(t, "the send failed", func() bool { return sentStatus(t, p.na, p.sa, res.ID).Status == string(store.SignedFailed) })
	eventually(t, "the spool emptied", func() bool { entries, _ := os.ReadDir(p.na.dirs.Spool()); return len(entries) == 0 })
	if n, _ := p.na.d.store.FileKeys(); n != 0 {
		t.Fatal("file keys kept")
	}
	if n, _, _ := p.xl.blobCount(); n != 0 {
		t.Fatal("the relay kept an ended link's blobs")
	}
}

func TestLinkFileStalePeerKey(t *testing.T) {
	clock := &testClock{}
	p := newLinkPair(t, withClock(clock))
	id := p.active(true, true)
	clock.add(8*24*time.Hour + time.Minute)
	_, err := p.sendFiles(p.na, p.sa, id, "", writeTemp(t, "a.txt", "a"))
	if !strings.Contains(userText(err), "the other side's link key is more than 8 days old") {
		t.Fatalf("stale file send: %v", err)
	}
	if entries, _ := os.ReadDir(p.na.dirs.Spool()); len(entries) != 0 {
		t.Fatal("files were spooled")
	}
	if rows, _ := p.na.d.store.Signed(p.sa.ID, 10); len(rows) != 0 {
		t.Fatal("a refused send was recorded")
	}
}
