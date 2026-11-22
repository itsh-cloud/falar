package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
)

var t0 = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)

func open(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func dev(b byte) devicekey.ID {
	var id devicekey.ID
	id[0] = b
	return id
}

func msgID(n int) string { return fmt.Sprintf("%032x", n) }

func TestMigrateFromEmpty(t *testing.T) {
	s, path := open(t)
	var v int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v != len(migrations) {
		t.Fatalf("user_version %d, want %d", v, len(migrations))
	}
	for _, table := range []string{"meta", "chain_links", "own_links", "sessions", "counters", "outbox", "held", "inbox", "seen", "warnings"} {
		var n int
		if err := s.db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?", table).Scan(&n); err != nil || n != 1 {
			t.Fatalf("table %s: %d, %v", table, n, err)
		}
	}
	if err := s.SetMeta("k", "v"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok, err := s2.GetMeta("k"); err != nil || !ok || v != "v" {
		t.Fatalf("reopened meta: %q %v %v", v, ok, err)
	}
	if _, err := s2.db.Exec(fmt.Sprintf("PRAGMA user_version = %d", len(migrations)+1)); err != nil {
		t.Fatal(err)
	}
	_ = s2.Close()
	if _, err := Open(path); err == nil {
		t.Fatal("a database from a newer schema was opened")
	}
}

func TestStoreFileModeAndPragmas(t *testing.T) {
	s, path := open(t)
	if err := s.SetMeta("k", "v"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", filepath.Base(p), fi.Mode().Perm())
		}
	}
	for pragma, want := range map[string]string{
		"journal_mode":  "wal",
		"synchronous":   "2",
		"secure_delete": "1",
		"foreign_keys":  "1",
	} {
		var got string
		if err := s.db.QueryRow("PRAGMA " + pragma).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s = %s, want %s", pragma, got, want)
		}
	}

	open := filepath.Join(t.TempDir(), "open.db")
	if err := os.WriteFile(open, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(open)
	if err != nil {
		t.Fatal(err)
	}
	_ = s2.Close()
	if fi, err := os.Stat(open); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("existing file not made private: %v %v", fi.Mode(), err)
	}

	link := filepath.Join(t.TempDir(), "link.db")
	if err := os.Symlink(open, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link); err == nil {
		t.Fatal("a symlinked database was opened")
	}
}

func testLink(n int) chain.Link {
	return chain.Link{Payload: fmt.Appendf(nil, "payload %d", n), Sig: fmt.Appendf(nil, "sig %d", n)}
}

func TestChainLinksAndPin(t *testing.T) {
	s, _ := open(t)
	if _, ok, err := s.Pin(); err != nil || ok {
		t.Fatalf("pin on empty store: %v %v", ok, err)
	}
	links := []chain.Link{testLink(0), testLink(1)}
	links[0].CoSig = []byte("cosig")
	pin := chain.Pin{Genesis: links[0].Hash(), Seq: 1, Head: links[1].Hash()}
	if err := s.AppendLinks(0, links, pin); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendLinks(3, []chain.Link{testLink(3)}, pin); err == nil {
		t.Fatal("a gap in the stored chain was accepted")
	}
	if err := s.AppendLinks(1, []chain.Link{testLink(9)}, pin); err == nil {
		t.Fatal("a stored seq was overwritten")
	}
	got, err := s.Links()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Hash() != links[0].Hash() || got[1].Hash() != links[1].Hash() {
		t.Fatalf("links differ: %+v", got)
	}
	if p, ok, err := s.Pin(); err != nil || !ok || p != pin {
		t.Fatalf("pin %+v %v %v", p, ok, err)
	}
}

func TestOwnLinkPendingRoundTrip(t *testing.T) {
	s, path := open(t)
	if _, _, ok, err := s.PendingOwnLink(); err != nil || ok {
		t.Fatalf("pending on empty store: %v %v", ok, err)
	}
	l := testLink(5)
	l.CoSig = []byte{0, 1, 2}
	if err := s.RecordOwnLink(5, l); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordOwnLink(6, testLink(6)); !errors.Is(err, ErrOwnLinkPending) {
		t.Fatalf("second pending link: %v", err)
	}
	_ = s.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	seq, got, ok, err := s.PendingOwnLink()
	if err != nil || !ok || seq != 5 {
		t.Fatalf("pending: %d %v %v", seq, ok, err)
	}
	if !bytes.Equal(got.Payload, l.Payload) || !bytes.Equal(got.Sig, l.Sig) || !bytes.Equal(got.CoSig, l.CoSig) {
		t.Fatal("pending link bytes changed")
	}
	if own, err := s.IsOwnLink(l.Hash()); err != nil || !own {
		t.Fatalf("IsOwnLink: %v %v", own, err)
	}
	if own, err := s.IsOwnLink(testLink(7).Hash()); err != nil || own {
		t.Fatalf("IsOwnLink of a foreign link: %v %v", own, err)
	}
	if err := s.SetOwnLinkStatus(l.Hash(), OwnSuperseded); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := s.PendingOwnLink(); err != nil || ok {
		t.Fatalf("pending after superseded: %v %v", ok, err)
	}
	if err := s.RecordOwnLink(5, testLink(55)); !errors.Is(err, ErrOwnSeqUsed) {
		t.Fatalf("second own link at one seq: %v", err)
	}
	if own, err := s.IsOwnLink(l.Hash()); err != nil || !own {
		t.Fatalf("superseded link is still own: %v %v", own, err)
	}
	if err := s.SetOwnLinkStatus(testLink(8).Hash(), OwnAccepted); err == nil {
		t.Fatal("status of an unknown link was set")
	}
	if err := s.SetOwnLinkStatus(l.Hash(), "landed"); err == nil {
		t.Fatal("unknown status was set")
	}
}

func TestSessionsByPID(t *testing.T) {
	s, _ := open(t)
	a := Session{ID: "sa", HarnessPID: 100, Harness: "codex", Workdir: "w", Name: "m/w", Status: "active", LastActive: t0}
	if err := s.UpsertSession(a); err != nil {
		t.Fatal(err)
	}
	a.Status = "idle"
	if err := s.UpsertSession(a); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.SessionByPID(100); err != nil || !ok || got != a {
		t.Fatalf("by pid: %+v %v %v", got, ok, err)
	}
	if err := s.EndSession("sa", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.SessionByPID(100); err != nil || ok {
		t.Fatalf("ended session found by pid: %v %v", ok, err)
	}
	got, ok, err := s.Session("sa")
	if err != nil || !ok || !got.EndedAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("ended session: %+v %v %v", got, ok, err)
	}
	if err := s.UpsertSession(Session{ID: "sb", HarnessPID: 100, Harness: "other", Name: "m", Status: "active", LastActive: t0}); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListSessions()
	if err != nil || len(list) != 1 || list[0].ID != "sb" {
		t.Fatalf("live sessions: %+v %v", list, err)
	}
}

func queue(t *testing.T, s *Store, to devicekey.ID, id string, at time.Time) uint64 {
	t.Helper()
	var n uint64
	err := s.Update(func(tx *Tx) error {
		var err error
		if n, err = tx.NextOutCounter(to); err != nil {
			return err
		}
		e := envelope.Envelope{Header: []byte("h"), Sealed: []byte(id), Sig: []byte("s")}
		return tx.QueueOut(Outgoing{ID: id, ToDevice: to, ToSession: "sess", Counter: n, Envelope: e, CreatedAt: at, NextTry: at})
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCounterIncrementsWithOutbox(t *testing.T) {
	s, _ := open(t)
	a, b := dev(1), dev(2)
	if n := queue(t, s, a, msgID(1), t0); n != 1 {
		t.Fatalf("first counter %d", n)
	}
	if n := queue(t, s, a, msgID(2), t0); n != 2 {
		t.Fatalf("second counter %d", n)
	}
	if n := queue(t, s, b, msgID(3), t0); n != 1 {
		t.Fatalf("other peer counter %d", n)
	}

	// A failed transaction consumes no counter and leaves no row.
	boom := errors.New("seal failed")
	err := s.Update(func(tx *Tx) error {
		if _, err := tx.NextOutCounter(a); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Update: %v", err)
	}
	if n := queue(t, s, a, msgID(4), t0); n != 3 {
		t.Fatalf("counter after rollback %d, want 3", n)
	}

	if q, err := s.HasQueued(a); err != nil || !q {
		t.Fatalf("HasQueued: %v %v", q, err)
	}
	due, err := s.DueOut(t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 2 || due[0].ID != msgID(1) || due[1].ID != msgID(3) || due[0].Counter != 1 {
		t.Fatalf("due: %+v", due)
	}
	if string(due[0].Envelope.Sealed) != msgID(1) || due[0].ToSession != "sess" {
		t.Fatalf("row content: %+v", due[0])
	}

	// A head that is not due holds back the later rows to the same device.
	if err := s.MarkRetry(msgID(1), t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	due, err = s.DueOut(t0)
	if err != nil || len(due) != 1 || due[0].ID != msgID(3) {
		t.Fatalf("due after retry: %+v %v", due, err)
	}
	due, err = s.DueOut(t0.Add(time.Minute))
	if err != nil || len(due) != 2 || due[0].ID != msgID(1) || due[0].Attempts != 1 {
		t.Fatalf("due later: %+v %v", due, err)
	}
	if err := s.DeleteOut(msgID(1)); err != nil {
		t.Fatal(err)
	}
	due, err = s.DueOut(t0.Add(time.Minute))
	if err != nil || len(due) != 2 || due[0].ID != msgID(2) {
		t.Fatalf("due after delete: %+v %v", due, err)
	}
	for _, id := range []string{msgID(2), msgID(3), msgID(4)} {
		if err := s.DeleteOut(id); err != nil {
			t.Fatal(err)
		}
	}
	if q, err := s.HasQueued(a); err != nil || q {
		t.Fatalf("HasQueued after delete: %v %v", q, err)
	}
}

func TestReleaseCounterOnlyIfLatest(t *testing.T) {
	s, _ := open(t)
	a := dev(1)
	queue(t, s, a, msgID(1), t0)
	queue(t, s, a, msgID(2), t0)
	if err := s.ReleaseOutCounter(a, 1); err != nil {
		t.Fatal(err)
	}
	if n := queue(t, s, a, msgID(3), t0); n != 3 {
		t.Fatalf("an older counter was released: next %d", n)
	}
	if err := s.DeleteOut(msgID(3)); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseOutCounter(a, 3); err != nil {
		t.Fatal(err)
	}
	if n := queue(t, s, a, msgID(4), t0); n != 3 {
		t.Fatalf("latest counter not released: next %d", n)
	}
}

func TestCheckInCounter(t *testing.T) {
	s, _ := open(t)
	a := dev(1)
	for _, c := range []struct{ n, gap uint64 }{{1, 0}, {2, 0}, {5, 2}, {5, 0}, {3, 0}, {6, 0}} {
		gap, err := s.CheckInCounter(a, c.n)
		if err != nil || gap != c.gap {
			t.Fatalf("counter %d: gap %d %v, want %d", c.n, gap, err, c.gap)
		}
	}
	if gap, err := s.CheckInCounter(dev(2), 3); err != nil || gap != 2 {
		t.Fatalf("first counter 3 from a new peer: gap %d %v", gap, err)
	}
}

func heldEnv(size int) envelope.Envelope {
	return envelope.Envelope{Header: []byte("h"), Sealed: make([]byte, size-2), Sig: []byte("s")}
}

func TestHeldCapped(t *testing.T) {
	s, _ := open(t)
	for i := range MaxHeld {
		if err := s.Hold(HeldEnvelope{ID: msgID(i), Sender: dev(1), Envelope: heldEnv(100), Until: t0}); err != nil {
			t.Fatalf("hold %d: %v", i, err)
		}
	}
	if err := s.Hold(HeldEnvelope{ID: msgID(MaxHeld), Sender: dev(1), Envelope: heldEnv(100), Until: t0}); !errors.Is(err, ErrHeldFull) {
		t.Fatalf("row cap: %v", err)
	}
	held, err := s.Held()
	if err != nil || len(held) != MaxHeld {
		t.Fatalf("held: %d %v", len(held), err)
	}
	if held[0].Sender != dev(1) || held[0].Envelope.Sealed == nil || !held[0].Until.Equal(t0) {
		t.Fatalf("held row: %+v", held[0])
	}

	s2, _ := open(t)
	big := envelope.MaxEnvelope
	n := MaxHeldBytes / big
	for i := range n {
		if err := s2.Hold(HeldEnvelope{ID: msgID(i), Sender: dev(2), Envelope: heldEnv(big), Until: t0}); err != nil {
			t.Fatalf("hold %d: %v", i, err)
		}
	}
	if err := s2.Hold(HeldEnvelope{ID: msgID(n), Sender: dev(2), Envelope: heldEnv(big), Until: t0}); !errors.Is(err, ErrHeldFull) {
		t.Fatalf("byte cap: %v", err)
	}
	if err := s2.DropHeld(dev(2), msgID(0)); err != nil {
		t.Fatal(err)
	}
	if err := s2.Hold(HeldEnvelope{ID: msgID(n), Sender: dev(2), Envelope: heldEnv(big), Until: t0}); err != nil {
		t.Fatalf("hold after drop: %v", err)
	}
	if err := s2.Purge(t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if held, err := s2.Held(); err != nil || len(held) != 0 {
		t.Fatalf("expired held kept: %d %v", len(held), err)
	}
}

func TestWarningsBounded(t *testing.T) {
	s, _ := open(t)
	for i := range MaxWarnings + 50 {
		if err := s.AddWarning("kind", fmt.Sprint(i), "d", t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddWarning("kind", "149", "latest", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	all, err := s.Warnings(1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != MaxWarnings {
		t.Fatalf("%d warnings kept, want %d", len(all), MaxWarnings)
	}
	w := all[0]
	if w.Subject != "149" || w.Count != 2 || w.Detail != "latest" || !w.LastAt.Equal(t0.Add(time.Hour)) || !w.FirstAt.Equal(t0.Add(149*time.Second)) {
		t.Fatalf("combined warning: %+v", w)
	}
	if last := all[len(all)-1]; last.Subject != "50" {
		t.Fatalf("oldest kept %q, want 50", last.Subject)
	}
	if few, err := s.Warnings(20); err != nil || len(few) != 20 {
		t.Fatalf("limit: %d %v", len(few), err)
	}
}

func TestRelayWarningsEvictOnlyEachOther(t *testing.T) {
	s, _ := open(t)
	if err := s.AddWarning("alarm", "a", "d", t0); err != nil {
		t.Fatal(err)
	}
	for i := range 500 {
		created, err := s.RecordWarning(true, "relay", fmt.Sprint(i), "d", t0.Add(time.Duration(i+1)*time.Second))
		if err != nil || !created {
			t.Fatalf("%d: created %v, %v", i, created, err)
		}
	}
	if created, err := s.RecordWarning(true, "relay", "499", "d", t0.Add(time.Hour)); err != nil || created {
		t.Fatalf("repeat: created %v, %v", created, err)
	}
	all, err := s.Warnings(1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1+MaxRelayWarnings || all[0].Kind != "alarm" {
		t.Fatalf("%d warnings, first %+v", len(all), all[0])
	}
}

func TestHeldFromReadsOneSender(t *testing.T) {
	s, _ := open(t)
	for i, d := range []devicekey.ID{dev(1), dev(2), dev(1)} {
		if err := s.Hold(HeldEnvelope{ID: msgID(i), Sender: d, Envelope: heldEnv(100), Until: t0}); err != nil {
			t.Fatal(err)
		}
	}
	senders, err := s.HeldSenders()
	if err != nil || len(senders) != 2 {
		t.Fatalf("senders %v %v", senders, err)
	}
	from1, err := s.HeldFrom(dev(1))
	if err != nil || len(from1) != 2 || from1[0].ID != msgID(0) || from1[1].ID != msgID(2) {
		t.Fatalf("held from 1: %+v %v", from1, err)
	}
}

func incoming(id string, from devicekey.ID, text string, at time.Time) Incoming {
	return Incoming{ID: id, ToSession: "to", FromSession: "from", FromDevice: from, SentAt: at, ReceivedAt: at, Text: text}
}

func TestStoreInDedupes(t *testing.T) {
	s, _ := open(t)
	if ok, err := s.StoreIn(incoming(msgID(1), dev(1), "a", t0)); err != nil || !ok {
		t.Fatalf("first: %v %v", ok, err)
	}
	if ok, err := s.StoreIn(incoming(msgID(1), dev(1), "b", t0)); err != nil || ok {
		t.Fatalf("duplicate stored: %v %v", ok, err)
	}
	if ok, err := s.StoreIn(incoming(msgID(1), dev(2), "c", t0)); err != nil || !ok {
		t.Fatalf("same ID from another device: %v %v", ok, err)
	}
	if n, err := s.UnreadCount("to"); err != nil || n != 2 {
		t.Fatalf("unread %d %v", n, err)
	}
	msgs, err := s.Unread("to", 10)
	if err != nil || len(msgs) != 2 || msgs[0].Text != "a" || msgs[1].Text != "c" {
		t.Fatalf("unread: %+v %v", msgs, err)
	}
	if m := msgs[0]; m.FromSession != "from" || m.FromDevice != dev(1) || !m.SentAt.Equal(t0) || m.ID != msgID(1) {
		t.Fatalf("fields: %+v", m)
	}
	if msgs, err := s.Unread("to", 1); err != nil || len(msgs) != 1 {
		t.Fatalf("limit: %d %v", len(msgs), err)
	}
	if n, err := s.UnreadCount("other"); err != nil || n != 0 {
		t.Fatalf("other session: %d %v", n, err)
	}
}

func fileContains(t *testing.T, path string, marker []byte) bool {
	t.Helper()
	found := false
	for _, p := range []string{path, path + "-wal", path + "-journal"} {
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		found = found || bytes.Contains(b, marker)
	}
	return found
}

func TestReadMessagesPurged(t *testing.T) {
	s, path := open(t)
	short := "short-marker-71c2"
	long := strings.Repeat("long-marker-9e4d ", envelope.MaxText/17)
	if _, err := s.StoreIn(incoming(msgID(1), dev(1), short, t0)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StoreIn(incoming(msgID(2), dev(1), long, t0)); err != nil {
		t.Fatal(err)
	}
	if !fileContains(t, path, []byte(short)) || !fileContains(t, path, []byte("long-marker-9e4d")) {
		t.Fatal("markers not found before the read; the test does not look where the text is")
	}
	msgs, err := s.Unread("to", 10)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("unread: %d %v", len(msgs), err)
	}
	if err := s.TakeRead([]int64{msgs[0].Row, msgs[1].Row}); err != nil {
		t.Fatal(err)
	}
	if fileContains(t, path, []byte(short)) || fileContains(t, path, []byte("long-marker-9e4d")) {
		t.Fatal("read message text is still in the database files")
	}
	if n, err := s.UnreadCount("to"); err != nil || n != 0 {
		t.Fatalf("unread after take: %d %v", n, err)
	}
	if ok, err := s.StoreIn(incoming(msgID(1), dev(1), short, t0)); err != nil || ok {
		t.Fatalf("read ID no longer dedupes: %v %v", ok, err)
	}
}

func TestUnreadExpire7Days(t *testing.T) {
	s, _ := open(t)
	if _, err := s.StoreIn(incoming(msgID(1), dev(1), "old", t0)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StoreIn(incoming(msgID(2), dev(1), "new", t0.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if err := s.Purge(t0.Add(UnreadRetention)); err != nil {
		t.Fatal(err)
	}
	if n, err := s.UnreadCount("to"); err != nil || n != 2 {
		t.Fatalf("purged too early: %d %v", n, err)
	}
	if err := s.Purge(t0.Add(UnreadRetention + time.Second)); err != nil {
		t.Fatal(err)
	}
	msgs, err := s.Unread("to", 10)
	if err != nil || len(msgs) != 1 || msgs[0].Text != "new" {
		t.Fatalf("after purge: %+v %v", msgs, err)
	}
	// The ID stays seen until the freshness window has closed.
	if ok, err := s.StoreIn(incoming(msgID(1), dev(1), "old", t0)); err != nil || ok {
		t.Fatalf("purged unread ID no longer dedupes: %v %v", ok, err)
	}
	if err := s.Purge(t0.Add(envelope.Freshness + time.Second)); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM seen WHERE id = ?", msgID(1)).Scan(&n); err != nil || n != 0 {
		t.Fatalf("expired seen row kept: %d %v", n, err)
	}
	if err := s.db.QueryRow("SELECT count(*) FROM seen WHERE id = ?", msgID(2)).Scan(&n); err != nil || n != 1 {
		t.Fatalf("unexpired seen row dropped: %d %v", n, err)
	}
}

func TestRefusedOwnLinkBlocks(t *testing.T) {
	s, _ := open(t)
	l := testLink(5)
	if err := s.RecordOwnLink(5, l); err != nil {
		t.Fatal(err)
	}
	if err := s.SetOwnLinkStatus(l.Hash(), OwnRefused); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := s.PendingOwnLink(); err != nil || ok {
		t.Fatalf("refused link reported pending: %v %v", ok, err)
	}
	seq, got, ok, err := s.RefusedOwnLink()
	if err != nil || !ok || seq != 5 || got.Hash() != l.Hash() {
		t.Fatalf("refused: %d %v %v", seq, ok, err)
	}
	if own, err := s.IsOwnLink(l.Hash()); err != nil || !own {
		t.Fatalf("refused link no longer own: %v %v", own, err)
	}
	if err := s.RecordOwnLink(6, testLink(6)); !errors.Is(err, ErrOwnLinkRefused) {
		t.Fatalf("a new link while one is refused: %v", err)
	}
	if err := s.SetOwnLinkStatus(l.Hash(), OwnSuperseded); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordOwnLink(5, testLink(55)); !errors.Is(err, ErrOwnSeqUsed) {
		t.Fatalf("a second link at the refused seq: %v", err)
	}
	if err := s.RecordOwnLink(6, testLink(6)); err != nil {
		t.Fatalf("a later link once the refused one is superseded: %v", err)
	}
}
