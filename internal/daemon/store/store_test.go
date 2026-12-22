package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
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
	for _, table := range []string{"meta", "chain_links", "own_links", "sessions", "counters", "outbox", "held", "inbox", "seen", "warnings",
		"signed", "accepted", "held_out", "ack_out", "peer_keys", "peers"} {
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

func TestPinWithOwnLink(t *testing.T) {
	s, _ := open(t)
	links := []chain.Link{testLink(0), testLink(1)}
	pin := chain.Pin{Genesis: links[0].Hash(), Seq: 1, Head: links[1].Hash()}
	if err := s.SetMeta("drop", "x"); err != nil {
		t.Fatal(err)
	}
	own := testLink(2)
	if err := s.PinWithOwnLink(links, chain.Pin{Genesis: links[0].Hash()}, 2, own, nil, nil); !errors.Is(err, ErrChainGap) {
		t.Fatalf("pin short of the last link: %v", err)
	}
	if err := s.PinWithOwnLink(links, pin, 2, own, map[string]string{"set": "y"}, []string{"drop"}); err != nil {
		t.Fatal(err)
	}
	if p, ok, err := s.Pin(); err != nil || !ok || p != pin {
		t.Fatalf("pin %+v %v %v", p, ok, err)
	}
	if got, err := s.Links(); err != nil || len(got) != 2 || got[1].Hash() != links[1].Hash() {
		t.Fatalf("links %d %v", len(got), err)
	}
	if seq, l, ok, err := s.PendingOwnLink(); err != nil || !ok || seq != 2 || l.Hash() != own.Hash() {
		t.Fatalf("pending own link %d %v %v", seq, ok, err)
	}
	if v, ok, _ := s.GetMeta("set"); !ok || v != "y" {
		t.Fatal("meta not set")
	}
	if _, ok, _ := s.GetMeta("drop"); ok {
		t.Fatal("meta not deleted")
	}
	if err := s.PinWithOwnLink(links, pin, 3, testLink(3), nil, nil); !errors.Is(err, ErrChainGap) {
		t.Fatalf("second chain stored: %v", err)
	}

	// A refused own link leaves no chain and no pin behind.
	s2, _ := open(t)
	if err := s2.RecordOwnLink(2, testLink(20)); err != nil {
		t.Fatal(err)
	}
	if err := s2.SetOwnLinkStatus(testLink(20).Hash(), OwnAccepted); err != nil {
		t.Fatal(err)
	}
	if err := s2.PinWithOwnLink(links, pin, 2, own, map[string]string{"set": "y"}, nil); !errors.Is(err, ErrOwnSeqUsed) {
		t.Fatalf("own link at a used seq: %v", err)
	}
	if _, ok, err := s2.Pin(); err != nil || ok {
		t.Fatalf("pin stored after a refusal: %v %v", ok, err)
	}
	if got, err := s2.Links(); err != nil || len(got) != 0 {
		t.Fatalf("%d links stored after a refusal: %v", len(got), err)
	}
	if _, ok, _ := s2.GetMeta("set"); ok {
		t.Fatal("meta set after a refusal")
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

func TestSessionsByHarnessID(t *testing.T) {
	s, _ := open(t)
	a := Session{ID: "sa", HarnessPID: 100, Harness: "codex", Workdir: "w", Name: "m/w", Status: "active", LastActive: t0,
		HarnessSessionID: "h1", HookSeenAt: t0, CodexHome: "/home/x/.codex", PermissionMode: "default"}
	if err := s.UpsertSession(a); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.LiveSessionByHarnessID("codex", "h1"); err != nil || !ok || got != a {
		t.Fatalf("live by harness ID: %+v %v %v", got, ok, err)
	}
	if _, ok, err := s.LiveSessionByHarnessID("claude-code", "h1"); err != nil || ok {
		t.Fatalf("found under another harness: %v %v", ok, err)
	}
	if _, ok, err := s.EndedSessionByHarnessID("codex", "h1"); err != nil || ok {
		t.Fatalf("a live session found as ended: %v %v", ok, err)
	}
	b := a
	b.ID, b.HookSeenAt = "sb", time.Time{}
	b.EndedAt = t0.Add(2 * time.Minute)
	a.EndedAt = t0.Add(time.Minute)
	for _, se := range []Session{a, b} {
		if err := s.UpsertSession(se); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, err := s.LiveSessionByHarnessID("codex", "h1"); err != nil || ok {
		t.Fatalf("an ended session found as live: %v %v", ok, err)
	}
	if got, ok, err := s.EndedSessionByHarnessID("codex", "h1"); err != nil || !ok || got != b {
		t.Fatalf("ended by harness ID: %+v %v %v, want the last ended", got, ok, err)
	}
}

func TestMigration4KeepsSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	if err := prepareFile(path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+dsnParams)
	if err != nil {
		t.Fatal(err)
	}
	qs := append([]string(nil), migrations[:3]...)
	qs = append(qs, "PRAGMA user_version = 3", fmt.Sprintf(`INSERT INTO sessions (id, harness_pid, harness, workdir, name, status, last_active)
		VALUES ('sa', 7, 'claude-code', 'w', 'm/w', 'active', %d)`, unix(t0)))
	for _, q := range qs {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	want := Session{ID: "sa", HarnessPID: 7, Harness: "claude-code", Workdir: "w", Name: "m/w", Status: "active", LastActive: t0}
	if got, ok, err := s.Session("sa"); err != nil || !ok || got != want {
		t.Fatalf("migrated session: %+v %v %v", got, ok, err)
	}
}

func TestMigrationSessionStarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	if err := prepareFile(path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+dsnParams)
	if err != nil {
		t.Fatal(err)
	}
	const old = 5
	qs := append(slices.Clone(migrations[:old]), fmt.Sprintf("PRAGMA user_version = %d", old),
		fmt.Sprintf(`INSERT INTO sessions (id, harness_pid, harness, workdir, name, status, last_active)
		VALUES ('sa', 7, 'claude-code', 'w', 'm/w', 'active', %d)`, unix(t0)))
	for _, q := range qs {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	got, ok, err := s.Session("sa")
	if err != nil || !ok || got.HarnessPID != 7 || got.HarnessStart != 0 || got.MCPPID != 0 || got.MCPStart != 0 || got.UserEnded {
		t.Fatalf("migrated session: %+v %v %v", got, ok, err)
	}
	got.HarnessStart, got.MCPPID, got.MCPStart, got.UserEnded = 11, 22, 33, true
	if err := s.UpsertSession(got); err != nil {
		t.Fatal(err)
	}
	if again, _, err := s.Session("sa"); err != nil || again != got {
		t.Fatalf("stored session: %+v %v, want %+v", again, err, got)
	}
}

func queue(t *testing.T, s *Store, to devicekey.ID, id string, at time.Time) uint64 {
	t.Helper()
	return queueLane(t, s, to, LaneText, id, at)
}

func queueLane(t *testing.T, s *Store, to devicekey.ID, lane, id string, at time.Time) uint64 {
	t.Helper()
	var n uint64
	err := s.Update(func(tx *Tx) error {
		var err error
		if n, err = tx.NextOutCounter(to, lane); err != nil {
			return err
		}
		e := envelope.Envelope{Header: []byte("h"), Sealed: []byte(id), Sig: []byte("s")}
		return tx.QueueOut(Outgoing{ID: id, ToDevice: to, ToSession: "sess", Lane: lane, Counter: n, Envelope: e, CreatedAt: at, NextTry: at})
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
		if _, err := tx.NextOutCounter(a, LaneText); err != nil {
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
		gap, err := s.CheckInCounter(a, LaneText, c.n)
		if err != nil || gap != c.gap {
			t.Fatalf("counter %d: gap %d %v, want %d", c.n, gap, err, c.gap)
		}
	}
	if gap, err := s.CheckInCounter(dev(2), LaneText, 3); err != nil || gap != 2 {
		t.Fatalf("first counter 3 from a new peer: gap %d %v", gap, err)
	}
	if gap, err := s.CheckInCounter(a, LaneControl, 1); err != nil || gap != 0 {
		t.Fatalf("first control counter: gap %d %v", gap, err)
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
	if err := s2.Purge(t0.Add(time.Second), nil); err != nil {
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

func TestEvidenceAlarmsKeptFirst(t *testing.T) {
	s, _ := open(t)
	for i, kind := range EvidenceKinds {
		if err := s.AddWarning(kind, "signer", "d", t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range MaxWarnings + 50 {
		if err := s.AddWarning("counter_gap", fmt.Sprint(i), "d", t0.Add(time.Hour+time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.Warnings(1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != MaxWarnings {
		t.Fatalf("%d warnings kept, want %d", len(all), MaxWarnings)
	}
	newestFirst := slices.Clone(EvidenceKinds)
	slices.Reverse(newestFirst)
	for i, kind := range newestFirst {
		if all[i].Kind != kind {
			t.Fatalf("warning %d is %s, want %s", i, all[i].Kind, kind)
		}
	}
	if n, err := s.WarningCount(); err != nil || n != MaxWarnings {
		t.Fatalf("count %d %v", n, err)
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

func TestUnreadHeaders(t *testing.T) {
	s, _ := open(t)
	withFile := incoming(msgID(1), dev(1), "héllo", t0)
	withFile.Refs = []filecrypt.Ref{{Name: "a.txt", Size: 3, BlobID: "b1"}, {Name: "b.txt", Size: 4, BlobID: "b2"}}
	behind := incoming(msgID(2), dev(1), "behind the file", t0)
	other := incoming(msgID(3), dev(2), "other sender", t0)
	other.FromSession = "from2"
	for _, m := range []Incoming{withFile, behind, other} {
		if ok, err := s.StoreIn(m); err != nil || !ok {
			t.Fatalf("store %s: %v %v", m.ID, ok, err)
		}
	}
	hs, err := s.UnreadHeaders("to")
	if err != nil || len(hs) != 1 || hs[0].ID != msgID(3) || hs[0].Bytes != int64(len("other sender")) || hs[0].Files != 0 ||
		hs[0].FromDevice != dev(2) || hs[0].FromSession != "from2" || !hs[0].SentAt.Equal(t0) {
		t.Fatalf("headers with a file pending: %+v %v", hs, err)
	}
	for idx := range 2 {
		if err, cerr := s.LandFile(hs[0].Row-2, idx, "f", "/p/f"); err != nil || cerr != nil {
			t.Fatal(err, cerr)
		}
	}
	hs, err = s.UnreadHeaders("to")
	if err != nil || len(hs) != 3 || hs[0].ID != msgID(1) || hs[0].Bytes != int64(len("héllo")) || hs[0].Files != 2 {
		t.Fatalf("headers after the files landed: %+v %v", hs, err)
	}
	rows, err := s.ReadableUnreadRows("to")
	if err != nil || len(rows) != 3 || rows[0] != hs[0].Row || rows[2] != hs[2].Row {
		t.Fatalf("rows %v %v", rows, err)
	}
}

func TestReadableScales(t *testing.T) {
	s, _ := open(t)
	const n = 20000
	_, err := s.db.Exec(fmt.Sprintf(`WITH RECURSIVE k(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM k WHERE x < %d)
		INSERT INTO inbox (row, id, to_session, from_session, from_device, sent_at, received_at, text)
		SELECT x, printf('%%032x', x), 'to', 'from', '%s', %d, %d, 'text' FROM k`, n, dev(1), unix(t0), unix(t0)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(fmt.Sprintf(`INSERT INTO inbox_files (row, idx, name, size, sha256, key, blob_id, state, next_try)
		VALUES (%d, 0, 'f', 1, X'00', X'00', 'b', 'pending', 0)`, n)); err != nil {
		t.Fatal(err)
	}
	// About 1 s each under -race; a per-row subquery takes minutes.
	const bound = 10 * time.Second
	for name, q := range map[string]func() (int, error){
		"Unread":             func() (int, error) { ms, err := s.Unread("to", 100); return len(ms), err },
		"UnreadCount":        func() (int, error) { return s.UnreadCount("to") },
		"UnreadHeaders":      func() (int, error) { hs, err := s.UnreadHeaders("to"); return len(hs), err },
		"ReadableUnreadRows": func() (int, error) { rs, err := s.ReadableUnreadRows("to"); return len(rs), err },
	} {
		start := time.Now()
		got, err := q()
		want := n - 1
		if name == "Unread" {
			want = 100
		}
		if took := time.Since(start); err != nil || got != want || took > bound {
			t.Errorf("%s: %d rows %v in %v", name, got, err, took)
		}
	}
}

// TestReadableMatchesRule checks the readable rule over mixed senders and
// file states: a sender session's messages are readable below its first
// message with a pending file.
func TestReadableMatchesRule(t *testing.T) {
	s, _ := open(t)
	type sender struct {
		dev     devicekey.ID
		session string
	}
	senders := []sender{{dev(1), "s1"}, {dev(1), "s2"}, {dev(2), "s1"}, {dev(3), "s3"}}
	firstPending := map[sender]int64{}
	var want, all []int64
	for i := range 60 {
		snd := senders[(i*7)%len(senders)]
		m := incoming(msgID(i), snd.dev, fmt.Sprintf("m%d", i), t0)
		m.FromSession = snd.session
		state := i % 5 // 0, 1: no file; 2: pending; 3: landed; 4: failed
		if state >= 2 {
			m.Refs = []filecrypt.Ref{{Name: "a", Size: 1, BlobID: "b"}, {Name: "c", Size: 1, BlobID: "d"}}
		}
		if i%11 == 0 {
			m.ToSession = "other"
		}
		if ok, err := s.StoreIn(m); err != nil || !ok {
			t.Fatal(ok, err)
		}
		row := int64(i + 1)
		switch state {
		case 3, 4:
			for idx := range 2 {
				end := s.LandFile
				if state == 4 {
					end = func(row int64, idx int, name, _ string) (error, error) { return s.FailFile(row, idx, name) }
				}
				if err, cerr := end(row, idx, "x", "/x"); err != nil || cerr != nil {
					t.Fatal(err, cerr)
				}
			}
		}
		if m.ToSession != "to" {
			continue
		}
		all = append(all, row)
		if _, ok := firstPending[snd]; !ok && state == 2 {
			firstPending[snd] = row
		}
	}
	for _, row := range all {
		snd := senders[((int(row)-1)*7)%len(senders)]
		if fp, ok := firstPending[snd]; !ok || row < fp {
			want = append(want, row)
		}
	}
	rows, err := s.ReadableUnreadRows("to")
	if err != nil || !slices.Equal(rows, want) || len(want) == len(all) || len(want) == 0 {
		t.Fatalf("readable rows %v %v, want %v", rows, err, want)
	}
	if n, err := s.UnreadCount("to"); err != nil || n != len(want) {
		t.Fatalf("count %d %v, want %d", n, err, len(want))
	}
	hs, err := s.UnreadHeaders("to")
	if err != nil || len(hs) != len(want) {
		t.Fatalf("headers %d %v", len(hs), err)
	}
	ms, err := s.Unread("to", 1000)
	if err != nil || len(ms) != len(want) {
		t.Fatalf("unread %d %v", len(ms), err)
	}
	for i := range want {
		if hs[i].Row != want[i] || ms[i].Row != want[i] {
			t.Fatalf("row %d: header %d, message %d, want %d", i, hs[i].Row, ms[i].Row, want[i])
		}
	}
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
	if err := s.TakeRead([]int64{msgs[0].Row, msgs[1].Row}, t0); err != nil {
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
	if err := s.Purge(t0.Add(UnreadRetention), nil); err != nil {
		t.Fatal(err)
	}
	if n, err := s.UnreadCount("to"); err != nil || n != 2 {
		t.Fatalf("purged too early: %d %v", n, err)
	}
	if err := s.Purge(t0.Add(UnreadRetention+time.Second), nil); err != nil {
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
	if err := s.Purge(t0.Add(envelope.Freshness+time.Second), nil); err != nil {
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

func sh(n byte) envelope.SigHash {
	var h envelope.SigHash
	h[0] = n
	return h
}

func TestSignedNewestFirst(t *testing.T) {
	s, _ := open(t)
	// The oldest send goes to the session that sorts last.
	record(t, s, SignedRow{ID: msgID(1), Form: FormText, FromSession: "fs", ToDevice: dev(1), ToSession: "zzz", SentAt: t0, SigHash: sh(1)})
	record(t, s, SignedRow{ID: msgID(2), Form: FormText, FromSession: "fs", ToDevice: dev(1), ToSession: "mmm", SentAt: t0.Add(time.Minute), SigHash: sh(2)})
	record(t, s, SignedRow{ID: msgID(3), Form: FormText, FromSession: "fs", Link: linkID(1), SentAt: t0.Add(2 * time.Minute), SigHash: sh(3)})
	record(t, s, SignedRow{ID: msgID(4), Form: FormText, FromSession: "fs", ToDevice: dev(1), ToSession: "aaa", SentAt: t0.Add(2 * time.Minute), SigHash: sh(4)})
	rows, err := s.Signed("fs", 3)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		got = append(got, r.ID)
	}
	if want := []string{msgID(3), msgID(4), msgID(2)}; !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

func record(t *testing.T, s *Store, r SignedRow) {
	t.Helper()
	if r.Lane == "" {
		r.Lane = LaneText
	}
	if r.ToSession == "" {
		r.ToSession = "ts"
	}
	if r.FromSession == "" {
		r.FromSession = "fs"
	}
	if err := s.Update(func(tx *Tx) error { return tx.RecordSigned(r) }); err != nil {
		t.Fatal(err)
	}
}

func signedStatus(t *testing.T, s *Store, id string) SignedRow {
	t.Helper()
	r, ok, err := s.SignedByID(id)
	if err != nil || !ok {
		t.Fatalf("signed %s: %v %v", id, ok, err)
	}
	return r
}

func TestMigration2KeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	if err := prepareFile(path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+dsnParams)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		migrations[0],
		"PRAGMA user_version = 1",
		fmt.Sprintf("INSERT INTO chain_links (seq, link) VALUES (0, CAST('%s' AS BLOB))", `{"payload":"cA==","sig":"cw=="}`),
		fmt.Sprintf(`INSERT INTO inbox (id, to_session, from_session, from_device, sent_at, received_at, text)
			VALUES ('%s', 'to', 'from', '%s', %d, %d, 'kept')`, msgID(1), dev(2), unix(t0), unix(t0)),
		fmt.Sprintf(`INSERT INTO outbox (id, to_device, to_session, counter, envelope, created_at, attempts, next_try)
			VALUES ('%s', '%s', 'sess', 2, CAST('{"header":"aA==","sealed":"cw==","sig":"cw=="}' AS BLOB), %d, 0, %d)`, msgID(3), dev(1), unix(t0), unix(t0)),
		fmt.Sprintf(`INSERT INTO outbox (id, to_device, to_session, counter, envelope, created_at, attempts, next_try)
			VALUES ('%s', '%s', 'sess', 1, CAST('{"header":"aA==","sealed":"cw==","sig":"cw=="}' AS BLOB), %d, 0, %d)`, msgID(2), dev(1), unix(t0), unix(t0)),
		fmt.Sprintf("INSERT INTO counters (peer, dir, last) VALUES ('%s', 'out', 2), ('%s', 'in', 5)", dev(1), dev(2)),
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if links, err := s.Links(); err != nil || len(links) != 1 {
		t.Fatalf("links: %d %v", len(links), err)
	}
	msgs, err := s.Unread("to", 10)
	if err != nil || len(msgs) != 1 || msgs[0].Text != "kept" {
		t.Fatalf("inbox: %+v %v", msgs, err)
	}
	due, err := s.DueOut(t0)
	if err != nil || len(due) != 1 || due[0].ID != msgID(2) || due[0].Lane != LaneText || due[0].Counter != 1 {
		t.Fatalf("outbox: %+v %v", due, err)
	}
	if n := queueLane(t, s, dev(1), LaneText, msgID(4), t0); n != 3 {
		t.Fatalf("text counter after migration %d, want 3", n)
	}
	if n := queueLane(t, s, dev(1), LaneControl, msgID(5), t0); n != 1 {
		t.Fatalf("control counter after migration %d, want 1", n)
	}
	if gap, err := s.CheckInCounter(dev(2), LaneText, 6); err != nil || gap != 0 {
		t.Fatalf("incoming text counter: gap %d %v", gap, err)
	}
	// A message stored before the signed-envelope record has no sig_hash to
	// acknowledge with.
	if err := s.TakeRead([]int64{msgs[0].Row}, t0); err != nil {
		t.Fatal(err)
	}
	if targets, err := s.AckTargets(); err != nil || len(targets) != 0 {
		t.Fatalf("ack for a message from before the upgrade: %v %v", targets, err)
	}
}

func TestSentSinceSetOnce(t *testing.T) {
	s, path := open(t)
	since, err := s.SentSince()
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	if again, err := s2.SentSince(); err != nil || !again.Equal(since) {
		t.Fatalf("sent_since after reopening: %v %v, want %v", again, err, since)
	}
}

func TestSentSinceFreshNoMargin(t *testing.T) {
	before := time.Now().Truncate(time.Second)
	s, _ := open(t)
	since, err := s.SentSince()
	if err != nil {
		t.Fatal(err)
	}
	if since.Before(before) || since.After(time.Now()) {
		t.Fatalf("sent_since %v, created at %v", since, before)
	}
}

func TestConfirmFromSeq(t *testing.T) {
	s, _ := open(t)
	if v, ok, err := s.GetMeta(MetaConfirmFromSeq); err != nil || !ok || v != "0" {
		t.Fatalf("new database: confirm_from_seq %q %v %v, want 0", v, ok, err)
	}
	path := filepath.Join(t.TempDir(), "state.db")
	if err := prepareFile(path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+dsnParams)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{migrations[0], "PRAGMA user_version = 1",
		"INSERT INTO chain_links (seq, link) VALUES (0, X'00'), (1, X'01'), (2, X'02'), (3, X'03')"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()
	up, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = up.Close() }()
	if v, ok, err := up.GetMeta(MetaConfirmFromSeq); err != nil || !ok || v != "3" {
		t.Fatalf("upgraded database: confirm_from_seq %q %v %v, want 3", v, ok, err)
	}
}

func TestSentSinceUpgradeMargin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	if err := prepareFile(path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+dsnParams)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{migrations[0], "PRAGMA user_version = 1"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()
	before := time.Now().Truncate(time.Second)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	since, err := s.SentSince()
	if err != nil {
		t.Fatal(err)
	}
	if since.Before(before.Add(5*time.Minute)) || since.After(time.Now().Add(5*time.Minute)) {
		t.Fatalf("sent_since %v, upgraded at %v", since, before)
	}
}

func TestStatusForwardOnly(t *testing.T) {
	s, _ := open(t)
	record(t, s, SignedRow{ID: msgID(1), Form: FormText, ToDevice: dev(1), SentAt: t0, SigHash: sh(1)})
	record(t, s, SignedRow{ID: msgID(2), Form: FormText, ToDevice: dev(1), SentAt: t0, SigHash: sh(2)})
	record(t, s, SignedRow{ID: msgID(3), Lane: LaneControl, Form: FormAnnouncement, ToDevice: dev(1), SentAt: t0, SigHash: sh(3)})
	if r := signedStatus(t, s, msgID(1)); r.Status != SignedQueued || r.SigHash != sh(1) || !r.SentAt.Equal(t0) || r.ToDevice != dev(1) {
		t.Fatalf("recorded: %+v", r)
	}
	step := func(id string, st SignedStatus, at time.Time, want SignedStatus) {
		t.Helper()
		if err := s.SetSignedStatus(id, st, at); err != nil {
			t.Fatal(err)
		}
		if got := signedStatus(t, s, id).Status; got != want {
			t.Fatalf("%s after %s: %s, want %s", id, st, got, want)
		}
	}
	step(msgID(1), SignedSent, t0, SignedSent)
	if err := s.ExpireSigned(t0.Add(7 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := signedStatus(t, s, msgID(1)).Status; got != SignedSent {
		t.Fatalf("expired at sent_at + 7 days: %s", got)
	}
	if err := s.ExpireSigned(t0.Add(7*24*time.Hour + time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := signedStatus(t, s, msgID(1)).Status; got != SignedExpired {
		t.Fatalf("not expired after sent_at + 7 days: %s", got)
	}
	if got := signedStatus(t, s, msgID(3)).Status; got != SignedQueued {
		t.Fatalf("an announcement expired: %s", got)
	}
	step(msgID(1), SignedSent, t0, SignedExpired)
	t1 := t0.Add(8 * 24 * time.Hour)
	step(msgID(1), SignedDelivered, t1, SignedDelivered)
	step(msgID(1), SignedExpired, t1, SignedDelivered)
	step(msgID(1), SignedRefused, t1, SignedDelivered)
	t2 := t1.Add(time.Hour)
	step(msgID(1), SignedRead, t2, SignedRead)
	step(msgID(1), SignedDelivered, t2.Add(time.Hour), SignedRead)
	if r := signedStatus(t, s, msgID(1)); !r.DeliveredAt.Equal(t1) || !r.ReadAt.Equal(t2) {
		t.Fatalf("times: delivered %v read %v", r.DeliveredAt, r.ReadAt)
	}

	step(msgID(2), SignedRefused, t0, SignedRefused)
	step(msgID(2), SignedSent, t0, SignedRefused)
	step(msgID(2), SignedExpired, t0, SignedRefused)
	step(msgID(2), SignedRead, t1, SignedRead)
	if r := signedStatus(t, s, msgID(2)); !r.DeliveredAt.Equal(t1) || !r.ReadAt.Equal(t1) {
		t.Fatalf("a read implies delivered: %+v", r)
	}
	if err := s.SetSignedStatus(msgID(1), SignedQueued, t0); err == nil {
		t.Fatal("a row was set back to queued")
	}
	if err := s.SetSignedStatus(msgID(1), "lost", t0); err == nil {
		t.Fatal("an unknown status was set")
	}
}

func TestMarkPostAttemptOnce(t *testing.T) {
	s, _ := open(t)
	record(t, s, SignedRow{ID: msgID(1), Form: FormText, ToDevice: dev(1), SentAt: t0, SigHash: sh(1)})
	for _, at := range []time.Time{t0.Add(time.Minute), t0.Add(time.Hour)} {
		if err := s.MarkPostAttempt(msgID(1), at); err != nil {
			t.Fatal(err)
		}
	}
	if r := signedStatus(t, s, msgID(1)); !r.FirstPostAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("first_post_at %v", r.FirstPostAt)
	}
}

func incomingSig(id string, from devicekey.ID, at time.Time, h envelope.SigHash) Incoming {
	m := incoming(id, from, "text", at)
	m.SigHash = h
	return m
}

func TestStoreInQueuesDeliveredAck(t *testing.T) {
	s, _ := open(t)
	m := incomingSig(msgID(1), dev(1), t0, sh(7))
	m.ReceivedAt = t0.Add(time.Minute)
	for range 2 {
		if _, err := s.StoreIn(m); err != nil {
			t.Fatal(err)
		}
	}
	if targets, err := s.AckTargets(); err != nil || len(targets) != 1 || targets[0] != dev(1) {
		t.Fatalf("targets: %v %v", targets, err)
	}
	acks := takeAcks(t, s, dev(1), 10)
	want := envelope.Ack{FromDevice: dev(1), ID: msgID(1), SentAt: t0, Kind: envelope.AckDelivered, SigHash: sh(7)}
	if len(acks) != 1 || acks[0] != want {
		t.Fatalf("acks: %+v", acks)
	}
	if acks := takeAcks(t, s, dev(1), 10); len(acks) != 0 {
		t.Fatalf("taken acks kept: %+v", acks)
	}
	entries, err := s.Entries(dev(1), time.Time{})
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries: %+v %v", entries, err)
	}
	if e := entries[0]; e.Dir != DirAccepted || e.Lane != LaneText || e.Form != FormText || e.ID != msgID(1) || e.SigHash != sh(7) || !e.SentAt.Equal(t0) {
		t.Fatalf("accepted entry: %+v", e)
	}
}

func takeAcks(t *testing.T, s *Store, to devicekey.ID, limit int) []envelope.Ack {
	t.Helper()
	var acks []envelope.Ack
	err := s.Update(func(tx *Tx) error {
		var err error
		acks, err = tx.TakeAcks(to, limit)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return acks
}

func TestTakeReadQueuesReadAck(t *testing.T) {
	s, _ := open(t)
	if _, err := s.StoreIn(incomingSig(msgID(1), dev(1), t0, sh(7))); err != nil {
		t.Fatal(err)
	}
	takeAcks(t, s, dev(1), 10)
	msgs, err := s.Unread("to", 10)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("unread: %v %v", msgs, err)
	}
	if err := s.TakeRead([]int64{msgs[0].Row}, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	acks := takeAcks(t, s, dev(1), 10)
	want := envelope.Ack{FromDevice: dev(1), ID: msgID(1), SentAt: t0, Kind: envelope.AckRead, SigHash: sh(7)}
	if len(acks) != 1 || acks[0] != want {
		t.Fatalf("acks: %+v", acks)
	}
}

func TestConsumeControlOnce(t *testing.T) {
	s, _ := open(t)
	h := envelope.Header{ID: msgID(1), FromSession: envelope.ControlSession, ToSession: envelope.ControlSession, FromDevice: dev(1), SentAt: t0}
	ack := envelope.Ack{FromDevice: dev(1), ID: msgID(1), SentAt: t0, Kind: envelope.AckDelivered, SigHash: sh(1)}
	consume := func(h envelope.Header, sig envelope.SigHash, ack *envelope.Ack) error {
		return s.Update(func(tx *Tx) error {
			return tx.ConsumeControl(dev(1), h, sig, h.SentAt.Add(envelope.Freshness), ack, t0.Add(time.Minute))
		})
	}
	if err := consume(h, sh(1), &ack); err != nil {
		t.Fatal(err)
	}
	if err := consume(h, sh(1), &ack); !errors.Is(err, ErrSeen) {
		t.Fatalf("replayed announcement: %v", err)
	}
	if acks := takeAcks(t, s, dev(1), 10); len(acks) != 1 || acks[0] != ack {
		t.Fatalf("announcement acks: %+v", acks)
	}
	h2 := h
	h2.ID, h2.SentAt = msgID(2), t0.Add(time.Second)
	if err := consume(h2, sh(2), nil); err != nil {
		t.Fatal(err)
	}
	if err := consume(h2, sh(2), nil); !errors.Is(err, ErrSeen) {
		t.Fatalf("replayed ack envelope: %v", err)
	}
	if targets, err := s.AckTargets(); err != nil || len(targets) != 0 {
		t.Fatalf("an ack envelope was acknowledged: %v %v", targets, err)
	}
	entries, err := s.Entries(dev(1), time.Time{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries: %+v %v", entries, err)
	}
	if entries[0].Form != FormAnnouncement || entries[0].Lane != LaneControl || entries[0].SigHash != sh(1) ||
		entries[1].Form != FormAck || entries[1].Lane != LaneControl || entries[1].SigHash != sh(2) {
		t.Fatalf("control entries: %+v", entries)
	}
	if ok, err := s.StoreIn(incomingSig(msgID(1), dev(1), t0, sh(1))); err != nil || ok {
		t.Fatalf("a consumed control ID was stored as text: %v %v", ok, err)
	}
}

func TestTakeAcksBounded(t *testing.T) {
	s, _ := open(t)
	for i := range 300 {
		m := incomingSig(msgID(i), dev(1), t0, sh(1))
		m.ReceivedAt = t0.Add(time.Duration(i) * time.Second)
		if _, err := s.StoreIn(m); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 3 {
		if _, err := s.StoreIn(incomingSig(msgID(i), dev(2), t0, sh(2))); err != nil {
			t.Fatal(err)
		}
	}
	first := takeAcks(t, s, dev(1), envelope.MaxAcks)
	if len(first) != envelope.MaxAcks || first[0].ID != msgID(0) || first[255].ID != msgID(255) {
		t.Fatalf("first batch: %d", len(first))
	}
	if rest := takeAcks(t, s, dev(1), envelope.MaxAcks); len(rest) != 44 || rest[0].ID != msgID(256) {
		t.Fatalf("rest: %d", len(rest))
	}
	if other := takeAcks(t, s, dev(2), envelope.MaxAcks); len(other) != 3 {
		t.Fatalf("another device's acks: %d", len(other))
	}
}

func TestAckOutAgedAndRevokedDropped(t *testing.T) {
	s, _ := open(t)
	day := 24 * time.Hour
	for i, m := range []Incoming{
		incomingSig(msgID(1), dev(1), t0, sh(1)),
		incomingSig(msgID(2), dev(1), t0.Add(2*day), sh(2)),
		incomingSig(msgID(3), dev(2), t0.Add(2*day), sh(3)),
	} {
		if _, err := s.StoreIn(m); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	if err := s.Purge(t0.Add(7*day), []devicekey.ID{dev(1), dev(2)}); err != nil {
		t.Fatal(err)
	}
	if targets, err := s.AckTargets(); err != nil || len(targets) != 2 {
		t.Fatalf("acks dropped at 7 days: %v %v", targets, err)
	}
	if err := s.Purge(t0.Add(7*day+time.Second), []devicekey.ID{dev(1)}); err != nil {
		t.Fatal(err)
	}
	acks := takeAcks(t, s, dev(1), 10)
	if len(acks) != 1 || acks[0].ID != msgID(2) {
		t.Fatalf("acks to the active device: %+v", acks)
	}
	if acks := takeAcks(t, s, dev(2), 10); len(acks) != 0 {
		t.Fatalf("acks to a revoked device kept: %+v", acks)
	}
}

func TestDueOutPerLane(t *testing.T) {
	s, _ := open(t)
	a := dev(1)
	queueLane(t, s, a, LaneControl, msgID(1), t0)
	queueLane(t, s, a, LaneControl, msgID(2), t0)
	if n := queueLane(t, s, a, LaneText, msgID(3), t0); n != 1 {
		t.Fatalf("text counter %d, want 1", n)
	}
	queueLane(t, s, a, LaneText, msgID(4), t0)
	ids := func(due []Outgoing) []string {
		var out []string
		for _, o := range due {
			out = append(out, o.ID+"/"+o.Lane)
		}
		return out
	}
	due, err := s.DueOut(t0)
	if err != nil || len(due) != 2 || due[0].ID != msgID(1) || due[1].ID != msgID(3) {
		t.Fatalf("due: %v %v", ids(due), err)
	}
	// A control head waiting for its retry holds back control only.
	if err := s.MarkRetry(msgID(1), t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if due, err = s.DueOut(t0); err != nil || len(due) != 1 || due[0].ID != msgID(3) || due[0].Lane != LaneText {
		t.Fatalf("due with a stuck control head: %v %v", ids(due), err)
	}
	if err := s.DeleteOut(msgID(3)); err != nil {
		t.Fatal(err)
	}
	if due, err = s.DueOut(t0); err != nil || len(due) != 1 || due[0].ID != msgID(4) {
		t.Fatalf("due after the text head was sent: %v %v", ids(due), err)
	}
	if p, err := s.ControlPending(a); err != nil || !p {
		t.Fatalf("control pending: %v %v", p, err)
	}
	if p, err := s.ControlPending(dev(2)); err != nil || p {
		t.Fatalf("control pending for another device: %v %v", p, err)
	}
}

func TestNotePeerMaxOnly(t *testing.T) {
	s, _ := open(t)
	sec := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Second) }
	for _, p := range []PeerPos{
		{Device: dev(1), Seq: 5, Head: chain.Hash{5}, SeenAt: sec(10)},
		{Device: dev(1), Seq: 3, Head: chain.Hash{3}, SeenAt: sec(20), AckAt: sec(5)},
		{Device: dev(1), Seq: 7, Head: chain.Hash{7}, SeenAt: sec(15)},
		{Device: dev(1), Seq: 7, Head: chain.Hash{8}, SeenAt: sec(1), AckAt: sec(2)},
		{Device: dev(2), Seq: 0, Head: chain.Hash{1}, SeenAt: sec(1)},
	} {
		if _, err := s.NotePeer(p); err != nil {
			t.Fatal(err)
		}
	}
	peers, err := s.Peers()
	if err != nil || len(peers) != 2 {
		t.Fatalf("peers: %+v %v", peers, err)
	}
	want := PeerPos{Device: dev(1), Seq: 7, Head: chain.Hash{7}, SeenAt: sec(20), AckAt: sec(5)}
	if p := peers[0]; p.PeerPos != want || !p.HasPos || p.HasPending || p.HasOwed {
		t.Fatalf("peer: %+v, want %+v", p, want)
	}
	if p := peers[1]; !p.HasPos || p.Seq != 0 || p.Head != (chain.Hash{1}) || !p.AckAt.IsZero() {
		t.Fatalf("peer at seq 0: %+v", p)
	}
}

func TestApplyAcksConflicts(t *testing.T) {
	s, _ := open(t)
	self, peer, other := dev(9), dev(1), dev(2)
	day := 24 * time.Hour
	now, sentSince := t0, t0.Add(-10*day)
	inWindow := func(at time.Time) bool {
		start := now.Add(-29 * day)
		if sentSince.After(start) {
			start = sentSince
		}
		return !at.Before(start)
	}
	at := t0.Add(-time.Hour)
	record(t, s, SignedRow{ID: msgID(1), Form: FormText, ToDevice: peer, SentAt: at, SigHash: sh(1)})
	record(t, s, SignedRow{ID: msgID(2), Form: FormText, ToDevice: peer, SentAt: at, SigHash: sh(2)})
	record(t, s, SignedRow{ID: msgID(3), Lane: LaneControl, Form: FormAck, ToDevice: peer, SentAt: at, SigHash: sh(3)})
	record(t, s, SignedRow{ID: msgID(4), Lane: LaneControl, Form: FormAnnouncement, ToDevice: peer, SentAt: at, SigHash: sh(4)})
	record(t, s, SignedRow{ID: msgID(5), Form: FormText, ToDevice: other, SentAt: at, SigHash: sh(5)})
	ack := func(from devicekey.ID, id int, sent time.Time, h envelope.SigHash) envelope.Ack {
		return envelope.Ack{FromDevice: from, ID: msgID(id), SentAt: sent, Kind: envelope.AckDelivered, SigHash: h}
	}
	unknown := ack(self, 10, at, sh(10))
	wrongRecipient := ack(self, 5, at, sh(5))
	wrongHash := ack(self, 2, at, sh(99))
	acks := []envelope.Ack{
		ack(self, 1, at, sh(1)),
		unknown,
		wrongRecipient,
		wrongHash,
		ack(self, 3, at, sh(3)),
		ack(self, 4, at, sh(4)),
		ack(other, 2, at, sh(99)),
		ack(self, 11, now.Add(-30*day), sh(11)),
		ack(self, 12, sentSince.Add(-time.Second), sh(12)),
	}
	var conflicts []envelope.Ack
	err := s.Update(func(tx *Tx) error {
		var err error
		conflicts, err = tx.ApplyAcks(self, peer, acks, inWindow, now)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(conflicts) != 3 || conflicts[0] != unknown || conflicts[1] != wrongRecipient || conflicts[2] != wrongHash {
		t.Fatalf("conflicts: %+v", conflicts)
	}
	for id, want := range map[int]SignedStatus{1: SignedDelivered, 2: SignedQueued, 3: SignedQueued, 4: SignedDelivered, 5: SignedQueued} {
		if got := signedStatus(t, s, msgID(id)).Status; got != want {
			t.Errorf("%d: %s, want %s", id, got, want)
		}
	}
	if r := signedStatus(t, s, msgID(1)); !r.DeliveredAt.Equal(now) {
		t.Fatalf("delivered_at %v", r.DeliveredAt)
	}
	read := ack(self, 1, at, sh(1))
	read.Kind = envelope.AckRead
	err = s.Update(func(tx *Tx) error {
		var err error
		conflicts, err = tx.ApplyAcks(self, peer, []envelope.Ack{read}, inWindow, now.Add(time.Minute))
		return err
	})
	if err != nil || len(conflicts) != 0 {
		t.Fatalf("read ack: %+v %v", conflicts, err)
	}
	if r := signedStatus(t, s, msgID(1)); r.Status != SignedRead || !r.DeliveredAt.Equal(now) || !r.ReadAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("after read: %+v", r)
	}
}

func TestOwedAcks(t *testing.T) {
	s, _ := open(t)
	peer := dev(1)
	day := 24 * time.Hour
	peerSent := t0.Add(2 * time.Hour)
	rows := []struct {
		id       int
		form     string
		lane     string
		posted   time.Time
		status   SignedStatus
		repeated bool
	}{
		{id: 1, form: FormText, posted: t0, repeated: true},                  // owed
		{id: 2, form: FormAnnouncement, lane: LaneControl, posted: t0},       // owed
		{id: 3, form: FormAck, lane: LaneControl, posted: t0},                // acks are never owed
		{id: 4, form: FormText, posted: t0, status: SignedRefused},           // refused
		{id: 5, form: FormText, posted: peerSent.Add(time.Hour)},             // posted after
		{id: 6, form: FormText, posted: peerSent.Add(-6*day - 12*time.Hour)}, // too long before
		{id: 7, form: FormText}, // never posted
		{id: 8, form: FormText, posted: t0, status: SignedDelivered},     // acknowledged
		{id: 9, form: FormText, posted: peerSent.Add(-30 * time.Minute)}, // less than an hour before
		{id: 10, form: FormText, posted: t0, status: SignedExpired},      // owed although expired
	}
	for _, r := range rows {
		sent := r.posted
		if sent.IsZero() {
			sent = t0
		}
		record(t, s, SignedRow{ID: msgID(r.id), Lane: r.lane, Form: r.form, ToDevice: peer, SentAt: sent, SigHash: sh(byte(r.id))})
		if !r.posted.IsZero() {
			if err := s.MarkPostAttempt(msgID(r.id), r.posted); err != nil {
				t.Fatal(err)
			}
		}
		if r.repeated {
			// The relay answered unavailable for 2 days.
			for at := r.posted.Add(time.Hour); at.Before(r.posted.Add(2 * day)); at = at.Add(time.Hour) {
				if err := s.MarkPostAttempt(msgID(r.id), at); err != nil {
					t.Fatal(err)
				}
			}
		}
		if r.status != "" {
			if err := s.SetSignedStatus(msgID(r.id), r.status, t0); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n, err := s.OwedAcks(peer); err != nil || n != 0 {
		t.Fatalf("owed before the peer sent anything: %d %v", n, err)
	}
	if _, err := s.StoreIn(incomingSig(msgID(50), peer, peerSent, sh(50))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StoreIn(incomingSig(msgID(51), dev(2), peerSent, sh(51))); err != nil {
		t.Fatal(err)
	}
	if n, err := s.OwedAcks(peer); err != nil || n != 3 {
		t.Fatalf("owed: %d %v, want 3", n, err)
	}
	if n, err := s.OwedAcks(dev(2)); err != nil || n != 0 {
		t.Fatalf("owed by a device nothing was sent to: %d %v", n, err)
	}
}

func TestActivityFromRecords(t *testing.T) {
	s, _ := open(t)
	day := 24 * time.Hour
	if err := s.SetMeta(MetaSentSince, fmt.Sprint(unix(t0))); err != nil {
		t.Fatal(err)
	}
	peer := dev(1)
	record(t, s, SignedRow{ID: msgID(1), Form: FormText, ToDevice: peer, SentAt: t0.Add(-day), SigHash: sh(1)})
	record(t, s, SignedRow{ID: msgID(2), Form: FormText, ToDevice: peer, SentAt: t0, SigHash: sh(2)})
	record(t, s, SignedRow{ID: msgID(3), Lane: LaneControl, Form: FormAnnouncement, ToDevice: peer, SentAt: t0.Add(day), SigHash: sh(3)})
	record(t, s, SignedRow{ID: msgID(4), Form: FormText, ToDevice: dev(2), SentAt: t0, SigHash: sh(4)})
	if _, err := s.StoreIn(incomingSig(msgID(5), peer, t0.Add(day+time.Hour), sh(5))); err != nil {
		t.Fatal(err)
	}
	h := envelope.Header{ID: msgID(6), FromDevice: peer, SentAt: t0.Add(day + 2*time.Hour)}
	if err := s.Update(func(tx *Tx) error { return tx.ConsumeControl(peer, h, sh(6), h.SentAt, nil, h.SentAt) }); err != nil {
		t.Fatal(err)
	}
	days, err := s.Activity(peer)
	if err != nil {
		t.Fatal(err)
	}
	midnight := t0.Truncate(day)
	want := []ActivityDay{
		{Day: midnight.Add(-day), SignedTo: 1, Incomplete: true},
		{Day: midnight, SignedTo: 1, Incomplete: true},
		{Day: midnight.Add(day), SignedTo: 1, AcceptedFrom: 2},
	}
	if len(days) != len(want) {
		t.Fatalf("days: %+v", days)
	}
	for i := range want {
		if days[i] != want[i] {
			t.Fatalf("day %d: %+v, want %+v", i, days[i], want[i])
		}
	}
	entries, err := s.Entries(peer, time.Time{})
	if err != nil || len(entries) != 5 {
		t.Fatalf("entries: %+v %v", entries, err)
	}
	if e := entries[0]; e.Dir != DirSigned || e.ID != msgID(1) || e.Form != FormText || e.SigHash != sh(1) {
		t.Fatalf("first entry: %+v", e)
	}
	if e := entries[4]; e.Dir != DirAccepted || e.ID != msgID(6) || e.Form != FormAck || e.Lane != LaneControl {
		t.Fatalf("last entry: %+v", e)
	}
	recent, err := s.Entries(peer, midnight.Add(day))
	if err != nil || len(recent) != 3 || !slices.Equal(recent, entries[2:]) {
		t.Fatalf("entries from the last day: %+v %v", recent, err)
	}
}

func TestHeldOutCheckpointed(t *testing.T) {
	s, path := open(t)
	day := 24 * time.Hour
	marker := "held-marker-5b1e"
	hold := func(h HeldOut) error { return s.Update(func(tx *Tx) error { return tx.HoldOut(h) }) }
	if err := hold(HeldOut{ID: msgID(1), FromSession: "fs", ToDevice: dev(1), ToSession: "ts", Text: marker, CreatedAt: t0, Reason: HeldKeyAge}); err != nil {
		t.Fatal(err)
	}
	if n, size, err := s.HeldCount(dev(1)); err != nil || n != 1 || size != int64(len(marker)) {
		t.Fatalf("held count: %d %d %v", n, size, err)
	}
	if !fileContains(t, path, []byte(marker)) {
		t.Fatal("marker not found while held; the test does not look where the text is")
	}
	list, err := s.Signed("fs", 10)
	if err != nil || len(list) != 1 || list[0].Status != SignedHeld || list[0].ID != msgID(1) || !list[0].SentAt.Equal(t0) {
		t.Fatalf("listed: %+v %v", list, err)
	}
	if err := s.Purge(t0.Add(7*day), nil); err != nil {
		t.Fatal(err)
	}
	if n, _, err := s.HeldCount(dev(1)); err != nil || n != 1 {
		t.Fatalf("expired at 7 days: %d %v", n, err)
	}
	if err := s.Purge(t0.Add(7*day+time.Second), nil); err != nil {
		t.Fatal(err)
	}
	if fileContains(t, path, []byte(marker)) {
		t.Fatal("expired held text is still in the database files")
	}
	if n, _, err := s.HeldCount(dev(1)); err != nil || n != 0 {
		t.Fatalf("expired row counted: %d %v", n, err)
	}
	if r, ok, err := s.SignedByID(msgID(1)); err != nil || !ok || r.Status != SignedExpired {
		t.Fatalf("expired held: %+v %v %v", r, ok, err)
	}
	if err := s.Purge(t0.Add(30*day+time.Second), nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.SignedByID(msgID(1)); err != nil || ok {
		t.Fatalf("held row kept past 30 days: %v %v", ok, err)
	}
}

func TestHeldOutTakeAndCap(t *testing.T) {
	s, _ := open(t)
	hold := func(id int, to devicekey.ID, text string) error {
		return s.Update(func(tx *Tx) error {
			return tx.HoldOut(HeldOut{ID: msgID(id), FromSession: "fs", ToDevice: to, ToSession: "ts", Text: text,
				CreatedAt: t0.Add(time.Duration(id) * time.Second), Reason: HeldKeyUnavailable})
		})
	}
	for i := range MaxHeldOut {
		if err := hold(i, dev(1), "t"); err != nil {
			t.Fatal(err)
		}
	}
	if err := hold(MaxHeldOut, dev(1), "t"); !errors.Is(err, ErrHeldOutFull) {
		t.Fatalf("row cap: %v", err)
	}
	big := strings.Repeat("x", envelope.MaxText)
	for i := range MaxHeldOutBytes / envelope.MaxText {
		if err := hold(1000+i, dev(2), big); err != nil {
			t.Fatal(err)
		}
	}
	if err := hold(2000, dev(2), "x"); !errors.Is(err, ErrHeldOutFull) {
		t.Fatalf("byte cap: %v", err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.DropHeldOut(msgID(0)) }); err != nil {
		t.Fatal(err)
	}
	var taken []HeldOut
	err := s.Update(func(tx *Tx) error {
		var err error
		taken, err = tx.TakeHeldOut(dev(1))
		return err
	})
	if err != nil || len(taken) != MaxHeldOut-1 || taken[0].ID != msgID(1) || taken[0].Reason != HeldKeyUnavailable || taken[0].Text != "t" {
		t.Fatalf("taken: %d %v", len(taken), err)
	}
	if n, _, err := s.HeldCount(dev(1)); err != nil || n != 0 {
		t.Fatalf("held after take: %d %v", n, err)
	}
	if n, _, err := s.HeldCount(dev(2)); err != nil || n != MaxHeldOutBytes/envelope.MaxText {
		t.Fatalf("another device's held text: %d %v", n, err)
	}
}

func TestPeerKeys(t *testing.T) {
	s, _ := open(t)
	k := devicekey.EncPublic(bytes.Repeat([]byte{7}, 32))
	if _, ok, err := s.PeerKey(k.Hash()); err != nil || ok {
		t.Fatalf("unknown key: %v %v", ok, err)
	}
	for range 2 {
		if err := s.PutPeerKey(k); err != nil {
			t.Fatal(err)
		}
	}
	if got, ok, err := s.PeerKey(k.Hash()); err != nil || !ok || !bytes.Equal(got, k) {
		t.Fatalf("key: %x %v %v", got, ok, err)
	}
}

func TestClearWarning(t *testing.T) {
	s, _ := open(t)
	for _, subject := range []string{"a", "b"} {
		if err := s.AddWarning("kind", subject, "d", t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ClearWarning("kind", "a"); err != nil {
		t.Fatal(err)
	}
	if all, err := s.Warnings(10); err != nil || len(all) != 1 || all[0].Subject != "b" {
		t.Fatalf("warnings: %+v %v", all, err)
	}
}

func TestAcceptOwnLinkRaisesAnnounceSeq(t *testing.T) {
	s, _ := open(t)
	for i := range 3 {
		if err := s.RecordOwnLink(uint64(i), testLink(i)); err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			if err := s.SetOwnLinkStatus(testLink(i).Hash(), OwnSuperseded); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.AcceptOwnLink(testLink(2).Hash()); err != nil {
		t.Fatal(err)
	}
	if err := s.AcceptOwnLink(testLink(1).Hash()); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := s.GetMeta(MetaAnnounceSeq); err != nil || !ok || v != "2" {
		t.Fatalf("announce_seq %q %v %v, want 2", v, ok, err)
	}
	own, err := s.OwnLinks()
	if err != nil || len(own) != 3 || own[1].Status != OwnAccepted || own[2].Status != OwnAccepted || own[2].Seq != 2 {
		t.Fatalf("own links %+v %v", own, err)
	}
	if err := s.AcceptOwnLink(testLink(5).Hash()); !errors.Is(err, ErrNoOwnLink) {
		t.Fatalf("unknown link: %v", err)
	}
}

func TestPeerLinkClock(t *testing.T) {
	s, _ := open(t)
	peer := func() Peer {
		t.Helper()
		ps, err := s.Peers()
		if err != nil || len(ps) != 1 {
			t.Fatalf("peers %+v %v", ps, err)
		}
		return ps[0]
	}
	if err := s.SetClocks(Clocks{Reachable: 100 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if err := s.NotePeerLink(dev(1), 4); err != nil {
		t.Fatal(err)
	}
	if p := peer(); !p.HasPending || p.PendingSeq != 4 || p.PendingSince != 100*time.Second || p.HasPos {
		t.Fatalf("pending %+v", p)
	}
	// A later link keeps the clock's start.
	if err := s.SetClocks(Clocks{Reachable: 200 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if err := s.NotePeerLink(dev(1), 6); err != nil {
		t.Fatal(err)
	}
	if p := peer(); p.PendingSeq != 6 || p.PendingSince != 100*time.Second {
		t.Fatalf("pending after a later link %+v", p)
	}
	if reached, err := s.NotePeer(PeerPos{Device: dev(1), Seq: 5, SeenAt: t0}); err != nil || reached {
		t.Fatalf("seq 5 reached %v %v", reached, err)
	}
	if reached, err := s.NotePeer(PeerPos{Device: dev(1), Seq: 6, SeenAt: t0}); err != nil || !reached {
		t.Fatalf("seq 6 reached %v %v", reached, err)
	}
	if p := peer(); p.HasPending {
		t.Fatalf("pending after reaching it %+v", p)
	}
	// A link the stored position already reaches starts nothing.
	if err := s.NotePeerLink(dev(1), 6); err != nil {
		t.Fatal(err)
	}
	if p := peer(); p.HasPending {
		t.Fatalf("pending for a reached link %+v", p)
	}
}

func TestOwedClock(t *testing.T) {
	s, _ := open(t)
	for _, since := range []time.Duration{time.Minute, time.Hour} {
		if err := s.StartOwed(dev(1), since); err != nil {
			t.Fatal(err)
		}
	}
	ps, err := s.Peers()
	if err != nil || len(ps) != 1 || !ps[0].HasOwed || ps[0].OwedSince != time.Minute {
		t.Fatalf("peers %+v %v", ps, err)
	}
	if err := s.StopOwed(dev(1)); err != nil {
		t.Fatal(err)
	}
	if ps, err := s.Peers(); err != nil || ps[0].HasOwed {
		t.Fatalf("peers %+v %v", ps, err)
	}
}

func TestClocksStored(t *testing.T) {
	s, path := open(t)
	if c, err := s.Clocks(); err != nil || c != (Clocks{}) {
		t.Fatalf("clocks before any tick %+v %v", c, err)
	}
	want := Clocks{Process: 90 * time.Second, Reachable: 30 * time.Second, RelayAnsweredAt: t0}
	if err := s.SetClocks(want); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	if c, err := s2.Clocks(); err != nil || c != want {
		t.Fatalf("clocks %+v %v, want %+v", c, err, want)
	}
}

func TestHeldOutLeavesWAL(t *testing.T) {
	s, path := open(t)
	taken, expired := "taken-marker-3f7a", "expired-marker-c40d"
	err := s.Update(func(tx *Tx) error {
		for i, h := range []HeldOut{
			{ID: msgID(1), FromSession: "fs", ToDevice: dev(1), ToSession: "ts", Text: taken, CreatedAt: t0, Reason: HeldKeyAge},
			{ID: msgID(2), FromSession: "fs", ToDevice: dev(2), ToSession: "ts", Text: expired, CreatedAt: t0.Add(-HeldOutExpiry), Reason: HeldKeyAge},
		} {
			if err := tx.HoldOut(h); err != nil {
				return fmt.Errorf("hold %d: %w", i, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	walHas := func(marker string) bool {
		b, err := os.ReadFile(path + "-wal")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return bytes.Contains(b, []byte(marker))
	}
	if !walHas(taken) || !walHas(expired) {
		t.Fatal("markers not in the WAL while held; the test does not look where the text is")
	}
	if err := s.Update(func(tx *Tx) error { return tx.ExpireHeldOut(t0.Add(time.Second)) }); err != nil {
		t.Fatal(err)
	}
	if walHas(expired) {
		t.Fatal("expired held text is still in the WAL")
	}
	err = s.Update(func(tx *Tx) error {
		held, err := tx.TakeHeldOut(dev(1))
		if err == nil && len(held) != 1 {
			err = fmt.Errorf("took %d", len(held))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if walHas(taken) {
		t.Fatal("sealed held text is still in the WAL")
	}
}

func TestTokenRefusedKeepsFirstRefusal(t *testing.T) {
	s, _ := open(t)
	if _, ok, err := s.TokenRefused(); err != nil || ok {
		t.Fatalf("refusal before any: %v %v", ok, err)
	}
	for _, at := range []time.Time{t0, t0.Add(time.Hour)} {
		if err := s.SetTokenRefused("fdt_a", at); err != nil {
			t.Fatal(err)
		}
	}
	if r, ok, err := s.TokenRefused(); err != nil || !ok || r.Mark != TokenMark("fdt_a") || !r.At.Equal(t0) {
		t.Fatalf("refusal %+v %v %v, want fdt_a at %v", r, ok, err, t0)
	}
	if err := s.SetTokenRefused("fdt_b", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if r, ok, err := s.TokenRefused(); err != nil || !ok || r.Mark != TokenMark("fdt_b") || !r.At.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("refusal %+v %v %v, want fdt_b", r, ok, err)
	}
}

func TestTokenRefusedOldValue(t *testing.T) {
	s, _ := open(t)
	mark := TokenMark("fdt_a")
	for _, c := range []struct {
		value string
		want  TokenRefusal
	}{
		{"1", TokenRefusal{}},
		{mark[:63], TokenRefusal{}},
		{mark, TokenRefusal{Mark: mark}},
		{mark + " x", TokenRefusal{Mark: mark}},
		{mark + " 1763000000", TokenRefusal{Mark: mark, At: time.Unix(1763000000, 0).UTC()}},
	} {
		if err := s.SetMeta(MetaTokenRefused, c.value); err != nil {
			t.Fatal(err)
		}
		if r, ok, err := s.TokenRefused(); err != nil || !ok || r != c.want {
			t.Fatalf("%q: refusal %+v %v %v, want %+v", c.value, r, ok, err, c.want)
		}
	}
}

func TestQueueBehindCapped(t *testing.T) {
	queue := func(s *Store, n int, to devicekey.ID, text string, files bool) error {
		f := FileSend{ID: msgID(n), FromSession: "s1", ToDevice: to, ToSession: "s2", Text: text, CreatedAt: t0}
		if files {
			f.Files = []OutFile{{Name: "f.txt", Spool: msgID(n) + "-0"}}
		}
		return s.Update(func(tx *Tx) error { return tx.QueueFileSend(f) })
	}
	s, _ := open(t)
	if err := queue(s, 0, dev(1), "", true); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= MaxQueuedBehind; i++ {
		if err := queue(s, i, dev(1), "x", false); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
	}
	if err := queue(s, MaxQueuedBehind+1, dev(1), "x", false); !errors.Is(err, ErrQueuedBehindFull) {
		t.Fatalf("one past the count: %v", err)
	}
	if err := queue(s, MaxQueuedBehind+2, dev(1), "", true); err != nil {
		t.Fatalf("a send with files: %v", err)
	}
	if err := queue(s, MaxQueuedBehind+3, dev(2), "x", false); err != nil {
		t.Fatalf("another recipient: %v", err)
	}

	s, _ = open(t)
	half := strings.Repeat("x", MaxQueuedBehindBytes/2)
	for i, text := range []string{half, half} {
		if err := queue(s, i, dev(1), text, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := queue(s, 2, dev(1), "x", false); !errors.Is(err, ErrQueuedBehindFull) {
		t.Fatalf("one byte past the size: %v", err)
	}
}
