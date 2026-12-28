package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/project"
)

var projAt = time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

func projSigner(t *testing.T) *devicekey.Signer {
	t.Helper()
	seed, err := devicekey.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	return devicekey.NewSigner(seed)
}

func putProject(t *testing.T, s *Store, label string) Project {
	t.Helper()
	id, err := project.NewID()
	if err != nil {
		t.Fatal(err)
	}
	p := Project{ID: id.String(), Side: project.SideRedeemer, State: ProjectActive, Label: label, Repo: "/r/.git", Rel: "a", Folder: "/r/a",
		Wake: true, OwnSign: projSigner(t).PublicKey(), OwnKeySince: projAt, CreatedAt: projAt, ExpiresAt: projAt.Add(time.Hour)}
	p.Roots[1] = p.OwnSign
	if err := s.PutProject(p, devicekey.KeyID{1}); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestMigrateProjects opens a database of the schema before projects that
// holds a session, a message and a signed envelope.
func TestMigrateProjects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	all := migrations
	migrations = all[:7]
	s, err := Open(path)
	if err == nil {
		_, err = s.db.Exec(`INSERT INTO sessions (id, harness_pid, harness, workdir, name, status, last_active) VALUES ('s1', 1, 'codex', 'w', 'a/w', 'idle', 1);
			INSERT INTO inbox (id, to_session, from_session, from_device, sent_at, received_at, text) VALUES ('m', 's1', 's2', '` + projSigner(t).ID().String() + `', 1, 1, 'hi')`)
	}
	migrations = all
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	se, ok, err := s.Session("s1")
	if err != nil || !ok || se.Projects {
		t.Fatalf("session: %+v %v %v", se, ok, err)
	}
	if ms, err := s.Unread("s1", 10); err != nil || len(ms) != 1 || ms[0].Text != "hi" || ms[0].Project != "" {
		t.Fatalf("unread: %+v %v", ms, err)
	}
}

// TestMigrateInboxRows opens a database of v1.0.1 that holds unread messages
// and their files: they keep their row numbers, and no number is given out
// again, also after the inbox was empty and the store reopened.
func TestMigrateInboxRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	from := projSigner(t).ID()
	in := func(id, text string, refs ...filecrypt.Ref) Incoming {
		return Incoming{ID: id, ToSession: "s1", FromSession: "s2", FromDevice: from, SentAt: projAt, ReceivedAt: projAt, Text: text,
			SigHash: envelope.SigHash{1}, Refs: refs}
	}
	ref := func(name string) filecrypt.Ref {
		return filecrypt.Ref{Name: name, Size: 3, SHA256: filecrypt.Hash{4}, Key: filecrypt.Key{5}, BlobID: "blob-" + name}
	}
	store := func(s *Store, m Incoming) {
		t.Helper()
		if ok, err := s.StoreIn(m); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	reopen := func(s *Store) *Store {
		t.Helper()
		if s != nil {
			_ = s.Close()
		}
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}

	all := migrations
	t.Cleanup(func() { migrations = all })
	migrations = all[:7]
	s := reopen(nil)
	store(s, in("m1", "read before"))
	store(s, in("m2", "plain"))
	store(s, in("m3", "with files", ref("landed"), ref("pending")))
	if _, err := s.db.Exec(`DELETE FROM inbox WHERE row = 1;
		UPDATE inbox_files SET state = 'landed', local_name = 'landed', path = '/in/landed', key = NULL WHERE row = 3 AND idx = 0`); err != nil {
		t.Fatal(err)
	}

	migrations = all
	s = reopen(s)
	fs, err := s.PendingFiles(projAt)
	if err != nil || len(fs) != 1 || fs[0].Row != 3 || fs[0].Idx != 1 || fs[0].Ref != ref("pending") || fs[0].FromDevice != from {
		t.Fatalf("pending files: %+v %v", fs, err)
	}
	if err, cerr := s.LandFile(3, 1, "pending", "/in/pending"); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	ms, err := s.Unread("s1", 10)
	if err != nil || len(ms) != 2 || ms[0].Row != 2 || ms[0].Text != "plain" ||
		ms[1].Row != 3 || len(ms[1].Files) != 2 || ms[1].Files[0].Path != "/in/landed" || ms[1].Files[1].Path != "/in/pending" {
		t.Fatalf("unread: %+v %v", ms, err)
	}
	var signed int
	if err := s.db.QueryRow("SELECT count(*) FROM inbox WHERE sig_hash IS NOT NULL").Scan(&signed); err != nil || signed != 2 {
		t.Fatalf("%d messages can be acknowledged: %v", signed, err)
	}
	for want := int64(4); want < 6; want++ {
		if err := s.TakeRead([]int64{2, 3, want - 1}, projAt); err != nil {
			t.Fatal(err)
		}
		var files int
		if err := s.db.QueryRow("SELECT count(*) FROM inbox_files").Scan(&files); err != nil || files != 0 {
			t.Fatalf("%d files outlive their messages: %v", files, err)
		}
		s = reopen(s)
		store(s, in(fmt.Sprintf("m%d", want), "new"))
		if rows, err := s.ReadableUnreadRows("s1"); err != nil || len(rows) != 1 || rows[0] != want {
			t.Fatalf("rows %v %v, want %d", rows, err, want)
		}
	}
}

func TestProjectRoundTrip(t *testing.T) {
	s, _ := open(t)
	p := putProject(t, s, "work")
	got, ok, err := s.ProjectByLabel("work")
	if err != nil || !ok || got.Self() != p.Self() || got.Roots[0] != nil || got.Rel != "a" || !got.CreatedAt.Equal(projAt) || got.PID().String() != p.ID {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
	if err := s.PutProject(p, devicekey.KeyID{2}); err == nil {
		t.Fatal("stored a project it holds")
	}
	if err, _ := s.EndProject(p.ID, "revoked", projAt); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.ProjectByLabel("work"); ok {
		t.Fatal("an ended project keeps its label")
	}
	if err := s.PutProject(p, devicekey.KeyID{2}); err != nil {
		t.Fatalf("join again after an end: %v", err)
	}
	if known, err := s.OwnProjectKeyKnown(p.ID, devicekey.KeyID{1}); err != nil || known {
		t.Fatalf("a key of the earlier membership is still known: %v", err)
	}
}

// TestProjectRowsNeedTheirKey: the rows of a project reach only who asks
// with the session they are for, and what an older falar mcp asks for never
// holds, counts or acknowledges them.
func TestProjectRowsNeedTheirKey(t *testing.T) {
	s, _ := open(t)
	p := putProject(t, s, "work")
	other := project.MemberIDOf(projSigner(t).PublicKey())
	in := ProjectIncoming{Project: p.ID, Member: other, ID: "m1", Lane: LaneText, Counter: 1, SentAt: projAt, ReceivedAt: projAt,
		SigHash: envelope.SigHash{1}, From: project.Session{ID: "f", Name: "peer"}, How: project.HowAll, SIDs: []string{"x", "y"}, Others: 1, Text: "hello",
		Refs: []filecrypt.Ref{{Name: "a.txt", Size: 1, BlobID: "b"}}}
	for _, sid := range in.SIDs {
		if err := s.UpsertSession(Session{ID: "s-" + sid, LastActive: projAt}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutProjectSession(p.ID, ProjectSession{Session: "s-" + sid, SID: sid, Name: sid, Status: "idle", Since: projAt}); err != nil {
			t.Fatal(err)
		}
	}
	if v, _, err := s.AcceptProjectEnvelope(in); err != nil || v != LinkStored {
		t.Fatal(v, err)
	}
	if v, _, err := s.AcceptProjectEnvelope(in); err != nil || v != LinkDuplicate {
		t.Fatal(v, err)
	}
	fs, err := s.PendingFiles(projAt)
	if err != nil || len(fs) != 1 || fs[0].Project != p.ID {
		t.Fatalf("a file for two sessions is fetched once: %+v %v", fs, err)
	}
	if err, _ := s.LandFile(fs[0].Row, 0, "a.txt", "/in/a.txt"); err != nil {
		t.Fatal(err)
	}
	if ms, err := s.Unread("s1", 10); err != nil || len(ms) != 0 {
		t.Fatalf("without a key: %+v %v", ms, err)
	}
	x, y := ProjectKey(p.ID, "x"), ProjectKey(p.ID, "y")
	ms, err := s.Unread("s1", 10, x)
	if err != nil || len(ms) != 1 || ms[0].FromName != "peer" || ms[0].Others != 1 || ms[0].How != "all" || ms[0].Files[0].Path != "/in/a.txt" {
		t.Fatalf("with its key: %+v %v", ms, err)
	}
	if n, err := s.UnreadCount("s1", x, y); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if rows, err := s.WakeableUnreadRows("s1", x); err != nil || len(rows) != 0 {
		t.Fatalf("a message to all wakes: %v %v", rows, err)
	}
	if err := s.TakeRead([]int64{ms[0].Row}, projAt, x); err != nil {
		t.Fatal(err)
	}
	if n, err := s.UnreadCount("s1", x); err != nil || n != 0 {
		t.Fatalf("%d messages for x after it read: %v", n, err)
	}
	if ms, err := s.Unread("s1", 10, y); err != nil || len(ms) != 1 || ms[0].Text != "hello" || ms[0].Files[0].Path != "/in/a.txt" {
		t.Fatalf("for y after x read: %+v %v", ms, err)
	}
	var acks []project.Ack
	if err := s.Update(func(tx *Tx) (err error) { acks, err = tx.TakeProjectAcks(p.ID, other, 10); return err }); err != nil {
		t.Fatal(err)
	}
	if len(acks) != 2 || acks[0].Kind != envelope.AckDelivered || acks[0].Session != "" || acks[1].Kind != envelope.AckRead || acks[1].Session != "x" {
		t.Fatalf("acks %+v", acks)
	}
}

// TestProjectRowsOnlyForOwnSessions: made-up session IDs take no room, and a
// message to one that is gone stays readable for a successor.
func TestProjectRowsOnlyForOwnSessions(t *testing.T) {
	s, _ := open(t)
	p := putProject(t, s, "work")
	other := project.MemberIDOf(projSigner(t).PublicKey())
	if err := s.UpsertSession(Session{ID: "s1", LastActive: projAt}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutProjectSession(p.ID, ProjectSession{Session: "s1", SID: "real", Name: "a", Status: "idle", Since: projAt}); err != nil {
		t.Fatal(err)
	}
	many := make([]string, 64)
	for i := range many {
		many[i] = fmt.Sprintf("made-up-%d", i)
	}
	many[40] = "real"
	for i, c := range []struct {
		how  string
		sids []string
		want string
	}{{project.HowAll, many, "real"}, {project.HowSession, []string{"gone"}, "gone"}, {project.HowAll, many[:40], ""}} {
		id := fmt.Sprintf("m%d", i)
		v, _, err := s.AcceptProjectEnvelope(ProjectIncoming{Project: p.ID, Member: other, ID: id, Lane: LaneText, Counter: uint64(i + 1), SentAt: projAt,
			ReceivedAt: projAt, SigHash: envelope.SigHash{byte(i)}, From: project.Session{ID: "f", Name: "peer"}, How: c.how, Name: map[string]string{project.HowSession: "a"}[c.how], SIDs: c.sids, Text: "hello",
			Refs: []filecrypt.Ref{{Name: "a.txt", Size: 1, BlobID: "b" + id}}})
		if err != nil || v != LinkStored {
			t.Fatal(v, err)
		}
		var rows, files, acks int
		var sid string
		if err := s.db.QueryRow("SELECT count(*), coalesce(max(r.sid), '') FROM inbox i JOIN inbox_readers r ON r.row = i.row WHERE i.id = ?", id).Scan(&rows, &sid); err != nil {
			t.Fatal(err)
		}
		if err := s.db.QueryRow("SELECT count(*) FROM project_ack_out WHERE id = ? AND kind = 'delivered'", id).Scan(&acks); err != nil {
			t.Fatal(err)
		}
		fs, err := s.PendingFiles(projAt)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			if f.Ref.BlobID == "b"+id {
				files++
			}
		}
		want := 1
		if c.want == "" {
			want = 0
		}
		if rows != want || sid != c.want || acks != 1 || files != want {
			t.Errorf("%s: %d rows, the last for %q, %d files, %d acknowledgements", id, rows, sid, files, acks)
		}
	}
}

func TestProjectCopies(t *testing.T) {
	s, _ := open(t)
	p := putProject(t, s, "work")
	m1, m2 := project.MemberID{1}, project.MemberID{2}
	sent := ProjectSent{ID: "g", Project: p.ID, FromSession: "s1", FromSID: "f", FromName: "me", How: "all", Text: "hello", CreatedAt: projAt,
		Copies: []ProjectCopy{{ID: "c1", Member: m1, Sessions: []CopySession{{SID: "x", Name: "one"}, {SID: "y", Name: "two"}}},
			{ID: "c2", Member: m2, Sessions: []CopySession{{SID: "z", Name: "three"}}}},
		Files: []OutFile{{Idx: 0, Name: "a", Size: 1, Spool: "g-0"}}}
	if err := s.PutProjectSent(sent); err != nil {
		t.Fatal(err)
	}
	seal := func(id string, m project.MemberID, lane string, notices bool) uint64 {
		var n uint64
		if err := s.Update(func(tx *Tx) (err error) {
			if n, err = tx.NextProjectCounter(p.ID, m, lane); err != nil {
				return err
			}
			if err := tx.QueueProjectOut(ProjectOutgoing{ID: id, Project: p.ID, Member: m, Lane: lane, Counter: n, Notices: notices, CreatedAt: projAt, NextTry: projAt}); err != nil {
				return err
			}
			if lane != LaneText {
				return nil
			}
			return tx.CopySealed(id, envelope.SigHash{9}, projAt)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	seal("n1", m1, LaneControl, true)
	seal("c1", m1, LaneText, false)
	due, err := s.DueProjectOut(projAt)
	if err != nil || len(due) != 1 || due[0].ID != "n1" {
		t.Fatalf("text goes before its notices: %+v %v", due, err)
	}
	if got, _, _ := s.ProjectSentByID("g"); got.Text != "hello" || len(got.Files) != 1 {
		t.Fatalf("the text went before the last copy was sealed: %+v", got)
	}
	if err, cerr := s.DropProjectMember(p.ID, m2, "removed"); err != nil || cerr != nil {
		t.Fatal(err)
	}
	got, _, err := s.ProjectSentByID("g")
	if err != nil || got.Text != "" || len(got.Files) != 0 || got.Copies[1].Status != SignedFailed || got.Copies[1].Error != "removed" {
		t.Fatalf("%+v %v", got, err)
	}
	if err := s.DeleteProjectOut("n1"); err != nil {
		t.Fatal(err)
	}
	if n := seal("n2", m1, LaneControl, false); n != 2 {
		t.Fatalf("a counter was handed out again: %d", n)
	}
	all := func(time.Time) bool { return true }
	bad, err := s.ApplyProjectAcks(p.ID, m1, []project.Ack{ackOf("c1", "y", envelope.AckRead), ackOf("c1", "q", envelope.AckRead), ackOf("c2", "", envelope.AckDelivered)}, all, projAt)
	if err != nil || len(bad) != 2 {
		t.Fatalf("conflicts %+v %v", bad, err)
	}
	if got, _, _ = s.ProjectSentByID("g"); got.Copies[0].Sessions[1].ReadAt.IsZero() || !got.Copies[0].Sessions[0].DeliveredAt.IsZero() {
		t.Fatalf("%+v", got.Copies[0])
	}
}

func ackOf(id, sid string, kind envelope.AckKind) project.Ack {
	a := project.Ack{Session: sid}
	a.ID, a.Kind, a.SentAt, a.SigHash = id, kind, projAt, envelope.SigHash{9}
	return a
}

// TestPurgeProjectSessions: sessions that left a project or ended go after
// their time, and so does the mark of a hidden one that cannot come back. One
// that is open keeps its ID, and one that can be resumed stays hidden.
func TestPurgeProjectSessions(t *testing.T) {
	s, _ := open(t)
	p := putProject(t, s, "work")
	ended := projAt.Add(time.Hour)
	for _, se := range []struct {
		id, thread, status string
		ended              time.Time
	}{
		{"open", "", "", time.Time{}},
		{"open-thread", "t1", "idle", time.Time{}},
		{"left", "t2", "", ended},
		{"ended", "t3", "offline", ended},
		{"no-thread", "", "offline", ended},
	} {
		if err := s.UpsertSession(Session{ID: se.id, Harness: "codex", HarnessSessionID: se.thread, LastActive: projAt, EndedAt: se.ended}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutProjectSession(p.ID, ProjectSession{Session: se.id, SID: "sid-" + se.id, Name: "n", Status: se.status, Since: projAt}); err != nil {
			t.Fatal(err)
		}
		if err := s.HideSession(se.id, true); err != nil {
			t.Fatal(err)
		}
	}
	purge := func(at time.Time) (left []string) {
		t.Helper()
		if err := s.Purge(at, nil); err != nil {
			t.Fatal(err)
		}
		rows, err := s.ProjectSessions(p.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			left = append(left, r.Session)
		}
		slices.Sort(left)
		return left
	}
	if got := purge(projAt.Add(UnreadRetention)); len(got) != 5 {
		t.Fatalf("before their time only %v are left", got)
	}
	if got := purge(projAt.Add(UnreadRetention + time.Second)); !slices.Equal(got, []string{"open", "open-thread"}) {
		t.Fatalf("sessions %v", got)
	}
	hidden, err := s.HiddenSessions()
	if err != nil || len(hidden) != 4 || hidden["no-thread"] {
		t.Fatalf("hidden %v %v", hidden, err)
	}
	if se, ok, err := s.EndedSessionByHarnessID("codex", "t2"); err != nil || !ok || !hidden[se.ID] {
		t.Fatalf("a session that can be resumed is no longer hidden: %+v %v", se, err)
	}
}

func TestProjectWaitingIsBounded(t *testing.T) {
	s, _ := open(t)
	p := putProject(t, s, "work")
	for i := range MaxProjectWaiting + 1 {
		id := string(rune('a'+i%26)) + time.Duration(i).String()
		err := s.PutProjectSent(ProjectSent{ID: id, Project: p.ID, How: "all", CreatedAt: projAt, Copies: []ProjectCopy{{ID: "c" + id}}})
		if want := i == MaxProjectWaiting; errors.Is(err, ErrProjectWaitingFull) != want || !want && err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
	}
}

// projText is text number n of member in p, to sids.
func projText(p Project, member project.MemberID, n int, text string, sids ...string) ProjectIncoming {
	return ProjectIncoming{Project: p.ID, Member: member, ID: fmt.Sprintf("m%d-%s", n, member), Lane: LaneText, Counter: uint64(n), SentAt: projAt, ReceivedAt: projAt,
		SigHash: envelope.SigHash{byte(n)}, From: project.Session{ID: "f", Name: "peer"}, How: project.HowAll, SIDs: sids, Text: text}
}

func accept(t *testing.T, s *Store, m ProjectIncoming, want LinkVerdict) {
	t.Helper()
	if v, _, err := s.AcceptProjectEnvelope(m); err != nil || v != want {
		t.Fatalf("%s: verdict %d %v, want %d", m.ID, v, err, want)
	}
}

// ownSessions puts sessions of this machine in p whose IDs there are ids.
func ownSessions(t *testing.T, s *Store, p Project, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if err := s.UpsertSession(Session{ID: id, LastActive: projAt}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutProjectSession(p.ID, ProjectSession{Session: id, SID: id, Name: "n", Status: "idle", Since: projAt}); err != nil {
			t.Fatal(err)
		}
	}
}

func endSession(t *testing.T, s *Store, id string) {
	t.Helper()
	if err := s.UpsertSession(Session{ID: id, LastActive: projAt, EndedAt: projAt}); err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, s *Store, query string, args ...any) int {
	t.Helper()
	n, err := countRows(s.db, query, args...)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestProjectTextStoredOnce: a text to all is stored once however many
// sessions it names, only for the open ones, and goes with the last reader.
func TestProjectTextStoredOnce(t *testing.T) {
	for _, live := range []int{1, 64} {
		s, _ := open(t)
		p, m := putProject(t, s, "work"), project.MemberID{1}
		sids := make([]string, 64)
		for i := range sids {
			sids[i] = fmt.Sprintf("sid%d", i)
			se := Session{ID: fmt.Sprintf("s%d", i), LastActive: projAt}
			if i < 64-live {
				se.EndedAt = projAt
			}
			if err := s.UpsertSession(se); err != nil {
				t.Fatal(err)
			}
			if err := s.PutProjectSession(p.ID, ProjectSession{Session: se.ID, SID: sids[i], Name: "n", Status: "idle", Since: projAt}); err != nil {
				t.Fatal(err)
			}
		}
		accept(t, s, projText(p, m, 1, "hello", sids...), LinkStored)
		if n := count(t, s, "SELECT count(*) FROM inbox"); n != 1 {
			t.Fatalf("%d texts for %d open sessions", n, live)
		}
		if n := count(t, s, "SELECT count(*) FROM inbox_readers"); n != live {
			t.Fatalf("%d readers, want %d", n, live)
		}
		// Only the open session is named as one that has it, unless all are.
		named := map[int]string{1: "sid63", 64: ""}[live]
		if n := count(t, s, "SELECT count(*) FROM project_ack_out"); n != 1 || count(t, s, "SELECT count(*) FROM project_ack_out WHERE sid = ?", named) != 1 {
			t.Fatalf("%d acknowledgements", n)
		}
		for i := 64 - live; i < 64; i++ {
			key := ProjectKey(p.ID, sids[i])
			rows, err := s.ReadableUnreadRows("any", key)
			if err != nil || len(rows) != 1 {
				t.Fatalf("session %d: %v %v", i, rows, err)
			}
			if err := s.TakeRead(rows, projAt, key); err != nil {
				t.Fatal(err)
			}
		}
		if n := count(t, s, "SELECT count(*) FROM inbox"); n != 0 {
			t.Fatal("the text outlives its readers")
		}
	}
}

// TestProjectUnreadIsBounded: a project with too many unread texts, or too much
// of them, refuses more, which is not acknowledged and whose files go. Own
// messages and other projects are not touched.
func TestProjectUnreadIsBounded(t *testing.T) {
	for name, c := range map[string]struct {
		n    int
		text string
	}{"texts": {MaxProjectUnread, "x"}, "bytes": {MaxProjectUnreadBytes >> 20, strings.Repeat("x", 1<<20)}} {
		t.Run(name, func(t *testing.T) {
			s, _ := open(t)
			p, other, m := putProject(t, s, "work"), putProject(t, s, "other"), project.MemberID{1}
			ownSessions(t, s, p, "sid")
			ownSessions(t, s, other, "sid2")
			for i := range c.n {
				accept(t, s, projText(p, m, i+1, c.text, "sid"), LinkStored)
			}
			over := projText(p, m, c.n+1, c.text, "sid")
			over.Refs = []filecrypt.Ref{{Name: "a", Size: 1, BlobID: "blob"}}
			accept(t, s, over, LinkFull)
			accept(t, s, over, LinkDuplicate)
			if n := count(t, s, "SELECT count(*) FROM project_ack_out WHERE id = ?", over.ID); n != 0 {
				t.Fatal("a refused text is acknowledged")
			}
			if drops, err := s.DueBlobDrops(projAt); err != nil || len(drops) != 1 || drops[0].Blob != "blob" {
				t.Fatalf("files to delete: %+v %v", drops, err)
			}
			accept(t, s, projText(other, m, 1, c.text, "sid2"), LinkStored)
			if ok, err := s.StoreIn(Incoming{ID: "own", ToSession: "s1", FromSession: "s2", FromDevice: projSigner(t).ID(), SentAt: projAt, ReceivedAt: projAt, Text: "own"}); err != nil || !ok {
				t.Fatal(ok, err)
			}
			if ms, err := s.Unread("s1", 10); err != nil || len(ms) != 1 {
				t.Fatalf("own messages: %+v %v", ms, err)
			}
			key := ProjectKey(p.ID, "sid")
			rows, err := s.ReadableUnreadRows("any", key)
			if err != nil || len(rows) != c.n {
				t.Fatal(len(rows), err)
			}
			if err := s.TakeRead(rows[:1], projAt, key); err != nil {
				t.Fatal(err)
			}
			accept(t, s, projText(p, m, c.n+2, c.text, "sid"), LinkStored)
		})
	}
}

// TestDropProjectMember: the unread texts of a member that is gone go with
// their files, and those of the others stay.
func TestDropProjectMember(t *testing.T) {
	s, _ := open(t)
	p, m1, m2 := putProject(t, s, "work"), project.MemberID{1}, project.MemberID{2}
	ownSessions(t, s, p, "sid")
	for _, m := range []project.MemberID{m1, m2} {
		in := projText(p, m, 1, "hello", "sid")
		in.Refs = []filecrypt.Ref{{Name: "a", Size: 1, BlobID: "blob"}}
		accept(t, s, in, LinkStored)
	}
	if err, cerr := s.DropProjectMember(p.ID, m2, "gone"); err != nil || cerr != nil {
		t.Fatal(err)
	}
	fs, err := s.PendingFiles(projAt)
	if err != nil || len(fs) != 1 || fs[0].Member != m1 {
		t.Fatalf("files %+v %v", fs, err)
	}
	if n := count(t, s, "SELECT count(*) FROM inbox"); n != 1 {
		t.Fatalf("%d texts are left", n)
	}
}

// TestInboxQueriesUseIndexes: hooks have 3 seconds, and the inbox can hold many
// messages of others.
func TestInboxQueriesUseIndexes(t *testing.T) {
	s, _ := open(t)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{readableInbox("i.row"), []any{"s", projectKeys([]string{"p:x"})}},
		{projectWaitings, []any{"p"}},
		{makesRoom, []any{"p", "m"}},
		{"SELECT count(*) FROM inbox WHERE " + ofProject, []any{"p"}},
	} {
		plan, err := queryAll(s.db, func(rows *sql.Rows) (string, error) {
			var id, parent, unused int
			var detail string
			err := rows.Scan(&id, &parent, &unused, &detail)
			return detail, err
		}, "EXPLAIN QUERY PLAN "+q.sql, q.args...)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range plan {
			if words := strings.Fields(step); words[0] == "SCAN" && slices.Contains([]string{"i", "p", "r", "inbox", "inbox_readers"}, words[1]) {
				t.Errorf("%s\nreads a whole table: %s", q.sql, strings.Join(plan, "; "))
			}
			// It would copy each text once per reader.
			if q.sql == makesRoom && strings.Contains(step, "TEMP B-TREE FOR GROUP BY") {
				t.Errorf("%s\ngroups texts: %s", q.sql, strings.Join(plan, "; "))
			}
		}
	}
}

// TestBlobDropsAreBounded: the files of refused messages wait to be deleted up
// to a number, the newest of them.
func TestBlobDropsAreBounded(t *testing.T) {
	s, _ := open(t)
	p, m := putProject(t, s, "work"), project.MemberID{1}
	for i := range MaxBlobDrops + 20 {
		in := projText(p, m, i+1, "x", "sid")
		in.RefuseFiles, in.Refs = true, []filecrypt.Ref{{Name: "a", Size: 1, BlobID: fmt.Sprintf("b%d", i)}}
		accept(t, s, in, LinkStored)
	}
	drops, err := s.DueBlobDrops(projAt)
	if err != nil || len(drops) != MaxBlobDrops || drops[0].Blob != "b20" {
		t.Fatalf("%d drops %v", len(drops), err)
	}
}

// TestHiddenSessionAckedLikeEnded: the acknowledgement of a text does not say
// whether a hidden session it names still runs.
func TestHiddenSessionAckedLikeEnded(t *testing.T) {
	for _, status := range []string{"", "idle"} { // idle: hidden since the last list
		for _, sids := range [][]string{{"hidden", "listed"}, {"made-up", "hidden"}, {"hidden"}} {
			s, _ := open(t)
			p, m := putProject(t, s, "work"), project.MemberID{1}
			for id, st := range map[string]string{"listed": "idle", "hidden": status} {
				if err := s.UpsertSession(Session{ID: id, LastActive: projAt}); err != nil {
					t.Fatal(err)
				}
				if err := s.PutProjectSession(p.ID, ProjectSession{Session: id, SID: id, Name: id, Status: st, Since: projAt}); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.HideSession("hidden", true); err != nil {
				t.Fatal(err)
			}
			acked := func(n int) (out []string) {
				t.Helper()
				in := projText(p, m, n, "hello", sids...)
				accept(t, s, in, LinkStored)
				out, err := queryAll(s.db, scanValue[string], "SELECT sid FROM project_ack_out WHERE id = ? ORDER BY sid", in.ID)
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			before := acked(1)
			if err := s.UpsertSession(Session{ID: "hidden", LastActive: projAt, EndedAt: projAt}); err != nil {
				t.Fatal(err)
			}
			if ended := acked(2); !slices.Equal(before, ended) {
				t.Errorf("to %v: %q while the hidden one is open, %q once it ended", sids, before, ended)
			}
			if err := s.Purge(projAt.Add(UnreadRetention+time.Second), nil); err != nil {
				t.Fatal(err)
			}
			if purged := acked(3); !slices.Equal(before, purged) {
				t.Errorf("to %v: %q while the hidden one is open, %q once it is forgotten", sids, before, purged)
			}
		}
	}
}

// TestFullProjectMakesRoom: a full project deletes the oldest text nobody known
// here was named in, then the oldest of the same sender to sessions that ended.
// What another machine sent, what is for a hidden session or for a name, and
// what has a file here stays.
func TestFullProjectMakesRoom(t *testing.T) {
	m1, m2 := project.MemberID{1}, project.MemberID{2}
	for size, c := range map[string]struct {
		n    int
		text string
	}{"texts": {MaxProjectUnread, "x"}, "bytes": {MaxProjectUnreadBytes >> 20, strings.Repeat("x", 1<<20)}} {
		for _, r := range []struct {
			what, name string
			from       project.MemberID // of the texts that fill the project; m1 sends the new one
			sids       []string
			landed     bool
			change     func(t *testing.T, s *Store, p Project)
			want       LinkVerdict
		}{
			{what: "ended", from: m1, sids: []string{"a", "b"}, want: LinkMadeRoom},
			{what: "ended, of another machine", from: m2, sids: []string{"a", "b"}, want: LinkFull},
			{what: "ended, with a file that landed", from: m1, sids: []string{"a"}, landed: true, want: LinkFull},
			{what: "ended, by name", name: "n", from: m1, sids: []string{"a"}, want: LinkFull},
			{what: "one still open", from: m1, sids: []string{"a", "open"}, want: LinkFull},
			{what: "hidden", from: m1, sids: []string{"hidden"}, want: LinkFull},
			{what: "hidden and ended", from: m1, sids: []string{"hidden"}, want: LinkFull, change: func(t *testing.T, s *Store, _ Project) { endSession(t, s, "hidden") }},
			{what: "out of the project", from: m1, sids: []string{"a"}, want: LinkFull, change: func(t *testing.T, s *Store, p Project) {
				if err := s.PutProjectSession(p.ID, ProjectSession{Session: "a", SID: "a", Name: "n", Since: projAt}); err != nil {
					t.Fatal(err)
				}
			}},
			{what: "forgotten, of another machine", from: m2, sids: []string{"a"}, want: LinkStored, change: func(t *testing.T, s *Store, p Project) {
				if err := s.exec("DELETE FROM project_own_sessions WHERE sid = 'a'"); err != nil {
					t.Fatal(err)
				}
			}},
		} {
			if size == "texts" && r.what != "ended" {
				continue // the smaller number of texts shows the rest
			}
			t.Run(size+" "+r.what, func(t *testing.T) {
				s, _ := open(t)
				p := putProject(t, s, "work")
				ownSessions(t, s, p, "open", "a", "b", "hidden")
				if err := s.HideSession("hidden", true); err != nil {
					t.Fatal(err)
				}
				accept(t, s, projText(p, m1, 1, c.text, "open"), LinkStored) // the oldest, but readable
				for i := 1; i < c.n; i++ {
					in := projText(p, r.from, i+1, c.text, r.sids...)
					in.Name, in.Refs = r.name, []filecrypt.Ref{{Name: "a", Size: 1, BlobID: fmt.Sprint("b", i)}}
					accept(t, s, in, LinkStored)
				}
				if r.landed {
					if err := s.exec("UPDATE inbox_files SET state = 'landed', path = '/in/a', key = NULL"); err != nil {
						t.Fatal(err)
					}
				}
				endSession(t, s, "a")
				endSession(t, s, "b")
				if r.change != nil {
					r.change(t, s, p)
				}
				texts := func() (out []string) {
					t.Helper()
					out, err := queryAll(s.db, scanValue[string], "SELECT id FROM inbox ORDER BY row")
					if err != nil {
						t.Fatal(err)
					}
					return out
				}
				want := texts()
				over := projText(p, m1, c.n+1, c.text, "open")
				accept(t, s, over, r.want)
				if r.want != LinkFull {
					want = append(slices.Delete(want, 1, 2), over.ID)
				}
				if got := texts(); !slices.Equal(got, want) {
					t.Fatalf("%d texts are left, not the %d expected", len(got), len(want))
				}
				if files := count(t, s, "SELECT count(DISTINCT row) FROM inbox_files"); r.want != LinkFull && files != c.n-2 {
					t.Fatalf("%d files for %d texts", files, c.n-2)
				}
			})
		}
	}
}

// TestFullProjectForgottenFirst: texts nobody can read go before any that a
// resumed session could.
func TestFullProjectForgottenFirst(t *testing.T) {
	s, _ := open(t)
	p, m := putProject(t, s, "work"), project.MemberID{1}
	ownSessions(t, s, p, "ended", "forgotten", "open")
	for i := range MaxProjectUnread {
		sid := "ended"
		if i == MaxProjectUnread-1 {
			sid = "forgotten"
		}
		accept(t, s, projText(p, m, i+1, "x", sid), LinkStored)
	}
	endSession(t, s, "ended")
	if err := s.exec("DELETE FROM project_own_sessions WHERE sid = 'forgotten'"); err != nil {
		t.Fatal(err)
	}
	accept(t, s, projText(p, m, MaxProjectUnread+1, "x", "open"), LinkStored)
	accept(t, s, projText(p, m, MaxProjectUnread+2, "x", "open"), LinkMadeRoom)
}
