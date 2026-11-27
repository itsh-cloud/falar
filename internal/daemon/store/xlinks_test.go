package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/xlink"
)

func linkID(n int) string { return fmt.Sprintf("%032x", 0xa0+n) }

func keyID(n byte) devicekey.KeyID {
	var k devicekey.KeyID
	k[0] = n
	return k
}

func testLinkRow(n int, session string) Link {
	return Link{ID: linkID(n), Role: LinkInviter, State: LinkActive, Label: fmt.Sprintf("label %d", n), SessionName: session,
		Workdir: "/w/proj", OwnKeySince: t0, CreatedAt: t0, ExpiresAt: t0.Add(7 * 24 * time.Hour)}
}

func putLink(t *testing.T, s *Store, l Link) {
	t.Helper()
	if err := s.PutLink(l, keyID(byte(len(l.ID)))); err != nil {
		t.Fatal(err)
	}
}

func liveSession(t *testing.T, s *Store, id, name string) {
	t.Helper()
	liveSessionIn(t, s, id, name, "/w/proj")
}

func liveSessionIn(t *testing.T, s *Store, id, name, dir string) {
	t.Helper()
	if err := s.UpsertSession(Session{ID: id, HarnessPID: 1, Harness: "codex", Workdir: "proj", Name: name, Status: "active", LastActive: t0, Dir: dir}); err != nil {
		t.Fatal(err)
	}
}

func linkText(link, id string, counter uint64, text string) LinkIncoming {
	return LinkIncoming{Link: link, ID: id, Lane: LaneText, Counter: counter, SentAt: t0, ReceivedAt: t0, SigHash: sh(byte(counter)), Text: text}
}

func acceptLink(t *testing.T, s *Store, m LinkIncoming) (LinkVerdict, uint64) {
	t.Helper()
	v, gap, err := s.AcceptLinkEnvelope(m)
	if err != nil {
		t.Fatal(err)
	}
	return v, gap
}

func TestMigration5(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	if err := prepareFile(path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+dsnParams)
	if err != nil {
		t.Fatal(err)
	}
	qs := append([]string(nil), migrations[:4]...)
	qs = append(qs, "PRAGMA user_version = 4",
		fmt.Sprintf(`INSERT INTO sessions (id, harness_pid, harness, workdir, name, status, last_active) VALUES ('sa', 7, 'codex', 'w', 'm/w', 'active', %d)`, unix(t0)),
		fmt.Sprintf(`INSERT INTO inbox (id, to_session, from_session, from_device, sent_at, received_at, text, sig_hash)
			VALUES ('%s', 'sa', 'from', '%s', %d, %d, 'kept', X'%032x')`, msgID(1), dev(2), unix(t0), unix(t0), 1),
		fmt.Sprintf(`INSERT INTO signed (id, lane, form, from_session, to_device, to_session, sent_at, sig_hash, status, purge_at)
			VALUES ('%s', 'text', 'text', 'sa', '%s', 'ts', %d, X'%032x', 'sent', %d)`, msgID(2), dev(3), unix(t0), 2, unix(t0.Add(RecordRetention))))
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
	ms, err := s.Unread("sa", 10)
	if err != nil || len(ms) != 1 || ms[0].Text != "kept" || ms[0].Link != "" || ms[0].FromDevice != dev(2) {
		t.Fatalf("migrated inbox: %+v %v", ms, err)
	}
	if r := signedStatus(t, s, msgID(2)); r.Link != "" || r.ToDevice != dev(3) {
		t.Fatalf("migrated signed row: %+v", r)
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM inbox WHERE link_id != ''").Scan(&n); err != nil || n != 0 {
		t.Fatalf("link rows after the migration: %d %v", n, err)
	}
	if se, _, err := s.Session("sa"); err != nil || se.Dir != "" {
		t.Fatalf("migrated session dir: %+v %v", se, err)
	}
}

func TestLinkRowsReadByHolder(t *testing.T) {
	s, _ := open(t)
	liveSession(t, s, "holder", "dev/proj")
	liveSession(t, s, "other", "dev/other")
	liveSessionIn(t, s, "elsewhere", "dev/proj", "/w/elsewhere/proj")
	liveSessionIn(t, s, "nodir", "dev/proj", "")
	putLink(t, s, testLinkRow(1, "dev/proj"))
	if v, _ := acceptLink(t, s, linkText(linkID(1), msgID(1), 1, "over the link")); v != LinkStored {
		t.Fatalf("verdict %v", v)
	}
	for _, c := range []struct {
		session string
		want    int
	}{{"holder", 1}, {"other", 0}, {"elsewhere", 0}, {"nodir", 0}} {
		if n, err := s.UnreadCount(c.session); err != nil || n != c.want {
			t.Fatalf("%s: unread %d %v, want %d", c.session, n, err, c.want)
		}
	}
	ms, err := s.Unread("holder", 10)
	if err != nil || len(ms) != 1 || ms[0].Link != linkID(1) || ms[0].FromDevice != (devicekey.ID{}) || ms[0].Text != "over the link" ||
		ms[0].FromSession != "" || ms[0].ToSession != "" {
		t.Fatalf("unread: %+v %v", ms, err)
	}
	hs, err := s.UnreadHeaders("holder")
	if err != nil || len(hs) != 1 || hs[0].Link != linkID(1) || hs[0].Bytes != int64(len("over the link")) {
		t.Fatalf("headers: %+v %v", hs, err)
	}
	if err, cerr := s.EndLink(linkID(1), xlink.ReasonRevoked, t0); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	if n, err := s.UnreadCount("holder"); err != nil || n != 0 {
		t.Fatalf("an ended link's message stayed readable: %d %v", n, err)
	}
	putLink(t, s, testLinkRow(2, "dev/proj"))
	acceptLink(t, s, linkText(linkID(2), msgID(2), 1, "second link"))
	if err := s.EndSession("holder", t0); err != nil {
		t.Fatal(err)
	}
	if n, err := s.UnreadCount("holder"); err != nil || n != 0 {
		t.Fatalf("an ended session reads the link: %d %v", n, err)
	}
}

func TestLinkRowsWaitBehindFiles(t *testing.T) {
	s, _ := open(t)
	liveSession(t, s, "holder", "dev/proj")
	putLink(t, s, testLinkRow(1, "dev/proj"))
	l2 := testLinkRow(2, "dev/proj")
	putLink(t, s, l2)
	withFile := linkText(linkID(1), msgID(1), 1, "files")
	withFile.Refs = []filecrypt.Ref{{Name: "a", Size: 1, BlobID: "b1"}}
	acceptLink(t, s, withFile)
	acceptLink(t, s, linkText(linkID(1), msgID(2), 2, "behind"))
	acceptLink(t, s, linkText(linkID(2), msgID(3), 1, "other link"))
	own := incoming(msgID(4), dev(1), "device text", t0)
	own.ToSession = "holder"
	if ok, err := s.StoreIn(own); err != nil || !ok {
		t.Fatal(ok, err)
	}
	ms, err := s.Unread("holder", 10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range ms {
		got = append(got, m.Text)
	}
	if !slices.Equal(got, []string{"other link", "device text"}) {
		t.Fatalf("readable with a link file pending: %q", got)
	}
}

func TestWakeableExcludesQuietLinks(t *testing.T) {
	s, _ := open(t)
	liveSession(t, s, "holder", "dev/proj")
	quiet := testLinkRow(1, "dev/proj")
	loud := testLinkRow(2, "dev/proj")
	loud.Wake = true
	putLink(t, s, quiet)
	putLink(t, s, loud)
	acceptLink(t, s, linkText(linkID(1), msgID(1), 1, "quiet"))
	acceptLink(t, s, linkText(linkID(2), msgID(2), 1, "loud"))
	all, err := s.ReadableUnreadRows("holder")
	if err != nil || len(all) != 2 {
		t.Fatalf("readable %v %v", all, err)
	}
	wake, err := s.WakeableUnreadRows("holder")
	if err != nil || len(wake) != 1 || wake[0] != all[1] {
		t.Fatalf("wakeable %v %v", wake, err)
	}
}

func TestTakeReadQueuesLinkAck(t *testing.T) {
	s, _ := open(t)
	liveSession(t, s, "holder", "dev/proj")
	putLink(t, s, testLinkRow(1, "dev/proj"))
	acceptLink(t, s, linkText(linkID(1), msgID(1), 1, "text"))
	rows, err := s.ReadableUnreadRows("holder")
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	if err := s.TakeRead(rows, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var devAcks int
	if err := s.db.QueryRow("SELECT count(*) FROM ack_out").Scan(&devAcks); err != nil || devAcks != 0 {
		t.Fatalf("device acknowledgements for a link row: %d %v", devAcks, err)
	}
	var acks []xlink.Ack
	if err := s.Update(func(tx *Tx) error {
		var err error
		acks, err = tx.TakeLinkAcks(linkID(1), 10)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(acks) != 2 || acks[0].Kind != envelope.AckDelivered || acks[1].Kind != envelope.AckRead || acks[1].ID != msgID(1) || acks[1].SigHash != sh(1) {
		t.Fatalf("link acknowledgements: %+v", acks)
	}
}

func TestAcceptLinkEnvelope(t *testing.T) {
	s, _ := open(t)
	putLink(t, s, testLinkRow(1, "dev/proj"))
	l := linkID(1)
	if v, gap := acceptLink(t, s, linkText(l, msgID(1), 1, "a")); v != LinkStored || gap != 0 {
		t.Fatalf("first: %v %d", v, gap)
	}
	if v, _ := acceptLink(t, s, linkText(l, msgID(1), 1, "a")); v != LinkDuplicate {
		t.Fatalf("replay: %v", v)
	}
	other := linkText(l, msgID(1), 1, "a")
	other.SigHash = sh(9)
	if v, _ := acceptLink(t, s, other); v != LinkIDConflict {
		t.Fatalf("another envelope under the ID: %v", v)
	}
	if v, _ := acceptLink(t, s, linkText(l, msgID(2), 1, "b")); v != LinkCounterConflict {
		t.Fatalf("another ID under the counter: %v", v)
	}
	if v, gap := acceptLink(t, s, linkText(l, msgID(3), 4, "c")); v != LinkStored || gap != 2 {
		t.Fatalf("skipped counters: %v %d", v, gap)
	}
	if v, gap := acceptLink(t, s, linkText(l, msgID(4), 3, "d")); v != LinkStored || gap != 0 {
		t.Fatalf("reordered: %v %d", v, gap)
	}
	control := LinkIncoming{Link: l, ID: msgID(5), Lane: LaneControl, Counter: 1, SentAt: t0, ReceivedAt: t0, SigHash: sh(5)}
	if v, gap := acceptLink(t, s, control); v != LinkStored || gap != 0 {
		t.Fatalf("control lane: %v %d", v, gap)
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM inbox WHERE link_id = ?", l).Scan(&n); err != nil || n != 3 {
		t.Fatalf("stored texts %d %v", n, err)
	}
}

func recordLinkSend(t *testing.T, s *Store, link, id string, h envelope.SigHash, at time.Time) {
	t.Helper()
	err := s.Update(func(tx *Tx) error {
		return tx.RecordSigned(SignedRow{ID: id, Lane: LaneText, Form: FormText, FromSession: "holder", Link: link, SentAt: at, SigHash: h})
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestApplyLinkAcks(t *testing.T) {
	s, _ := open(t)
	putLink(t, s, testLinkRow(1, "dev/proj"))
	putLink(t, s, testLinkRow(2, "dev/proj"))
	recordLinkSend(t, s, linkID(1), msgID(1), sh(1), t0)
	recordLinkSend(t, s, linkID(2), msgID(2), sh(2), t0)
	inWindow := func(at time.Time) bool { return !at.Before(t0) }
	apply := func(acks ...xlink.Ack) []xlink.Ack {
		t.Helper()
		c, err := s.ApplyLinkAcks(linkID(1), acks, inWindow, t0.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if c := apply(xlink.Ack{ID: msgID(1), SentAt: t0, Kind: envelope.AckDelivered, SigHash: sh(1)}); len(c) != 0 {
		t.Fatalf("delivered: %+v", c)
	}
	if r := signedStatus(t, s, msgID(1)); r.Status != SignedDelivered || r.Link != linkID(1) {
		t.Fatalf("after delivered: %+v", r)
	}
	apply(xlink.Ack{ID: msgID(1), SentAt: t0, Kind: envelope.AckRead, SigHash: sh(1)})
	if r := signedStatus(t, s, msgID(1)); r.Status != SignedRead {
		t.Fatalf("after read: %+v", r)
	}
	c := apply(
		xlink.Ack{ID: msgID(2), SentAt: t0, Kind: envelope.AckDelivered, SigHash: sh(2)},            // signed on another link
		xlink.Ack{ID: msgID(1), SentAt: t0, Kind: envelope.AckDelivered, SigHash: sh(7)},            // another sig_hash
		xlink.Ack{ID: msgID(3), SentAt: t0, Kind: envelope.AckDelivered, SigHash: sh(3)},            // never signed
		xlink.Ack{ID: msgID(4), SentAt: t0.Add(-time.Hour), Kind: envelope.AckRead, SigHash: sh(4)}, // outside the window
	)
	if len(c) != 3 || c[0].ID != msgID(2) || c[1].SigHash != sh(7) || c[2].ID != msgID(3) {
		t.Fatalf("conflicts: %+v", c)
	}
	if r := signedStatus(t, s, msgID(2)); r.Status != SignedQueued {
		t.Fatalf("another link's send moved: %+v", r)
	}
}

func TestSignedListsLinkSends(t *testing.T) {
	s, _ := open(t)
	putLink(t, s, testLinkRow(1, "dev/proj"))
	recordLinkSend(t, s, linkID(1), msgID(1), sh(1), t0)
	rows, err := s.Signed("holder", 10)
	if err != nil || len(rows) != 1 || rows[0].Link != linkID(1) || rows[0].ToDevice != (devicekey.ID{}) || rows[0].ToSession != "" {
		t.Fatalf("signed: %+v %v", rows, err)
	}
	// A device acknowledging the ID is no match for it.
	var conflicts []envelope.Ack
	err = s.Update(func(tx *Tx) error {
		var err error
		conflicts, err = tx.ApplyAcks(dev(9), devicekey.ID{}, []envelope.Ack{{FromDevice: dev(9), ID: msgID(1), SentAt: t0, Kind: envelope.AckRead, SigHash: sh(1)}},
			func(time.Time) bool { return true }, t0)
		return err
	})
	if err != nil || len(conflicts) != 1 {
		t.Fatalf("device acknowledgement of a link send: %+v %v", conflicts, err)
	}
	if r := signedStatus(t, s, msgID(1)); r.Status != SignedQueued {
		t.Fatalf("a device acknowledgement moved a link send: %+v", r)
	}
	if n, err := s.OwedAcks(devicekey.ID{}); err != nil || n != 0 {
		t.Fatalf("owed acknowledgements: %d %v", n, err)
	}
	if days, err := s.Activity(devicekey.ID{}); err != nil || len(days) != 0 {
		t.Fatalf("activity: %+v %v", days, err)
	}
	if es, err := s.Entries(devicekey.ID{}, t0.Add(-time.Hour)); err != nil || len(es) != 0 {
		t.Fatalf("entries: %+v %v", es, err)
	}
}

func linkRowCounts(t *testing.T, s *Store, link string) (inbox, keys int) {
	t.Helper()
	if err := s.db.QueryRow("SELECT count(*) FROM inbox WHERE link_id = ?", link).Scan(&inbox); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow("SELECT count(*) FROM xlink_keys WHERE link_id = ?", link).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	return inbox, keys
}

func TestEndLinkDropsUnread(t *testing.T) {
	s, _ := open(t)
	putLink(t, s, testLinkRow(1, "dev/proj"))
	putLink(t, s, testLinkRow(2, "dev/proj"))
	withFile := linkText(linkID(1), msgID(1), 1, "files")
	withFile.Refs = []filecrypt.Ref{{Name: "a", Size: 1, BlobID: "b1"}}
	acceptLink(t, s, withFile)
	acceptLink(t, s, linkText(linkID(1), msgID(2), 2, "text"))
	acceptLink(t, s, linkText(linkID(2), msgID(3), 1, "other link"))
	if err, cerr := s.EndLink(linkID(1), endTestReason, t0); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	var files int
	if err := s.db.QueryRow("SELECT count(*) FROM inbox_files").Scan(&files); err != nil {
		t.Fatal(err)
	}
	if inbox, _ := linkRowCounts(t, s, linkID(1)); inbox != 0 || files != 0 {
		t.Fatalf("after the end: inbox %d, files %d", inbox, files)
	}
	if inbox, _ := linkRowCounts(t, s, linkID(2)); inbox != 1 {
		t.Fatalf("another link lost its rows: %d", inbox)
	}
	if l, _, _ := s.Link(linkID(1)); l.State != LinkEnded {
		t.Fatalf("not ended: %+v", l)
	}
}

// endTestReason is any end reason: every end drops the unread rows.
const endTestReason = "relay"

func TestPurgeEndedLinks(t *testing.T) {
	s, _ := open(t)
	putLink(t, s, testLinkRow(1, "dev/proj"))
	l := linkID(1)
	if err := s.SetLinkPending(l, []byte("announce"), keyID(2)); err != nil {
		t.Fatal(err)
	}
	now := t0.Add(time.Hour)
	in := linkText(l, msgID(1), 1, "text")
	in.ReceivedAt = now
	acceptLink(t, s, in)
	if err, _ := s.EndLink(l, xlink.ReasonRevoked, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Purge(now.Add(LinkRetention-time.Second), nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Link(l); err != nil || !ok {
		t.Fatalf("an ended link went before its retention: %v %v", ok, err)
	}
	if _, keys := linkRowCounts(t, s, l); keys != 2 {
		t.Fatalf("key records before the purge: %d", keys)
	}
	if err := s.Purge(now.Add(LinkRetention+time.Second), nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Link(l); err != nil || ok {
		t.Fatalf("an ended link kept past its retention: %v %v", ok, err)
	}
	if inbox, keys := linkRowCounts(t, s, l); inbox != 0 || keys != 0 {
		t.Fatalf("rows of a purged link: inbox %d, keys %d", inbox, keys)
	}
}

func TestPurgeLinkWindows(t *testing.T) {
	s, _ := open(t)
	putLink(t, s, testLinkRow(1, "dev/proj"))
	l := linkID(1)
	old := linkText(l, msgID(1), 1, "old")
	recent := linkText(l, msgID(2), 2, "recent")
	recent.SentAt = t0.Add(48 * time.Hour)
	acceptLink(t, s, old)
	acceptLink(t, s, recent)
	now := t0.Add(linkAcceptedWindow + time.Hour)
	if err := s.Purge(now, nil); err != nil {
		t.Fatal(err)
	}
	var ids []string
	rows, err := s.db.Query("SELECT id FROM xlink_accepted WHERE link_id = ? ORDER BY id", l)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		ids = append(ids, id)
	}
	_ = rows.Close()
	if !slices.Equal(ids, []string{msgID(2)}) {
		t.Fatalf("accepted after the purge: %v", ids)
	}
	var last uint64
	if err := s.db.QueryRow("SELECT last FROM xlink_counters WHERE link_id = ? AND dir = 'in' AND lane = 'text'", l).Scan(&last); err != nil || last != 2 {
		t.Fatalf("lane counter after the purge: %d %v", last, err)
	}
	var acks []xlink.Ack
	if err := s.Update(func(tx *Tx) error {
		var err error
		acks, err = tx.TakeLinkAcks(l, 10)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(acks) != 1 || acks[0].ID != msgID(2) {
		t.Fatalf("acknowledgements after the purge: %+v", acks)
	}
}

func TestPutLinkRecordsKey(t *testing.T) {
	s, _ := open(t)
	l := testLinkRow(1, "dev/proj")
	if err := s.PutLink(l, keyID(1)); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.OwnLinkKeyKnown(l.ID, keyID(1)); err != nil || !ok {
		t.Fatalf("first key: %v %v", ok, err)
	}
	same := testLinkRow(2, "dev/proj")
	same.Label = l.Label
	if err := s.PutLink(same, keyID(2)); err == nil {
		t.Fatal("a second link took a label in use")
	}
	if ok, err := s.OwnLinkKeyKnown(same.ID, keyID(2)); err != nil || ok {
		t.Fatalf("the key of a link that was not stored: %v %v", ok, err)
	}
	if err := s.SetLinkPending(l.ID, []byte("announce"), keyID(3)); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.OwnLinkKeyKnown(l.ID, keyID(3)); err != nil || !ok {
		t.Fatalf("announced key: %v %v", ok, err)
	}
	if err := s.SetLinkPending(linkID(9), []byte("announce"), keyID(4)); err == nil {
		t.Fatal("a request was stored for a missing link")
	}
	if ok, err := s.OwnLinkKeyKnown(linkID(9), keyID(4)); err != nil || ok {
		t.Fatalf("the key of a request that was not stored: %v %v", ok, err)
	}
	got, ok, err := s.Link(l.ID)
	if err != nil || !ok || string(got.Pending) != "announce" {
		t.Fatalf("stored link: %+v %v %v", got, ok, err)
	}
	if err := s.SetLinkKeyReplaced(l.ID, keyID(1), t0); err != nil {
		t.Fatal(err)
	}
	rep, err := s.LinkKeysReplaced(l.ID)
	if err != nil || !rep[keyID(1)].Equal(t0) || !rep[keyID(3)].IsZero() || len(rep) != 2 {
		t.Fatalf("replaced times: %v %v", rep, err)
	}
}

func TestLinkOutboxPerLane(t *testing.T) {
	s, _ := open(t)
	putLink(t, s, testLinkRow(1, "dev/proj"))
	l := linkID(1)
	queueLink := func(id, lane string) uint64 {
		t.Helper()
		var n uint64
		err := s.Update(func(tx *Tx) error {
			var err error
			if n, err = tx.NextLinkCounter(l, lane); err != nil {
				return err
			}
			e := xlink.Envelope{Header: []byte("h"), Sealed: []byte(id), Sig: []byte("s")}
			return tx.QueueLinkOut(LinkOutgoing{ID: id, Link: l, Lane: lane, Counter: n, Envelope: e, CreatedAt: t0, NextTry: t0})
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if queueLink(msgID(1), LaneText) != 1 || queueLink(msgID(2), LaneText) != 2 || queueLink(msgID(3), LaneControl) != 1 {
		t.Fatal("counters per lane")
	}
	due, err := s.DueLinkOut(t0)
	if err != nil || len(due) != 2 || due[0].ID != msgID(1) || due[1].ID != msgID(3) {
		t.Fatalf("due %+v %v", due, err)
	}
	if err := s.DeleteLinkOut(msgID(1)); err != nil {
		t.Fatal(err)
	}
	// Counters are never released: the next one follows the deleted row's.
	if n := queueLink(msgID(4), LaneText); n != 3 {
		t.Fatalf("counter after a deleted row: %d", n)
	}
	if err := s.MarkLinkRetry(msgID(3), t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.LinkControlPending(l); err != nil || !ok {
		t.Fatalf("control pending %v %v", ok, err)
	}
	if err, _ := s.EndLink(l, xlink.ReasonRevoked, t0); err != nil {
		t.Fatal(err)
	}
	if due, err := s.DueLinkOut(t0.Add(time.Hour)); err != nil || len(due) != 0 {
		t.Fatalf("outbox of an ended link: %+v %v", due, err)
	}
}
