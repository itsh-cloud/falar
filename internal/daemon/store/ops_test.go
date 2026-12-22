package store

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

var opAt = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func testOp(id, code string, created time.Time) Op {
	return Op{ID: id, Code: code, Kind: "link_invite", SessionID: "s1", Params: []byte(`{"label":"to beta"}`), Digest: "d-" + id,
		CreatedAt: created, ExpiresAt: created.Add(10 * time.Minute)}
}

func openOps(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func putOp(t *testing.T, s *Store, o Op) {
	t.Helper()
	if err := s.PutOp(o, o.CreatedAt.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func TestOpRoundTrip(t *testing.T) {
	s := openOps(t, filepath.Join(t.TempDir(), "state.db"))
	late, early := testOp("o2", "L-0002", opAt.Add(time.Minute)), testOp("o1", "L-0001", opAt)
	putOp(t, s, late)
	putOp(t, s, early)
	if got, ok, err := s.Op("o1"); err != nil || !ok || !reflect.DeepEqual(got, early) {
		t.Fatalf("by ID: %+v %v %v", got, ok, err)
	}
	if got, ok, err := s.OpByCode("L-0002"); err != nil || !ok || !reflect.DeepEqual(got, late) {
		t.Fatalf("by code: %+v %v %v", got, ok, err)
	}
	if _, ok, err := s.Op("L-0001"); ok || err != nil {
		t.Fatalf("a code was taken for an ID: %v %v", ok, err)
	}
	if got, err := s.Ops(); err != nil || !reflect.DeepEqual(got, []Op{early, late}) {
		t.Fatalf("list: %+v %v", got, err)
	}
	if err := s.DeleteOp("o1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Op("o1"); ok {
		t.Fatal("a deleted operation is still there")
	}
}

func TestOpTakenOnce(t *testing.T) {
	s := openOps(t, filepath.Join(t.TempDir(), "state.db"))
	one := testOp("o1", "L-0001", opAt)
	putOp(t, s, one)
	if got, ok, err := s.TakeOp("o1", 0); err != nil || !ok || !reflect.DeepEqual(got, one) {
		t.Fatalf("take: %+v %v %v", got, ok, err)
	}
	if _, ok, err := s.TakeOp("o1", 0); ok || err != nil {
		t.Fatalf("taken twice: %v %v", ok, err)
	}
	if _, ok, _ := s.Op("o1"); ok {
		t.Fatal("a taken operation is still there")
	}

	putOp(t, s, testOp("o2", "D-0002", opAt))
	if ok, err := s.AdvanceOp("o2", 0, 1, "p1", "j1"); err != nil || !ok {
		t.Fatalf("advance: %v %v", ok, err)
	}
	if ok, err := s.AdvanceOp("o2", 0, 1, "p2", "j2"); err != nil || ok {
		t.Fatalf("advanced twice: %v %v", ok, err)
	}
	if _, ok, _ := s.TakeOp("o2", 0); ok {
		t.Fatal("taken at a step it has left")
	}
	if got, ok, err := s.TakeOp("o2", 1); err != nil || !ok || got.Step != 1 || got.Pairing != "p1" || got.Joiner != "j1" {
		t.Fatalf("take at step 1: %+v %v %v", got, ok, err)
	}
}

func TestOpCodeNotReused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	s := openOps(t, path)
	putOp(t, s, testOp("o1", "L-K7Q2", opAt))
	if err := s.DeleteOp("o1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openOps(t, path)
	again := testOp("o2", "L-K7Q2", opAt.Add(24*time.Hour))
	if err := s.PutOp(again, opAt); !errors.Is(err, ErrCodeTaken) {
		t.Fatalf("reuse within 24 hours: %v", err)
	}
	if _, ok, _ := s.Op("o2"); ok {
		t.Fatal("a refused operation was stored")
	}
	if err := s.PutOp(again, opAt.Add(time.Second)); err != nil {
		t.Fatalf("reuse after 24 hours: %v", err)
	}
	// The reuse counts from its own time.
	if err := s.DeleteOp("o2"); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOp(testOp("o3", "L-K7Q2", opAt.Add(25*time.Hour)), opAt.Add(time.Hour)); !errors.Is(err, ErrCodeTaken) {
		t.Fatalf("reuse after a reuse: %v", err)
	}
}

func TestOpEventsAndStops(t *testing.T) {
	s := openOps(t, filepath.Join(t.TempDir(), "state.db"))
	add := func(session, event string, at time.Time) {
		t.Helper()
		if err := s.AddOpEvent(session, "link_invite", event, at); err != nil {
			t.Fatal(err)
		}
	}
	add("s1", OpPrepared, opAt)
	add("s1", OpDeclined, opAt.Add(time.Minute))
	add("s2", OpPrepared, opAt.Add(time.Minute))
	events := func(since time.Time) []OpEvent {
		t.Helper()
		ev, err := s.OpEvents("s1", since)
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	declined := OpEvent{Kind: "link_invite", Event: OpDeclined, At: opAt.Add(time.Minute)}
	if got := events(opAt); !reflect.DeepEqual(got, []OpEvent{{Kind: "link_invite", Event: OpPrepared, At: opAt}, declined}) {
		t.Fatalf("events %+v", got)
	}
	if got := events(opAt.Add(time.Second)); !reflect.DeepEqual(got, []OpEvent{declined}) {
		t.Fatalf("later events %+v", got)
	}

	if err := s.OpRan(Op{SessionID: "s1", Kind: "link_invite", CreatedAt: opAt}); err != nil {
		t.Fatal(err)
	}
	if err := s.ForgetDeclines("s1"); err != nil {
		t.Fatal(err)
	}
	if got := events(opAt); !reflect.DeepEqual(got, []OpEvent{{Kind: "link_invite", Event: OpRan, At: opAt}}) {
		t.Fatalf("events after one ran and the declines were forgotten: %+v", got)
	}
	add("s1", OpDeclined, opAt.Add(time.Minute))

	for _, on := range []bool{true, true, false} {
		if err := s.SetOpStop("s1", on, opAt); err != nil {
			t.Fatal(err)
		}
		if got, err := s.OpStopped("s1"); err != nil || got != on {
			t.Fatalf("stopped %v %v, want %v", got, err, on)
		}
	}
	if got, _ := s.OpStopped("s2"); got {
		t.Fatal("a stop covers another session")
	}

	putOp(t, s, testOp("o1", "L-0001", opAt))
	if err := s.DeleteOp("o1"); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneOpRecords(opAt.Add(time.Second), opAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := events(opAt); !reflect.DeepEqual(got, []OpEvent{declined}) {
		t.Fatalf("events after a prune %+v", got)
	}
	var codes int
	if err := s.db.QueryRow("SELECT count(*) FROM op_codes").Scan(&codes); err != nil || codes != 0 {
		t.Fatalf("%d codes after a prune: %v", codes, err)
	}
}

func TestExpiredOps(t *testing.T) {
	s := openOps(t, filepath.Join(t.TempDir(), "state.db"))
	putOp(t, s, testOp("o1", "L-0001", opAt))
	putOp(t, s, testOp("o2", "L-0002", opAt.Add(time.Second)))
	got, err := s.ExpiredOps(opAt.Add(10 * time.Minute))
	if err != nil || len(got) != 1 || got[0].ID != "o1" {
		t.Fatalf("expired %+v %v", got, err)
	}
}
