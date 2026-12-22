package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrCodeTaken refuses an operation whose code was issued too recently.
var ErrCodeTaken = errors.New("store: operation code issued within the last 24 hours")

// Op is an operation an agent prepared and the user has not confirmed yet,
// one field per ops column. Digest binds the facts it was prepared on.
// Step is above 0 once a device approval has started; Pairing and Joiner
// are that approval's.
type Op struct {
	ID        string
	Code      string
	Kind      string
	SessionID string
	Params    []byte
	Digest    string
	Step      int
	Pairing   string
	Joiner    string
	CreatedAt time.Time
	ExpiresAt time.Time
}

const opCols = "id, code, kind, session_id, params, digest, step, pairing, joiner, created_at, expires_at"

func scanOp(row interface{ Scan(...any) error }) (Op, error) {
	var o Op
	var created, expires int64
	err := row.Scan(&o.ID, &o.Code, &o.Kind, &o.SessionID, &o.Params, &o.Digest, &o.Step, &o.Pairing, &o.Joiner, &created, &expires)
	if err != nil {
		return Op{}, err
	}
	o.CreatedAt, o.ExpiresAt = fromUnix(created), fromUnix(expires)
	return o, nil
}

// PutOp stores o and records its code. It refuses with ErrCodeTaken a code
// issued at or after codeSince, whether or not its operation still exists.
func (s *Store) PutOp(o Op, codeSince time.Time) error {
	return s.tx(func(tx *sql.Tx) error {
		r, err := tx.Exec(`INSERT INTO op_codes (code, issued_at) VALUES (?, ?)
			ON CONFLICT (code) DO UPDATE SET issued_at = excluded.issued_at WHERE issued_at < ?`,
			o.Code, unix(o.CreatedAt), unix(codeSince))
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n, err := r.RowsAffected(); err != nil {
			return fmt.Errorf("store: %w", err)
		} else if n == 0 {
			return ErrCodeTaken
		}
		if _, err := tx.Exec("INSERT INTO ops ("+opCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			o.ID, o.Code, o.Kind, o.SessionID, o.Params, o.Digest, o.Step, o.Pairing, o.Joiner,
			unix(o.CreatedAt), unix(o.ExpiresAt)); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return nil
	})
}

func (s *Store) oneOp(query string, args ...any) (Op, bool, error) {
	o, err := scanOp(s.db.QueryRow(query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return Op{}, false, nil
	}
	if err != nil {
		return Op{}, false, fmt.Errorf("store: %w", err)
	}
	return o, true, nil
}

// Op returns the operation with id.
func (s *Store) Op(id string) (Op, bool, error) {
	return s.oneOp("SELECT "+opCols+" FROM ops WHERE id = ?", id)
}

// OpByCode returns the operation with code.
func (s *Store) OpByCode(code string) (Op, bool, error) {
	return s.oneOp("SELECT "+opCols+" FROM ops WHERE code = ?", code)
}

func (s *Store) ops(where string, args ...any) ([]Op, error) {
	return queryAll(s.db, func(r *sql.Rows) (Op, error) { return scanOp(r) },
		"SELECT "+opCols+" FROM ops "+where+" ORDER BY created_at, id", args...)
}

// Ops lists the operations, oldest first.
func (s *Store) Ops() ([]Op, error) { return s.ops("") }

// ExpiredOps lists the operations that expired by now.
func (s *Store) ExpiredOps(now time.Time) ([]Op, error) {
	return s.ops("WHERE expires_at <= ?", unix(now))
}

// TakeOp deletes and returns the operation id if it is at step, so of
// several callers one gets it.
func (s *Store) TakeOp(id string, step int) (Op, bool, error) {
	return s.oneOp("DELETE FROM ops WHERE id = ? AND step = ? RETURNING "+opCols, id, step)
}

// AdvanceOp moves the operation id from step from to step to, and reports
// whether it was at from.
func (s *Store) AdvanceOp(id string, from, to int, pairing, joiner string) (bool, error) {
	r, err := s.db.Exec("UPDATE ops SET step = ?, pairing = ?, joiner = ? WHERE id = ? AND step = ?", to, pairing, joiner, id, from)
	if err != nil {
		return false, fmt.Errorf("store: %w", err)
	}
	n, err := r.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: %w", err)
	}
	return n == 1, nil
}

// DeleteOp deletes the operation id, if it exists.
func (s *Store) DeleteOp(id string) error {
	return s.exec("DELETE FROM ops WHERE id = ?", id)
}

// Events of OpEvent.
const (
	OpPrepared = "prepare"
	OpRan      = "ran" // a prepare whose operation the user confirmed and that ran
	OpDeclined = "decline"
)

// OpEvent is a prepare or a decline that counts toward a session's budget.
type OpEvent struct {
	Kind  string
	Event string
	At    time.Time
}

// AddOpEvent records event for an operation of kind from session.
func (s *Store) AddOpEvent(session, kind, event string, at time.Time) error {
	return s.exec("INSERT INTO op_events (session_id, kind, event, at) VALUES (?, ?, ?, ?)", session, kind, event, unix(at))
}

// OpRan turns the prepare of o into one that ran.
func (s *Store) OpRan(o Op) error {
	return s.exec(`UPDATE op_events SET event = ? WHERE rowid = (
		SELECT rowid FROM op_events WHERE session_id = ? AND kind = ? AND event = ? AND at = ? LIMIT 1)`,
		OpRan, o.SessionID, o.Kind, OpPrepared, unix(o.CreatedAt))
}

// ForgetDeclines deletes the declines of session.
func (s *Store) ForgetDeclines(session string) error {
	return s.exec("DELETE FROM op_events WHERE session_id = ? AND event = ?", session, OpDeclined)
}

// OpEvents lists the events of session at or after since, oldest first.
func (s *Store) OpEvents(session string, since time.Time) ([]OpEvent, error) {
	return queryAll(s.db, func(r *sql.Rows) (OpEvent, error) {
		var e OpEvent
		var at int64
		if err := r.Scan(&e.Kind, &e.Event, &at); err != nil {
			return OpEvent{}, fmt.Errorf("store: %w", err)
		}
		e.At = fromUnix(at)
		return e, nil
	}, "SELECT kind, event, at FROM op_events WHERE session_id = ? AND at >= ? ORDER BY at, rowid", session, unix(since))
}

// SetOpStop records whether the user stopped session from preparing
// operations.
func (s *Store) SetOpStop(session string, on bool, at time.Time) error {
	if !on {
		return s.exec("DELETE FROM op_stops WHERE session_id = ?", session)
	}
	return s.exec("INSERT INTO op_stops (session_id, at) VALUES (?, ?) ON CONFLICT DO NOTHING", session, unix(at))
}

// OpStopped reports whether the user stopped session from preparing
// operations.
func (s *Store) OpStopped(session string) (bool, error) {
	var on bool
	if err := s.db.QueryRow("SELECT EXISTS (SELECT 1 FROM op_stops WHERE session_id = ?)", session).Scan(&on); err != nil {
		return false, fmt.Errorf("store: %w", err)
	}
	return on, nil
}

// PruneOpRecords deletes the codes issued before codesBefore and the
// events before eventsBefore.
func (s *Store) PruneOpRecords(codesBefore, eventsBefore time.Time) error {
	if err := s.exec("DELETE FROM op_codes WHERE issued_at < ?", unix(codesBefore)); err != nil {
		return err
	}
	return s.exec("DELETE FROM op_events WHERE at < ?", unix(eventsBefore))
}
