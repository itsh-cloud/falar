// Package store is the daemon's local SQLite database: the verified chain
// and its pin, the record of this device's own links, sessions, message
// counters, the outbox, envelopes held for a sync, received messages and
// warnings.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"falar.dev/falar/internal/canonjson"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

const (
	// MaxHeld and MaxHeldBytes bound the envelopes held for a sync.
	MaxHeld      = 256
	MaxHeldBytes = 16 << 20
	// MaxWarnings is how many combined alarm warnings are kept, and
	// MaxRelayWarnings how many relay-driven ones.
	MaxWarnings      = 100
	MaxRelayWarnings = 20
	// UnreadRetention is how long an unread message is kept after it arrived.
	UnreadRetention = 7 * 24 * time.Hour
)

var (
	ErrHeldFull       = errors.New("store: held envelopes at their limit")
	ErrOwnLinkPending = errors.New("store: an own link is still pending")
	ErrOwnLinkRefused = errors.New("store: an own link the relay refused still holds its seq")
	ErrOwnSeqUsed     = errors.New("store: an own link was already signed at this seq")
	ErrNoOwnLink      = errors.New("store: no such own link")
	ErrChainGap       = errors.New("store: links do not continue the stored chain")
)

// The pragmas apply to every connection the pool opens. synchronous=FULL
// makes each commit durable before it returns, which the outbox, counters
// and own link record rely on; secure_delete overwrites deleted message
// text in the file.
const dsnParams = "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)" +
	"&_pragma=secure_delete(ON)&_pragma=foreign_keys(ON)&_txlock=immediate"

// Store is the daemon's database. Its methods are safe for concurrent use.
type Store struct {
	db *sql.DB
}

// Open opens or creates the database at path with mode 0600 and applies
// pending migrations.
func Open(path string) (*Store, error) {
	if strings.ContainsRune(path, '?') {
		return nil, fmt.Errorf("store: path %q contains '?'", path)
	}
	if err := prepareFile(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path+dsnParams)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	// One connection: SQLite serialises writers anyway, and a single
	// connection keeps every pragma and the WAL checkpoint on one handle.
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// prepareFile creates the database file with mode 0600 before SQLite opens
// it, since SQLite gives its WAL and shared memory files the database file's
// mode.
func prepareFile(path string) error {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return f.Close()
	case err != nil:
		return fmt.Errorf("store: %w", err)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("store: %s is not a regular file", path)
	case fi.Mode().Perm() != 0o600:
		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

func (s *Store) migrate() error {
	var v int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if v > len(migrations) {
		return fmt.Errorf("store: database schema %d is newer than this build (%d)", v, len(migrations))
	}
	for i := v; i < len(migrations); i++ {
		err := s.tx(func(tx *sql.Tx) error {
			if _, err := tx.Exec(migrations[i]); err != nil {
				return err
			}
			_, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", i+1))
			return err
		})
		if err != nil {
			return fmt.Errorf("store: migration %d: %w", i+1, err)
		}
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback() // the error from fn is the one that matters
		return err
	}
	return tx.Commit()
}

// exec runs one statement outside a transaction.
func (s *Store) exec(query string, args ...any) error {
	if _, err := s.db.Exec(query, args...); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// queryAll runs query and turns each row into a T with scan, whose errors
// are returned as they are.
func queryAll[T any](db *sql.DB, scan func(*sql.Rows) (T, error), query string, args ...any) ([]T, error) {
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// checkpoint moves the WAL into the database file and truncates it, so
// rows deleted under secure_delete leave no copy in the WAL.
func (s *Store) checkpoint() error {
	var busy, logFrames, done int
	if err := s.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &done); err != nil {
		return fmt.Errorf("store: checkpoint: %w", err)
	}
	if busy != 0 {
		return errors.New("store: checkpoint blocked by a reader")
	}
	return nil
}

func unix(t time.Time) int64 { return t.Unix() }

func fromUnix(n int64) time.Time { return time.Unix(n, 0).UTC() }

func parseID(s string) (devicekey.ID, error) {
	id, err := devicekey.ParseID(s)
	if err != nil {
		return devicekey.ID{}, fmt.Errorf("store: stored device ID %q: %w", s, err)
	}
	return id, nil
}

// GetMeta returns the value stored under key.
func (s *Store) GetMeta(key string) (string, bool, error) {
	var v string
	err := s.db.QueryRow("SELECT value FROM meta WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: %w", err)
	}
	return v, true, nil
}

const upsertMeta = "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value"

// SetMeta stores value under key.
func (s *Store) SetMeta(key, value string) error {
	return s.exec(upsertMeta, key, value)
}

// DeleteMeta removes key.
func (s *Store) DeleteMeta(key string) error {
	return s.exec("DELETE FROM meta WHERE key = ?", key)
}

const metaPin = "pin"

type pinRecord struct {
	Genesis chain.Hash `json:"genesis"`
	Seq     uint64     `json:"seq"`
	Head    chain.Hash `json:"head"`
}

// Pin returns the stored pin.
func (s *Store) Pin() (chain.Pin, bool, error) {
	v, ok, err := s.GetMeta(metaPin)
	if err != nil || !ok {
		return chain.Pin{}, false, err
	}
	var p pinRecord
	if err := canonjson.DecodeStrict([]byte(v), &p); err != nil {
		return chain.Pin{}, false, fmt.Errorf("store: stored pin: %w", err)
	}
	return chain.Pin(p), true, nil
}

func encodeLink(l chain.Link) ([]byte, error) {
	b, err := json.Marshal(l)
	if err != nil {
		return nil, fmt.Errorf("store: encode link: %w", err)
	}
	return b, nil
}

func decodeLink(b []byte) (chain.Link, error) {
	var l chain.Link
	if err := canonjson.DecodeStrict(b, &l); err != nil {
		return chain.Link{}, fmt.Errorf("store: stored link: %w", err)
	}
	return l, nil
}

// AppendLinks stores links at seq from, from+1, ... and moves the pin, in
// one transaction. from must be the number of stored links and pin must name
// the last of the new links, so the pin is always the stored head.
func (s *Store) AppendLinks(from uint64, links []chain.Link, pin chain.Pin) error {
	if len(links) == 0 || pin.Seq != from+uint64(len(links))-1 {
		return fmt.Errorf("%w: pin %d does not name the last new link", ErrChainGap, pin.Seq)
	}
	p, err := json.Marshal(pinRecord(pin))
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return s.tx(func(tx *sql.Tx) error {
		var n uint64
		if err := tx.QueryRow("SELECT count(*) FROM chain_links").Scan(&n); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n != from {
			return fmt.Errorf("%w: %d links stored, appending at %d", ErrChainGap, n, from)
		}
		for i, l := range links {
			b, err := encodeLink(l)
			if err != nil {
				return err
			}
			if _, err := tx.Exec("INSERT INTO chain_links (seq, link) VALUES (?, ?)", from+uint64(i), b); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		_, err := tx.Exec(upsertMeta, metaPin, string(p))
		return err
	})
}

// Links returns the stored chain from seq 0.
func (s *Store) Links() ([]chain.Link, error) {
	return queryAll(s.db, func(rows *sql.Rows) (chain.Link, error) {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return chain.Link{}, fmt.Errorf("store: %w", err)
		}
		return decodeLink(b)
	}, "SELECT link FROM chain_links ORDER BY seq")
}

// OwnStatus is the state of a link this device signed.
type OwnStatus string

const (
	OwnPending    OwnStatus = "pending"    // recorded, not yet known to be accepted
	OwnAccepted   OwnStatus = "accepted"   // in the relay's chain
	OwnSuperseded OwnStatus = "superseded" // the relay's chain holds another link at its seq
	// OwnRefused: the relay answered with a definitive refusal. Its seq stays
	// taken until the relay's chain holds a link there, since the answer is
	// not authenticated.
	OwnRefused OwnStatus = "refused"
)

// RecordOwnLink records a link this device signed, as pending, before it is
// uploaded. It refuses while another own link is pending or refused and
// when an own link was already signed at seq, so the device never signs two
// links at one seq.
func (s *Store) RecordOwnLink(seq uint64, l chain.Link) error {
	b, err := encodeLink(l)
	if err != nil {
		return err
	}
	h := l.Hash()
	return s.tx(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow("SELECT count(*) FROM own_links WHERE status = 'pending'").Scan(&n); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n > 0 {
			return ErrOwnLinkPending
		}
		if err := tx.QueryRow("SELECT count(*) FROM own_links WHERE status = 'refused'").Scan(&n); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n > 0 {
			return ErrOwnLinkRefused
		}
		if err := tx.QueryRow("SELECT count(*) FROM own_links WHERE seq = ?", seq).Scan(&n); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n > 0 {
			return fmt.Errorf("%w: %d", ErrOwnSeqUsed, seq)
		}
		_, err := tx.Exec("INSERT INTO own_links (seq, hash, link, status) VALUES (?, ?, ?, 'pending')", seq, h[:], b)
		return err
	})
}

// PendingOwnLink returns the pending own link, exactly as recorded.
func (s *Store) PendingOwnLink() (uint64, chain.Link, bool, error) {
	return s.ownLinkWith(OwnPending)
}

// RefusedOwnLink returns the refused own link that still holds its seq.
func (s *Store) RefusedOwnLink() (uint64, chain.Link, bool, error) {
	return s.ownLinkWith(OwnRefused)
}

func (s *Store) ownLinkWith(st OwnStatus) (uint64, chain.Link, bool, error) {
	var seq uint64
	var b []byte
	err := s.db.QueryRow("SELECT seq, link FROM own_links WHERE status = ? ORDER BY seq LIMIT 1", string(st)).Scan(&seq, &b)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, chain.Link{}, false, nil
	}
	if err != nil {
		return 0, chain.Link{}, false, fmt.Errorf("store: %w", err)
	}
	l, err := decodeLink(b)
	if err != nil {
		return 0, chain.Link{}, false, err
	}
	return seq, l, true, nil
}

// SetOwnLinkStatus sets the status of the own link with hash h.
func (s *Store) SetOwnLinkStatus(h chain.Hash, st OwnStatus) error {
	if st != OwnPending && st != OwnAccepted && st != OwnSuperseded && st != OwnRefused {
		return fmt.Errorf("store: unknown own link status %q", st)
	}
	r, err := s.db.Exec("UPDATE own_links SET status = ? WHERE hash = ?", string(st), h[:])
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if n, err := r.RowsAffected(); err != nil || n == 0 {
		return ErrNoOwnLink
	}
	return nil
}

// IsOwnLink reports whether this device recorded the link with hash h,
// whatever its status.
func (s *Store) IsOwnLink(h chain.Hash) (bool, error) {
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM own_links WHERE hash = ?", h[:]).Scan(&n); err != nil {
		return false, fmt.Errorf("store: %w", err)
	}
	return n > 0, nil
}

// Session is a harness session registered with this daemon.
type Session struct {
	ID         string
	HarnessPID int
	Harness    string
	Workdir    string
	Name       string
	Status     string
	LastActive time.Time
	EndedAt    time.Time // zero while the session is live
}

const sessionCols = "id, harness_pid, harness, workdir, name, status, last_active, ended_at"

func scanSession(row interface{ Scan(...any) error }) (Session, error) {
	var se Session
	var last int64
	var ended sql.NullInt64
	if err := row.Scan(&se.ID, &se.HarnessPID, &se.Harness, &se.Workdir, &se.Name, &se.Status, &last, &ended); err != nil {
		return Session{}, err
	}
	se.LastActive = fromUnix(last)
	if ended.Valid {
		se.EndedAt = fromUnix(ended.Int64)
	}
	return se, nil
}

func nullTime(t time.Time) sql.NullInt64 {
	return sql.NullInt64{Int64: unix(t), Valid: !t.IsZero()}
}

// UpsertSession creates or replaces the session with se.ID.
func (s *Store) UpsertSession(se Session) error {
	return s.exec(`INSERT INTO sessions (`+sessionCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET harness_pid = excluded.harness_pid, harness = excluded.harness,
		workdir = excluded.workdir, name = excluded.name, status = excluded.status,
		last_active = excluded.last_active, ended_at = excluded.ended_at`,
		se.ID, se.HarnessPID, se.Harness, se.Workdir, se.Name, se.Status, unix(se.LastActive), nullTime(se.EndedAt))
}

func (s *Store) oneSession(where string, arg any) (Session, bool, error) {
	se, err := scanSession(s.db.QueryRow("SELECT "+sessionCols+" FROM sessions WHERE "+where, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, false, nil
	}
	if err != nil {
		return Session{}, false, fmt.Errorf("store: %w", err)
	}
	return se, true, nil
}

// Session returns the session with id, live or ended.
func (s *Store) Session(id string) (Session, bool, error) {
	return s.oneSession("id = ?", id)
}

// SessionByPID returns the live session of the harness process pid.
func (s *Store) SessionByPID(pid int) (Session, bool, error) {
	return s.oneSession("harness_pid = ? AND ended_at IS NULL ORDER BY last_active DESC, id LIMIT 1", pid)
}

// ListSessions returns the live sessions ordered by ID.
func (s *Store) ListSessions() ([]Session, error) {
	return queryAll(s.db, func(rows *sql.Rows) (Session, error) {
		se, err := scanSession(rows)
		if err != nil {
			return Session{}, fmt.Errorf("store: %w", err)
		}
		return se, nil
	}, "SELECT "+sessionCols+" FROM sessions WHERE ended_at IS NULL ORDER BY id")
}

// EndSession marks the session with id as ended at at.
func (s *Store) EndSession(id string, at time.Time) error {
	return s.exec("UPDATE sessions SET ended_at = ? WHERE id = ?", unix(at), id)
}

// Outgoing is a sealed envelope waiting to be posted to the relay.
type Outgoing struct {
	ID        string
	ToDevice  devicekey.ID
	ToSession string
	Counter   uint64
	Envelope  envelope.Envelope
	CreatedAt time.Time
	Attempts  int
	NextTry   time.Time
}

// Tx is a write transaction for the send path: the counter an envelope is
// sealed with and its outbox row commit together or not at all.
type Tx struct {
	tx *sql.Tx
}

// Update runs fn in one transaction, committed when fn returns nil.
func (s *Store) Update(fn func(*Tx) error) error {
	return s.tx(func(tx *sql.Tx) error { return fn(&Tx{tx: tx}) })
}

// NextOutCounter allocates the next counter for envelopes to peer, starting
// at 1.
func (t *Tx) NextOutCounter(peer devicekey.ID) (uint64, error) {
	var n uint64
	err := t.tx.QueryRow(`INSERT INTO counters (peer, dir, last) VALUES (?, 'out', 1)
		ON CONFLICT (peer, dir) DO UPDATE SET last = last + 1 RETURNING last`, peer.String()).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return n, nil
}

// QueueOut adds o to the outbox.
func (t *Tx) QueueOut(o Outgoing) error {
	env, err := json.Marshal(o.Envelope)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	_, err = t.tx.Exec(`INSERT INTO outbox (id, to_device, to_session, counter, envelope, created_at, attempts, next_try)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		o.ID, o.ToDevice.String(), o.ToSession, o.Counter, env, unix(o.CreatedAt), o.Attempts, unix(o.NextTry))
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// HasQueued reports whether the outbox holds an envelope to device.
func (t *Tx) HasQueued(device devicekey.ID) (bool, error) {
	return hasQueued(t.tx, device)
}

// HasQueued reports whether the outbox holds an envelope to device.
func (s *Store) HasQueued(device devicekey.ID) (bool, error) {
	return hasQueued(s.db, device)
}

func hasQueued(q interface {
	QueryRow(string, ...any) *sql.Row
}, device devicekey.ID) (bool, error) {
	var n int
	if err := q.QueryRow("SELECT count(*) FROM outbox WHERE to_device = ?", device.String()).Scan(&n); err != nil {
		return false, fmt.Errorf("store: %w", err)
	}
	return n > 0, nil
}

// ReleaseOutCounter gives counter n for peer back, only while n is still
// the latest one allocated, so a refused envelope leaves no gap for the
// recipient to report.
func (s *Store) ReleaseOutCounter(peer devicekey.ID, n uint64) error {
	return s.exec("UPDATE counters SET last = last - 1 WHERE peer = ? AND dir = 'out' AND last = ?", peer.String(), n)
}

// CheckInCounter records counter n received from peer and returns how many
// counters were skipped since the highest one seen. Counters at or below
// that one return 0.
func (s *Store) CheckInCounter(peer devicekey.ID, n uint64) (uint64, error) {
	var gap uint64
	err := s.tx(func(tx *sql.Tx) error {
		var last uint64
		err := tx.QueryRow("SELECT last FROM counters WHERE peer = ? AND dir = 'in'", peer.String()).Scan(&last)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: %w", err)
		}
		if n <= last {
			return nil
		}
		gap = n - last - 1
		_, err = tx.Exec(`INSERT INTO counters (peer, dir, last) VALUES (?, 'in', ?)
			ON CONFLICT (peer, dir) DO UPDATE SET last = excluded.last`, peer.String(), n)
		return err
	})
	if err != nil {
		return 0, err
	}
	return gap, nil
}

// DueOut returns, for each recipient device, the oldest queued envelope if
// it is due at now. A later envelope to the same device is never returned
// before the ones queued ahead of it are gone, so sends never overtake.
func (s *Store) DueOut(now time.Time) ([]Outgoing, error) {
	return queryAll(s.db, func(rows *sql.Rows) (Outgoing, error) {
		var o Outgoing
		var to string
		var env []byte
		var created, next int64
		err := rows.Scan(&o.ID, &to, &o.ToSession, &o.Counter, &env, &created, &o.Attempts, &next)
		if err != nil {
			return Outgoing{}, fmt.Errorf("store: %w", err)
		}
		if o.ToDevice, err = parseID(to); err != nil {
			return Outgoing{}, err
		}
		if err := canonjson.DecodeStrict(env, &o.Envelope); err != nil {
			return Outgoing{}, fmt.Errorf("store: stored envelope: %w", err)
		}
		o.CreatedAt, o.NextTry = fromUnix(created), fromUnix(next)
		return o, nil
	}, `SELECT id, to_device, to_session, counter, envelope, created_at, attempts, next_try
		FROM outbox o
		WHERE counter = (SELECT min(counter) FROM outbox WHERE to_device = o.to_device) AND next_try <= ?
		ORDER BY created_at, rowid`, unix(now))
}

// DeleteOut removes the outbox row id.
func (s *Store) DeleteOut(id string) error {
	return s.exec("DELETE FROM outbox WHERE id = ?", id)
}

// MarkRetry counts a failed attempt for the outbox row id and sets when it
// is next due.
func (s *Store) MarkRetry(id string, next time.Time) error {
	return s.exec("UPDATE outbox SET attempts = attempts + 1, next_try = ? WHERE id = ?", unix(next), id)
}

// HeldEnvelope is an envelope from a sender the verified chain does not
// know yet, kept until a sync can tell.
type HeldEnvelope struct {
	ID       string
	Sender   devicekey.ID
	Envelope envelope.Envelope
	Until    time.Time
}

// Hold keeps h until h.Until. It refuses with ErrHeldFull once MaxHeld
// envelopes or MaxHeldBytes of envelope bytes are held. Holding an envelope
// that is already held does nothing.
func (s *Store) Hold(h HeldEnvelope) error {
	env, err := json.Marshal(h.Envelope)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	size := len(h.Envelope.Header) + len(h.Envelope.Sealed) + len(h.Envelope.Sig)
	return s.tx(func(tx *sql.Tx) error {
		var dup, n, total int
		if err := tx.QueryRow("SELECT count(*) FROM held WHERE sender = ? AND id = ?", h.Sender.String(), h.ID).Scan(&dup); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if dup > 0 {
			return nil
		}
		if err := tx.QueryRow("SELECT count(*), coalesce(sum(size), 0) FROM held").Scan(&n, &total); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n >= MaxHeld || total+size > MaxHeldBytes {
			return ErrHeldFull
		}
		_, err := tx.Exec("INSERT INTO held (sender, id, envelope, size, until) VALUES (?, ?, ?, ?, ?)",
			h.Sender.String(), h.ID, env, size, unix(h.Until))
		return err
	})
}

// HeldSenders returns the senders of held envelopes without reading the
// envelopes.
func (s *Store) HeldSenders() ([]devicekey.ID, error) {
	return queryAll(s.db, func(rows *sql.Rows) (devicekey.ID, error) {
		var sender string
		if err := rows.Scan(&sender); err != nil {
			return devicekey.ID{}, fmt.Errorf("store: %w", err)
		}
		return parseID(sender)
	}, "SELECT DISTINCT sender FROM held ORDER BY sender")
}

// Held returns the held envelopes in the order they were held.
func (s *Store) Held() ([]HeldEnvelope, error) {
	return s.held("SELECT sender, id, envelope, until FROM held ORDER BY rowid")
}

// HeldFrom returns the envelopes held from sender in the order they were
// held.
func (s *Store) HeldFrom(sender devicekey.ID) ([]HeldEnvelope, error) {
	return s.held("SELECT sender, id, envelope, until FROM held WHERE sender = ? ORDER BY rowid", sender.String())
}

func (s *Store) held(query string, args ...any) ([]HeldEnvelope, error) {
	return queryAll(s.db, func(rows *sql.Rows) (HeldEnvelope, error) {
		var h HeldEnvelope
		var sender string
		var env []byte
		var until int64
		err := rows.Scan(&sender, &h.ID, &env, &until)
		if err != nil {
			return HeldEnvelope{}, fmt.Errorf("store: %w", err)
		}
		if h.Sender, err = parseID(sender); err != nil {
			return HeldEnvelope{}, err
		}
		if err := canonjson.DecodeStrict(env, &h.Envelope); err != nil {
			return HeldEnvelope{}, fmt.Errorf("store: stored envelope: %w", err)
		}
		h.Until = fromUnix(until)
		return h, nil
	}, query, args...)
}

// DropHeld removes the held envelope id from sender.
func (s *Store) DropHeld(sender devicekey.ID, id string) error {
	return s.exec("DELETE FROM held WHERE sender = ? AND id = ?", sender.String(), id)
}

// Incoming is a received message for a local session. Row orders the inbox
// and names the row for TakeRead.
type Incoming struct {
	Row         int64
	ID          string
	ToSession   string
	FromSession string
	FromDevice  devicekey.ID
	SentAt      time.Time
	ReceivedAt  time.Time
	Text        string
}

// StoreIn stores m unless (m.FromDevice, m.ID) was seen before, and reports
// whether it did. The ID stays seen until m.SentAt + envelope.Freshness,
// after which the freshness check refuses the envelope anyway.
func (s *Store) StoreIn(m Incoming) (bool, error) {
	stored := false
	err := s.tx(func(tx *sql.Tx) error {
		r, err := tx.Exec("INSERT INTO seen (from_device, id, expires_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
			m.FromDevice.String(), m.ID, unix(m.SentAt.Add(envelope.Freshness)))
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n, err := r.RowsAffected(); err != nil || n == 0 {
			return err
		}
		_, err = tx.Exec(`INSERT INTO inbox (id, to_session, from_session, from_device, sent_at, received_at, text)
			VALUES (?, ?, ?, ?, ?, ?, ?)`,
			m.ID, m.ToSession, m.FromSession, m.FromDevice.String(), unix(m.SentAt), unix(m.ReceivedAt), m.Text)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		stored = true
		return nil
	})
	return stored, err
}

// Unread returns up to limit unread messages for session, oldest first.
func (s *Store) Unread(session string, limit int) ([]Incoming, error) {
	return queryAll(s.db, func(rows *sql.Rows) (Incoming, error) {
		var m Incoming
		var from string
		var sent, received int64
		err := rows.Scan(&m.Row, &m.ID, &m.ToSession, &m.FromSession, &from, &sent, &received, &m.Text)
		if err != nil {
			return Incoming{}, fmt.Errorf("store: %w", err)
		}
		if m.FromDevice, err = parseID(from); err != nil {
			return Incoming{}, err
		}
		m.SentAt, m.ReceivedAt = fromUnix(sent), fromUnix(received)
		return m, nil
	}, `SELECT row, id, to_session, from_session, from_device, sent_at, received_at, text
		FROM inbox WHERE to_session = ? ORDER BY row LIMIT ?`, session, limit)
}

// TakeRead deletes the inbox rows once their messages were handed out, and
// checkpoints so the text leaves the WAL too. Their IDs stay seen.
func (s *Store) TakeRead(rows []int64) error {
	err := s.tx(func(tx *sql.Tx) error {
		for _, r := range rows {
			if _, err := tx.Exec("DELETE FROM inbox WHERE row = ?", r); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.checkpoint()
}

// UnreadCount returns the number of unread messages for session.
func (s *Store) UnreadCount(session string) (int, error) {
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM inbox WHERE to_session = ?", session).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return n, nil
}

// Purge deletes unread messages received more than UnreadRetention before
// now, seen IDs and held envelopes past their expiry, then checkpoints.
func (s *Store) Purge(now time.Time) error {
	err := s.tx(func(tx *sql.Tx) error {
		for _, q := range []struct {
			sql string
			arg int64
		}{
			{"DELETE FROM inbox WHERE received_at < ?", unix(now.Add(-UnreadRetention))},
			{"DELETE FROM seen WHERE expires_at < ?", unix(now)},
			{"DELETE FROM held WHERE until < ?", unix(now)},
		} {
			if _, err := tx.Exec(q.sql, q.arg); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.checkpoint()
}

// Warning is one combined warning: every occurrence of a kind for one
// subject, such as a sender device, counted in one row.
type Warning struct {
	Kind    string
	Subject string
	FirstAt time.Time
	LastAt  time.Time
	Count   int
	Detail  string // from the latest occurrence
}

// AddWarning counts an occurrence of the alarm kind for subject.
func (s *Store) AddWarning(kind, subject, detail string, at time.Time) error {
	_, err := s.RecordWarning(false, kind, subject, detail, at)
	return err
}

// RecordWarning counts an occurrence of kind for subject and reports
// whether it created the row. Relay-driven warnings, which an
// unauthenticated relay can cause at will, keep their MaxRelayWarnings most
// recent rows and evict only each other; alarms keep MaxWarnings. A kind
// is always recorded with the same class.
func (s *Store) RecordWarning(relayDriven bool, kind, subject, detail string, at time.Time) (bool, error) {
	created := false
	err := s.tx(func(tx *sql.Tx) error {
		var count int
		err := tx.QueryRow(`INSERT INTO warnings (kind, subject, first_at, last_at, count, detail, relay) VALUES (?, ?, ?, ?, 1, ?, ?)
			ON CONFLICT (kind, subject) DO UPDATE SET last_at = excluded.last_at, count = count + 1, detail = excluded.detail
			RETURNING count`,
			kind, subject, unix(at), unix(at), detail, relayDriven).Scan(&count)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		created = count == 1
		limit := MaxWarnings
		if relayDriven {
			limit = MaxRelayWarnings
		}
		_, err = tx.Exec(`DELETE FROM warnings WHERE relay = ? AND rowid NOT IN
			(SELECT rowid FROM warnings WHERE relay = ? ORDER BY last_at DESC, rowid DESC LIMIT ?)`, relayDriven, relayDriven, limit)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return nil
	})
	return created, err
}

// Warnings returns up to limit warnings: alarms first, each class most
// recent first.
func (s *Store) Warnings(limit int) ([]Warning, error) {
	return queryAll(s.db, func(rows *sql.Rows) (Warning, error) {
		var w Warning
		var first, last int64
		if err := rows.Scan(&w.Kind, &w.Subject, &first, &last, &w.Count, &w.Detail); err != nil {
			return Warning{}, fmt.Errorf("store: %w", err)
		}
		w.FirstAt, w.LastAt = fromUnix(first), fromUnix(last)
		return w, nil
	}, `SELECT kind, subject, first_at, last_at, count, detail
		FROM warnings ORDER BY relay, last_at DESC, rowid DESC LIMIT ?`, limit)
}
