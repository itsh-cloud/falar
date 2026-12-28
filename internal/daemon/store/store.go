// Package store is the daemon's local SQLite database: the verified chain
// and its pin, the record of this device's own links, sessions, message
// counters, the outbox, envelopes held for a sync, received messages,
// warnings, the records of envelopes this device signed and accepted, text
// held for a recipient's key, the acknowledgement queue, fetched peer keys,
// peer positions, and files waiting to be sent or to land.
package store

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"falar.dev/falar/internal/canonjson"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/project"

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
	// RecordRetention is how long the signed and accepted records keep an
	// envelope after its sent_at.
	RecordRetention = 30 * 24 * time.Hour
	// AckQueueAge is how long an acknowledgement waits in the queue.
	AckQueueAge = 7 * 24 * time.Hour
	// SignedExpiry is how long a text message waits for its delivered
	// acknowledgement before its sender sees it as expired.
	SignedExpiry = 7 * 24 * time.Hour
	// HeldOutExpiry is how long text waits for its recipient's key.
	HeldOutExpiry = 7 * 24 * time.Hour
	// MaxHeldOut and MaxHeldOutBytes bound the text held per recipient.
	MaxHeldOut      = 256
	MaxHeldOutBytes = 16 << 20
	// OwedAfter and OwedWithin bound when an envelope from a peer makes it
	// owe an acknowledgement: from OwedAfter to OwedWithin after the owed
	// envelope's first post attempt.
	OwedAfter  = time.Hour
	OwedWithin = 6 * 24 * time.Hour
)

// Lanes: each has its own counter and outgoing queue per device.
const (
	LaneText    = "text"
	LaneControl = "control"
)

// Forms of a signed or accepted envelope.
const (
	FormText         = "text"
	FormAnnouncement = "announcement"
	FormAck          = "ack"
)

// Meta keys of the detection state. Uptimes are decimal seconds, times
// decimal unix seconds.
const (
	MetaSentSince       = "sent_since"
	MetaProcessUptime   = "process_uptime"
	MetaReachableUptime = "reachable_uptime"
	MetaRelayAnsweredAt = "relay_answered_at"
	MetaIsolationSince  = "isolation_since"
	MetaAnnounceSeq     = "announce_seq"
	// MetaConfirmFromSeq is the chain seq when migration 2 ran: own links
	// up to it were accepted before peers reported positions.
	MetaConfirmFromSeq = "confirm_from_seq"
	// MetaTokenRefused is the device token the relay refused: its
	// TokenMark, a space, and the time of its first refusal.
	MetaTokenRefused = "token_refused"
)

var (
	ErrHeldFull       = errors.New("store: held envelopes at their limit")
	ErrHeldOutFull    = errors.New("store: text held for this recipient at its limit")
	ErrSeen           = errors.New("store: envelope already seen")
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
	fresh := v == 0
	for i := v; i < len(migrations); i++ {
		err := s.tx(func(tx *sql.Tx) error {
			if _, err := tx.Exec(migrations[i]); err != nil {
				return err
			}
			// The margin on sent_since covers envelopes signed before the
			// upgrade; a database this open created has none.
			if fresh && i == sentSinceMigration {
				if _, err := tx.Exec("UPDATE meta SET value = CAST(unixepoch() AS TEXT) WHERE key = ?", MetaSentSince); err != nil {
					return err
				}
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

// conn is what *sql.DB and *sql.Tx share, for queries that run in or out
// of a transaction.
type conn interface {
	Exec(string, ...any) (sql.Result, error)
	Query(string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
}

// queryAll runs query and turns each row into a T with scan, whose errors
// are returned as they are.
func queryAll[T any](q conn, scan func(*sql.Rows) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.Query(query, args...)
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

func fromNullUnix(n sql.NullInt64) time.Time {
	if !n.Valid {
		return time.Time{}
	}
	return fromUnix(n.Int64)
}

func sigHash(b []byte) (envelope.SigHash, error) {
	var h envelope.SigHash
	if len(b) != len(h) {
		return h, fmt.Errorf("store: stored sig_hash is %d bytes", len(b))
	}
	return envelope.SigHash(b), nil
}

func parseID(s string) (devicekey.ID, error) {
	id, err := devicekey.ParseID(s)
	if err != nil {
		return devicekey.ID{}, fmt.Errorf("store: stored device ID %q: %w", s, err)
	}
	return id, nil
}

func scanDeviceID(rows *sql.Rows) (devicekey.ID, error) {
	var s string
	if err := rows.Scan(&s); err != nil {
		return devicekey.ID{}, fmt.Errorf("store: %w", err)
	}
	return parseID(s)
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
// uploaded. It refuses as CheckOwnLink does, so the device never signs two
// links at one seq.
func (s *Store) RecordOwnLink(seq uint64, l chain.Link) error {
	return s.RecordOwnLinkMeta(seq, l, nil)
}

// RecordOwnLinkMeta records l as RecordOwnLink does and, in the same
// transaction, sets each key of set.
func (s *Store) RecordOwnLinkMeta(seq uint64, l chain.Link, set map[string]string) error {
	b, err := encodeLink(l)
	if err != nil {
		return err
	}
	h := l.Hash()
	return s.tx(func(tx *sql.Tx) error {
		if err := ownLinkFree(tx, seq); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO own_links (seq, hash, link, status) VALUES (?, ?, ?, 'pending')", seq, h[:], b); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		for k, v := range set {
			if _, err := tx.Exec(upsertMeta, k, v); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		return nil
	})
}

// CheckOwnLink reports why an own link at seq cannot be recorded now: while
// another own link is pending or refused, and when one was already signed
// at seq.
func (s *Store) CheckOwnLink(seq uint64) error {
	return ownLinkFree(s.db, seq)
}

func ownLinkFree(q conn, seq uint64) error {
	var n int
	if err := q.QueryRow("SELECT count(*) FROM own_links WHERE status = 'pending'").Scan(&n); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if n > 0 {
		return ErrOwnLinkPending
	}
	if err := q.QueryRow("SELECT count(*) FROM own_links WHERE status = 'refused'").Scan(&n); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if n > 0 {
		return ErrOwnLinkRefused
	}
	if err := q.QueryRow("SELECT count(*) FROM own_links WHERE seq = ?", seq).Scan(&n); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if n > 0 {
		return fmt.Errorf("%w: %d", ErrOwnSeqUsed, seq)
	}
	return nil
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

// AcceptOwnLink marks the own link with hash h accepted and, in the same
// transaction, raises meta announce_seq to its seq.
func (s *Store) AcceptOwnLink(h chain.Hash) error {
	return s.tx(func(tx *sql.Tx) error {
		var seq int64
		err := tx.QueryRow("UPDATE own_links SET status = 'accepted' WHERE hash = ? RETURNING seq", h[:]).Scan(&seq)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoOwnLink
		}
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		_, err = tx.Exec(`INSERT INTO meta (key, value) VALUES (?1, CAST(?2 AS TEXT))
			ON CONFLICT (key) DO UPDATE SET value = CAST(max(CAST(value AS INTEGER), ?2) AS TEXT)`, MetaAnnounceSeq, seq)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return nil
	})
}

// OwnLink is a link this device signed, as its record holds it.
type OwnLink struct {
	Seq    uint64
	Link   chain.Link
	Status OwnStatus
}

// OwnLinks returns the own link record in seq order.
func (s *Store) OwnLinks() ([]OwnLink, error) {
	return queryAll(s.db, func(rows *sql.Rows) (OwnLink, error) {
		var o OwnLink
		var b []byte
		var st string
		if err := rows.Scan(&o.Seq, &b, &st); err != nil {
			return OwnLink{}, fmt.Errorf("store: %w", err)
		}
		l, err := decodeLink(b)
		if err != nil {
			return OwnLink{}, err
		}
		o.Link, o.Status = l, OwnStatus(st)
		return o, nil
	}, "SELECT seq, link, status FROM own_links ORDER BY seq")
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

// PinWithOwnLink stores links as the whole chain of a store that holds no
// chain yet, pins its last link, and records l, which this device signed at
// seq, as a pending own link, in one transaction. In the same transaction it
// sets each key of set and deletes each key of del. A device that recovers
// signs its first own link on top of a chain it never pinned, so the pin and
// that link are recorded together.
func (s *Store) PinWithOwnLink(links []chain.Link, pin chain.Pin, seq uint64, l chain.Link, set map[string]string, del []string) error {
	if len(links) == 0 || pin.Seq != uint64(len(links))-1 {
		return fmt.Errorf("%w: pin %d does not name the last link", ErrChainGap, pin.Seq)
	}
	p, err := json.Marshal(pinRecord(pin))
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	own, err := encodeLink(l)
	if err != nil {
		return err
	}
	h := l.Hash()
	return s.tx(func(tx *sql.Tx) error {
		var n uint64
		if err := tx.QueryRow("SELECT count(*) FROM chain_links").Scan(&n); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n != 0 {
			return fmt.Errorf("%w: %d links stored", ErrChainGap, n)
		}
		var mine int
		if err := tx.QueryRow("SELECT count(*) FROM own_links WHERE status IN ('pending', 'refused') OR seq = ?", seq).Scan(&mine); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if mine > 0 {
			return fmt.Errorf("%w: %d", ErrOwnSeqUsed, seq)
		}
		for i, l := range links {
			b, err := encodeLink(l)
			if err != nil {
				return err
			}
			if _, err := tx.Exec("INSERT INTO chain_links (seq, link) VALUES (?, ?)", i, b); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		if _, err := tx.Exec(upsertMeta, metaPin, string(p)); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if _, err := tx.Exec("INSERT INTO own_links (seq, hash, link, status) VALUES (?, ?, ?, 'pending')", seq, h[:], own); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		for k, v := range set {
			if _, err := tx.Exec(upsertMeta, k, v); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		for _, k := range del {
			if _, err := tx.Exec("DELETE FROM meta WHERE key = ?", k); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		return nil
	})
}

// Session is a harness session registered with this daemon. HarnessPID
// is the process whose exit ends it, 0 when none is known.
type Session struct {
	ID               string
	HarnessPID       int
	Harness          string
	Workdir          string
	Name             string
	Status           string
	LastActive       time.Time
	EndedAt          time.Time // zero while the session is live
	HarnessSessionID string
	HookSeenAt       time.Time // zero until a hook from the session arrived
	CodexHome        string
	PermissionMode   string
	// Dir is the directory the name came from, cleaned and with symlinks
	// resolved; empty when it is not known.
	Dir string
	// MCPPID is the falar mcp that registered last. The start times tell
	// a process from a later one with its PID; 0 is unknown.
	HarnessStart int64
	MCPPID       int
	MCPStart     int64
	// UserEnded marks an ended session that the user ended while its
	// harness ran.
	UserEnded bool
	// Projects is set once a falar mcp that knows project messages
	// registered.
	Projects bool
}

const sessionCols = "id, harness_pid, harness, workdir, name, status, last_active, ended_at, " +
	"harness_session_id, hook_seen_at, codex_home, permission_mode, dir, harness_start, mcp_pid, mcp_start, user_ended, projects"

func scanSession(row interface{ Scan(...any) error }) (Session, error) {
	var se Session
	var last int64
	var ended, hookSeen sql.NullInt64
	if err := row.Scan(&se.ID, &se.HarnessPID, &se.Harness, &se.Workdir, &se.Name, &se.Status, &last, &ended,
		&se.HarnessSessionID, &hookSeen, &se.CodexHome, &se.PermissionMode, &se.Dir,
		&se.HarnessStart, &se.MCPPID, &se.MCPStart, &se.UserEnded, &se.Projects); err != nil {
		return Session{}, err
	}
	se.LastActive = fromUnix(last)
	se.EndedAt = fromNullUnix(ended)
	se.HookSeenAt = fromNullUnix(hookSeen)
	return se, nil
}

func nullTime(t time.Time) sql.NullInt64 {
	return sql.NullInt64{Int64: unix(t), Valid: !t.IsZero()}
}

// UpsertSession creates or replaces the session with se.ID.
func (s *Store) UpsertSession(se Session) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO sessions (`+sessionCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET harness_pid = excluded.harness_pid, harness = excluded.harness,
		workdir = excluded.workdir, name = excluded.name, status = excluded.status,
		last_active = excluded.last_active, ended_at = excluded.ended_at,
		harness_session_id = excluded.harness_session_id, hook_seen_at = excluded.hook_seen_at,
		codex_home = excluded.codex_home, permission_mode = excluded.permission_mode, dir = excluded.dir,
		harness_start = excluded.harness_start, mcp_pid = excluded.mcp_pid, mcp_start = excluded.mcp_start,
		user_ended = excluded.user_ended, projects = excluded.projects`,
			se.ID, se.HarnessPID, se.Harness, se.Workdir, se.Name, se.Status, unix(se.LastActive), nullTime(se.EndedAt),
			se.HarnessSessionID, nullTime(se.HookSeenAt), se.CodexHome, se.PermissionMode, se.Dir,
			se.HarnessStart, se.MCPPID, se.MCPStart, se.UserEnded, se.Projects); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return keepHidden(tx, se.ID)
	})
}

// TouchSession sets the status and last activity of the session id and
// returns it, or reports that no live session has that ID.
func (s *Store) TouchSession(id, status string, at time.Time) (Session, bool, error) {
	return scanOneSession(s.db.QueryRow("UPDATE sessions SET status = ?, last_active = ? WHERE id = ? AND ended_at IS NULL RETURNING "+sessionCols,
		status, unix(at), id))
}

func (s *Store) oneSession(where string, args ...any) (Session, bool, error) {
	return scanOneSession(s.db.QueryRow("SELECT "+sessionCols+" FROM sessions WHERE "+where, args...))
}

func scanOneSession(row *sql.Row) (Session, bool, error) {
	se, err := scanSession(row)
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

// LiveSessionByHarnessID returns the live session of harness with the
// harness session ID id.
func (s *Store) LiveSessionByHarnessID(harness, id string) (Session, bool, error) {
	return s.oneSession("harness = ? AND harness_session_id = ? AND ended_at IS NULL ORDER BY last_active DESC, id LIMIT 1", harness, id)
}

// EndedSessionByHarnessID returns the session of harness with the harness
// session ID id that ended last.
func (s *Store) EndedSessionByHarnessID(harness, id string) (Session, bool, error) {
	return s.oneSession("harness = ? AND harness_session_id = ? AND ended_at IS NOT NULL ORDER BY ended_at DESC, id LIMIT 1", harness, id)
}

// UserEndedSession reports whether the user ended a session of the harness
// process pid that started at start.
func (s *Store) UserEndedSession(pid int, start int64) (bool, error) {
	_, ok, err := s.oneSession("harness_pid = ? AND harness_start = ? AND user_ended = 1 LIMIT 1", pid, start)
	return ok, err
}

// UserEndedSessions returns the sessions the user ended, ordered by ID.
func (s *Store) UserEndedSessions() ([]Session, error) { return s.sessions("user_ended = 1") }

// ListSessions returns the live sessions ordered by ID.
func (s *Store) ListSessions() ([]Session, error) { return s.sessions("ended_at IS NULL") }

// SessionsSince returns the sessions that are live or ended at or after at.
func (s *Store) SessionsSince(at time.Time) ([]Session, error) {
	return s.sessions("ended_at IS NULL OR ended_at >= ?", unix(at))
}

func (s *Store) sessions(where string, args ...any) ([]Session, error) {
	return queryAll(s.db, func(rows *sql.Rows) (Session, error) {
		se, err := scanSession(rows)
		if err != nil {
			return Session{}, fmt.Errorf("store: %w", err)
		}
		return se, nil
	}, "SELECT "+sessionCols+" FROM sessions WHERE "+where+" ORDER BY id", args...)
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
	Lane      string
	Counter   uint64
	Envelope  envelope.Envelope
	CreatedAt time.Time
	Attempts  int
	NextTry   time.Time
}

// Tx is a write transaction for the send path: the counter an envelope is
// sealed with and its outbox row commit together or not at all.
type Tx struct {
	tx      *sql.Tx
	cleared bool // held text was deleted or cleared
}

// Update runs fn in one transaction, committed when fn returns nil. When
// the transaction deleted or cleared held text, it then checkpoints, as
// TakeRead does, so the text leaves the WAL too. A failed checkpoint is
// not reported; UpdateHeld reports it.
func (s *Store) Update(fn func(*Tx) error) error {
	err, _ := s.UpdateHeld(fn)
	return err
}

// UpdateHeld is Update that also returns the error of the checkpoint
// after the commit. err is the transaction's own result: the transaction
// has committed whatever checkpointErr is.
func (s *Store) UpdateHeld(fn func(*Tx) error) (err, checkpointErr error) {
	t := &Tx{}
	if err := s.tx(func(tx *sql.Tx) error { t.tx = tx; return fn(t) }); err != nil {
		return err, nil
	}
	if t.cleared {
		return nil, s.checkpoint()
	}
	return nil, nil
}

// NextOutCounter allocates the next counter for envelopes to peer in lane,
// starting at 1.
func (t *Tx) NextOutCounter(peer devicekey.ID, lane string) (uint64, error) {
	var n uint64
	err := t.tx.QueryRow(`INSERT INTO counters (peer, dir, lane, last) VALUES (?, 'out', ?, 1)
		ON CONFLICT (peer, dir, lane) DO UPDATE SET last = last + 1 RETURNING last`, peer.String(), lane).Scan(&n)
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
	_, err = t.tx.Exec(`INSERT INTO outbox (id, to_device, to_session, lane, counter, envelope, created_at, attempts, next_try)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		o.ID, o.ToDevice.String(), o.ToSession, o.Lane, o.Counter, env, unix(o.CreatedAt), o.Attempts, unix(o.NextTry))
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// HasQueued reports whether the outbox holds a text envelope to device.
func (t *Tx) HasQueued(device devicekey.ID) (bool, error) {
	return hasQueued(t.tx, device, LaneText)
}

// HasQueued reports whether the outbox holds a text envelope to device.
func (s *Store) HasQueued(device devicekey.ID) (bool, error) {
	return hasQueued(s.db, device, LaneText)
}

// ControlPending reports whether the outbox holds a control envelope to to.
func (s *Store) ControlPending(to devicekey.ID) (bool, error) {
	return hasQueued(s.db, to, LaneControl)
}

func hasQueued(q conn, device devicekey.ID, lane string) (bool, error) {
	var n int
	if err := q.QueryRow("SELECT count(*) FROM outbox WHERE to_device = ? AND lane = ?", device.String(), lane).Scan(&n); err != nil {
		return false, fmt.Errorf("store: %w", err)
	}
	return n > 0, nil
}

// ReleaseOutCounter gives text counter n for peer back, only while n is
// still the latest one allocated, so a refused envelope leaves no gap for
// the recipient to report. Control counters are never released.
func (s *Store) ReleaseOutCounter(peer devicekey.ID, n uint64) error {
	return s.exec("UPDATE counters SET last = last - 1 WHERE peer = ? AND dir = 'out' AND lane = 'text' AND last = ?", peer.String(), n)
}

// CheckInCounter records counter n received from peer in lane and returns
// how many counters were skipped since the highest one seen. Counters at or
// below that one return 0.
func (s *Store) CheckInCounter(peer devicekey.ID, lane string, n uint64) (uint64, error) {
	var gap uint64
	err := s.tx(func(tx *sql.Tx) error {
		var last uint64
		err := tx.QueryRow("SELECT last FROM counters WHERE peer = ? AND dir = 'in' AND lane = ?", peer.String(), lane).Scan(&last)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: %w", err)
		}
		if n <= last {
			return nil
		}
		gap = n - last - 1
		_, err = tx.Exec(`INSERT INTO counters (peer, dir, lane, last) VALUES (?, 'in', ?, ?)
			ON CONFLICT (peer, dir, lane) DO UPDATE SET last = excluded.last`, peer.String(), lane, n)
		return err
	})
	if err != nil {
		return 0, err
	}
	return gap, nil
}

// DueOut returns, for each recipient device and lane, the oldest queued
// envelope if it is due at now. A later envelope in the same lane is never
// returned before the ones queued ahead of it are gone, so sends never
// overtake, and a head waiting in one lane never holds up the other.
func (s *Store) DueOut(now time.Time) ([]Outgoing, error) {
	return queryAll(s.db, func(rows *sql.Rows) (Outgoing, error) {
		var o Outgoing
		var to string
		var env []byte
		var created, next int64
		err := rows.Scan(&o.ID, &to, &o.ToSession, &o.Lane, &o.Counter, &env, &created, &o.Attempts, &next)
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
	}, `SELECT id, to_device, to_session, lane, counter, envelope, created_at, attempts, next_try
		FROM outbox o
		WHERE counter = (SELECT min(counter) FROM outbox WHERE to_device = o.to_device AND lane = o.lane) AND next_try <= ?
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

// MarkDue makes the envelopes ids of both outboxes due at now.
func (s *Store) MarkDue(ids []string, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	return s.Update(func(tx *Tx) error {
		for _, id := range ids {
			for _, table := range []string{"outbox", "xlink_outbox"} {
				if _, err := tx.tx.Exec("UPDATE "+table+" SET next_try = min(next_try, ?) WHERE id = ?", unix(now), id); err != nil {
					return fmt.Errorf("store: %w", err)
				}
			}
		}
		return nil
	})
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
	return queryAll(s.db, scanDeviceID, "SELECT DISTINCT sender FROM held ORDER BY sender")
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
// and names the row for TakeRead. A message over a link has Link, its link
// ID, and no sessions or device. One over a project has Project, its ID, How,
// Others, and in FromSession and FromName its sender as the other side names
// it.
type Incoming struct {
	Row         int64
	ID          string
	Link        string
	ToSession   string
	FromSession string
	FromDevice  devicekey.ID
	SentAt      time.Time
	ReceivedAt  time.Time
	Text        string
	SigHash     envelope.SigHash // of the envelope that carried it
	Refs        []filecrypt.Ref  // files StoreIn stores with the message
	Files       []InFile         // the message's files as Unread reads them

	Project  string
	How      string
	Others   int
	FromName string
}

// markSeen records (from, id) as seen until expires and reports whether it
// was new.
func markSeen(tx *sql.Tx, from devicekey.ID, id string, expires time.Time) (bool, error) {
	r, err := tx.Exec("INSERT INTO seen (from_device, id, expires_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
		from.String(), id, unix(expires))
	if err != nil {
		return false, fmt.Errorf("store: %w", err)
	}
	n, err := r.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: %w", err)
	}
	return n > 0, nil
}

func recordAccepted(tx *sql.Tx, from devicekey.ID, id, lane, form string, sentAt time.Time, h envelope.SigHash) error {
	_, err := tx.Exec(`INSERT INTO accepted (from_device, id, lane, form, sent_at, sig_hash) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT DO NOTHING`, from.String(), id, lane, form, unix(sentAt), h[:])
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

func queueAck(tx *sql.Tx, a envelope.Ack, queuedAt time.Time) error {
	_, err := tx.Exec(`INSERT INTO ack_out (to_device, id, sent_at, kind, sig_hash, queued_at) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT DO NOTHING`, a.FromDevice.String(), a.ID, unix(a.SentAt), string(a.Kind), a.SigHash[:], unix(queuedAt))
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// StoreIn stores m unless (m.FromDevice, m.ID) was seen before, and reports
// whether it did. The ID stays seen until m.SentAt + envelope.Freshness,
// after which the freshness check refuses the envelope anyway. A stored
// message is recorded as accepted and its delivered acknowledgement queued.
func (s *Store) StoreIn(m Incoming) (bool, error) {
	stored := false
	err := s.tx(func(tx *sql.Tx) error {
		fresh, err := markSeen(tx, m.FromDevice, m.ID, m.SentAt.Add(envelope.Freshness))
		if err != nil || !fresh {
			return err
		}
		r, err := tx.Exec(`INSERT INTO inbox (id, to_session, from_session, from_device, sent_at, received_at, text, sig_hash)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			m.ID, m.ToSession, m.FromSession, m.FromDevice.String(), unix(m.SentAt), unix(m.ReceivedAt), m.Text, m.SigHash[:])
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if len(m.Refs) > 0 {
			row, err := r.LastInsertId()
			if err != nil {
				return fmt.Errorf("store: %w", err)
			}
			if err := storeInFiles(tx, row, m.Refs, m.ReceivedAt); err != nil {
				return err
			}
		}
		if err := recordAccepted(tx, m.FromDevice, m.ID, LaneText, FormText, m.SentAt, m.SigHash); err != nil {
			return err
		}
		ack := envelope.Ack{FromDevice: m.FromDevice, ID: m.ID, SentAt: m.SentAt, Kind: envelope.AckDelivered, SigHash: m.SigHash}
		if err := queueAck(tx, ack, m.ReceivedAt); err != nil {
			return err
		}
		stored = true
		return nil
	})
	return stored, err
}

// readableInbox selects cols from the unread messages of session ?1 as
// inbox i: its own messages, and the messages of the links whose session
// name it holds while it is live and in the link's directory, as long as
// the link has not ended, and the messages of projects under the keys in the
// JSON list ?2 (ProjectKey). A sender session's messages, or a link's, are
// readable up to its first message with a pending file. Unread,
// UnreadCount, UnreadHeaders, ReadableUnreadRows and WakeableUnreadRows
// share it. The first pending row is found once per sender, so the cost
// grows with the rows, not with their square. The rows of links are
// asked for as not empty too, which their index needs: without an index for
// each part every query reads the whole inbox.
func readableInbox(cols string) string {
	return `WITH held AS (SELECT x.id FROM xlinks x JOIN sessions s ON s.name = x.session_name AND s.dir = x.workdir AND s.dir != ''
		AND s.ended_at IS NULL WHERE s.id = ?1 AND x.state != 'ended'),
	first_pending AS (SELECT p.from_device, p.from_session, p.link_id, min(p.row) AS r
		FROM inbox_files f JOIN inbox p ON p.row = f.row
		WHERE f.state = 'pending' AND (p.to_session = ?1 OR p.link_id IN (SELECT id FROM held) OR ` + projectRows("p") + `) GROUP BY 1, 2, 3)
	SELECT ` + cols + ` FROM inbox i LEFT JOIN first_pending fp
		ON fp.from_device = i.from_device AND fp.from_session = i.from_session AND fp.link_id = i.link_id
	WHERE (i.to_session = ?1 AND i.link_id = '' OR i.link_id != '' AND i.link_id IN (SELECT id FROM held) OR ` + projectRows("i") + `) AND (fp.r IS NULL OR i.row < fp.r)`
}

// parseFrom parses the stored from_device of an inbox row, which is empty
// for a row of a link or a project.
func parseFrom(link, from string) (devicekey.ID, error) {
	if link != "" {
		return devicekey.ID{}, nil
	}
	return parseID(from)
}

// Unread returns up to limit unread messages for session, oldest first,
// with their files. projects are the ProjectKeys the session reads; without
// any, no message of a project is returned, here and below.
func (s *Store) Unread(session string, limit int, projects ...string) ([]Incoming, error) {
	ms, err := queryAll(s.db, func(rows *sql.Rows) (Incoming, error) {
		var m Incoming
		var from string
		var sent, received int64
		err := rows.Scan(&m.Row, &m.ID, &m.Link, &m.ToSession, &m.FromSession, &from, &sent, &received, &m.Text,
			&m.Project, &m.How, &m.Others, &m.FromName)
		if err != nil {
			return Incoming{}, fmt.Errorf("store: %w", err)
		}
		if m.FromDevice, err = parseFrom(m.Link+m.Project, from); err != nil {
			return Incoming{}, err
		}
		m.SentAt, m.ReceivedAt = fromUnix(sent), fromUnix(received)
		return m, nil
	}, readableInbox("i.row, i.id, i.link_id, i.to_session, i.from_session, i.from_device, i.sent_at, i.received_at, i.text, i.project_id, i.how, i.others, i.from_name")+
		" ORDER BY i.row LIMIT ?3", session, projectKeys(projects), limit)
	if err != nil {
		return nil, err
	}
	for i := range ms {
		if ms[i].Files, err = s.inFiles(ms[i].Row); err != nil {
			return nil, err
		}
	}
	return ms, nil
}

// InHeader is what a hook shows of an unread message: its sender or its
// link, its size in bytes and how many files it has, never its text.
type InHeader struct {
	Row         int64
	ID          string
	Link        string
	FromSession string
	FromDevice  devicekey.ID
	SentAt      time.Time
	Bytes       int64
	Files       int

	Project string
	How     string
	Others  int
}

// UnreadHeaders returns the headers of the unread messages of session,
// oldest first.
func (s *Store) UnreadHeaders(session string, projects ...string) ([]InHeader, error) {
	return queryAll(s.db, func(rows *sql.Rows) (InHeader, error) {
		var h InHeader
		var from string
		var sent int64
		if err := rows.Scan(&h.Row, &h.ID, &h.Link, &h.FromSession, &from, &sent, &h.Bytes, &h.Files,
			&h.Project, &h.How, &h.Others); err != nil {
			return InHeader{}, fmt.Errorf("store: %w", err)
		}
		var err error
		if h.FromDevice, err = parseFrom(h.Link+h.Project, from); err != nil {
			return InHeader{}, err
		}
		h.SentAt = fromUnix(sent)
		return h, nil
	}, readableInbox(`i.row, i.id, i.link_id, i.from_session, i.from_device, i.sent_at, length(CAST(i.text AS BLOB)),
		(SELECT count(*) FROM inbox_files f WHERE f.row = i.row), i.project_id, i.how, i.others`)+" ORDER BY i.row", session, projectKeys(projects))
}

// ReadableUnreadRows returns the rows of the unread messages of session,
// oldest first.
func (s *Store) ReadableUnreadRows(session string, projects ...string) ([]int64, error) {
	return s.rows(readableInbox("i.row")+" ORDER BY i.row", session, projectKeys(projects))
}

// WakeableUnreadRows is ReadableUnreadRows without the messages of links
// and projects whose wake is off, and without those to all of a project.
func (s *Store) WakeableUnreadRows(session string, projects ...string) ([]int64, error) {
	return s.rows(readableInbox("i.row")+
		" AND (i.link_id = '' OR i.link_id IN (SELECT id FROM xlinks WHERE wake = 1))"+
		" AND (i.project_id = '' OR i.how != 'all' AND i.project_id IN (SELECT id FROM projects WHERE wake = 1)) ORDER BY i.row",
		session, projectKeys(projects))
}

func (s *Store) rows(query string, args ...any) ([]int64, error) {
	return queryAll(s.db, func(rows *sql.Rows) (int64, error) {
		var r int64
		if err := rows.Scan(&r); err != nil {
			return 0, fmt.Errorf("store: %w", err)
		}
		return r, nil
	}, query, args...)
}

// TakeRead deletes the inbox rows once their messages were handed out,
// queues their read acknowledgements at now, a link row's in its link's
// queue while the link has not ended, and checkpoints so the text leaves
// the WAL too. Their IDs stay seen. Rows stored before the signed-envelope
// record existed carry no sig_hash and queue none. A project row is read for
// the sessions in projects, and stays while it is for others.
func (s *Store) TakeRead(rows []int64, now time.Time, projects ...string) error {
	err := s.tx(func(tx *sql.Tx) error {
		for _, r := range rows {
			_, err := tx.Exec(`INSERT INTO ack_out (to_device, id, sent_at, kind, sig_hash, queued_at)
				SELECT from_device, id, sent_at, 'read', sig_hash, ? FROM inbox WHERE row = ? AND sig_hash IS NOT NULL AND link_id = '' AND project_id = ''
				ON CONFLICT DO NOTHING`, unix(now), r)
			if err != nil {
				return fmt.Errorf("store: %w", err)
			}
			_, err = tx.Exec(`INSERT INTO xlink_ack_out (link_id, id, sent_at, kind, sig_hash, queued_at)
				SELECT i.link_id, i.id, i.sent_at, 'read', i.sig_hash, ? FROM inbox i JOIN xlinks x ON x.id = i.link_id
				WHERE i.row = ? AND i.sig_hash IS NOT NULL AND x.state != 'ended'
				ON CONFLICT DO NOTHING`, unix(now), r)
			if err != nil {
				return fmt.Errorf("store: %w", err)
			}
			_, err = tx.Exec(`INSERT INTO project_ack_out (project_id, member, id, sid, kind, sent_at, sig_hash, queued_at)
				SELECT i.project_id, i.project_member, i.id, r.sid, 'read', i.sent_at, i.sig_hash, ?3 FROM inbox i JOIN projects p ON p.id = i.project_id
				JOIN inbox_readers r ON r.row = i.row
				WHERE i.row = ?1 AND p.state != 'ended' AND `+readerIn+` ON CONFLICT DO NOTHING`, r, projectKeys(projects), unix(now))
			if err != nil {
				return fmt.Errorf("store: %w", err)
			}
			if _, err := tx.Exec("DELETE FROM inbox_readers AS r WHERE r.row = ?1 AND "+readerIn, r, projectKeys(projects)); err != nil {
				return fmt.Errorf("store: %w", err)
			}
			if _, err := tx.Exec("DELETE FROM inbox WHERE row = ?1 AND NOT EXISTS (SELECT 1 FROM inbox_readers r WHERE r.row = ?1)", r); err != nil {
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
func (s *Store) UnreadCount(session string, projects ...string) (int, error) {
	var n int
	if err := s.db.QueryRow(readableInbox("count(*)"), session, projectKeys(projects)).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return n, nil
}

// Purge deletes unread messages received more than UnreadRetention before
// now, seen IDs and held envelopes past their expiry, records past
// RecordRetention, and acknowledgements queued longer than AckQueueAge or
// to a device not in active. Held text past HeldOutExpiry loses its text
// and is deleted after RecordRetention, as are failed file sends. Links
// that ended LinkRetention before now go with all their rows, and link
// records past their window go (purgeLinks). It then checkpoints, so
// deleted text leaves the WAL.
func (s *Store) Purge(now time.Time, active []devicekey.ID) error {
	err := s.tx(func(tx *sql.Tx) error {
		if err := purgeLinks(tx, now); err != nil {
			return err
		}
		if err := purgeProjects(tx, now); err != nil {
			return err
		}
		for _, q := range []struct {
			sql string
			arg int64
		}{
			{"DELETE FROM inbox WHERE received_at < ?", unix(now.Add(-UnreadRetention))},
			{"DELETE FROM seen WHERE expires_at < ?", unix(now)},
			{"DELETE FROM held WHERE until < ?", unix(now)},
			{"DELETE FROM signed WHERE purge_at < ?", unix(now)},
			{"DELETE FROM accepted WHERE sent_at < ?", unix(now.Add(-RecordRetention))},
			{"DELETE FROM ack_out WHERE queued_at < ?", unix(now.Add(-AckQueueAge))},
			{expireHeldOut, unix(now.Add(-HeldOutExpiry))},
			{"DELETE FROM held_out WHERE created_at < ?", unix(now.Add(-RecordRetention))},
			{"DELETE FROM file_sends WHERE error IS NOT NULL AND created_at < ?", unix(now.Add(-RecordRetention))},
		} {
			if _, err := tx.Exec(q.sql, q.arg); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		targets, err := queryAll(tx, scanDeviceID, "SELECT DISTINCT to_device FROM ack_out")
		if err != nil {
			return err
		}
		for _, id := range targets {
			if slices.Contains(active, id) {
				continue
			}
			if _, err := tx.Exec("DELETE FROM ack_out WHERE to_device = ?", id.String()); err != nil {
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

// EvidenceKinds are the alarm kinds that rest on signed evidence of a
// misused key. They are listed before the other warnings, and eviction
// removes every other alarm before them.
var EvidenceKinds = []string{"ack_conflict", "bad_control", "key_squatted", "link_misbehaved", "link_unknown_key", "link_ack_conflict",
	"project_misbehaved", "project_unknown_key", "project_ack_conflict"}

// evidenceFirst orders evidence alarms before other rows.
var evidenceFirst = "kind IN ('" + strings.Join(EvidenceKinds, "', '") + "') DESC"

// RecordWarning counts an occurrence of kind for subject and reports
// whether it created the row. Relay-driven warnings, which an
// unauthenticated relay can cause at will, keep their MaxRelayWarnings most
// recent rows and evict only each other; alarms keep MaxWarnings, evidence
// alarms first. A kind is always recorded with the same class.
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
			(SELECT rowid FROM warnings WHERE relay = ? ORDER BY `+evidenceFirst+`, last_at DESC, rowid DESC LIMIT ?)`, relayDriven, relayDriven, limit)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return nil
	})
	return created, err
}

// Warnings returns up to limit warnings: evidence alarms, other alarms,
// then relay-driven warnings, each most recent first.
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
		FROM warnings ORDER BY relay, `+evidenceFirst+`, last_at DESC, rowid DESC LIMIT ?`, limit)
}

// WarningCount returns how many warnings are stored.
func (s *Store) WarningCount() (int, error) {
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM warnings").Scan(&n); err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return n, nil
}

// SentSince returns meta sent_since: the signed record is complete from
// then on.
func (s *Store) SentSince() (time.Time, error) {
	n, ok, err := s.metaInt(MetaSentSince)
	if err != nil {
		return time.Time{}, err
	}
	if !ok {
		return time.Time{}, errors.New("store: sent_since is not set")
	}
	return fromUnix(n), nil
}

// TokenMark is the refused-token mark of a device token: its hex SHA-256.
func TokenMark(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// TokenRefusal is a device token the relay refused.
type TokenRefusal struct {
	Mark string    // the token's TokenMark
	At   time.Time // the relay's first refusal of the token
}

// SetTokenRefused records that the relay refused token at at. A record of
// the same token keeps the time of its first refusal.
func (s *Store) SetTokenRefused(token string, at time.Time) error {
	mark := TokenMark(token)
	return s.exec(`INSERT INTO meta (key, value) VALUES (?1, ?2)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value WHERE substr(value, 1, ?3) != ?4`,
		MetaTokenRefused, mark+" "+strconv.FormatInt(at.Unix(), 10), len(mark), mark)
}

// TokenRefused returns the recorded refused token. Older builds wrote a
// bare mark, which is read with no time, or a value that is no mark, which
// is read as a refusal naming no token, so the next successful sync clears
// it.
func (s *Store) TokenRefused() (TokenRefusal, bool, error) {
	v, ok, err := s.GetMeta(MetaTokenRefused)
	if err != nil || !ok {
		return TokenRefusal{}, false, err
	}
	mark, at, _ := strings.Cut(v, " ")
	if b, err := hex.DecodeString(mark); err != nil || len(b) != sha256.Size {
		return TokenRefusal{}, true, nil
	}
	r := TokenRefusal{Mark: mark}
	if n, err := strconv.ParseInt(at, 10, 64); err == nil {
		r.At = fromUnix(n)
	}
	return r, true, nil
}

// metaInt returns the decimal integer stored under key.
func (s *Store) metaInt(key string) (int64, bool, error) {
	v, ok, err := s.GetMeta(key)
	if err != nil || !ok {
		return 0, false, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("store: stored %s: %w", key, err)
	}
	return n, true, nil
}

// ClearWarning removes the warning kind for subject.
func (s *Store) ClearWarning(kind, subject string) error {
	return s.exec("DELETE FROM warnings WHERE kind = ? AND subject = ?", kind, subject)
}

// SignedStatus is what the sender knows of an envelope it signed.
type SignedStatus string

const (
	SignedQueued    SignedStatus = "queued"
	SignedSent      SignedStatus = "sent"      // the relay accepted it
	SignedDelivered SignedStatus = "delivered" // acknowledged as stored, or an announcement acknowledged
	SignedRead      SignedStatus = "read"      // acknowledged as read
	SignedExpired   SignedStatus = "expired"   // no delivered acknowledgement within SignedExpiry
	SignedRefused   SignedStatus = "refused"   // the relay refused it
	// SignedHeld is listed for text held for its recipient's key, which is
	// not signed yet.
	SignedHeld SignedStatus = "held"
	// SignedUploading and SignedFailed are listed for a send with files that
	// is not sealed yet, and for one that failed before it was sealed. A
	// send queued behind one is listed as SignedQueued until it is sealed.
	SignedUploading SignedStatus = "uploading"
	SignedFailed    SignedStatus = "failed"
)

// statusFrom lists, for each status a row can move to, the statuses it may
// move from. A status only moves forward; expired and refused may still
// move to delivered or read.
var statusFrom = map[SignedStatus]string{
	SignedSent:      "'queued'",
	SignedExpired:   "'queued', 'sent'",
	SignedRefused:   "'queued', 'sent', 'expired'",
	SignedDelivered: "'queued', 'sent', 'expired', 'refused'",
	SignedRead:      "'queued', 'sent', 'expired', 'refused', 'delivered'",
}

// SignedRow records an envelope this device signed. Text held for its
// recipient's key and sends waiting in file_sends are listed with the same
// fields: SentAt is when they were held or queued, and they have no
// SigHash. Error is why a file send failed.
type SignedRow struct {
	ID          string
	Lane        string
	Form        string
	FromSession string
	Link        string // the link ID of a send over a link, which has no ToDevice or ToSession
	ToDevice    devicekey.ID
	ToSession   string
	SentAt      time.Time
	FirstPostAt time.Time // zero until a post attempt reached the relay
	SigHash     envelope.SigHash
	Status      SignedStatus
	DeliveredAt time.Time
	ReadAt      time.Time
	Error       string
}

// RecordSigned records r as queued, kept until RecordRetention after its
// SentAt. It belongs in the transaction that queues the envelope.
func (t *Tx) RecordSigned(r SignedRow) error {
	to := r.ToDevice.String()
	if r.Link != "" {
		to = ""
	}
	_, err := t.tx.Exec(`INSERT INTO signed (id, lane, form, from_session, to_device, to_session, sent_at, sig_hash, status, purge_at, link_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?)`,
		r.ID, r.Lane, r.Form, r.FromSession, to, r.ToSession, unix(r.SentAt), r.SigHash[:],
		unix(r.SentAt.Add(RecordRetention)), r.Link)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// advance moves the signed envelope id to st at at, if that is forward.
func advance(q conn, id string, st SignedStatus, at time.Time) error {
	from, ok := statusFrom[st]
	if !ok {
		return fmt.Errorf("store: a signed envelope cannot move to status %q", st)
	}
	_, err := q.Exec(`UPDATE signed SET status = ?1,
		delivered_at = CASE WHEN ?1 IN ('delivered', 'read') THEN coalesce(delivered_at, ?2) ELSE delivered_at END,
		read_at = CASE WHEN ?1 = 'read' THEN ?2 ELSE read_at END
		WHERE id = ?3 AND status IN (`+from+`)`, string(st), unix(at), id)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// SetSignedStatus moves the signed envelope id to st at at, only forward.
// A move backward, or for an ID not recorded, changes nothing.
func (s *Store) SetSignedStatus(id string, st SignedStatus, at time.Time) error {
	return advance(s.db, id, st, at)
}

// MarkPostAttempt sets first_post_at of the signed envelope id to at unless
// it is already set.
func (s *Store) MarkPostAttempt(id string, at time.Time) error {
	return s.exec("UPDATE signed SET first_post_at = ? WHERE id = ? AND first_post_at IS NULL", unix(at), id)
}

// ExpireSigned marks text messages with no delivered acknowledgement
// SignedExpiry after their sent_at as expired.
func (s *Store) ExpireSigned(now time.Time) error {
	return s.exec("UPDATE signed SET status = 'expired' WHERE form = 'text' AND status IN ('queued', 'sent') AND sent_at < ?",
		unix(now.Add(-SignedExpiry)))
}

// signedUnion lists signed text, held text and file sends in the columns
// of scanSigned, filtered by one column of all three tables.
const signedUnion = `SELECT id, lane, form, from_session, link_id, to_device, to_session, sent_at, first_post_at, sig_hash, status, delivered_at, read_at, NULL
		FROM signed WHERE form = 'text' AND %[1]s = ?1
	UNION ALL
	SELECT id, 'text', 'text', from_session, '', to_device, to_session, created_at, NULL, NULL, status, NULL, NULL, NULL
		FROM held_out WHERE %[1]s = ?1
	UNION ALL
	SELECT id, 'text', 'text', from_session, link_id, to_device, to_session, created_at, NULL, NULL,
		CASE WHEN error IS NOT NULL THEN 'failed' WHEN EXISTS (SELECT 1 FROM out_files o WHERE o.id = file_sends.id) THEN 'uploading' ELSE 'queued' END,
		NULL, NULL, error
		FROM file_sends WHERE %[1]s = ?1`

func scanSigned(rows *sql.Rows) (SignedRow, error) {
	var r SignedRow
	var to string
	var sent int64
	var posted, delivered, read sql.NullInt64
	var h []byte
	var fail sql.NullString
	err := rows.Scan(&r.ID, &r.Lane, &r.Form, &r.FromSession, &r.Link, &to, &r.ToSession, &sent, &posted, &h, &r.Status, &delivered, &read, &fail)
	if err != nil {
		return SignedRow{}, fmt.Errorf("store: %w", err)
	}
	if r.ToDevice, err = parseFrom(r.Link, to); err != nil {
		return SignedRow{}, err
	}
	if h != nil {
		if r.SigHash, err = sigHash(h); err != nil {
			return SignedRow{}, err
		}
	}
	r.SentAt, r.FirstPostAt = fromUnix(sent), fromNullUnix(posted)
	r.DeliveredAt, r.ReadAt, r.Error = fromNullUnix(delivered), fromNullUnix(read), fail.String
	return r, nil
}

// Signed returns up to limit text messages sent from session fromSession,
// signed, held or waiting in file_sends, newest first.
func (s *Store) Signed(fromSession string, limit int) ([]SignedRow, error) {
	return queryAll(s.db, scanSigned, fmt.Sprintf(signedUnion, "from_session")+" ORDER BY sent_at DESC, id LIMIT ?2", fromSession, limit)
}

// SignedByID returns the text message id, signed, held or waiting in
// file_sends, or the control envelope id.
func (s *Store) SignedByID(id string) (SignedRow, bool, error) {
	rows, err := queryAll(s.db, scanSigned, fmt.Sprintf(signedUnion, "id")+
		` UNION ALL SELECT id, lane, form, from_session, link_id, to_device, to_session, sent_at, first_post_at, sig_hash, status, delivered_at, read_at, NULL
		FROM signed WHERE form != 'text' AND id = ?1`, id)
	if err != nil || len(rows) == 0 {
		return SignedRow{}, false, err
	}
	return rows[0], true, nil
}

// HeldOut is text held unsealed until its recipient's key can be used.
type HeldOut struct {
	ID          string
	FromSession string
	ToDevice    devicekey.ID
	ToSession   string
	Text        string // empty once expired
	CreatedAt   time.Time
	Reason      string // HeldKeyAge or HeldKeyUnavailable
	Status      string // HeldOutHeld or HeldOutExpired
}

// Reasons text is held, and the states of held text.
const (
	HeldKeyAge         = "key_age"         // the recipient's key is overdue for rotation
	HeldKeyUnavailable = "key_unavailable" // the recipient's current key cannot be fetched yet
	HeldOutHeld        = "held"
	HeldOutExpired     = "expired"
)

// HoldOut holds h. It refuses with ErrHeldOutFull once MaxHeldOut messages
// or MaxHeldOutBytes of text are held for h.ToDevice.
func (t *Tx) HoldOut(h HeldOut) error {
	n, size, err := heldCount(t.tx, h.ToDevice)
	if err != nil {
		return err
	}
	if n >= MaxHeldOut || size+int64(len(h.Text)) > MaxHeldOutBytes {
		return ErrHeldOutFull
	}
	_, err = t.tx.Exec(`INSERT INTO held_out (id, from_session, to_device, to_session, text, created_at, reason, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'held')`,
		h.ID, h.FromSession, h.ToDevice.String(), h.ToSession, h.Text, unix(h.CreatedAt), h.Reason)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// TakeHeldOut removes and returns the text still held for to, oldest first.
func (t *Tx) TakeHeldOut(to devicekey.ID) ([]HeldOut, error) {
	held, err := queryAll(t.tx, func(rows *sql.Rows) (HeldOut, error) {
		var h HeldOut
		var dev string
		var created int64
		err := rows.Scan(&h.ID, &h.FromSession, &dev, &h.ToSession, &h.Text, &created, &h.Reason, &h.Status)
		if err != nil {
			return HeldOut{}, fmt.Errorf("store: %w", err)
		}
		if h.ToDevice, err = parseID(dev); err != nil {
			return HeldOut{}, err
		}
		h.CreatedAt = fromUnix(created)
		return h, nil
	}, `SELECT id, from_session, to_device, to_session, text, created_at, reason, status
		FROM held_out WHERE to_device = ? AND status = 'held' ORDER BY created_at, rowid`, to.String())
	if err != nil {
		return nil, err
	}
	for _, h := range held {
		if err := t.DropHeldOut(h.ID); err != nil {
			return nil, err
		}
	}
	return held, nil
}

// ExpireHeldOut expires the text held longer than HeldOutExpiry before now,
// so the send path never seals it or queues behind it.
func (t *Tx) ExpireHeldOut(now time.Time) error {
	res, err := t.tx.Exec(expireHeldOut, unix(now.Add(-HeldOutExpiry)))
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		t.cleared = true
	}
	return nil
}

const expireHeldOut = "UPDATE held_out SET text = '', status = 'expired' WHERE status = 'held' AND created_at < ?"

// DropHeldOut removes the held text id.
func (t *Tx) DropHeldOut(id string) error {
	if _, err := t.tx.Exec("DELETE FROM held_out WHERE id = ?", id); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	t.cleared = true
	return nil
}

// HeldCount returns how many messages, and how many bytes of text, are held
// for to.
func (s *Store) HeldCount(to devicekey.ID) (int, int64, error) {
	return heldCount(s.db, to)
}

func heldCount(q conn, to devicekey.ID) (int, int64, error) {
	var n int
	var size int64
	err := q.QueryRow("SELECT count(*), coalesce(sum(length(CAST(text AS BLOB))), 0) FROM held_out WHERE to_device = ? AND status = 'held'",
		to.String()).Scan(&n, &size)
	if err != nil {
		return 0, 0, fmt.Errorf("store: %w", err)
	}
	return n, size, nil
}

// MaxQueuedBehind and MaxQueuedBehindBytes bound the text-only sends that
// wait behind sends with files, per recipient device, as MaxHeldOut and
// MaxHeldOutBytes bound held text.
const (
	MaxQueuedBehind      = MaxHeldOut
	MaxQueuedBehindBytes = MaxHeldOutBytes
)

// ErrQueuedBehindFull refuses a text-only send behind files once
// MaxQueuedBehind or MaxQueuedBehindBytes is reached for its recipient.
var ErrQueuedBehindFull = errors.New("store: text waiting behind files for this recipient at its limit")

// FileSend is a send with files, or a send queued behind one from the same
// session to the same recipient session or over the same link, waiting to
// be sealed. Error is set once it failed. A send over a link has Link and
// no ToDevice or ToSession.
type FileSend struct {
	ID          string
	FromSession string
	Link        string
	ToDevice    devicekey.ID
	ToSession   string
	Text        string
	CreatedAt   time.Time
	Error       string
	Files       []OutFile
}

// OutFile is one file of a FileSend: its reference without the blob ID,
// the name of its ciphertext in the spool, and the blob ID once uploaded.
type OutFile struct {
	Idx    int
	Name   string
	Size   int64
	SHA256 filecrypt.Hash
	Key    filecrypt.Key
	Spool  string
	BlobID string
}

// Ref is f's file reference.
func (f OutFile) Ref() filecrypt.Ref {
	return filecrypt.Ref{Name: f.Name, Size: f.Size, SHA256: f.SHA256, Key: f.Key, BlobID: f.BlobID}
}

// QueueFileSend adds f and its files. A text-only f is refused with
// ErrQueuedBehindFull once the limit of its recipient device, or of its
// link, is reached.
func (t *Tx) QueueFileSend(f FileSend) error {
	to, col, key := f.ToDevice.String(), "to_device", f.ToDevice.String()
	if f.Link != "" {
		to, col, key = "", "link_id", f.Link
	}
	if len(f.Files) == 0 {
		var n int
		var size int64
		err := t.tx.QueryRow(`SELECT count(*), coalesce(sum(length(CAST(text AS BLOB))), 0) FROM file_sends s
			WHERE `+col+` = ? AND link_id = ? AND error IS NULL AND NOT EXISTS (SELECT 1 FROM out_files o WHERE o.id = s.id)`,
			key, f.Link).Scan(&n, &size)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n >= MaxQueuedBehind || size+int64(len(f.Text)) > MaxQueuedBehindBytes {
			return ErrQueuedBehindFull
		}
	}
	_, err := t.tx.Exec(`INSERT INTO file_sends (id, from_session, to_device, to_session, text, created_at, link_id) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		f.ID, f.FromSession, to, f.ToSession, f.Text, unix(f.CreatedAt), f.Link)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	for _, o := range f.Files {
		_, err := t.tx.Exec(`INSERT INTO out_files (id, idx, name, size, sha256, key, spool) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			f.ID, o.Idx, o.Name, o.Size, o.SHA256[:], o.Key[:], o.Spool)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

// FileSendWaiting reports whether a send from session from to session to
// waits in file_sends, so a new send between them must queue behind it.
func (s *Store) FileSendWaiting(from, to string) (bool, error) {
	return s.fileSendWaiting("to_session = ? AND link_id = ''", from, to)
}

// LinkFileSendWaiting reports whether a send from session from over link
// waits in file_sends, so a new send over the link must queue behind it.
func (s *Store) LinkFileSendWaiting(from, link string) (bool, error) {
	return s.fileSendWaiting("link_id = ?", from, link)
}

func (s *Store) fileSendWaiting(pair, from, to string) (bool, error) {
	var n int
	err := s.db.QueryRow("SELECT count(*) FROM file_sends WHERE from_session = ? AND "+pair+" AND error IS NULL",
		from, to).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("store: %w", err)
	}
	return n > 0, nil
}

// FileSendHeads returns, for each pair of sending and recipient session,
// and each pair of sending session and link, the oldest send waiting in
// file_sends with its files, oldest first.
func (s *Store) FileSendHeads() ([]FileSend, error) {
	sends, err := queryAll(s.db, func(rows *sql.Rows) (FileSend, error) {
		var f FileSend
		var to string
		var created int64
		if err := rows.Scan(&f.ID, &f.FromSession, &f.Link, &to, &f.ToSession, &f.Text, &created); err != nil {
			return FileSend{}, fmt.Errorf("store: %w", err)
		}
		var err error
		if f.ToDevice, err = parseFrom(f.Link, to); err != nil {
			return FileSend{}, err
		}
		f.CreatedAt = fromUnix(created)
		return f, nil
	}, `SELECT id, from_session, link_id, to_device, to_session, text, created_at FROM file_sends f
		WHERE error IS NULL AND NOT EXISTS (SELECT 1 FROM file_sends p WHERE p.error IS NULL
			AND p.from_session = f.from_session AND p.to_session = f.to_session AND p.link_id = f.link_id AND p.rowid < f.rowid)
		ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	for i := range sends {
		if sends[i].Files, err = s.outFiles(sends[i].ID); err != nil {
			return nil, err
		}
	}
	return sends, nil
}

func (s *Store) outFiles(id string) ([]OutFile, error) {
	return queryAll(s.db, func(rows *sql.Rows) (OutFile, error) {
		var o OutFile
		var sum, key []byte
		var spool, blob sql.NullString
		if err := rows.Scan(&o.Idx, &o.Name, &o.Size, &sum, &key, &spool, &blob); err != nil {
			return OutFile{}, fmt.Errorf("store: %w", err)
		}
		if len(sum) != len(o.SHA256) || len(key) != len(o.Key) {
			return OutFile{}, errors.New("store: stored file reference is malformed")
		}
		o.SHA256, o.Key, o.Spool, o.BlobID = filecrypt.Hash(sum), filecrypt.Key(key), spool.String, blob.String
		return o, nil
	}, "SELECT idx, name, size, sha256, key, spool, blob_id FROM out_files WHERE id = ? ORDER BY idx", id)
}

// SetFileBlob records the blob ID file idx of send id was uploaded as.
func (s *Store) SetFileBlob(id string, idx int, blobID string) error {
	return s.exec("UPDATE out_files SET blob_id = ? WHERE id = ? AND idx = ?", blobID, id, idx)
}

// ClearFileBlobs forgets the uploads of the sends still waiting in
// file_sends, so their files are uploaded again.
func (s *Store) ClearFileBlobs() error {
	return s.exec("UPDATE out_files SET blob_id = NULL; DELETE FROM project_uploads")
}

// TakeFileSend removes the send id and its files, keys included, once it
// is sealed or moved to held text.
func (t *Tx) TakeFileSend(id string) error {
	if _, err := t.tx.Exec("DELETE FROM file_sends WHERE id = ?", id); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	t.cleared = true
	return nil
}

// FailFileSend marks the send id failed for reason, erases its text and
// removes its files, keys included.
func (t *Tx) FailFileSend(id, reason string) error {
	if _, err := t.tx.Exec("DELETE FROM out_files WHERE id = ?", id); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if _, err := t.tx.Exec("UPDATE file_sends SET error = ?, text = '' WHERE id = ?", reason, id); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	t.cleared = true
	return nil
}

// SpoolNames returns the spool names of the files still waiting to be
// sealed.
func (s *Store) SpoolNames() ([]string, error) {
	return queryAll(s.db, func(rows *sql.Rows) (string, error) {
		var n string
		if err := rows.Scan(&n); err != nil {
			return "", fmt.Errorf("store: %w", err)
		}
		return n, nil
	}, "SELECT spool FROM out_files WHERE spool IS NOT NULL UNION ALL SELECT spool FROM project_files")
}

// FileKeys counts the file keys kept at rest, sent and received.
func (s *Store) FileKeys() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT (SELECT count(*) FROM out_files WHERE key IS NOT NULL) + (SELECT count(*) FROM project_files) +
		(SELECT count(*) FROM inbox_files WHERE key IS NOT NULL)`).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return n, nil
}

// InFile is a received file as a reader sees it: Path is where it landed,
// or Error says why it did not.
type InFile struct {
	Name  string
	Size  int64
	Path  string
	Error string
}

// PendingFile is a received file waiting to land; one that came over a
// link has Link and no ToSession or FromDevice, and one over a project the
// same with Project and Member, the machine that sent it.
type PendingFile struct {
	Row        int64
	Link       string
	Project    string
	Member     project.MemberID
	ToSession  string
	FromDevice devicekey.ID
	ReceivedAt time.Time
	Attempts   int
	Ref        filecrypt.Ref
	Idx        int
	// LocalName is the name a landing chose before it linked the file, set
	// once a landing got that far.
	LocalName string
}

// storeInFiles stores refs as the files of inbox row, pending and due at
// now; a reference that names no blob fails at once.
func storeInFiles(tx *sql.Tx, row int64, refs []filecrypt.Ref, now time.Time) error {
	for i, r := range refs {
		state, key, fail := "pending", any(r.Key[:]), sql.NullString{}
		if r.BlobID == "" {
			state, key, fail = "failed", nil, sql.NullString{String: "the sender named no blob for this file", Valid: true}
		}
		_, err := tx.Exec(`INSERT INTO inbox_files (row, idx, name, size, sha256, key, blob_id, state, error, next_try)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, row, i, r.Name, r.Size, r.SHA256[:], key, r.BlobID, state, fail, unix(now))
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

func (s *Store) inFiles(row int64) ([]InFile, error) {
	return queryAll(s.db, func(rows *sql.Rows) (InFile, error) {
		var f InFile
		var path, fail sql.NullString
		if err := rows.Scan(&f.Name, &f.Size, &path, &fail); err != nil {
			return InFile{}, fmt.Errorf("store: %w", err)
		}
		f.Path, f.Error = path.String, fail.String
		return f, nil
	}, "SELECT name, size, path, error FROM inbox_files WHERE row = ? ORDER BY idx", row)
}

// PendingFiles returns the received files waiting to land that are due at
// now, in the order their messages arrived.
func (s *Store) PendingFiles(now time.Time) ([]PendingFile, error) {
	return queryAll(s.db, func(rows *sql.Rows) (PendingFile, error) {
		var p PendingFile
		var from, member string
		var received int64
		var sum, key []byte
		var local sql.NullString
		err := rows.Scan(&p.Row, &p.Idx, &p.Link, &p.Project, &member, &p.ToSession, &from, &received, &p.Attempts, &p.Ref.Name, &p.Ref.Size, &sum, &key, &p.Ref.BlobID, &local)
		if err != nil {
			return PendingFile{}, fmt.Errorf("store: %w", err)
		}
		if p.FromDevice, err = parseFrom(p.Link+p.Project, from); err != nil {
			return PendingFile{}, err
		}
		if p.Project != "" {
			if p.Member, err = project.ParseMemberID(member); err != nil {
				return PendingFile{}, fmt.Errorf("store: %w", err)
			}
		}
		if len(sum) != len(p.Ref.SHA256) || len(key) != len(p.Ref.Key) {
			return PendingFile{}, errors.New("store: stored file reference is malformed")
		}
		p.Ref.SHA256, p.Ref.Key, p.ReceivedAt, p.LocalName = filecrypt.Hash(sum), filecrypt.Key(key), fromUnix(received), local.String
		return p, nil
	}, `SELECT f.row, f.idx, i.link_id, i.project_id, i.project_member, i.to_session, i.from_device, i.received_at, f.attempts, f.name, f.size, f.sha256, f.key, f.blob_id, f.local_name
		FROM inbox_files f JOIN inbox i ON i.row = f.row
		WHERE f.state = 'pending' AND f.next_try <= ?
		ORDER BY f.row, f.idx`, unix(now))
}

// RetryFile counts a failed fetch of file idx of inbox row and sets when
// it is tried next.
func (s *Store) RetryFile(row int64, idx int, next time.Time) error {
	return s.exec("UPDATE inbox_files SET attempts = attempts + 1, next_try = ? WHERE row = ? AND idx = ? AND state = 'pending'",
		unix(next), row, idx)
}

// MarkFileDue makes the pending file idx of inbox row due at now.
func (s *Store) MarkFileDue(row int64, idx int, now time.Time) error {
	return s.exec("UPDATE inbox_files SET next_try = min(next_try, ?) WHERE row = ? AND idx = ? AND state = 'pending'", unix(now), row, idx)
}

// SetLocalName records the name a landing of file idx of inbox row is
// about to link the file to, so a landing after a crash finds it.
func (s *Store) SetLocalName(row int64, idx int, name string) error {
	return s.exec("UPDATE inbox_files SET local_name = ? WHERE row = ? AND idx = ? AND state = 'pending'", name, row, idx)
}

// LandFile records that file idx of inbox row landed at path as name and
// erases its key. checkpointErr is from the checkpoint that follows the
// committed update.
func (s *Store) LandFile(row int64, idx int, name, path string) (err, checkpointErr error) {
	return s.endFile(`UPDATE inbox_files SET state = 'landed', local_name = ?, path = ?, key = NULL
		WHERE row = ? AND idx = ? AND state = 'pending'`, name, path, row, idx)
}

// FailFile records that file idx of inbox row failed for reason and erases
// its key. checkpointErr is from the checkpoint that follows the committed
// update.
func (s *Store) FailFile(row int64, idx int, reason string) (err, checkpointErr error) {
	return s.endFile(`UPDATE inbox_files SET state = 'failed', error = ?, key = NULL
		WHERE row = ? AND idx = ? AND state = 'pending'`, reason, row, idx)
}

// endFile runs the update that ends a received file's wait, then
// checkpoints so its key leaves the WAL too. A failed checkpoint leaves
// the update done.
func (s *Store) endFile(query string, args ...any) (err, checkpointErr error) {
	if err := s.exec(query, args...); err != nil {
		return err, nil
	}
	return nil, s.checkpoint()
}

// TakeAcks removes and returns up to limit acknowledgements queued for to,
// oldest first.
func (t *Tx) TakeAcks(to devicekey.ID, limit int) ([]envelope.Ack, error) {
	type queued struct {
		rowid int64
		ack   envelope.Ack
	}
	rows, err := queryAll(t.tx, func(rows *sql.Rows) (queued, error) {
		q := queued{ack: envelope.Ack{FromDevice: to}}
		var sent int64
		var kind string
		var h []byte
		if err := rows.Scan(&q.rowid, &q.ack.ID, &sent, &kind, &h); err != nil {
			return queued{}, fmt.Errorf("store: %w", err)
		}
		var err error
		if q.ack.SigHash, err = sigHash(h); err != nil {
			return queued{}, err
		}
		q.ack.SentAt, q.ack.Kind = fromUnix(sent), envelope.AckKind(kind)
		return q, nil
	}, "SELECT rowid, id, sent_at, kind, sig_hash FROM ack_out WHERE to_device = ? ORDER BY queued_at, rowid LIMIT ?",
		to.String(), limit)
	if err != nil {
		return nil, err
	}
	acks := make([]envelope.Ack, len(rows))
	for i, q := range rows {
		if _, err := t.tx.Exec("DELETE FROM ack_out WHERE rowid = ?", q.rowid); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		acks[i] = q.ack
	}
	return acks, nil
}

// AckTargets returns the devices with queued acknowledgements.
func (s *Store) AckTargets() ([]devicekey.ID, error) {
	return queryAll(s.db, scanDeviceID, "SELECT DISTINCT to_device FROM ack_out ORDER BY to_device")
}

// ConsumeControl records the control envelope h from from as seen until
// expires and as accepted. ack is the delivered acknowledgement of an
// announcement, queued at now; it is nil for an acknowledgement envelope,
// which is never acknowledged. It returns ErrSeen, writing nothing, when
// (from, h.ID) was seen before.
func (t *Tx) ConsumeControl(from devicekey.ID, h envelope.Header, sig envelope.SigHash, expires time.Time, ack *envelope.Ack, now time.Time) error {
	fresh, err := markSeen(t.tx, from, h.ID, expires)
	if err != nil {
		return err
	}
	if !fresh {
		return ErrSeen
	}
	form := FormAck
	if ack != nil {
		form = FormAnnouncement
	}
	if err := recordAccepted(t.tx, from, h.ID, LaneControl, form, h.SentAt, sig); err != nil {
		return err
	}
	if ack == nil {
		return nil
	}
	return queueAck(t.tx, *ack, now)
}

// ApplyAcks applies the acknowledgements acks that device from sent. An
// entry is considered only when it names self and inWindow accepts its
// sent_at. A considered entry applies when its ID is recorded as signed to
// from with the same sig_hash: it moves a text message's status forward at
// now, or marks an announcement delivered; for an acknowledgement envelope
// it changes nothing. The other considered entries are returned.
func (t *Tx) ApplyAcks(self, from devicekey.ID, acks []envelope.Ack, inWindow func(time.Time) bool, now time.Time) ([]envelope.Ack, error) {
	var conflicts []envelope.Ack
	for _, a := range acks {
		if a.FromDevice != self || !inWindow(a.SentAt) {
			continue
		}
		var to, form string
		var h []byte
		err := t.tx.QueryRow("SELECT to_device, form, sig_hash FROM signed WHERE id = ? AND link_id = ''", a.ID).Scan(&to, &form, &h)
		if errors.Is(err, sql.ErrNoRows) {
			conflicts = append(conflicts, a)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		if to != from.String() || !bytes.Equal(h, a.SigHash[:]) {
			conflicts = append(conflicts, a)
			continue
		}
		if form == FormAck {
			continue
		}
		st := SignedDelivered
		if form == FormText && a.Kind == envelope.AckRead {
			st = SignedRead
		}
		if err := advance(t.tx, a.ID, st, now); err != nil {
			return nil, err
		}
	}
	return conflicts, nil
}

// OwedAcks counts the text and announcement envelopes sent to peer that owe
// an acknowledgement and have none: not refused, and peer sent an accepted
// envelope from OwedAfter to OwedWithin after their first post attempt.
func (s *Store) OwedAcks(peer devicekey.ID) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM signed s
		WHERE s.to_device = ?1 AND s.form IN ('text', 'announcement') AND s.status NOT IN ('refused', 'delivered', 'read')
			AND s.first_post_at IS NOT NULL
			AND EXISTS (SELECT 1 FROM accepted a WHERE a.from_device = ?1
				AND a.sent_at BETWEEN s.first_post_at + ?2 AND s.first_post_at + ?3)`,
		peer.String(), int64(OwedAfter/time.Second), int64(OwedWithin/time.Second)).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return n, nil
}

// PutPeerKey stores a peer's encryption key under its hash.
func (s *Store) PutPeerKey(k devicekey.EncPublic) error {
	h := k.Hash()
	return s.exec("INSERT INTO peer_keys (hash, key) VALUES (?, ?) ON CONFLICT DO NOTHING", h[:], []byte(k))
}

// PeerKey returns the stored encryption key with hash h.
func (s *Store) PeerKey(h devicekey.EncHash) (devicekey.EncPublic, bool, error) {
	return peerKey(s.db, h)
}

// PeerKey returns the stored encryption key with hash h.
func (t *Tx) PeerKey(h devicekey.EncHash) (devicekey.EncPublic, bool, error) {
	return peerKey(t.tx, h)
}

func peerKey(q conn, h devicekey.EncHash) (devicekey.EncPublic, bool, error) {
	var k []byte
	err := q.QueryRow("SELECT key FROM peer_keys WHERE hash = ?", h[:]).Scan(&k)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("store: %w", err)
	}
	return devicekey.EncPublic(k), true, nil
}

// PeerPos is a peer's position as a verified header shows it.
type PeerPos struct {
	Device devicekey.ID
	Seq    uint64
	Head   chain.Hash
	SeenAt time.Time // newest header sent_at of any envelope
	AckAt  time.Time // newest header sent_at of an acknowledgement envelope; zero if none
}

// Peer is the stored state of a peer. PendingSince and OwedSince are
// reachable_uptime values. AnnouncedSeq is the highest own link announced
// to the peer.
type Peer struct {
	PeerPos
	HasPos       bool // Seq, Head and SeenAt come from a verified header
	PendingSeq   uint64
	PendingSince time.Duration
	HasPending   bool
	OwedSince    time.Duration
	HasOwed      bool
	AnnouncedSeq uint64
	HasAnnounced bool
}

// NotePeer records p. Seq and Head change only to a higher Seq, and SeenAt
// and AckAt only to a later time. It reports whether p reached the peer's
// pending link, whose clock it then stops.
func (s *Store) NotePeer(p PeerPos) (bool, error) {
	reached := false
	err := s.tx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO peers (device, seq, head, seen_at, ack_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (device) DO UPDATE SET
				seq = CASE WHEN seq IS NULL OR excluded.seq > seq THEN excluded.seq ELSE seq END,
				head = CASE WHEN seq IS NULL OR excluded.seq > seq THEN excluded.head ELSE head END,
				seen_at = max(coalesce(seen_at, excluded.seen_at), coalesce(excluded.seen_at, seen_at)),
				ack_at = max(coalesce(ack_at, excluded.ack_at), coalesce(excluded.ack_at, ack_at))`,
			p.Device.String(), p.Seq, p.Head[:], nullTime(p.SeenAt), nullTime(p.AckAt))
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		r, err := tx.Exec("UPDATE peers SET pending_seq = NULL, pending_since = NULL WHERE device = ? AND pending_seq <= ?",
			p.Device.String(), p.Seq)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		n, err := r.RowsAffected()
		reached = n > 0
		return err
	})
	return reached, err
}

// NotePeerLink starts the silent-peer clock for the link device signed at
// seq, at the current reachable_uptime, unless device's stored position
// already reaches seq. A clock already running keeps its start and moves
// to the higher seq.
func (s *Store) NotePeerLink(device devicekey.ID, seq uint64) error {
	return s.exec(`INSERT INTO peers (device, pending_seq, pending_since)
			VALUES (?1, ?2, coalesce((SELECT CAST(value AS INTEGER) FROM meta WHERE key = ?3), 0))
		ON CONFLICT (device) DO UPDATE SET
			pending_seq = CASE WHEN seq >= ?2 THEN pending_seq ELSE max(coalesce(pending_seq, 0), ?2) END,
			pending_since = CASE WHEN seq >= ?2 THEN pending_since ELSE coalesce(pending_since, excluded.pending_since) END`,
		device.String(), seq, MetaReachableUptime)
}

// StartOwed starts the missing-acknowledgement clock for peer at since, a
// reachable_uptime value, unless it runs already.
func (s *Store) StartOwed(peer devicekey.ID, since time.Duration) error {
	return s.exec(`INSERT INTO peers (device, owed_since) VALUES (?1, ?2)
		ON CONFLICT (device) DO UPDATE SET owed_since = coalesce(owed_since, excluded.owed_since)`,
		peer.String(), int64(since/time.Second))
}

// StopOwed stops the missing-acknowledgement clock for peer.
func (s *Store) StopOwed(peer devicekey.ID) error {
	return s.exec("UPDATE peers SET owed_since = NULL WHERE device = ?", peer.String())
}

// Clocks are the uptime clocks and the time the relay last answered, as
// meta keeps them, in whole seconds.
type Clocks struct {
	Process         time.Duration
	Reachable       time.Duration
	RelayAnsweredAt time.Time // zero when the relay never answered
}

// Clocks returns the stored clocks; missing ones are zero.
func (s *Store) Clocks() (Clocks, error) {
	var c Clocks
	for _, f := range []struct {
		key string
		set func(int64)
	}{
		{MetaProcessUptime, func(n int64) { c.Process = time.Duration(n) * time.Second }},
		{MetaReachableUptime, func(n int64) { c.Reachable = time.Duration(n) * time.Second }},
		{MetaRelayAnsweredAt, func(n int64) { c.RelayAnsweredAt = fromUnix(n) }},
	} {
		n, ok, err := s.metaInt(f.key)
		if err != nil {
			return Clocks{}, err
		}
		if ok {
			f.set(n)
		}
	}
	return c, nil
}

// SetClocks stores c in one transaction.
func (s *Store) SetClocks(c Clocks) error {
	vals := map[string]int64{MetaProcessUptime: int64(c.Process / time.Second), MetaReachableUptime: int64(c.Reachable / time.Second)}
	if !c.RelayAnsweredAt.IsZero() {
		vals[MetaRelayAnsweredAt] = unix(c.RelayAnsweredAt)
	}
	return s.tx(func(tx *sql.Tx) error {
		for k, v := range vals {
			if _, err := tx.Exec(upsertMeta, k, strconv.FormatInt(v, 10)); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		return nil
	})
}

// Peers returns the stored peers ordered by device ID.
func (s *Store) Peers() ([]Peer, error) {
	return queryAll(s.db, func(rows *sql.Rows) (Peer, error) {
		var p Peer
		var dev string
		var head []byte
		var seq, seen, ack, pendingSeq, pendingSince, owedSince, announced sql.NullInt64
		err := rows.Scan(&dev, &seq, &head, &seen, &ack, &pendingSeq, &pendingSince, &owedSince, &announced)
		if err != nil {
			return Peer{}, fmt.Errorf("store: %w", err)
		}
		if p.Device, err = parseID(dev); err != nil {
			return Peer{}, err
		}
		if seq.Valid {
			if len(head) != len(p.Head) {
				return Peer{}, fmt.Errorf("store: stored peer head is %d bytes", len(head))
			}
			p.HasPos, p.Seq, p.Head = true, uint64(seq.Int64), chain.Hash(head)
		}
		p.SeenAt, p.AckAt = fromNullUnix(seen), fromNullUnix(ack)
		if pendingSeq.Valid {
			p.HasPending, p.PendingSeq = true, uint64(pendingSeq.Int64)
			p.PendingSince = time.Duration(pendingSince.Int64) * time.Second
		}
		if owedSince.Valid {
			p.HasOwed, p.OwedSince = true, time.Duration(owedSince.Int64)*time.Second
		}
		if announced.Valid {
			p.HasAnnounced, p.AnnouncedSeq = true, uint64(announced.Int64)
		}
		return p, nil
	}, "SELECT device, seq, head, seen_at, ack_at, pending_seq, pending_since, owed_since, announced_seq FROM peers ORDER BY device")
}

// SetAnnounced records own links up to seq as announced to peer.
func (t *Tx) SetAnnounced(peer devicekey.ID, seq uint64) error {
	_, err := t.tx.Exec(`INSERT INTO peers (device, announced_seq) VALUES (?1, ?2)
		ON CONFLICT (device) DO UPDATE SET announced_seq = max(coalesce(announced_seq, 0), excluded.announced_seq)`,
		peer.String(), seq)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// ActivityDay counts the envelopes signed to and accepted from a peer on
// one UTC day. Incomplete marks days on or before sent_since.
type ActivityDay struct {
	Day          time.Time
	SignedTo     int
	AcceptedFrom int
	Incomplete   bool
}

// Directions of an activity entry.
const (
	DirSigned   = "signed"
	DirAccepted = "accepted"
)

// ActivityEntry is one envelope signed to or accepted from a peer.
type ActivityEntry struct {
	Dir     string
	SentAt  time.Time
	Lane    string
	Form    string
	ID      string
	SigHash envelope.SigHash
}

const secondsPerDay = 24 * 60 * 60

// Activity returns, per UTC day with any record, the envelopes signed to
// and accepted from peer, oldest day first.
func (s *Store) Activity(peer devicekey.ID) ([]ActivityDay, error) {
	since, err := s.SentSince()
	if err != nil {
		return nil, err
	}
	sinceDay := unix(since) / secondsPerDay
	return queryAll(s.db, func(rows *sql.Rows) (ActivityDay, error) {
		var d ActivityDay
		var day int64
		if err := rows.Scan(&day, &d.SignedTo, &d.AcceptedFrom); err != nil {
			return ActivityDay{}, fmt.Errorf("store: %w", err)
		}
		d.Day, d.Incomplete = fromUnix(day*secondsPerDay), day <= sinceDay
		return d, nil
	}, `SELECT day, sum(signed), sum(accepted) FROM (
			SELECT sent_at / ?2 AS day, 1 AS signed, 0 AS accepted FROM signed WHERE to_device = ?1
			UNION ALL
			SELECT sent_at / ?2, 0, 1 FROM accepted WHERE from_device = ?1
		) GROUP BY day ORDER BY day`, peer.String(), secondsPerDay)
}

// Entries returns the envelopes signed to and accepted from peer with a
// sent_at at or after from, ordered by sent_at.
func (s *Store) Entries(peer devicekey.ID, from time.Time) ([]ActivityEntry, error) {
	return queryAll(s.db, func(rows *sql.Rows) (ActivityEntry, error) {
		var e ActivityEntry
		var sent int64
		var h []byte
		if err := rows.Scan(&e.Dir, &sent, &e.Lane, &e.Form, &e.ID, &h); err != nil {
			return ActivityEntry{}, fmt.Errorf("store: %w", err)
		}
		var err error
		if e.SigHash, err = sigHash(h); err != nil {
			return ActivityEntry{}, err
		}
		e.SentAt = fromUnix(sent)
		return e, nil
	}, `SELECT 'signed', sent_at, lane, form, id, sig_hash FROM signed WHERE to_device = ?1 AND sent_at >= ?2
		UNION ALL
		SELECT 'accepted', sent_at, lane, form, id, sig_hash FROM accepted WHERE from_device = ?1 AND sent_at >= ?2
		ORDER BY 2, 1 DESC, 5`, peer.String(), unix(from))
}
