package store

import (
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"falar.dev/falar/internal/canonjson"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/xlink"
)

// Link roles and states as xlinks stores them.
const (
	LinkInviter  = "inviter"
	LinkRedeemer = "redeemer"

	LinkInvited   = "invited"
	LinkRedeeming = "redeeming"
	LinkRedeemed  = "redeemed"
	LinkActive    = "active"
	LinkEnded     = "ended"
)

const (
	// LinkRetention is how long an ended link's rows are kept.
	LinkRetention = 7 * 24 * time.Hour
	// linkAcceptedWindow is how long an accepted link envelope is kept for
	// deduplication: past it the freshness check refuses a replay anyway.
	linkAcceptedWindow = envelope.Freshness + envelope.MaxSkew
)

// ErrNoLink means no link has the given ID.
var ErrNoLink = errors.New("store: no such link")

// Link is a cross-account link, one field per xlinks column. Workdir is the
// full directory of the linking session and never leaves the device.
// Pending is the request the relay has not taken yet, resent unchanged.
type Link struct {
	ID           string
	Role         string
	State        string
	Label        string
	SessionName  string
	Workdir      string
	Fingerprint  string
	FilesIn      bool
	Wake         bool
	PeerSign     ed25519.PublicKey
	PeerEnc      devicekey.EncPublic
	PeerKeySince time.Time
	PeerFiles    bool
	PeerSeq      uint64
	OwnSeq       uint64
	OwnKeySince  time.Time
	Pending      []byte
	CreatedAt    time.Time
	ExpiresAt    time.Time
	EndedAt      time.Time
	EndReason    string
}

const linkCols = "id, role, state, label, session_name, workdir, fingerprint, files_in, wake, peer_sign, peer_enc, " +
	"peer_key_since, peer_files, peer_seq, own_seq, own_key_since, pending, created_at, expires_at, ended_at, end_reason"

func scanLink(row interface{ Scan(...any) error }) (Link, error) {
	var l Link
	var peerSince, ended sql.NullInt64
	var ownSince, created, expires int64
	var sign, enc []byte
	err := row.Scan(&l.ID, &l.Role, &l.State, &l.Label, &l.SessionName, &l.Workdir, &l.Fingerprint, &l.FilesIn, &l.Wake,
		&sign, &enc, &peerSince, &l.PeerFiles, &l.PeerSeq, &l.OwnSeq, &ownSince, &l.Pending, &created, &expires, &ended, &l.EndReason)
	if err != nil {
		return Link{}, err
	}
	if sign != nil {
		l.PeerSign = ed25519.PublicKey(sign)
	}
	if enc != nil {
		l.PeerEnc = devicekey.EncPublic(enc)
	}
	l.PeerKeySince, l.EndedAt = fromNullUnix(peerSince), fromNullUnix(ended)
	l.OwnKeySince, l.CreatedAt, l.ExpiresAt = fromUnix(ownSince), fromUnix(created), fromUnix(expires)
	return l, nil
}

func nullBytes(b []byte) any {
	if b == nil {
		return nil
	}
	return b
}

func linkArgs(l Link) []any {
	return []any{l.ID, l.Role, l.State, l.Label, l.SessionName, l.Workdir, l.Fingerprint, l.FilesIn, l.Wake,
		nullBytes(l.PeerSign), nullBytes(l.PeerEnc), nullTime(l.PeerKeySince), l.PeerFiles, l.PeerSeq, l.OwnSeq,
		unix(l.OwnKeySince), nullBytes(l.Pending), unix(l.CreatedAt), unix(l.ExpiresAt), nullTime(l.EndedAt), l.EndReason}
}

func recordLinkKey(tx *sql.Tx, link string, key devicekey.KeyID) error {
	_, err := tx.Exec("INSERT INTO xlink_keys (link_id, key_id) VALUES (?, ?) ON CONFLICT DO NOTHING", link, key[:])
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// PutLink stores the new link l and the xlink_keys row of key, its first
// own encryption key, in one transaction.
func (s *Store) PutLink(l Link, key devicekey.KeyID) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("INSERT INTO xlinks ("+linkCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			linkArgs(l)...); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return recordLinkKey(tx, l.ID, key)
	})
}

// UpdateLink replaces the stored columns of the link l.ID.
func (s *Store) UpdateLink(l Link) error {
	return s.tx(func(tx *sql.Tx) error { return updateLink(tx, l) })
}

func updateLink(tx *sql.Tx, l Link) error {
	args := append(linkArgs(l)[1:], l.ID)
	r, err := tx.Exec(`UPDATE xlinks SET role = ?, state = ?, label = ?, session_name = ?, workdir = ?, fingerprint = ?,
		files_in = ?, wake = ?, peer_sign = ?, peer_enc = ?, peer_key_since = ?, peer_files = ?, peer_seq = ?, own_seq = ?,
		own_key_since = ?, pending = ?, created_at = ?, expires_at = ?, ended_at = ?, end_reason = ? WHERE id = ?`, args...)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return oneRow(r)
}

func oneRow(r sql.Result) error {
	n, err := r.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if n == 0 {
		return ErrNoLink
	}
	return nil
}

// SetLinkPending stores pending as the link's request for the relay and,
// for a request that names a new own key, that key's xlink_keys row, in
// one transaction; a zero newKey adds none.
func (s *Store) SetLinkPending(id string, pending []byte, newKey devicekey.KeyID) error {
	return s.tx(func(tx *sql.Tx) error {
		r, err := tx.Exec("UPDATE xlinks SET pending = ? WHERE id = ?", nullBytes(pending), id)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if err := oneRow(r); err != nil {
			return err
		}
		if newKey == (devicekey.KeyID{}) {
			return nil
		}
		return recordLinkKey(tx, id, newKey)
	})
}

func (s *Store) oneLink(where string, args ...any) (Link, bool, error) {
	l, err := scanLink(s.db.QueryRow("SELECT "+linkCols+" FROM xlinks WHERE "+where, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return Link{}, false, nil
	}
	if err != nil {
		return Link{}, false, fmt.Errorf("store: %w", err)
	}
	return l, true, nil
}

// Link returns the link with id, in any state.
func (s *Store) Link(id string) (Link, bool, error) {
	return s.oneLink("id = ?", id)
}

// LinkByLabel returns the link with label that has not ended.
func (s *Store) LinkByLabel(label string) (Link, bool, error) {
	return s.oneLink("label = ? AND state != 'ended'", label)
}

// XLinks returns every stored cross-account link, oldest first; Links
// returns the chain.
func (s *Store) XLinks() ([]Link, error) {
	return queryAll(s.db, func(rows *sql.Rows) (Link, error) {
		l, err := scanLink(rows)
		if err != nil {
			return Link{}, fmt.Errorf("store: %w", err)
		}
		return l, nil
	}, "SELECT "+linkCols+" FROM xlinks ORDER BY created_at, id")
}

// EndLink marks the link id ended for reason at at, keeping its pending
// request, and drops its queued envelopes and acknowledgements and, in the
// same transaction, its unread messages with their files. A checkpoint
// follows, so their file keys leave the WAL too; checkpointErr is from it.
func (s *Store) EndLink(id, reason string, at time.Time) (err, checkpointErr error) {
	err = s.tx(func(tx *sql.Tx) error {
		r, err := tx.Exec("UPDATE xlinks SET state = 'ended', ended_at = coalesce(ended_at, ?), end_reason = ? WHERE id = ?",
			unix(at), reason, id)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if err := oneRow(r); err != nil {
			return err
		}
		for _, q := range []string{"DELETE FROM xlink_outbox WHERE link_id = ?", "DELETE FROM xlink_ack_out WHERE link_id = ?",
			"DELETE FROM inbox WHERE link_id = ?"} {
			if _, err := tx.Exec(q, id); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return err, nil
	}
	return nil, s.checkpoint()
}

// LinkUnread counts the messages link id delivered that are still unread.
func (s *Store) LinkUnread(id string) (int, error) {
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM inbox WHERE link_id = ?", id).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return n, nil
}

// DeleteLink removes the link id and every row of it, as for a link the
// relay never took.
func (s *Store) DeleteLink(id string) error {
	return s.tx(func(tx *sql.Tx) error { return deleteLinkRows(tx, id) })
}

func deleteLinkRows(tx *sql.Tx, id string) error {
	for _, q := range []string{
		"DELETE FROM inbox WHERE link_id = ?1",
		"DELETE FROM xlink_keys WHERE link_id = ?1",
		"DELETE FROM xlink_counters WHERE link_id = ?1",
		"DELETE FROM xlink_outbox WHERE link_id = ?1",
		"DELETE FROM xlink_accepted WHERE link_id = ?1",
		"DELETE FROM xlink_ack_out WHERE link_id = ?1",
		"DELETE FROM xlinks WHERE id = ?1",
	} {
		if _, err := tx.Exec(q, id); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

// purgeLinks deletes the links that ended LinkRetention before now with
// all their rows, accepted envelopes past linkAcceptedWindow, whose
// counters stay, and acknowledgements of messages past the freshness,
// which the peer no longer applies.
func purgeLinks(tx *sql.Tx, now time.Time) error {
	ids, err := queryAll(tx, func(rows *sql.Rows) (string, error) {
		var id string
		if err := rows.Scan(&id); err != nil {
			return "", fmt.Errorf("store: %w", err)
		}
		return id, nil
	}, "SELECT id FROM xlinks WHERE state = 'ended' AND ended_at < ?", unix(now.Add(-LinkRetention)))
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := deleteLinkRows(tx, id); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("DELETE FROM xlink_accepted WHERE sent_at < ?", unix(now.Add(-linkAcceptedWindow))); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if _, err := tx.Exec("DELETE FROM xlink_ack_out WHERE sent_at < ?", unix(now.Add(-envelope.Freshness))); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// OwnLinkKeyKnown reports whether a stored record of this side named key
// as its encryption key on link.
func (s *Store) OwnLinkKeyKnown(link string, key devicekey.KeyID) (bool, error) {
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM xlink_keys WHERE link_id = ? AND key_id = ?", link, key[:]).Scan(&n); err != nil {
		return false, fmt.Errorf("store: %w", err)
	}
	return n > 0, nil
}

// SetLinkKeyReplaced records at as when the relay took the announcement of
// the successor of key on link, unless a time is recorded already.
func (s *Store) SetLinkKeyReplaced(link string, key devicekey.KeyID, at time.Time) error {
	return s.exec("UPDATE xlink_keys SET replaced_at = coalesce(replaced_at, ?) WHERE link_id = ? AND key_id = ?", unix(at), link, key[:])
}

// LinkKeysReplaced maps each own key recorded for link to when its
// successor's announcement was taken; keys not replaced map to zero.
func (s *Store) LinkKeysReplaced(link string) (map[devicekey.KeyID]time.Time, error) {
	type row struct {
		id devicekey.KeyID
		at time.Time
	}
	rows, err := queryAll(s.db, func(rows *sql.Rows) (row, error) {
		var r row
		var id []byte
		var at sql.NullInt64
		if err := rows.Scan(&id, &at); err != nil {
			return row{}, fmt.Errorf("store: %w", err)
		}
		if len(id) != len(r.id) {
			return row{}, errors.New("store: stored link key ID is malformed")
		}
		r.id, r.at = devicekey.KeyID(id), fromNullUnix(at)
		return r, nil
	}, "SELECT key_id, replaced_at FROM xlink_keys WHERE link_id = ?", link)
	if err != nil {
		return nil, err
	}
	out := make(map[devicekey.KeyID]time.Time, len(rows))
	for _, r := range rows {
		out[r.id] = r.at
	}
	return out, nil
}

// LinkOutgoing is a sealed link envelope waiting to be posted.
type LinkOutgoing struct {
	ID        string
	Link      string
	Lane      string
	Counter   uint64
	Envelope  xlink.Envelope
	CreatedAt time.Time
	Attempts  int
	NextTry   time.Time
}

// NextLinkCounter allocates the next counter of this side's envelopes on
// link in lane, starting at 1. A counter is never handed out again.
func (t *Tx) NextLinkCounter(link, lane string) (uint64, error) {
	var n uint64
	err := t.tx.QueryRow(`INSERT INTO xlink_counters (link_id, dir, lane, last) VALUES (?, 'out', ?, 1)
		ON CONFLICT (link_id, dir, lane) DO UPDATE SET last = last + 1 RETURNING last`, link, lane).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return n, nil
}

// QueueLinkOut adds o to the link outbox.
func (t *Tx) QueueLinkOut(o LinkOutgoing) error {
	env, err := json.Marshal(o.Envelope)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	_, err = t.tx.Exec(`INSERT INTO xlink_outbox (id, link_id, lane, counter, envelope, created_at, attempts, next_try)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, o.ID, o.Link, o.Lane, o.Counter, env, unix(o.CreatedAt), o.Attempts, unix(o.NextTry))
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// HasLinkQueued reports whether the link outbox holds an envelope on link
// in lane.
func (t *Tx) HasLinkQueued(link, lane string) (bool, error) {
	return hasLinkQueued(t.tx, link, lane)
}

// LinkControlPending reports whether the link outbox holds a control
// envelope on link.
func (s *Store) LinkControlPending(link string) (bool, error) {
	return hasLinkQueued(s.db, link, LaneControl)
}

func hasLinkQueued(q conn, link, lane string) (bool, error) {
	var n int
	if err := q.QueryRow("SELECT count(*) FROM xlink_outbox WHERE link_id = ? AND lane = ?", link, lane).Scan(&n); err != nil {
		return false, fmt.Errorf("store: %w", err)
	}
	return n > 0, nil
}

// DueLinkOut returns, for each link and lane, the oldest queued envelope if
// it is due at now, as DueOut does for devices.
func (s *Store) DueLinkOut(now time.Time) ([]LinkOutgoing, error) {
	return queryAll(s.db, func(rows *sql.Rows) (LinkOutgoing, error) {
		var o LinkOutgoing
		var env []byte
		var created, next int64
		if err := rows.Scan(&o.ID, &o.Link, &o.Lane, &o.Counter, &env, &created, &o.Attempts, &next); err != nil {
			return LinkOutgoing{}, fmt.Errorf("store: %w", err)
		}
		if err := canonjson.DecodeStrict(env, &o.Envelope); err != nil {
			return LinkOutgoing{}, fmt.Errorf("store: stored link envelope: %w", err)
		}
		o.CreatedAt, o.NextTry = fromUnix(created), fromUnix(next)
		return o, nil
	}, `SELECT id, link_id, lane, counter, envelope, created_at, attempts, next_try
		FROM xlink_outbox o
		WHERE counter = (SELECT min(counter) FROM xlink_outbox WHERE link_id = o.link_id AND lane = o.lane) AND next_try <= ?
		ORDER BY created_at, rowid`, unix(now))
}

// DeleteLinkOut removes the link outbox row id.
func (s *Store) DeleteLinkOut(id string) error {
	return s.exec("DELETE FROM xlink_outbox WHERE id = ?", id)
}

// MarkLinkRetry counts a failed attempt for the link outbox row id and sets
// when it is next due.
func (s *Store) MarkLinkRetry(id string, next time.Time) error {
	return s.exec("UPDATE xlink_outbox SET attempts = attempts + 1, next_try = ? WHERE id = ?", unix(next), id)
}

// LinkVerdict is what AcceptLinkEnvelope made of an envelope.
type LinkVerdict int

const (
	LinkStored          LinkVerdict = iota // recorded, and for text stored
	LinkDuplicate                          // the same envelope again
	LinkIDConflict                         // another envelope under a used ID
	LinkCounterConflict                    // another ID under a used counter
	LinkFull                               // recorded, but the text was refused: the project has too many unread
	LinkMadeRoom                           // stored, after unread texts to sessions that ended were deleted for it
)

// LinkIncoming is a verified, opened link envelope. Refs are the files of
// a text message; RefuseFiles stores them as failed.
type LinkIncoming struct {
	Link, ID, Lane string
	Counter        uint64
	SentAt         time.Time
	ReceivedAt     time.Time
	SigHash        envelope.SigHash
	Text           string
	Refs           []filecrypt.Ref
	RefuseFiles    bool
}

// FilesRefused is the error of a file over a link whose receiver takes
// text only.
const FilesRefused = "files are not allowed on this link"

// AcceptLinkEnvelope records m in one transaction: it checks m against the
// accepted envelopes of its link, records it and its counter and, for
// text, stores the message and queues its delivered acknowledgement. The
// returned gap counts the counters skipped since the highest one seen in
// m's lane; nothing is written unless the verdict is LinkStored.
func (s *Store) AcceptLinkEnvelope(m LinkIncoming) (LinkVerdict, uint64, error) {
	verdict, gap := LinkStored, uint64(0)
	err := s.tx(func(tx *sql.Tx) error {
		var h []byte
		err := tx.QueryRow("SELECT sig_hash FROM xlink_accepted WHERE link_id = ? AND id = ?", m.Link, m.ID).Scan(&h)
		switch {
		case err == nil:
			verdict = LinkIDConflict
			if bytes.Equal(h, m.SigHash[:]) {
				verdict = LinkDuplicate
			}
			return nil
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("store: %w", err)
		}
		var n int
		if err := tx.QueryRow("SELECT count(*) FROM xlink_accepted WHERE link_id = ? AND lane = ? AND counter = ?",
			m.Link, m.Lane, m.Counter).Scan(&n); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n > 0 {
			verdict = LinkCounterConflict
			return nil
		}
		if _, err := tx.Exec("INSERT INTO xlink_accepted (link_id, id, lane, counter, sig_hash, sent_at) VALUES (?, ?, ?, ?, ?, ?)",
			m.Link, m.ID, m.Lane, m.Counter, m.SigHash[:], unix(m.SentAt)); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		var last uint64
		err = tx.QueryRow("SELECT last FROM xlink_counters WHERE link_id = ? AND dir = 'in' AND lane = ?", m.Link, m.Lane).Scan(&last)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: %w", err)
		}
		if m.Counter > last {
			gap = m.Counter - last - 1
			if _, err := tx.Exec(`INSERT INTO xlink_counters (link_id, dir, lane, last) VALUES (?, 'in', ?, ?)
				ON CONFLICT (link_id, dir, lane) DO UPDATE SET last = excluded.last`, m.Link, m.Lane, m.Counter); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		if m.Lane != LaneText {
			return nil
		}
		r, err := tx.Exec(`INSERT INTO inbox (id, to_session, from_session, from_device, sent_at, received_at, text, sig_hash, link_id)
			VALUES (?, '', '', '', ?, ?, ?, ?, ?)`, m.ID, unix(m.SentAt), unix(m.ReceivedAt), m.Text, m.SigHash[:], m.Link)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if len(m.Refs) > 0 {
			row, err := r.LastInsertId()
			if err != nil {
				return fmt.Errorf("store: %w", err)
			}
			if err := storeLinkFiles(tx, row, m.Refs, m.RefuseFiles, m.ReceivedAt); err != nil {
				return err
			}
		}
		return queueLinkAck(tx, m.Link, xlink.Ack{ID: m.ID, SentAt: m.SentAt, Kind: envelope.AckDelivered, SigHash: m.SigHash}, m.ReceivedAt)
	})
	if err != nil {
		return 0, 0, err
	}
	return verdict, gap, nil
}

// storeLinkFiles stores refs as storeInFiles does, all failed with
// FilesRefused when refuse is set, keeping their blob IDs for the delete.
func storeLinkFiles(tx *sql.Tx, row int64, refs []filecrypt.Ref, refuse bool, now time.Time) error {
	if !refuse {
		return storeInFiles(tx, row, refs, now)
	}
	for i, r := range refs {
		_, err := tx.Exec(`INSERT INTO inbox_files (row, idx, name, size, sha256, key, blob_id, state, error, next_try)
			VALUES (?, ?, ?, ?, ?, NULL, ?, 'failed', ?, ?)`, row, i, r.Name, r.Size, r.SHA256[:], r.BlobID, FilesRefused, unix(now))
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

func queueLinkAck(tx *sql.Tx, link string, a xlink.Ack, queuedAt time.Time) error {
	_, err := tx.Exec(`INSERT INTO xlink_ack_out (link_id, id, sent_at, kind, sig_hash, queued_at) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT DO NOTHING`, link, a.ID, unix(a.SentAt), string(a.Kind), a.SigHash[:], unix(queuedAt))
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// TakeLinkAcks removes and returns up to limit acknowledgements queued on
// link, oldest first.
func (t *Tx) TakeLinkAcks(link string, limit int) ([]xlink.Ack, error) {
	type queued struct {
		rowid int64
		ack   xlink.Ack
	}
	rows, err := queryAll(t.tx, func(rows *sql.Rows) (queued, error) {
		var q queued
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
	}, "SELECT rowid, id, sent_at, kind, sig_hash FROM xlink_ack_out WHERE link_id = ? ORDER BY queued_at, rowid LIMIT ?", link, limit)
	if err != nil {
		return nil, err
	}
	acks := make([]xlink.Ack, len(rows))
	for i, q := range rows {
		if _, err := t.tx.Exec("DELETE FROM xlink_ack_out WHERE rowid = ?", q.rowid); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		acks[i] = q.ack
	}
	return acks, nil
}

// LinkAckTargets returns the links with queued acknowledgements.
func (s *Store) LinkAckTargets() ([]string, error) {
	return queryAll(s.db, func(rows *sql.Rows) (string, error) {
		var id string
		if err := rows.Scan(&id); err != nil {
			return "", fmt.Errorf("store: %w", err)
		}
		return id, nil
	}, "SELECT DISTINCT link_id FROM xlink_ack_out ORDER BY link_id")
}

// ApplyLinkAcks applies the acknowledgements the peer of link sent. An
// entry is considered only when inWindow accepts its sent_at; it applies
// when its ID is recorded as signed on link with the same sig_hash, moving
// the text message forward at now. The other considered entries are
// returned.
func (s *Store) ApplyLinkAcks(link string, acks []xlink.Ack, inWindow func(time.Time) bool, now time.Time) ([]xlink.Ack, error) {
	var conflicts []xlink.Ack
	err := s.tx(func(tx *sql.Tx) error {
		conflicts = nil
		for _, a := range acks {
			if !inWindow(a.SentAt) {
				continue
			}
			var h []byte
			err := tx.QueryRow("SELECT sig_hash FROM signed WHERE id = ? AND link_id = ? AND form = 'text'", a.ID, link).Scan(&h)
			if errors.Is(err, sql.ErrNoRows) || err == nil && !bytes.Equal(h, a.SigHash[:]) {
				conflicts = append(conflicts, a)
				continue
			}
			if err != nil {
				return fmt.Errorf("store: %w", err)
			}
			st := SignedDelivered
			if a.Kind == envelope.AckRead {
				st = SignedRead
			}
			if err := advance(tx, a.ID, st, now); err != nil {
				return err
			}
		}
		return nil
	})
	return conflicts, err
}
