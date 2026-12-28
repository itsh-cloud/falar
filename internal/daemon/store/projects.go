package store

import (
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"falar.dev/falar/internal/canonjson"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/project"
)

// Project states as projects stores them.
const (
	ProjectInvited   = "invited"
	ProjectRedeeming = "redeeming"
	ProjectRedeemed  = "redeemed"
	ProjectJoining   = "joining"
	ProjectActive    = "active"
	ProjectEnded     = "ended"
)

// LaneSessions is the counter lane of session lists, which no outbox holds.
const LaneSessions = "sessions"

// MaxProjectWaiting and MaxProjectWaitingBytes bound the messages of one
// project that wait unsealed.
const (
	MaxProjectWaiting      = 256
	MaxProjectWaitingBytes = 16 << 20
)

// MaxProjectUnread and MaxProjectUnreadBytes bound the unread texts of one
// project, which the other person can send faster than anybody reads them.
const (
	MaxProjectUnread      = 1000
	MaxProjectUnreadBytes = 64 << 20
)

// MaxBlobDrops is how many files of refused messages wait to be deleted for
// one project. Whoever signs a text can name as many as it likes, and the relay
// deletes them all in time.
const MaxBlobDrops = 100

var (
	ErrNoProject          = errors.New("store: no such project")
	ErrProjectWaitingFull = errors.New("store: messages waiting for this project at their limit")
)

// Project is a project link this machine takes part in, one field per
// projects column.
type Project struct {
	ID          string
	Side        project.Side
	State       string
	Label       string
	Repo        string // with Rel and Dir its projdir.Root, which stays here
	Rel         string
	Dir         string
	Folder      string // the one shown for it; a card carries its last element
	Fingerprint string
	FilesIn     bool
	Wake        bool
	Roots       [2]ed25519.PublicKey // by side
	OwnSign     ed25519.PublicKey    // names this machine once its keys are deleted
	OwnSeq      uint64
	OwnKeySince time.Time
	FreshKey    bool // a new key has to be announced before the next message
	Paused      string
	Pending     []byte
	CreatedAt   time.Time
	ExpiresAt   time.Time
	EndedAt     time.Time
	EndReason   string
}

// Self is this machine's member ID.
func (p Project) Self() project.MemberID { return project.MemberIDOf(p.OwnSign) }

// PID is the ID as the protocol package takes it.
func (p Project) PID() project.ID {
	id, _ := project.ParseID(p.ID) // stored IDs were parsed before
	return id
}

const projectCols = "id, side, state, label, repo, rel, dir, folder, fingerprint, files_in, wake, root0, root1, own_sign, own_seq, " +
	"own_key_since, fresh_key, paused, pending, created_at, expires_at, ended_at, end_reason"

func scanProject(rows *sql.Rows) (Project, error) {
	var p Project
	var since, created, expires int64
	var ended sql.NullInt64
	err := rows.Scan(&p.ID, &p.Side, &p.State, &p.Label, &p.Repo, &p.Rel, &p.Dir, &p.Folder, &p.Fingerprint, &p.FilesIn, &p.Wake,
		(*[]byte)(&p.Roots[0]), (*[]byte)(&p.Roots[1]), (*[]byte)(&p.OwnSign), &p.OwnSeq, &since, &p.FreshKey, &p.Paused, &p.Pending,
		&created, &expires, &ended, &p.EndReason)
	if err != nil {
		return Project{}, fmt.Errorf("store: %w", err)
	}
	p.OwnKeySince, p.CreatedAt, p.ExpiresAt, p.EndedAt = fromUnix(since), fromUnix(created), fromUnix(expires), fromNullUnix(ended)
	return p, nil
}

func projectArgs(p Project) []any {
	return []any{p.ID, int(p.Side), p.State, p.Label, p.Repo, p.Rel, p.Dir, p.Folder, p.Fingerprint, p.FilesIn, p.Wake,
		nullBytes(p.Roots[0]), nullBytes(p.Roots[1]), []byte(p.OwnSign), p.OwnSeq, unix(p.OwnKeySince), p.FreshKey, p.Paused, nullBytes(p.Pending),
		unix(p.CreatedAt), unix(p.ExpiresAt), nullTime(p.EndedAt), p.EndReason}
}

// PutProject stores the new project p and the record of key, its first own
// encryption key, in place of an ended one with the same ID.
func (s *Store) PutProject(p Project, key devicekey.KeyID) error {
	return s.tx(func(tx *sql.Tx) error {
		n, err := countRows(tx, "SELECT count(*) FROM projects WHERE id = ? AND state != 'ended'", p.ID)
		if err != nil {
			return err
		}
		if n > 0 {
			return errors.New("store: the project is held already")
		}
		if err := deleteProjectRows(tx, p.ID); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO projects ("+projectCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			projectArgs(p)...); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return recordProjectKey(tx, p.ID, key)
	})
}

func recordProjectKey(tx *sql.Tx, id string, key devicekey.KeyID) error {
	if _, err := tx.Exec("INSERT INTO project_keys (project_id, key_id) VALUES (?, ?) ON CONFLICT DO NOTHING", id, key[:]); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// UpdateProject replaces the stored columns of the project p.ID and, for a
// pending request that names a new own key, records that key; a zero newKey
// adds none.
func (s *Store) UpdateProject(p Project, newKey devicekey.KeyID) error {
	return s.tx(func(tx *sql.Tx) error {
		r, err := tx.Exec(`UPDATE projects SET side = ?, state = ?, label = ?, repo = ?, rel = ?, dir = ?, folder = ?, fingerprint = ?,
			files_in = ?, wake = ?, root0 = ?, root1 = ?, own_sign = ?, own_seq = ?, own_key_since = ?, fresh_key = ?, paused = ?, pending = ?,
			created_at = ?, expires_at = ?, ended_at = ?, end_reason = ? WHERE id = ?`, append(projectArgs(p)[1:], p.ID)...)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n, err := r.RowsAffected(); err != nil || n == 0 {
			return errors.Join(ErrNoProject, err)
		}
		if newKey == (devicekey.KeyID{}) {
			return nil
		}
		return recordProjectKey(tx, p.ID, newKey)
	})
}

func (s *Store) projects(where string, args ...any) ([]Project, error) {
	return queryAll(s.db, scanProject, "SELECT "+projectCols+" FROM projects WHERE "+where, args...)
}

func (s *Store) oneProject(where string, args ...any) (Project, bool, error) {
	ps, err := s.projects(where, args...)
	if err != nil || len(ps) == 0 {
		return Project{}, false, err
	}
	return ps[0], true, nil
}

// Project returns the project with id, in any state.
func (s *Store) Project(id string) (Project, bool, error) { return s.oneProject("id = ?", id) }

// ProjectByLabel returns the project with label that has not ended.
func (s *Store) ProjectByLabel(label string) (Project, bool, error) {
	return s.oneProject("label = ? AND state != 'ended'", label)
}

// Projects returns every stored project, oldest first.
func (s *Store) Projects() ([]Project, error) { return s.projects("1 ORDER BY created_at, id") }

// EndProject marks project id ended for reason at at and drops what waits in
// it, to be sent or read. Its pending request and the statements the relay has
// not taken stay. checkpointErr is from the checkpoint that follows.
func (s *Store) EndProject(id, reason string, at time.Time) (err, checkpointErr error) {
	err = s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("UPDATE projects SET state = 'ended', ended_at = coalesce(ended_at, ?), end_reason = ? WHERE id = ?",
			unix(at), reason, id); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		for _, q := range []string{
			`UPDATE project_copies SET status = 'failed', error = 'the project link ended before the message could be sent'
				WHERE status IN ('waiting', 'queued') AND sent_id IN (SELECT id FROM project_sent WHERE project_id = ?1)`,
			"UPDATE project_sent SET text = '' WHERE project_id = ?1",
			"DELETE FROM project_files WHERE sent_id IN (SELECT id FROM project_sent WHERE project_id = ?1)",
			"DELETE FROM project_outbox WHERE project_id = ?1",
			"DELETE FROM project_ack_out WHERE project_id = ?1",
			"DELETE FROM inbox WHERE project_id = ?1 AND project_id != ''",
			"DELETE FROM project_blob_drops WHERE project_id = ?1",
		} {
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

// DeleteProject removes project id and every row of it.
func (s *Store) DeleteProject(id string) error {
	return s.tx(func(tx *sql.Tx) error { return deleteProjectRows(tx, id) })
}

func deleteProjectRows(tx *sql.Tx, id string) error {
	for _, t := range []string{"inbox", "project_keys", "project_statements", "project_members", "project_cards", "project_own_sessions",
		"project_blob_drops", "project_counters", "project_outbox", "project_accepted", "project_ack_out", "project_sent"} {
		// The second condition is what the index of inbox asks for.
		if _, err := tx.Exec("DELETE FROM "+t+" WHERE project_id = ? AND project_id != ''", id); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	if _, err := tx.Exec("DELETE FROM projects WHERE id = ?", id); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// blobRetention is how long the relay keeps a blob.
const blobRetention = 24 * time.Hour

// BlobDrop is a file of a refused message, to be deleted at the relay.
type BlobDrop struct{ Project, Blob string }

// DueBlobDrops returns the blobs to delete at now.
func (s *Store) DueBlobDrops(now time.Time) ([]BlobDrop, error) {
	return queryAll(s.db, func(rows *sql.Rows) (BlobDrop, error) {
		var b BlobDrop
		if err := rows.Scan(&b.Project, &b.Blob); err != nil {
			return b, fmt.Errorf("store: %w", err)
		}
		return b, nil
	}, "SELECT project_id, blob_id FROM project_blob_drops WHERE next_try <= ? ORDER BY created_at, rowid", unix(now))
}

// BlobDropped forgets b, which the relay no longer has.
func (s *Store) BlobDropped(b BlobDrop) error {
	return s.exec("DELETE FROM project_blob_drops WHERE project_id = ? AND blob_id = ?", b.Project, b.Blob)
}

// RetryBlobDrop has b deleted at next.
func (s *Store) RetryBlobDrop(b BlobDrop, next time.Time) error {
	return s.exec("UPDATE project_blob_drops SET next_try = ? WHERE project_id = ? AND blob_id = ?", unix(next), b.Project, b.Blob)
}

// purgeProjects does for projects what purgeLinks does for links, and drops
// what a project's messages leave behind after their time.
func purgeProjects(tx *sql.Tx, now time.Time) error {
	ids, err := queryAll(tx, scanValue[string], "SELECT id FROM projects WHERE state = 'ended' AND ended_at < ?", unix(now.Add(-LinkRetention)))
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := deleteProjectRows(tx, id); err != nil {
			return err
		}
	}
	for _, q := range []struct {
		sql string
		arg int64
	}{
		{"DELETE FROM project_accepted WHERE sent_at < ?", unix(now.Add(-linkAcceptedWindow))},
		{"DELETE FROM project_ack_out WHERE sent_at < ?", unix(now.Add(-envelope.Freshness))},
		{"DELETE FROM project_sent WHERE created_at < ?", unix(now.Add(-RecordRetention))},
		{"DELETE FROM project_blob_drops WHERE created_at < ?", unix(now.Add(-blobRetention))},
		// One that left (no status) and is still open may come back as itself.
		{`DELETE FROM project_own_sessions WHERE since < ? AND (status = 'offline'
			OR status = '' AND session_id NOT IN (SELECT id FROM sessions WHERE ended_at IS NULL))`, unix(now.Add(-UnreadRetention))},
	} {
		if _, err := tx.Exec(q.sql, q.arg); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	// An ended session with a harness session ID can be resumed at any time,
	// and has to be hidden then.
	if _, err := tx.Exec(`DELETE FROM project_hidden WHERE session_id NOT IN
			(SELECT id FROM sessions WHERE ended_at IS NULL OR harness_session_id != '')`); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// scanValue scans a row of one column.
func scanValue[T any](rows *sql.Rows) (T, error) {
	var v T
	if err := rows.Scan(&v); err != nil {
		return v, fmt.Errorf("store: %w", err)
	}
	return v, nil
}

// countRows runs a query that selects one count.
func countRows(q conn, query string, args ...any) (int, error) {
	var n int
	if err := q.QueryRow(query, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return n, nil
}

// SetKnownProjects replaces the encoded entries of the account's projects,
// by ID, that this machine takes no part in.
func (s *Store) SetKnownProjects(entries map[string][]byte) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM project_known"); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		for id, e := range entries {
			if _, err := tx.Exec("INSERT INTO project_known (id, entry) VALUES (?, ?)", id, e); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		return nil
	})
}

// KnownProjects returns the entries SetKnownProjects stored.
func (s *Store) KnownProjects() ([][]byte, error) {
	return queryAll(s.db, scanValue[[]byte], "SELECT entry FROM project_known ORDER BY id")
}

// OwnProjectKeyKnown reports whether a stored record of this machine named
// key as its encryption key in project id.
func (s *Store) OwnProjectKeyKnown(id string, key devicekey.KeyID) (bool, error) {
	n, err := countRows(s.db, "SELECT count(*) FROM project_keys WHERE project_id = ? AND key_id = ?", id, key[:])
	return n > 0, err
}

// ReplaceProjectKeys records at as when the relay took the announcement of
// cur for every other own key of project id without such a time.
func (s *Store) ReplaceProjectKeys(id string, cur devicekey.KeyID, at time.Time) error {
	return s.exec("UPDATE project_keys SET replaced_at = ? WHERE project_id = ? AND key_id != ? AND replaced_at IS NULL", unix(at), id, cur[:])
}

// ProjectKeyReplaced returns when key of project id was replaced, zero while
// it was not.
func (s *Store) ProjectKeyReplaced(id string, key devicekey.KeyID) (time.Time, error) {
	var at sql.NullInt64
	err := s.db.QueryRow("SELECT replaced_at FROM project_keys WHERE project_id = ? AND key_id = ?", id, key[:]).Scan(&at)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, fmt.Errorf("store: %w", err)
	}
	return fromNullUnix(at), nil
}

// ProjectStatement is a stored statement. Seq is the order in which this
// machine learned its statements.
type ProjectStatement struct {
	Seq      int64
	ID       project.StatementID
	Side     project.Side
	Record   project.Record
	Unposted bool
}

// ProjectStatements returns the statements of project id in the order they
// were learned.
func (s *Store) ProjectStatements(id string) ([]ProjectStatement, error) {
	return queryAll(s.db, func(rows *sql.Rows) (ProjectStatement, error) {
		var st ProjectStatement
		var sid, rec []byte
		if err := rows.Scan(&st.Seq, &sid, &st.Side, &rec, &st.Unposted); err != nil {
			return ProjectStatement{}, fmt.Errorf("store: %w", err)
		}
		if len(sid) != len(st.ID) {
			return ProjectStatement{}, errors.New("store: stored statement ID is malformed")
		}
		st.ID = project.StatementID(sid)
		if err := json.Unmarshal(rec, &st.Record); err != nil {
			return ProjectStatement{}, fmt.Errorf("store: stored statement: %w", err)
		}
		return st, nil
	}, "SELECT seq, id, side, record, unposted FROM project_statements WHERE project_id = ? ORDER BY seq", id)
}

// StatementChange is a change of one side's stored statements.
type StatementChange struct {
	Add      []project.Record
	Unposted bool // the relay does not have those in Add yet
	Posted   []project.StatementID
	Drop     []project.StatementID
}

// ChangeProjectStatements makes the change c to the statements of side in one
// transaction.
func (s *Store) ChangeProjectStatements(id string, side project.Side, c StatementChange) error {
	return s.tx(func(tx *sql.Tx) error {
		for _, d := range c.Drop {
			if _, err := tx.Exec("DELETE FROM project_statements WHERE project_id = ? AND id = ?", id, d[:]); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		for _, p := range c.Posted {
			if _, err := tx.Exec("UPDATE project_statements SET unposted = 0 WHERE project_id = ? AND id = ?", id, p[:]); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		for _, r := range c.Add {
			sid := project.StatementIDOf(r)
			rec, err := json.Marshal(r)
			if err != nil {
				return fmt.Errorf("store: %w", err)
			}
			if _, err := tx.Exec("INSERT INTO project_statements (project_id, id, side, record, unposted) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
				id, sid[:], int(side), rec, c.Unposted); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		return nil
	})
}

// StatementPosted records that the relay needs the statement sid of project
// id no more.
func (s *Store) StatementPosted(id string, sid project.StatementID) error {
	return s.exec("UPDATE project_statements SET unposted = 0 WHERE project_id = ? AND id = ?", id, sid[:])
}

// StatementOwed records that the relay needs the statement sid of project id
// after all.
func (s *Store) StatementOwed(id string, sid project.StatementID) error {
	return s.exec("UPDATE project_statements SET unposted = 1 WHERE project_id = ? AND id = ?", id, sid[:])
}

// ProjectMember is what this machine keeps of a member beside the
// statements: the device of one of its own side, and what one of the other
// announced and listed.
type ProjectMember struct {
	Member          project.MemberID
	Side            project.Side
	Device          devicekey.ID
	Proven          bool      // Device signed for the member; else it is the relay's word
	LiveSince       time.Time // when an own member was first stored as live, zero before
	Online          bool
	Enc             devicekey.EncPublic
	KeySince        time.Time
	Files           bool
	Seq             uint64
	EqualSeq        int64     // the newest statement both knew when their views were last equal
	ToldSeq         int64     // the statement up to which control envelopes told it
	ToldAt          time.Time // when they last began to tell it all it may lack
	OwnTold         int64     // the newest remove or block of this machine that a text told it
	Sessions        []project.SessionInfo
	SessionsCounter uint64
	SessionsHash    []byte
	SessionsAt      time.Time
}

// ProjectMembers returns the kept members of project id.
func (s *Store) ProjectMembers(id string) (map[project.MemberID]ProjectMember, error) {
	ms, err := queryAll(s.db, func(rows *sql.Rows) (ProjectMember, error) {
		var m ProjectMember
		var member, device string
		var live, since, told, at sql.NullInt64
		var sessions []byte
		if err := rows.Scan(&member, &m.Side, &device, &m.Proven, &live, &m.Online, (*[]byte)(&m.Enc), &since, &m.Files, &m.Seq, &m.EqualSeq, &m.ToldSeq, &told, &m.OwnTold,
			&sessions, &m.SessionsCounter, &m.SessionsHash, &at); err != nil {
			return ProjectMember{}, fmt.Errorf("store: %w", err)
		}
		var err error
		if m.Member, err = project.ParseMemberID(member); err == nil && device != "" {
			m.Device, err = parseID(device)
		}
		if err == nil && sessions != nil {
			err = json.Unmarshal(sessions, &m.Sessions)
		}
		if err != nil {
			return ProjectMember{}, fmt.Errorf("store: stored member: %w", err)
		}
		m.LiveSince, m.KeySince, m.ToldAt, m.SessionsAt = fromNullUnix(live), fromNullUnix(since), fromNullUnix(told), fromNullUnix(at)
		return m, nil
	}, `SELECT member, side, device, proven, live_since, online, enc, key_since, files, seq, equal_seq, told_seq, told_at, own_told, sessions, sessions_counter, sessions_hash, sessions_at
		FROM project_members WHERE project_id = ?`, id)
	if err != nil {
		return nil, err
	}
	out := make(map[project.MemberID]ProjectMember, len(ms))
	for _, m := range ms {
		out[m.Member] = m
	}
	return out, nil
}

// PutProjectMember creates or replaces what is kept of member m of project
// id.
func (s *Store) PutProjectMember(id string, m ProjectMember) error {
	device := ""
	if m.Device != (devicekey.ID{}) {
		device = m.Device.String()
	}
	var sessions []byte
	if m.Sessions != nil {
		var err error
		if sessions, err = json.Marshal(m.Sessions); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	return s.exec(`INSERT INTO project_members (project_id, member, side, device, proven, live_since, online, enc, key_since, files, seq, equal_seq, told_seq, told_at, own_told,
			sessions, sessions_counter, sessions_hash, sessions_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (project_id, member) DO UPDATE SET side = excluded.side, device = excluded.device, proven = excluded.proven, live_since = excluded.live_since, online = excluded.online, enc = excluded.enc,
			key_since = excluded.key_since, files = excluded.files, seq = excluded.seq, equal_seq = excluded.equal_seq, told_seq = excluded.told_seq, told_at = excluded.told_at,
			own_told = excluded.own_told,
			sessions = excluded.sessions, sessions_counter = excluded.sessions_counter, sessions_hash = excluded.sessions_hash,
			sessions_at = excluded.sessions_at`,
		id, m.Member.String(), int(m.Side), device, m.Proven, nullTime(m.LiveSince), m.Online, nullBytes(m.Enc), nullTime(m.KeySince), m.Files, m.Seq, m.EqualSeq, m.ToldSeq, nullTime(m.ToldAt), m.OwnTold,
		nullBytes(sessions), m.SessionsCounter, nullBytes(m.SessionsHash), nullTime(m.SessionsAt))
}

// ProjectCards maps each device to the hash of the key the last card of
// project id was sealed to.
func (s *Store) ProjectCards(id string) (map[devicekey.ID]devicekey.EncHash, error) {
	type card struct {
		dev  devicekey.ID
		hash devicekey.EncHash
	}
	cs, err := queryAll(s.db, func(rows *sql.Rows) (card, error) {
		var c card
		var dev string
		var h []byte
		if err := rows.Scan(&dev, &h); err != nil {
			return card{}, fmt.Errorf("store: %w", err)
		}
		if len(h) != len(c.hash) {
			return card{}, errors.New("store: stored key hash is malformed")
		}
		c.hash = devicekey.EncHash(h)
		var err error
		c.dev, err = parseID(dev)
		return c, err
	}, "SELECT device, enc_hash FROM project_cards WHERE project_id = ?", id)
	out := make(map[devicekey.ID]devicekey.EncHash, len(cs))
	for _, c := range cs {
		out[c.dev] = c.hash
	}
	return out, err
}

// PutProjectCards records the cards the relay took.
func (s *Store) PutProjectCards(id string, cards map[devicekey.ID]devicekey.EncHash) error {
	return s.tx(func(tx *sql.Tx) error {
		for dev, h := range cards {
			if _, err := tx.Exec(`INSERT INTO project_cards (project_id, device, enc_hash) VALUES (?, ?, ?)
				ON CONFLICT (project_id, device) DO UPDATE SET enc_hash = excluded.enc_hash`, id, dev.String(), h[:]); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		return nil
	})
}

// ProjectSession is a session of this machine as a project knows it. SID is
// its ID made for the project, and Name its name without the machine's.
type ProjectSession struct {
	Session string
	SID     string
	Name    string
	Status  string
	Since   time.Time
}

// ProjectSessions returns this machine's sessions that project id lists, or
// listed until they ended, by SID.
func (s *Store) ProjectSessions(id string) ([]ProjectSession, error) {
	return queryAll(s.db, func(rows *sql.Rows) (ProjectSession, error) {
		var ps ProjectSession
		var since int64
		if err := rows.Scan(&ps.Session, &ps.SID, &ps.Name, &ps.Status, &since); err != nil {
			return ProjectSession{}, fmt.Errorf("store: %w", err)
		}
		ps.Since = fromUnix(since)
		return ps, nil
	}, "SELECT session_id, sid, name, status, since FROM project_own_sessions WHERE project_id = ? ORDER BY sid", id)
}

// PutProjectSession creates the entry of a session, or replaces all of it
// but its SID.
func (s *Store) PutProjectSession(id string, ps ProjectSession) error {
	return s.exec(`INSERT INTO project_own_sessions (project_id, session_id, sid, name, status, since) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (project_id, session_id) DO UPDATE SET name = excluded.name, status = excluded.status, since = excluded.since`,
		id, ps.Session, ps.SID, ps.Name, ps.Status, unix(ps.Since))
}

// HideSession takes the session and its conversation, with every session that
// has it, out of all projects, or with hide unset lets them take part again.
func (s *Store) HideSession(session string, hide bool) error {
	const same = `(SELECT ?1 UNION SELECT o.id FROM sessions o JOIN sessions s
		ON o.harness = s.harness AND o.harness_session_id = s.harness_session_id WHERE s.id = ?1 AND s.harness_session_id != '')`
	return s.tx(func(tx *sql.Tx) error {
		if hide {
			if _, err := tx.Exec("INSERT INTO project_hidden (session_id) SELECT * FROM "+same+" WHERE true ON CONFLICT DO NOTHING", session); err != nil {
				return fmt.Errorf("store: %w", err)
			}
			return keepHidden(tx, session)
		}
		for _, q := range []string{
			"DELETE FROM project_hidden WHERE session_id IN " + same,
			`DELETE FROM project_hidden_conversations WHERE (harness, harness_session_id) IN
				(SELECT harness, harness_session_id FROM sessions WHERE id = ?1)`,
		} {
			if _, err := tx.Exec(q, session); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		return nil
	})
}

// keepHidden hides the session when its conversation is hidden, and its
// conversation when the session is: a conversation can go on in another
// session, and a session with another conversation.
func keepHidden(tx *sql.Tx, session string) error {
	for _, q := range []string{
		`INSERT INTO project_hidden (session_id) SELECT s.id FROM sessions s JOIN project_hidden_conversations c
			ON c.harness = s.harness AND c.harness_session_id = s.harness_session_id WHERE s.id = ? ON CONFLICT DO NOTHING`,
		`INSERT INTO project_hidden_conversations (harness, harness_session_id) SELECT s.harness, s.harness_session_id
			FROM sessions s JOIN project_hidden h ON h.session_id = s.id WHERE s.id = ? AND s.harness_session_id != '' ON CONFLICT DO NOTHING`,
	} {
		if _, err := tx.Exec(q, session); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

// HiddenSessions returns the sessions HideSession hides.
func (s *Store) HiddenSessions() (map[string]bool, error) {
	ids, err := queryAll(s.db, scanValue[string], "SELECT session_id FROM project_hidden")
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, err
}

// ProjectKey names the messages for the session sid of a project, for the
// reads of an inbox.
func ProjectKey(id, sid string) string { return id + ":" + sid }

// projectRows is the condition that inbox row t is for one of the ProjectKeys
// in ?2. The join starts at the keys, so the index of inbox_readers serves it.
func projectRows(t string) string {
	return t + `.row IN (SELECT r.row FROM json_each(?2) k CROSS JOIN inbox_readers r ON r.project_id = k.value ->> 0 AND r.sid = k.value ->> 1)`
}

// readerIn is the condition that the inbox_readers row r is for one of the
// ProjectKeys in ?2.
const readerIn = "(r.project_id, r.sid) IN (SELECT value ->> 0, value ->> 1 FROM json_each(?2))"

// projectKeys lists keys, each as a pair of project and session.
func projectKeys(keys []string) string {
	pairs := make([][2]string, len(keys))
	for i, k := range keys {
		pairs[i][0], pairs[i][1], _ = strings.Cut(k, ":")
	}
	b, _ := json.Marshal(pairs) // strings only
	return string(b)
}

// ProjectWaiting is a session that unread messages of a project are for.
// Name is set for messages to a session by name.
type ProjectWaiting struct{ SID, Name string }

// ofProject is the condition that an inbox row is of a project. The second half
// is what its index needs.
const ofProject = "project_id = ? AND project_id != ''"

const projectWaitings = "SELECT DISTINCT r.sid, i.to_name FROM inbox i JOIN inbox_readers r ON r.row = i.row WHERE i.project_id = ? AND i.project_id != ''"

// ProjectWaitings returns whom the unread messages of project id are for.
func (s *Store) ProjectWaitings(id string) ([]ProjectWaiting, error) {
	return queryAll(s.db, func(rows *sql.Rows) (ProjectWaiting, error) {
		var w ProjectWaiting
		if err := rows.Scan(&w.SID, &w.Name); err != nil {
			return ProjectWaiting{}, fmt.Errorf("store: %w", err)
		}
		return w, nil
	}, projectWaitings, id)
}

// ProjectUnread counts the unread messages of project id on this machine.
func (s *Store) ProjectUnread(id string) (int, error) {
	return countRows(s.db, "SELECT count(*) FROM inbox WHERE "+ofProject, id)
}

// ProjectRowSIDs returns the sessions a stored project message is for that have
// not read it.
func (s *Store) ProjectRowSIDs(row int64) ([]string, error) {
	return queryAll(s.db, scanValue[string], "SELECT sid FROM inbox_readers WHERE row = ?", row)
}

// ProjectOutgoing is a sealed project envelope waiting to be posted.
type ProjectOutgoing struct {
	ID        string
	Project   string
	Member    project.MemberID
	Lane      string
	Counter   uint64
	Envelope  project.Envelope
	CreatedAt time.Time
	Attempts  int
	NextTry   time.Time
}

// NextProjectCounter allocates the next counter of this machine's envelopes
// to member in lane, starting at 1. A counter is never handed out again.
func (t *Tx) NextProjectCounter(id string, member project.MemberID, lane string) (uint64, error) {
	var n uint64
	err := t.tx.QueryRow(`INSERT INTO project_counters (project_id, member, dir, lane, last) VALUES (?, ?, 'out', ?, 1)
		ON CONFLICT (project_id, member, dir, lane) DO UPDATE SET last = last + 1 RETURNING last`, id, member.String(), lane).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return n, nil
}

// QueueProjectOut adds o to the project outbox.
func (t *Tx) QueueProjectOut(o ProjectOutgoing) error {
	env, err := json.Marshal(o.Envelope)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	_, err = t.tx.Exec(`INSERT INTO project_outbox (id, project_id, member, lane, counter, envelope, created_at, next_try)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, o.ID, o.Project, o.Member.String(), o.Lane, o.Counter, env, unix(o.CreatedAt), unix(o.NextTry))
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// TextToldProjectMember records that a text to member had room first for the
// removes and blocks of this machine up to seq.
func (t *Tx) TextToldProjectMember(id string, member project.MemberID, seq int64) error {
	if _, err := t.tx.Exec("UPDATE project_members SET own_told = max(own_told, ?) WHERE project_id = ? AND member = ?", seq, id, member.String()); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// ToldProjectMember records that queued control envelopes tell member of the
// statements up to seq, and with a time in at that they began then to tell it
// all it may lack.
func (t *Tx) ToldProjectMember(id string, member project.MemberID, seq int64, at time.Time) error {
	if _, err := t.tx.Exec("UPDATE project_members SET told_seq = ?, told_at = coalesce(?, told_at) WHERE project_id = ? AND member = ?",
		seq, nullTime(at), id, member.String()); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// ProjectControlPending reports whether the outbox holds a control envelope
// for member.
func (s *Store) ProjectControlPending(id string, member project.MemberID) (bool, error) {
	n, err := countRows(s.db, "SELECT count(*) FROM project_outbox WHERE project_id = ? AND member = ? AND lane = 'control'", id, member.String())
	return n > 0, err
}

// DueProjectOut returns, for each member and lane, the oldest queued
// envelope if it is due at now.
func (s *Store) DueProjectOut(now time.Time) ([]ProjectOutgoing, error) {
	return queryAll(s.db, func(rows *sql.Rows) (ProjectOutgoing, error) {
		var o ProjectOutgoing
		var member string
		var env []byte
		var created, next int64
		if err := rows.Scan(&o.ID, &o.Project, &member, &o.Lane, &o.Counter, &env, &created, &o.Attempts, &next); err != nil {
			return ProjectOutgoing{}, fmt.Errorf("store: %w", err)
		}
		err := canonjson.DecodeStrict(env, &o.Envelope)
		if err == nil {
			o.Member, err = project.ParseMemberID(member)
		}
		if err != nil {
			return ProjectOutgoing{}, fmt.Errorf("store: stored project envelope: %w", err)
		}
		o.CreatedAt, o.NextTry = fromUnix(created), fromUnix(next)
		return o, nil
	}, `SELECT id, project_id, member, lane, counter, envelope, created_at, attempts, next_try FROM project_outbox o
		WHERE counter = (SELECT min(counter) FROM project_outbox WHERE project_id = o.project_id AND member = o.member AND lane = o.lane)
			AND next_try <= ?
		ORDER BY rowid`, unix(now))
}

// DeleteProjectOut removes the outbox row id.
func (s *Store) DeleteProjectOut(id string) error {
	return s.exec("DELETE FROM project_outbox WHERE id = ?", id)
}

// DropProjectMember removes what waits for member, sealed or not, whose
// messages then fail for reason, and its unread texts with their files. When
// it removed a text it checkpoints, so that the text leaves the WAL too;
// checkpointErr is from that, after everything is removed.
func (s *Store) DropProjectMember(id string, member project.MemberID, reason string) (err, checkpointErr error) {
	var texts int64
	err = s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE project_copies SET status = 'failed', error = ? WHERE status IN ('waiting', 'queued') AND member = ?
				AND sent_id IN (SELECT id FROM project_sent WHERE project_id = ?)`, reason, member.String(), id); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		for _, t := range []string{"project_outbox", "project_ack_out"} {
			if _, err := tx.Exec("DELETE FROM "+t+" WHERE project_id = ? AND member = ?", id, member.String()); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		r, err := tx.Exec("DELETE FROM inbox WHERE "+ofProject+" AND project_member = ?", id, member.String())
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if texts, err = r.RowsAffected(); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return clearSealed(tx)
	})
	if err != nil || texts == 0 {
		return err, nil
	}
	return nil, s.checkpoint()
}

// ReleaseProjectOut makes the outbox row id due at at when it was held longer.
func (s *Store) ReleaseProjectOut(id string, at time.Time) error {
	return s.exec("UPDATE project_outbox SET next_try = min(next_try, ?) WHERE id = ?", unix(at), id)
}

// MarkProjectRetry counts a failed attempt for the outbox row id and sets
// when it is next due.
func (s *Store) MarkProjectRetry(id string, next time.Time) error {
	return s.exec("UPDATE project_outbox SET attempts = attempts + 1, next_try = ? WHERE id = ?", unix(next), id)
}

// CopyWaiting is the status of a copy that is not sealed yet.
const CopyWaiting SignedStatus = "waiting"

// ProjectSent is a message this machine sent over a project. Name is the
// addressed session's as the other side listed it, for how "session". Text
// and Files are empty once every copy is sealed.
type ProjectSent struct {
	ID          string
	Project     string
	FromSession string
	FromSID     string
	FromName    string
	How         string
	Name        string
	Text        string
	CreatedAt   time.Time
	Copies      []ProjectCopy
	Files       []OutFile // without blobs, which each copy has of its own
}

// ProjectCopy is the envelope of a message for one member. ID is that of
// the envelope. Blobs are its uploads by file index.
type ProjectCopy struct {
	ID       string
	Member   project.MemberID
	Status   SignedStatus
	SentAt   time.Time
	Error    string
	Sessions []CopySession
	Blobs    map[int]string
}

// CopySession is a session a copy is for. Name is the one shown to the
// sender.
type CopySession struct {
	SID         string
	Name        string
	DeliveredAt time.Time
	ReadAt      time.Time
}

// PutProjectSent stores the new message m with its copies, all waiting.
func (s *Store) PutProjectSent(m ProjectSent) error {
	return s.tx(func(tx *sql.Tx) error {
		var n int
		var size int64
		if err := tx.QueryRow(`SELECT count(*), coalesce(sum(length(CAST(text AS BLOB))), 0) FROM project_sent p WHERE project_id = ?
			AND EXISTS (SELECT 1 FROM project_copies c WHERE c.sent_id = p.id AND c.status = 'waiting')`, m.Project).Scan(&n, &size); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n >= MaxProjectWaiting || size+int64(len(m.Text)) > MaxProjectWaitingBytes {
			return ErrProjectWaitingFull
		}
		if _, err := tx.Exec(`INSERT INTO project_sent (id, project_id, from_session, from_sid, from_name, how, name, text, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, m.ID, m.Project, m.FromSession, m.FromSID, m.FromName, m.How, m.Name, m.Text, unix(m.CreatedAt)); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		for _, c := range m.Copies {
			if _, err := tx.Exec("INSERT INTO project_copies (id, sent_id, member, status) VALUES (?, ?, ?, 'waiting')", c.ID, m.ID, c.Member.String()); err != nil {
				return fmt.Errorf("store: %w", err)
			}
			for i, se := range c.Sessions {
				if _, err := tx.Exec("INSERT INTO project_copy_sessions (copy_id, idx, sid, name) VALUES (?, ?, ?, ?)", c.ID, i, se.SID, se.Name); err != nil {
					return fmt.Errorf("store: %w", err)
				}
			}
		}
		for _, f := range m.Files {
			if _, err := tx.Exec("INSERT INTO project_files (sent_id, idx, name, size, sha256, key, spool) VALUES (?, ?, ?, ?, ?, ?, ?)",
				m.ID, f.Idx, f.Name, f.Size, f.SHA256[:], f.Key[:], f.Spool); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		return nil
	})
}

func (s *Store) projectSent(where string, args ...any) ([]ProjectSent, error) {
	ms, err := queryAll(s.db, func(rows *sql.Rows) (ProjectSent, error) {
		var m ProjectSent
		var created int64
		if err := rows.Scan(&m.ID, &m.Project, &m.FromSession, &m.FromSID, &m.FromName, &m.How, &m.Name, &m.Text, &created); err != nil {
			return ProjectSent{}, fmt.Errorf("store: %w", err)
		}
		m.CreatedAt = fromUnix(created)
		return m, nil
	}, "SELECT id, project_id, from_session, from_sid, from_name, how, name, text, created_at FROM project_sent p WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	for i := range ms {
		if ms[i].Copies, err = s.projectCopies(ms[i].ID); err != nil {
			return nil, err
		}
		if ms[i].Files, err = s.projectFiles(ms[i].ID); err != nil {
			return nil, err
		}
	}
	return ms, nil
}

func (s *Store) projectCopies(id string) ([]ProjectCopy, error) {
	cs, err := queryAll(s.db, func(rows *sql.Rows) (ProjectCopy, error) {
		var c ProjectCopy
		var member string
		var sent sql.NullInt64
		if err := rows.Scan(&c.ID, &member, &c.Status, &sent, &c.Error); err != nil {
			return ProjectCopy{}, fmt.Errorf("store: %w", err)
		}
		c.SentAt = fromNullUnix(sent)
		var err error
		c.Member, err = project.ParseMemberID(member)
		return c, err
	}, "SELECT id, member, status, sent_at, error FROM project_copies WHERE sent_id = ? ORDER BY rowid", id)
	if err != nil {
		return nil, err
	}
	for i := range cs {
		cs[i].Sessions, err = queryAll(s.db, func(rows *sql.Rows) (CopySession, error) {
			var se CopySession
			var delivered, read sql.NullInt64
			if err := rows.Scan(&se.SID, &se.Name, &delivered, &read); err != nil {
				return CopySession{}, fmt.Errorf("store: %w", err)
			}
			se.DeliveredAt, se.ReadAt = fromNullUnix(delivered), fromNullUnix(read)
			return se, nil
		}, "SELECT sid, name, delivered_at, read_at FROM project_copy_sessions WHERE copy_id = ? ORDER BY idx", cs[i].ID)
		if err != nil {
			return nil, err
		}
		type blob struct {
			idx int
			id  string
		}
		bs, err := queryAll(s.db, func(rows *sql.Rows) (blob, error) {
			var b blob
			if err := rows.Scan(&b.idx, &b.id); err != nil {
				return blob{}, fmt.Errorf("store: %w", err)
			}
			return b, nil
		}, "SELECT idx, blob_id FROM project_uploads WHERE copy_id = ?", cs[i].ID)
		if err != nil {
			return nil, err
		}
		cs[i].Blobs = make(map[int]string, len(bs))
		for _, b := range bs {
			cs[i].Blobs[b.idx] = b.id
		}
	}
	return cs, nil
}

func (s *Store) projectFiles(id string) ([]OutFile, error) {
	return queryAll(s.db, func(rows *sql.Rows) (OutFile, error) {
		var o OutFile
		var sum, key []byte
		if err := rows.Scan(&o.Idx, &o.Name, &o.Size, &sum, &key, &o.Spool); err != nil {
			return OutFile{}, fmt.Errorf("store: %w", err)
		}
		if len(sum) != len(o.SHA256) || len(key) != len(o.Key) {
			return OutFile{}, errors.New("store: stored file reference is malformed")
		}
		o.SHA256, o.Key = filecrypt.Hash(sum), filecrypt.Key(key)
		return o, nil
	}, "SELECT idx, name, size, sha256, key, spool FROM project_files WHERE sent_id = ? ORDER BY idx", id)
}

// WaitingProjectSent returns the messages with a copy that is not sealed
// yet, oldest first.
func (s *Store) WaitingProjectSent() ([]ProjectSent, error) {
	return s.projectSent("EXISTS (SELECT 1 FROM project_copies c WHERE c.sent_id = p.id AND c.status = 'waiting') ORDER BY p.rowid")
}

// ProjectSentBy returns up to limit messages session sent over projects,
// newest first.
func (s *Store) ProjectSentBy(session string, limit int) ([]ProjectSent, error) {
	return s.projectSent("from_session = ? ORDER BY created_at DESC, id LIMIT ?", session, limit)
}

// ProjectSentByID returns the message id sent over a project.
func (s *Store) ProjectSentByID(id string) (ProjectSent, bool, error) {
	ms, err := s.projectSent("id = ?", id)
	if err != nil || len(ms) == 0 {
		return ProjectSent{}, false, err
	}
	return ms[0], true, nil
}

// CopySealed records the waiting copy id as sealed in the envelope with hash
// h, sent at at, and erases the text and the files once no copy needs them.
func (t *Tx) CopySealed(id string, h envelope.SigHash, at time.Time) error {
	r, err := t.tx.Exec("UPDATE project_copies SET status = 'queued', sent_at = ?, sig_hash = ? WHERE id = ? AND status = 'waiting'", unix(at), h[:], id)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		return errors.Join(errors.New("store: the copy is sealed already"), err)
	}
	t.cleared = true
	return clearSealed(t.tx)
}

// clearSealed erases the text and files of the messages no copy waits for.
func clearSealed(tx *sql.Tx) error {
	const done = " NOT EXISTS (SELECT 1 FROM project_copies c WHERE c.sent_id = p.id AND c.status = 'waiting')"
	for _, q := range []string{
		"DELETE FROM project_files WHERE sent_id IN (SELECT id FROM project_sent p WHERE" + done + ")",
		"UPDATE project_sent AS p SET text = '' WHERE text != '' AND" + done,
	} {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

// EndCopy ends the copy id that was never delivered as st, which is refused
// or failed, for reason.
func (s *Store) EndCopy(id string, st SignedStatus, reason string) error {
	err := s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("UPDATE project_copies SET status = ?, error = ? WHERE id = ? AND status IN ('waiting', 'queued')", string(st), reason, id); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if _, err := tx.Exec("DELETE FROM project_outbox WHERE id = ?", id); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return clearSealed(tx)
	})
	if err != nil {
		return err
	}
	return s.checkpoint()
}

// CopySent records that the relay took the copy id and drops it from the
// outbox.
func (s *Store) CopySent(id string) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("UPDATE project_copies SET status = 'sent' WHERE id = ? AND status = 'queued'", id); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if _, err := tx.Exec("DELETE FROM project_outbox WHERE id = ?", id); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return nil
	})
}

// SetProjectBlob records the blob ID file idx of copy was uploaded as.
func (s *Store) SetProjectBlob(id string, idx int, blob string) error {
	return s.exec("INSERT INTO project_uploads (copy_id, idx, blob_id) VALUES (?, ?, ?) ON CONFLICT (copy_id, idx) DO UPDATE SET blob_id = excluded.blob_id",
		id, idx, blob)
}

// ProjectIncoming is a verified, opened text or control envelope. SIDs are
// the sessions a text is for, and Name the one it names, if any.
type ProjectIncoming struct {
	Project     string
	Member      project.MemberID
	ID, Lane    string
	Counter     uint64
	SentAt      time.Time
	ReceivedAt  time.Time
	SigHash     envelope.SigHash
	From        project.Session
	How         string
	Name        string
	SIDs        []string
	Others      int
	Text        string
	Refs        []filecrypt.Ref
	RefuseFiles bool
}

// takingPart selects from the own sessions o that are open and in their project.
// One that is hidden or left counts like one that ended: what the other side is
// told must not show whether it still runs. The next list writes its status, so
// the mark of a hidden one counts by itself.
const takingPart = `FROM project_own_sessions o JOIN sessions s ON s.id = o.session_id WHERE s.ended_at IS NULL AND o.status != ''
	AND NOT EXISTS (SELECT 1 FROM project_hidden h WHERE h.session_id = o.session_id)`

// textReaders returns the sessions of sids a text in project id is stored for,
// those takingPart, and the ones it is acknowledged for: "" for all it names.
// With none taking part it is stored for one that may come back, and with a name
// for the first of sids, whatever that is, for a successor with the name. A text
// to no name that names no session known here is stored for none. The
// acknowledgement does not tell these cases apart.
func textReaders(tx *sql.Tx, id, name string, sids []string) (readers, acked []string, err error) {
	var open, known []string
	for _, sid := range sids {
		n, err := countRows(tx, "SELECT count(*) "+takingPart+" AND o.project_id = ? AND o.sid = ?", id, sid)
		if err != nil {
			return nil, nil, err
		}
		if n > 0 && !slices.Contains(open, sid) {
			open = append(open, sid)
		}
		if n, err = countRows(tx, "SELECT count(*) FROM project_own_sessions WHERE project_id = ? AND sid = ?", id, sid); err != nil {
			return nil, nil, err
		}
		if n > 0 {
			known = append(known, sid)
		}
	}
	readers, acked = open, open
	if len(open) == 0 {
		acked = sids[:min(len(sids), 1)]
		if readers = known[:min(len(known), 1)]; len(known) == 0 && name != "" {
			readers = acked
		}
	}
	if len(acked) == len(sids) {
		acked = []string{""}
	}
	return readers, acked, nil
}

// What a full project deletes for a new text of the machine ?2, in this order.
// First texts whose readers have no row here any more, which nobody can read.
// Then those of that machine alone whose readers all ended: one of them could be
// resumed and read it, so no machine can push out what another one sent. A text
// for a hidden session stays, also once that ended, since the sender could tell
// from the room it makes. So does one to a name, for a successor, and one with a
// file that landed, which would be left without its message.
const makesRoom = `SELECT i.row, octet_length(i.text), EXISTS (SELECT 1 FROM inbox_readers r JOIN project_own_sessions o
		ON o.project_id = r.project_id AND o.sid = r.sid WHERE r.row = i.row) AS known
	FROM inbox i
	WHERE i.project_id = ?1 AND i.project_id != '' AND i.to_name = ''
		AND (i.project_member = ?2 OR NOT EXISTS (SELECT 1 FROM inbox_readers r JOIN project_own_sessions o
			ON o.project_id = r.project_id AND o.sid = r.sid WHERE r.row = i.row))
		AND NOT EXISTS (SELECT 1 FROM inbox_readers r JOIN project_own_sessions o ON o.project_id = r.project_id AND o.sid = r.sid
			LEFT JOIN sessions s ON s.id = o.session_id
			WHERE r.row = i.row AND (s.id IS NOT NULL AND s.ended_at IS NULL OR o.status = ''
				OR EXISTS (SELECT 1 FROM project_hidden h WHERE h.session_id = o.session_id)))
		AND NOT EXISTS (SELECT 1 FROM inbox_files f WHERE f.row = i.row AND f.state = 'landed')
	ORDER BY 3, 1`

// makeProjectRoom reports whether project id has room for the unread text of
// member, and what it deleted for that: anything, and texts to sessions that
// ended. With no room either way it deletes nothing.
func makeProjectRoom(tx *sql.Tx, id, member, text string) (room, dropped, ended bool, err error) {
	var n, size int
	if err := tx.QueryRow("SELECT count(*), coalesce(sum(octet_length(text)), 0) FROM inbox WHERE "+ofProject, id).Scan(&n, &size); err != nil {
		return false, false, false, fmt.Errorf("store: %w", err)
	}
	size += len(text)
	fits := func() bool { return n < MaxProjectUnread && size <= MaxProjectUnreadBytes }
	if fits() {
		return true, false, false, nil
	}
	type unread struct {
		row   int64
		size  int
		known bool
	}
	spare, err := queryAll(tx, func(rows *sql.Rows) (unread, error) {
		var u unread
		if err := rows.Scan(&u.row, &u.size, &u.known); err != nil {
			return u, fmt.Errorf("store: %w", err)
		}
		return u, nil
	}, makesRoom, id, member)
	if err != nil {
		return false, false, false, err
	}
	drop := 0
	for ; drop < len(spare) && !fits(); drop++ {
		n, size = n-1, size-spare[drop].size
	}
	if !fits() {
		return false, false, false, nil
	}
	for _, u := range spare[:drop] {
		if _, err := tx.Exec("DELETE FROM inbox WHERE row = ?", u.row); err != nil {
			return false, false, false, fmt.Errorf("store: %w", err)
		}
		ended = ended || u.known
	}
	return true, true, ended, nil
}

// dropBlobs has the files refs of a refused message deleted at the relay.
func dropBlobs(tx *sql.Tx, id string, refs []filecrypt.Ref, at time.Time) error {
	for _, r := range refs {
		if r.BlobID == "" {
			continue
		}
		if _, err := tx.Exec("INSERT INTO project_blob_drops (project_id, blob_id, created_at, next_try) VALUES (?1, ?2, ?3, ?3) ON CONFLICT DO NOTHING",
			id, r.BlobID, unix(at)); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	if _, err := tx.Exec(`DELETE FROM project_blob_drops WHERE project_id = ?1 AND rowid NOT IN
			(SELECT rowid FROM project_blob_drops WHERE project_id = ?1 ORDER BY created_at DESC, rowid DESC LIMIT ?2)`, id, MaxBlobDrops); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// queueDelivered acknowledges the text m as delivered to sids.
func queueDelivered(tx *sql.Tx, m ProjectIncoming, sids []string) error {
	for _, sid := range sids {
		if _, err := tx.Exec(`INSERT INTO project_ack_out (project_id, member, id, sid, kind, sent_at, sig_hash, queued_at)
			VALUES (?, ?, ?, ?, 'delivered', ?, ?, ?) ON CONFLICT DO NOTHING`, m.Project, m.Member.String(), m.ID, sid, unix(m.SentAt), m.SigHash[:], unix(m.ReceivedAt)); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

// AcceptProjectEnvelope is AcceptLinkEnvelope for a project. The text is stored
// once, for the sessions textReaders names, and acknowledged as delivered, to
// each of them by itself when it named others too. One the project has no room
// for (LinkFull) is not, so its sender never sees it delivered.
func (s *Store) AcceptProjectEnvelope(m ProjectIncoming) (LinkVerdict, uint64, error) {
	verdict, gap, dropped := LinkStored, uint64(0), false
	member := m.Member.String()
	err := s.tx(func(tx *sql.Tx) error {
		var h []byte
		err := tx.QueryRow("SELECT sig_hash FROM project_accepted WHERE project_id = ? AND member = ? AND id = ?", m.Project, member, m.ID).Scan(&h)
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
		n, err := countRows(tx, "SELECT count(*) FROM project_accepted WHERE project_id = ? AND member = ? AND lane = ? AND counter = ?",
			m.Project, member, m.Lane, m.Counter)
		if err != nil {
			return err
		}
		if n > 0 {
			verdict = LinkCounterConflict
			return nil
		}
		if _, err := tx.Exec("INSERT INTO project_accepted (project_id, member, id, lane, counter, sig_hash, sent_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
			m.Project, member, m.ID, m.Lane, m.Counter, m.SigHash[:], unix(m.SentAt)); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		var last uint64
		err = tx.QueryRow("SELECT last FROM project_counters WHERE project_id = ? AND member = ? AND dir = 'in' AND lane = ?", m.Project, member, m.Lane).Scan(&last)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: %w", err)
		}
		if m.Counter > last {
			gap = m.Counter - last - 1
			if _, err := tx.Exec(`INSERT INTO project_counters (project_id, member, dir, lane, last) VALUES (?, ?, 'in', ?, ?)
				ON CONFLICT (project_id, member, dir, lane) DO UPDATE SET last = excluded.last`, m.Project, member, m.Lane, m.Counter); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		if m.Lane != LaneText {
			return nil
		}
		sids, acked, err := textReaders(tx, m.Project, m.Name, m.SIDs)
		if err != nil {
			return err
		}
		if len(sids) == 0 {
			if err := dropBlobs(tx, m.Project, m.Refs, m.ReceivedAt); err != nil {
				return err
			}
			return queueDelivered(tx, m, acked)
		}
		room, some, ended, err := makeProjectRoom(tx, m.Project, member, m.Text)
		switch dropped = some; {
		case err != nil:
			return err
		case !room:
			verdict = LinkFull
			return dropBlobs(tx, m.Project, m.Refs, m.ReceivedAt)
		case ended:
			verdict = LinkMadeRoom
		}
		r, err := tx.Exec(`INSERT INTO inbox (id, to_session, from_session, from_device, sent_at, received_at, text, sig_hash,
				project_id, project_member, to_name, from_name, how, others)
			VALUES (?, '', ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, m.ID, m.From.ID, unix(m.SentAt), unix(m.ReceivedAt), m.Text, m.SigHash[:],
			m.Project, member, m.Name, m.From.Name, m.How, m.Others)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		row, err := r.LastInsertId()
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if err := storeLinkFiles(tx, row, m.Refs, m.RefuseFiles, m.ReceivedAt); err != nil {
			return err
		}
		if m.RefuseFiles {
			if err := dropBlobs(tx, m.Project, m.Refs, m.ReceivedAt); err != nil {
				return err
			}
		}
		for _, sid := range sids {
			if _, err := tx.Exec("INSERT INTO inbox_readers (row, project_id, sid) VALUES (?, ?, ?)", row, m.Project, sid); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		return queueDelivered(tx, m, acked)
	})
	if err != nil {
		return 0, 0, err
	}
	if dropped {
		// So the deleted texts leave the WAL too. When it fails the next one does it:
		// the envelope is taken in, and an error would have it come again.
		_ = s.checkpoint()
	}
	return verdict, gap, nil
}

// ProjectAckTarget is a member with queued acknowledgements.
type ProjectAckTarget struct {
	Project string
	Member  project.MemberID
}

// ProjectAckTargets returns the members with queued acknowledgements.
func (s *Store) ProjectAckTargets() ([]ProjectAckTarget, error) {
	return queryAll(s.db, func(rows *sql.Rows) (ProjectAckTarget, error) {
		var t ProjectAckTarget
		var member string
		if err := rows.Scan(&t.Project, &member); err != nil {
			return ProjectAckTarget{}, fmt.Errorf("store: %w", err)
		}
		var err error
		t.Member, err = project.ParseMemberID(member)
		return t, err
	}, "SELECT DISTINCT project_id, member FROM project_ack_out ORDER BY 1, 2")
}

// TakeProjectAcks removes and returns up to limit acknowledgements queued
// for member, oldest first.
func (t *Tx) TakeProjectAcks(id string, member project.MemberID, limit int) ([]project.Ack, error) {
	acks, err := queryAll(t.tx, func(rows *sql.Rows) (project.Ack, error) {
		var a project.Ack
		var sent int64
		var h []byte
		if err := rows.Scan(&a.ID, &a.Session, &a.Kind, &sent, &h); err != nil {
			return project.Ack{}, fmt.Errorf("store: %w", err)
		}
		a.SentAt = fromUnix(sent)
		var err error
		a.SigHash, err = sigHash(h)
		return a, err
	}, "SELECT id, sid, kind, sent_at, sig_hash FROM project_ack_out WHERE project_id = ? AND member = ? ORDER BY queued_at, rowid LIMIT ?", id, member.String(), limit)
	if err != nil {
		return nil, err
	}
	for _, a := range acks {
		if _, err := t.tx.Exec("DELETE FROM project_ack_out WHERE project_id = ? AND member = ? AND id = ? AND sid = ? AND kind = ?",
			id, member.String(), a.ID, a.Session, string(a.Kind)); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
	}
	return acks, nil
}

// ApplyProjectAcks applies the acknowledgements member sent, as ApplyLinkAcks
// does. A read one for a session the copy was not for conflicts too.
func (s *Store) ApplyProjectAcks(id string, member project.MemberID, acks []project.Ack, inWindow func(time.Time) bool, now time.Time) ([]project.Ack, error) {
	var conflicts []project.Ack
	err := s.tx(func(tx *sql.Tx) error {
		conflicts = nil
		for _, a := range acks {
			if !inWindow(a.SentAt) {
				continue
			}
			var h []byte
			err := tx.QueryRow(`SELECT c.sig_hash FROM project_copies c JOIN project_sent p ON p.id = c.sent_id
				WHERE c.id = ? AND c.member = ? AND p.project_id = ? AND c.sig_hash IS NOT NULL`, a.ID, member.String(), id).Scan(&h)
			if errors.Is(err, sql.ErrNoRows) || err == nil && !bytes.Equal(h, a.SigHash[:]) {
				conflicts = append(conflicts, a)
				continue
			}
			if err != nil {
				return fmt.Errorf("store: %w", err)
			}
			r, err := tx.Exec(`UPDATE project_copy_sessions SET delivered_at = coalesce(delivered_at, ?1), read_at = CASE WHEN ?2 = 'read' THEN coalesce(read_at, ?1) ELSE read_at END
				WHERE copy_id = ?3 AND (?4 = '' OR sid = ?4)`, unix(now), string(a.Kind), a.ID, a.Session)
			if err != nil {
				return fmt.Errorf("store: %w", err)
			}
			if n, err := r.RowsAffected(); err != nil {
				return fmt.Errorf("store: %w", err)
			} else if n == 0 {
				conflicts = append(conflicts, a)
			}
		}
		return nil
	})
	return conflicts, err
}
