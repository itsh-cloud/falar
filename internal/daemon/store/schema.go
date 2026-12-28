package store

// sentSinceMigration is the index of the migration that sets sent_since.
const sentSinceMigration = 1

// migrations are applied in order; the database's user_version is the
// number already applied. A released migration is never edited, only
// followed by a new one.
var migrations = []string{
	`
CREATE TABLE meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
) STRICT;

CREATE TABLE chain_links (
	seq  INTEGER PRIMARY KEY,
	link BLOB NOT NULL
) STRICT;

CREATE TABLE own_links (
	seq    INTEGER NOT NULL UNIQUE,
	hash   BLOB PRIMARY KEY,
	link   BLOB NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('pending', 'accepted', 'superseded', 'refused'))
) STRICT;
CREATE UNIQUE INDEX own_links_one_pending ON own_links (status) WHERE status = 'pending';

CREATE TABLE sessions (
	id          TEXT PRIMARY KEY,
	harness_pid INTEGER NOT NULL,
	harness     TEXT NOT NULL,
	workdir     TEXT NOT NULL,
	name        TEXT NOT NULL,
	status      TEXT NOT NULL,
	last_active INTEGER NOT NULL,
	ended_at    INTEGER
) STRICT;
CREATE INDEX sessions_live_pid ON sessions (harness_pid) WHERE ended_at IS NULL;

CREATE TABLE counters (
	peer TEXT NOT NULL,
	dir  TEXT NOT NULL CHECK (dir IN ('in', 'out')),
	last INTEGER NOT NULL,
	PRIMARY KEY (peer, dir)
) STRICT;

CREATE TABLE outbox (
	id         TEXT PRIMARY KEY,
	to_device  TEXT NOT NULL,
	to_session TEXT NOT NULL,
	counter    INTEGER NOT NULL,
	envelope   BLOB NOT NULL,
	created_at INTEGER NOT NULL,
	attempts   INTEGER NOT NULL DEFAULT 0,
	next_try   INTEGER NOT NULL,
	UNIQUE (to_device, counter)
) STRICT;

CREATE TABLE held (
	sender   TEXT NOT NULL,
	id       TEXT NOT NULL,
	envelope BLOB NOT NULL,
	size     INTEGER NOT NULL,
	until    INTEGER NOT NULL,
	PRIMARY KEY (sender, id)
) STRICT;

CREATE TABLE inbox (
	row          INTEGER PRIMARY KEY,
	id           TEXT NOT NULL,
	to_session   TEXT NOT NULL,
	from_session TEXT NOT NULL,
	from_device  TEXT NOT NULL,
	sent_at      INTEGER NOT NULL,
	received_at  INTEGER NOT NULL,
	text         TEXT NOT NULL
) STRICT;
CREATE INDEX inbox_session ON inbox (to_session, row);

CREATE TABLE seen (
	from_device TEXT NOT NULL,
	id          TEXT NOT NULL,
	expires_at  INTEGER NOT NULL,
	PRIMARY KEY (from_device, id)
) STRICT;

CREATE TABLE warnings (
	kind     TEXT NOT NULL,
	subject  TEXT NOT NULL,
	first_at INTEGER NOT NULL,
	last_at  INTEGER NOT NULL,
	count    INTEGER NOT NULL,
	detail   TEXT NOT NULL,
	relay    INTEGER NOT NULL CHECK (relay IN (0, 1)),
	PRIMARY KEY (kind, subject)
) STRICT;
`,
	// Lanes: counters and the outbox are kept per (device, lane), and what
	// was queued before lanes existed was text. Times are unix seconds;
	// pending_since and owed_since are reachable_uptime seconds;
	// announced_seq is the highest own link announced to the peer.
	`
CREATE TABLE counters_v2 (
	peer TEXT NOT NULL,
	dir  TEXT NOT NULL CHECK (dir IN ('in', 'out')),
	lane TEXT NOT NULL CHECK (lane IN ('text', 'control')),
	last INTEGER NOT NULL,
	PRIMARY KEY (peer, dir, lane)
) STRICT;
INSERT INTO counters_v2 (peer, dir, lane, last) SELECT peer, dir, 'text', last FROM counters;
DROP TABLE counters;
ALTER TABLE counters_v2 RENAME TO counters;

CREATE TABLE outbox_v2 (
	id         TEXT PRIMARY KEY,
	to_device  TEXT NOT NULL,
	to_session TEXT NOT NULL,
	lane       TEXT NOT NULL CHECK (lane IN ('text', 'control')),
	counter    INTEGER NOT NULL,
	envelope   BLOB NOT NULL,
	created_at INTEGER NOT NULL,
	attempts   INTEGER NOT NULL DEFAULT 0,
	next_try   INTEGER NOT NULL,
	UNIQUE (to_device, lane, counter)
) STRICT;
INSERT INTO outbox_v2 (id, to_device, to_session, lane, counter, envelope, created_at, attempts, next_try)
	SELECT id, to_device, to_session, 'text', counter, envelope, created_at, attempts, next_try FROM outbox ORDER BY rowid;
DROP TABLE outbox;
ALTER TABLE outbox_v2 RENAME TO outbox;

ALTER TABLE inbox ADD COLUMN sig_hash BLOB;

CREATE TABLE signed (
	id            TEXT PRIMARY KEY,
	lane          TEXT NOT NULL CHECK (lane IN ('text', 'control')),
	form          TEXT NOT NULL CHECK (form IN ('text', 'announcement', 'ack')),
	from_session  TEXT NOT NULL,
	to_device     TEXT NOT NULL,
	to_session    TEXT NOT NULL,
	sent_at       INTEGER NOT NULL,
	first_post_at INTEGER,
	sig_hash      BLOB NOT NULL,
	status        TEXT NOT NULL CHECK (status IN ('queued', 'sent', 'delivered', 'read', 'expired', 'refused')),
	delivered_at  INTEGER,
	read_at       INTEGER,
	purge_at      INTEGER NOT NULL
) STRICT;
CREATE INDEX signed_to ON signed (to_device, sent_at);
CREATE INDEX signed_session ON signed (from_session, sent_at);

CREATE TABLE accepted (
	from_device TEXT NOT NULL,
	id          TEXT NOT NULL,
	lane        TEXT NOT NULL CHECK (lane IN ('text', 'control')),
	form        TEXT NOT NULL CHECK (form IN ('text', 'announcement', 'ack')),
	sent_at     INTEGER NOT NULL,
	sig_hash    BLOB NOT NULL,
	PRIMARY KEY (from_device, id)
) STRICT;
CREATE INDEX accepted_sent ON accepted (from_device, sent_at);

CREATE TABLE held_out (
	id           TEXT PRIMARY KEY,
	from_session TEXT NOT NULL,
	to_device    TEXT NOT NULL,
	to_session   TEXT NOT NULL,
	text         TEXT NOT NULL,
	created_at   INTEGER NOT NULL,
	reason       TEXT NOT NULL CHECK (reason IN ('key_age', 'key_unavailable')),
	status       TEXT NOT NULL CHECK (status IN ('held', 'expired'))
) STRICT;
CREATE INDEX held_out_to ON held_out (to_device, created_at);

CREATE TABLE ack_out (
	to_device TEXT NOT NULL,
	id        TEXT NOT NULL,
	sent_at   INTEGER NOT NULL,
	kind      TEXT NOT NULL CHECK (kind IN ('delivered', 'read')),
	sig_hash  BLOB NOT NULL,
	queued_at INTEGER NOT NULL,
	PRIMARY KEY (to_device, id, kind)
) STRICT;

CREATE TABLE peer_keys (
	hash BLOB PRIMARY KEY,
	key  BLOB NOT NULL
) STRICT;

CREATE TABLE peers (
	device        TEXT PRIMARY KEY,
	seq           INTEGER,
	head          BLOB,
	seen_at       INTEGER,
	ack_at        INTEGER,
	pending_seq   INTEGER,
	pending_since INTEGER,
	owed_since    INTEGER,
	announced_seq INTEGER
) STRICT;

INSERT INTO meta (key, value) VALUES ('sent_since', CAST(unixepoch() + 300 AS TEXT));
INSERT INTO meta (key, value) VALUES ('confirm_from_seq', CAST(coalesce((SELECT max(seq) FROM chain_links), 0) AS TEXT));
`,
	// Files. A send with files, and each later send from its session to the
	// same recipient session until it is sealed, waits in file_sends; its
	// files wait in out_files with their key beside the spooled ciphertext.
	// Received files wait in inbox_files with their key until they land or
	// fail. Times are unix seconds.
	`
CREATE TABLE file_sends (
	id           TEXT PRIMARY KEY,
	from_session TEXT NOT NULL,
	to_device    TEXT NOT NULL,
	to_session   TEXT NOT NULL,
	text         TEXT NOT NULL,
	created_at   INTEGER NOT NULL,
	error        TEXT
) STRICT;
CREATE INDEX file_sends_pair ON file_sends (from_session, to_session) WHERE error IS NULL;

CREATE TABLE out_files (
	id      TEXT NOT NULL REFERENCES file_sends (id) ON DELETE CASCADE,
	idx     INTEGER NOT NULL,
	name    TEXT NOT NULL,
	size    INTEGER NOT NULL,
	sha256  BLOB NOT NULL,
	key     BLOB,
	spool   TEXT,
	blob_id TEXT,
	PRIMARY KEY (id, idx)
) STRICT;

CREATE TABLE inbox_files (
	row        INTEGER NOT NULL REFERENCES inbox (row) ON DELETE CASCADE,
	idx        INTEGER NOT NULL,
	name       TEXT NOT NULL,
	local_name TEXT,
	size       INTEGER NOT NULL,
	sha256     BLOB NOT NULL,
	key        BLOB,
	blob_id    TEXT NOT NULL,
	state      TEXT NOT NULL CHECK (state IN ('pending', 'landed', 'failed')),
	path       TEXT,
	error      TEXT,
	attempts   INTEGER NOT NULL DEFAULT 0,
	next_try   INTEGER NOT NULL,
	PRIMARY KEY (row, idx)
) STRICT;
CREATE INDEX inbox_files_pending ON inbox_files (next_try) WHERE state = 'pending';
`,
	// Harness correlation. harness_session_id is the harness's own ID for
	// the session, hook_seen_at the last hook from it (unix seconds),
	// codex_home the CODEX_HOME its hooks reported and permission_mode the
	// last mode they reported.
	`
ALTER TABLE sessions ADD COLUMN harness_session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN hook_seen_at INTEGER;
ALTER TABLE sessions ADD COLUMN codex_home TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN permission_mode TEXT NOT NULL DEFAULT '';
CREATE INDEX sessions_live_harness ON sessions (harness, harness_session_id) WHERE ended_at IS NULL;
`,
	// Cross-account links. xlinks.pending is the request the relay has not
	// taken, resent unchanged; xlink_keys records every own encryption key a
	// stored record named, kept with the link's other rows rather than with
	// the private key. sessions.dir is the resolved directory a session's
	// name came from; neither it nor xlinks.workdir is ever sent. Link rows
	// of inbox, signed and file_sends carry their link ID and empty session
	// and device columns. Times are unix seconds.
	`
CREATE TABLE xlinks (
	id             TEXT PRIMARY KEY,
	role           TEXT NOT NULL CHECK (role IN ('inviter', 'redeemer')),
	state          TEXT NOT NULL CHECK (state IN ('invited', 'redeeming', 'redeemed', 'active', 'ended')),
	label          TEXT NOT NULL,
	session_name   TEXT NOT NULL,
	workdir        TEXT NOT NULL,
	fingerprint    TEXT NOT NULL DEFAULT '',
	files_in       INTEGER NOT NULL DEFAULT 0 CHECK (files_in IN (0, 1)),
	wake           INTEGER NOT NULL DEFAULT 0 CHECK (wake IN (0, 1)),
	peer_sign      BLOB,
	peer_enc       BLOB,
	peer_key_since INTEGER,
	peer_files     INTEGER NOT NULL DEFAULT 0 CHECK (peer_files IN (0, 1)),
	peer_seq       INTEGER NOT NULL DEFAULT 0,
	own_seq        INTEGER NOT NULL DEFAULT 0,
	own_key_since  INTEGER NOT NULL,
	pending        BLOB,
	created_at     INTEGER NOT NULL,
	expires_at     INTEGER NOT NULL,
	ended_at       INTEGER,
	end_reason     TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE UNIQUE INDEX xlinks_label ON xlinks (label) WHERE state != 'ended';
CREATE INDEX xlinks_session ON xlinks (session_name) WHERE state != 'ended';

CREATE TABLE xlink_keys (
	link_id     TEXT NOT NULL,
	key_id      BLOB NOT NULL,
	replaced_at INTEGER,
	PRIMARY KEY (link_id, key_id)
) STRICT;

ALTER TABLE sessions ADD COLUMN dir TEXT NOT NULL DEFAULT '';

CREATE TABLE xlink_counters (
	link_id TEXT NOT NULL,
	dir     TEXT NOT NULL CHECK (dir IN ('in', 'out')),
	lane    TEXT NOT NULL CHECK (lane IN ('text', 'control')),
	last    INTEGER NOT NULL,
	PRIMARY KEY (link_id, dir, lane)
) STRICT;

CREATE TABLE xlink_outbox (
	id         TEXT PRIMARY KEY,
	link_id    TEXT NOT NULL,
	lane       TEXT NOT NULL CHECK (lane IN ('text', 'control')),
	counter    INTEGER NOT NULL,
	envelope   BLOB NOT NULL,
	created_at INTEGER NOT NULL,
	attempts   INTEGER NOT NULL DEFAULT 0,
	next_try   INTEGER NOT NULL,
	UNIQUE (link_id, lane, counter)
) STRICT;

CREATE TABLE xlink_accepted (
	link_id  TEXT NOT NULL,
	id       TEXT NOT NULL,
	lane     TEXT NOT NULL CHECK (lane IN ('text', 'control')),
	counter  INTEGER NOT NULL,
	sig_hash BLOB NOT NULL,
	sent_at  INTEGER NOT NULL,
	PRIMARY KEY (link_id, id),
	UNIQUE (link_id, lane, counter)
) STRICT;

CREATE TABLE xlink_ack_out (
	link_id   TEXT NOT NULL,
	id        TEXT NOT NULL,
	sent_at   INTEGER NOT NULL,
	kind      TEXT NOT NULL CHECK (kind IN ('delivered', 'read')),
	sig_hash  BLOB NOT NULL,
	queued_at INTEGER NOT NULL,
	PRIMARY KEY (link_id, id, kind)
) STRICT;

ALTER TABLE inbox ADD COLUMN link_id TEXT NOT NULL DEFAULT '';
CREATE INDEX inbox_link ON inbox (link_id, row) WHERE link_id != '';
ALTER TABLE signed ADD COLUMN link_id TEXT NOT NULL DEFAULT '';
ALTER TABLE file_sends ADD COLUMN link_id TEXT NOT NULL DEFAULT '';
`,
	`
ALTER TABLE sessions ADD COLUMN harness_start INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN mcp_pid INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN mcp_start INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN user_ended INTEGER NOT NULL DEFAULT 0;
`,
	// Operations an agent prepared for the user to confirm. op_codes
	// outlives them, so a code seen earlier never names a newer operation.
	// Times are unix seconds.
	`
CREATE TABLE ops (
	id         TEXT PRIMARY KEY,
	code       TEXT NOT NULL UNIQUE,
	kind       TEXT NOT NULL,
	session_id TEXT NOT NULL,
	params     BLOB NOT NULL,
	digest     TEXT NOT NULL,
	step       INTEGER NOT NULL DEFAULT 0,
	pairing    TEXT NOT NULL DEFAULT '',
	joiner     TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX ops_session ON ops (session_id);

CREATE TABLE op_codes (
	code      TEXT PRIMARY KEY,
	issued_at INTEGER NOT NULL
) STRICT;

CREATE TABLE op_events (
	session_id TEXT NOT NULL,
	kind       TEXT NOT NULL,
	event      TEXT NOT NULL CHECK (event IN ('prepare', 'ran', 'decline')),
	at         INTEGER NOT NULL
) STRICT;
CREATE INDEX op_events_session ON op_events (session_id, at);

CREATE TABLE op_stops (
	session_id TEXT PRIMARY KEY,
	at         INTEGER NOT NULL
) STRICT;
`,
	// Project links. projects holds the ones this machine set up or joined,
	// project_known the others of its account as the relay last listed them.
	// projects.repo, rel, dir and folder are never sent. A session or member
	// in these tables is named by its ID made for the project; only
	// project_own_sessions maps a session to the local one.
	// project_statements.unposted marks an own statement the relay has not
	// taken yet, and its seq is the order in which this machine learned them.
	// project_blob_drops are the files of refused messages still to be deleted
	// at the relay. Text and files wait in project_sent and project_files until
	// every copy is sealed. Project rows of inbox have empty session, device and
	// link columns except from_session, the sender's ID made for the project;
	// inbox_readers has the sessions one is for that have not read it.
	// inbox is rebuilt because the daemon remembers rows it woke for or showed,
	// so a row number must never come back; dropping the old table empties
	// inbox_files through its cascade.
	// Times are unix seconds.
	`
ALTER TABLE sessions ADD COLUMN projects INTEGER NOT NULL DEFAULT 0;

CREATE TABLE projects (
	id            TEXT PRIMARY KEY,
	side          INTEGER NOT NULL CHECK (side IN (0, 1)),
	state         TEXT NOT NULL CHECK (state IN ('invited', 'redeeming', 'redeemed', 'joining', 'active', 'ended')),
	label         TEXT NOT NULL,
	repo          TEXT NOT NULL,
	rel           TEXT NOT NULL,
	dir           TEXT NOT NULL,
	folder        TEXT NOT NULL,
	fingerprint   TEXT NOT NULL DEFAULT '',
	files_in      INTEGER NOT NULL DEFAULT 0 CHECK (files_in IN (0, 1)),
	wake          INTEGER NOT NULL DEFAULT 0 CHECK (wake IN (0, 1)),
	root0         BLOB,
	root1         BLOB,
	own_sign      BLOB NOT NULL,
	own_seq       INTEGER NOT NULL DEFAULT 0,
	own_key_since INTEGER NOT NULL,
	fresh_key     INTEGER NOT NULL DEFAULT 0 CHECK (fresh_key IN (0, 1)),
	paused        TEXT NOT NULL DEFAULT '',
	pending       BLOB,
	created_at    INTEGER NOT NULL,
	expires_at    INTEGER NOT NULL,
	ended_at      INTEGER,
	end_reason    TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE UNIQUE INDEX projects_label ON projects (label) WHERE state != 'ended';

CREATE TABLE project_known (
	id     TEXT PRIMARY KEY,
	entry  BLOB NOT NULL
) STRICT;

CREATE TABLE project_keys (
	project_id  TEXT NOT NULL,
	key_id      BLOB NOT NULL,
	replaced_at INTEGER,
	PRIMARY KEY (project_id, key_id)
) STRICT;

CREATE TABLE project_statements (
	seq        INTEGER PRIMARY KEY AUTOINCREMENT,
	project_id TEXT NOT NULL,
	id         BLOB NOT NULL,
	side       INTEGER NOT NULL,
	record     BLOB NOT NULL,
	unposted   INTEGER NOT NULL DEFAULT 0,
	UNIQUE (project_id, id)
) STRICT;

CREATE TABLE project_members (
	project_id       TEXT NOT NULL,
	member           TEXT NOT NULL,
	side             INTEGER NOT NULL,
	device           TEXT NOT NULL DEFAULT '',
	proven           INTEGER NOT NULL DEFAULT 0,
	live_since       INTEGER,
	online           INTEGER NOT NULL DEFAULT 0,
	enc              BLOB,
	key_since        INTEGER,
	files            INTEGER NOT NULL DEFAULT 0,
	seq              INTEGER NOT NULL DEFAULT 0,
	equal_seq        INTEGER NOT NULL DEFAULT 0,
	told_seq         INTEGER NOT NULL DEFAULT 0,
	told_at          INTEGER,
	own_told         INTEGER NOT NULL DEFAULT 0,
	sessions         BLOB,
	sessions_counter INTEGER NOT NULL DEFAULT 0,
	sessions_hash    BLOB,
	sessions_at      INTEGER,
	PRIMARY KEY (project_id, member)
) STRICT;

CREATE TABLE project_blob_drops (
	project_id TEXT NOT NULL,
	blob_id    TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	next_try   INTEGER NOT NULL,
	PRIMARY KEY (project_id, blob_id)
) STRICT;

CREATE TABLE project_cards (
	project_id TEXT NOT NULL,
	device     TEXT NOT NULL,
	enc_hash   BLOB NOT NULL,
	PRIMARY KEY (project_id, device)
) STRICT;

CREATE TABLE project_own_sessions (
	project_id TEXT NOT NULL,
	session_id TEXT NOT NULL,
	sid        TEXT NOT NULL UNIQUE,
	name       TEXT NOT NULL,
	status     TEXT NOT NULL,
	since      INTEGER NOT NULL,
	PRIMARY KEY (project_id, session_id)
) STRICT;

CREATE TABLE project_hidden (
	session_id TEXT PRIMARY KEY
) STRICT;

CREATE TABLE project_hidden_conversations (
	harness            TEXT NOT NULL,
	harness_session_id TEXT NOT NULL,
	PRIMARY KEY (harness, harness_session_id)
) STRICT;

CREATE TABLE project_counters (
	project_id TEXT NOT NULL,
	member     TEXT NOT NULL,
	dir        TEXT NOT NULL CHECK (dir IN ('in', 'out')),
	lane       TEXT NOT NULL CHECK (lane IN ('text', 'control', 'sessions')),
	last       INTEGER NOT NULL,
	PRIMARY KEY (project_id, member, dir, lane)
) STRICT;

CREATE TABLE project_outbox (
	id         TEXT PRIMARY KEY,
	project_id TEXT NOT NULL,
	member     TEXT NOT NULL,
	lane       TEXT NOT NULL CHECK (lane IN ('text', 'control')),
	counter    INTEGER NOT NULL,
	envelope   BLOB NOT NULL,
	created_at INTEGER NOT NULL,
	attempts   INTEGER NOT NULL DEFAULT 0,
	next_try   INTEGER NOT NULL,
	UNIQUE (project_id, member, lane, counter)
) STRICT;

CREATE TABLE project_accepted (
	project_id TEXT NOT NULL,
	member     TEXT NOT NULL,
	id         TEXT NOT NULL,
	lane       TEXT NOT NULL,
	counter    INTEGER NOT NULL,
	sig_hash   BLOB NOT NULL,
	sent_at    INTEGER NOT NULL,
	PRIMARY KEY (project_id, member, id),
	UNIQUE (project_id, member, lane, counter)
) STRICT;

CREATE TABLE project_ack_out (
	project_id TEXT NOT NULL,
	member     TEXT NOT NULL,
	id         TEXT NOT NULL,
	sid        TEXT NOT NULL,
	kind       TEXT NOT NULL CHECK (kind IN ('delivered', 'read')),
	sent_at    INTEGER NOT NULL,
	sig_hash   BLOB NOT NULL,
	queued_at  INTEGER NOT NULL,
	PRIMARY KEY (project_id, member, id, sid, kind)
) STRICT;

CREATE TABLE project_sent (
	id           TEXT PRIMARY KEY,
	project_id   TEXT NOT NULL,
	from_session TEXT NOT NULL,
	from_sid     TEXT NOT NULL,
	from_name    TEXT NOT NULL,
	how          TEXT NOT NULL CHECK (how IN ('session', 'free', 'all')),
	name         TEXT NOT NULL,
	text         TEXT NOT NULL,
	created_at   INTEGER NOT NULL
) STRICT;
CREATE INDEX project_sent_session ON project_sent (from_session, created_at);

CREATE TABLE project_copies (
	id       TEXT PRIMARY KEY,
	sent_id  TEXT NOT NULL REFERENCES project_sent (id) ON DELETE CASCADE,
	member   TEXT NOT NULL,
	status   TEXT NOT NULL CHECK (status IN ('waiting', 'queued', 'sent', 'expired', 'refused', 'failed')),
	sent_at  INTEGER,
	sig_hash BLOB,
	error    TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX project_copies_sent ON project_copies (sent_id);

CREATE TABLE project_copy_sessions (
	copy_id      TEXT NOT NULL REFERENCES project_copies (id) ON DELETE CASCADE,
	idx          INTEGER NOT NULL,
	sid          TEXT NOT NULL,
	name         TEXT NOT NULL,
	delivered_at INTEGER,
	read_at      INTEGER,
	PRIMARY KEY (copy_id, sid)
) STRICT;

CREATE TABLE project_files (
	sent_id TEXT NOT NULL REFERENCES project_sent (id) ON DELETE CASCADE,
	idx     INTEGER NOT NULL,
	name    TEXT NOT NULL,
	size    INTEGER NOT NULL,
	sha256  BLOB NOT NULL,
	key     BLOB NOT NULL,
	spool   TEXT NOT NULL,
	PRIMARY KEY (sent_id, idx)
) STRICT;

CREATE TABLE project_uploads (
	copy_id TEXT NOT NULL REFERENCES project_copies (id) ON DELETE CASCADE,
	idx     INTEGER NOT NULL,
	blob_id TEXT NOT NULL,
	PRIMARY KEY (copy_id, idx)
) STRICT;

CREATE TABLE inbox_new (
	row            INTEGER PRIMARY KEY AUTOINCREMENT,
	id             TEXT NOT NULL,
	to_session     TEXT NOT NULL,
	from_session   TEXT NOT NULL,
	from_device    TEXT NOT NULL,
	sent_at        INTEGER NOT NULL,
	received_at    INTEGER NOT NULL,
	text           TEXT NOT NULL,
	sig_hash       BLOB,
	link_id        TEXT NOT NULL DEFAULT '',
	project_id     TEXT NOT NULL DEFAULT '',
	project_member TEXT NOT NULL DEFAULT '',
	to_name        TEXT NOT NULL DEFAULT '',
	from_name      TEXT NOT NULL DEFAULT '',
	how            TEXT NOT NULL DEFAULT '',
	others         INTEGER NOT NULL DEFAULT 0
) STRICT;
INSERT INTO inbox_new (row, id, to_session, from_session, from_device, sent_at, received_at, text, sig_hash, link_id)
	SELECT row, id, to_session, from_session, from_device, sent_at, received_at, text, sig_hash, link_id FROM inbox;
CREATE TABLE inbox_files_kept AS SELECT * FROM inbox_files;
DROP TABLE inbox;
ALTER TABLE inbox_new RENAME TO inbox;
INSERT INTO inbox_files SELECT * FROM inbox_files_kept;
DROP TABLE inbox_files_kept;
CREATE INDEX inbox_session ON inbox (to_session, row);
CREATE INDEX inbox_link ON inbox (link_id, row) WHERE link_id != '';
CREATE INDEX inbox_project ON inbox (project_id, project_member) WHERE project_id != '';

CREATE TABLE inbox_readers (
	row        INTEGER NOT NULL REFERENCES inbox (row) ON DELETE CASCADE,
	project_id TEXT NOT NULL,
	sid        TEXT NOT NULL,
	PRIMARY KEY (row, sid)
) STRICT, WITHOUT ROWID;
CREATE INDEX inbox_readers_sid ON inbox_readers (project_id, sid);
`,
}
