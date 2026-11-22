package store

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
}
