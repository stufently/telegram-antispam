package store

import "database/sql"

const schema = `
CREATE TABLE IF NOT EXISTS updates (
	update_id INTEGER PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS chats (
	chat_id     INTEGER PRIMARY KEY,
	enabled     INTEGER NOT NULL DEFAULT 1,
	dry_run     INTEGER NOT NULL DEFAULT 1,
	linked_chat_id INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS chat_aliases (
	old_id INTEGER PRIMARY KEY,
	new_id INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	chat_id      INTEGER NOT NULL,
	message_id   INTEGER NOT NULL,
	user_id      INTEGER NOT NULL DEFAULT 0,
	sender_chat_id INTEGER NOT NULL DEFAULT 0,
	state        TEXT    NOT NULL,
	dry_run      INTEGER NOT NULL DEFAULT 1,
	decision     TEXT    NOT NULL DEFAULT '',
	created_at   INTEGER NOT NULL DEFAULT (strftime('%s','now')),
	UNIQUE(chat_id, message_id)
);
CREATE TABLE IF NOT EXISTS incident_cards (
 incident_id INTEGER PRIMARY KEY REFERENCES incidents(id),
 chat_id INTEGER NOT NULL,
 message_id INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
	incident_id      INTEGER NOT NULL,
	admin_chat_id    INTEGER NOT NULL,
	admin_message_id INTEGER NOT NULL,
	FOREIGN KEY(incident_id) REFERENCES incidents(id)
);
CREATE TABLE IF NOT EXISTS incident_tokens (
	incident_id INTEGER PRIMARY KEY,
	tokens      TEXT    NOT NULL,
	created_at  INTEGER NOT NULL DEFAULT (strftime('%s','now')),
	FOREIGN KEY(incident_id) REFERENCES incidents(id)
);
CREATE TABLE IF NOT EXISTS jev_gibberish (
	chat_id    INTEGER NOT NULL,
	message_id INTEGER NOT NULL,
	score      REAL    NOT NULL,
	created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
	PRIMARY KEY(chat_id, message_id)
);
CREATE TABLE IF NOT EXISTS audit (
	incident_id INTEGER NOT NULL,
	action      TEXT    NOT NULL,
	scope       TEXT    NOT NULL,
	reason      TEXT    NOT NULL,
	signals     TEXT    NOT NULL,
	created_at  INTEGER NOT NULL DEFAULT (strftime('%s','now'))
);
CREATE TABLE IF NOT EXISTS samples (
	scope           TEXT NOT NULL,
	label           TEXT NOT NULL,
	origin          TEXT NOT NULL,
	normalized_hash TEXT NOT NULL,
	UNIQUE(scope, label, normalized_hash)
);
CREATE TABLE IF NOT EXISTS users (
	chat_id          INTEGER NOT NULL,
	user_id          INTEGER NOT NULL,
	meaningful_count INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY(chat_id, user_id)
);
CREATE TABLE IF NOT EXISTS bayes_tokens (
	scope TEXT    NOT NULL,
	token TEXT    NOT NULL,
	label TEXT    NOT NULL,
	count INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY(scope, token, label)
);
CREATE TABLE IF NOT EXISTS bayes_totals (
	scope  TEXT    NOT NULL,
	label  TEXT    NOT NULL,
	docs   INTEGER NOT NULL DEFAULT 0,
	tokens INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY(scope, label)
);
CREATE TABLE IF NOT EXISTS trust_seen (
	chat_id     INTEGER NOT NULL,
	user_id     INTEGER NOT NULL,
	fingerprint TEXT    NOT NULL,
	created_at  INTEGER NOT NULL DEFAULT (strftime('%s','now')),
	PRIMARY KEY (chat_id, user_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS user_identity (
	chat_id      INTEGER NOT NULL,
	user_id      INTEGER NOT NULL,
	username     TEXT    NOT NULL DEFAULT '',
	display_name TEXT    NOT NULL DEFAULT '',
	updated_at   INTEGER NOT NULL DEFAULT (strftime('%s','now')),
	PRIMARY KEY(chat_id, user_id)
);
CREATE TABLE IF NOT EXISTS welcome_sent (
	chat_id    INTEGER NOT NULL,
	user_id    INTEGER NOT NULL,
	created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
	PRIMARY KEY(chat_id, user_id)
);
CREATE TABLE IF NOT EXISTS captcha_challenges (
	chat_id      INTEGER NOT NULL,
	user_id      INTEGER NOT NULL,
	attempt      INTEGER NOT NULL,
	state        TEXT    NOT NULL,
	deadline     INTEGER NOT NULL,
	fail_action  TEXT    NOT NULL DEFAULT '',
	tries        INTEGER NOT NULL DEFAULT 0,
	ephemeral_id INTEGER NOT NULL DEFAULT 0,
	message_id     INTEGER NOT NULL DEFAULT 0,
	created_at     INTEGER NOT NULL,
	updated_at     INTEGER,
	mode           TEXT    NOT NULL DEFAULT 'button',
	prompt_chat_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY(chat_id, user_id)
);
`

// Migrate creates all tables if absent, then applies any additive column
// migrations needed by pre-existing databases. It is idempotent.
func (db *DB) Migrate() error {
	return db.Write(func(tx *sql.Tx) error {
		if _, err := tx.Exec(schema); err != nil {
			return err
		}
		if err := addColumnIfMissing(tx, "users", "meaningful_count",
			"INTEGER NOT NULL DEFAULT 0"); err != nil {
			return err
		}
		if err := addColumnIfMissing(tx, "incidents", "decision",
			"TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
		// Needed to undo a sanction against a CHANNEL: those are banned
		// with banChatSenderChat, which takes the channel's id, and the
		// incident otherwise records only a user id (0 for a channel post).
		// Without this column the admin-chat undo button had nothing to
		// pass and silently did nothing.
		if err := addColumnIfMissing(tx, "incidents", "sender_chat_id",
			"INTEGER NOT NULL DEFAULT 0"); err != nil {
			return err
		}
		// M2a created captcha_challenges without a mode or a prompt chat.
		// button rows keep the default; join_request rows record where the
		// button was sent so a later delete reaches the private chat.
		if err := addColumnIfMissing(tx, "captcha_challenges", "mode",
			"TEXT NOT NULL DEFAULT 'button'"); err != nil {
			return err
		}
		if err := addColumnIfMissing(tx, "captcha_challenges", "prompt_chat_id",
			"INTEGER NOT NULL DEFAULT 0"); err != nil {
			return err
		}
		// Every source message of the incident, comma-separated. The row is
		// keyed on ONE message_id (the UNIQUE dedup key), which is all the
		// automatic path ever needed: it deletes from the live incident,
		// which still has the whole album in memory. A sanction applied
		// LATER from the admin chat has only this row — and without the rest
		// of the ids it would delete one photo of a five-photo album and
		// leave the other four standing. Empty means "just message_id".
		if err := addColumnIfMissing(tx, "incidents", "message_ids",
			"TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
		return migrateEnforcedTokens(tx)
	})
}

// migrateEnforcedTokens creates the table holding the tokens an Enforce press
// taught as spam (see SaveEnforcedTokens). On the run that creates it, it
// copies the captured tokens of every incident an Enforce press recorded and
// nobody has decided since (its token row is still there): those are the
// tokens that press trained, and without the copy the next prune would leave
// that spam impossible to withdraw. An incident already decided (fp, lift,
// confirm — whose training failed and left its tokens) is skipped: no button
// will use a snapshot there. The copy runs once, when the table is
// new, so a stale token row cannot resurrect a snapshot a decision removed.
// "incident"/"enf" are admin.decisionScope and admin.ActEnforce.
func migrateEnforcedTokens(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(
		"SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='enforced_tokens'",
	).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if _, err := tx.Exec(`
CREATE TABLE enforced_tokens (
	incident_id INTEGER PRIMARY KEY,
	tokens      TEXT    NOT NULL,
	created_at  INTEGER NOT NULL DEFAULT (strftime('%s','now')),
	FOREIGN KEY(incident_id) REFERENCES incidents(id)
)`); err != nil {
		return err
	}
	_, err := tx.Exec(`
INSERT OR IGNORE INTO enforced_tokens(incident_id, tokens)
SELECT t.incident_id, t.tokens FROM incident_tokens t
JOIN incidents i ON i.id = t.incident_id
WHERE t.tokens != '' AND i.decision NOT IN ('fp', 'lift', 'confirm')
AND CAST(t.incident_id AS TEXT) IN (
	SELECT normalized_hash FROM samples WHERE scope = 'incident' AND label = 'enf')`)
	return err
}

// addColumnIfMissing adds a column to table via ALTER TABLE if it is not
// already present, using PRAGMA table_info to check first. SQLite's ALTER
// TABLE ... ADD COLUMN has no "IF NOT EXISTS" form, and re-running it on a
// column that already exists (e.g. one created fresh by the CREATE TABLE
// above) errors with "duplicate column name" — this guard makes the
// operation safe to run on both fresh and pre-existing databases.
func addColumnIfMissing(tx *sql.Tx, table, column, columnDef string) error {
	rows, err := tx.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return err
	}
	defer rows.Close()

	found := false
	for rows.Next() {
		var (
			cid       int
			name      string
			ctype     string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dfltValue, &pk); err != nil {
			return err
		}
		if name == column {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if found {
		return nil
	}
	_, err = tx.Exec("ALTER TABLE " + table + " ADD COLUMN " + column + " " + columnDef)
	return err
}
