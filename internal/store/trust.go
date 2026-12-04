package store

import (
	"database/sql"
	"encoding/json"

	"github.com/stufently/telegram-antispam/internal/domain"
)

// GrantTrustAfterFalsePositive raises the author's trust count to the
// configured threshold and records the grant in the same transaction.
func (db *DB) GrantTrustAfterFalsePositive(incidentID, chatID, userID int64, threshold int) (granted bool, err error) {
	if threshold <= 0 || userID == 0 {
		return false, nil
	}
	err = db.Write(func(tx *sql.Tx) error {
		res, err := tx.Exec(`
INSERT INTO users(chat_id, user_id, meaningful_count)
VALUES(?, ?, ?)
ON CONFLICT(chat_id, user_id) DO UPDATE SET
	meaningful_count = excluded.meaningful_count
WHERE users.meaningful_count < excluded.meaningful_count`, chatID, userID, threshold)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		granted = true
		var raw string
		if err := tx.QueryRow("SELECT signals FROM audit WHERE incident_id=? LIMIT 1", incidentID).Scan(&raw); err != nil {
			return err
		}
		var signals []domain.Signal
		if err := json.Unmarshal([]byte(raw), &signals); err != nil {
			return err
		}
		const signal = "trust_granted"
		for _, s := range signals {
			if s.Name == signal {
				return nil
			}
		}
		b, err := json.Marshal(append(signals, domain.Signal{Name: signal, Detail: "false_positive"}))
		if err != nil {
			return err
		}
		_, err = tx.Exec("UPDATE audit SET signals=? WHERE incident_id=?", string(b), incidentID)
		return err
	})
	return granted && err == nil, err
}

// BumpTrust increments the meaningful-message counter for (chatID, userID)
// and returns the new count. The users row is created on first use.
func (db *DB) BumpTrust(chatID, userID int64) (count int, err error) {
	err = db.Write(func(tx *sql.Tx) error {
		return tx.QueryRow(`
INSERT INTO users(chat_id, user_id, meaningful_count)
VALUES(?, ?, 1)
ON CONFLICT(chat_id, user_id) DO UPDATE SET
	meaningful_count = meaningful_count + 1
RETURNING meaningful_count`,
			chatID, userID).Scan(&count)
	})
	return count, err
}

// TrustCount returns the current meaningful-message count for
// (chatID, userID), or 0 if no row exists yet.
func (db *DB) TrustCount(chatID, userID int64) (int, error) {
	var count int
	err := db.Read().QueryRow(
		"SELECT meaningful_count FROM users WHERE chat_id=? AND user_id=?",
		chatID, userID,
	).Scan(&count)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return count, nil
}

// BumpTrustDistinct increments the meaningful-message counter only when this
// (chat, user) has not sent the same message before, and reports whether it
// did. limit caps how many fingerprints are remembered per user: once the
// count reaches it the user is trusted anyway, so nothing more is recorded
// and the table cannot grow with a chatty member's whole history.
//
// It exists because the plain counter made warming up an account free: five
// copies of "привет" graduated a newcomer out of Bayes, the LLM and the
// fake-admin check. Requiring five DIFFERENT messages costs a spammer real
// effort while a real conversation clears it without noticing.
//
// A fingerprint that is empty (a media-only message has no text to
// fingerprint) falls back to the plain bump: such a message is already
// filtered by IsMeaningful, and inventing a shared constant for "no text"
// would make every captionless photo a duplicate of every other.
func (db *DB) BumpTrustDistinct(chatID, userID int64, fingerprint string, limit int) (count int, bumped bool, err error) {
	if fingerprint == "" {
		count, err = db.BumpTrust(chatID, userID)
		return count, err == nil, err
	}
	err = db.Write(func(tx *sql.Tx) error {
		if err := tx.QueryRow(
			"SELECT COALESCE(meaningful_count, 0) FROM users WHERE chat_id=? AND user_id=?",
			chatID, userID,
		).Scan(&count); err != nil && err != sql.ErrNoRows {
			return err
		}
		if limit > 0 && count >= limit {
			// Already trusted: counting further would only grow the table.
			return nil
		}
		res, err := tx.Exec(
			"INSERT OR IGNORE INTO trust_seen(chat_id, user_id, fingerprint) VALUES(?,?,?)",
			chatID, userID, fingerprint)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			// Seen before: no credit for repeating yourself.
			return nil
		}
		bumped = true
		return tx.QueryRow(`
INSERT INTO users(chat_id, user_id, meaningful_count)
VALUES(?, ?, 1)
ON CONFLICT(chat_id, user_id) DO UPDATE SET
	meaningful_count = meaningful_count + 1
RETURNING meaningful_count`,
			chatID, userID).Scan(&count)
	})
	return count, bumped, err
}
