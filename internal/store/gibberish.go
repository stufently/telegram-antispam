package store

import (
	"database/sql"
	"time"
)

// RecordGibberish keeps one answer of JEV's shadow gibberish question:
// chat, message and probability — ids and a number, never text — so the
// operator can later line the answers up with what moderators did
// (`gibberish-report`). An edit judged again replaces the answer.
func (db *DB) RecordGibberish(chatID int64, messageID int, score float64) error {
	return db.Write(func(tx *sql.Tx) error {
		_, err := tx.Exec(
			`INSERT INTO jev_gibberish(chat_id, message_id, score) VALUES(?,?,?)
ON CONFLICT(chat_id, message_id) DO UPDATE SET score=excluded.score, created_at=strftime('%s','now')`,
			chatID, messageID, score,
		)
		return err
	})
}

// PruneGibberish deletes answers older than maxAge. A non-positive maxAge
// prunes nothing.
func (db *DB) PruneGibberish(maxAge time.Duration) (int64, error) {
	if maxAge <= 0 {
		return 0, nil
	}
	var n int64
	err := db.Write(func(tx *sql.Tx) error {
		res, err := tx.Exec("DELETE FROM jev_gibberish WHERE created_at < strftime('%s','now') - ?", int64(maxAge.Seconds()))
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

// GibberishObservation is one shadow answer with the incident raised on the
// same message, if any (IncidentID 0 when none).
type GibberishObservation struct {
	ChatID     int64
	MessageID  int
	Score      float64
	CreatedAt  int64
	IncidentID int64
	State      string
	DryRun     bool
	Decision   string
	Reason     string
	// Enforced is set when a moderator's Enforce press is recorded on the
	// incident (its claim is released, so Decision alone cannot tell).
	Enforced bool
}

// GibberishObservations lists answers recorded at or after since (unix
// seconds), oldest first, joined with the incident on the same message —
// raised by the detector or later by a moderator's /spam.
func (db *DB) GibberishObservations(since int64) ([]GibberishObservation, error) {
	rows, err := db.Read().Query(`
SELECT g.chat_id, g.message_id, g.score, g.created_at,
  COALESCE(i.id, 0), COALESCE(i.state, ''), COALESCE(i.dry_run, 0), COALESCE(i.decision, ''), COALESCE(a.reason, ''),
  EXISTS(SELECT 1 FROM samples s WHERE s.scope = 'incident' AND s.label = 'enf' AND s.normalized_hash = CAST(i.id AS TEXT))
FROM jev_gibberish g
LEFT JOIN incidents i ON i.chat_id = g.chat_id AND i.message_id = g.message_id
LEFT JOIN audit a ON a.incident_id = i.id
WHERE g.created_at >= ?
ORDER BY g.created_at, g.chat_id, g.message_id`, since)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []GibberishObservation
	for rows.Next() {
		var o GibberishObservation
		var dry, enforced int
		if err := rows.Scan(&o.ChatID, &o.MessageID, &o.Score, &o.CreatedAt, &o.IncidentID, &o.State, &dry, &o.Decision, &o.Reason, &enforced); err != nil {
			return nil, err
		}
		o.DryRun = dry != 0
		o.Enforced = o.IncidentID != 0 && enforced != 0
		out = append(out, o)
	}
	return out, rows.Err()
}
