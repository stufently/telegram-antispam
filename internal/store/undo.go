package store

import (
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/stufently/telegram-antispam/internal/domain"
)

// IncidentRow is the slice of an incident the admin-chat undo path needs:
// who was sanctioned, in which chat, whether the sanction was real
// (dry_run=0), and how far the machine got.
type IncidentRow struct {
	ID     int64
	ChatID int64
	UserID int64
	// SenderChatID is set when the offender was a CHANNEL posting into the
	// group. Such a sanction is banChatSenderChat, and lifting it needs the
	// channel id — UserID is 0 (or a Telegram pseudo-user) in that case, so
	// an unban keyed on it would target the wrong thing or nothing at all.
	SenderChatID int64
	// MessageIDs are the offending messages in the SOURCE chat: one id for
	// an ordinary message, every part for an album. A sanction applied later
	// from the admin chat has nothing else to go on, and deleting only the
	// keyed id would leave the rest of an album standing.
	MessageIDs []int
	DryRun     bool
	State      domain.IncidentState
	Action     domain.Action // from the audit row; "" when absent
}

// Sanctioned reports whether this incident actually applied a sanction that
// can be undone. It is deliberately strict: a dry-run incident changed
// nothing, and a state before StateActed means applyAction never ran (or
// failed), so pressing undo must not issue a pointless Telegram call.
//
// sanction_unknown is the exception to that strictness: the sanction may
// have landed (even on a dry-run incident a moderator enforced), and lifting
// one that did not is harmless — unban is OnlyIfBanned — while refusing would
// record the decision and leave a possibly-applied sanction with no way back.
func (r IncidentRow) Sanctioned() bool {
	if r.State == domain.StateSanctionUnknown {
		switch r.Action {
		case domain.ActionBan, domain.ActionMute, domain.ActionDeleteMute:
			return true
		}
		return false
	}
	if r.DryRun {
		return false
	}
	// A channel sanction has no member behind it; it is keyed on the sender
	// chat and lifted with UnbanSenderChat.
	if r.SenderChatID != 0 && r.UserID == 0 {
		switch r.State {
		case domain.StateActed, domain.StateCleaned, domain.StateDone:
			switch r.Action {
			case domain.ActionBan, domain.ActionMute, domain.ActionDeleteMute:
				return true
			}
		}
		return false
	}
	switch r.State {
	case domain.StateActed, domain.StateCleaned, domain.StateDone:
	default:
		return false
	}
	switch r.Action {
	case domain.ActionBan, domain.ActionMute, domain.ActionDeleteMute:
		return true
	default:
		return false
	}
}

// ReleaseDecision gives back a claim taken by RecordDecision, but only if
// the stored decision is still the one the caller claimed.
//
// It exists for the one case where "one decision per incident" turns into a
// trap: the claim is taken BEFORE the Telegram call that actually lifts the
// sanction, so a transient API error left the incident marked decided while
// the user stayed banned or muted — and every retry answered "already
// decided". Releasing on failure keeps the single-decision guarantee for
// decisions that succeeded, and lets a failed one be pressed again.
func (db *DB) ReleaseDecision(incidentID int64, decision string) error {
	return db.Write(func(tx *sql.Tx) error {
		_, err := tx.Exec(
			"UPDATE incidents SET decision='' WHERE id=? AND decision=?",
			incidentID, decision,
		)
		return err
	})
}

// RecordDecision claims an incident's one-and-only moderator decision,
// reporting whether this call is the one that claimed it (and, if not, which
// decision already stands).
//
// The guard exists because the admin-chat buttons live forever in the chat
// history: without it, pressing "False positive" on a months-old evidence
// message would issue a fresh unban today — potentially lifting a LATER,
// unrelated sanction against the same user, since Telegram has no way to
// scope an unban to the incident that caused it. One decision per incident
// bounds that to a single press. The conditional UPDATE is the whole
// mechanism, so two admins pressing at once cannot both win.
func (db *DB) RecordDecision(incidentID int64, decision string) (claimed bool, existing string, err error) {
	err = db.Write(func(tx *sql.Tx) error {
		res, execErr := tx.Exec(
			"UPDATE incidents SET decision=? WHERE id=? AND decision=''",
			decision, incidentID,
		)
		if execErr != nil {
			return execErr
		}
		n, execErr := res.RowsAffected()
		if execErr != nil {
			return execErr
		}
		if n == 1 {
			claimed = true
			return nil
		}
		return tx.QueryRow("SELECT decision FROM incidents WHERE id=?", incidentID).Scan(&existing)
	})
	return claimed, existing, err
}

// LaterSanction describes the restriction the bot put on this incident's
// author after its own one, or "" when there is none. Telegram keeps a single
// restriction per member, so lifting the older sanction would lift the later
// one with it. A sanction counts while it stands: until its own card lifts it,
// for good once a moderator confirmed it as spam, and for a captcha until the
// captcha releases the member.
func (db *DB) LaterSanction(inc IncidentRow) (string, error) {
	var (
		id       int64
		decision string
	)
	own := sanctionOrder("?4")
	if inc.State == domain.StateSanctionUnknown {
		// The try that got no answer may not have landed, and then lifting it
		// would lift what came after the incident instead.
		own = "(SELECT created_at*2 FROM incidents WHERE id=?4)"
	}
	err := db.Read().QueryRow(`
SELECT i.id, i.decision FROM incidents i JOIN audit a ON a.incident_id=i.id
WHERE i.chat_id=?1 AND i.sender_chat_id=?2 AND (?2!=0 OR i.user_id=?3)
  AND (`+sanctionOrder("i.id")+`, i.id) > (`+own+`, ?4)
  AND i.decision NOT IN ('fp','lift')
  AND a.action IN (?5,?6,?7)
  AND (i.state=?8 OR (i.dry_run=0 AND i.state IN (?9,?10,?11)))
ORDER BY `+sanctionOrder("i.id")+` DESC, i.id DESC LIMIT 1`,
		inc.ChatID, inc.SenderChatID, inc.UserID, inc.ID,
		string(domain.ActionBan), string(domain.ActionMute), string(domain.ActionDeleteMute),
		string(domain.StateSanctionUnknown),
		string(domain.StateActed), string(domain.StateCleaned), string(domain.StateDone)).Scan(&id, &decision)
	switch {
	case err == nil && decision == "confirm":
		return "card #" + strconv.FormatInt(id, 10) + ", confirmed as spam (lift by hand)", nil
	case err == nil:
		return "card #" + strconv.FormatInt(id, 10), nil
	case !errors.Is(err, sql.ErrNoRows):
		return "", err
	case inc.SenderChatID != 0:
		return "", nil
	}
	var one int
	err = db.Read().QueryRow(`
SELECT 1 FROM captcha_challenges
WHERE chat_id=? AND user_id=? AND mode!='join_request'
  AND (state IN (?,?) OR (state IN (?,?) AND fail_action='keep_muted'))
  AND created_at*2 > `+sanctionOrder("?"),
		inc.ChatID, inc.UserID, CaptchaNew, CaptchaChallenged, CaptchaFailing, CaptchaFailed, inc.ID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return "captcha", nil
}

// sanctionOrder is the SQL for when incident id was sanctioned, in half-seconds:
// its creation, unless stampSanction recorded a later time. Within one second a
// stamped sanction is the later one, because its incident already existed.
func sanctionOrder(id string) string {
	return "(SELECT COALESCE((SELECT created_at*2+1 FROM enforced_tokens WHERE incident_id=x.id), x.created_at*2) FROM incidents x WHERE x.id=" + id + ")"
}

// stampSanction records that a sanction was applied to an incident now, which
// may be long after the incident was created. The time lives in the Enforce
// snapshot row; empty tokens there read as "no snapshot".
func stampSanction(tx *sql.Tx, id int64) error {
	_, err := tx.Exec(`INSERT INTO enforced_tokens(incident_id, tokens) VALUES(?, '')
ON CONFLICT(incident_id) DO UPDATE SET created_at=excluded.created_at`, id)
	return err
}

// stampUnknownSanction is stampSanction for a try that got no answer. It never
// moves a time already recorded: a repeat proves nothing new.
func stampUnknownSanction(tx *sql.Tx, id int64) error {
	_, err := tx.Exec("INSERT OR IGNORE INTO enforced_tokens(incident_id, tokens) VALUES(?, '')", id)
	return err
}

// parseMessageIDs reads the stored comma-separated id list, falling back to
// the single keyed id. The fallback is what every row written before the
// column existed looks like, and what an ordinary one-message incident
// stores anyway, so it is the normal path rather than a migration special
// case. Unparsable entries are skipped rather than failing the read: a
// malformed list must not make the undo buttons unusable.
func parseMessageIDs(list string, keyed int) []int {
	out := make([]int, 0, 1)
	for _, part := range strings.Split(list, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if n, err := strconv.Atoi(part); err == nil {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return []int{keyed}
	}
	return out
}

// SaveIncidentMessageIDs records every source message of an incident, so a
// sanction applied later from the admin chat can remove all of them. Called
// only when there is more than one; a single id is already the keyed column.
func (db *DB) SaveIncidentMessageIDs(id int64, ids []int) error {
	parts := make([]string, 0, len(ids))
	for _, n := range ids {
		parts = append(parts, strconv.Itoa(n))
	}
	return db.Write(func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE incidents SET message_ids=? WHERE id=?", strings.Join(parts, ","), id)
		return err
	})
}

// MarkIncidentEnforced records that a moderator applied the sanction to an
// incident that had only been reported.
//
// Both writes matter. Clearing dry_run is what makes the sanction undoable:
// IncidentRow.Sanctioned() refuses to lift anything from a dry-run incident,
// so without this the admin who enforced would have no way back. Rewriting
// the audit action replaces the placeholder the detector recorded
// ("quarantine", a no-op) with what was actually applied, so the daily
// digest reports the real sanction instead of counting it as an observation.
func (db *DB) MarkIncidentEnforced(id int64, action domain.Action) error {
	return db.Write(func(tx *sql.Tx) error {
		if _, err := tx.Exec("UPDATE incidents SET dry_run=0 WHERE id=?", id); err != nil {
			return err
		}
		if err := stampSanction(tx, id); err != nil {
			return err
		}
		_, err := tx.Exec("UPDATE audit SET action=? WHERE incident_id=?", string(action), id)
		return err
	})
}

// GetIncident reads one incident joined with its audit action. The audit row
// is written in the same transaction as the incident, so a missing action is
// a corrupted row rather than a normal state; it is surfaced as an empty
// Action (never an error) so undo degrades to "nothing to lift" instead of
// failing the whole callback.
func (db *DB) GetIncident(id int64) (IncidentRow, error) {
	var (
		r          IncidentRow
		dry        int
		state      string
		action     sql.NullString
		messageID  int
		messageIDs string
	)
	err := db.Read().QueryRow(`
SELECT i.id, i.chat_id, i.user_id, i.sender_chat_id, i.message_id, i.message_ids, i.dry_run, i.state, a.action
FROM incidents i LEFT JOIN audit a ON a.incident_id = i.id
WHERE i.id = ?`, id).Scan(&r.ID, &r.ChatID, &r.UserID, &r.SenderChatID, &messageID, &messageIDs, &dry, &state, &action)
	if err != nil {
		return IncidentRow{}, err
	}
	r.MessageIDs = parseMessageIDs(messageIDs, messageID)
	r.DryRun = dry == 1
	r.State = domain.IncidentState(state)
	if action.Valid {
		r.Action = domain.Action(action.String)
	}
	return r, nil
}

// ListEvidence returns the admin-chat messages copied for an incident, so
// "Delete evidence" can remove exactly what the bot posted. All rows for one
// incident share an admin chat (the machine writes them in one call), so a
// single chat id is returned alongside the message ids.
func (db *DB) ListEvidence(incidentID int64, card ...IncidentCard) (adminChatID int64, messageIDs []int, err error) {
	query := "SELECT admin_chat_id, admin_message_id FROM evidence WHERE incident_id=?"
	args := []any{incidentID}
	if len(card) > 0 {
		// Validate and snapshot together: a stale callback may not select the
		// new copies if promotion finished after Handle read the incident.
		query += ` AND NOT EXISTS (SELECT 1 FROM incident_cards c WHERE c.incident_id=evidence.incident_id AND (c.chat_id!=? OR c.message_id!=?))`
		args = append(args, card[0].ChatID, card[0].MessageID)
	}
	rows, err := db.Read().Query(query+" ORDER BY admin_message_id", args...)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var chat int64
		var mid int
		if err := rows.Scan(&chat, &mid); err != nil {
			return 0, nil, err
		}
		adminChatID = chat
		messageIDs = append(messageIDs, mid)
	}
	return adminChatID, messageIDs, rows.Err()
}

// DeleteEvidenceRows drops an incident's evidence bookkeeping after the
// copies have been deleted from the admin chat, so a second press cannot
// re-issue deletes for message ids Telegram no longer knows.
func (db *DB) DeleteEvidenceRows(incidentID int64) error {
	return db.Write(func(tx *sql.Tx) error {
		_, err := tx.Exec("DELETE FROM evidence WHERE incident_id=?", incidentID)
		return err
	})
}

// tokenSep joins an incident's tokens for storage. Tokenize never emits
// whitespace inside a token, so a space is an unambiguous separator.
const tokenSep = " "

// SaveIncidentTokens stores the normalized tokens of the offending message so
// an admin's later "Confirm spam" / "False positive" press can train Bayes.
//
// Privacy: this is deliberately NOT the raw message text. Tokens are the
// normalized, de-obfuscated words the Bayes stage already accumulates counts
// for; nothing is kept that the feature store would not learn anyway, no
// links/formatting/media survive, and the row is deleted as soon as the
// incident is reviewed (see DeleteIncidentTokens) or aged out
// (PruneIncidentTokens). An empty token list writes nothing.
func (db *DB) SaveIncidentTokens(incidentID int64, tokens []string) error {
	if len(tokens) == 0 {
		return nil
	}
	return db.Write(func(tx *sql.Tx) error {
		_, err := tx.Exec(
			"INSERT OR REPLACE INTO incident_tokens(incident_id, tokens) VALUES(?,?)",
			incidentID, strings.Join(tokens, tokenSep),
		)
		return err
	})
}

// GetIncidentTokens returns the stored tokens for an incident. A missing row
// is not an error: it means the incident predates token capture, carried no
// text, or was already reviewed — the caller simply skips training.
func (db *DB) GetIncidentTokens(incidentID int64) ([]string, bool, error) {
	var joined string
	err := db.Read().QueryRow("SELECT tokens FROM incident_tokens WHERE incident_id=?", incidentID).Scan(&joined)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if joined == "" {
		return nil, false, nil
	}
	return strings.Split(joined, tokenSep), true, nil
}

// DeleteIncidentTokens drops an incident's captured tokens once it has been
// reviewed. Every admin button ends the review, so this keeps retention tied
// to moderator activity rather than to a fixed window.
func (db *DB) DeleteIncidentTokens(incidentID int64) error {
	return db.Write(func(tx *sql.Tx) error {
		_, err := tx.Exec("DELETE FROM incident_tokens WHERE incident_id=?", incidentID)
		return err
	})
}

// PruneIncidentTokens deletes captured tokens older than maxAge and returns
// how many rows were removed. It is the backstop for incidents nobody ever
// pressed a button on: without it, an unreviewed queue would retain message
// content indefinitely. A non-positive maxAge prunes nothing.
func (db *DB) PruneIncidentTokens(maxAge time.Duration) (int64, error) {
	if maxAge <= 0 {
		return 0, nil
	}
	var n int64
	err := db.Write(func(tx *sql.Tx) error {
		res, err := tx.Exec(
			"DELETE FROM incident_tokens WHERE created_at < strftime('%s','now') - ?",
			int64(maxAge.Seconds()),
		)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

// SaveEnforcedTokens keeps the tokens an Enforce press trained as spam, so a
// later False positive or Lift (no learn) can withdraw exactly that sample.
//
// It is a separate row from incident_tokens on purpose. That row is the
// CARD's text: an edit replaces it, and the retention prune deletes it after
// ops.incident_token_retention. Enforce hands its claim back, so the card can
// be overturned months later; with only that row, an overturn after the prune
// (or after an edit) could not find the spam it had to remove, and the corpus
// kept it. This row is not pruned: it mirrors a sample the Bayes store has
// learned, and it is deleted when a moderator's final decision on the incident
// (False positive, Lift, Confirm spam) has used it. An empty list writes
// nothing. The caller writes it before training and deletes it when training
// fails; only one Enforce per incident ever trains (a sanctioned incident
// refuses a second), so a replace never discards a learned snapshot.
func (db *DB) SaveEnforcedTokens(incidentID int64, tokens []string) error {
	if len(tokens) == 0 {
		return nil
	}
	return db.Write(func(tx *sql.Tx) error {
		_, err := tx.Exec(
			"INSERT OR REPLACE INTO enforced_tokens(incident_id, tokens) VALUES(?,?)",
			incidentID, strings.Join(tokens, tokenSep),
		)
		return err
	})
}

// GetEnforcedTokens returns the tokens an Enforce press trained on the
// incident. A missing row is not an error: Enforce was not pressed, trained
// nothing, or a final decision has already used the snapshot.
func (db *DB) GetEnforcedTokens(incidentID int64) ([]string, bool, error) {
	var joined string
	err := db.Read().QueryRow("SELECT tokens FROM enforced_tokens WHERE incident_id=?", incidentID).Scan(&joined)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if joined == "" {
		return nil, false, nil
	}
	return strings.Split(joined, tokenSep), true, nil
}

// DeleteEnforcedTokens drops the Enforce snapshot once a final decision has
// used it. The row stays without tokens: it holds the time of the sanction.
func (db *DB) DeleteEnforcedTokens(incidentID int64) error {
	return db.Write(func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE enforced_tokens SET tokens='' WHERE incident_id=?", incidentID)
		return err
	})
}
