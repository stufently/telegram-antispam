package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/stufently/telegram-antispam/internal/domain"
)

// InsertPending inserts a pending incident and its audit verdict atomically,
// keyed by (chat_id, message_id). On a duplicate it returns the existing id
// and fresh=false without adding a second audit row. A message recorded as a
// later part of an album incident (incidents.message_ids) is a duplicate of
// that incident.
//
// The audit row is written here, at the pending stage — before the incident
// machine checks the dry-run gate and before any action is actually applied.
// Readers must therefore not treat an audit row as proof that its action
// happened; ActionCountsSince joins the incident's dry_run and state to tell
// applied actions from simulated and incomplete ones.
func (db *DB) InsertPending(chatID int64, messageID int, userID, senderChatID int64, dryRun bool, verdict domain.Verdict) (int64, bool, error) {
	var id int64
	var fresh bool
	err := db.Write(func(tx *sql.Tx) error {
		// A later part of an album already recorded under its first id (an
		// edited caption, a /spam on that part) is the same incident, not a
		// new one with its own card and decision. An exact row wins: older
		// versions keyed such a part as its own incident, which may hold
		// the sanction a repeat must see.
		err := tx.QueryRow(`
SELECT id FROM incidents
WHERE chat_id=?1 AND message_ids!='' AND message_id!=?2
  AND (','||message_ids||',') LIKE ?3
  AND NOT EXISTS (SELECT 1 FROM incidents e WHERE e.chat_id=?1 AND e.message_id=?2)
ORDER BY id LIMIT 1`, chatID, messageID, fmt.Sprintf("%%,%d,%%", messageID)).Scan(&id)
		if err == nil {
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		res, err := tx.Exec(`
INSERT OR IGNORE INTO incidents(chat_id, message_id, user_id, sender_chat_id, state, dry_run)
VALUES(?,?,?,?,?,?)`,
			chatID, messageID, userID, senderChatID, string(domain.StatePending), b2i(dryRun))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			fresh = true
			id, err = res.LastInsertId()
			if err != nil {
				return err
			}
			signals, err := json.Marshal(verdict.Signals)
			if err != nil {
				return err
			}
			_, err = tx.Exec(
				`INSERT INTO audit(incident_id, action, scope, reason, signals) VALUES(?,?,?,?,?)`,
				id, string(verdict.Action), string(verdict.Scope), verdict.Reason, string(signals),
			)
			return err
		}
		// existing row: fetch its id
		return tx.QueryRow(
			"SELECT id FROM incidents WHERE chat_id=? AND message_id=?", chatID, messageID,
		).Scan(&id)
	})
	return id, fresh, err
}

func (db *DB) SetIncidentState(id int64, state domain.IncidentState) error {
	return db.Write(func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE incidents SET state=? WHERE id=?", string(state), id)
		return err
	})
}

// MarkSanctionUnknown records a sanction call that failed without Telegram
// refusing it, so it may have been applied. The audit action becomes the
// action that was attempted: a dry-run incident carries a placeholder there
// (quarantine), and the undo buttons need the real one to lift it.
func (db *DB) MarkSanctionUnknown(id int64, attempted domain.Action) error {
	return db.Write(func(tx *sql.Tx) error {
		if _, err := tx.Exec("UPDATE incidents SET state=? WHERE id=?", string(domain.StateSanctionUnknown), id); err != nil {
			return err
		}
		if err := stampUnknownSanction(tx, id); err != nil {
			return err
		}
		_, err := tx.Exec("UPDATE audit SET action=? WHERE incident_id=?", string(attempted), id)
		return err
	})
}

// MarkSanctionRefused records a sanction call Telegram refused, as not_acted
// — unless an earlier attempt's outcome is unknown: that one may have landed,
// and a later refusal does not undo it.
func (db *DB) MarkSanctionRefused(id int64) error {
	return db.Write(func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE incidents SET state=? WHERE id=? AND state<>?",
			string(domain.StateNotActed), id, string(domain.StateSanctionUnknown))
		return err
	})
}

func (db *DB) GetIncidentState(id int64) (domain.IncidentState, error) {
	var s string
	err := db.Read().QueryRow("SELECT state FROM incidents WHERE id=?", id).Scan(&s)
	return domain.IncidentState(s), err
}

func (db *DB) AddEvidence(incidentID int64, adminChatID int64, adminMessageIDs []int) error {
	return db.Write(func(tx *sql.Tx) error {
		for _, mid := range adminMessageIDs {
			if _, err := tx.Exec(
				"INSERT INTO evidence(incident_id, admin_chat_id, admin_message_id) VALUES(?,?,?)",
				incidentID, adminChatID, mid,
			); err != nil {
				return err
			}
		}
		return nil
	})
}

// GetIncidentChat returns the source chat_id for an incident. It lets the
// admin callback handler resolve RBAC scope (which chat's admin list to
// check) from an opaque incident key without carrying the chat id on every
// callback payload.
func (db *DB) GetIncidentChat(id int64) (int64, error) {
	var chatID int64
	err := db.Read().QueryRow("SELECT chat_id FROM incidents WHERE id=?", id).Scan(&chatID)
	return chatID, err
}

// ManualOverrideClaim is the decision value held on an incident while a
// moderator's /spam or /ban is being applied to it. It is deliberately the
// same value the admin chat's enforce button claims (admin.ActEnforce): both
// mean "a moderator is applying the sanction right now", so the enforce button
// pressed during an override answers "already decided: enforced" instead of
// sanctioning a second time.
const ManualOverrideClaim = "enf"

// ReviewRefreshClaim is held instead of ManualOverrideClaim while an edited
// message's review card is replaced. Such a replacement never sanctions, so
// the captcha must not read the claim as a sanction in flight.
const ReviewRefreshClaim = "rev"

// ClaimManualOverride atomically takes over an existing incident for a
// moderator's manual verdict, if — and only if — that incident never applied
// a sanction. It reports whether the claim was taken and, when it was, every
// source message id of the incident (all parts of an album) and the admin-chat
// ids of its copied evidence, if any (the new card replies to them).
//
// "Never applied a sanction" is the whole point, and it is decided in the
// same conditional UPDATE that takes the claim, so a second /spam, or the
// admin chat's enforce button, cannot slip in between the check and the act:
//
//   - dry_run=1: the chat was observing, or the verdict was review-only;
//     nothing was done to the sender.
//   - state pending / evidenced / evidence_failed / not_acted: the machine stopped
//     before the sanction landed (a failed evidence copy on a probabilistic
//     verdict, the production case; or a failed sanction or admin notice).
//     Enforce moves the state to acted the moment the sanction succeeds, so
//     none of these states can hide a live one. sanction_unknown MAY hide
//     one, but re-applying a mute or ban is idempotent, and refusing would
//     leave the moderator no way to finish the job. Moderator commands run on the
//     same per-chat sequencer as the automatic path, so none of them is an
//     incident still in flight either.
//   - the stored action never sanctions anything (quarantine / none).
//
// Everything else — an incident that did ban, mute or delete — is refused,
// as is one that already carries a moderator decision: a second sanction on
// top of the first would re-mute someone an admin may since have unmuted.
func (db *DB) ClaimManualOverride(id int64) (claimed bool, messageIDs, evidenceIDs []int, err error) {
	return db.claimOverride(id, ManualOverrideClaim)
}

// ClaimReviewRefresh takes the same claim as ClaimManualOverride under
// ReviewRefreshClaim, for a replacement that cannot sanction.
func (db *DB) ClaimReviewRefresh(id int64) (claimed bool, messageIDs, evidenceIDs []int, err error) {
	return db.claimOverride(id, ReviewRefreshClaim)
}

func (db *DB) claimOverride(id int64, claim string) (claimed bool, messageIDs, evidenceIDs []int, err error) {
	err = db.Write(func(tx *sql.Tx) error {
		res, execErr := tx.Exec(`
UPDATE incidents SET decision=?
WHERE id=? AND decision=''
  AND (dry_run=1
       OR state IN (?,?,?,?,?)
       OR NOT EXISTS (SELECT 1 FROM audit a WHERE a.incident_id=incidents.id
                      AND a.action IN (?,?,?,?)))`,
			claim, id,
			string(domain.StatePending), string(domain.StateEvidenced), string(domain.StateEvidenceFailed), string(domain.StateNotActed), string(domain.StateSanctionUnknown),
			string(domain.ActionBan), string(domain.ActionMute), string(domain.ActionDeleteMute), string(domain.ActionDeleteOnly),
		)
		if execErr != nil {
			return execErr
		}
		n, execErr := res.RowsAffected()
		if execErr != nil {
			return execErr
		}
		if n != 1 {
			return nil
		}
		claimed = true
		var (
			keyed int
			list  string
		)
		if execErr := tx.QueryRow("SELECT message_id, message_ids FROM incidents WHERE id=?", id).Scan(&keyed, &list); execErr != nil {
			return execErr
		}
		messageIDs = parseMessageIDs(list, keyed)
		rows, execErr := tx.Query("SELECT admin_message_id FROM evidence WHERE incident_id=? ORDER BY admin_message_id", id)
		if execErr != nil {
			return execErr
		}
		defer rows.Close()
		for rows.Next() {
			var mid int
			if execErr := rows.Scan(&mid); execErr != nil {
				return execErr
			}
			evidenceIDs = append(evidenceIDs, mid)
		}
		return rows.Err()
	})
	if err != nil {
		return false, nil, nil, err
	}
	return claimed, messageIDs, evidenceIDs, nil
}

// FinishManualOverride closes a claim taken by ClaimManualOverride or
// ClaimReviewRefresh.
//
// When the sanction landed, the incident is rewritten to say what actually
// happened, in one transaction with the release: state at least acted (the
// machine's own state write is separate and may have failed; without this an
// incident left in evidence_failed would be claimable again and sanctioned a
// second time), dry_run=0 (so the undo
// buttons, which refuse to lift a dry-run incident, can lift it, and so a
// later /spam is refused as already handled), and the audit row's action,
// scope, reason and signals replaced by the moderator's verdict (so the
// digest counts a real mute rather than the observation or the dropped
// probabilistic verdict it started as). When it did not land, the claim is
// released and any votes from the registered replacement card are saved.
// Callers pass an empty verdict if the current card was not replaced.
func (db *DB) FinishManualOverride(id int64, verdict domain.Verdict, sanctioned bool) error {
	return db.Write(func(tx *sql.Tx) error {
		if sanctioned {
			signals, err := withObservations(tx, id, verdict.Signals)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`
UPDATE incidents SET dry_run=0,
  state=CASE WHEN state IN (?,?,?) THEN state ELSE ? END
WHERE id=?`,
				string(domain.StateActed), string(domain.StateCleaned), string(domain.StateDone), string(domain.StateActed), id,
			); err != nil {
				return err
			}
			if err := stampSanction(tx, id); err != nil {
				return err
			}
			if _, err := tx.Exec(
				"UPDATE audit SET action=?, scope=?, reason=?, signals=? WHERE incident_id=?",
				string(verdict.Action), string(verdict.Scope), verdict.Reason, signals, id,
			); err != nil {
				return err
			}
		} else {
			// The replacement card's fresh observations of the edited
			// text replace the old ones in the audit.
			for _, signal := range verdict.Signals {
				if signal.Name == llmVotesSignal || signal.Name == gibberishSignal {
					if err := replaceAuditVotes(tx, id, signal); err != nil {
						return err
					}
				}
			}
		}
		_, err := tx.Exec("UPDATE incidents SET decision='' WHERE id=? AND decision IN (?,?)", id, ManualOverrideClaim, ReviewRefreshClaim)
		return err
	})
}

const (
	llmVotesSignal  = "llm_votes"
	gibberishSignal = "jev_gibberish"
)

// A moderator's verdict replaces the audit reasons but retains the media
// shadow scores, the JEV gibberish shadow and individual LLM votes for
// evaluating those providers.
var observationSignals = map[string]bool{"jev_image": true, gibberishSignal: true, llmVotesSignal: true}

// replaceAuditVotes replaces (or adds) the audit signal named like votes.
func replaceAuditVotes(tx *sql.Tx, id int64, votes domain.Signal) error {
	signals, err := readAuditSignals(tx, id)
	if err != nil {
		return err
	}
	index := slices.IndexFunc(signals, func(s domain.Signal) bool { return s.Name == votes.Name })
	if index == -1 {
		signals = append(signals, votes)
	} else {
		signals[index] = votes
	}
	b, err := json.Marshal(signals)
	if err != nil {
		return err
	}
	_, err = tx.Exec("UPDATE audit SET signals=? WHERE incident_id=?", string(b), id)
	return err
}

// withObservations returns the JSON for next plus every observation signal of
// the incident's current audit row that next does not already carry.
func withObservations(tx *sql.Tx, id int64, next []domain.Signal) (string, error) {
	out := append([]domain.Signal(nil), next...)
	prev, err := readAuditSignals(tx, id)
	if err != nil {
		return "", err
	}
	if len(prev) != 0 {
		have := map[string]bool{}
		for _, s := range next {
			have[s.Name] = true
		}
		for _, s := range prev {
			if observationSignals[s.Name] && !have[s.Name] {
				out = append(out, s)
				have[s.Name] = true
			}
		}
	}
	b, err := json.Marshal(out)
	return string(b), err
}

func readAuditSignals(tx *sql.Tx, id int64) ([]domain.Signal, error) {
	var raw string
	err := tx.QueryRow("SELECT signals FROM audit WHERE incident_id=? LIMIT 1", id).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil || raw == "" {
		return nil, err
	}
	var signals []domain.Signal
	err = json.Unmarshal([]byte(raw), &signals)
	return signals, err
}
