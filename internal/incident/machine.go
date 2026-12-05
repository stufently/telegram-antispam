// Package incident runs the side-effecting state machine (spec §7). Ordering
// here is a Telegram API requirement: evidence is copied before any
// destructive action, because banning in a supergroup deletes prior messages.
package incident

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/stufently/telegram-antispam/internal/domain"
	"github.com/stufently/telegram-antispam/internal/llm"
	"github.com/stufently/telegram-antispam/internal/store"
	"github.com/stufently/telegram-antispam/internal/telegram"
)

// errNothingCopied stands for a copyMessages call that reported success and
// copied nothing. It is not a Telegram error — there is no error to report —
// but the outcome it leaves behind is identical to a failed copy, so it is
// deliberately routed down the same branch instead of getting one of its own.
var errNothingCopied = errors.New("copyMessages copied nothing (message type not copyable?)")

// errCardNotRecorded distinguishes a published but unregistered card from a
// send failure, so callers can also roll back its untracked evidence copies.
var errCardNotRecorded = errors.New("admin card not recorded")

// Repo is the persistence surface the machine needs; *store.DB satisfies it.
type Repo interface {
	SaveIncidentCard(id int64, card store.IncidentCard) error
	GetIncident(id int64) (store.IncidentRow, error)
	InsertPending(chatID int64, messageID int, userID, senderChatID int64, dryRun bool, verdict domain.Verdict) (int64, bool, error)
	SetIncidentState(id int64, s domain.IncidentState) error
	MarkSanctionUnknown(id int64, attempted domain.Action) error
	MarkSanctionRefused(id int64) error
	AddEvidence(id int64, adminChatID int64, adminMessageIDs []int) error
	SaveIncidentTokens(id int64, tokens []string) error
	DeleteIncidentTokens(id int64) error
	// SaveIncidentMessageIDs records every source message of the incident,
	// so a sanction applied later from the admin chat removes the whole
	// album rather than the one part the row is keyed on.
	SaveIncidentMessageIDs(id int64, ids []int) error
	// ClaimManualOverride / FinishManualOverride let a moderator's /spam or
	// /ban act on an incident that already exists but never applied a
	// sanction. The claim is the atomic eligibility check; see store.
	ClaimManualOverride(id int64) (claimed bool, messageIDs, evidenceIDs []int, err error)
	// ClaimReviewRefresh is the claim for replacing a review card, which
	// never sanctions (see store.ReviewRefreshClaim).
	ClaimReviewRefresh(id int64) (claimed bool, messageIDs, evidenceIDs []int, err error)
	FinishManualOverride(id int64, verdict domain.Verdict, sanctioned bool) error
}

type Machine struct {
	port        telegram.Port
	repo        Repo
	adminChatID int64

	// buttonsFor renders the admin action buttons for an incident key. It is
	// a func rather than a direct import of package admin because package
	// admin (Handler.dispatch) needs telegram.Port too, and importing it
	// here would create an import cycle; main wires the real implementation
	// via SetButtons.
	buttonsFor func(incidentKey string, unenforced bool) [][]telegram.Button

	// EphemeralNotice enables a best-effort, per-user-visible notice sent
	// after a live sanction, telling the user their message was removed
	// (spec §12: ephemeral is never the sole verification path). Off by
	// default; set directly by the wiring that constructs the Machine.
	EphemeralNotice bool
	// EphemeralText is the notice text sent when EphemeralNotice is true.
	EphemeralText string

	// History, HistoryWindow and Trusted make a delete_mute also remove the
	// sender's earlier messages in the chat from the last HistoryWindow(),
	// while the sender is untrusted. Any of them nil, or a non-positive
	// window, disables that cleanup.
	History       HistorySource
	HistoryWindow func() time.Duration
	Trusted       func(chatID, userID int64) (bool, error)
	// Now is the clock for the history window; nil means time.Now.
	Now func() time.Time
}

// HistorySource lists a sender's recently seen message ids in a chat
// (*recent.Buffer satisfies it).
type HistorySource interface {
	Since(chatID, userID int64, since time.Time) []int
}

func New(port telegram.Port, repo Repo, adminChatID int64) *Machine {
	return &Machine{port: port, repo: repo, adminChatID: adminChatID}
}

// SetButtons installs a provider that renders the admin action buttons for an
// incident key. If unset, the admin message has no buttons.
func (m *Machine) SetButtons(fn func(incidentKey string, unenforced bool) [][]telegram.Button) {
	m.buttonsFor = fn
}

// Handle drives one incident to completion. It hides the freshness flag: a
// duplicate is not an error for the automatic path, which fires per message
// and must stay silent when it re-sees one.
func (m *Machine) Handle(ctx context.Context, inc domain.Incident) error {
	_, err := m.HandleReport(ctx, inc)
	return err
}

// HandleReport is Handle for callers that must distinguish "acted" from
// "this message was already handled". A moderator typing /spam deserves that
// distinction: silently doing nothing would read as a broken command, and
// the corpus training that follows a manual report has to run either way.
func (m *Machine) HandleReport(ctx context.Context, inc domain.Incident) (fresh bool, err error) {
	if err := m.handle(ctx, inc, &fresh); err != nil {
		return fresh, err
	}
	return fresh, nil
}

func (m *Machine) handle(ctx context.Context, inc domain.Incident, freshOut *bool) error {
	if len(inc.MessageIDs) == 0 {
		return fmt.Errorf("incident has no message ids")
	}
	id, fresh, err := m.repo.InsertPending(inc.ChatID, inc.MessageIDs[0], inc.Sender.UserID, inc.Sender.SenderChatID, inc.DryRun, inc.Verdict)
	if err != nil {
		return fmt.Errorf("insert pending: %w", err)
	}
	if freshOut != nil {
		*freshOut = fresh
	}
	if !fresh {
		// A moderator's /spam or /ban on a message the detector already
		// recorded. If that incident never sanctioned anyone — its evidence
		// copy failed on a probabilistic verdict, or the chat was observing,
		// or the verdict was review-only — the moderator's order still has
		// to be carried out; see override.
		if isManual(inc.Verdict) {
			return m.override(ctx, id, inc, freshOut)
		}
		// Repeated LLM calls can change their vote on the same text. Require
		// an edit before promoting a review on the strength of an LLM verdict.
		// Other detectors can surface new information on redelivery.
		if !inc.DryRun && !inc.Verdict.ReviewOnly && inc.Verdict.IsActionable() &&
			inc.Verdict.Action != domain.ActionQuarantine && (inc.Edited || !isLLMVerdict(inc.Verdict)) {
			return m.override(ctx, id, inc, freshOut)
		}
		// An edit that the LLM sends to review again replaces the open review
		// card: its copies show the message as it was before the edit, so the
		// moderator would judge text (a photo's new caption) nobody showed
		// them. Nothing is enforced; override still requires a review row.
		if inc.Edited && inc.Verdict.ReviewOnly && inc.Verdict.Reason == llm.SignalLLMReview {
			return m.override(ctx, id, inc, freshOut)
		}
		// reprocess guard: this incident was already recorded, so evidence
		// was already copied and any action already taken. Skip entirely.
		return nil
	}

	_, _, err = m.process(ctx, id, inc, false)
	return err
}

// process runs the evidence-first path for both a new incident and a claimed
// review being promoted. It reports card registration and enforcement
// separately so a later failure can still be reconciled with the audit.
// replacing marks a promotion of an existing incident: its current card keeps
// its tokens until the replacement card is registered (see replaceTokens).
func (m *Machine) process(ctx context.Context, id int64, inc domain.Incident, replacing bool) (sanctioned, cardRecorded bool, err error) {
	// pending/evidenced are reserved for work that may still sanction, or may
	// have: a finished attempt that provably applied nothing is recorded as
	// not_acted at the point it stops, so it cannot strand a captcha mute.
	// Later failures (the dry-run state write, the final one) do not touch it.
	// An album's remaining ids, for a sanction applied later from the admin
	// chat: the row itself is keyed on one of them. Best-effort — failing to
	// record them must not stop the moderation that is about to happen; the
	// cost is a later manual enforce that removes only the keyed part.
	if len(inc.MessageIDs) > 1 {
		if err := m.repo.SaveIncidentMessageIDs(id, inc.MessageIDs); err != nil {
			log.Printf("incident %d: recording album message ids failed: %v", id, err)
		}
	}

	// Capture the normalized tokens before anything destructive: they are
	// what an admin's later Confirm-spam / False-positive press trains on,
	// and after the originals are deleted there is no way to recover them.
	// Best-effort — a failure here must not block moderation.
	if !replacing && len(inc.Tokens) > 0 {
		if err := m.repo.SaveIncidentTokens(id, inc.Tokens); err != nil {
			log.Printf("save incident %d tokens: %v", id, err)
		}
	}

	// 1. evidence BEFORE any destructive action.
	adminIDs, copyErr := m.port.CopyMessages(ctx, m.adminChatID, inc.ChatID, inc.MessageIDs)
	// A successful copyMessages is not the same as evidence in the admin
	// chat. Telegram silently skips messages it cannot copy — a quiz poll is
	// the case seen in production, and a poll's option texts are part of what
	// the detectors read — and still reports no error, so the returned list can
	// come back short or empty. Empty is indistinguishable, from the admin
	// chat's side, from the copy having failed outright: a verdict card with
	// undo buttons and NOTHING under it to review. Fail it the same way, so
	// a probabilistic verdict is not enforced on evidence nobody can see.
	if copyErr == nil && len(adminIDs) == 0 {
		copyErr = errNothingCopied
	}

	// The chat's name for the card, fetched AFTER the copy: it is a
	// convenience, and evidence-first means nothing may queue ahead of the
	// copy. Best-effort AND time-boxed — the card is what tells the admins
	// anything happened, and the sanction waits behind it, so a getChat that
	// sits in a 429 retry must not hold either one. An error costs the card
	// its title; the chat id identifies the chat regardless.
	// The sender's earlier messages that a delete_mute will also remove,
	// resolved before the card so the card can say how many. Not for a
	// dry-run or review incident: nothing is enforced there.
	var prior []int
	if !inc.DryRun && !inc.Verdict.ReviewOnly {
		prior = m.priorMessages(id, inc)
	}

	titleCtx, cancelTitle := context.WithTimeout(ctx, chatTitleBudget)
	chatTitle, titleErr := m.port.ChatTitle(titleCtx, inc.ChatID)
	cancelTitle()
	if titleErr != nil {
		log.Printf("incident %d: chat title lookup failed: %v", id, titleErr)
	}
	if copyErr != nil {
		acting := actsWithoutEvidence(inc.Verdict)
		if !acting {
			m.setState(id, domain.StateEvidenceFailed)
		}
		// A manual/blocklist verdict can still sanction with no copy. Leave
		// it pending until that call finishes; evidence_failed is terminal.
		// Tell the admins either way, and BEFORE deciding whether to act:
		// "detected but not acted on" is exactly the outcome that must not
		// be silent, and the notification is the only trace left once the
		// evidence copy is gone.
		key := fmt.Sprintf("%d", id)
		tail := "not acting without evidence — review manually"
		if acting {
			tail = "acting without a copied evidence trail"
			if len(prior) > 0 {
				tail += "; " + priorNote(len(prior), m.historyWindow())
			}
		}
		msg := telegram.AdminMessage{
			IncidentKey:      key,
			SourceChatID:     inc.ChatID,
			CopiedFromChatID: inc.ChatID,
			CopyMessageIDs:   nil,
			// Same header as a normal card: this is the ONLY trace left of
			// an incident whose evidence never arrived, so it is the card
			// that most needs to say which chat and who.
			// acting says whether a sanction actually follows: without the
			// evidence, a probabilistic verdict is dropped, and the card
			// must not name an action nobody will apply.
			Text: formatCard(id, inc, chatTitle, fmt.Sprintf("evidence copy failed: %v; %s", copyErr, tail), acting && !inc.DryRun),
		}
		if m.buttonsFor != nil {
			// No enforce button on this card, in either branch. When the
			// verdict is not acted on, the moderator would be asked to act
			// on a message they cannot see; when it IS acted on (a blocklist
			// hit, or the moderator's own /spam — see actsWithoutEvidence)
			// the sanction happens right below and the button would only
			// re-apply it. Undo and evidence buttons stay either way, so an
			// acting card is still reversible.
			msg.Buttons = m.buttonsFor(key, false)
		}
		sendErr := m.sendCard(ctx, id, msg)
		cardRecorded = sendErr == nil
		if cardRecorded && replacing {
			m.replaceTokens(id, inc)
		}
		if !acting {
			if sendErr != nil {
				err := fmt.Errorf("evidence copy failed (%v), admins not notified either: %w", copyErr, sendErr)
				m.logOutcome(id, inc, "not enforced", "stage=admin_notify", err)
				return sanctioned, cardRecorded, err
			}
			err := fmt.Errorf("evidence copy failed, not acting on a probabilistic verdict: %w", copyErr)
			m.logOutcome(id, inc, "not enforced", "stage=evidence_copy", err)
			return sanctioned, cardRecorded, err
		}
		if sendErr != nil {
			m.setState(id, domain.StateNotActed)
			err := fmt.Errorf("send admin: %w", sendErr)
			m.logOutcome(id, inc, "not enforced", "stage=admin_notify", err)
			return sanctioned, cardRecorded, err
		}
	} else {
		key := fmt.Sprintf("%d", id)
		// Some evidence arrived, but maybe not all of it: an album whose
		// poll or unsupported part Telegram declined to copy lands here with
		// a short list and no error. The sanction still applies — dropping it
		// would let one uncopyable part shield the whole album — but the card
		// has to SAY so, because the part that actually triggered the verdict
		// may be one of the missing ones: an album is judged on the single
		// part carrying its text, and copyMessages returns destination ids
		// with no mapping back, so we know how many parts are missing and
		// never which. Without the line a moderator reviewing a false
		// positive reads the copies as the whole message and overturns, or
		// upholds, a verdict on a picture they have only part of.
		note := ""
		if got, want := len(adminIDs), len(inc.MessageIDs); got < want {
			note = fmt.Sprintf("evidence INCOMPLETE: copied %d of %d messages — the part that triggered the verdict may be missing", got, want)
		}
		if len(prior) > 0 {
			if note != "" {
				note += "; "
			}
			note += priorNote(len(prior), m.historyWindow())
		}
		msg := telegram.AdminMessage{
			IncidentKey:      key,
			SourceChatID:     inc.ChatID,
			CopiedFromChatID: inc.ChatID,
			CopyMessageIDs:   adminIDs,
			Text:             formatCard(id, inc, chatTitle, note, !inc.DryRun),
		}
		if m.buttonsFor != nil {
			// A dry-run incident (a review verdict, or a chat still in
			// observation) is one nothing was done about yet, so its card
			// gets the extra button that does it. See admin.Buttons.
			msg.Buttons = m.buttonsFor(key, inc.DryRun)
		}
		if err := m.sendCard(ctx, id, msg); err != nil {
			if errors.Is(err, errCardNotRecorded) {
				if delErr := m.port.DeleteMessages(ctx, m.adminChatID, adminIDs); delErr != nil {
					log.Printf("incident %d: rolling back untracked evidence failed: %v", id, delErr)
				}
			}
			m.setState(id, domain.StateNotActed)
			err = fmt.Errorf("send admin: %w", err)
			m.logOutcome(id, inc, "not enforced", "stage=admin_notify", err)
			return sanctioned, cardRecorded, err
		}
		cardRecorded = true
		if replacing {
			m.replaceTokens(id, inc)
		}
		if err := m.repo.AddEvidence(id, m.adminChatID, adminIDs); err != nil {
			m.setState(id, domain.StateNotActed)
			err = fmt.Errorf("save evidence: %w", err)
			m.logOutcome(id, inc, "not enforced", "stage=evidence_store", err)
			return sanctioned, cardRecorded, err
		}
		m.setState(id, domain.StateEvidenced)
	}

	// A review verdict is never enforced automatically, whatever the chat's
	// mode says. The wiring already turns such an incident into a dry-run
	// one; this second check is deliberate duplication, because the cost of
	// the two disagreeing is a real mute nobody asked for.
	if inc.DryRun || inc.Verdict.ReviewOnly {
		m.logOutcome(id, inc, "not enforced", fmt.Sprintf("dry_run=%t review_only=%t", inc.DryRun, inc.Verdict.ReviewOnly), nil)
		return sanctioned, cardRecorded, m.repo.SetIncidentState(id, domain.StateDone)
	}

	// 2-3. sanction, then delete the originals.
	out := m.enforce(ctx, id, inc, prior)
	sanctioned = out.Sanctioned
	if out.Err != nil {
		return sanctioned, cardRecorded, out.Err
	}

	if m.EphemeralNotice && m.EphemeralText != "" && inc.Sender.UserID != 0 {
		// Best-effort, per-user-visible notice. Delivery is not guaranteed
		// (spec §12) and a failure must never fail the incident, so the
		// error is intentionally ignored.
		_, _ = m.port.SendEphemeral(ctx, inc.ChatID, inc.Sender.UserID, m.EphemeralText)
	}

	return sanctioned, cardRecorded, m.repo.SetIncidentState(id, domain.StateDone)
}

// actsWithoutEvidence reports whether a verdict may be enforced when the
// evidence copy into the admin chat failed.
//
// The gate used to be Confidence >= 0.9, which never actually
// gated anything: every detector, and the LLM stage too, stamps exactly
// 1.0, so the branch meant "always act". That is the wrong default here —
// the sanction is reversible only through the buttons under the evidence
// message, so acting with no evidence produces a mute nobody can review.
//
// Confidence is not the right axis either. What matters is whether the
// verdict rests on OUR judgement or on a fact outside it: a CAS/LOLS
// blocklist hit is a globally published ban that an admin can verify
// without the copied message, while bayes / llm / behavior are exactly the
// calls a human is supposed to double-check. Those fail closed and merely
// report.
//
// A moderator's /spam or /ham is the same kind of exception as the
// blocklist, arriving from the other direction: the evidence copy exists so
// that a HUMAN can check a machine verdict, and there is nothing to check
// when the human is the one who issued it. They typed the command as a reply
// to the message, looking at it — the copy would only be showing them back
// what they had already read. Failing closed here does not protect anyone;
// it silently discards an explicit order, and the evidence-failure card is
// drawn without an enforce button on purpose. So a manual verdict acts, and
// the card says it acted. (A /spam that arrives AFTER an automatic verdict
// already failed closed on the same message takes the other route to the same
// end: override.)
//
// The boundary is exactly "who decided", not "how sure": every detector,
// including the LLM, stamps Confidence 1.0, so nothing but the signal name
// distinguishes a probabilistic guess from a human decision. Only signal
// names that no detector can produce belong in this list.
func actsWithoutEvidence(v domain.Verdict) bool {
	for _, s := range v.Signals {
		switch s.Name {
		case "blocklist", "manual_spam", "manual_ban":
			return true
		}
	}
	return false
}

// isManual reports whether a verdict is a moderator's /spam or /ban. The
// signal names are stamped only by package admin; no detector produces them.
func isManual(v domain.Verdict) bool {
	for _, s := range v.Signals {
		switch s.Name {
		case "manual_spam", "manual_ban":
			return true
		}
	}
	return false
}

func isLLMVerdict(v domain.Verdict) bool {
	return v.Reason == llm.SignalLLM || slices.ContainsFunc(v.Signals, func(signal domain.Signal) bool {
		return signal.Name == llm.SignalLLM
	})
}

// override reuses the atomic manual-override claim for a moderator's verdict
// or for an automatic promotion of a review-only incident. Automatic callers
// are gated by live mode in handle and by the stored quarantine action while
// holding the claim. Quarantine is the persisted review marker: ReviewOnly is
// not stored, and quarantine is not a configurable moderation action.
//
// Manual verdicts may use the existing evidence: the moderator saw the message.
// Automatic promotions run process again with the same evidence and card
// requirements as a new incident.
func (m *Machine) override(ctx context.Context, id int64, inc domain.Incident, freshOut *bool) error {
	claim := m.repo.ClaimManualOverride
	if !isManual(inc.Verdict) && inc.Verdict.ReviewOnly {
		// A review verdict only replaces the card (handle sends no other
		// review here), and process never enforces one.
		claim = m.repo.ClaimReviewRefresh
	}
	claimed, ids, evidenceIDs, err := claim(id)
	if err != nil {
		return fmt.Errorf("claim manual override: %w", err)
	}
	if !claimed {
		return nil
	}
	automatic := !isManual(inc.Verdict)
	if automatic {
		// Check AFTER claiming: an admin button may have enforced or decided
		// the incident since InsertPending observed the duplicate.
		row, readErr := m.repo.GetIncident(id)
		if readErr != nil || row.Action != domain.ActionQuarantine {
			finishErr := m.repo.FinishManualOverride(id, domain.Verdict{}, false)
			return errors.Join(readErr, finishErr)
		}
	}
	if freshOut != nil {
		*freshOut = true
	}
	// The stored ids, not the command's single reply target: an album's
	// other parts were recorded when the incident was raised.
	if len(ids) > 0 {
		inc.MessageIDs = ids
	}
	var out Outcome
	var cardRecorded bool
	if automatic {
		out.Sanctioned, cardRecorded, out.Err = m.process(ctx, id, inc, true)
	} else {
		log.Printf("incident %d: manual override (%s) of an incident that applied no sanction", id, inc.Verdict.Reason)
		out = m.Enforce(ctx, id, inc)
		if out.Sanctioned && out.Err == nil {
			m.setState(id, domain.StateDone)
		}

		// Keep the claim until the new card is registered: neither card may
		// undo or train on the verdict while it is being replaced. Sending
		// is best-effort; on failure the old card remains current and can
		// lift the sanction once FinishManualOverride releases the claim.
		key := fmt.Sprintf("%d", id)
		msg := telegram.AdminMessage{
			IncidentKey:      key,
			SourceChatID:     inc.ChatID,
			CopiedFromChatID: inc.ChatID,
			// Threaded under existing evidence when there is any (a dry-run
			// or review incident); evidence_failed incidents have none.
			CopyMessageIDs: evidenceIDs,
			Text: formatCard(id, inc, "", fmt.Sprintf("manual override of an incident that applied no sanction: %s%s",
				outcomeOf(out), priorDeletedNote(out)), out.Sanctioned),
		}
		if m.buttonsFor != nil {
			msg.Buttons = m.buttonsFor(key, false)
		}
		if sendErr := m.sendCard(ctx, id, msg); sendErr != nil {
			log.Printf("incident %d: manual override card not sent: %v", id, sendErr)
		} else {
			cardRecorded = true
		}
	}
	verdict := inc.Verdict
	if !cardRecorded && !out.Sanctioned {
		// The old card is still current. Release the claim without changing
		// the audit votes that describe it.
		verdict = domain.Verdict{}
	}
	if ferr := m.repo.FinishManualOverride(id, verdict, out.Sanctioned); ferr != nil {
		// The claim stays taken, and with it the only guard against a
		// second sanction; the cost is undo buttons that answer "already
		// decided" until an operator looks.
		log.Printf("incident %d: recording manual override failed: %v", id, ferr)
	}
	if automatic {
		// process already sent a new card and the optional notice.
		return out.Err
	}
	if out.Err != nil {
		return out.Err
	}
	if m.EphemeralNotice && m.EphemeralText != "" && inc.Sender.UserID != 0 {
		_, _ = m.port.SendEphemeral(ctx, inc.ChatID, inc.Sender.UserID, m.EphemeralText)
	}
	return nil
}

// replaceTokens gives a just-registered replacement card the tokens of the
// message it shows. Until then the previous card is current and its buttons
// train on the previous tokens; writing the edit's tokens earlier would let a
// failed replacement teach the old card's verdict on text it never showed.
// A replacement without text drops the old tokens for the same reason.
// Best-effort, like the capture for a new incident.
func (m *Machine) replaceTokens(id int64, inc domain.Incident) {
	if len(inc.Tokens) > 0 {
		err := m.repo.SaveIncidentTokens(id, inc.Tokens)
		if err == nil {
			return
		}
		log.Printf("incident %d: saving replacement tokens failed: %v", id, err)
	}
	// No tokens for the new card: training nothing beats training the
	// previous version's text.
	if err := m.repo.DeleteIncidentTokens(id); err != nil {
		log.Printf("incident %d: dropping previous tokens failed: %v", id, err)
	}
}

// sendCard persists the card identity before enforcement or claim release.
func (m *Machine) sendCard(ctx context.Context, id int64, msg telegram.AdminMessage) error {
	mid, err := m.port.SendAdmin(ctx, m.adminChatID, msg)
	if err != nil {
		return err
	}
	if err := m.repo.SaveIncidentCard(id, store.IncidentCard{ChatID: m.adminChatID, MessageID: mid}); err != nil {
		if delErr := m.port.DeleteMessages(ctx, m.adminChatID, []int{mid}); delErr != nil {
			log.Printf("incident %d: deleting unregistered card failed: %v", id, delErr)
			if editErr := m.port.EditAdminMarkup(ctx, m.adminChatID, mid, nil); editErr != nil {
				log.Printf("incident %d: removing unregistered card buttons failed: %v", id, editErr)
			}
		}
		return fmt.Errorf("%w: %w", errCardNotRecorded, err)
	}
	return nil
}

// setState records how far the incident got, logging a write failure rather
// than discarding it.
//
// The error is not returned: the sanction has already happened in Telegram
// and unwinding it here would be worse than a stale row. But it must not be
// invisible either — the undo buttons refuse to act on an incident whose
// state never reached "acted" (see store.IncidentRow.Sanctioned), so a lost
// write means a real, applied sanction that the admin chat believes never
// happened. The log line is what turns that into something diagnosable.
func (m *Machine) setState(id int64, st domain.IncidentState) {
	if err := m.repo.SetIncidentState(id, st); err != nil {
		log.Printf("incident %d: recording state %s failed: %v", id, st, err)
	}
}

// Outcome reports what an Enforce attempt actually managed to do. The two
// halves are reported separately because they fail independently, and the
// caller's next move differs: a sanction that landed must not be applied a
// second time by a retry, while a delete that failed is worth retrying (or
// telling the moderator to finish by hand). A single error return could not
// express "muted, but the message is still there".
type Outcome struct {
	Sanctioned bool // the ban/mute/restrict call succeeded (or was a no-op)
	Deleted    bool // the original messages were removed
	// PriorDeleted counts the sender's earlier messages removed along with
	// a delete_mute (see Machine.History). Failing to remove them is logged
	// and never fails the incident: the offending message is handled.
	PriorDeleted int
	Err          error // what went wrong, if anything
}

// Enforce applies the sanction and removes the offending message, recording
// how far it got. It is the second half of Handle, exported because it is
// also the whole job of the admin-chat "enforce" button: an incident raised
// for review (or in a dry-run chat) has evidence and buttons but was never
// acted on, and the moderator who decides it IS spam needs the same two
// effects to happen now, from the same code path — a second implementation
// would be a second set of ordering bugs.
//
// The caller is responsible for deciding that enforcement is wanted at all;
// Enforce does not consult DryRun.
func (m *Machine) Enforce(ctx context.Context, id int64, inc domain.Incident) Outcome {
	return m.enforce(ctx, id, inc, m.priorMessages(id, inc))
}

// EnforceWithoutHistory is Enforce minus the delete_mute history cleanup,
// for the admin chat's Enforce button: the press may come long after the
// message, and its reply has no room to report the count.
func (m *Machine) EnforceWithoutHistory(ctx context.Context, id int64, inc domain.Incident) Outcome {
	return m.enforce(ctx, id, inc, nil)
}

// enforce is Enforce with the sender's earlier messages already resolved,
// so the automatic path removes exactly what its card announced.
func (m *Machine) enforce(ctx context.Context, id int64, inc domain.Incident, prior []int) Outcome {
	var out Outcome
	actErr := m.applyAction(ctx, inc)
	// Only Telegram's own refusal proves the sanction did not land. A
	// timeout or a cancelled context may have lost the answer to a call that
	// was applied, so such an attempt is sanction_unknown: captcha leaves the
	// user muted whatever the row's dry_run or audit say (a manual enforce of
	// a dry-run incident has neither), and a moderator can re-apply it (a
	// second mute or ban is idempotent). Recording not_acted there would let
	// the captcha sweep lift a real sanction.
	if actErr != nil {
		var markErr error
		if errors.Is(actErr, telegram.ErrRefused) {
			markErr = m.repo.MarkSanctionRefused(id)
		} else {
			markErr = m.repo.MarkSanctionUnknown(id, inc.Verdict.Action)
		}
		if markErr != nil {
			log.Printf("incident %d: recording failed sanction: %v", id, markErr)
		}
	}
	if actErr == nil {
		out.Sanctioned = true
		m.setState(id, domain.StateActed)
	}

	// Delete the originals last — ALSO when the sanction failed. Returning
	// early on a failed sanction (as this did) left the spam standing in the
	// chat: the one half of moderation that always works was skipped because
	// the other half errored. Deleting is independent of banning, so it runs
	// either way and the sanction error is reported afterwards.
	delErr := m.port.DeleteMessages(ctx, inc.ChatID, inc.MessageIDs)
	if delErr == nil {
		out.Deleted = true
	}
	// The sender's earlier messages go after the originals, in their own
	// call: a failure here must not mark the incident's own deletion failed.
	if len(prior) > 0 {
		if err := m.port.DeleteMessages(ctx, inc.ChatID, prior); err != nil {
			log.Printf("incident %d: deleting %d earlier message(s) of the sender failed: %s", id, len(prior), sanitize(err.Error()))
		} else {
			out.PriorDeleted = len(prior)
		}
	}

	switch {
	case actErr != nil && delErr != nil:
		out.Err = fmt.Errorf("apply action: %w (originals also not deleted: %v)", actErr, delErr)
	case delErr != nil:
		out.Err = fmt.Errorf("delete originals: %w", delErr)
	case actErr != nil:
		out.Err = fmt.Errorf("apply action: %w (originals deleted)", actErr)
	default:
		m.setState(id, domain.StateCleaned)
	}
	detail := fmt.Sprintf("outcome=%s action_ok=%t deleted=%t", outcomeOf(out), out.Sanctioned, out.Deleted)
	if len(prior) > 0 {
		detail += fmt.Sprintf(" prior_deleted=%d/%d", out.PriorDeleted, len(prior))
	}
	m.logOutcome(id, inc, "enforced", detail, out.Err)
	return out
}

// priorMessages returns the sender's other messages in the chat from the
// last HistoryWindow() that a delete_mute should also remove: only for a
// real user (a channel post has no member history here), only while that
// user is untrusted, and never the incident's own ids. An unreadable trust
// count removes nothing — this is extra cleanup, not the sanction, and
// deleting a regular's messages on a database error would be the worse
// mistake.
func (m *Machine) priorMessages(id int64, inc domain.Incident) []int {
	if inc.Verdict.Action != domain.ActionDeleteMute || m.History == nil || m.Trusted == nil {
		return nil
	}
	if inc.Sender.Kind != domain.SenderUser || inc.Sender.UserID == 0 {
		return nil
	}
	w := m.historyWindow()
	if w <= 0 {
		return nil
	}
	trusted, err := m.Trusted(inc.ChatID, inc.Sender.UserID)
	if err != nil {
		log.Printf("incident %d: trust lookup failed, earlier messages kept: %s", id, sanitize(err.Error()))
		return nil
	}
	if trusted {
		return nil
	}
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	own := make(map[int]bool, len(inc.MessageIDs))
	for _, mid := range inc.MessageIDs {
		own[mid] = true
	}
	var out []int
	for _, mid := range m.History.Since(inc.ChatID, inc.Sender.UserID, now().Add(-w)) {
		if !own[mid] {
			out = append(out, mid)
		}
	}
	return out
}

func (m *Machine) historyWindow() time.Duration {
	if m.HistoryWindow == nil {
		return 0
	}
	return m.HistoryWindow()
}

// priorNote is the card line for the sender's earlier messages.
func priorNote(n int, w time.Duration) string {
	return fmt.Sprintf("also deleting %d earlier message(s) of this sender from the last %s", n, shortDuration(w))
}

// shortDuration prints 1h rather than Go's 1h0m0s.
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// logOutcome records what was done about an incident, as the counterpart of
// the "observed" line package telegram writes for a message that passed.
//
// Without it the log answers "why did this pass?" and nothing else: every
// applied sanction was invisible there, recoverable only from SQLite or the
// metrics, so neither a grep nor a log-based alert could see the bot act.
// Enforce is the single place all three sanction paths — the automatic one,
// the admin chat's enforce button and the /spam, /ban commands — pass
// through, so one line here covers them all; the branches that end an
// incident before it gets that far say so with a stage= instead.
//
// action_ok, not "sanctioned": applyAction succeeds trivially for
// delete_only and quarantine, where no sanction is applied at all, and a
// field that reads true for those would misreport what happened.
func (m *Machine) logOutcome(id int64, inc domain.Incident, what, detail string, err error) {
	msgID := 0
	if len(inc.MessageIDs) > 0 {
		msgID = inc.MessageIDs[0]
	}
	parts := ""
	if len(inc.MessageIDs) > 1 {
		parts = fmt.Sprintf(" parts=%d", len(inc.MessageIDs))
	}
	tail := ""
	if err != nil {
		tail = ": " + sanitize(err.Error())
	}
	match := ""
	for _, sig := range inc.Verdict.Signals {
		if sig.Name == "fake_admin" && domain.IsFakeAdminDetail(sig.Detail) {
			match = fmt.Sprintf(" fake_admin_match=%q", sig.Detail)
			break
		}
	}
	log.Printf("chat=%d msg=%d sender=%s: %s incident=%d action=%s %s%s [%s]%s%s",
		inc.ChatID, msgID, inc.Sender.Kind, what, id, inc.Verdict.Action,
		detail, parts, signalNames(inc.Verdict.Signals), match, tail)
}

// outcomeOf names what enforcement actually achieved, because the two halves
// fail independently and "enforced" alone would be a lie for the case where
// neither landed: an alert counting "enforced" lines would report sanctions
// that never happened.
func outcomeOf(out Outcome) string {
	switch {
	case out.Sanctioned && out.Deleted:
		return "succeeded"
	case out.Sanctioned || out.Deleted:
		return "partial"
	default:
		return "failed"
	}
}

// signalNames lists which detectors fired, and deliberately NOT what they
// saw. Signal.Detail is fine on the pass path, but this line is written for
// messages the bot acted on, where the detail can be a person's @tag or
// display name (fake_admin) or a configured phrase that matched the whole
// message (deny_exact). The full detail stays where it is already kept: the
// admin card and the audit table.
func signalNames(sigs []domain.Signal) string {
	if len(sigs) == 0 {
		return "no signals"
	}
	names := make([]string, 0, len(sigs))
	for _, s := range sigs {
		names = append(names, sanitize(s.Name))
	}
	return strings.Join(names, " ")
}

// sanitize keeps one incident to one log line. Signal names are literals in
// this codebase and Telegram's error strings are not user-authored, so
// neither is a live injection vector today — but both are free-form strings
// reaching a line that monitoring parses, and a newline in one of them would
// let a second, forged record appear. Cheaper to fold them here than to rely
// on that staying true.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t' || r < 0x20,
			r >= 0x7f && r <= 0x9f,     // DEL and the C1 controls, incl. NEL
			r == 0x2028 || r == 0x2029: // line and paragraph separators
			return ' '
		case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x061c:
			// Bidi overrides. A spammer's display name carrying a
			// right-to-left override reverses everything printed AFTER it,
			// so a line can be made to read as something it is not — in a
			// log grep and on the admin card alike.
			return -1
		case r >= 0x200b && r <= 0x200f, r == 0xfeff:
			// Zero-width space / joiners / marks: invisible, and enough of
			// them turn a name into a wall of nothing.
			return -1
		}
		return r
	}, s)
}

// chatTitleBudget bounds the optional chat-title lookup. It is short on
// purpose: everything the incident still has to do — telling the admins,
// applying the sanction — queues behind it, and a title is worth none of that.
const chatTitleBudget = 3 * time.Second

func (m *Machine) applyAction(ctx context.Context, inc domain.Incident) error {
	// A message sent on behalf of a channel has no member to sanction: its
	// author is the channel, and Telegram exposes banChatSenderChat for
	// exactly this case. banChatMember/restrictChatMember against the
	// pseudo-user behind such a message (id 136817688, or 0 when the API
	// sends no `from` at all) fails with 400 — which used to abort the
	// incident before the message was even deleted. Muting is meaningless
	// for a channel, so both punitive actions map onto the same call.
	if inc.Sender.Kind == domain.SenderExternalChannel && inc.Sender.SenderChatID != 0 {
		switch inc.Verdict.Action {
		case domain.ActionBan, domain.ActionMute, domain.ActionDeleteMute:
			return m.port.BanSenderChat(ctx, inc.ChatID, inc.Sender.SenderChatID)
		}
	}
	switch inc.Verdict.Action {
	case domain.ActionBan:
		return m.port.BanMember(ctx, inc.ChatID, inc.Sender.UserID)
	case domain.ActionMute, domain.ActionDeleteMute:
		return m.port.RestrictMember(ctx, inc.ChatID, inc.Sender.UserID, telegram.Perms{CanSend: false}, 0)
	case domain.ActionDeleteOnly, domain.ActionQuarantine, domain.ActionNone:
		return nil
	default:
		return fmt.Errorf("unknown action %q", inc.Verdict.Action)
	}
}

func priorDeletedNote(out Outcome) string {
	if out.PriorDeleted == 0 {
		return ""
	}
	return fmt.Sprintf("; deleted %d earlier message(s) of this sender", out.PriorDeleted)
}
