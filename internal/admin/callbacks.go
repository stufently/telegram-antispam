// Package admin handles admin-chat inline button presses (the evidence
// message's action row). Every action here is destructive or
// learning-affecting, so RBAC — Authorized — gates every branch of Handle:
// no store or Telegram side effect may run before it returns true.
package admin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/stufently/telegram-antispam/internal/domain"
	"github.com/stufently/telegram-antispam/internal/store"
	"github.com/stufently/telegram-antispam/internal/telegram"
)

// Action identifies which admin-chat button was pressed.
type Action string

const (
	ActFalsePositive  Action = "fp"
	ActLiftNoLearn    Action = "lift"
	ActConfirmSpam    Action = "confirm"
	ActDeleteEvidence Action = "delevi"
	// ActEnforce applies the sanction to an incident that was raised but
	// never acted on — a review verdict, or any incident from a chat still
	// in dry-run. "Confirm spam" deliberately does not do this: on an
	// enforced incident the sanction has already happened and confirming
	// only records and trains, so overloading it would silently change what
	// the button does depending on the chat's mode.
	ActEnforce Action = "enf"
)

// Callback is a normalized incoming callback query.
type Callback struct {
	ID        string // Telegram callback query id, for AnswerCallback.
	Data      string // "<act>:<incidentKey>".
	PresserID int64  // Telegram user id of whoever pressed the button.
	// AdminChatID and MessageID locate the admin-chat message the button
	// sits on. They are informational for most actions; "Delete evidence"
	// needs the chat id to remove the copies the bot posted there.
	AdminChatID int64
	MessageID   int
}

// Buttons lays out the 4 admin actions for one incident. Each button's Data
// is "<act>:<incidentKey>", which must stay within Telegram's 64-byte
// callback_data limit; incidentKey is expected to be a short opaque id (the
// incident's decimal row id in M2), leaving ample headroom.
func Buttons(incidentKey string, unenforced bool) [][]telegram.Button {
	rows := [][]telegram.Button{
		{
			{Text: "False positive", Data: encode(ActFalsePositive, incidentKey)},
			{Text: "Lift (no learn)", Data: encode(ActLiftNoLearn, incidentKey)},
		},
		{
			{Text: "Confirm spam", Data: encode(ActConfirmSpam, incidentKey)},
			{Text: "Delete evidence", Data: encode(ActDeleteEvidence, incidentKey)},
		},
	}
	if unenforced {
		// Only on a card where nothing has been done yet. Without it a
		// review incident is decorative: the moderator sees the evidence,
		// presses "Confirm spam", the corpus learns — and the message the
		// card is about is still sitting in the chat, because confirming
		// never deletes anything.
		rows = append(rows, []telegram.Button{
			{Text: "Spam: enforce now", Data: encode(ActEnforce, incidentKey)},
		})
	}
	return rows
}

func encode(act Action, incidentKey string) string {
	return string(act) + ":" + incidentKey
}

// ParseCallback splits callback_data of the form "act:key" produced by
// Buttons. It rejects anything that isn't a recognized Action so Handle
// never dispatches on unknown input.
func ParseCallback(data string) (Action, string, bool) {
	act, key, found := strings.Cut(data, ":")
	if !found || act == "" || key == "" {
		return "", "", false
	}
	switch Action(act) {
	case ActFalsePositive, ActLiftNoLearn, ActConfirmSpam, ActDeleteEvidence, ActEnforce:
		return Action(act), key, true
	default:
		return "", "", false
	}
}

// Handler dispatches admin-chat callback queries, gated by per-callback
// RBAC: the presser must be a global operator or an admin of the incident's
// source chat.
type Handler struct {
	port           telegram.Port
	db             *store.DB
	operators      map[int64]bool
	trainer        func(chatID int64, label string, tokens []string) error
	untrainer      func(chatID int64, label string, tokens []string) error
	trustThreshold int
	// enforcer applies the sanction to an incident that was only reported.
	// It is injected rather than implemented here because the sanction lives
	// in incident.Machine, and admin must not grow a second copy of that
	// ordering (sanction, then delete, then record).
	// It returns what actually happened rather than a bare error, because
	// the two halves fail independently and the reply — and whether the
	// button may be pressed again — depend on which of them landed.
	enforcer func(ctx context.Context, inc store.IncidentRow) (sanctioned, deleted bool, err error)
}

// NewHandler builds a Handler. operators is the set of Telegram user ids
// treated as global operators regardless of chat; a nil map means no global
// operators (source-chat admins can still act).
func NewHandler(port telegram.Port, db *store.DB, operators map[int64]bool) *Handler {
	if operators == nil {
		operators = map[int64]bool{}
	}
	return &Handler{port: port, db: db, operators: operators}
}

// SetTrainer installs a best-effort Bayes trainer invoked on confirm-spam /
// false-positive. It takes tokens rather than text because that is all the
// incident kept (see store.SaveIncidentTokens): the raw message is deleted
// from the source chat before an admin ever sees the button. A nil trainer
// (the default) disables training.
// The trainer takes the SOURCE CHAT, not a corpus scope: which corpus a
// chat's feedback belongs to is a deployment decision (one shared corpus or
// one per chat), and this package has no business knowing it.
func (h *Handler) SetTrainer(t func(chatID int64, label string, tokens []string) error) {
	h.trainer = t
}

// SetUntrainer installs the inverse of the trainer: it removes a sample the
// trainer recorded under label, without adding another. "Lift (no learn)"
// uses it to withdraw the spam an earlier Enforce press taught. A nil
// untrainer (the default) leaves that spam learned.
func (h *Handler) SetUntrainer(u func(chatID int64, label string, tokens []string) error) {
	h.untrainer = u
}

// SetTrustThreshold configures the startup trust threshold for False positive.
// The default of zero disables the trust grant.
func (h *Handler) SetTrustThreshold(n int) {
	h.trustThreshold = n
}

// SetEnforcer installs the callback that applies a sanction to a reported-only
// incident (the "Spam: delete + mute" button). A nil enforcer (the default)
// makes that button answer "enforcement not available" instead of acting.
func (h *Handler) SetEnforcer(fn func(ctx context.Context, inc store.IncidentRow) (sanctioned, deleted bool, err error)) {
	h.enforcer = fn
}

// Authorized reports whether presserID may act on incidents whose source
// chat is sourceChatID. It checks the cheap, network-free global-operator
// set first, then falls back to a live chat-admin membership check.
func (h *Handler) Authorized(ctx context.Context, sourceChatID, presserID int64) (bool, error) {
	if h.operators[presserID] {
		return true, nil
	}
	admins, err := h.port.GetChatAdministrators(ctx, sourceChatID)
	if err != nil {
		return false, fmt.Errorf("get chat administrators: %w", err)
	}
	for _, m := range admins {
		if m.UserID == presserID {
			return true, nil
		}
	}
	return false, nil
}

// Handle processes one admin-chat callback query: parse, resolve the
// incident's source chat, RBAC-check, dispatch, answer. No action branch
// below the Authorized call may run when it returns false.
func (h *Handler) Handle(ctx context.Context, cb Callback) error {
	if h.db == nil {
		// Defensive: the real wiring always passes a live db. Answer rather
		// than dispatch against a nil store, which would panic.
		return h.port.AnswerCallback(ctx, cb.ID, "admin store unavailable")
	}

	act, key, ok := ParseCallback(cb.Data)
	if !ok {
		return h.port.AnswerCallback(ctx, cb.ID, "invalid callback")
	}

	incidentID, err := strconv.ParseInt(key, 10, 64)
	if err != nil {
		return h.port.AnswerCallback(ctx, cb.ID, "invalid incident")
	}

	inc, err := h.db.GetIncident(incidentID)
	if err != nil {
		text := "store unavailable, press again later"
		if errors.Is(err, sql.ErrNoRows) {
			text = "incident not found"
		}
		return h.failed(ctx, cb, text, fmt.Errorf("lookup incident %d: %w", incidentID, err))
	}

	authorized, err := h.Authorized(ctx, inc.ChatID, cb.PresserID)
	if err != nil {
		return h.failed(ctx, cb, "could not check your rights, press again later", fmt.Errorf("authorize presser %d: %w", cb.PresserID, err))
	}
	if !authorized {
		// Reject: no action branch below this point runs for an
		// unauthorized presser.
		return h.port.AnswerCallback(ctx, cb.ID, "not authorized")
	}

	text, err := h.dispatch(ctx, act, inc, cb)
	if err != nil {
		return h.failed(ctx, cb, "failed, press again", fmt.Errorf("dispatch %s: %w", act, err))
	}
	return h.port.AnswerCallback(ctx, cb.ID, text)
}

// Answer replies to a callback the handler never got to process — dropped
// by a full queue or unroutable — so the button does not spin forever.
func (h *Handler) Answer(ctx context.Context, cb Callback, text string) error {
	return h.port.AnswerCallback(ctx, cb.ID, text)
}

// failed answers a press whose handling errored, then returns that error.
// Without the answer Telegram keeps the button spinning and the moderator
// cannot tell a failure from a slow success.
func (h *Handler) failed(ctx context.Context, cb Callback, text string, err error) error {
	if aerr := h.port.AnswerCallback(ctx, cb.ID, text); aerr != nil {
		log.Printf("answer failed callback: %v", aerr)
	}
	return err
}

// dispatch applies the per-action effect. Every call here is only reached
// once Handle has confirmed Authorized == true.
//
// Two properties are deliberate. First, the undo actions really call
// Telegram (unban / full unmute) instead of only recording a row: a live
// sanction that no button can lift is worse than no button at all. Second,
// what undo CANNOT do is restore deleted messages — Telegram offers no such
// call — so the reply text says so rather than implying a full rollback.
func (h *Handler) dispatch(ctx context.Context, act Action, inc store.IncidentRow, cb Callback) (string, error) {
	key := strconv.FormatInt(inc.ID, 10)
	card := store.IncidentCard{ChatID: cb.AdminChatID, MessageID: cb.MessageID}

	// One decision per incident. The buttons stay in the admin chat forever,
	// so without this claim a press on an old evidence message would issue a
	// fresh unban today — possibly lifting a LATER, unrelated sanction on the
	// same user, applied by hand where LaterSanction cannot see it. It also stops
	// an incident being marked both spam and false-positive.
	if act != ActDeleteEvidence {
		claimed, existing, err := h.db.RecordDecision(inc.ID, string(act))
		if err != nil {
			return "", err
		}
		// An "enf" or "rev" claim is transient: an enforce press or an override that
		// may be publishing a replacement card not yet registered. Judging
		// staleness then would strip the new card's buttons, so only a
		// settled decision retires a non-current card here.
		if !claimed && existing != string(ActEnforce) && existing != store.ReviewRefreshClaim {
			current, err := h.db.IsIncidentCard(inc.ID, card)
			if err != nil {
				return "", err
			}
			if !current {
				return h.staleCard(ctx, cb), nil
			}
		}
		if !claimed {
			return "already decided: " + decisionLabel(existing), nil
		}
		// Re-read now that the claim is ours. The row Handle loaded was read
		// BEFORE the claim, and a claim released in between — the enforce
		// button's, or a moderator's /spam that took the incident over —
		// may have changed it: acting on the stale copy would enforce a
		// second time, or skip an undo of a sanction that is now live.
		// While we hold the claim nothing else can change it.
		fresh, err := h.db.GetIncident(inc.ID)
		if err != nil {
			h.releaseClaim(inc.ID, act)
			return "", err
		}
		inc = fresh
	}

	// Decision callbacks hold the claim, so promotion cannot replace this card
	// after validation. Deletion also validates in its evidence snapshot query.
	current, err := h.db.IsIncidentCard(inc.ID, card)
	if err != nil || !current {
		if act != ActDeleteEvidence {
			h.releaseClaim(inc.ID, act)
		}
		if err != nil {
			return "", err
		}
		if act == ActDeleteEvidence {
			// Deletion takes no claim, so it cannot tell a retired card from
			// one Telegram has published but the machine has not registered
			// yet. Leave the keyboard: stripping it could orphan the new card.
			return staleText, nil
		}
		return h.staleCard(ctx, cb), nil
	}

	switch act {
	case ActFalsePositive:
		// Order matters, and it is the reverse of what it used to be. The
		// audit sample used to be written first, "so it survives a failed
		// undo" — but a failed undo now releases the claim so the button
		// can be pressed again, and a surviving `fp` sample would then sit
		// in the audit next to whatever the retry decided (possibly
		// `confirm`), describing a decision that never took effect. The
		// sanction is lifted first; only then is the decision recorded.
		lifted, err := h.undo(ctx, inc)
		if err != nil {
			h.releaseClaim(inc.ID, act)
			return "", err
		}
		if _, err := h.db.InsertSample(decisionScope, string(act), "user", key); err != nil {
			// The sanction IS lifted at this point, so the claim stands:
			// re-pressing would only issue a second, pointless unban.
			return "", err
		}
		// What an earlier Enforce press on this card taught is withdrawn by
		// the tokens it trained on, which outlive the card's own tokens (the
		// retention prune, an edit). Then the message is learned as ham.
		forgot := h.forgetEnforcedSpam(inc)
		trained := h.train(inc, "ham")
		h.dropEnforcedTokens(inc.ID)
		trust := ""
		if h.trustThreshold > 0 && inc.SenderChatID == 0 && inc.UserID != 0 {
			granted, err := h.db.GrantTrustAfterFalsePositive(inc.ID, inc.ChatID, inc.UserID, h.trustThreshold)
			switch {
			case err != nil:
				log.Printf("incident %d: grant trust after false positive: %v", inc.ID, err)
				trust = "could not grant trust"
			case granted:
				trust = "author trusted in this chat"
			}
		}
		return joinReply("marked false positive", lifted, forgot, trained, trust), nil

	case ActConfirmSpam:
		res, err := RecordConfirmation(h.db, inc, "user", h.trainer)
		if err != nil {
			// Nothing happened in Telegram here — confirming spam only
			// records and trains — so the claim must go back, or a failed
			// write would answer "already decided" forever.
			h.releaseClaim(inc.ID, act)
			return "", err
		}
		// A failed train is best-effort here: the toast says so, the
		// tokens are still there, and the decision stands.
		return joinReply("confirmed spam", "", res.Reply), nil

	case ActLiftNoLearn:
		// Explicitly not a learning signal: no sample write, and the
		// captured tokens are dropped rather than fed to Bayes. What an
		// earlier Enforce press on this card taught is withdrawn too.
		lifted, err := h.undo(ctx, inc)
		if err != nil {
			h.releaseClaim(inc.ID, act)
			return "", err
		}
		forgot := h.forgetEnforcedSpam(inc)
		h.dropTokens(inc.ID)
		h.dropEnforcedTokens(inc.ID)
		label := "lifted (not learned)"
		if strings.HasPrefix(lifted, keptPrefix) {
			label = "not learned"
		}
		return joinReply(label, lifted, forgot), nil

	case ActEnforce:
		if h.enforcer == nil {
			h.releaseClaim(inc.ID, act)
			return "enforcement not available", nil
		}
		if !inc.DryRun {
			// The incident already acted; enforcing again would re-mute a
			// user who may since have been unmuted by another button.
			h.releaseClaim(inc.ID, act)
			return "already enforced", nil
		}
		sanctioned, deleted, err := h.enforcer(ctx, inc)
		if !sanctioned && !deleted {
			// Nothing happened at all, so hand the claim back and let the
			// moderator retry rather than leaving a card whose only acting
			// button answers "already decided".
			h.releaseClaim(inc.ID, act)
			if err == nil {
				err = errors.New("enforcement did nothing")
			}
			return "", err
		}
		// Something landed.
		if err != nil {
			log.Printf("incident %d: partial enforcement: %v", inc.ID, err)
		}
		// If a sanction landed, hand the claim back only when the row
		// records the incident as enforced. That row is what refuses a SECOND enforce
		// ("already enforced" above), so with it in place the claim is no
		// longer the thing preventing a double sanction, and holding it
		// would only block the undo buttons: an incident whose sanction is
		// live and unliftable is exactly the state every other branch here
		// is written to avoid. If the row did NOT flip (the marking write
		// failed), the claim stays — then it is the only guard left.
		if !sanctioned {
			// Deletion alone cannot leave an in-flight sanction claim behind.
			// Release it so captcha can finish and the moderator can retry.
			// A released claim is a decision that did not take effect, so it
			// leaves no sample and trains nothing: the retry that lands
			// records it, and the stored tokens stay for that retry.
			h.releaseClaim(inc.ID, act)
			return enforceReply(sanctioned, deleted), nil
		}
		if row, rerr := h.db.GetIncident(inc.ID); rerr == nil && !row.DryRun {
			h.releaseClaim(inc.ID, act)
		} else if rerr != nil {
			log.Printf("incident %d: re-reading after enforcement failed, undo stays claimed: %v", inc.ID, rerr)
		}
		if _, err := h.db.InsertSample(decisionScope, string(act), "user", key); err != nil {
			return "", err
		}
		// Enforce hands its claim back, so the card can still be overturned.
		// Keep the tokens, and snapshot what was learned: a later False
		// positive or Lift needs them to withdraw this spam sample, also after
		// the card's tokens are pruned or replaced by an edit.
		phrase, _, _ := learnIncident(h.db, inc, "spam", h.trainer, true)
		return joinReply(enforceReply(sanctioned, deleted), "", phrase), nil

	case ActDeleteEvidence:
		n, err := h.deleteEvidence(ctx, inc.ID, card)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "no evidence to delete", nil
		}
		return fmt.Sprintf("deleted %d evidence message(s)", n), nil

	default:
		return "unknown action", nil
	}
}

func (h *Handler) staleCard(ctx context.Context, cb Callback) string {
	_ = h.port.EditAdminMarkup(ctx, cb.AdminChatID, cb.MessageID, nil)
	return staleText
}

const staleText = "устарело, см. новую карточку"

// enforceReply says what actually happened, because the two halves of
// enforcement fail independently and a moderator who is told "done" while
// the message is still in the chat has been misled into not finishing the
// job by hand. It deliberately does not name the sanction: which one is
// configured (ban / mute / delete-only) is the deployment's business.
func enforceReply(sanctioned, deleted bool) string {
	switch {
	case sanctioned && deleted:
		return "enforced: message removed, sanction applied"
	case sanctioned:
		return "sanction applied, but the message is STILL THERE — remove it by hand"
	default:
		return "message removed, but the sanction FAILED — press Enforce again or apply it by hand"
	}
}

// releaseClaim hands back the one-decision claim after the Telegram call
// that was supposed to act on it failed, so the moderator can press the
// button again. Without it a transient API error was permanent: the
// incident counted as decided and the sanction it was meant to lift stayed
// in place. Failing to release is logged, not returned — the caller is
// already reporting the original, more useful error.
func (h *Handler) releaseClaim(incidentID int64, act Action) {
	if err := h.db.ReleaseDecision(incidentID, string(act)); err != nil {
		log.Printf("release decision claim on incident %d: %v", incidentID, err)
	}
}

// decisionLabel renders a stored decision for the callback toast.
func decisionLabel(decision string) string {
	switch Action(decision) {
	case ActFalsePositive:
		return "false positive"
	case ActConfirmSpam:
		return "confirmed spam"
	case ActLiftNoLearn:
		return "lifted"
	case ActEnforce:
		return "enforced"
	case store.ReviewRefreshClaim:
		return "card being replaced, use the new one"
	case "":
		// Only reachable if the row vanished between the claim and the read.
		return "unknown"
	default:
		return decision
	}
}

// decisionScope is the samples-table scope used for admin decision records.
// It is intentionally NOT a Bayes scope: nothing reads counts under it, so
// these rows are an audit of who decided what, never training data. Bayes
// learning goes through train (below) under the real corpus scope.
const decisionScope = "incident"

// undo lifts the sanction this incident applied, returning a short phrase
// describing what was reverted (empty when there was nothing to revert).
//
// A dry-run incident, an incident that never reached StateActed, or a
// delete-only action all yield "" without touching Telegram: issuing an
// unban for a sanction that was never applied would be a lie in the audit
// trail and a wasted API call under the queue's rate limit.
func (h *Handler) undo(ctx context.Context, inc store.IncidentRow) (string, error) {
	if !inc.Sanctioned() {
		return "", nil
	}
	// The decision about this message still stands, but the member stays
	// restricted for the later reason, and that one has its own way out.
	later, err := h.db.LaterSanction(inc)
	if err != nil {
		return "", fmt.Errorf("look for a later sanction: %w", err)
	}
	if later != "" {
		return keptPrefix + later, nil
	}
	// A channel that posted into the group was sanctioned with
	// banChatSenderChat, so it is lifted with the matching call and keyed on
	// the CHANNEL id. Checked before the user branch: for such an incident
	// UserID is 0 or a Telegram pseudo-user, which would make the ordinary
	// unban either a no-op or an action against the wrong account.
	if inc.SenderChatID != 0 {
		if err := h.port.UnbanSenderChat(ctx, inc.ChatID, inc.SenderChatID); err != nil {
			return "", fmt.Errorf("unban channel %d in chat %d: %w", inc.SenderChatID, inc.ChatID, err)
		}
		return "channel unbanned", nil
	}
	if inc.UserID == 0 {
		return "", nil
	}
	if inc.State == domain.StateSanctionUnknown {
		return h.undoUnknown(ctx, inc)
	}
	switch inc.Action {
	case domain.ActionBan:
		if err := h.port.UnbanMember(ctx, inc.ChatID, inc.UserID); err != nil {
			return "", fmt.Errorf("unban user %d in chat %d: %w", inc.UserID, inc.ChatID, err)
		}
		return "unbanned", nil
	case domain.ActionMute, domain.ActionDeleteMute:
		// UnrestrictMember, not RestrictMember with a permissive Perms:
		// restrictChatMember replaces the whole permission set, so anything
		// Perms cannot express (invite, pin, react, change info) would stay
		// revoked and the "lifted" user would still be half-muted.
		if err := h.port.UnrestrictMember(ctx, inc.ChatID, inc.UserID); err != nil {
			return "", fmt.Errorf("unmute user %d in chat %d: %w", inc.UserID, inc.ChatID, err)
		}
		return "unmuted", nil
	default:
		return "", nil
	}
}

// undoUnknown lifts a sanction whose outcome is unknown. The row records only
// the LAST attempted action, and a mute whose answer was lost followed by a
// /ban whose answer was lost too may have left either or both in place, so
// both are lifted, and both must succeed: a failure releases the claim and
// the retry repeats both, which is safe because each is idempotent
// (unbanChatMember is OnlyIfBanned).
func (h *Handler) undoUnknown(ctx context.Context, inc store.IncidentRow) (string, error) {
	if err := h.port.UnbanMember(ctx, inc.ChatID, inc.UserID); err != nil {
		return "", fmt.Errorf("unban user %d in chat %d: %w", inc.UserID, inc.ChatID, err)
	}
	if err := h.port.UnrestrictMember(ctx, inc.ChatID, inc.UserID); err != nil {
		return "", fmt.Errorf("unmute user %d in chat %d: %w", inc.UserID, inc.ChatID, err)
	}
	if inc.Action == domain.ActionBan {
		return "unbanned", nil
	}
	return "unmuted", nil
}

// train feeds the incident's captured tokens to the Bayes trainer under the
// given label and reports a short phrase for the reply. Best-effort by
// design: a missing token row (incident predating capture, captionless
// media, or an already-reviewed incident) and a trainer error both degrade
// to "not trained" rather than failing the admin's action.
func (h *Handler) train(inc store.IncidentRow, label string) string {
	phrase, _, _ := trainIncident(h.db, inc, label, h.trainer)
	return phrase
}

// trainIncident feeds one incident's captured tokens to the trainer and
// forgets them. It returns a short phrase for the reply, whether the corpus
// actually learned, and why it did not when that was a failure rather than a
// choice. A nil trainer means training is disabled, and an incident with no
// tokens left has nothing to learn from — neither is an error.
//
// The error is separate from the phrase because the two callers want
// different things from a failed train. A button press is best-effort: the
// decision stands and the toast says "not trained", because a moderator
// cannot act on a SQLITE_BUSY anyway. The CLI has an exit code, and a run
// that reports success while the corpus learned nothing is a lie a script
// would believe.
func trainIncident(db *store.DB, inc store.IncidentRow, label string, trainer func(chatID int64, label string, tokens []string) error) (string, bool, error) {
	return learnIncident(db, inc, label, trainer, false)
}

// learnIncident is trainIncident with a choice to keep the tokens after a
// successful train, for a decision that does not end the review.
func learnIncident(db *store.DB, inc store.IncidentRow, label string, trainer func(chatID int64, label string, tokens []string) error, keep bool) (string, bool, error) {
	if trainer == nil {
		return "", false, nil
	}
	tokens, ok, err := db.GetIncidentTokens(inc.ID)
	if err != nil {
		return "not trained", false, fmt.Errorf("read incident tokens: %w", err)
	}
	if !ok {
		// The card's tokens are gone (pruned) but an Enforce press kept
		// what it learned: that is still the message this card is about.
		tokens, ok, err = db.GetEnforcedTokens(inc.ID)
		if err != nil {
			return "not trained", false, fmt.Errorf("read enforced tokens: %w", err)
		}
	}
	if !ok {
		return "not trained", false, nil
	}
	// The decision does not end the review (Enforce): snapshot what is
	// learned, so an overturn can withdraw it after a prune. Written BEFORE
	// training, so a crash in between cannot leave learned spam without it.
	snapshot := ""
	if keep {
		if err := db.SaveEnforcedTokens(inc.ID, tokens); err != nil {
			log.Printf("incident %d: saving enforced tokens: %v", inc.ID, err)
			snapshot = " (no undo snapshot)"
		}
	}
	if err := trainer(inc.ChatID, label, tokens); err != nil {
		// The tokens are deliberately KEPT: a failed attempt must stay
		// retryable, and dropping them would make the loss permanent.
		// Nothing was learned, so there is nothing for a snapshot to undo.
		if keep && snapshot == "" {
			_ = db.DeleteEnforcedTokens(inc.ID)
		}
		return "not trained", false, fmt.Errorf("train: %w", err)
	}
	if keep {
		return "trained " + label + snapshot, true, nil
	}
	// Errors are ignored: the periodic prune is the backstop, and failing a
	// decision over bookkeeping would be worse than a stale row.
	_ = db.DeleteIncidentTokens(inc.ID)
	return "trained " + label, true, nil
}

// RecordConfirmation applies the "confirm spam" decision to one incident:
// it writes the audit sample and feeds the incident's tokens to the trainer,
// returning the same short training phrase the button reply carries.
//
// It is exported because there are two ways in. A bot cannot press its own
// inline keyboard — a callback query only ever comes from a user account —
// so the `decide` CLI subcommand is the second door for whoever reviews
// cards without Telegram. Both doors must do the SAME thing; a hand-copied
// sequence in cmd/ would drift from this one the first time either changes.
//
// The caller owns the claim: it must have taken the decision through
// store.RecordDecision first, and must release it if this returns an error
// (nothing here touches Telegram, so a failed call has changed nothing that
// a retry would double-apply).
//
// origin distinguishes who decided ("user" for a button press) and is
// recorded on the sample rather than affecting what is learned.
func RecordConfirmation(db *store.DB, inc store.IncidentRow, origin string, trainer func(chatID int64, label string, tokens []string) error) (Confirmation, error) {
	key := strconv.FormatInt(inc.ID, 10)
	if _, err := db.InsertSample(decisionScope, string(ActConfirmSpam), origin, key); err != nil {
		return Confirmation{}, err
	}
	phrase, trained, trainErr := trainIncident(db, inc, "spam", trainer)
	if trainErr == nil {
		// The decision is final and has used the Enforce snapshot, if any.
		// A failed train keeps it, like the tokens, for the retry.
		_ = db.DeleteEnforcedTokens(inc.ID)
	}
	return Confirmation{Reply: phrase, Trained: trained, TrainErr: trainErr}, nil
}

// Confirmation is what a confirm-spam decision achieved. Reply is the phrase
// the button toast carries; TrainErr is set only when training was attempted
// and failed, which the button ignores by design and the CLI must not.
type Confirmation struct {
	Reply    string
	Trained  bool
	TrainErr error
}

// forgetEnforcedSpam removes the spam sample an Enforce press trained on
// this incident, and reports it for the reply. Enforce snapshots the tokens
// it trained for exactly this (Lift and False positive). Best-effort, like
// training.
func (h *Handler) forgetEnforcedSpam(inc store.IncidentRow) string {
	if h.untrainer == nil {
		return ""
	}
	enforced, err := h.db.HasSample(decisionScope, string(ActEnforce), strconv.FormatInt(inc.ID, 10))
	if err != nil {
		log.Printf("incident %d: reading enforce record: %v", inc.ID, err)
		return "Enforce spam not forgotten"
	}
	if !enforced {
		return ""
	}
	// The snapshot Enforce took is what it trained. Incidents enforced
	// before snapshots existed fall back to the card's tokens.
	tokens, ok, err := h.db.GetEnforcedTokens(inc.ID)
	if err == nil && !ok {
		tokens, ok, err = h.db.GetIncidentTokens(inc.ID)
	}
	if err != nil || !ok {
		if err != nil {
			log.Printf("incident %d: reading tokens to forget: %v", inc.ID, err)
		}
		return "Enforce spam not forgotten"
	}
	if err := h.untrainer(inc.ChatID, "spam", tokens); err != nil {
		log.Printf("incident %d: forgetting Enforce spam: %v", inc.ID, err)
		return "Enforce spam not forgotten"
	}
	return "Enforce spam forgotten"
}

// dropTokens deletes the incident's captured tokens once it has been
// reviewed. Errors are ignored: the periodic prune is the backstop, and
// failing an admin action over bookkeeping would be worse than a stale row.
func (h *Handler) dropTokens(incidentID int64) {
	_ = h.db.DeleteIncidentTokens(incidentID)
}

// dropEnforcedTokens deletes the Enforce snapshot once a final decision has
// used it. Errors are ignored for the same reason as dropTokens.
func (h *Handler) dropEnforcedTokens(incidentID int64) {
	_ = h.db.DeleteEnforcedTokens(incidentID)
}

// deleteEvidence removes the copies the bot posted to the admin chat and
// forgets them, returning how many messages were deleted. The bookkeeping
// rows are dropped only after Telegram accepted the delete, so a failed
// call leaves the evidence discoverable instead of silently orphaned.
func (h *Handler) deleteEvidence(ctx context.Context, incidentID int64, card store.IncidentCard) (int, error) {
	adminChatID, ids, err := h.db.ListEvidence(incidentID, card)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	if err := h.port.DeleteMessages(ctx, adminChatID, ids); err != nil {
		return 0, fmt.Errorf("delete evidence in chat %d: %w", adminChatID, err)
	}
	if err := h.db.DeleteEvidenceSet(incidentID, adminChatID, ids); err != nil {
		return 0, err
	}
	return len(ids), nil
}

// keptPrefix starts the undo phrase when a later sanction was left in place.
const keptPrefix = "NOT lifted, a later sanction stands: "

// joinReply assembles the callback toast from the decision and any optional
// side effects, keeping it short enough for Telegram's callback answer.
func joinReply(decision, lifted string, effects ...string) string {
	parts := []string{decision}
	if strings.HasPrefix(lifted, keptPrefix) {
		parts = append(parts, lifted)
	} else if lifted != "" {
		parts = append(parts, lifted+" (deleted messages cannot be restored)")
	}
	for _, effect := range effects {
		if effect != "" {
			parts = append(parts, effect)
		}
	}
	return strings.Join(parts, "; ")
}
