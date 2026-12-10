package main

import (
	"context"
	"log"

	"github.com/stufently/telegram-antispam/internal/admin"
	"github.com/stufently/telegram-antispam/internal/config"
	"github.com/stufently/telegram-antispam/internal/detect"
	"github.com/stufently/telegram-antispam/internal/domain"
	"github.com/stufently/telegram-antispam/internal/incident"
	"github.com/stufently/telegram-antispam/internal/ops"
	"github.com/stufently/telegram-antispam/internal/store"
	"github.com/stufently/telegram-antispam/internal/telegram"
	"github.com/stufently/telegram-antispam/internal/train"
)

func newAdminHandler(port telegram.Port, db *store.DB, cfg *config.Config, cfgStore *config.Store, machine *incident.Machine, bayesScopeFor func(int64) string) *admin.Handler {
	adminHandler := admin.NewHandler(port, db, operatorSet(cfg))
	adminHandler.SetTrustThreshold(*cfg.Detection.TrustThreshold)

	// Moderator feedback trains the same corpus the message was SCORED
	// against, so a confirm/false-positive press in the crypto chat does not
	// teach the hookah chats that "куплю usdt" is fine.
	adminHandler.SetTrainer(feedbackTrainer(db, bayesScopeFor, "user"))
	adminHandler.SetUntrainer(func(chatID int64, label string, tokens []string) error {
		_, err := train.ForgetTokens(db, bayesScopeFor(chatID), label, tokens)
		return err
	})
	// The "Spam: delete + mute" button on a card where nothing was done yet
	// (a review verdict, or a chat still observing). It reuses the incident
	// machine's own enforcement so the ordering — sanction, then delete, then
	// record — is the same one the automatic path takes.
	//
	// The action is the CONFIGURED one, not the incident's stored action: a
	// review verdict carries "quarantine", which is by definition a no-op,
	// and a moderator pressing this button is asking for the real sanction.
	adminHandler.SetEnforcer(func(ctx context.Context, inc store.IncidentRow) (bool, bool, error) {
		action := cfgStore.Current().Action
		// Enforce logs the outcome for every path it serves; this says which
		// path it was. A moderator pressing the button carries no detection
		// signals, so without it the resulting line ("no signals") would be
		// indistinguishable from a detector that fired on nothing.
		log.Printf("incident %d: enforce requested from the admin chat, action=%s", inc.ID, action)
		// Without the history cleanup: the press can come hours after the
		// message, and the button's reply cannot say how many went.
		out := machine.EnforceWithoutHistory(ctx, inc.ID, domain.Incident{
			ChatID:     inc.ChatID,
			MessageIDs: inc.MessageIDs,
			Sender: domain.Sender{
				UserID:       inc.UserID,
				SenderChatID: inc.SenderChatID,
				Kind:         senderKindFor(inc),
			},
			Verdict: domain.Verdict{Action: action, Scope: domain.ScopeGlobal},
		})
		if out.Sanctioned {
			// Record it as really enforced: this is what makes the sanction
			// undoable (Sanctioned() refuses to lift a dry-run incident) and
			// what stops the digest counting a live mute as an observation.
			if err := db.MarkIncidentEnforced(inc.ID, action); err != nil {
				log.Printf("incident %d: marking manual enforcement failed: %v", inc.ID, err)
			}
		}
		return out.Sanctioned, out.Deleted, out.Err
	})
	return adminHandler
}

// newDecide runs the cascade, consults the LLM on borderline results, and
// falls back to review. It is called by the per-chat sequencer.
func newDecide(workCtx context.Context, cfg *config.Config, cascade detect.Cascade, stage *llmStage, reg *ops.Registry) func(domain.Message, bool) (domain.Verdict, bool) {
	return func(m domain.Message, edited bool) (domain.Verdict, bool) {
		v, ok := cascade.Decide(m, edited)
		var gibberish domain.Signal
		var labelled bool
		if !ok && stage != nil && hasBorderline(v) {
			out := stage.adjudicate(workCtx, m)
			gibberish, labelled = stage.gibberishLabel(out)
			if lv, hit := out.Verdict(cfg.Action); hit {
				v, ok = lv, true
			}
		}
		// Review fallback (media, keyboard, admin name), last: only when the
		// text cascade AND the LLM have declined to act, never over a deferral (an
		// unresolved admin list means we may not judge this sender at all).
		if !ok && v.Reason != detect.ReasonAdminLookupUnavailable {
			if rv, hit := cascade.ReviewCandidate(m); hit {
				v, ok = rv, true
			}
		}
		// The gibberish shadow is appended to whatever was decided, on a
		// copy of the signal list, after the decision: a label, never a vote.
		if labelled {
			v.Signals = append(append([]domain.Signal(nil), v.Signals...), gibberish)
		}
		if ok {
			// The action label is the verdict's own: a review-only verdict
			// carries ActionQuarantine, so it counts as "quarantine" and
			// never inflates the "delete_mute" series with incidents where
			// nobody was muted.
			reg.IncCounter("tg_antispam_incidents_total", 1, "action", string(v.Action))
		}
		return v, ok
	}
}
