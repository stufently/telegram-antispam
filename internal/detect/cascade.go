// Package detect: this file assembles the individual pure detectors (trust
// gate, hard rules, behavioral checks) into a single decision pipeline. It
// wires the M3 detectors together but performs no wiring-level side effects
// itself (e.g. bumping trust); that happens in the caller (see M3 task 9).
package detect

import (
	"fmt"
	"strings"

	"github.com/stufently/telegram-antispam/internal/domain"
)

// Cascade holds the injected dependencies and config needed to run the full
// M3 detection pipeline over one message. It carries no mutable state of its
// own, so Decide is pure with respect to Cascade itself.
type Cascade struct {
	Trust          TrustSource
	Hist           History
	Rules          Rules
	Behavior       BehaviorCfg
	TrustThreshold int
	DefaultAction  domain.Action
	DefaultScope   domain.Scope
	Bayes          BayesSource
	// BayesScope is the corpus a message is scored against. It is a
	// FUNCTION of the chat, not a constant, so a deployment can score every
	// chat against one shared corpus or give each chat its own on top of
	// it. nil means "global" — the pure cascade must stay usable without
	// wiring-layer knowledge.
	BayesScope      func(chatID int64) string
	BayesThreshold  float64
	BayesVocabGuess int
	BayesEnabled    bool
	// BayesBorderlineBand, when > 0, defines a band just below BayesThreshold
	// [threshold-band, threshold) in which a non-spam Bayes result is emitted
	// as a non-actionable "bayes_borderline" signal instead of silently
	// passing, so the wiring layer can consult the optional LLM stage (§5.4).
	BayesBorderlineBand float64
	// BayesAlwaysBorderline sends EVERY scoreable non-spam result from an
	// untrusted sender to the borderline path, whatever the band says. It
	// exists because the band is a statement about a corpus ("scores near
	// the threshold are uncertain"), and a small corpus makes that
	// statement false: real spam lands far below the threshold and never
	// reaches the LLM at all. One chat's answer to that is "widen the
	// band", but a band wide enough to mean "everything" no longer reads
	// as a band — it reads as a magic number. This flag says the intent
	// outright. The trust gate still bounds the cost: only a newcomer's
	// first TrustThreshold messages can reach the paid stage.
	BayesAlwaysBorderline bool
	Admins                AdminSource
	FakeAdmin             FakeAdminCfg
	Blocklist             BlocklistSource
	BlocklistEnabled      bool
	// CaptionMinLen enables the captionless-media stage when > 0: an
	// untrusted sender's message that carries an attachment and fewer than
	// this many characters of text is surfaced for human review.
	//
	// It is the only stage that exists because of what a message does NOT
	// contain. A photo with no caption reaches no text detector at all —
	// rules, Bayes and the LLM all read text — so the shape is invisible
	// today no matter how obviously promotional the picture is. The stage
	// runs LAST and returns a ReviewOnly verdict: it never preempts a real
	// detector, and it never sanctions on its own.
	CaptionMinLen int
	// ReviewKeyboard surfaces an untrusted sender's message that carries an
	// inline keyboard, which only a bot can attach. Excludes via_bot: an
	// inline-bot result is ordinary chat use.
	ReviewKeyboard bool
}

// BlocklistSource reports whether a user ID is present in a global blocklist
// (e.g. shared cross-chat banlist). *blocklist.Blocklist satisfies this.
type BlocklistSource interface {
	Listed(userID int64) bool
}

// ReasonAdminLookupUnavailable is the Verdict.Reason (and signal name) the
// cascade emits when the admin list cannot be resolved and moderation is
// therefore deferred (§4 fail-safe). The wiring layer keys behavior off this
// value — it must not bump trust or log the message as merely "observed" —
// so it is exported rather than duplicated as a literal across packages.
const ReasonAdminLookupUnavailable = "admin_lookup_unavailable"

// Decide runs the cascade over one message: normalize, resolve trust, then
// try hard rules, fake-admin impersonation, behavioral checks, and Bayes in
// order (first hit wins). It returns the resulting Verdict and whether it
// is actionable.
// Display-name-only fake-admin matches normally fall through to the later
// detectors and the caller's LLM step; ReviewCandidate handles them last.
//
// Decide is pure: it does not bump trust and performs no action of its own.
// The injected History may record state as part of CheckBehavior (e.g.
// duplicate/short-message counters) — that is an intentional part of those
// detectors' design (every message must be observed, not just actionable
// ones), not a side effect introduced by Decide.
func (c Cascade) Decide(m domain.Message, edited bool) (domain.Verdict, bool) {
	n := Normalize(m)

	// Spec §4: current chat admins (and the bot, when it is an admin) are
	// always immune — their messages are never moderated, independent of
	// trust. This gate MUST run before every detector. In particular the
	// fake-admin stage is designed for a non-admin sender (CheckFakeAdmin
	// deliberately does not exclude a sender's own name), so without this
	// gate a real admin would match their own admin-list entry at distance 0
	// and be flagged fake_admin on every message. The admin list is the same
	// short-TTL cache the fake-admin stage uses; it is fetched once here and
	// reused below. Failure to resolve this list is fail-safe: without a list
	// we can trust, we cannot prove the sender is not an admin, so the message
	// is deferred instead of being allowed to reach any punitive detector. A
	// stale list returned with that error still settles the positive case;
	// see the error branch below.
	var admins []AdminIdentity
	if c.Admins != nil {
		var err error
		admins, err = c.Admins.AdminIdentities(m.ChatID)
		if err != nil {
			// The source may hand back a stale list alongside the error.
			// That list is asymmetric evidence: a match proves the sender was
			// an admin as of the last good lookup (and a demotion would have
			// invalidated the cache), so honour it. Absence proves nothing —
			// an admin promoted during the outage would be missing — so
			// everyone else is deferred rather than exposed to a punitive
			// detector on unverified data.
			if isCurrentAdmin(admins, m.Sender.UserID) {
				return domain.Verdict{Action: domain.ActionNone}, false
			}
			// Deferring must not blind the behavioral windows. The wiring
			// layer has already committed this update as seen before Decide
			// runs, so a message dropped here is never reprocessed: without
			// this, a flood arriving during a Telegram hiccup would leave no
			// trace in the duplicate/short-message counters and stay
			// invisible even after the admin lookup recovers. Observation
			// only — evaluating a threshold is precisely what the deferral
			// forbids, and CheckBehavior's first-hit-wins ordering would in
			// any case skip windows on the way out.
			ObserveBehavior(c.Hist, m.ChatID, behaviorSender(m.Sender), n, c.Behavior)
			return domain.Verdict{
				Action:  domain.ActionNone,
				Signals: []domain.Signal{{Name: ReasonAdminLookupUnavailable, Detail: err.Error()}},
				Reason:  ReasonAdminLookupUnavailable,
			}, false
		}
	}
	if isCurrentAdmin(admins, m.Sender.UserID) {
		return domain.Verdict{Action: domain.ActionNone}, false
	}

	trusted := IsTrusted(c.Trust, m.ChatID, m.Sender.UserID, c.TrustThreshold)

	// Blocklist stage: a hit on the global banlist is an authoritative,
	// cheap (local lookup) hard signal, checked ahead of the more expensive
	// rules/behavior/Bayes stages. Per spec §5.2 the blocklist applies to
	// EVERYONE regardless of trust — trust only skips the expensive semantic
	// stages, it never grants immunity; this is the explicit defense against
	// warmed-up and later-hijacked accounts (a locally-trusted account that
	// is subsequently sold and globally CAS/LOLS-banned must still be caught).
	// Admins are already immune via the §4 gate above, which runs first.
	if c.BlocklistEnabled && c.Blocklist != nil && c.Blocklist.Listed(m.Sender.UserID) {
		return c.actionable(domain.Signal{Name: "blocklist"}), true
	}

	if sig, hit := c.Rules.Check(n, trusted); hit {
		return c.actionable(sig), true
	}

	if c.FakeAdmin.Enabled && !trusted {
		if sig, strength := ClassifyFakeAdmin(m, admins, c.FakeAdmin); strength == FakeAdminStrong {
			return c.actionable(sig), true
		}
	}

	if sig, hit := CheckBehavior(c.Hist, m.ChatID, behaviorSender(m.Sender), n, edited, trusted, c.Behavior); hit {
		return c.actionable(sig), true
	}

	if c.BayesEnabled && !trusted {
		tokens := Tokenize(n)
		ratio, scoreable, err := bayesScore(c.Bayes, c.bayesScopeFor(m.ChatID), tokens, c.BayesVocabGuess)
		if err != nil {
			// A read error is NOT an untrained corpus, and the difference is
			// expensive: falling through to the unscoreable branch below would
			// send every message of every newcomer to a paid API for as long
			// as the database stays broken. Skip the stage instead — the
			// earlier hard rules and the blocklist have already run.
			return domain.Verdict{Action: domain.ActionNone}, false
		}
		switch {
		case scoreable:
			// The ratio travels in Detail on every branch below. It is the
			// only number that explains a verdict after the fact, and the
			// message text can never be logged (it is user content), so
			// without it a missed spam is undiagnosable: the operator sees
			// "observed" and has nothing to reason about.
			detail := fmt.Sprintf("ratio=%.2f threshold=%.2f", ratio, c.BayesThreshold)
			if ratio >= c.BayesThreshold {
				return c.actionable(domain.Signal{Name: "bayes", Detail: detail}), true
			}
			// Below threshold but close to it: hand the wiring layer a
			// non-actionable borderline signal so it can optionally ask the
			// LLM stage (§5.4). Non-actionable means behavior is unchanged
			// (trust still bumps, no action taken) unless the LLM is wired.
			if c.BayesAlwaysBorderline || (c.BayesBorderlineBand > 0 && c.BayesThreshold-ratio <= c.BayesBorderlineBand) {
				return domain.Verdict{Action: domain.ActionNone, Signals: []domain.Signal{{Name: "bayes_borderline", Detail: detail}}}, false
			}
			// Scored, not spam, not even borderline: still report the number
			// so the pass is explainable.
			return domain.Verdict{Action: domain.ActionNone, Signals: []domain.Signal{{Name: "bayes_pass", Detail: detail}}}, false
		case c.BayesBorderlineBand > 0 && strings.TrimSpace(n.Text) != "":
			// No basis to score at all — an untrained corpus. Without this
			// branch a freshly deployed bot with the LLM enabled would never
			// consult it: every message would be unscoreable, so the
			// borderline signal above could not fire, and the paid stage the
			// operator explicitly turned on would sit idle until someone
			// imported a corpus. Treating "unknown" as borderline is also
			// the honest reading of it. The cost is bounded by the enclosing
			// !trusted gate: only newcomers reach here, and each one stops
			// once they clear the trust threshold.
			return domain.Verdict{Action: domain.ActionNone, Signals: []domain.Signal{{Name: "bayes_borderline"}}}, false
		}
	}

	return domain.Verdict{Action: domain.ActionNone}, false
}

// ReviewCandidate reports an untrusted sender's captionless attachment, bot
// keyboard, or display-name-only admin match as a review-only verdict.
//
// It is deliberately NOT a stage inside Decide. Decide is first-hit-wins and
// its Bayes branches return early, so a stage placed anywhere in that chain
// either preempts a stronger detector or is preempted by a "pass" — and in
// both cases the caller's LLM step, which only runs on a non-actionable
// result, would be skipped. The caller runs this LAST, after the text
// cascade AND after the LLM have declined to act, so weak signals cannot
// preempt those decisions.
//
// The kinds travel in Detail because "photo" and "sticker" call for
// different judgements from the moderator who sees the evidence; they are
// attachment type names, never user content.
func (c Cascade) ReviewCandidate(m domain.Message) (domain.Verdict, bool) {
	if c.CaptionMinLen <= 0 && !c.ReviewKeyboard && !c.FakeAdmin.Enabled {
		return domain.Verdict{}, false
	}
	n := Normalize(m)
	var signals []domain.Signal
	if sig, hit := c.reviewSignal(n); hit {
		signals = append(signals, sig)
	}
	if IsTrusted(c.Trust, m.ChatID, m.Sender.UserID, c.TrustThreshold) {
		return domain.Verdict{}, false
	}
	// Admin immunity again, because this runs OUTSIDE Decide and therefore
	// outside the §4 gate. Without it a moderator posting a screenshot gets
	// their own review card, complete with a button to mute themselves. An
	// unresolvable admin list means we cannot prove the sender is not an
	// admin, so it declines — the same fail-safe direction Decide takes.
	if c.Admins != nil {
		admins, err := c.Admins.AdminIdentities(m.ChatID)
		if err != nil || isCurrentAdmin(admins, m.Sender.UserID) {
			return domain.Verdict{}, false
		}
		if sig, strength := ClassifyFakeAdmin(m, admins, c.FakeAdmin); strength == FakeAdminNameOnly {
			signals = append(signals, sig)
		}
	}
	if len(signals) == 0 {
		return domain.Verdict{}, false
	}
	v := c.review(signals[0])
	v.Signals = signals
	return v, true
}

// reviewSignal picks which review-worthy shape this message has, if any.
func (c Cascade) reviewSignal(n NormalizedMessage) (domain.Signal, bool) {
	// OwnLen, as in Tokenize: a poll's or checklist's text is outside Text
	// but every text detector reads it, so it is not captionless.
	ownLen := max(n.RawLen, n.OwnLen)
	if len(n.MediaKinds) > 0 && ownLen < c.CaptionMinLen {
		return domain.Signal{
			Name:   "captionless_media",
			Detail: fmt.Sprintf("kinds=%s len=%d", strings.Join(n.MediaKinds, ","), ownLen),
		}, true
	}
	if c.ReviewKeyboard && n.HasKeyboard && !n.ViaBot {
		return domain.Signal{Name: "bot_keyboard"}, true
	}
	return domain.Signal{}, false
}

// behaviorSender is the id the flood windows count by. Telegram puts one shared
// service user behind every channel that posts in a group, so counting channels
// by UserID would add up messages of unrelated channels and ban the last one.
// Channel ids are negative and never collide with user ids.
func behaviorSender(s domain.Sender) int64 {
	if s.Kind == domain.SenderExternalChannel && s.SenderChatID != 0 {
		return s.SenderChatID
	}
	return s.UserID
}

// bayesScopeFor resolves the corpus scope for one chat, defaulting to the
// shared one when no resolver is wired.
func (c Cascade) bayesScopeFor(chatID int64) string {
	if c.BayesScope == nil {
		return string(domain.ScopeGlobal)
	}
	return c.BayesScope(chatID)
}

// isCurrentAdmin reports whether userID is a current admin of the chat (spec
// §4 immunity). A zero userID (unknown sender) is never an admin, and admin
// identities with an unresolved UserID (0) never match. Admin-source errors
// are handled before this helper and defer moderation entirely.
func isCurrentAdmin(admins []AdminIdentity, userID int64) bool {
	if userID == 0 {
		return false
	}
	for _, a := range admins {
		if a.UserID == userID {
			return true
		}
	}
	return false
}

// review builds a verdict that raises an incident but forbids the sanction:
// the evidence reaches the admin chat, the buttons work, nobody is muted.
func (c Cascade) review(sig domain.Signal) domain.Verdict {
	return domain.Verdict{
		// Quarantine, not the configured action: the audit row and the daily
		// digest read the ACTION back, and recording "delete_mute" for an
		// incident where nothing was deleted and nobody was muted would make
		// the two disagree about what the bot did. Quarantine is a no-op in
		// incident.Machine.applyAction, so it also fails safe if the dry-run
		// override below it were ever bypassed.
		Action:  domain.ActionQuarantine,
		Scope:   c.DefaultScope,
		Signals: []domain.Signal{sig},
		Reason:  sig.Name,
		// Confidence stays 0: the whole point of a review verdict is that
		// the cascade is NOT certain, and the actionable default of 1.0
		// would put a confident-looking number next to a suggestion.
		ReviewOnly: true,
	}
}

// actionable builds the Verdict for a matched signal using the cascade's
// configured default action and scope.
func (c Cascade) actionable(sig domain.Signal) domain.Verdict {
	return domain.Verdict{
		Action:     c.DefaultAction,
		Scope:      c.DefaultScope,
		Confidence: 1.0,
		Signals:    []domain.Signal{sig},
		Reason:     sig.Name,
	}
}
