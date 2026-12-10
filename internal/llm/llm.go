// Package llm implements the optional borderline-only LLM adjudication stage
// (spec §5.4). It runs configured external classification APIs over a message whose
// Bayes score sits near the threshold and combines their verdicts under the
// configured voting policy. It is entirely opt-in (config-gated) because it sends
// message text to an external service (spec §9 privacy rules).
//
// Fail-open by design: any provider or transport error errs toward "not spam"
// so an API outage, quota exhaustion, or timeout can never cause a ban.
package llm

import (
	"context"
	"strings"
	"sync"
)

// Provider is one LLM backend that classifies a single message as spam or not.
type Provider interface {
	// Name identifies the provider for logs/metrics (e.g. "openai").
	Name() string
	// Classify reports whether text is spam, using prompt as the system
	// prompt when non-empty (the provider's own configured prompt, then the
	// built-in one, are the fallbacks). The prompt is a per-CALL argument
	// rather than provider state because different chats need different
	// wording and calls for several chats run concurrently — storing it on
	// the provider would be a data race with a wrong-prompt outcome.
	// A non-nil error means the call failed and the result must be treated
	// as "no opinion" by the Judge.
	Classify(ctx context.Context, text, prompt string) (bool, error)
}

// Scorer exposes a provider's numeric score and inclusive classification cutoff.
type Scorer interface {
	Provider
	Score(ctx context.Context, text, prompt string) (float64, error)
	Cutoff() float64
}

// Vote records one provider response, in configured provider order.
type Vote struct {
	Provider string
	Spam     bool
	OK       bool
	Err      error
	Score    *float64
	// Gibberish is JEV's answer to the shadow gibberish question, when it was
	// asked and answered. Observation only: no policy reads it.
	Gibberish *float64
}

// gibberishScorer is a Scorer that may also answer the shadow gibberish
// question in the same call (JEV with the question configured).
type gibberishScorer interface {
	scoreWithGibberish(ctx context.Context, text, prompt string) (float64, *float64, error)
}

// Gibberish returns the first answer to the shadow gibberish question among
// the votes, if any provider gave one.
func (o Outcome) Gibberish() (float64, bool) {
	for _, v := range o.Votes {
		if v.OK && v.Gibberish != nil {
			return *v.Gibberish, true
		}
	}
	return 0, false
}

// Policy is how the Judge combines multiple providers' verdicts.
type Policy string

const (
	// PolicyAny flags spam when at least one provider (that answered) says spam.
	PolicyAny Policy = "any"
	// PolicyAll flags spam only when every configured provider answered
	// successfully and all of them said spam. Any error breaks unanimity and
	// yields "not spam".
	PolicyAll Policy = "all"
	// PolicyConsensus acts on unanimous spam and sends split votes with at
	// least one successful spam vote to manual review.
	PolicyConsensus Policy = "consensus"
)

// Judge runs the configured providers concurrently and reduces their answers
// under Policy. With a single provider it is a plain single call.
type Judge struct {
	Providers []Provider
	Policy    Policy
}

// Outcome is the result of one adjudication: the verdict plus how the
// providers actually behaved while producing it.
//
// Failed exists because fail-open makes an outage look exactly like a "not
// spam" answer. With only a boolean returned, an expired API key, an
// exhausted quota or a timing-out endpoint reads at the call site as "the
// model said HAM" — and this stage is the only one that catches spam the
// Bayes corpus has never seen. The caller is expected to surface Failed so
// a dead paid stage is visible instead of silently degrading detection.
type Outcome struct {
	Votes  []Vote // one per provider, in Providers order
	Spam   bool   // the voting verdict (false when the policy is unmet)
	Review bool   // a successful spam vote without unanimity under PolicyConsensus
	Failed int    // providers that errored, or never answered before ctx died
	Total  int    // providers asked
	Err    error  // one representative failure, for logging
}

// Adjudicate returns the voting verdict together with how many providers
// failed to answer. It is fail-open: with no providers, or when errors
// prevent the policy from being met, Spam is false. Providers run
// concurrently; Adjudicate returns once all have answered or ctx is done.
func (j Judge) Adjudicate(ctx context.Context, text, prompt string) Outcome {
	prompts := make([]string, len(j.Providers))
	for i := range prompts {
		prompts[i] = prompt
	}
	return j.AdjudicateEach(ctx, text, prompts)
}

// AdjudicateEach uses a per-provider prompt. A mismatched slice means all empty.
func (j Judge) AdjudicateEach(ctx context.Context, text string, prompts []string) Outcome {
	return j.adjudicateEach(ctx, text, prompts, nil)
}

// adjudicateEach optionally tracks calls that outlive the result deadline.
// Shadow uses this to hold capacity without delaying the timeout report.
func (j Judge) adjudicateEach(ctx context.Context, text string, prompts []string, calls *sync.WaitGroup) Outcome {
	out := Outcome{Total: len(j.Providers), Votes: make([]Vote, len(j.Providers))}
	if len(j.Providers) == 0 {
		return out
	}
	type answer struct {
		i    int
		vote Vote
	}
	done := make(chan answer, len(j.Providers))
	requireTimelyVote := j.Policy == PolicyConsensus || j.Policy == PolicyAll
	for i, p := range j.Providers {
		out.Votes[i].Provider = p.Name()
		prompt := ""
		if len(prompts) == len(j.Providers) {
			prompt = prompts[i]
		}
		if calls != nil {
			calls.Add(1)
		}
		go func(i int, p Provider, name, prompt string) {
			if calls != nil {
				defer calls.Done()
			}
			var spam bool
			var err error
			var value float64
			var gibberish *float64
			scorer, scored := p.(Scorer)
			if gs, ok := p.(gibberishScorer); ok && scored {
				value, gibberish, err = gs.scoreWithGibberish(ctx, text, prompt)
			} else if scored {
				value, err = scorer.Score(ctx, text, prompt)
			} else {
				spam, err = p.Classify(ctx, text, prompt)
			}
			// A reply queued after the deadline must not supply unanimity.
			// Check here so a timely vote stays valid if collection is delayed.
			if requireTimelyVote && err == nil {
				err = ctx.Err()
			}
			var score *float64
			if scored && err == nil {
				score = &value
				spam = value >= scorer.Cutoff()
			}
			if err != nil {
				gibberish = nil
			}
			done <- answer{i: i, vote: Vote{Provider: name, Spam: spam, OK: err == nil, Err: err, Score: score, Gibberish: gibberish}}
		}(i, p, out.Votes[i].Provider, prompt)
	}
	received := make([]bool, len(j.Providers))
	answered := 0
	record := func(a answer) {
		answered++
		received[a.i] = true
		out.Votes[a.i] = a.vote
		if a.vote.Err != nil {
			out.Failed++
			out.Err = a.vote.Err
		}
	}
collect:
	for answered < len(j.Providers) {
		// Answers that have ALREADY arrived are taken first, before the
		// deadline is honoured. A plain two-case select would pick at
		// random when both are ready, so a provider that answered just
		// before the timeout could be thrown away — turning a caught spam
		// message into fail-open ham on nothing but scheduling luck.
		select {
		case a := <-done:
			record(a)
			continue
		default:
		}
		select {
		case a := <-done:
			record(a)
		case <-ctx.Done():
			// Deadline reached with nothing further pending. Providers
			// still outstanding count as failures — on top of, not
			// instead of, the ones that already errored.
			for i := range out.Votes {
				if !received[i] {
					out.Votes[i].Err = ctx.Err()
				}
			}
			out.Failed += len(j.Providers) - answered
			if out.Err == nil {
				out.Err = ctx.Err()
			}
			// The outstanding slots remain not-ok, so they cannot supply a
			// spam vote and they break unanimity.
			break collect
		}
	}
	out.Spam, out.Review = decide(j.Policy, out.Votes)
	return out
}

func decide(policy Policy, votes []Vote) (spam, review bool) {
	spamVotes := 0
	for _, v := range votes {
		if v.OK && v.Spam {
			spamVotes++
		}
	}
	unanimous := spamVotes > 0 && spamVotes == len(votes)
	switch policy {
	case PolicyAny:
		return spamVotes > 0, false
	case PolicyConsensus:
		return unanimous, spamVotes > 0 && !unanimous
	default: // PolicyAll or an unknown policy
		return unanimous, false
	}
}

// classifyReply maps a model's free-text reply to a spam boolean: spam iff the
// first word (case-insensitive, punctuation-trimmed) is "SPAM". Anything else —
// "HAM", an explanation, an empty reply — is treated as not spam (fail-open).
func classifyReply(reply string) bool {
	f := strings.Fields(strings.ToUpper(reply))
	if len(f) == 0 {
		return false
	}
	return strings.Trim(f[0], ".,:;!?\"'*") == "SPAM"
}

// promptOr picks the first non-blank prompt: the per-call one (a chat
// override), then the provider's configured one, then the built-in default.
func promptOr(prompts ...string) string {
	for _, p := range prompts {
		if strings.TrimSpace(p) != "" {
			return p
		}
	}
	return classifyPrompt
}

const classifyPrompt = "You are a spam classifier for a Telegram group chat. " +
	"Decide whether the following message is spam (scam, ad, flood, phishing, unsolicited loans or credit, " +
	"or vague job and earning offers even when phrased euphemistically). " +
	"Reply with exactly one word: SPAM or HAM."

type chatIDKey struct{}

// WithChatID records the chat a classification call is for. Providers with
// per-chat settings beyond the prompt (JEV criteria) read it per call, so
// concurrent calls for different chats never share mutable state.
func WithChatID(ctx context.Context, chatID int64) context.Context {
	return context.WithValue(ctx, chatIDKey{}, chatID)
}

type gibberishKey struct{}

// WithGibberishQuestion allows a provider configured with the shadow
// gibberish question to ask it on this call. The caller withholds it when
// the judged text carries lines the sender did not write (metadata, reply
// facts), which would make any message look like words.
func WithGibberishQuestion(ctx context.Context) context.Context {
	return context.WithValue(ctx, gibberishKey{}, true)
}

func gibberishAllowed(ctx context.Context) bool {
	ok, _ := ctx.Value(gibberishKey{}).(bool)
	return ok
}

// ChatIDFrom returns the chat recorded by WithChatID.
func ChatIDFrom(ctx context.Context) (int64, bool) {
	chatID, ok := ctx.Value(chatIDKey{}).(int64)
	return chatID, ok
}
