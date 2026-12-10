package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/stufently/telegram-antispam/internal/config"
	"github.com/stufently/telegram-antispam/internal/domain"
	"github.com/stufently/telegram-antispam/internal/llm"
	"github.com/stufently/telegram-antispam/internal/ops"
)

const llmShadowMaxInFlight = 8

// llmStage keeps observations separate from the voting moderation path.
// Configuration and test hooks are fixed before the stage is used concurrently.
type llmStage struct {
	cfg                        config.LLM
	judge                      llm.Judge
	shadow                     *llm.Shadow
	voteIndices, shadowIndices []int
	reg                        *ops.Registry
	timeout                    time.Duration
	logf                       func(format string, args ...any)
	afterShadow                func()
	// gibberishThreshold > 0 when a voting JEV asks the shadow gibberish
	// question; it only labels which side of it an answer falls on.
	gibberishThreshold float64
	// recordGibberish keeps each answer for gibberish-report (nil: not kept).
	recordGibberish func(chatID int64, messageID int, score float64) error
}

// newLLMStage consumes validated config and providers in configuration order.
func newLLMStage(cfg config.LLM, provs []llm.Provider, reg *ops.Registry, timeout time.Duration) *llmStage {
	s := &llmStage{cfg: cfg, judge: llm.Judge{Policy: llm.Policy(cfg.Policy)}, reg: reg, timeout: timeout}
	for i, p := range provs {
		if cfg.Providers[i].Shadow {
			if s.shadow == nil {
				s.shadow = &llm.Shadow{Timeout: timeout, Max: llmShadowMaxInFlight}
			}
			s.shadow.Providers = append(s.shadow.Providers, p)
			s.shadowIndices = append(s.shadowIndices, i)
		} else {
			s.judge.Providers = append(s.judge.Providers, p)
			s.voteIndices = append(s.voteIndices, i)
			if g := cfg.Providers[i].GibberishShadowThreshold; g != nil && s.gibberishThreshold == 0 {
				s.gibberishThreshold = *g
			}
		}
	}
	return s
}

func (s *llmStage) prompts(indices []int, chatID int64) []string {
	prompts := make([]string, len(indices))
	for i, index := range indices {
		prompts[i] = s.cfg.ProviderPromptFor(index, chatID)
	}
	return prompts
}

func (s *llmStage) adjudicate(ctx context.Context, m domain.Message) llm.Outcome {
	logf := s.logf
	if logf == nil {
		logf = log.Printf
	}
	text := llmMessageText(m)
	// Per-chat provider settings beyond the prompt (JEV criteria) read the
	// chat from the call context; shadow observations derive from ctx too.
	ctx = llm.WithChatID(ctx, m.ChatID)
	// The gibberish shadow rides on the voting call, and only on text the
	// sender wrote alone: a metadata or reply line is words to the model.
	askGibberish := s.gibberishThreshold > 0 && !llmMessageHasContext(m)
	vctx := ctx
	if askGibberish {
		vctx = llm.WithGibberishQuestion(ctx)
	}
	cctx, cancel := context.WithTimeout(vctx, s.timeout)
	out := s.judge.AdjudicateEach(cctx, text, s.prompts(s.voteIndices, m.ChatID))
	cancel()
	// Fail-open makes an expired key, exhausted quota or timeout look like a
	// clean HAM answer. Count failures separately, and label an adjudication
	// with no successful answers as "error", never "ham", so a dead paid
	// detector cannot hide behind healthy-looking HAM checks.
	// Shadow observations are intentionally excluded from these metrics.
	if out.Failed > 0 {
		logf("llm: %d/%d provider(s) failed: %v", out.Failed, out.Total, out.Err)
		s.reg.IncCounter("tg_antispam_llm_provider_failures_total", float64(out.Failed))
	}
	voter := boolLabel(out.Spam)
	switch {
	case out.Failed >= out.Total:
		voter = "error"
	case out.Review:
		voter = "review"
	}
	// ONE sample per adjudication, not per provider: under "any", [spam, ham]
	// is one spam verdict for one message. Counting each provider here would
	// stop this metric from meaning "messages the LLM judged".
	s.reg.IncCounter("tg_antispam_llm_checks_total", 1, "result", voter)
	// One line per adjudicated message: who voted what, and the verdict.
	// Never the text — chat and message id are enough to find it.
	logf("llm verdict: chat=%d msg=%d votes=[%s] result=%s", m.ChatID, m.MessageID, llm.FormatVotes(out.Votes), voter)
	for _, v := range out.Votes {
		s.providerCheck(v.Provider, "vote", v.Label())
	}
	if askGibberish {
		s.observeGibberish(m, out, voter, logf)
	}
	if s.shadow != nil {
		// Use the work context, not the voting timeout canceled above.
		accepted := s.shadow.Observe(ctx, text, s.prompts(s.shadowIndices, m.ChatID), func(votes []llm.Vote) {
			for _, v := range votes {
				result := v.Label()
				s.providerCheck(v.Provider, "shadow", result)
				s.reg.IncCounter("tg_antispam_llm_shadow_agreement_total", 1, "provider", v.Provider, "voter", voter, "shadow", result)
				score := "-"
				if v.Score != nil {
					score = fmt.Sprintf("%.3f", *v.Score)
				}
				logf("llm shadow: chat=%d msg=%d provider=%s voter=%s shadow=%s score=%s", m.ChatID, m.MessageID, v.Provider, voter, result, score)
			}
			if s.afterShadow != nil {
				s.afterShadow()
			}
		})
		if !accepted {
			for _, p := range s.shadow.Providers {
				s.providerCheck(p.Name(), "shadow", "dropped")
			}
		}
	}
	return out
}

// observeGibberish counts, logs and keeps the shadow gibberish answer. None
// of it reaches the verdict; newDecide only labels it.
func (s *llmStage) observeGibberish(m domain.Message, out llm.Outcome, voter string, logf func(string, ...any)) {
	p, ok := out.Gibberish()
	if !ok {
		// Asked, but the call failed or the answer was absent or invalid.
		s.reg.IncCounter("tg_antispam_jev_gibberish_shadow_total", 1, "result", "missing")
		return
	}
	result := "below"
	if p >= s.gibberishThreshold {
		result = "above"
	}
	s.reg.IncCounter("tg_antispam_jev_gibberish_shadow_total", 1, "result", result)
	logf("jev gibberish shadow: chat=%d msg=%d p=%.2f threshold=%.2f result=%s voter=%s (label only, no effect)",
		m.ChatID, m.MessageID, p, s.gibberishThreshold, result, voter)
	if s.recordGibberish != nil {
		if err := s.recordGibberish(m.ChatID, m.MessageID, p); err != nil {
			logf("jev gibberish shadow: chat=%d msg=%d not kept: %v", m.ChatID, m.MessageID, err)
		}
	}
}

// gibberishLabel is the signal for the outcome's gibberish answer, if any.
func (s *llmStage) gibberishLabel(out llm.Outcome) (domain.Signal, bool) {
	if s.gibberishThreshold <= 0 {
		return domain.Signal{}, false
	}
	p, ok := out.Gibberish()
	if !ok {
		return domain.Signal{}, false
	}
	return llm.GibberishSignal(p, s.gibberishThreshold), true
}

func (s *llmStage) providerCheck(provider, role, result string) {
	s.reg.IncCounter("tg_antispam_llm_provider_checks_total", 1, "provider", provider, "role", role, "result", result)
}
