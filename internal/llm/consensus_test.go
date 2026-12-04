package llm

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stufently/telegram-antispam/internal/domain"
)

type slowConsensusVoter struct{ release <-chan struct{} }

func (s slowConsensusVoter) Name() string { return "slow" }

func (s slowConsensusVoter) Classify(context.Context, string, string) (bool, error) {
	<-s.release
	return true, nil
}

func TestConsensusPolicyTable(t *testing.T) {
	spam := stub{name: "spam", spam: true}
	ham := stub{name: "ham"}
	failed := stub{name: "failed", spam: true, err: errors.New("HTTP 429")}
	for _, tc := range []struct {
		name         string
		policy       Policy
		providers    []Provider
		spam, review bool
	}{
		{"spam+spam", PolicyConsensus, []Provider{spam, spam}, true, false},
		{"spam+ham", PolicyConsensus, []Provider{spam, ham}, false, true},
		{"spam+error", PolicyConsensus, []Provider{spam, failed}, false, true},
		{"ham+ham", PolicyConsensus, []Provider{ham, ham}, false, false},
		{"ham+error", PolicyConsensus, []Provider{ham, failed}, false, false},
		{"error+error", PolicyConsensus, []Provider{failed, failed}, false, false},
		{"single spam", PolicyConsensus, []Provider{spam}, true, false},
		{"single ham", PolicyConsensus, []Provider{ham}, false, false},
		{"any spam+ham", PolicyAny, []Provider{spam, ham}, true, false},
		{"all spam+ham", PolicyAll, []Provider{spam, ham}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := Judge{Providers: tc.providers, Policy: tc.policy}.Adjudicate(t.Context(), "message", "")
			if out.Spam != tc.spam || out.Review != tc.review {
				t.Fatalf("Spam=%v Review=%v, want %v/%v", out.Spam, out.Review, tc.spam, tc.review)
			}
		})
	}
	t.Run("spam+timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			defer close(release)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			j := Judge{Providers: []Provider{spam, slowConsensusVoter{release}}, Policy: PolicyConsensus}
			out := j.Adjudicate(ctx, "message", "")
			if out.Spam || !out.Review || out.Failed != 1 || out.Votes[1].OK || !errors.Is(out.Votes[1].Err, context.DeadlineExceeded) {
				t.Fatalf("expected review with one timed-out vote, got %+v", out)
			}
		})
	})
}

func TestEncodeVotesNoErrorText(t *testing.T) {
	score := .73
	votes := []Vote{
		{Provider: "openai", Err: errors.New("secret-marker"), Score: &score},
		{Provider: "jev", OK: true, Spam: true, Score: &score},
	}
	detail := EncodeVotes(votes)
	if strings.Contains(detail, "secret-marker") {
		t.Fatalf("provider error leaked into audit: %s", detail)
	}
	if want := `[{"provider":"openai","vote":"error"},{"provider":"jev","vote":"spam","score":0.73}]`; detail != want {
		t.Fatalf("detail = %s, want %s", detail, want)
	}
	if got, ok := VotesCardLine(detail); !ok || got != "llm votes: openai=error jev=spam(0.730)" {
		t.Fatalf("card line = %q, ok=%v", got, ok)
	}
	if got := EncodeVotes([]Vote{{Provider: "openai", OK: true}}); got != `[{"provider":"openai","vote":"ham"}]` {
		t.Fatalf("ham vote = %s", got)
	}
	for _, detail := range []string{"[", "[]"} {
		if got, ok := VotesCardLine(detail); ok || got != "" {
			t.Errorf("VotesCardLine(%q) = %q, %v", detail, got, ok)
		}
	}
}

func TestOutcomeVerdict(t *testing.T) {
	const votes = `[{"provider":"jev","vote":"spam"}]`
	spam := []Vote{{Provider: "jev", OK: true, Spam: true}}
	for _, tc := range []struct {
		name string
		out  Outcome
		want domain.Verdict
		hit  bool
	}{
		{"spam", Outcome{Spam: true, Votes: spam}, domain.Verdict{
			Action: domain.ActionDeleteMute, Scope: domain.ScopeGlobal, Confidence: 1, Reason: "llm",
			Signals: []domain.Signal{{Name: "llm"}, {Name: "llm_votes", Detail: votes}},
		}, true},
		{"review", Outcome{Review: true, Votes: spam}, domain.Verdict{
			Action: domain.ActionQuarantine, Scope: domain.ScopeGlobal, ReviewOnly: true, Reason: "llm_review",
			Signals: []domain.Signal{{Name: "llm_review"}, {Name: "llm_votes", Detail: votes}},
		}, true},
		{"ham", Outcome{}, domain.Verdict{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, hit := tc.out.Verdict(domain.ActionDeleteMute)
			if hit != tc.hit || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Verdict = %+v, %v, want %+v, %v", got, hit, tc.want, tc.hit)
			}
		})
	}
}
