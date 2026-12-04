package llm

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"

	"github.com/stufently/telegram-antispam/internal/domain"
)

const (
	SignalLLM       = "llm"
	SignalLLMReview = "llm_review"
	SignalLLMVotes  = "llm_votes"
)

// Verdict turns an actionable voting outcome into an incident verdict.
func (o Outcome) Verdict(action domain.Action) (domain.Verdict, bool) {
	v := domain.Verdict{Scope: domain.ScopeGlobal}
	switch {
	case o.Spam:
		v.Action, v.Confidence, v.Reason = action, 1, SignalLLM
	case o.Review:
		v.Action, v.ReviewOnly, v.Reason = domain.ActionQuarantine, true, SignalLLMReview
	default:
		return domain.Verdict{}, false
	}
	v.Signals = []domain.Signal{{Name: v.Reason}, {Name: SignalLLMVotes, Detail: EncodeVotes(o.Votes)}}
	return v, true
}

// Label is the result recorded for this provider in metrics and the audit.
func (v Vote) Label() string {
	switch {
	case !v.OK:
		return "error"
	case v.Spam:
		return "spam"
	default:
		return "ham"
	}
}

// voteRecord contains only information that may be persisted or shown.
type voteRecord struct {
	Provider string   `json:"provider"`
	Vote     string   `json:"vote"`
	Score    *float64 `json:"score,omitempty"`
}

func voteRecords(votes []Vote) []voteRecord {
	records := make([]voteRecord, 0, len(votes))
	for _, v := range votes {
		record := voteRecord{Provider: v.Provider, Vote: v.Label()}
		if v.OK && v.Score != nil && !math.IsNaN(*v.Score) && !math.IsInf(*v.Score, 0) {
			record.Score = v.Score
		}
		records = append(records, record)
	}
	return records
}

// EncodeVotes records provider names, labels and scores for the audit signal.
func EncodeVotes(votes []Vote) string {
	// voteRecords filters out non-finite scores, so every field is JSON-safe.
	b, _ := json.Marshal(voteRecords(votes))
	return string(b)
}

// FormatVotes renders provider votes for the adjudication log.
func FormatVotes(votes []Vote) string {
	return formatVoteRecords(voteRecords(votes))
}

// VotesCardLine renders the audit signal as one line for the verdict card.
func VotesCardLine(detail string) (string, bool) {
	var records []voteRecord
	if err := json.Unmarshal([]byte(detail), &records); err != nil || len(records) == 0 {
		return "", false
	}
	for _, record := range records {
		if record.Provider == "" || (record.Vote != "spam" && record.Vote != "ham" && record.Vote != "error") {
			return "", false
		}
	}
	return "llm votes: " + formatVoteRecords(records), true
}

func formatVoteRecords(records []voteRecord) string {
	parts := make([]string, 0, len(records))
	for _, record := range records {
		part := record.Provider + "=" + record.Vote
		if record.Vote != "error" && record.Score != nil {
			part += fmt.Sprintf("(%.3f)", *record.Score)
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, " ")
}
