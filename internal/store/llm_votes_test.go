package store

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/stufently/telegram-antispam/internal/domain"
)

func TestLLMVotesSurviveManualOverride(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	votes := domain.Signal{Name: "llm_votes", Detail: `[{"provider":"jev","vote":"spam","score":0.73}]`}
	id, _, err := db.InsertPending(-100, 20, 7, 0, true, domain.Verdict{
		Action: domain.ActionQuarantine, Reason: "llm_review", ReviewOnly: true,
		Signals: []domain.Signal{{Name: "llm_review"}, votes},
	})
	if err != nil {
		t.Fatal(err)
	}
	if claimed, _, _, err := db.ClaimManualOverride(id); err != nil || !claimed {
		t.Fatalf("ClaimManualOverride = %v, %v", claimed, err)
	}
	manualSignal := domain.Signal{Name: "manual_spam"}
	manual := domain.Verdict{Action: domain.ActionDeleteMute, Reason: "manual_spam", Signals: []domain.Signal{manualSignal}}
	if err := db.FinishManualOverride(id, manual, true); err != nil {
		t.Fatal(err)
	}
	var raw, reason string
	if err := db.Read().QueryRow("SELECT signals, reason FROM audit WHERE incident_id=?", id).Scan(&raw, &reason); err != nil {
		t.Fatal(err)
	}
	var signals []domain.Signal
	if err := json.Unmarshal([]byte(raw), &signals); err != nil {
		t.Fatal(err)
	}
	if reason != "manual_spam" || !slices.Equal(signals, []domain.Signal{manualSignal, votes}) {
		t.Fatalf("overridden audit reason = %q, signals = %s", reason, raw)
	}
}

// A replacement card (no sanction) carries fresh observations of the edited
// text: the gibberish answer is replaced like the votes.
func TestReplacementCardReplacesGibberishSignal(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	old := domain.Signal{Name: "jev_gibberish", Detail: "p=0.10 threshold=0.50"}
	id, _, err := db.InsertPending(-100, 21, 7, 0, true, domain.Verdict{
		Action: domain.ActionQuarantine, Reason: "llm_review", ReviewOnly: true,
		Signals: []domain.Signal{{Name: "llm_review"}, old},
	})
	if err != nil {
		t.Fatal(err)
	}
	fresh := domain.Signal{Name: "jev_gibberish", Detail: "p=0.90 threshold=0.50"}
	if err := db.FinishManualOverride(id, domain.Verdict{Signals: []domain.Signal{{Name: "llm_review"}, fresh}}, false); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := db.Read().QueryRow("SELECT signals FROM audit WHERE incident_id=?", id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var signals []domain.Signal
	if err := json.Unmarshal([]byte(raw), &signals); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(signals, []domain.Signal{{Name: "llm_review"}, fresh}) {
		t.Fatalf("audit signals = %s", raw)
	}
}
