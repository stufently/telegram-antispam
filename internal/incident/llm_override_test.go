package incident

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/stufently/telegram-antispam/internal/admin"
	"github.com/stufently/telegram-antispam/internal/domain"
	"github.com/stufently/telegram-antispam/internal/llm"
	"github.com/stufently/telegram-antispam/internal/store"
	"github.com/stufently/telegram-antispam/internal/telegram"
)

func TestRedeliveryEscalatesNonLLMReviewCard(t *testing.T) {
	db, port, machine := newOverrideRig(t)
	review := autoIncident(true)
	review.Verdict = captionlessReview()
	port.SendAdminID = 10
	if err := machine.Handle(t.Context(), review); err != nil {
		t.Fatal(err)
	}

	redelivery := autoIncident(false)
	redelivery.Verdict.Reason = "blocklist"
	redelivery.Verdict.Signals = []domain.Signal{{Name: "blocklist", Detail: "cas"}}
	port.SendAdminID = 20
	fresh, err := machine.HandleReport(t.Context(), redelivery)
	if err != nil || !fresh || count(port.Calls(), "RestrictMember") != 1 || count(port.Calls(), "DeleteMessages") != 1 {
		t.Fatalf("blocklist redelivery failed to sanction: fresh=%v err=%v calls=%v", fresh, err, port.Calls())
	}
	id := onlyIncidentID(t, db)
	requireTailCard(t, db, id, 20)
	if audit := readAudit(t, db, id); audit.reason != "blocklist" || audit.action != "delete_mute" {
		t.Fatalf("audit lost the blocklist verdict: %+v", audit)
	}
}

func TestLLMVotesNotRecordedWhenCardFails(t *testing.T) {
	for _, step := range []string{"send", "registration"} {
		t.Run(step, func(t *testing.T) {
			db, fakePort, _ := newOverrideRig(t)
			port := &editEvidencePort{Fake: fakePort}
			machine := New(port, db, 999)
			review, edit := llmOverrideIncidents()
			port.SendAdminID = 10
			if err := machine.Handle(t.Context(), review); err != nil {
				t.Fatal(err)
			}
			id := onlyIncidentID(t, db)
			before := readAudit(t, db, id)

			port.SendAdminID = 20
			cardErr := errors.New("replacement card failed")
			switch step {
			case "send":
				port.SendAdminErr = cardErr
			case "registration":
				machine = New(port, &tailFailRecording{DB: db, fail: cardErr}, 999)
			}
			if err := machine.Handle(t.Context(), edit); !errors.Is(err, cardErr) {
				t.Fatalf("promotion error = %v, want %v", err, cardErr)
			}
			if calls := port.Calls(); count(calls, "SendAdmin") != 2 || count(calls, "RestrictMember") != 0 {
				t.Fatalf("expected a replacement card attempt without a sanction: %v", calls)
			}
			requireTailCard(t, db, id, 10)
			if after := readAudit(t, db, id); after != before {
				t.Fatalf("failed card changed audit or kept claim: before=%+v after=%+v", before, after)
			}
		})
	}
}

func TestEditAfterManualSanctionKeepsVotes(t *testing.T) {
	db, fakePort, machine := newOverrideRig(t)
	port := &tailPort{Port: fakePort}
	machine.SetButtons(admin.Buttons)
	review, edit := llmOverrideIncidents()
	fakePort.SendAdminID = 10
	if err := machine.Handle(t.Context(), review); err != nil {
		t.Fatal(err)
	}
	id := onlyIncidentID(t, db)
	reviewAudit := readAudit(t, db, id)
	h := admin.NewHandler(port, db, map[int64]bool{7: true})
	h.SetEnforcer(func(ctx context.Context, row store.IncidentRow) (bool, bool, error) {
		manual := autoIncident(false)
		manual.Verdict = domain.Verdict{Action: domain.ActionDeleteMute}
		out := machine.EnforceWithoutHistory(ctx, row.ID, manual)
		if out.Sanctioned {
			out.Err = errors.Join(out.Err, db.MarkIncidentEnforced(row.ID, manual.Verdict.Action))
		}
		return out.Sanctioned, out.Deleted, out.Err
	})
	pressTailCard(t, h, id, 10, "enf")
	row, err := db.GetIncident(id)
	if err != nil || !row.Sanctioned() || count(fakePort.Calls(), "RestrictMember") != 1 {
		t.Fatalf("Enforce did not sanction: row=%+v err=%v calls=%v", row, err, fakePort.Calls())
	}
	before := readAudit(t, db, id)
	if before.signals != reviewAudit.signals || before.action != "delete_mute" || before.decision != "" {
		t.Fatalf("unexpected audit after Enforce: %+v", before)
	}
	fakePort.SendAdminID = 20
	for _, state := range []domain.IncidentState{row.State, domain.StateSanctionUnknown} {
		t.Run(string(state), func(t *testing.T) {
			// A retryable lifecycle state lets the override claim succeed.
			// Its audit action still identifies the completed manual decision.
			if err := db.SetIncidentState(id, state); err != nil {
				t.Fatal(err)
			}
			calls := fakePort.Calls()
			if fresh, err := machine.HandleReport(t.Context(), edit); err != nil || fresh {
				t.Fatalf("edit after Enforce: fresh=%v err=%v", fresh, err)
			}
			if !slices.Equal(fakePort.Calls(), calls) {
				t.Fatalf("edit after Enforce reached Telegram: %v", fakePort.Calls()[len(calls):])
			}
			requireTailCard(t, db, id, 10)
			if after := readAudit(t, db, id); after != before {
				t.Fatalf("edit after Enforce changed audit: before=%+v after=%+v", before, after)
			}
		})
	}
}

func TestReplaceAuditVotesAppendsWhenMissing(t *testing.T) {
	db, port, machine := newOverrideRig(t)
	review, edit := llmOverrideIncidents()
	review.Verdict = captionlessReview()
	port.SendAdminID = 10
	if err := machine.Handle(t.Context(), review); err != nil {
		t.Fatal(err)
	}
	id := onlyIncidentID(t, db)

	port.SendAdminID = 20
	port.RestrictErr = telegram.ErrRefused
	if err := machine.Handle(t.Context(), edit); !errors.Is(err, telegram.ErrRefused) {
		t.Fatalf("expected a failed sanction, got %v", err)
	}
	requireTailCard(t, db, id, 20)
	audit := readAudit(t, db, id)
	var signals []domain.Signal
	if err := json.Unmarshal([]byte(audit.signals), &signals); err != nil {
		t.Fatal(err)
	}
	want := []domain.Signal{
		{Name: "captionless_media"},
		{Name: "llm_votes", Detail: `[{"provider":"openai","vote":"spam"},{"provider":"jev","vote":"spam"}]`},
	}
	if !slices.Equal(signals, want) || audit.action != "quarantine" || audit.decision != "" {
		t.Fatalf("expected new votes with original review and released claim, got %+v", audit)
	}
}

func captionlessReview() domain.Verdict {
	return domain.Verdict{
		Action: domain.ActionQuarantine, Scope: domain.ScopeGlobal, ReviewOnly: true,
		Reason: "captionless_media", Signals: []domain.Signal{{Name: "captionless_media"}},
	}
}

func llmOverrideIncidents() (review, edit domain.Incident) {
	review, edit = autoIncident(true), autoIncident(false)
	edit.Edited = true
	out := llm.Outcome{Review: true, Votes: []llm.Vote{
		{Provider: "openai", OK: true}, {Provider: "jev", OK: true, Spam: true},
	}}
	review.Verdict, _ = out.Verdict(domain.ActionDeleteMute)
	out.Review, out.Spam, out.Votes[0].Spam = false, true, true
	edit.Verdict, _ = out.Verdict(domain.ActionDeleteMute)
	return review, edit
}
