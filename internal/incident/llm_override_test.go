package incident

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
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
	for _, step := range []string{"send", "registration", "copy and send"} {
		t.Run(step, func(t *testing.T) {
			db, fakePort, _ := newOverrideRig(t)
			port := &editEvidencePort{Fake: fakePort}
			machine := New(port, db, 999)
			review, edit := llmOverrideIncidents()
			edit.Tokens = []string{"edited", "caption"}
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
			case "copy and send":
				// The evidence-failed branch sends its own card; when that
				// fails too, the old card stays current with its votes.
				port.CopyErr = errors.New("no access")
				port.SendAdminErr = cardErr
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
			// The old card is still current, so its buttons must train on
			// the text it showed, not on the edit.
			if tokens, ok, err := db.GetIncidentTokens(id); err != nil || !ok || !slices.Equal(tokens, review.Tokens) {
				t.Fatalf("old card tokens = %v ok=%v err=%v, want %v", tokens, ok, err, review.Tokens)
			}
		})
	}
}

func TestReplacementCardTakesEditTokens(t *testing.T) {
	for _, name := range []string{"text", "no text", "copy failed", "save failed"} {
		t.Run(name, func(t *testing.T) {
			db, port, machine := newOverrideRig(t)
			review, edit := llmOverrideIncidents()
			edit.Tokens = []string{"edited", "caption"}
			want := edit.Tokens
			switch name {
			case "no text":
				edit.Tokens, want = nil, nil
			case "save failed":
				// The new card must not inherit the previous version's text.
				machine = New(port, tokenSaveFailure{DB: db, after: 1}, 999)
				want = nil
			}
			port.SendAdminID = 10
			if err := machine.Handle(t.Context(), review); err != nil {
				t.Fatal(err)
			}
			id := onlyIncidentID(t, db)
			port.SendAdminID = 20
			if name == "copy failed" {
				// The evidence-failed card is registered and becomes current.
				port.CopyErr = errors.New("no access")
			}
			err := machine.Handle(t.Context(), edit)
			if name == "copy failed" {
				if err == nil || count(port.Calls(), "RestrictMember") != 0 {
					t.Fatalf("a failed copy must fail closed: err=%v calls=%v", err, port.Calls())
				}
			} else if err != nil {
				t.Fatal(err)
			}
			requireTailCard(t, db, id, 20)
			tokens, ok, err := db.GetIncidentTokens(id)
			if err != nil || ok != (want != nil) || !slices.Equal(tokens, want) {
				t.Fatalf("new card tokens = %v ok=%v err=%v, want %v", tokens, ok, err, want)
			}
		})
	}
}

// tokenSaveFailure lets the first `after` token saves through, then fails.
type tokenSaveFailure struct {
	*store.DB
	after int
}

func (r tokenSaveFailure) SaveIncidentTokens(id int64, tokens []string) error {
	var n int
	if err := r.DB.Read().QueryRow("SELECT COUNT(*) FROM incident_cards WHERE incident_id=?", id).Scan(&n); err != nil {
		return err
	}
	if n >= r.after {
		return errors.New("tokens write failed")
	}
	return r.DB.SaveIncidentTokens(id, tokens)
}

// A split LLM vote on an edited message must reach the moderator: the open
// review card's copies show the message before the edit.
func TestEditedLLMReviewReplacesReviewCard(t *testing.T) {
	db, fakePort, _ := newOverrideRig(t)
	port := &editEvidencePort{Fake: fakePort}
	machine := New(port, db, 999)
	machine.SetButtons(admin.Buttons)
	review := autoIncident(true)
	review.Verdict = captionlessReview()
	port.SendAdminID = 10
	if err := machine.Handle(t.Context(), review); err != nil {
		t.Fatal(err)
	}
	id := onlyIncidentID(t, db)
	oldEvidence := slices.Clone(port.LastAdmin.CopyMessageIDs)

	edit, _ := llmOverrideIncidents()
	edit.Edited = true
	edit.Tokens = []string{"edited", "caption"}
	if edit.Verdict.Reason != llm.SignalLLMReview || !edit.Verdict.ReviewOnly || !edit.DryRun {
		t.Fatalf("precondition: want a dry-run llm_review verdict, got %+v", edit)
	}

	// Without an edit the content is unchanged: a redelivery stays silent.
	redelivery := edit
	redelivery.Edited = false
	calls := port.Calls()
	if fresh, err := machine.HandleReport(t.Context(), redelivery); err != nil || fresh || !slices.Equal(port.Calls(), calls) {
		t.Fatalf("unedited redelivery acted: fresh=%v err=%v calls=%v", fresh, err, port.Calls()[len(calls):])
	}

	port.SendAdminID = 20
	fresh, err := machine.HandleReport(t.Context(), edit)
	if err != nil || !fresh {
		t.Fatalf("edited llm_review was dropped: fresh=%v err=%v", fresh, err)
	}
	if got := port.Calls()[len(calls):]; !slices.Equal(got, []string{"CopyMessages", "ChatTitle", "SendAdmin"}) {
		t.Fatalf("want fresh evidence and a card, nothing destructive: %v", got)
	}
	if slices.Equal(port.LastAdmin.CopyMessageIDs, oldEvidence) || !strings.Contains(port.LastAdmin.Text, "review only") {
		t.Fatalf("new card must show new evidence as a review: %+v", port.LastAdmin)
	}
	if len(port.LastAdmin.Buttons) != 3 {
		t.Fatalf("review card lost its Enforce button: %+v", port.LastAdmin.Buttons)
	}
	requireTailCard(t, db, id, 20)
	row, err := db.GetIncident(id)
	if err != nil || !row.DryRun || row.Sanctioned() {
		t.Fatalf("refresh must not enforce: %+v %v", row, err)
	}
	audit := readAudit(t, db, id)
	if audit.decision != "" || audit.action != "quarantine" || !strings.Contains(audit.signals, `"Name":"llm_votes"`) {
		t.Fatalf("want released claim and the edit's votes: %+v", audit)
	}
	if tokens, ok, err := db.GetIncidentTokens(id); err != nil || !ok || !slices.Equal(tokens, edit.Tokens) {
		t.Fatalf("new card tokens = %v ok=%v err=%v", tokens, ok, err)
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

// While a review card is replaced the incident holds the refresh claim: the
// captcha must not mistake it for a sanction in flight, and a press on the
// new, not yet registered card must not strip its buttons.
func TestReviewRefreshHoldsNonSanctionClaim(t *testing.T) {
	db, fakePort, _ := newOverrideRig(t)
	port := &tailPort{Port: fakePort}
	machine := New(port, db, 999)
	machine.SetButtons(admin.Buttons)
	review := autoIncident(true)
	review.Verdict = captionlessReview()
	fakePort.SendAdminID = 10
	if err := machine.Handle(t.Context(), review); err != nil {
		t.Fatal(err)
	}
	id := onlyIncidentID(t, db)
	edit, _ := llmOverrideIncidents()
	edit.Edited = true
	h := admin.NewHandler(port, db, map[int64]bool{7: true})
	var decision string
	var sanction bool
	port.duringSend = func() {
		if err := db.Read().QueryRow("SELECT decision FROM incidents WHERE id=?", id).Scan(&decision); err != nil {
			t.Error(err)
		}
		var err error
		if sanction, err = db.SanctionSince(ovChat, ovUser, 0); err != nil {
			t.Error(err)
		}
		pressTailCard(t, h, id, 20, "fp")
	}
	fakePort.SendAdminID = 20
	if err := machine.Handle(t.Context(), edit); err != nil {
		t.Fatal(err)
	}
	if decision != store.ReviewRefreshClaim || sanction {
		t.Fatalf("during refresh: decision=%q sanction=%v, want %q and no sanction", decision, sanction, store.ReviewRefreshClaim)
	}
	if !strings.HasPrefix(port.reply, "already decided") || len(port.markups) != 0 {
		t.Fatalf("press during refresh: reply=%q markups=%+v", port.reply, port.markups)
	}
	requireTailCard(t, db, id, 20)
	if audit := readAudit(t, db, id); audit.decision != "" {
		t.Fatalf("refresh claim not released: %+v", audit)
	}
}

// An edited caption on a later album part replaces the album's review card
// with a copy of the whole album, instead of raising a second incident.
func TestEditedAlbumPartReplacesAlbumCard(t *testing.T) {
	db, fakePort, _ := newOverrideRig(t)
	port := &editEvidencePort{Fake: fakePort}
	machine := New(port, db, 999)
	review := autoIncident(true)
	review.MessageIDs = []int{ovMsg, ovMsg + 1}
	review.Verdict = captionlessReview()
	port.SendAdminID = 10
	if err := machine.Handle(t.Context(), review); err != nil {
		t.Fatal(err)
	}
	id := onlyIncidentID(t, db)
	edit, _ := llmOverrideIncidents()
	edit.Edited = true
	edit.MessageIDs = []int{ovMsg + 1}
	port.SendAdminID = 20
	fresh, err := machine.HandleReport(t.Context(), edit)
	if err != nil || !fresh {
		t.Fatalf("album part edit: fresh=%v err=%v", fresh, err)
	}
	if got := onlyIncidentID(t, db); got != id {
		t.Fatalf("album part raised incident %d, want %d", got, id)
	}
	requireTailCard(t, db, id, 20)
	if !slices.Equal(port.copiedIn, []int{ovMsg, ovMsg + 1}) {
		t.Fatalf("new card must copy the whole album, copied %v", port.copiedIn)
	}
}
