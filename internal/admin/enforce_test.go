package admin

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stufently/telegram-antispam/internal/domain"
	"github.com/stufently/telegram-antispam/internal/incident"
	"github.com/stufently/telegram-antispam/internal/store"
	"github.com/stufently/telegram-antispam/internal/telegram"
	"github.com/stufently/telegram-antispam/internal/telegram/fake"
	"github.com/stufently/telegram-antispam/internal/train"
)

// reportedIncident inserts an incident that was raised but never acted on —
// a review verdict, or any incident from a chat still in dry-run. This is the
// only state the enforce button is for.
func reportedIncident(t *testing.T, db *store.DB, tokens []string) int64 {
	t.Helper()
	id, _, err := db.InsertPending(-100123, 55, 7, 0, true, domain.Verdict{Action: domain.ActionQuarantine})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetIncidentState(id, domain.StateEvidenced); err != nil {
		t.Fatal(err)
	}
	if len(tokens) > 0 {
		if err := db.SaveIncidentTokens(id, tokens); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func TestButtonsOfferEnforceOnlyWhenNothingWasDone(t *testing.T) {
	if got := len(Buttons("k", false)); got != 2 {
		t.Fatalf("enforced incident got %d button rows, want 2", got)
	}
	rows := Buttons("k", true)
	if len(rows) != 3 {
		t.Fatalf("reported-only incident got %d button rows, want 3", len(rows))
	}
	act, key, ok := ParseCallback(rows[2][0].Data)
	if !ok || act != ActEnforce || key != "k" {
		t.Fatalf("third row must be the enforce button, got act=%q key=%q ok=%v", act, key, ok)
	}
}

func TestEnforceAppliesSanctionAndTrainsSpam(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	incidentID := reportedIncident(t, db, []string{"casino", "bonus"})

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{7: true})

	var enforced []int64
	h.SetEnforcer(func(_ context.Context, inc store.IncidentRow) (bool, bool, error) {
		enforced = append(enforced, inc.ID)
		if len(inc.MessageIDs) != 1 || inc.MessageIDs[0] != 55 {
			t.Fatalf("enforcer got message ids %v, want the offending message [55]", inc.MessageIDs)
		}
		return true, true, nil
	})
	var trained []string
	h.SetTrainer(func(_ int64, label string, tokens []string) error {
		trained = append(trained, label+":"+strings.Join(tokens, " "))
		return nil
	})

	cb := Callback{ID: "cb", Data: encode(ActEnforce, strconv.FormatInt(incidentID, 10)), PresserID: 7}
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}
	if len(enforced) != 1 || enforced[0] != incidentID {
		t.Fatalf("enforcer calls = %v, want one for incident %d", enforced, incidentID)
	}
	if len(trained) != 1 || trained[0] != "spam:casino bonus" {
		t.Fatalf("training = %v, want the corpus taught from the stored tokens", trained)
	}
}

func TestEnforceRefusesAnIncidentThatAlreadyActed(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	incidentID := actedIncident(t, db, -100123, 55, 7, domain.ActionDeleteMute, nil)

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{7: true})
	called := false
	h.SetEnforcer(func(context.Context, store.IncidentRow) (bool, bool, error) {
		called = true
		return true, true, nil
	})

	cb := Callback{ID: "cb", Data: encode(ActEnforce, strconv.FormatInt(incidentID, 10)), PresserID: 7}
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("enforcing an already-enforced incident would re-mute a user another button may have freed")
	}
}

func TestEnforceIsNotAvailableToOutsiders(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	incidentID := reportedIncident(t, db, nil)

	f := fake.New()
	h := NewHandler(f, db, nil) // no operators, and the fake has no chat admins
	called := false
	h.SetEnforcer(func(context.Context, store.IncidentRow) (bool, bool, error) {
		called = true
		return true, true, nil
	})

	cb := Callback{ID: "cb", Data: encode(ActEnforce, strconv.FormatInt(incidentID, 10)), PresserID: 99}
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("the most destructive button must be behind the same RBAC as the rest")
	}
}

// A failed enforcement must leave the button usable: the moderator saw the
// evidence and still has to be able to act after a transient Telegram error.
func TestEnforceFailureReleasesTheClaim(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	incidentID := reportedIncident(t, db, nil)

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{7: true})
	attempts := 0
	h.SetEnforcer(func(context.Context, store.IncidentRow) (bool, bool, error) {
		attempts++
		if attempts == 1 {
			// Nothing landed: neither half succeeded.
			return false, false, context.DeadlineExceeded
		}
		return true, true, nil
	})

	cb := Callback{ID: "cb", Data: encode(ActEnforce, strconv.FormatInt(incidentID, 10)), PresserID: 7}
	if err := h.Handle(context.Background(), cb); err == nil {
		t.Fatal("a failed enforcement must surface as an error")
	}
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 {
		t.Fatalf("enforcer attempts = %d, want the retry to reach it", attempts)
	}
}

// The invariant every other branch of dispatch protects: a sanction that is
// live must be liftable. Enforcing from the button creates one, so undo has
// to keep working afterwards.
func TestUndoStillWorksAfterEnforcing(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	incidentID := reportedIncident(t, db, nil)

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{7: true})
	h.SetEnforcer(func(_ context.Context, inc store.IncidentRow) (bool, bool, error) {
		// What the real wiring does after a successful sanction.
		if err := db.SetIncidentState(inc.ID, domain.StateCleaned); err != nil {
			return false, false, err
		}
		if err := db.MarkIncidentEnforced(inc.ID, domain.ActionDeleteMute); err != nil {
			return false, false, err
		}
		return true, true, nil
	})

	key := strconv.FormatInt(incidentID, 10)
	if err := h.Handle(context.Background(), Callback{ID: "c1", Data: encode(ActEnforce, key), PresserID: 7}); err != nil {
		t.Fatal(err)
	}
	row, err := db.GetIncident(incidentID)
	if err != nil {
		t.Fatal(err)
	}
	if row.DryRun {
		t.Fatal("an enforced incident must stop reading as dry-run, or the digest counts a live mute as an observation")
	}
	if !row.Sanctioned() {
		t.Fatalf("row must report an undoable sanction, got state=%q action=%q", row.State, row.Action)
	}

	// Now the moderator changes their mind.
	if err := h.Handle(context.Background(), Callback{ID: "c2", Data: encode(ActFalsePositive, key), PresserID: 7}); err != nil {
		t.Fatal(err)
	}
	if f.LastUnrestrict.UserID != 7 && f.LastUnban.UserID != 7 {
		t.Fatal("false positive after enforcement issued no Telegram undo call")
	}
}

// Pressing enforce twice must not sanction twice. The guard is the row, not
// the decision claim — the claim has to be free for the undo buttons.
func TestEnforceTwiceSanctionsOnce(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	incidentID := reportedIncident(t, db, nil)

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{7: true})
	calls := 0
	h.SetEnforcer(func(_ context.Context, inc store.IncidentRow) (bool, bool, error) {
		calls++
		if err := db.SetIncidentState(inc.ID, domain.StateCleaned); err != nil {
			return false, false, err
		}
		return true, true, db.MarkIncidentEnforced(inc.ID, domain.ActionDeleteMute)
	})

	key := strconv.FormatInt(incidentID, 10)
	for i := 0; i < 2; i++ {
		if err := h.Handle(context.Background(), Callback{ID: "c", Data: encode(ActEnforce, key), PresserID: 7}); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("enforcer ran %d times, want exactly 1", calls)
	}
}

func TestEnforceReplySaysWhatActuallyHappened(t *testing.T) {
	if got := enforceReply(true, true); !strings.Contains(got, "removed") {
		t.Fatalf("full success reply = %q", got)
	}
	if got := enforceReply(true, false); !strings.Contains(got, "STILL THERE") {
		t.Fatalf("a moderator told 'done' while the message stays is misled: %q", got)
	}
	if got := enforceReply(false, true); !strings.Contains(got, "FAILED") {
		t.Fatalf("a failed sanction must be stated: %q", got)
	}
}

// The row a button press acts on is loaded before the decision is claimed.
// A moderator's /spam that took the incident over and released its claim in
// between must not leave the press working from the stale copy: the enforce
// button would sanction a second time.
func TestEnforceRereadsTheIncidentAfterClaiming(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	incidentID := reportedIncident(t, db, nil)

	stale, err := db.GetIncident(incidentID)
	if err != nil || !stale.DryRun {
		t.Fatalf("precondition: stale row %+v err=%v", stale, err)
	}
	// The override, completed while the press was between load and claim.
	if claimed, _, _, err := db.ClaimManualOverride(incidentID); err != nil || !claimed {
		t.Fatalf("override claim=%v err=%v", claimed, err)
	}
	if err := db.FinishManualOverride(incidentID, domain.Verdict{Action: domain.ActionDeleteMute, Reason: "manual_spam"}, true); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(fake.New(), db, map[int64]bool{7: true})
	called := false
	h.SetEnforcer(func(context.Context, store.IncidentRow) (bool, bool, error) {
		called = true
		return true, true, nil
	})
	reply, err := h.dispatch(context.Background(), ActEnforce, stale, Callback{ID: "cb", PresserID: 7})
	if err != nil {
		t.Fatal(err)
	}
	if called || reply != "already enforced" {
		t.Fatalf("enforce on a stale row: called=%v reply=%q, want no second sanction", called, reply)
	}
}

func TestEnforceDeletionWithoutSanctionReleasesClaim(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	id := reportedIncident(t, db, []string{"offer", "dm"})
	f := fake.New()
	f.RestrictErr = telegram.Refused(errors.New("not enough rights"))
	m := incident.New(f, db, 999)
	h := NewHandler(f, db, map[int64]bool{7: true})
	var trained []string
	h.SetTrainer(func(_ int64, label string, _ []string) error {
		trained = append(trained, label)
		return nil
	})
	attempts := 0
	h.SetEnforcer(func(ctx context.Context, row store.IncidentRow) (bool, bool, error) {
		attempts++
		out := m.Enforce(ctx, row.ID, domain.Incident{ChatID: row.ChatID, MessageIDs: row.MessageIDs, Sender: domain.Sender{UserID: row.UserID}, Verdict: domain.Verdict{Action: domain.ActionDeleteMute}})
		if out.Sanctioned {
			if err := db.MarkIncidentEnforced(row.ID, domain.ActionDeleteMute); err != nil {
				t.Fatal(err)
			}
		}
		return out.Sanctioned, out.Deleted, out.Err
	})
	cb := Callback{ID: "partial", Data: encode(ActEnforce, strconv.FormatInt(id, 10)), PresserID: 7}
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}
	row, err := db.GetIncident(id)
	if err != nil {
		t.Fatal(err)
	}
	if row.State != domain.StateNotActed {
		t.Fatalf("state=%s", row.State)
	}
	protected, err := db.SanctionSince(row.ChatID, row.UserID, 0)
	if err != nil || protected {
		t.Fatalf("failed sanction still protects captcha: %v %v", protected, err)
	}
	// The released claim is a decision that did not take effect.
	var samples int
	if err := db.Read().QueryRow("SELECT COUNT(*) FROM samples WHERE normalized_hash=?", strconv.FormatInt(id, 10)).Scan(&samples); err != nil {
		t.Fatal(err)
	}
	if samples != 0 || len(trained) != 0 {
		t.Fatalf("released claim left samples=%d trained=%v", samples, trained)
	}
	f.RestrictErr = nil
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 {
		t.Fatalf("attempts=%d, want retry", attempts)
	}
	if len(trained) != 1 || trained[0] != "spam" {
		t.Fatalf("landed retry trained %v, want [spam]", trained)
	}
}

// A press whose handling fails must still be answered, or Telegram keeps the
// button spinning and the moderator cannot tell a failure from a slow success.
func TestHandleAnswersWhenLookupFails(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{7: true})
	err := h.Handle(context.Background(), Callback{ID: "gone", Data: encode(ActFalsePositive, "4242"), PresserID: 7})
	if err == nil {
		t.Fatal("expected the lookup error")
	}
	answered := false
	for _, c := range f.Calls() {
		if c == "AnswerCallback" {
			answered = true
		}
	}
	if !answered {
		t.Fatal("failed press left unanswered")
	}
}

// A manual enforce of a dry-run incident whose sanction call timed out may
// have muted the user while the row still reads dry_run=1 with a placeholder
// action. Releasing the claim must not let captcha lift that mute.
func TestEnforceUncertainSanctionKeepsCaptchaProtection(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	id := reportedIncident(t, db, nil)
	f := fake.New()
	f.RestrictErr = context.DeadlineExceeded
	f.DeleteErr = context.DeadlineExceeded
	m := incident.New(f, db, 999)
	h := NewHandler(f, db, map[int64]bool{7: true})
	h.SetEnforcer(func(ctx context.Context, row store.IncidentRow) (bool, bool, error) {
		out := m.Enforce(ctx, row.ID, domain.Incident{ChatID: row.ChatID, MessageIDs: row.MessageIDs, Sender: domain.Sender{UserID: row.UserID}, Verdict: domain.Verdict{Action: domain.ActionDeleteMute}})
		return out.Sanctioned, out.Deleted, out.Err
	})
	cb := Callback{ID: "timeout", Data: encode(ActEnforce, strconv.FormatInt(id, 10)), PresserID: 7}
	if err := h.Handle(context.Background(), cb); err == nil {
		t.Fatal("expected the enforcement error")
	}
	row, err := db.GetIncident(id)
	if err != nil {
		t.Fatal(err)
	}
	if row.State != domain.StateSanctionUnknown {
		t.Fatalf("state=%s, want sanction_unknown", row.State)
	}
	protected, err := db.SanctionSince(row.ChatID, row.UserID, 0)
	if err != nil || !protected {
		t.Fatalf("possibly-applied mute not protected: %v %v", protected, err)
	}
	if claimed, _, _, err := db.ClaimManualOverride(id); err != nil || !claimed {
		t.Fatalf("moderator cannot re-apply: %v %v", claimed, err)
	}
	if err := db.FinishManualOverride(id, domain.Verdict{Action: domain.ActionDeleteMute}, false); err != nil {
		t.Fatal(err)
	}
	// False positive must lift the possibly-applied mute, not settle the
	// incident without a Telegram call.
	fp := Callback{ID: "fp", Data: encode(ActFalsePositive, strconv.FormatInt(id, 10)), PresserID: 7}
	if err := h.Handle(context.Background(), fp); err != nil {
		t.Fatal(err)
	}
	lifted := false
	for _, c := range f.Calls() {
		if c == "UnrestrictMember" {
			lifted = true
		}
	}
	if !lifted {
		t.Fatalf("false positive did not lift the possibly-applied mute: %v", f.Calls())
	}
}

// Two lost answers — a mute, then a /ban — may leave either sanction in place;
// the row records only the ban. Undo must lift both.
func TestUndoUnknownLiftsBothSanctions(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	id := reportedIncident(t, db, nil)
	if err := db.MarkSanctionUnknown(id, domain.ActionBan); err != nil {
		t.Fatal(err)
	}
	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{7: true})
	if err := h.Handle(context.Background(), Callback{ID: "lift", Data: encode(ActLiftNoLearn, strconv.FormatInt(id, 10)), PresserID: 7}); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, c := range f.Calls() {
		got[c] = true
	}
	if !got["UnbanMember"] || !got["UnrestrictMember"] {
		t.Fatalf("calls %v, want both UnbanMember and UnrestrictMember", f.Calls())
	}
}

// A failed lift of either possible sanction must leave the press retryable.
func TestUndoUnknownFailureReleasesClaim(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	id := reportedIncident(t, db, nil)
	if err := db.MarkSanctionUnknown(id, domain.ActionBan); err != nil {
		t.Fatal(err)
	}
	f := fake.New()
	f.UnrestrictErr = context.DeadlineExceeded
	h := NewHandler(f, db, map[int64]bool{7: true})
	cb := Callback{ID: "lift", Data: encode(ActLiftNoLearn, strconv.FormatInt(id, 10)), PresserID: 7}
	if err := h.Handle(context.Background(), cb); err == nil {
		t.Fatal("expected the unmute failure")
	}
	f.UnrestrictErr = nil
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatalf("retry after a failed lift: %v", err)
	}
	if n := strings.Count(strings.Join(f.Calls(), " "), "UnrestrictMember"); n != 2 {
		t.Fatalf("UnrestrictMember called %d times, want a retry", n)
	}
}

// Enforce trains spam but hands its claim back, so the card can still be
// overturned. The False positive that follows must relabel that sample as
// ham; with the tokens dropped by Enforce it trained nothing and the spam
// counts stayed.
func TestFalsePositiveAfterEnforceRelabelsSpam(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	tokens := []string{"casino", "bonus"}
	incidentID := reportedIncident(t, db, tokens)

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{7: true})
	h.SetEnforcer(func(_ context.Context, inc store.IncidentRow) (bool, bool, error) {
		if err := db.MarkIncidentEnforced(inc.ID, domain.ActionDeleteMute); err != nil {
			return false, false, err
		}
		return true, true, nil
	})
	h.SetTrainer(func(_ int64, label string, tokens []string) error {
		from := map[string]string{"spam": "ham", "ham": "spam"}[label]
		_, _, err := train.RelabelTokens(db, "global", from, label, "user", tokens)
		return err
	})

	key := strconv.FormatInt(incidentID, 10)
	if err := h.Handle(context.Background(), Callback{ID: "c1", Data: encode(ActEnforce, key), PresserID: 7}); err != nil {
		t.Fatal(err)
	}
	if spam, ham := bayesDocs(t, db); spam != 1 || ham != 0 {
		t.Fatalf("after Enforce: spam docs=%d ham docs=%d, want 1/0", spam, ham)
	}
	if err := h.Handle(context.Background(), Callback{ID: "c2", Data: encode(ActFalsePositive, key), PresserID: 7}); err != nil {
		t.Fatal(err)
	}
	if spam, ham := bayesDocs(t, db); spam != 0 || ham != 1 {
		t.Fatalf("after False positive: spam docs=%d ham docs=%d, want 0/1", spam, ham)
	}
	if _, ok, err := db.GetIncidentTokens(incidentID); err != nil || ok {
		t.Fatalf("reviewed incident kept its tokens: ok=%v err=%v", ok, err)
	}
}

func bayesDocs(t *testing.T, db *store.DB) (spam, ham int) {
	t.Helper()
	for label, out := range map[string]*int{"spam": &spam, "ham": &ham} {
		if err := db.Read().QueryRow("SELECT COALESCE(SUM(docs),0) FROM bayes_totals WHERE scope='global' AND label=?", label).Scan(out); err != nil {
			t.Fatal(err)
		}
	}
	return spam, ham
}

// Lift (no learn) withdraws what an Enforce press on the same card taught,
// and never touches a spam sample that Enforce did not record.
func TestLiftAfterEnforceForgetsSpam(t *testing.T) {
	for _, enforce := range []bool{true, false} {
		t.Run(map[bool]string{true: "after enforce", false: "without enforce"}[enforce], func(t *testing.T) {
			db := newMigrated(t)
			defer db.Close()
			tokens := []string{"casino", "bonus"}
			incidentID := reportedIncident(t, db, tokens)
			f := fake.New()
			h := NewHandler(f, db, map[int64]bool{7: true})
			h.SetEnforcer(func(_ context.Context, inc store.IncidentRow) (bool, bool, error) {
				return true, true, db.MarkIncidentEnforced(inc.ID, domain.ActionDeleteMute)
			})
			h.SetTrainer(func(_ int64, label string, tokens []string) error {
				_, _, err := train.RelabelTokens(db, "global", "ham", label, "user", tokens)
				return err
			})
			h.SetUntrainer(func(_ int64, label string, tokens []string) error {
				_, err := train.ForgetTokens(db, "global", label, tokens)
				return err
			})
			key := strconv.FormatInt(incidentID, 10)
			if enforce {
				if err := h.Handle(context.Background(), Callback{ID: "c1", Data: encode(ActEnforce, key), PresserID: 7}); err != nil {
					t.Fatal(err)
				}
			} else if _, _, err := train.RelabelTokens(db, "global", "ham", "spam", "user", tokens); err != nil {
				// The same text learned as spam elsewhere.
				t.Fatal(err)
			}
			if spam, _ := bayesDocs(t, db); spam != 1 {
				t.Fatalf("precondition: spam docs=%d", spam)
			}
			f2 := &replyPort{Fake: f}
			h.port = f2
			if err := h.Handle(context.Background(), Callback{ID: "c2", Data: encode(ActLiftNoLearn, key), PresserID: 7}); err != nil {
				t.Fatal(err)
			}
			wantSpam := map[bool]int{true: 0, false: 1}[enforce]
			if spam, ham := bayesDocs(t, db); spam != wantSpam || ham != 0 {
				t.Fatalf("after Lift: spam docs=%d ham docs=%d, want %d/0", spam, ham, wantSpam)
			}
			if enforce != strings.Contains(f2.text, "Enforce spam forgotten") {
				t.Fatalf("reply %q", f2.text)
			}
			if _, ok, err := db.GetIncidentTokens(incidentID); err != nil || ok {
				t.Fatalf("lifted incident kept its tokens: ok=%v err=%v", ok, err)
			}
		})
	}
}

type replyPort struct {
	*fake.Fake
	text string
}

func (p *replyPort) AnswerCallback(_ context.Context, _, text string) error {
	p.text = text
	return nil
}

// The 0.27 regression: Enforce taught spam, the retention prune then deleted
// the card's tokens, and a False positive or Lift pressed afterwards found
// nothing to withdraw — the spam Enforce taught stayed in the corpus. The
// snapshot Enforce takes is not pruned, so both overturns still roll it back.
// An edit that replaced the card's tokens after Enforce is covered too: the
// overturn withdraws what Enforce learned, not the edited text.
func TestOverturnAfterPruneRollsBackEnforceSpam(t *testing.T) {
	for _, tc := range []struct {
		name   string
		act    Action
		edited bool
		ham    int
	}{
		{"false positive after prune", ActFalsePositive, false, 1},
		{"lift after prune", ActLiftNoLearn, false, 0},
		{"false positive after edit and prune", ActFalsePositive, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newMigrated(t)
			defer db.Close()
			tokens := []string{"casino", "bonus"}
			incidentID := reportedIncident(t, db, tokens)
			f := fake.New()
			h := NewHandler(f, db, map[int64]bool{7: true})
			h.SetEnforcer(func(_ context.Context, inc store.IncidentRow) (bool, bool, error) {
				return true, true, db.MarkIncidentEnforced(inc.ID, domain.ActionDeleteMute)
			})
			// The production trainer and untrainer (wiring.go), one scope.
			h.SetTrainer(func(_ int64, label string, tokens []string) error {
				from := map[string]string{"spam": "ham", "ham": "spam"}[label]
				_, _, err := train.RelabelTokens(db, "global", from, label, "user", tokens)
				return err
			})
			h.SetUntrainer(func(_ int64, label string, tokens []string) error {
				_, err := train.ForgetTokens(db, "global", label, tokens)
				return err
			})
			key := strconv.FormatInt(incidentID, 10)
			if err := h.Handle(context.Background(), Callback{ID: "c1", Data: encode(ActEnforce, key), PresserID: 7}); err != nil {
				t.Fatal(err)
			}
			if spam, ham := bayesDocs(t, db); spam != 1 || ham != 0 {
				t.Fatalf("after Enforce: spam docs=%d ham docs=%d, want 1/0", spam, ham)
			}
			if tc.edited {
				if err := db.SaveIncidentTokens(incidentID, []string{"edited", "text"}); err != nil {
					t.Fatal(err)
				}
			}
			// Age the card's tokens past the retention and prune them.
			if err := db.Write(func(tx *sql.Tx) error {
				_, err := tx.Exec("UPDATE incident_tokens SET created_at = strftime('%s','now') - 172800 WHERE incident_id=?", incidentID)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if n, err := db.PruneIncidentTokens(24 * time.Hour); err != nil || n != 1 {
				t.Fatalf("prune: n=%d err=%v, want the card's row", n, err)
			}
			if _, ok, _ := db.GetIncidentTokens(incidentID); ok {
				t.Fatal("precondition: the card's tokens survived the prune")
			}
			f2 := &replyPort{Fake: f}
			h.port = f2
			if err := h.Handle(context.Background(), Callback{ID: "c2", Data: encode(tc.act, key), PresserID: 7}); err != nil {
				t.Fatal(err)
			}
			if spam, ham := bayesDocs(t, db); spam != 0 || ham != tc.ham {
				t.Fatalf("after overturn: spam docs=%d ham docs=%d, want 0/%d", spam, ham, tc.ham)
			}
			if got := tokenCount(t, db, "casino", "spam"); got != 0 {
				t.Fatalf("Enforce's spam token still counted: %d", got)
			}
			if tc.ham == 1 {
				if got := tokenCount(t, db, "casino", "ham"); got != 1 {
					t.Fatalf("False positive did not learn the enforced message as ham: %d", got)
				}
			}
			if !strings.Contains(f2.text, "Enforce spam forgotten") {
				t.Fatalf("reply %q", f2.text)
			}
			if _, ok, err := db.GetEnforcedTokens(incidentID); err != nil || ok {
				t.Fatalf("decided incident kept its Enforce snapshot: ok=%v err=%v", ok, err)
			}
		})
	}
}

// Confirm spam after Enforce is final too: the snapshot goes with it.
func TestConfirmAfterEnforceDropsSnapshot(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	incidentID := reportedIncident(t, db, []string{"casino", "bonus"})
	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{7: true})
	h.SetEnforcer(func(_ context.Context, inc store.IncidentRow) (bool, bool, error) {
		return true, true, db.MarkIncidentEnforced(inc.ID, domain.ActionDeleteMute)
	})
	h.SetTrainer(func(_ int64, label string, tokens []string) error {
		_, _, err := train.RelabelTokens(db, "global", "ham", label, "user", tokens)
		return err
	})
	key := strconv.FormatInt(incidentID, 10)
	if err := h.Handle(context.Background(), Callback{ID: "c1", Data: encode(ActEnforce, key), PresserID: 7}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.GetEnforcedTokens(incidentID); err != nil || !ok {
		t.Fatalf("Enforce took no snapshot: ok=%v err=%v", ok, err)
	}
	if err := h.Handle(context.Background(), Callback{ID: "c2", Data: encode(ActConfirmSpam, key), PresserID: 7}); err != nil {
		t.Fatal(err)
	}
	if spam, _ := bayesDocs(t, db); spam != 1 {
		t.Fatalf("spam docs=%d, want 1", spam)
	}
	if _, ok, err := db.GetEnforcedTokens(incidentID); err != nil || ok {
		t.Fatalf("confirmed incident kept its Enforce snapshot: ok=%v err=%v", ok, err)
	}
}

func tokenCount(t *testing.T, db *store.DB, token, label string) int {
	t.Helper()
	var n int
	if err := db.Read().QueryRow("SELECT COALESCE(SUM(count),0) FROM bayes_tokens WHERE scope='global' AND token=? AND label=?", token, label).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A failed Enforce training leaves no snapshot: nothing was learned, so a
// later overturn must not withdraw a sample on its behalf.
func TestEnforceTrainingFailureLeavesNoSnapshot(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	incidentID := reportedIncident(t, db, []string{"casino", "bonus"})
	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{7: true})
	h.SetEnforcer(func(_ context.Context, inc store.IncidentRow) (bool, bool, error) {
		return true, true, db.MarkIncidentEnforced(inc.ID, domain.ActionDeleteMute)
	})
	h.SetTrainer(func(int64, string, []string) error { return errors.New("busy") })
	key := strconv.FormatInt(incidentID, 10)
	if err := h.Handle(context.Background(), Callback{ID: "c1", Data: encode(ActEnforce, key), PresserID: 7}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.GetEnforcedTokens(incidentID); err != nil || ok {
		t.Fatalf("snapshot after failed training: ok=%v err=%v", ok, err)
	}
}
