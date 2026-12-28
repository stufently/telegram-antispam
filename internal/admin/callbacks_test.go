package admin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stufently/telegram-antispam/internal/detect"
	"github.com/stufently/telegram-antispam/internal/domain"
	"github.com/stufently/telegram-antispam/internal/store"
	"github.com/stufently/telegram-antispam/internal/telegram"
	"github.com/stufently/telegram-antispam/internal/telegram/fake"
)

// newMigrated builds a fresh, migrated store.DB backed by a temp file, for
// tests that need a real incident row (Handle looks up the incident via
// GetIncident to resolve RBAC scope and what there is to undo).
func newMigrated(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	return db
}

// trainerCall records one invocation of a fake Trainer.
type trainerCall struct {
	chatID      int64
	label, text string
}

func TestAuthorizedOperatorAndChatAdmin(t *testing.T) {
	f := fake.New()
	f.Admins = []telegram.Member{{UserID: 50}}
	h := NewHandler(f, nil, map[int64]bool{7: true})

	ok, _ := h.Authorized(context.Background(), -100123, 7) // global operator
	if !ok {
		t.Fatal("global operator must be authorized")
	}
	ok, _ = h.Authorized(context.Background(), -100123, 50) // source-chat admin
	if !ok {
		t.Fatal("source-chat admin must be authorized")
	}
	ok, _ = h.Authorized(context.Background(), -100123, 99) // neither
	if ok {
		t.Fatal("non-admin non-operator must be rejected")
	}
}

func TestParseCallbackRoundTrip(t *testing.T) {
	btns := Buttons("abc123", false)
	// first button data must parse back
	act, key, ok := ParseCallback(btns[0][0].Data)
	if !ok || key != "abc123" || act == "" {
		t.Fatalf("parse: act=%q key=%q ok=%v", act, key, ok)
	}
}

// actedIncident inserts an incident that really applied action, at
// StateDone, and stores tokens for it — the state an admin sees when the
// evidence message shows up with buttons.
func actedIncident(t *testing.T, db *store.DB, chatID int64, msgID int, userID int64, action domain.Action, tokens []string) int64 {
	t.Helper()
	id, _, err := db.InsertPending(chatID, msgID, userID, 0, false, domain.Verdict{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetIncidentState(id, domain.StateDone); err != nil {
		t.Fatal(err)
	}
	if len(tokens) > 0 {
		if err := db.SaveIncidentTokens(id, tokens); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func TestHandleConfirmSpamTrainsFromStoredTokens(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	incidentID := actedIncident(t, db, -100123, 55, 7, domain.ActionDeleteMute, []string{"casino", "bonus"})

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{7: true}) // presser 7 is a global operator

	var calls []trainerCall
	h.SetTrainer(func(chatID int64, label string, tokens []string) error {
		calls = append(calls, trainerCall{chatID, label, strings.Join(tokens, " ")})
		return nil
	})

	cb := Callback{
		ID:        "cbid1",
		Data:      encode(ActConfirmSpam, strconv.FormatInt(incidentID, 10)),
		PresserID: 7,
	}
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}

	if len(calls) != 1 {
		t.Fatalf("trainer calls = %d, want 1 (calls=%v)", len(calls), calls)
	}
	// The trainer now receives the source chat: which corpus that maps to is
	// the wiring layer's decision, not this package's.
	want := trainerCall{-100123, "spam", "casino bonus"}
	if calls[0] != want {
		t.Fatalf("trainer call = %+v, want %+v", calls[0], want)
	}
	// Reviewed incidents must not keep message-derived content around.
	if _, ok, err := db.GetIncidentTokens(incidentID); err != nil || ok {
		t.Fatalf("tokens after review: ok=%v err=%v, want dropped", ok, err)
	}
	// Confirming spam is not an undo: no sanction call may be issued.
	for _, c := range f.Calls() {
		if c == "UnbanMember" || c == "UnrestrictMember" {
			t.Fatalf("confirm spam issued %s, want no sanction change", c)
		}
	}
}

func TestHandleConfirmSpamUnauthorizedDoesNotTrain(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	incidentID := actedIncident(t, db, -100123, 55, 7, domain.ActionDeleteMute, []string{"casino", "bonus"})

	f := fake.New()
	f.Admins = nil                           // no chat admins, and presser is not a global operator
	h := NewHandler(f, db, map[int64]bool{}) // no global operators

	var calls []trainerCall
	h.SetTrainer(func(chatID int64, label string, tokens []string) error {
		calls = append(calls, trainerCall{chatID, label, strings.Join(tokens, " ")})
		return nil
	})

	cb := Callback{
		ID:        "cbid2",
		Data:      encode(ActConfirmSpam, strconv.FormatInt(incidentID, 10)),
		PresserID: 99, // unauthorized
	}
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}

	if len(calls) != 0 {
		t.Fatalf("trainer calls = %d, want 0 for unauthorized presser (calls=%v)", len(calls), calls)
	}
	if _, ok, _ := db.GetIncidentTokens(incidentID); !ok {
		t.Fatal("unauthorized press dropped the incident tokens")
	}
}

func TestHandleFalsePositiveUnmutesAndTrainsHam(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	incidentID := actedIncident(t, db, -100123, 55, 7, domain.ActionDeleteMute, []string{"hello", "everyone"})

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{9: true})

	var calls []trainerCall
	h.SetTrainer(func(chatID int64, label string, tokens []string) error {
		calls = append(calls, trainerCall{chatID, label, strings.Join(tokens, " ")})
		return nil
	})

	cb := Callback{ID: "cb", Data: encode(ActFalsePositive, strconv.FormatInt(incidentID, 10)), PresserID: 9}
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}

	if f.LastUnrestrict.UserID != 7 || f.LastUnrestrict.Chat != -100123 {
		t.Fatalf("unmute targeted chat=%d user=%d, want chat=-100123 user=7", f.LastUnrestrict.Chat, f.LastUnrestrict.UserID)
	}
	// Must be UnrestrictMember, not a permissive RestrictMember: the latter
	// cannot express invite/pin/react rights, so it would half-lift the mute.
	for _, c := range f.Calls() {
		if c == "RestrictMember" {
			t.Fatal("undo used RestrictMember, which leaves non-send permissions revoked")
		}
	}
	if len(calls) != 1 || calls[0].label != "ham" {
		t.Fatalf("trainer calls = %v, want one ham call", calls)
	}
}

func TestFalsePositiveGrantsTrust(t *testing.T) {
	const chatID, userID, threshold = -100123, 7, 5
	for _, tc := range []struct {
		name         string
		senderChatID int64
		enable       bool
		wantTrust    bool
	}{
		{"user", 0, true, true},
		{"channel", -100999, true, false},
		{"default threshold", 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newMigrated(t)
			defer db.Close()
			if _, err := db.BumpTrust(chatID, userID); err != nil {
				t.Fatal(err)
			}
			id, _, err := db.InsertPending(chatID, 55, userID, tc.senderChatID, false, domain.Verdict{Action: domain.ActionBan})
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetIncidentState(id, domain.StateDone); err != nil {
				t.Fatal(err)
			}
			h := NewHandler(fake.New(), db, map[int64]bool{9: true})
			if tc.enable {
				h.SetTrustThreshold(threshold)
			}
			cb := Callback{ID: "cb", Data: encode(ActFalsePositive, strconv.FormatInt(id, 10)), PresserID: 9}
			if err := h.Handle(context.Background(), cb); err != nil {
				t.Fatal(err)
			}
			if got := detect.IsTrusted(db, chatID, userID, threshold); got != tc.wantTrust {
				t.Fatalf("IsTrusted = %v, want %v", got, tc.wantTrust)
			}
			wantCount := 1
			if tc.wantTrust {
				wantCount = threshold
			}
			if count, err := db.TrustCount(chatID, userID); err != nil || count != wantCount {
				t.Fatalf("trust count = %d, %v, want %d", count, err, wantCount)
			}
			rows, err := db.IncidentsWithSignal("trust_granted", 0)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantTrust {
				if len(rows) != 1 || rows[0].ID != id || rows[0].Detail != "false_positive" {
					t.Fatalf("missing trust audit signal: %+v", rows)
				}
			} else if len(rows) != 0 {
				t.Fatalf("unexpected trust audit signal: %+v", rows)
			}
		})
	}
}

type trustToastPort struct {
	*fake.Fake
	answer string
}

func (p *trustToastPort) AnswerCallback(ctx context.Context, id, text string) error {
	p.answer = text
	return p.Fake.AnswerCallback(ctx, id, text)
}

func TestFalsePositiveTrustToast(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	incidentID := actedIncident(t, db, -100123, 55, 7, domain.ActionDeleteMute, nil)
	port := &trustToastPort{Fake: fake.New()}
	h := NewHandler(port, db, map[int64]bool{9: true})
	h.SetTrustThreshold(5)

	cb := Callback{ID: "cb", Data: encode(ActFalsePositive, strconv.FormatInt(incidentID, 10)), PresserID: 9}
	if err := h.Handle(t.Context(), cb); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(port.answer, "author trusted in this chat") {
		t.Fatalf("missing trust confirmation in %q", port.answer)
	}
}

func TestHandleFalsePositiveUnbansWhenActionWasBan(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	incidentID := actedIncident(t, db, -100123, 55, 7, domain.ActionBan, nil)

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{9: true})

	cb := Callback{ID: "cb", Data: encode(ActFalsePositive, strconv.FormatInt(incidentID, 10)), PresserID: 9}
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}
	if f.LastUnban.UserID != 7 || f.LastUnban.Chat != -100123 {
		t.Fatalf("unban targeted chat=%d user=%d, want chat=-100123 user=7", f.LastUnban.Chat, f.LastUnban.UserID)
	}
}

func TestHandleUndoSkippedForDryRunIncident(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	// dry_run=true: nothing was ever applied, so there is nothing to lift.
	incidentID, _, err := db.InsertPending(-100123, 55, 7, 0, true, domain.Verdict{Action: domain.ActionBan})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetIncidentState(incidentID, domain.StateDone); err != nil {
		t.Fatal(err)
	}

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{9: true})

	cb := Callback{ID: "cb", Data: encode(ActLiftNoLearn, strconv.FormatInt(incidentID, 10)), PresserID: 9}
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Calls() {
		if c == "UnbanMember" || c == "UnrestrictMember" {
			t.Fatalf("dry-run incident issued %s, want no Telegram sanction call", c)
		}
	}
}

func TestHandleLiftDoesNotTrain(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	incidentID := actedIncident(t, db, -100123, 55, 7, domain.ActionMute, []string{"borderline", "text"})

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{9: true})
	var calls []trainerCall
	h.SetTrainer(func(chatID int64, label string, tokens []string) error {
		calls = append(calls, trainerCall{chatID, label, strings.Join(tokens, " ")})
		return nil
	})

	cb := Callback{ID: "cb", Data: encode(ActLiftNoLearn, strconv.FormatInt(incidentID, 10)), PresserID: 9}
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("lift trained %v, want no training", calls)
	}
	if f.LastUnrestrict.UserID != 7 {
		t.Fatal("lift did not restore permissions")
	}
	if _, ok, _ := db.GetIncidentTokens(incidentID); ok {
		t.Fatal("lift kept the captured tokens")
	}
}

func TestHandleDeleteEvidenceRemovesCopies(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	incidentID := actedIncident(t, db, -100123, 55, 7, domain.ActionDeleteMute, nil)
	if err := db.AddEvidence(incidentID, -100999, []int{11, 12}); err != nil {
		t.Fatal(err)
	}

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{9: true})

	cb := Callback{ID: "cb", Data: encode(ActDeleteEvidence, strconv.FormatInt(incidentID, 10)), PresserID: 9}
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}
	if f.LastDelete.Chat != -100999 || len(f.LastDelete.IDs) != 2 {
		t.Fatalf("deleted chat=%d ids=%v, want chat=-100999 ids=[11 12]", f.LastDelete.Chat, f.LastDelete.IDs)
	}
	// A second press must not re-issue deletes for ids Telegram forgot.
	f.LastDelete.Chat, f.LastDelete.IDs = 0, nil
	if err := h.Handle(context.Background(), Callback{ID: "cb2", Data: cb.Data, PresserID: 9}); err != nil {
		t.Fatal(err)
	}
	if f.LastDelete.IDs != nil {
		t.Fatalf("second press deleted %v, want nothing", f.LastDelete.IDs)
	}
}

func TestHandleSecondDecisionIsRefused(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	incidentID := actedIncident(t, db, -100123, 55, 7, domain.ActionBan, []string{"casino"})

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{9: true})
	var trained int
	h.SetTrainer(func(int64, string, []string) error { trained++; return nil })

	key := strconv.FormatInt(incidentID, 10)
	if err := h.Handle(context.Background(), Callback{ID: "a", Data: encode(ActConfirmSpam, key), PresserID: 9}); err != nil {
		t.Fatal(err)
	}
	before := len(f.Calls())

	// The buttons live in the admin chat forever. A later press — the same
	// one again, or the opposite verdict — must not act: it could otherwise
	// lift a newer, unrelated sanction against the same user.
	if err := h.Handle(context.Background(), Callback{ID: "b", Data: encode(ActFalsePositive, key), PresserID: 9}); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Calls()[before:] {
		if c == "UnbanMember" || c == "UnrestrictMember" {
			t.Fatalf("second decision issued %s", c)
		}
	}
	if trained != 1 {
		t.Fatalf("trainer ran %d times, want 1 (the claimed decision only)", trained)
	}
}

func TestHandleDeleteEvidenceStillWorksAfterADecision(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	incidentID := actedIncident(t, db, -100123, 55, 7, domain.ActionDeleteMute, nil)
	if err := db.AddEvidence(incidentID, -100999, []int{11}); err != nil {
		t.Fatal(err)
	}

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{9: true})
	key := strconv.FormatInt(incidentID, 10)
	if err := h.Handle(context.Background(), Callback{ID: "a", Data: encode(ActConfirmSpam, key), PresserID: 9}); err != nil {
		t.Fatal(err)
	}
	// Cleaning up copied evidence is housekeeping, not a verdict, so the
	// one-decision guard must not block it.
	if err := h.Handle(context.Background(), Callback{ID: "b", Data: encode(ActDeleteEvidence, key), PresserID: 9}); err != nil {
		t.Fatal(err)
	}
	if f.LastDelete.Chat != -100999 {
		t.Fatalf("evidence not deleted after a decision (chat=%d)", f.LastDelete.Chat)
	}
}

// TestUndoLiftsAChannelBan covers the sanction that has no member behind it.
// A channel posting into the group is banned with banChatSenderChat, and the
// incident's user_id is 0 — so an undo keyed on the user would silently do
// nothing and leave the channel banned with no way back through the buttons.
func TestUndoLiftsAChannelBan(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	id, _, err := db.InsertPending(-100123, 55, 0, -1009999, false, domain.Verdict{Action: domain.ActionBan})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetIncidentState(id, domain.StateDone); err != nil {
		t.Fatal(err)
	}

	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{7: true})
	cb := Callback{ID: "cb", Data: encode(ActLiftNoLearn, strconv.FormatInt(id, 10)), PresserID: 7}
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatal(err)
	}

	var lifted bool
	for _, c := range f.Calls() {
		if c == "UnbanSenderChat" {
			lifted = true
		}
		if c == "UnbanMember" {
			t.Fatalf("a channel ban must not be lifted with UnbanMember; calls=%v", f.Calls())
		}
	}
	if !lifted {
		t.Fatalf("channel ban was not lifted; calls=%v", f.Calls())
	}
}

// TestFailedUndoCanBeRetried: the one-decision claim is taken before the
// Telegram call, so a transient API error must not leave the incident marked
// decided with the sanction still in place.
func TestFailedUndoCanBeRetried(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	id := actedIncident(t, db, -100123, 55, 7, domain.ActionBan, nil)

	f := fake.New()
	f.UnbanErr = errors.New("telegram is having a moment")
	h := NewHandler(f, db, map[int64]bool{7: true})
	cb := Callback{ID: "cb", Data: encode(ActLiftNoLearn, strconv.FormatInt(id, 10)), PresserID: 7}
	if err := h.Handle(context.Background(), cb); err == nil {
		t.Fatal("a failing unban must surface as an error")
	}

	// Second press, this time with Telegram cooperating.
	f.UnbanErr = nil
	if err := h.Handle(context.Background(), cb); err != nil {
		t.Fatalf("retry after a failed undo: %v", err)
	}
	var unbanned int
	for _, c := range f.Calls() {
		if c == "UnbanMember" {
			unbanned++
		}
	}
	if unbanned != 2 {
		t.Fatalf("UnbanMember called %d times, want 2 (one failed, one retried)", unbanned)
	}
}

// TestRecordConfirmationSeparatesAFailedTrainFromTheDecision: the two callers
// need different things from a failed train. The button is best-effort — the
// decision stands and the toast says "not trained" — while the CLI has an
// exit code and must be able to tell that the corpus learned nothing. The
// tokens have to survive either way, or the retry has nothing to learn from.
func TestRecordConfirmationSeparatesAFailedTrainFromTheDecision(t *testing.T) {
	db := newMigrated(t)
	id, _, err := db.InsertPending(-100777, 5, 77, 0, false, domain.Verdict{Action: domain.ActionDeleteMute})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveIncidentTokens(id, []string{"free", "casino"}); err != nil {
		t.Fatal(err)
	}
	inc, err := db.GetIncident(id)
	if err != nil {
		t.Fatal(err)
	}

	res, err := RecordConfirmation(db, inc, "cli", func(int64, string, []string) error {
		return errors.New("corpus unavailable")
	})
	if err != nil {
		t.Fatalf("a failed train must not fail the decision: %v", err)
	}
	if res.TrainErr == nil {
		t.Fatal("a failed train must be reported to the caller")
	}
	if res.Trained {
		t.Fatal("Trained must be false when the trainer failed")
	}
	if res.Reply != "not trained" {
		t.Fatalf("toast phrase = %q, want \"not trained\"", res.Reply)
	}
	if _, ok, err := db.GetIncidentTokens(id); err != nil || !ok {
		t.Fatalf("tokens must survive a failed train for the retry: ok=%t err=%v", ok, err)
	}
}

// Telegram keeps one restriction per member, so undoing an old incident must
// not lift what the bot applied later for another reason.
func TestUndoKeepsLaterSanction(t *testing.T) {
	const chat, user, channel = int64(-100123), int64(7), int64(-1009999)
	type sanction struct {
		chat, user, channel int64
		dryRun              bool
		state               domain.IncidentState
		action              domain.Action
		decision            string
	}
	base := func(edit func(*sanction)) sanction {
		s := sanction{chat: chat, user: user, state: domain.StateDone, action: domain.ActionDeleteMute}
		if edit != nil {
			edit(&s)
		}
		return s
	}
	insert := func(t *testing.T, db *store.DB, msgID int, s sanction) int64 {
		t.Helper()
		id, _, err := db.InsertPending(s.chat, msgID, s.user, s.channel, s.dryRun, domain.Verdict{Action: s.action})
		if err != nil {
			t.Fatal(err)
		}
		if err := db.SetIncidentState(id, s.state); err != nil {
			t.Fatal(err)
		}
		if s.decision != "" {
			if _, _, err := db.RecordDecision(id, s.decision); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	setChannel := func(id int64) func(*sanction) {
		return func(s *sanction) { s.channel, s.action = id, domain.ActionBan }
	}
	dryRun := func(s *sanction) { s.dryRun = true }
	enforce := func(db *store.DB, id int64) error { return db.MarkIncidentEnforced(id, domain.ActionDeleteMute) }
	for _, tt := range []struct {
		name   string
		old    func(*sanction)
		other  func(*sanction)
		before bool // the other sanction is the earlier one
		// apply sanctions the other card, applyAfter seconds after the
		// pressed one was.
		apply      func(db *store.DB, id int64) error
		applyAfter int
		// captchaAt mutes the member for a captcha, relative to the moment
		// the pressed card's sanction was applied.
		captchaAt   time.Duration
		captchaMode string
		captchaFail string // the captcha ran out with this action
		lifted      bool
	}{
		{name: "later mute"},
		{name: "later mute confirmed as spam", other: func(s *sanction) { s.decision = string(ActConfirmSpam) }},
		{name: "later ban", other: func(s *sanction) { s.action = domain.ActionBan }},
		{name: "later sanction of unknown outcome", other: func(s *sanction) { s.state, s.dryRun = domain.StateSanctionUnknown, true }},
		{name: "old sanction of unknown outcome", old: func(s *sanction) { s.state = domain.StateSanctionUnknown }},
		{name: "later ban of the same channel", old: setChannel(channel), other: setChannel(channel)},
		{name: "older card enforced later", before: true, other: dryRun, apply: enforce, applyAfter: 3600},
		{name: "older card enforced in the same second", before: true, other: dryRun, apply: enforce},
		{name: "older card enforced later and confirmed", before: true, other: dryRun, applyAfter: 3600, apply: func(db *store.DB, id int64) error {
			_, _, err := db.RecordDecision(id, string(ActConfirmSpam))
			return errors.Join(enforce(db, id), db.DeleteEnforcedTokens(id), err)
		}},
		{name: "older card enforced later without an answer", before: true, other: dryRun, applyAfter: 3600, apply: func(db *store.DB, id int64) error {
			return db.MarkSanctionUnknown(id, domain.ActionDeleteMute)
		}},
		{name: "older card taken over by /spam later", before: true, other: dryRun, applyAfter: 3600, apply: func(db *store.DB, id int64) error {
			return db.FinishManualOverride(id, domain.Verdict{Action: domain.ActionDeleteMute}, true)
		}},
		{name: "later captcha mute", other: func(s *sanction) { s.user = 8 }, captchaAt: time.Hour, captchaMode: "button"},
		{name: "earlier captcha mute", other: func(s *sanction) { s.user = 8 }, captchaAt: -time.Hour, captchaMode: "button", lifted: true},
		{name: "later captcha kept the mute", other: func(s *sanction) { s.user = 8 }, captchaAt: time.Hour, captchaMode: "button", captchaFail: "keep_muted"},
		{name: "later captcha kicked", other: func(s *sanction) { s.user = 8 }, captchaAt: time.Hour, captchaMode: "button", captchaFail: "kick", lifted: true},
		{name: "later join request", other: func(s *sanction) { s.user = 8 }, captchaAt: time.Hour, captchaMode: "join_request", lifted: true},
		{name: "earlier mute", before: true, lifted: true},
		{name: "later mute already lifted", other: func(s *sanction) { s.decision = string(ActLiftNoLearn) }, lifted: true},
		{name: "later mute was a false positive", other: func(s *sanction) { s.decision = string(ActFalsePositive) }, lifted: true},
		{name: "later dry-run", other: dryRun, lifted: true},
		{name: "later refused", other: func(s *sanction) { s.state = domain.StateNotActed }, lifted: true},
		{name: "later delete only", other: func(s *sanction) { s.action = domain.ActionDeleteOnly }, lifted: true},
		{name: "other user", other: func(s *sanction) { s.user = 8 }, lifted: true},
		{name: "other chat", other: func(s *sanction) { s.chat = -100124 }, lifted: true},
		{name: "other channel behind the same service user", old: setChannel(channel), other: setChannel(channel - 1), lifted: true},
	} {
		for _, act := range []Action{ActFalsePositive, ActLiftNoLearn} {
			t.Run(tt.name+"/"+string(act), func(t *testing.T) {
				db := newMigrated(t)
				defer db.Close()
				now := time.Now().Unix()
				if tt.before {
					other := insert(t, db, 54, base(tt.other))
					if tt.apply != nil {
						if err := tt.apply(db, other); err != nil {
							t.Fatal(err)
						}
						if err := db.Write(func(tx *sql.Tx) error {
							_, err := tx.Exec("UPDATE enforced_tokens SET created_at=?", now+int64(tt.applyAfter))
							return err
						}); err != nil {
							t.Fatal(err)
						}
					}
					if tt.apply == nil {
						if err := db.Write(func(tx *sql.Tx) error {
							_, err := tx.Exec("UPDATE incidents SET created_at=created_at-3600 WHERE id=?", other)
							return err
						}); err != nil {
							t.Fatal(err)
						}
					}
				}
				id := insert(t, db, 55, base(tt.old))
				if !tt.before {
					insert(t, db, 56, base(tt.other))
				}
				if tt.captchaMode != "" {
					at := now + int64(tt.captchaAt.Seconds())
					row, _, err := db.BeginCaptcha(chat, user, at, at+600, tt.captchaMode)
					if err != nil {
						t.Fatal(err)
					}
					if tt.captchaFail != "" {
						if _, _, err := db.FailCaptcha(chat, user, row.Attempt, []string{store.CaptchaNew}, tt.captchaFail); err != nil {
							t.Fatal(err)
						}
						if _, _, err := db.TransitionCaptcha(chat, user, row.Attempt, []string{store.CaptchaFailing}, store.CaptchaFailed); err != nil {
							t.Fatal(err)
						}
					}
				}
				if err := db.Write(func(tx *sql.Tx) error {
					_, err := tx.Exec("UPDATE incidents SET created_at=? WHERE id=?", now, id)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				port := &trustToastPort{Fake: fake.New()}
				h := NewHandler(port, db, map[int64]bool{7: true})
				if err := h.Handle(context.Background(), Callback{ID: "cb", Data: encode(act, strconv.FormatInt(id, 10)), PresserID: 7}); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(port.answer, "lifted (not learned)") && !tt.lifted {
					t.Fatalf("toast %q claims a lift", port.answer)
				}
				lifted := slices.ContainsFunc(port.Calls(), func(c string) bool {
					return c == "UnbanMember" || c == "UnrestrictMember" || c == "UnbanSenderChat"
				})
				if lifted != tt.lifted {
					t.Fatalf("lifted=%v, want %v (calls %v)", lifted, tt.lifted, port.Calls())
				}
				want := "NOT lifted, a later sanction stands: card #"
				if tt.captchaMode != "" {
					want = "NOT lifted, a later sanction stands: captcha"
				}
				if kept := strings.Contains(port.answer, want); kept == tt.lifted {
					t.Fatalf("toast %q does not match lifted=%v", port.answer, tt.lifted)
				}
			})
		}
	}
}

// Once the later sanction is lifted from its own card nothing is left on the
// member, although the older card is already decided.
func TestUndoOfLaterSanctionLiftsAfterOlderCard(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	older := actedIncident(t, db, -100123, 55, 7, domain.ActionDeleteMute, nil)
	later := actedIncident(t, db, -100123, 56, 7, domain.ActionDeleteMute, nil)
	f := fake.New()
	h := NewHandler(f, db, map[int64]bool{7: true})
	for _, id := range []int64{older, later} {
		if slices.Contains(f.Calls(), "UnrestrictMember") {
			t.Fatal("the older card lifted the later mute")
		}
		if err := h.Handle(context.Background(), Callback{ID: "cb", Data: encode(ActFalsePositive, strconv.FormatInt(id, 10)), PresserID: 7}); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Contains(f.Calls(), "UnrestrictMember") {
		t.Fatal("the later card must lift the mute")
	}
}

// The card named in the reply must be the one whose undo frees the member.
func TestUndoNamesTheLastSanction(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	last, _, err := db.InsertPending(-100123, 54, 7, 0, true, domain.Verdict{Action: domain.ActionQuarantine})
	if err != nil {
		t.Fatal(err)
	}
	pressed := actedIncident(t, db, -100123, 55, 7, domain.ActionDeleteMute, nil)
	actedIncident(t, db, -100123, 56, 7, domain.ActionDeleteMute, nil)
	if err := errors.Join(db.SetIncidentState(last, domain.StateDone), db.MarkIncidentEnforced(last, domain.ActionDeleteMute),
		db.Write(func(tx *sql.Tx) error {
			_, err := tx.Exec("UPDATE enforced_tokens SET created_at=created_at+3600")
			return err
		})); err != nil {
		t.Fatal(err)
	}
	port := &trustToastPort{Fake: fake.New()}
	h := NewHandler(port, db, map[int64]bool{7: true})
	if err := h.Handle(context.Background(), Callback{ID: "cb", Data: encode(ActLiftNoLearn, strconv.FormatInt(pressed, 10)), PresserID: 7}); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("card #%d", last); !strings.HasSuffix(port.answer, want) {
		t.Fatalf("toast %q, want it to name %s", port.answer, want)
	}
}

// An Enforce that got no answer may not have landed, so it does not make the
// old card the later one: its Lift must not lift a ban given in between.
func TestUnansweredEnforceKeepsCardOrder(t *testing.T) {
	for _, tries := range []int{1, 2} { // around the ban; with one, after it
		t.Run(fmt.Sprintf("tries=%d", tries), func(t *testing.T) {
			db := newMigrated(t)
			defer db.Close()
			at := func(query string, args ...any) {
				t.Helper()
				if err := db.Write(func(tx *sql.Tx) error { _, err := tx.Exec(query, args...); return err }); err != nil {
					t.Fatal(err)
				}
			}
			old, _, err := db.InsertPending(-100123, 55, 7, 0, true, domain.Verdict{Action: domain.ActionQuarantine})
			if err != nil {
				t.Fatal(err)
			}
			at("UPDATE incidents SET created_at=created_at-7200")
			if tries == 2 {
				if err := db.MarkSanctionUnknown(old, domain.ActionDeleteMute); err != nil {
					t.Fatal(err)
				}
				at("UPDATE enforced_tokens SET created_at=created_at-5400")
			}
			ban := actedIncident(t, db, -100123, 56, 7, domain.ActionBan, nil)
			at("UPDATE incidents SET created_at=created_at-3600 WHERE id=?", ban)
			if err := db.MarkSanctionUnknown(old, domain.ActionDeleteMute); err != nil {
				t.Fatal(err)
			}
			f := fake.New()
			h := NewHandler(f, db, map[int64]bool{7: true})
			if err := h.Handle(context.Background(), Callback{ID: "cb", Data: encode(ActLiftNoLearn, strconv.FormatInt(old, 10)), PresserID: 7}); err != nil {
				t.Fatal(err)
			}
			if slices.Contains(f.Calls(), "UnbanMember") || slices.Contains(f.Calls(), "UnrestrictMember") {
				t.Fatalf("lifted the later ban: %v", f.Calls())
			}
		})
	}
}
