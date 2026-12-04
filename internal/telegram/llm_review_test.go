package telegram_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stufently/telegram-antispam/internal/admin"
	"github.com/stufently/telegram-antispam/internal/config"
	"github.com/stufently/telegram-antispam/internal/domain"
	"github.com/stufently/telegram-antispam/internal/incident"
	"github.com/stufently/telegram-antispam/internal/llm"
	"github.com/stufently/telegram-antispam/internal/store"
	"github.com/stufently/telegram-antispam/internal/telegram"
	"github.com/stufently/telegram-antispam/internal/telegram/fake"
)

func TestLLMReviewVerdictCardWithoutSanction(t *testing.T) {
	const chatID, messageID, userID, adminChatID = -100123, 55, 7, 999
	const text = "private text marker"
	for _, tc := range []struct {
		name, verdictLabel string
		review             bool
	}{
		{"split vote", "review only", true},
		{"unanimous spam", "applying delete_mute", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.Migrate(); err != nil {
				t.Fatal(err)
			}
			f := fake.New()
			f.SendAdminID = 5
			cfg := config.NewStore(&config.Config{
				AdminChatID: adminChatID,
				Action:      domain.ActionDeleteMute,
				Chats:       config.ChatsPolicy{Mode: "auto", StartInDryRun: boolPtr(false)},
			})
			seq := telegram.NewSequencer()
			machine := incident.New(f, db, adminChatID)
			machine.SetButtons(admin.Buttons)
			h := telegram.NewHandler(db, seq, cfg, machine)
			h.SetDecide(func(domain.Message) (domain.Verdict, bool) {
				out := llm.Outcome{
					Spam: !tc.review, Review: tc.review,
					Votes: []llm.Vote{
						{Provider: "openai", OK: true, Spam: !tc.review},
						{Provider: "jev", OK: true, Spam: true},
					},
				}
				return out.Verdict(domain.ActionDeleteMute)
			})
			h.OnMessage(context.Background(), 1, domain.Message{
				ChatID: chatID, MessageID: messageID, Text: text,
				Sender: domain.Sender{UserID: userID, Kind: domain.SenderUser},
			})
			seq.Wait()

			calls := f.Calls()
			if !slices.Contains(calls, "CopyMessages") || !slices.Contains(calls, "SendAdmin") {
				t.Fatalf("evidence or card missing: %v", calls)
			}
			for _, op := range []string{"RestrictMember", "DeleteMessages"} {
				if slices.Contains(calls, op) == tc.review {
					t.Fatalf("unexpected %s for review=%v: %v", op, tc.review, calls)
				}
			}
			for _, op := range []string{"BanMember", "BanSenderChat"} {
				if slices.Contains(calls, op) {
					t.Fatalf("unexpected %s: %v", op, calls)
				}
			}
			card := f.LastAdmin
			if !strings.Contains(card.Text, "jev=spam") || !strings.Contains(card.Text, tc.verdictLabel) {
				t.Fatalf("unexpected card: %q", card.Text)
			}
			enforce := false
			for _, row := range card.Buttons {
				for _, button := range row {
					if button.Text == "Spam: enforce now" {
						enforce = true
					}
				}
			}
			if enforce != tc.review {
				t.Fatalf("enforce button = %v for review=%v", enforce, tc.review)
			}

			var raw string
			var dryRun bool
			if err := db.Read().QueryRow(`
SELECT a.signals, i.dry_run
FROM audit a JOIN incidents i ON i.id=a.incident_id
WHERE i.chat_id=? AND i.message_id=?`, chatID, messageID).Scan(&raw, &dryRun); err != nil {
				t.Fatal(err)
			}
			var signals []domain.Signal
			if err := json.Unmarshal([]byte(raw), &signals); err != nil {
				t.Fatal(err)
			}
			hasVotes := slices.ContainsFunc(signals, func(sig domain.Signal) bool {
				return sig.Name == "llm_votes" && strings.Contains(sig.Detail, `"provider":"jev"`)
			})
			if dryRun != tc.review || !hasVotes || strings.Contains(raw, text) {
				t.Fatalf("audit signals = %s, dryRun = %v", raw, dryRun)
			}
		})
	}
}

func TestReviewOnlyNotEscalatedOnRedelivery(t *testing.T) {
	db, port := followUpLLMReview(t, false, nil)
	if calls := port.Calls(); slices.Contains(calls, "RestrictMember") || slices.Contains(calls, "DeleteMessages") {
		t.Fatalf("redelivery applied moderation: %v", calls)
	}
	if !strings.Contains(port.LastAdmin.Text, "review only") {
		t.Fatalf("redelivery replaced the review card: %q", port.LastAdmin.Text)
	}
	_, row := llmReviewAudit(t, db, `[{"provider":"openai","vote":"ham"},{"provider":"jev","vote":"spam"}]`)
	if row.Action != domain.ActionQuarantine || !row.DryRun {
		t.Fatalf("redelivery promoted the stored review: %+v", row)
	}
}

func TestReviewOnlyEscalatesOnEdit(t *testing.T) {
	db, port := followUpLLMReview(t, true, nil)
	if calls := port.Calls(); !slices.Contains(calls, "RestrictMember") || !slices.Contains(calls, "DeleteMessages") {
		t.Fatalf("edit did not apply moderation: %v", calls)
	}
	_, row := llmReviewAudit(t, db, unanimousLLMVotes)
	if !row.Sanctioned() || row.Action != domain.ActionDeleteMute || row.DryRun {
		t.Fatalf("edit did not promote the stored review: %+v", row)
	}
}

func TestLLMVotesRecordedWhenSanctionFails(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		state domain.IncidentState
	}{
		{"refused", telegram.ErrRefused, domain.StateNotActed},
		{"timeout", context.DeadlineExceeded, domain.StateSanctionUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, port := followUpLLMReview(t, true, tc.err)
			if !slices.Contains(port.Calls(), "RestrictMember") || !strings.Contains(port.LastAdmin.Text, "llm votes: openai=spam jev=spam") {
				t.Fatalf("expected the new card and attempted sanction, card=%q calls=%v", port.LastAdmin.Text, port.Calls())
			}
			votes, row := llmReviewAudit(t, db, unanimousLLMVotes)
			if row.State != tc.state || votes.Decision != "" {
				t.Fatalf("failed sanction state=%s decision=%q, want %s and a released claim", row.State, votes.Decision, tc.state)
			}
			if tc.state == domain.StateNotActed && (row.Action != domain.ActionQuarantine || !row.DryRun) {
				t.Fatalf("refusal changed the review marker: %+v", row)
			}
		})
	}
}

const unanimousLLMVotes = `[{"provider":"openai","vote":"spam"},{"provider":"jev","vote":"spam"}]`

func followUpLLMReview(t *testing.T, edited bool, sanctionErr error) (*store.DB, *fake.Fake) {
	t.Helper()
	const chat, adminChat = -100123, 999
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	port := fake.New()
	port.SendAdminID, port.RestrictErr = 5, sanctionErr
	cfg := config.NewStore(&config.Config{
		AdminChatID: adminChat,
		Action:      domain.ActionDeleteMute,
		Chats:       config.ChatsPolicy{Mode: "auto", StartInDryRun: boolPtr(false)},
	})
	seq := telegram.NewSequencer()
	handler := telegram.NewHandler(db, seq, cfg, incident.New(port, db, adminChat))
	decide := func(review bool) (domain.Verdict, bool) {
		out := llm.Outcome{Review: review, Spam: !review, Votes: []llm.Vote{
			{Provider: "openai", OK: true, Spam: !review},
			{Provider: "jev", OK: true, Spam: true},
		}}
		return out.Verdict(domain.ActionDeleteMute)
	}
	seen := 0
	handler.SetDecide(func(domain.Message) (domain.Verdict, bool) {
		seen++
		return decide(seen == 1)
	})
	handler.SetEditedDecide(func(domain.Message) (domain.Verdict, bool) { return decide(false) })

	message := domain.Message{
		ChatID: chat, MessageID: 55, Text: "original text",
		Sender: domain.Sender{UserID: 7, Kind: domain.SenderUser},
	}
	handler.OnMessage(t.Context(), 1, message)
	if edited {
		message.Text = "edited text"
		handler.OnEditedMessage(t.Context(), 2, message)
	} else {
		handler.OnMessage(t.Context(), 2, message)
	}
	seq.Wait()
	return db, port
}

func llmReviewAudit(t *testing.T, db *store.DB, wantVotes string) (store.SignalIncident, store.IncidentRow) {
	t.Helper()
	rows, err := db.IncidentsWithSignal("llm_votes", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Detail != wantVotes {
		t.Fatalf("audit votes = %+v, want one incident with %s", rows, wantVotes)
	}
	row, err := db.GetIncident(rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	return rows[0], row
}
