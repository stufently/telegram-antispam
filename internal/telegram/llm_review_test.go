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
