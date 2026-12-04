package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/stufently/telegram-antispam/internal/admin"
	"github.com/stufently/telegram-antispam/internal/config"
	"github.com/stufently/telegram-antispam/internal/detect"
	"github.com/stufently/telegram-antispam/internal/domain"
	"github.com/stufently/telegram-antispam/internal/incident"
	"github.com/stufently/telegram-antispam/internal/llm"
	"github.com/stufently/telegram-antispam/internal/ops"
	"github.com/stufently/telegram-antispam/internal/telegram/fake"
)

func TestWiringTrustThresholdAndLLMAction(t *testing.T) {
	const chat, user, operator, adminChat = -100, 7, 9, 999
	threshold := 13
	cfg := &config.Config{
		AdminChatID: adminChat,
		Chats:       config.ChatsPolicy{Operators: []int64{operator}},
		Action:      domain.ActionBan,
		Detection:   config.Detection{TrustThreshold: &threshold},
		LLM:         config.LLM{Policy: "consensus", Providers: []config.LLMProvider{{}}},
	}
	db := routingDB(t)
	port := fake.New()
	machine := incident.New(port, db, adminChat)
	scope := bayesScopeResolver(cfg)
	h := newAdminHandler(port, db, cfg, config.NewStore(cfg), machine, scope)
	reg := ops.NewRegistry()
	stage := newLLMStage(cfg.LLM, []llm.Provider{stageFake{name: "jev", spam: true}}, reg, time.Second)
	stage.logf = func(string, ...any) {}
	cascade := detect.Cascade{
		Trust: db, TrustThreshold: threshold, DefaultAction: domain.ActionDeleteMute,
		Bayes: bayesAdapter{db: db}, BayesEnabled: true, BayesBorderlineBand: .5, BayesVocabGuess: 100,
	}
	decide := newDecide(t.Context(), cfg, cascade, stage, reg)
	msg := domain.Message{
		ChatID: chat, MessageID: 42, Text: "ordinary message",
		Sender: domain.Sender{Kind: domain.SenderUser, UserID: user},
	}
	verdict, hit := decide(msg, false)
	if !hit || verdict.Reason != "llm" || verdict.Action != domain.ActionBan {
		t.Fatalf("configured ban should be used for LLM spam, got %+v, hit=%v", verdict, hit)
	}
	requireMetric(t, reg, `tg_antispam_incidents_total{action="ban"} 1`)
	id, _, err := db.InsertPending(chat, msg.MessageID, user, 0, true, verdict)
	if err != nil {
		t.Fatal(err)
	}
	cb := admin.Callback{ID: "fp", Data: fmt.Sprintf("fp:%d", id), PresserID: operator}
	if err := h.Handle(t.Context(), cb); err != nil {
		t.Fatal(err)
	}
	if count, err := db.TrustCount(chat, user); err != nil || count != threshold {
		t.Fatalf("configured trust threshold %d did not reach callback: count=%d err=%v", threshold, count, err)
	}
	msg.MessageID++
	if verdict, hit := decide(msg, false); hit {
		t.Fatalf("trusted author still triggered a verdict: %+v", verdict)
	}
	requireMetric(t, reg, `tg_antispam_llm_checks_total{result="spam"} 1`)
}
