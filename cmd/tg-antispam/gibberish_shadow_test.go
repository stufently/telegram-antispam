package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stufently/telegram-antispam/internal/config"
	"github.com/stufently/telegram-antispam/internal/detect"
	"github.com/stufently/telegram-antispam/internal/domain"
	"github.com/stufently/telegram-antispam/internal/llm"
	"github.com/stufently/telegram-antispam/internal/ops"
)

// gibberishJEV serves a JEV endpoint answering spam=spamP and, when asked,
// gibberish=0.87; it counts the requests that asked the gibberish question.
func gibberishJEV(t *testing.T, spamP float64) (*httptest.Server, func() int) {
	t.Helper()
	var mu sync.Mutex
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Questions map[string]json.RawMessage `json:"questions"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if _, ok := body.Questions["gibberish"]; ok {
			mu.Lock()
			asked++
			mu.Unlock()
			fmt.Fprintf(w, `{"answers":{"spam":{"type":"noul","noul":%g},"gibberish":{"type":"noul","noul":0.87}}}`, spamP)
			return
		}
		fmt.Fprintf(w, `{"answers":{"spam":{"type":"noul","noul":%g}}}`, spamP)
	}))
	return srv, func() int { mu.Lock(); defer mu.Unlock(); return asked }
}

type gibberishRecord struct {
	chat int64
	msg  int
	p    float64
}

func gibberishDecide(t *testing.T, srv *httptest.Server, threshold *float64) (func(domain.Message, bool) (domain.Verdict, bool), *ops.Registry, *[]gibberishRecord) {
	t.Helper()
	cfg := &config.Config{
		Action: domain.ActionDeleteMute,
		LLM: config.LLM{Policy: "any", Providers: []config.LLMProvider{{
			Kind: "jev", GibberishShadowThreshold: threshold,
		}}},
	}
	jev := llm.JEV{APIKey: "k", BaseURL: srv.URL, Client: srv.Client(), Threshold: 0.5, MaxSymbols: 100, Gibberish: threshold != nil}
	reg := ops.NewRegistry()
	stage := newLLMStage(cfg.LLM, []llm.Provider{jev}, reg, time.Second)
	stage.logf = func(string, ...any) {}
	var recorded []gibberishRecord
	stage.recordGibberish = func(chat int64, msg int, p float64) error {
		recorded = append(recorded, gibberishRecord{chat, msg, p})
		return nil
	}
	db := routingDB(t)
	cascade := detect.Cascade{
		Trust: db, TrustThreshold: 10, DefaultAction: domain.ActionDeleteMute,
		Bayes: bayesAdapter{db: db}, BayesEnabled: true, BayesBorderlineBand: .5, BayesVocabGuess: 100,
	}
	return newDecide(t.Context(), cfg, cascade, stage, reg), reg, &recorded
}

func gibberishSignals(v domain.Verdict) []domain.Signal {
	var out []domain.Signal
	for _, s := range v.Signals {
		if s.Name == llm.SignalJEVGibberish {
			out = append(out, s)
		}
	}
	return out
}

// The shadow labels both outcomes — a pass and an LLM verdict — and never
// changes either: a gibberish answer of 0.87 above the 0.50 threshold leaves
// a HAM vote a pass and adds nothing but the label to a SPAM verdict.
func TestGibberishShadowLabelsWithoutDeciding(t *testing.T) {
	threshold := 0.5
	msg := domain.Message{ChatID: -100, MessageID: 42, Text: "dsfg dfgh ewrt xczv", Sender: domain.Sender{Kind: domain.SenderUser, UserID: 7}}

	srv, asked := gibberishJEV(t, 0.1)
	defer srv.Close()
	decide, reg, recorded := gibberishDecide(t, srv, &threshold)
	v, hit := decide(msg, false)
	if hit {
		t.Fatalf("a high gibberish answer raised a verdict: %+v", v)
	}
	if sigs := gibberishSignals(v); len(sigs) != 1 || sigs[0].Detail != "p=0.87 threshold=0.50" {
		t.Fatalf("pass not labelled: %+v", v.Signals)
	}
	if asked() != 1 || len(*recorded) != 1 || (*recorded)[0] != (gibberishRecord{-100, 42, 0.87}) {
		t.Fatalf("asked=%d recorded=%+v", asked(), *recorded)
	}
	requireMetric(t, reg, `tg_antispam_jev_gibberish_shadow_total{result="above"} 1`)
	requireMetric(t, reg, `tg_antispam_llm_checks_total{result="ham"} 1`)

	spamSrv, _ := gibberishJEV(t, 0.9)
	defer spamSrv.Close()
	decide, _, _ = gibberishDecide(t, spamSrv, &threshold)
	v, hit = decide(msg, false)
	if !hit || v.Reason != llm.SignalLLM || v.Action != domain.ActionDeleteMute || v.ReviewOnly {
		t.Fatalf("LLM verdict changed: %+v hit=%v", v, hit)
	}
	if len(gibberishSignals(v)) != 1 || len(v.Signals) != 3 {
		t.Fatalf("verdict signals: %+v", v.Signals)
	}
}

// Off in config, or text carrying a metadata line: the question is not
// asked, nothing is labelled or kept.
func TestGibberishShadowNotAsked(t *testing.T) {
	threshold := 0.5
	plain := domain.Message{ChatID: -100, MessageID: 1, Text: "dsfg dfgh", Sender: domain.Sender{Kind: domain.SenderUser, UserID: 7}}
	forwarded := plain
	forwarded.MessageID, forwarded.Forwarded = 2, true
	for _, tc := range []struct {
		name      string
		threshold *float64
		msg       domain.Message
	}{
		{"off", nil, plain},
		{"metadata line", &threshold, forwarded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, asked := gibberishJEV(t, 0.1)
			defer srv.Close()
			decide, reg, recorded := gibberishDecide(t, srv, tc.threshold)
			v, _ := decide(tc.msg, false)
			if asked() != 0 || len(*recorded) != 0 || len(gibberishSignals(v)) != 0 {
				t.Fatalf("asked=%d recorded=%v signals=%v", asked(), *recorded, v.Signals)
			}
			if strings.Contains(stageMetrics(reg), "tg_antispam_jev_gibberish_shadow_total") {
				t.Fatalf("metric without a question:\n%s", stageMetrics(reg))
			}
		})
	}
}
