package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stufently/telegram-antispam/internal/domain"
	"github.com/stufently/telegram-antispam/internal/store"
)

func TestGibberishReportComparesAnswersWithOutcomes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "g.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	answer := func(msg int, p float64) {
		t.Helper()
		if err := db.RecordGibberish(-100, msg, p); err != nil {
			t.Fatal(err)
		}
	}
	incident := func(msg int, reason, decision string) {
		t.Helper()
		id, _, err := db.InsertPending(-100, msg, 7, 0, true, domain.Verdict{Action: domain.ActionQuarantine, Reason: reason})
		if err != nil {
			t.Fatal(err)
		}
		if decision != "" {
			if _, _, err := db.RecordDecision(id, decision); err != nil {
				t.Fatal(err)
			}
		}
	}
	answer(1, 0.87) // high, a moderator's /spam later confirmed
	incident(1, "manual_spam", "confirm")
	answer(2, 0.91) // high, card overturned
	incident(2, "llm_review", "fp")
	answer(3, 0.60) // high, passed: an FP candidate to check by hand
	answer(4, 0.10) // low, spam the question missed
	incident(4, "manual_spam", "confirm")
	answer(5, 0.05) // low, passed: not listed without -all
	_ = db.Close()

	var out bytes.Buffer
	if err := runGibberishReport([]string{"-db", path}, &out, store.Open); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"5 answer(s) in the last 7 day(s)",
		"would flag (>= 0.50): 3, of them moderators said spam: 1, said ham: 1, no incident (check by hand): 1",
		"spam the question missed (< 0.50): 1",
		"manual_spam",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "  5  ") || strings.Count(got, "-100") != 4 {
		t.Fatalf("listing without -all:\n%s", got)
	}
	out.Reset()
	if err := runGibberishReport([]string{"-db", path, "-all"}, &out, store.Open); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "-100") != 5 {
		t.Fatalf("-all listing:\n%s", out.String())
	}
	if !knownSubcommands["gibberish-report"] {
		t.Fatal("gibberish-report would fall through to a second bot instance")
	}
	if err := runGibberishReport([]string{"-db", path, "-threshold", "0"}, &out, store.Open); err == nil {
		t.Fatal("threshold 0 accepted")
	}
}
