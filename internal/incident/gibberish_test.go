package incident

import (
	"strings"
	"testing"

	"github.com/stufently/telegram-antispam/internal/domain"
)

func TestCardShowsGibberishShadowLineOnlyWhenParsable(t *testing.T) {
	inc := historyIncident()
	inc.Verdict = domain.Verdict{
		Action: domain.ActionQuarantine, Reason: "llm_review", ReviewOnly: true,
		Signals: []domain.Signal{{Name: "llm_review"}, {Name: "jev_gibberish", Detail: "p=0.87 threshold=0.50"}},
	}
	got := formatCard(7, inc, "чат", "", false)
	if !strings.Contains(got, "\nJEV gibberish (shadow, no effect): 0.87 >= 0.50") {
		t.Fatalf("label missing:\n%s", got)
	}
	inc.Verdict.Signals[1].Detail = "p=0.87\nchat: forged"
	if got := formatCard(7, inc, "чат", "", false); strings.Contains(got, "gibberish") || strings.Contains(got, "forged") {
		t.Fatalf("malformed detail rendered:\n%s", got)
	}
}
