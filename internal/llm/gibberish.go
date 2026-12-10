package llm

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/stufently/telegram-antispam/internal/domain"
)

// SignalJEVGibberish is the audit/card signal carrying JEV's answer to the
// shadow gibberish question. Observation only: no stage, policy or
// enforcement path reads it.
const SignalJEVGibberish = "jev_gibberish"

// GibberishSignal renders one answer and the configured label threshold.
func GibberishSignal(p, threshold float64) domain.Signal {
	return domain.Signal{Name: SignalJEVGibberish, Detail: fmt.Sprintf("p=%.2f threshold=%.2f", p, threshold)}
}

// ParseGibberishDetail reverses GibberishSignal's detail.
func ParseGibberishDetail(detail string) (p, threshold float64, ok bool) {
	var seenP, seenT bool
	for _, field := range strings.Fields(detail) {
		k, v, cut := strings.Cut(field, "=")
		if !cut {
			return 0, 0, false
		}
		x, err := strconv.ParseFloat(v, 64)
		if err != nil || math.IsNaN(x) || x < 0 || x > 1 {
			return 0, 0, false
		}
		switch {
		case k == "p" && !seenP:
			p, seenP = x, true
		case k == "threshold" && !seenT:
			threshold, seenT = x, true
		default:
			return 0, 0, false
		}
	}
	return p, threshold, seenP && seenT
}

// GibberishCardLine is the admin card's line for the signal.
func GibberishCardLine(detail string) (string, bool) {
	p, threshold, ok := ParseGibberishDetail(detail)
	if !ok {
		return "", false
	}
	cmp := "<"
	if p >= threshold {
		cmp = ">="
	}
	return fmt.Sprintf("JEV gibberish (shadow, no effect): %.2f %s %.2f", p, cmp, threshold), true
}
