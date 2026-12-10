package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// jevGibberishServer answers with the given raw "answers" object and records
// the questions each request asked.
func jevGibberishServer(t *testing.T, answers string, asked *[][]string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Questions map[string]struct {
				Type         string            `json:"type"`
				Instructions string            `json:"instructions"`
				Criteria     map[string]string `json:"criteria"`
			} `json:"questions"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		var ids []string
		for id, q := range body.Questions {
			ids = append(ids, id)
			if id == jevGibberishQuestionID && (q.Type != "noul" || q.Instructions != jevGibberishQuestion ||
				q.Criteria["true"] != jevGibberishCriteriaTrue || q.Criteria["false"] != jevGibberishCriteriaFalse) {
				t.Errorf("gibberish question not upstream's wording: %+v", q)
			}
		}
		*asked = append(*asked, ids)
		fmt.Fprintf(w, `{"answers":%s}`, answers)
	}))
}

// The question is asked only when both the provider and the call allow it,
// its answer comes back beside the spam probability, and it never changes
// the spam vote — not when it is high, and not when it is broken.
func TestJEVGibberishShadow(t *testing.T) {
	const good = `{"spam":{"type":"noul","noul":0.1},"gibberish":{"type":"noul","noul":0.87}}`
	for _, tc := range []struct {
		name      string
		enabled   bool
		allowed   bool
		answers   string
		wantAsked bool
		wantGib   *float64
	}{
		{"off in config", false, true, good, false, nil},
		{"withheld by the call", true, false, good, false, nil},
		{"asked and answered", true, true, good, true, ptr(0.87)},
		{"answer missing", true, true, `{"spam":{"type":"noul","noul":0.1}}`, true, nil},
		{"answer out of range", true, true, `{"spam":{"type":"noul","noul":0.1},"gibberish":{"type":"noul","noul":1.5}}`, true, nil},
		{"answer not a number", true, true, `{"spam":{"type":"noul","noul":0.1},"gibberish":{"type":"noul","noul":"0.9"}}`, true, nil},
		{"answer wrong type", true, true, `{"spam":{"type":"noul","noul":0.1},"gibberish":{"type":"bool","noul":0.9}}`, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked [][]string
			srv := jevGibberishServer(t, tc.answers, &asked)
			defer srv.Close()
			p := JEV{APIKey: "k", BaseURL: srv.URL, Client: srv.Client(), Threshold: 0.5, MaxSymbols: 100, Gibberish: tc.enabled}
			ctx := context.Background()
			if tc.allowed {
				ctx = WithGibberishQuestion(ctx)
			}
			out := Judge{Providers: []Provider{p}, Policy: PolicyAny}.Adjudicate(ctx, "dsfg dfgh ewrt", "")
			if len(asked) != 1 || (len(asked[0]) == 2) != tc.wantAsked {
				t.Fatalf("questions asked: %v, want gibberish=%v", asked, tc.wantAsked)
			}
			v := out.Votes[0]
			if !v.OK || v.Spam || out.Spam || v.Score == nil || *v.Score != 0.1 {
				t.Fatalf("the shadow changed the spam vote: %+v spam=%v", v, out.Spam)
			}
			g, ok := out.Gibberish()
			if (tc.wantGib == nil) == ok || (ok && g != *tc.wantGib) {
				t.Fatalf("gibberish = %v, %v; want %v", g, ok, tc.wantGib)
			}
			if EncodeVotes(out.Votes) != `[{"provider":"jev","vote":"ham","score":0.1}]` {
				t.Fatalf("llm_votes changed: %s", EncodeVotes(out.Votes))
			}
		})
	}
}

// A failed spam answer is a failed vote whatever the gibberish answer says.
func TestJEVGibberishWithFailedSpamAnswer(t *testing.T) {
	var asked [][]string
	srv := jevGibberishServer(t, `{"gibberish":{"type":"noul","noul":0.9}}`, &asked)
	defer srv.Close()
	p := JEV{APIKey: "k", BaseURL: srv.URL, Client: srv.Client(), Threshold: 0.5, MaxSymbols: 100, Gibberish: true}
	out := Judge{Providers: []Provider{p}, Policy: PolicyAny}.Adjudicate(WithGibberishQuestion(context.Background()), "x", "")
	if out.Votes[0].OK || out.Failed != 1 {
		t.Fatalf("vote: %+v", out.Votes[0])
	}
	if _, ok := out.Gibberish(); ok {
		t.Fatal("gibberish reported from a failed call")
	}
}

func ptr(v float64) *float64 { return &v }

func TestGibberishSignalRoundTrip(t *testing.T) {
	sig := GibberishSignal(0.874, 0.5)
	if sig.Name != "jev_gibberish" || sig.Detail != "p=0.87 threshold=0.50" {
		t.Fatalf("signal %+v", sig)
	}
	if line, ok := GibberishCardLine(sig.Detail); !ok || line != "JEV gibberish (shadow, no effect): 0.87 >= 0.50" {
		t.Fatalf("card line %q %v", line, ok)
	}
	if line, ok := GibberishCardLine(GibberishSignal(0.12, 0.5).Detail); !ok || line != "JEV gibberish (shadow, no effect): 0.12 < 0.50" {
		t.Fatalf("card line %q %v", line, ok)
	}
	for _, bad := range []string{"", "p=0.5", "p=x threshold=0.5", "p=1.5 threshold=0.5", "p=0.5 threshold=0.5 p=0.6", "q=1 p=0.5 threshold=0.5"} {
		if _, ok := GibberishCardLine(bad); ok {
			t.Fatalf("%q parsed", bad)
		}
	}
}
