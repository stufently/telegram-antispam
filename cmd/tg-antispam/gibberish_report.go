package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"text/tabwriter"
	"time"

	"github.com/stufently/telegram-antispam/internal/store"
)

// runGibberishReport implements `gibberish-report`: the JEV gibberish
// shadow's answers against what happened to the same message — passed, or an
// incident (raised by the detector or by a moderator's /spam) and the
// moderators' decision on it. Read only; ids and numbers only.
//
// `kubectl exec deploy/tg-antispam -- /tg-antispam gibberish-report -days 7`
func runGibberishReport(args []string, out io.Writer, open func(string) (*store.DB, error)) (err error) {
	fs := flag.NewFlagSet("gibberish-report", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dbPath := fs.String("db", os.Getenv("DB_PATH"), "path to the database (default $DB_PATH)")
	days := fs.Int("days", 7, "report answers from the last N days (they are kept 30)")
	cut := fs.Float64("threshold", 0.5, "probability at or above which the question counts as saying \"gibberish\"")
	all := fs.Bool("all", false, "list every answer, not only those at or above the threshold or with an incident")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dbPath == "" {
		return errors.New("no database path: pass -db or set DB_PATH")
	}
	if *days <= 0 || *cut <= 0 || *cut > 1 {
		return errors.New("-days must be positive and -threshold in (0, 1]")
	}
	if _, statErr := os.Stat(*dbPath); statErr != nil {
		return fmt.Errorf("database %s: %w", *dbPath, statErr)
	}
	db, err := open(*dbPath)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := db.Close(); err == nil {
			err = cerr
		}
	}()
	since := time.Now().Add(-time.Duration(*days) * 24 * time.Hour).Unix()
	rows, err := db.GibberishObservations(since)
	if err != nil {
		return err
	}
	writeGibberishReport(out, rows, *days, *cut, *all)
	return nil
}

// gibberishOutcome classifies what happened to the message: "passed" (no
// incident), a moderator's answer (a button, an Enforce press, a /spam), or
// "auto" — the bot sanctioned on its own and nobody has answered the card,
// which is the detector's opinion, not a confirmation.
func gibberishOutcome(o store.GibberishObservation) (class, decision string) {
	switch {
	case o.IncidentID == 0:
		return "passed", "-"
	case o.Decision != "":
		return decisionClass(o.Decision), o.Decision
	case o.Reason == "manual_spam" || o.Reason == "manual_ban":
		return "spam", o.Reason
	case o.Enforced:
		return "spam", "enforced"
	case effectiveDecision(store.SignalIncident{State: o.State, DryRun: o.DryRun}) == "enforced":
		return "auto", "auto-sanctioned"
	default:
		return "undecided", "-"
	}
}

type gibberishTally struct{ spam, ham, undecided, auto, passed, other int }

func (t *gibberishTally) add(class string) {
	switch class {
	case "spam":
		t.spam++
	case "ham":
		t.ham++
	case "undecided":
		t.undecided++
	case "auto":
		t.auto++
	case "passed":
		t.passed++
	default:
		t.other++
	}
}

func writeGibberishReport(out io.Writer, rows []store.GibberishObservation, days int, cut float64, all bool) {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "created_utc\tchat\tmsg\tgibberish\tincident\treason\tdecision")
	var high, low gibberishTally
	for _, o := range rows {
		class, decision := gibberishOutcome(o)
		if o.Score >= cut {
			high.add(class)
		} else {
			low.add(class)
		}
		if !all && o.Score < cut && o.IncidentID == 0 {
			continue
		}
		incident, reason := "-", "-"
		if o.IncidentID != 0 {
			incident = fmt.Sprint(o.IncidentID)
			if o.Reason != "" {
				reason = o.Reason
			}
		}
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%d\t%.2f\t%s\t%s\t%s\n",
			time.Unix(o.CreatedAt, 0).UTC().Format("2006-01-02 15:04"), o.ChatID, o.MessageID, o.Score, incident, reason, decision)
	}
	_ = tw.Flush()
	_, _ = fmt.Fprintf(out, "\n%d answer(s) in the last %d day(s)\n", len(rows), days)
	tw = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "bucket\tspam\tham\tundecided\tauto\tpassed\tother")
	_, _ = fmt.Fprintf(tw, "gibberish >= %.2f\t%d\t%d\t%d\t%d\t%d\t%d\n", cut, high.spam, high.ham, high.undecided, high.auto, high.passed, high.other)
	_, _ = fmt.Fprintf(tw, "gibberish < %.2f\t%d\t%d\t%d\t%d\t%d\t%d\n", cut, low.spam, low.ham, low.undecided, low.auto, low.passed, low.other)
	_ = tw.Flush()
	_, _ = fmt.Fprintf(out, "would flag (>= %.2f): %d, of them moderators said spam: %d, said ham: %d, no incident (check by hand): %d\n",
		cut, high.spam+high.ham+high.undecided+high.auto+high.passed+high.other, high.spam, high.ham, high.passed)
	_, _ = fmt.Fprintf(out, "spam the question missed (< %.2f): %d\n", cut, low.spam)
}
