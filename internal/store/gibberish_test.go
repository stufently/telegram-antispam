package store

import (
	"database/sql"
	"testing"
	"time"

	"github.com/stufently/telegram-antispam/internal/domain"
)

func TestGibberishObservationsJoinIncidentsAndPrune(t *testing.T) {
	db := newUndoDB(t)
	if err := db.RecordGibberish(-100, 1, 0.9); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordGibberish(-100, 2, 0.1); err != nil {
		t.Fatal(err)
	}
	// An edit judged again replaces the first answer.
	if err := db.RecordGibberish(-100, 2, 0.2); err != nil {
		t.Fatal(err)
	}
	id, _, err := db.InsertPending(-100, 1, 7, 0, true, domain.Verdict{Action: domain.ActionQuarantine, Reason: "manual_spam"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.RecordDecision(id, "confirm"); err != nil {
		t.Fatal(err)
	}
	got, err := db.GibberishObservations(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("rows = %+v", got)
	}
	byMsg := map[int]GibberishObservation{got[0].MessageID: got[0], got[1].MessageID: got[1]}
	if o := byMsg[1]; o.IncidentID != id || o.Score != 0.9 || o.Decision != "confirm" || o.Reason != "manual_spam" || !o.DryRun {
		t.Fatalf("joined row = %+v", o)
	}
	if o := byMsg[2]; o.IncidentID != 0 || o.Score != 0.2 || o.Decision != "" {
		t.Fatalf("plain row = %+v", o)
	}
	if err := db.Write(func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE jev_gibberish SET created_at = strftime('%s','now') - 172800 WHERE message_id = 1")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := db.PruneGibberish(0); err != nil || n != 0 {
		t.Fatalf("prune(0) = %d, %v", n, err)
	}
	if n, err := db.PruneGibberish(24 * time.Hour); err != nil || n != 1 {
		t.Fatalf("prune = %d, %v; want 1", n, err)
	}
	if got, _ := db.GibberishObservations(0); len(got) != 1 || got[0].MessageID != 2 {
		t.Fatalf("after prune: %+v", got)
	}
}
