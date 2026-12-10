package store

import (
	"database/sql"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stufently/telegram-antispam/internal/domain"
)

// The Enforce snapshot survives the retention prune that removes the card's
// tokens.
func TestEnforcedTokensOutlivePrune(t *testing.T) {
	db := newUndoDB(t)
	id, _, err := db.InsertPending(-100, 1, 7, 0, true, domain.Verdict{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveIncidentTokens(id, []string{"a", "b"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEnforcedTokens(id, []string{"a", "b"}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(func(tx *sql.Tx) error {
		if _, err := tx.Exec("UPDATE incident_tokens SET created_at = strftime('%s','now') - 172800"); err != nil {
			return err
		}
		_, err := tx.Exec("UPDATE enforced_tokens SET created_at = strftime('%s','now') - 172800")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := db.PruneIncidentTokens(24 * time.Hour); err != nil || n != 1 {
		t.Fatalf("prune = %d, %v; want 1, nil", n, err)
	}
	got, ok, err := db.GetEnforcedTokens(id)
	if err != nil || !ok || len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("snapshot after prune = %v ok=%v err=%v, want [a b]", got, ok, err)
	}
	if err := db.DeleteEnforcedTokens(id); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.GetEnforcedTokens(id); err != nil || ok {
		t.Fatalf("deleted snapshot still read: ok=%v err=%v", ok, err)
	}
	if err := db.SaveEnforcedTokens(id, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := db.GetEnforcedTokens(id); ok {
		t.Fatal("an empty token list wrote a snapshot")
	}
}

// A database from before the snapshot table: the migration copies the tokens
// of incidents an Enforce press recorded and nobody decided since, and only
// those. A later Migrate does not copy again.
func TestMigrateBackfillsPendingEnforceSnapshots(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	enforced, _, err := db.InsertPending(-100, 1, 7, 0, true, domain.Verdict{})
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := db.InsertPending(-100, 2, 7, 0, true, domain.Verdict{})
	if err != nil {
		t.Fatal(err)
	}
	// Enforced, then Confirm spam whose training failed: its tokens remain,
	// but the incident is decided and must not get a snapshot.
	decided, _, err := db.InsertPending(-100, 3, 7, 0, true, domain.Verdict{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.InsertSample("incident", "enf", "user", strconv.FormatInt(decided, 10)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.RecordDecision(decided, "confirm"); err != nil {
		t.Fatal(err)
	}
	for id, toks := range map[int64][]string{enforced: {"casino"}, plain: {"hello"}, decided: {"bonus"}} {
		if err := db.SaveIncidentTokens(id, toks); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.InsertSample("incident", "enf", "user", strconv.FormatInt(enforced, 10)); err != nil {
		t.Fatal(err)
	}
	// Roll the schema back to before the table existed.
	if err := db.Write(func(tx *sql.Tx) error {
		_, err := tx.Exec("DROP TABLE enforced_tokens")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := db.GetEnforcedTokens(enforced); err != nil || !ok || len(got) != 1 || got[0] != "casino" {
		t.Fatalf("enforced incident snapshot = %v ok=%v err=%v", got, ok, err)
	}
	if _, ok, err := db.GetEnforcedTokens(decided); err != nil || ok {
		t.Fatalf("decided incident got a snapshot: ok=%v err=%v", ok, err)
	}
	if _, ok, err := db.GetEnforcedTokens(plain); err != nil || ok {
		t.Fatalf("incident without Enforce got a snapshot: ok=%v err=%v", ok, err)
	}
	// A decision deleted the snapshot; the next start must not bring it back.
	if err := db.DeleteEnforcedTokens(enforced); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := db.GetEnforcedTokens(enforced); ok {
		t.Fatal("a second Migrate resurrected a deleted snapshot")
	}
}
