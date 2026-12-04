package store

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stufently/telegram-antispam/internal/detect"
	"github.com/stufently/telegram-antispam/internal/domain"
)

// Compile-time assertion that *DB satisfies detect.TrustSource. This lives
// in a _test.go file (not production code) so internal/store's non-test
// build never depends on internal/detect — only detect.TrustSource's shape
// is checked here, and wiring code elsewhere passes *store.DB where a
// detect.TrustSource is expected.
var _ detect.TrustSource = (*DB)(nil)

func TestGrantTrustSignalDeduplicated(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()
	const chat, user = -100, 7
	id, _, err := db.InsertPending(chat, 42, user, 0, false, domain.Verdict{})
	if err != nil {
		t.Fatal(err)
	}
	for _, threshold := range []int{5, 6} {
		if granted, err := db.GrantTrustAfterFalsePositive(id, chat, user, threshold); err != nil || !granted {
			t.Fatalf("grant to %d = %v, %v", threshold, granted, err)
		}
	}
	var raw string
	if err := db.Read().QueryRow("SELECT signals FROM audit WHERE incident_id=?", id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var signals []domain.Signal
	if err := json.Unmarshal([]byte(raw), &signals); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(signals, []domain.Signal{{Name: "trust_granted", Detail: "false_positive"}}) {
		t.Fatalf("expected one grant signal, got %s", raw)
	}
}

func TestGrantTrustAfterFalsePositive(t *testing.T) {
	const chatID = int64(-100)
	for _, tc := range []struct {
		name                               string
		userID                             int64
		before, threshold, after, userRows int
		granted                            bool
	}{
		{"existing user", 7, 1, 5, 5, 1, true},
		{"new user", 7, 0, 5, 5, 1, true},
		{"already trusted", 7, 6, 5, 6, 1, false},
		{"disabled", 7, 0, 0, 0, 0, false},
		{"no user", 0, 0, 5, 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newMigrated(t)
			defer db.Close()
			for range tc.before {
				if _, err := db.BumpTrust(chatID, tc.userID); err != nil {
					t.Fatal(err)
				}
			}
			original := domain.Signal{Name: "llm"}
			id, _, err := db.InsertPending(chatID, 42, tc.userID, 0, false, domain.Verdict{Signals: []domain.Signal{original}})
			if err != nil {
				t.Fatal(err)
			}
			if got, err := db.GrantTrustAfterFalsePositive(id, chatID, tc.userID, tc.threshold); err != nil || got != tc.granted {
				t.Fatalf("first grant = %v, %v, want %v", got, err, tc.granted)
			}
			if got, err := db.GrantTrustAfterFalsePositive(id, chatID, tc.userID, tc.threshold); err != nil || got {
				t.Fatalf("second grant = %v, %v, want no change", got, err)
			}
			if count, err := db.TrustCount(chatID, tc.userID); err != nil || count != tc.after {
				t.Fatalf("trust count = %d, %v, want %d", count, err, tc.after)
			}
			var rows int
			if err := db.Read().QueryRow("SELECT COUNT(*) FROM users").Scan(&rows); err != nil || rows != tc.userRows {
				t.Fatalf("users rows = %d, %v, want %d", rows, err, tc.userRows)
			}
			var raw string
			if err := db.Read().QueryRow("SELECT signals FROM audit WHERE incident_id=?", id).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var signals []domain.Signal
			if err := json.Unmarshal([]byte(raw), &signals); err != nil {
				t.Fatal(err)
			}
			want := []domain.Signal{original}
			if tc.granted {
				want = append(want, domain.Signal{Name: "trust_granted", Detail: "false_positive"})
			}
			if !slices.Equal(signals, want) {
				t.Fatalf("audit signals = %s, want %+v", raw, want)
			}
		})
	}

	t.Run("missing audit rolls back grant", func(t *testing.T) {
		db := newMigrated(t)
		defer db.Close()
		if got, err := db.GrantTrustAfterFalsePositive(1, chatID, 7, 5); err == nil || got {
			t.Fatalf("grant without audit row = %v, %v, want an error", got, err)
		}
		if count, err := db.TrustCount(chatID, 7); err != nil || count != 0 {
			t.Fatalf("trust count after rollback = %d, %v", count, err)
		}
	})
}

func TestBumpTrustIncrementsAndReturnsCount(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	count, err := db.BumpTrust(-100123, 555)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("count = %d, want 1", count)
	}

	count, err = db.BumpTrust(-100123, 555)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("count = %d, want 2", count)
	}
}

func TestBumpTrustIsPerChatUser(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	if _, err := db.BumpTrust(-100123, 555); err != nil {
		t.Fatal(err)
	}
	count, err := db.BumpTrust(-100999, 555)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("count for different chat = %d, want 1 (should not share counter)", count)
	}
}

func TestTrustCountReadsBackBumped(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	if _, err := db.BumpTrust(-100123, 555); err != nil {
		t.Fatal(err)
	}
	if _, err := db.BumpTrust(-100123, 555); err != nil {
		t.Fatal(err)
	}
	if _, err := db.BumpTrust(-100123, 555); err != nil {
		t.Fatal(err)
	}

	count, err := db.TrustCount(-100123, 555)
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("count = %d, want 3", count)
	}
}

func TestTrustCountDefaultsToZeroForUnknownUser(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	count, err := db.TrustCount(-100123, 999)
	if err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("count = %d, want 0", count)
	}
}

// TestMigrateAddsMeaningfulCountToPreexistingUsersTable ensures Migrate can be
// run against a users table that predates the meaningful_count column (i.e.
// one created by an older schema without it) and backfills the column via a
// guarded ALTER TABLE, without erroring on a subsequent Migrate call.
func TestMigrateAddsMeaningfulCountToPreexistingUsersTable(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Simulate a pre-M3 DB: create a users table without meaningful_count.
	if err := db.Write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`CREATE TABLE users (
			chat_id INTEGER NOT NULL,
			user_id INTEGER NOT NULL,
			PRIMARY KEY(chat_id, user_id)
		)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	if err := db.Migrate(); err != nil {
		t.Fatalf("migrate on pre-existing users table failed: %v", err)
	}
	if err := db.Migrate(); err != nil {
		t.Fatalf("second migrate failed: %v", err)
	}

	// meaningful_count must now be usable.
	count, err := db.BumpTrust(-100123, 555)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("count = %d, want 1", count)
	}
}

func TestBumpTrustDistinctIgnoresRepeats(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	const fp = "fingerprint-of-privet"
	count, bumped, err := db.BumpTrustDistinct(-100, 7, fp, 5)
	if err != nil || !bumped || count != 1 {
		t.Fatalf("first message: count=%d bumped=%v err=%v", count, bumped, err)
	}
	// The same message four more times: a spammer warming up an account.
	for i := 0; i < 4; i++ {
		count, bumped, err = db.BumpTrustDistinct(-100, 7, fp, 5)
		if err != nil {
			t.Fatal(err)
		}
		if bumped {
			t.Fatal("repeating one message must not earn trust")
		}
	}
	if count != 1 {
		t.Fatalf("count = %d after five identical messages, want 1", count)
	}

	// A different message does count.
	count, bumped, err = db.BumpTrustDistinct(-100, 7, "fingerprint-of-something-else", 5)
	if err != nil || !bumped || count != 2 {
		t.Fatalf("second distinct message: count=%d bumped=%v err=%v", count, bumped, err)
	}
}

func TestBumpTrustDistinctStopsRecordingOnceTrusted(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	for i := 0; i < 3; i++ {
		if _, _, err := db.BumpTrustDistinct(-100, 7, string(rune('a'+i)), 3); err != nil {
			t.Fatal(err)
		}
	}
	// At the limit: further messages must not grow the fingerprint table.
	if _, bumped, err := db.BumpTrustDistinct(-100, 7, "z", 3); err != nil || bumped {
		t.Fatalf("bumped=%v err=%v, want no further counting past the limit", bumped, err)
	}
	var n int
	if err := db.Read().QueryRow("SELECT COUNT(*) FROM trust_seen WHERE chat_id=-100 AND user_id=7").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("stored fingerprints = %d, want the limit of 3", n)
	}
}

func TestBumpTrustDistinctFallsBackWithoutText(t *testing.T) {
	db := newMigrated(t)
	defer db.Close()

	// A media-only message has no text to fingerprint; it must not become a
	// duplicate of every other captionless message.
	for i := 0; i < 2; i++ {
		if _, bumped, err := db.BumpTrustDistinct(-100, 7, "", 5); err != nil || !bumped {
			t.Fatalf("bumped=%v err=%v", bumped, err)
		}
	}
}
