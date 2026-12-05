package store

import (
	"testing"

	"github.com/stufently/telegram-antispam/internal/domain"
)

// Replacing a review card holds its own claim: the captcha must not read it
// as a sanction in flight, and finishing releases it like an override.
func TestReviewRefreshClaimIsNotASanction(t *testing.T) {
	db := newMigrated(t)
	id, _, err := db.InsertPending(-100, 1, 7, 0, true, domain.Verdict{Action: domain.ActionQuarantine})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetIncidentState(id, domain.StateDone); err != nil {
		t.Fatal(err)
	}
	claimed, ids, _, err := db.ClaimReviewRefresh(id)
	if err != nil || !claimed || len(ids) != 1 || ids[0] != 1 {
		t.Fatalf("claim=%v ids=%v err=%v", claimed, ids, err)
	}
	if d := decisionOf(t, db, id); d != ReviewRefreshClaim {
		t.Fatalf("decision=%q, want %q", d, ReviewRefreshClaim)
	}
	if got, err := db.SanctionSince(-100, 7, 0); err != nil || got {
		t.Fatalf("refresh claim read as sanction: %v %v", got, err)
	}
	// Either claim blocks the other while it is held.
	if again, _, _, err := db.ClaimManualOverride(id); err != nil || again {
		t.Fatalf("second claim taken: %v %v", again, err)
	}
	if err := db.FinishManualOverride(id, domain.Verdict{}, false); err != nil {
		t.Fatal(err)
	}
	if d := decisionOf(t, db, id); d != "" {
		t.Fatalf("refresh claim not released: %q", d)
	}
	// The manual claim still protects the captcha.
	if claimed, _, _, err := db.ClaimManualOverride(id); err != nil || !claimed {
		t.Fatalf("manual claim: %v %v", claimed, err)
	}
	if got, err := db.SanctionSince(-100, 7, 0); err != nil || !got {
		t.Fatalf("manual claim not read as sanction: %v %v", got, err)
	}
}

// A later album part is the album's incident. Matching is on whole ids, not
// substrings.
func TestInsertPendingFindsAlbumPart(t *testing.T) {
	db := newMigrated(t)
	v := domain.Verdict{Action: domain.ActionQuarantine}
	id, fresh, err := db.InsertPending(-100, 55, 7, 0, true, v)
	if err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	if err := db.SaveIncidentMessageIDs(id, []int{55, 56, 57}); err != nil {
		t.Fatal(err)
	}
	for _, part := range []int{56, 57} {
		got, fresh, err := db.InsertPending(-100, part, 7, 0, true, v)
		if err != nil || fresh || got != id {
			t.Fatalf("part %d: id=%d fresh=%v err=%v, want album incident %d", part, got, fresh, err, id)
		}
	}
	for _, other := range []struct {
		chat int64
		msg  int
	}{{-100, 5}, {-100, 6}, {-100, 566}, {-101, 56}} {
		got, fresh, err := db.InsertPending(other.chat, other.msg, 7, 0, true, v)
		if err != nil || !fresh || got == id {
			t.Fatalf("%+v matched the album: id=%d fresh=%v err=%v", other, got, fresh, err)
		}
	}
	// A part keyed as its own incident by an older version keeps that row.
	legacy, fresh, err := db.InsertPending(-100, 58, 7, 0, false, v)
	if err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	if err := db.SaveIncidentMessageIDs(id, []int{55, 56, 57, 58}); err != nil {
		t.Fatal(err)
	}
	if got, fresh, err := db.InsertPending(-100, 58, 7, 0, false, v); err != nil || fresh || got != legacy {
		t.Fatalf("exact row lost to album: id=%d fresh=%v err=%v, want %d", got, fresh, err, legacy)
	}
	var audits int
	if err := db.Read().QueryRow("SELECT COUNT(*) FROM audit WHERE incident_id=?", id).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("album audit rows=%d err=%v", audits, err)
	}
}

func decisionOf(t *testing.T, db *DB, id int64) string {
	t.Helper()
	var d string
	if err := db.Read().QueryRow("SELECT decision FROM incidents WHERE id=?", id).Scan(&d); err != nil {
		t.Fatal(err)
	}
	return d
}
