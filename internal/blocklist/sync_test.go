package blocklist

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// scriptedFetch builds a fetchFn keyed by URL. ids[url] is returned on
// success; if errs[url] is non-nil, that error is returned instead (and the
// ids for that URL, if any, are ignored).
func scriptedFetch(ids map[string][]int64, errs map[string]error) fetchFn {
	return func(_ context.Context, url string, _ version) ([]int64, version, error) {
		if err := errs[url]; err != nil {
			return nil, version{}, err
		}
		// The caller owns the result and sorts it in place.
		return slices.Clone(ids[url]), version{}, nil
	}
}

func TestRefreshFullAndDeltaUnion(t *testing.T) {
	b := New()
	b.cfg = Config{LolsFullURL: "lols", LolsDeltaURL: "delta"}
	b.fetch = scriptedFetch(map[string][]int64{"lols": {3, 1, 2, 3}, "delta": {3, 4, 5}}, nil)
	if err := b.RefreshFull(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := b.RefreshDelta(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{1, 2, 3, 4, 5} {
		if !b.Listed(id) {
			t.Errorf("Listed(%d)=false want true (union)", id)
		}
	}
	if b.Len() != 5 {
		t.Fatalf("Len()=%d want 5", b.Len())
	}
}

func TestRefreshFullFailureAllowsDelta(t *testing.T) {
	b := New()
	b.cfg = Config{LolsFullURL: "lols", LolsDeltaURL: "delta"}
	b.fetch = scriptedFetch(map[string][]int64{"delta": {10, 20}}, map[string]error{"lols": errors.New("lols down")})
	if err := b.RefreshFull(context.Background()); err == nil {
		t.Fatal("expected full refresh error")
	}
	if b.Len() != 0 {
		t.Fatal("failed bootstrap populated snapshot")
	}
	if err := b.RefreshDelta(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !b.Listed(10) || !b.Listed(20) || b.Len() != 2 {
		t.Fatal("delta did not populate snapshot during full-list outage")
	}
}

func TestRefreshFullFailureKeepsLastGoodWhileDeltaAdvances(t *testing.T) {
	b := New()
	b.cfg = Config{LolsFullURL: "lols", LolsDeltaURL: "delta"}
	b.fetch = scriptedFetch(map[string][]int64{"lols": {1, 2}, "delta": {10, 20}}, nil)
	if err := b.RefreshFull(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := b.RefreshDelta(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.fetch = scriptedFetch(map[string][]int64{"delta": {30}}, map[string]error{"lols": errors.New("lols down")})
	if err := b.RefreshFull(context.Background()); err == nil {
		t.Fatal("expected full refresh error")
	}
	if err := b.RefreshDelta(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{1, 2, 10, 20, 30} {
		if !b.Listed(id) {
			t.Errorf("last-good full/delta snapshot lost id %d", id)
		}
	}
	if b.Len() != 5 {
		t.Fatalf("Len()=%d want 5", b.Len())
	}
}

func TestRefreshFullFailurePreservesAccumulatedDelta(t *testing.T) {
	b := New()
	b.cfg = Config{LolsFullURL: "lols", LolsDeltaURL: "delta"}
	b.fetch = scriptedFetch(map[string][]int64{"lols": {1}, "delta": {2}}, nil)
	if err := b.RefreshFull(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := b.RefreshDelta(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.fetch = scriptedFetch(nil, map[string]error{"lols": errors.New("lols down")})
	if err := b.RefreshFull(context.Background()); err == nil {
		t.Fatal("expected full refresh error")
	}
	if !b.Listed(1) || !b.Listed(2) || b.Len() != 2 {
		t.Fatal("failed full refresh lost accumulated delta")
	}
}

func TestRefreshFullFailureKeepsLastGood(t *testing.T) {
	b := New()
	b.cfg = Config{LolsFullURL: "lols"}
	b.Swap(BuildSet([]int64{111}))
	b.fetch = scriptedFetch(nil, map[string]error{"lols": errors.New("lols down")})
	if err := b.RefreshFull(context.Background()); err == nil {
		t.Fatal("expected full refresh error")
	}
	if !b.Listed(111) || b.Len() != 1 {
		t.Fatal("prior snapshot lost after failed refresh")
	}
}

func TestRefreshDeltaMergesIntoCurrent(t *testing.T) {
	b := New()
	b.cfg = Config{LolsDeltaURL: "delta"}
	b.Swap(BuildSet([]int64{1, 2}))

	b.fetch = scriptedFetch(map[string][]int64{
		"delta": {3, 4},
	}, nil)

	if err := b.RefreshDelta(context.Background()); err != nil {
		t.Fatalf("RefreshDelta() error = %v, want nil", err)
	}

	for _, id := range []int64{1, 2, 3, 4} {
		if !b.Listed(id) {
			t.Errorf("Listed(%d) = false, want true after delta merge", id)
		}
	}
	if b.Len() != 4 {
		t.Fatalf("Len() = %d, want 4", b.Len())
	}
}

func TestRefreshDeltaErrorKeepsSnapshot(t *testing.T) {
	b := New()
	b.cfg = Config{LolsDeltaURL: "delta"}
	b.Swap(BuildSet([]int64{1, 2}))

	b.fetch = scriptedFetch(nil, map[string]error{
		"delta": errors.New("delta down"),
	})

	err := b.RefreshDelta(context.Background())
	if err == nil {
		t.Fatal("RefreshDelta() error = nil, want non-nil")
	}

	if !b.Listed(1) || !b.Listed(2) {
		t.Error("snapshot changed after failed delta refresh; fail-open violated")
	}
	if b.Len() != 2 {
		t.Fatalf("Len() = %d, want 2 (unchanged)", b.Len())
	}
}

// TestRunBootstrapsAndStopsOnCancel is a smoke test: Run must not panic, must
// perform a bootstrap RefreshFull, and must return promptly when ctx is
// canceled. It does not assert on ticker firing (that's covered by the
// direct RefreshFull/RefreshDelta tests above).
func TestRunBootstrapsAndStopsOnCancel(t *testing.T) {
	b := New()
	b.cfg = Config{
		LolsFullURL:   "lols",
		LolsDeltaURL:  "delta",
		FullInterval:  time.Hour,
		DeltaInterval: time.Hour,
	}
	b.fetch = scriptedFetch(map[string][]int64{
		"lols": {1, 2},
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		b.Run(ctx)
		close(done)
	}()

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not return after ctx cancel")
	}
}

// A 2xx response with zero parsed IDs (e.g. a CDN challenge) must never
// erase the last-good LOLS snapshot.
func TestRefreshFullEmptyKeepsLastGood(t *testing.T) {
	b := New()
	b.cfg = Config{LolsFullURL: "lols"}
	b.Swap(BuildSet([]int64{111, 222}))
	b.fetch = scriptedFetch(map[string][]int64{"lols": {}}, nil)
	if err := b.RefreshFull(context.Background()); err == nil {
		t.Fatal("expected error for empty full list")
	}
	if !b.Listed(111) || !b.Listed(222) || b.Len() != 2 {
		t.Fatal("empty full refresh wiped snapshot")
	}
}

func TestRefreshFullEmptyAllowsDeltaThenFullSupersedesDelta(t *testing.T) {
	b := New()
	b.cfg = Config{LolsFullURL: "lols", LolsDeltaURL: "delta"}
	b.fetch = scriptedFetch(map[string][]int64{"lols": {999}, "delta": {7, 8}}, nil)
	if err := b.RefreshFull(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.fetch = scriptedFetch(map[string][]int64{"lols": {}, "delta": {7, 8}}, nil)
	if err := b.RefreshFull(context.Background()); err == nil {
		t.Fatal("expected error for empty full list")
	}
	if err := b.RefreshDelta(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !b.Listed(999) || !b.Listed(7) || !b.Listed(8) || b.Len() != 3 {
		t.Fatal("delta lost last-good full contribution")
	}
	b.fetch = scriptedFetch(map[string][]int64{"lols": {7, 9}, "delta": {}}, nil)
	if err := b.RefreshFull(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := b.RefreshDelta(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !b.Listed(7) || !b.Listed(9) || b.Listed(8) || b.Listed(999) || b.Len() != 2 {
		t.Fatal("successful full refresh failed to supersede old full and delta")
	}
}

// The full list is close to 100 MB in production: a second copy of it, whether
// retained or only built during a delta, is what got the pod OOM-killed.
func TestRefreshKeepsOneCopyOfFullList(t *testing.T) {
	const n = 1 << 20
	full := make([]int64, n)
	for i := range full {
		full[i] = int64(n-i) * 2
	}
	b := New()
	b.cfg = Config{LolsFullURL: "lols", LolsDeltaURL: "delta"}
	b.fetch = func(_ context.Context, url string, _ version) ([]int64, version, error) {
		if url == "lols" {
			return full, version{}, nil // already owned: a copy here would hide one made by the refresh
		}
		return []int64{3, 1, 4}, version{}, nil
	}

	allocated := func(refresh func(context.Context) error) uint64 {
		t.Helper()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if err := refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	const limit = n * 8 / 4 // a quarter of the list
	if got := allocated(b.RefreshFull); got > limit {
		t.Errorf("RefreshFull allocated %d bytes on top of the fetched list, want at most %d", got, limit)
	}
	for range 2 {
		if got := allocated(b.RefreshDelta); got > limit {
			t.Errorf("RefreshDelta allocated %d bytes, want at most %d", got, limit)
		}
	}
	if b.Len() != n+2 || !b.Listed(1) || !b.Listed(3) || !b.Listed(4) || !b.Listed(2*n) {
		t.Fatalf("wrong union: Len()=%d want %d", b.Len(), n+2)
	}
}

// LOLS publishes the full list once a day and the delta covers one hour, so a
// ban found by a delta is in no list we can refetch until the next full one.
func TestRefreshFullKeepsDeltasTheListDoesNotCover(t *testing.T) {
	hours := func(n int) string { return time.Now().Add(time.Duration(n) * time.Hour).UTC().Format(http.TimeFormat) }
	full, ver, delta, downloads := "1\n2\n", version{etag: `"a"`, lastModified: hours(-1)}, "10\n", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/delta" {
			w.Header().Set("Last-Modified", hours(0))
			_, _ = w.Write([]byte(delta))
			return
		}
		if r.Header.Get("If-None-Match") == ver.etag && r.Header.Get("If-Modified-Since") == ver.lastModified {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		downloads++
		w.Header().Set("ETag", ver.etag)
		w.Header().Set("Last-Modified", ver.lastModified)
		_, _ = w.Write([]byte(full))
	}))
	defer srv.Close()
	b := NewWithConfig(Config{LolsFullURL: srv.URL + "/full", LolsDeltaURL: srv.URL + "/delta", HTTPTimeout: 5 * time.Second})
	ctx := context.Background()
	refresh := func(step string, wantDownloads int, listed, gone []int64) {
		t.Helper()
		if err := b.RefreshFull(ctx); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if downloads != wantDownloads {
			t.Errorf("%s: %d full downloads, want %d", step, downloads, wantDownloads)
		}
		for _, id := range listed {
			if !b.Listed(id) {
				t.Errorf("%s: lost id %d", step, id)
			}
		}
		for _, id := range gone {
			if b.Listed(id) {
				t.Errorf("%s: id %d must be gone", step, id)
			}
		}
	}

	refresh("bootstrap", 1, []int64{1, 2}, nil)
	for _, delta = range []string{"10\n", "11\n"} {
		if err := b.RefreshDelta(ctx); err != nil {
			t.Fatal(err)
		}
	}
	refresh("same list", 1, []int64{1, 2, 10, 11}, nil)
	full, ver = "1\n3\n", version{etag: `"b"`, lastModified: hours(-1)}
	refresh("new list published before the delta", 2, []int64{1, 3, 10, 11}, []int64{2})
	full, ver = "1\n4\n", version{etag: `"c"`, lastModified: hours(1)}
	refresh("new list published after the delta", 3, []int64{1, 4}, []int64{3, 10, 11})
}

// A failed or empty answer must not record its version: the next request would
// get 304 and the bot would never download the list it does not have.
func TestRefreshFullRemembersOnlyAppliedVersion(t *testing.T) {
	b := New()
	var asked []version
	bodies := [][]int64{{}, {1}, {1}}
	b.fetch = func(_ context.Context, _ string, have version) ([]int64, version, error) {
		ids := bodies[len(asked)]
		asked = append(asked, have)
		return ids, version{etag: "x"}, nil
	}
	for range bodies {
		_ = b.RefreshFull(context.Background())
	}
	if want := []version{{}, {}, {etag: "x"}}; !slices.Equal(asked, want) {
		t.Fatalf("asked with versions %v, want %v", asked, want)
	}
}

func TestRunRetriesFailedFullRefreshSoon(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := New()
		b.cfg = Config{LolsFullURL: "lols", LolsDeltaURL: "delta", FullInterval: 6 * time.Hour, DeltaInterval: 100 * time.Hour}
		start := time.Now()
		var at []time.Duration
		b.fetch = func(_ context.Context, _ string, _ version) ([]int64, version, error) {
			at = append(at, time.Since(start))
			if len(at) <= 2 {
				return nil, version{}, errors.New("lols down")
			}
			return []int64{1}, version{}, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Hour)
		defer cancel()
		b.Run(ctx)
		want := []time.Duration{0, fullRetryInterval, 2 * fullRetryInterval, 2*fullRetryInterval + 6*time.Hour}
		if !slices.Equal(at, want) {
			t.Fatalf("full refreshes at %v, want %v", at, want)
		}
	})
}

// An id reported every hour takes one entry, and its last report decides
// whether a new full list covers it.
func TestDeltaIDsKeepTheirLastReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := New()
		b.cfg = Config{LolsFullURL: "lols", LolsDeltaURL: "delta"}
		ctx := context.Background()
		var published time.Time
		b.fetch = func(_ context.Context, url string, _ version) ([]int64, version, error) {
			if url == "lols" {
				return []int64{1}, version{lastModified: published.UTC().Format(http.TimeFormat)}, nil
			}
			return []int64{10}, version{lastModified: time.Now().UTC().Format(http.TimeFormat)}, nil
		}
		for i := range 3 {
			if err := b.RefreshDelta(ctx); err != nil {
				t.Fatal(err)
			}
			if i == 1 {
				published = time.Now().Add(30 * time.Minute)
			}
			time.Sleep(time.Hour)
		}
		if len(b.deltas) != 1 {
			t.Fatalf("%d delta entries for one id", len(b.deltas))
		}
		if err := b.RefreshFull(ctx); err != nil {
			t.Fatal(err)
		}
		if !b.Listed(10) || !b.Listed(1) {
			t.Fatal("a ban reported after the list was published is gone")
		}
	})
}

// The CDN may serve an hour-old delta for hours. What counts is when LOLS
// published it: a list published after that already knows its ids, and has
// dropped those it cleared since.
func TestDeltaAgeIsItsPublication(t *testing.T) {
	hour := func(h int) string {
		return time.Date(2026, 12, 28, h, 0, 0, 0, time.UTC).Format(http.TimeFormat)
	}
	for _, tt := range []struct {
		name        string
		delta       string // Last-Modified of the delta
		beforeFull  bool   // the delta is fetched before the new full list
		wantsListed bool
	}{
		{"stale, fetched before the list", hour(9), true, false},
		{"stale, fetched after the list", hour(9), false, false},
		{"newer, fetched before the list", hour(11), true, true},
		{"newer, fetched after the list", hour(11), false, true},
		{"no header, fetched after the list", "", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := New()
			b.cfg = Config{LolsFullURL: "lols", LolsDeltaURL: "delta"}
			b.fetch = func(_ context.Context, url string, _ version) ([]int64, version, error) {
				if url == "lols" {
					return []int64{1}, version{lastModified: hour(10)}, nil
				}
				return []int64{10}, version{lastModified: tt.delta}, nil
			}
			steps := []func(context.Context) error{b.RefreshFull, b.RefreshDelta}
			if tt.beforeFull {
				slices.Reverse(steps)
			}
			for _, step := range steps {
				if err := step(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			if got := b.Listed(10); got != tt.wantsListed {
				t.Fatalf("Listed=%v, want %v", got, tt.wantsListed)
			}
		})
	}
}

// A server may send the list we hold again, without a date or with a new one.
// It still lacks the ids reported since, so nothing may be dropped or refused.
func TestSameFullListKeepsDeltas(t *testing.T) {
	const old, later, latest = "Mon, 28 Dec 2026 09:00:00 GMT", "Mon, 28 Dec 2026 10:00:00 GMT", "Mon, 28 Dec 2026 12:00:00 GMT"
	for _, tt := range []struct {
		name  string
		again version
	}{
		{"same ETag, no date", version{etag: "a"}},
		{"no validators", version{}},
		{"new validators", version{etag: "b", lastModified: latest}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := New()
			b.cfg = Config{LolsFullURL: "lols", LolsDeltaURL: "delta"}
			ver, delta := version{etag: "a", lastModified: old}, []int64{10}
			b.fetch = func(_ context.Context, url string, _ version) ([]int64, version, error) {
				if url == "lols" {
					return []int64{2, 1}, ver, nil
				}
				return delta, version{lastModified: later}, nil
			}
			run := func(refresh func(context.Context) error) {
				t.Helper()
				if err := refresh(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			run(b.RefreshFull)
			run(b.RefreshDelta)
			ver, delta = tt.again, []int64{11}
			run(b.RefreshFull)
			run(b.RefreshDelta)
			run(b.RefreshFull)
			for _, id := range []int64{1, 2, 10, 11} {
				if !b.Listed(id) {
					t.Errorf("lost id %d", id)
				}
			}
		})
	}
}

// Nothing tells how old a delta without a date is, so it must not outlive a
// full refresh: that list may have cleared its ids already.
func TestUndatedDeltaLastsUntilTheNextFullRefresh(t *testing.T) {
	list := func(ids ...int64) func() ([]int64, version, error) {
		return func() ([]int64, version, error) {
			return ids, version{etag: "b", lastModified: "Sun, 28 Dec 2025 10:00:00 GMT"}, nil
		}
	}
	for name, next := range map[string]func() ([]int64, version, error){
		"new list":     list(1, 2),
		"same list":    list(1),
		"not modified": func() ([]int64, version, error) { return nil, version{}, errNotModified },
	} {
		t.Run(name, func(t *testing.T) {
			b := New()
			b.cfg = Config{LolsFullURL: "lols", LolsDeltaURL: "delta"}
			full := func() ([]int64, version, error) {
				return []int64{1}, version{etag: "a", lastModified: "Sun, 28 Dec 2025 09:00:00 GMT"}, nil
			}
			b.fetch = func(_ context.Context, url string, _ version) ([]int64, version, error) {
				if url == "lols" {
					return full()
				}
				return []int64{10}, version{}, nil
			}
			for _, step := range []func(context.Context) error{b.RefreshFull, b.RefreshDelta} {
				if err := step(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			if !b.Listed(10) {
				t.Fatal("the delta was not applied")
			}
			full = next
			if err := b.RefreshFull(context.Background()); err != nil {
				t.Fatal(err)
			}
			if b.Listed(10) || !b.Listed(1) {
				t.Fatalf("after the refresh: delta id listed=%v, list id listed=%v", b.Listed(10), b.Listed(1))
			}
		})
	}
}
