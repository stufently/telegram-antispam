package blocklist

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"time"
)

// fullRetryInterval is the wait after a failed full refresh. Waiting out the
// whole FullInterval (hours) would leave a bot that started during a LOLS
// outage with almost no list.
const fullRetryInterval = 15 * time.Minute

// RefreshFull fetches the LOLS full list and replaces the snapshot. The list is
// published about once a day, so most refreshes find it unchanged: nothing is
// downloaded and the deltas stay, because that list does not contain them yet.
// A failed or empty response preserves the last-good full and delta data.
func (b *Blocklist) RefreshFull(ctx context.Context) error {
	b.refreshMu.Lock()
	defer b.refreshMu.Unlock()

	ids, ver, err := b.fetch(ctx, b.cfg.LolsFullURL, b.full)
	if errors.Is(err, errNotModified) {
		// Drops undated deltas, see RefreshDelta.
		b.Swap((&Set{base: b.current().base}).withExtra(slices.Collect(maps.Keys(b.deltas))))
		return nil
	}
	if err != nil {
		return fmt.Errorf("lols: %w", err)
	}
	if len(ids) == 0 {
		// The full list is never empty: a 2xx CDN challenge/maintenance page
		// must not silently wipe protection. Deltas may legitimately be empty.
		return fmt.Errorf("lols: empty list from %s (treated as failure)", b.cfg.LolsFullURL)
	}

	// A new full list supersedes the deltas published before it.
	// Without a publication time that means all of them. The same list sent
	// again, whatever its headers say, still lacks them.
	set := newOwnedSet(ids)
	same := ver.etag != "" && ver.etag == b.full.etag || slices.Equal(set.base, b.current().base)
	if !same {
		published, err := http.ParseTime(ver.lastModified)
		maps.DeleteFunc(b.deltas, func(_ int64, at time.Time) bool {
			return err != nil || !at.After(published)
		})
		b.fullAt = published
	}
	b.Swap(set.withExtra(slices.Collect(maps.Keys(b.deltas))))
	b.full = ver
	return nil
}

// RefreshDelta fetches the LOLS delta list and merges it into the current
// snapshot, sharing its full list instead of copying it. On fetch error the
// snapshot is left untouched and the error is returned (fail-open).
func (b *Blocklist) RefreshDelta(ctx context.Context) error {
	b.refreshMu.Lock()
	defer b.refreshMu.Unlock()

	ids, ver, err := b.fetch(ctx, b.cfg.LolsDeltaURL, version{})
	if err != nil {
		return err
	}
	// The CDN serves a delta for hours, so its age is its publication, not the
	// download. A delta no newer than the full list has nothing to add: that
	// list has its ids, except those cleared since.
	// Without a date it may be stale, so it is not recorded and lasts only
	// until the next successful full refresh.
	if at, err := http.ParseTime(ver.lastModified); err == nil {
		if !at.After(b.fullAt) {
			return nil
		}
		if b.deltas == nil {
			b.deltas = map[int64]time.Time{}
		}
		for _, id := range ids {
			if at.After(b.deltas[id]) {
				b.deltas[id] = at
			}
		}
	}
	b.Swap(b.current().withExtra(ids))
	return nil
}

// Run is the background sync loop: it bootstraps with a full refresh, then
// alternates full and delta refreshes on their own schedules until ctx is
// canceled. It never panics; refresh errors are logged, not fatal, so a
// transient outage never blocks the loop or clears a good snapshot
// (fail-open). A failed full refresh is retried after fullRetryInterval.
func (b *Blocklist) Run(ctx context.Context) {
	nextFull := func(err error) time.Duration {
		if err != nil {
			return min(fullRetryInterval, b.cfg.FullInterval)
		}
		return b.cfg.FullInterval
	}

	err := b.RefreshFull(ctx)
	if err != nil {
		log.Printf("blocklist bootstrap: %v", err)
	} else {
		log.Printf("blocklist bootstrap: ok, %d ids", b.Len())
	}

	fullTimer := time.NewTimer(nextFull(err))
	deltaTicker := time.NewTicker(b.cfg.DeltaInterval)
	defer fullTimer.Stop()
	defer deltaTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-fullTimer.C:
			err := b.RefreshFull(ctx)
			if err != nil {
				log.Printf("blocklist full refresh: %v", err)
			}
			fullTimer.Reset(nextFull(err))
		case <-deltaTicker.C:
			if err := b.RefreshDelta(ctx); err != nil {
				log.Printf("blocklist delta refresh: %v", err)
			}
		}
	}
}
