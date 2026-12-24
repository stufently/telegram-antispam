package blocklist

import "slices"

// Set is an immutable set of ids: a large sorted, deduplicated base plus a
// small sorted extra holding only ids absent from base. Successive snapshots
// share one base array, so merging a delta never copies the full list
// (more than ten million ids, close to 100 MB).
type Set struct {
	base  []int64
	extra []int64
}

// BuildSet returns the set of all ids in sources, which may be unsorted and
// overlapping and are not modified. The result is never nil.
func BuildSet(sources ...[]int64) *Set {
	return newOwnedSet(slices.Concat(sources...))
}

// newOwnedSet is BuildSet without the copy: it takes ownership of ids and
// sorts them in place, so the caller must not use the slice afterwards.
func newOwnedSet(ids []int64) *Set {
	slices.Sort(ids)
	ids = slices.Compact(ids)

	// Compact only reslices; the backing array still spans every duplicate
	// that was dropped, and this array is retained for as long as the
	// snapshot lives. Release that slack when it is worth an extra copy.
	if cap(ids)-len(ids) > len(ids)/4 {
		ids = append([]int64(nil), ids...)
	}
	return &Set{base: ids}
}

// withExtra returns the union of s and ids. The new set shares s's base; s and
// ids are not modified.
func (s *Set) withExtra(ids []int64) *Set {
	extra := BuildSet(s.extra, ids).base
	// Dropping ids already in base keeps Len exact.
	extra = slices.DeleteFunc(extra, func(id int64) bool {
		_, found := slices.BinarySearch(s.base, id)
		return found
	})
	return &Set{base: s.base, extra: extra}
}

// Contains returns true if id is in the set using binary search.
// A nil *Set receiver returns false (fail-open).
func (s *Set) Contains(id int64) bool {
	if s == nil {
		return false
	}
	if _, found := slices.BinarySearch(s.base, id); found {
		return true
	}
	_, found := slices.BinarySearch(s.extra, id)
	return found
}

// Len returns the count of elements in the set.
// Returns 0 for a nil receiver.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.base) + len(s.extra)
}
