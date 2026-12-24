package blocklist

import (
	"slices"
	"testing"
)

func TestBuildSetAndContains(t *testing.T) {
	s := BuildSet([]int64{5, 1, 3}, []int64{3, 9})
	if s.Len() != 4 { // {1,3,5,9} deduped
		t.Fatalf("len=%d want 4", s.Len())
	}
	for _, id := range []int64{1, 3, 5, 9} {
		if !s.Contains(id) {
			t.Errorf("Contains(%d)=false want true", id)
		}
	}
	for _, id := range []int64{0, 2, 4, 10} {
		if s.Contains(id) {
			t.Errorf("Contains(%d)=true want false", id)
		}
	}
	var nilSet *Set
	if nilSet.Contains(7) || nilSet.Len() != 0 {
		t.Fatal("nil set must be empty and contain nothing (fail-open)")
	}
	if BuildSet().Len() != 0 {
		t.Fatal("empty build must be len 0")
	}
}

func TestBuildSetLeavesSourcesAlone(t *testing.T) {
	src := []int64{5, 1, 3, 1}
	BuildSet(src)
	if want := []int64{5, 1, 3, 1}; !slices.Equal(src, want) {
		t.Fatalf("source changed to %v, want %v", src, want)
	}
}

// Snapshots are read without locks, so a merge must leave the old one as it was.
func TestWithExtraDoesNotChangeOriginal(t *testing.T) {
	s := BuildSet([]int64{10, 20}).withExtra([]int64{15, 5})
	next := s.withExtra([]int64{1, 10, 5})
	if s.Len() != 4 || s.Contains(1) || !s.Contains(5) || !s.Contains(15) {
		t.Fatalf("original set changed: %+v", *s)
	}
	if next.Len() != 5 {
		t.Fatalf("Len()=%d want 5 (ids counted once)", next.Len())
	}
	for _, id := range []int64{1, 5, 10, 15, 20} {
		if !next.Contains(id) {
			t.Errorf("Contains(%d)=false want true", id)
		}
	}
}
