package blocklist

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestParseIDsTolerant(t *testing.T) {
	got, err := ParseIDs(strings.NewReader("1\n2\n\n  3 \nnotanid\n4\n"), 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []int64{1, 2, 3, 4}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestFetchIDs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("5\n6\n7\n"))
	}))
	defer srv.Close()

	got, _, err := FetchIDs(context.Background(), srv.Client(), srv.URL, version{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []int64{5, 6, 7}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

// A 304 nobody asked for is a failure too: taken for "unchanged" it would
// leave the bot without a list and without a retry.
func TestFetchIDsStatusError(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, http.StatusNotModified} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
		}))
		defer srv.Close()

		got, _, err := FetchIDs(context.Background(), srv.Client(), srv.URL, version{}, 0)
		if err == nil || errors.Is(err, errNotModified) {
			t.Fatalf("status %d: expected a failure, got %v", status, err)
		}
		if len(got) != 0 {
			t.Fatalf("status %d: expected empty/nil ids, got %v", status, got)
		}
	}
}

func TestFetchIDsContextCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("1\n2\n"))
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _, err := FetchIDs(ctx, srv.Client(), srv.URL, version{}, 0)
	if err == nil {
		t.Fatal("expected error for canceled context, got nil")
	}
}
