package blocklist

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
)

// errNotModified is FetchIDs' answer for a list that is still the version the
// caller named (HTTP 304).
var errNotModified = errors.New("not modified")

// version identifies one published copy of a list by its HTTP validators.
// The zero value names none, so the request is unconditional.
type version struct{ etag, lastModified string }

// ParseIDs scans r line by line, trimming whitespace and parsing each line
// as a base-10 int64. Blank lines and lines that fail to parse are skipped
// (tolerant: a stray header/comment/BOM must not fail the whole parse). The
// returned error is non-nil only for a genuine scanner read error, never for
// a per-line parse failure. sizeHint is the expected number of ids: growing a
// slice to the full list step by step leaves several times its size in garbage.
func ParseIDs(r io.Reader, sizeHint int) ([]int64, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	ids := make([]int64, 0, sizeHint)
	for sc.Scan() {
		// Bytes, not Text: a string per line is hundreds of megabytes of
		// garbage over the full list.
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		id, err := strconv.ParseInt(string(line), 10, 64)
		if err != nil {
			continue
		}
		ids = append(ids, id)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return ids, nil
}

// FetchIDs GETs url with the given context and client, and parses the
// response body as a newline-delimited list of int64 ids. The caller
// supplies the *http.Client so the timeout is injectable/testable. sizeHint is
// passed on to ParseIDs. have is the version the caller already holds: if it is
// still current the body is not downloaded and the error is errNotModified.
func FetchIDs(ctx context.Context, client *http.Client, url string, have version, sizeHint int) ([]int64, version, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, version{}, fmt.Errorf("blocklist fetch %s: %w", url, err)
	}
	if have.etag != "" {
		req.Header.Set("If-None-Match", have.etag)
	}
	if have.lastModified != "" {
		req.Header.Set("If-Modified-Since", have.lastModified)
	}
	// Set an explicit User-Agent: some CDNs in front of the blocklist hosts
	// reject the default Go-http-client UA (which would come back as a non-2xx
	// error, or worse a 200 challenge page that parses to zero ids).
	req.Header.Set("User-Agent", "telegram-antispam-blocklist/1.0 (+https://github.com/stufently/telegram-antispam)")

	resp, err := client.Do(req)
	if err != nil {
		return nil, version{}, fmt.Errorf("blocklist fetch %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotModified && have != (version{}) {
		return nil, have, errNotModified
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, version{}, fmt.Errorf("blocklist fetch %s: status %d", url, resp.StatusCode)
	}

	ids, err := ParseIDs(resp.Body, sizeHint)
	return ids, version{etag: resp.Header.Get("ETag"), lastModified: resp.Header.Get("Last-Modified")}, err
}
