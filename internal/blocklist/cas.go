package blocklist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Source reports whether a user is on a blocklist.
type Source interface{ Listed(userID int64) bool }

type anyOf []Source

// AnyOf checks sources in order, stopping at the first hit and skipping nils.
func AnyOf(srcs ...Source) Source { return anyOf(append([]Source(nil), srcs...)) }

func (sources anyOf) Listed(userID int64) bool {
	for _, src := range sources {
		if src != nil && src.Listed(userID) {
			return true
		}
	}
	return false
}

const (
	casBreakerErrors = 3
	casBreakerPause  = 60 * time.Second
	// casEndpointPause is the pause after an answer that is not the CAS API at
	// all (a redirect, 404 or 410): retrying every minute only makes noise.
	casEndpointPause = 30 * time.Minute
	casBodyLimit     = 1 << 20
)

// CASConfig controls the per-user CAS check. Nonpositive values use defaults.
type CASConfig struct {
	URL         string        // Default: https://api.cas.chat/check.
	APIKey      string        // Combot API key, sent as "Authorization: Bearer"; empty sends none.
	PositiveTTL time.Duration // Default: 24h.
	NegativeTTL time.Duration // Default: 6h.
	Timeout     time.Duration // Default: 2s for the whole request, including its body.
	RatePerSec  float64       // Default: 10.
	Burst       int           // Default: 20.
	MaxEntries  int           // Default: 100000.
}

// casEndpointError says the configured URL does not serve the CAS API.
type casEndpointError string

func (e casEndpointError) Error() string { return "CAS endpoint unavailable: " + string(e) }

type casEntry struct {
	listed  bool
	expires time.Time
}

// CASChecker fails open on errors and bounds request frequency and cache size.
// Set optional hooks before calling Listed concurrently. Count may be called
// concurrently and must be safe for that use.
type CASChecker struct {
	Now   func() time.Time // nil means time.Now; used for TTLs, limiter and breaker.
	Count func(result string)
	// Context bounds every request; nil means context.Background. Once it is
	// done, uncached checks return false at once without a request or count,
	// so a shutdown drain is not held up by CAS.
	Context context.Context

	cfg       CASConfig
	transport http.RoundTripper
	limiter   *rate.Limiter
	mu        sync.Mutex
	cache     map[int64]casEntry
	errors    int
	openUntil time.Time
	probing   bool // the one request allowed after a pause is in flight
	epoch     int  // changes when a pause begins, is renewed or ends
	// endpointReason is the last logged reason for an endpoint pause.
	endpointReason string
}

// NewCASChecker applies defaults. Only client's Transport is used (nil means the
// default one): a request is a single round trip bounded by Timeout, because
// http.Client follows redirects and puts the URL, with the user ID, in errors.
func NewCASChecker(cfg CASConfig, client *http.Client) *CASChecker {
	if cfg.URL == "" {
		cfg.URL = "https://api.cas.chat/check"
	}
	if cfg.PositiveTTL <= 0 {
		cfg.PositiveTTL = 24 * time.Hour
	}
	if cfg.NegativeTTL <= 0 {
		cfg.NegativeTTL = 6 * time.Hour
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.RatePerSec <= 0 {
		cfg.RatePerSec = 10
	}
	if cfg.Burst <= 0 {
		cfg.Burst = 20
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = 100000
	}
	if client == nil {
		client = &http.Client{}
	}
	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	return &CASChecker{cfg: cfg, transport: transport, limiter: rate.NewLimiter(rate.Limit(cfg.RatePerSec), cfg.Burst), cache: make(map[int64]casEntry)}
}

func (c *CASChecker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *CASChecker) count(result string) {
	if c.Count != nil {
		c.Count(result)
	}
}

// Listed checks cache, breaker and rate limit before making a bounded request.
// No lock is held over network I/O or the caller's Count hook.
func (c *CASChecker) Listed(userID int64) bool {
	if userID <= 0 {
		return false
	}
	c.mu.Lock()
	now := c.now()
	if entry, ok := c.cache[userID]; ok && now.Before(entry.expires) {
		c.mu.Unlock()
		return entry.listed
	}
	if c.Context != nil && c.Context.Err() != nil {
		c.mu.Unlock()
		return false
	}
	if now.Before(c.openUntil) || c.probing {
		c.mu.Unlock()
		c.count("breaker_open")
		return false
	}
	if !c.limiter.AllowN(now, 1) {
		c.mu.Unlock()
		c.count("rate_limited")
		return false
	}
	// An expired pause is still set until its probe is answered.
	probe := !c.openUntil.IsZero()
	c.probing = probe
	epoch := c.epoch
	c.mu.Unlock()

	listed, err := c.check(userID)
	c.mu.Lock()
	now = c.now()
	if probe {
		c.probing = false
	}
	// A request sent before the last pause change says nothing about the state now.
	stale := epoch != c.epoch
	var unavailable casEndpointError
	if errors.As(err, &unavailable) {
		// Not an outage that a retry in a minute could fix, so pause at once.
		// The full streak makes any other failed probe reopen the breaker.
		if !stale {
			c.errors = casBreakerErrors
			c.openUntil = now.Add(casEndpointPause)
			c.epoch++
			if reason := err.Error(); reason != c.endpointReason {
				c.endpointReason = reason
				log.Printf("CAS check suspended, probing every %s: %s", casEndpointPause, reason)
			}
		}
		c.mu.Unlock()
		c.count("endpoint_unavailable")
		return false
	}
	if err != nil {
		// Retain the error streak after the pause: one failed probe reopens it.
		// Requests already in flight must not extend an open pause or log again.
		if !stale {
			c.errors++
			if c.errors >= casBreakerErrors {
				c.openUntil = now.Add(casBreakerPause)
				c.epoch++
				log.Printf("CAS check breaker opened for %s: %v", casBreakerPause, err)
			}
		}
		c.mu.Unlock()
		c.count("error")
		return false
	}
	ttl, result := c.cfg.NegativeTTL, "clean"
	if listed {
		ttl, result = c.cfg.PositiveTTL, "listed"
	}
	if stale {
		// Use the answer once: a newer one for this user may already be cached.
		c.mu.Unlock()
		c.count(result)
		return listed
	}
	c.errors = 0
	if probe {
		log.Printf("CAS check recovered; breaker closed")
		c.openUntil = time.Time{}
		c.epoch++
		c.endpointReason = ""
	}
	if len(c.cache) >= c.cfg.MaxEntries {
		for id, entry := range c.cache {
			if !now.Before(entry.expires) {
				delete(c.cache, id)
			}
		}
	}
	if _, exists := c.cache[userID]; exists || len(c.cache) < c.cfg.MaxEntries {
		c.cache[userID] = casEntry{listed: listed, expires: now.Add(ttl)}
	}
	c.mu.Unlock()
	c.count(result)
	return listed
}

func (c *CASChecker) check(userID int64) (bool, error) {
	parent := c.Context
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, c.cfg.Timeout)
	defer cancel()
	u, err := url.Parse(c.cfg.URL)
	if err != nil {
		return false, fmt.Errorf("invalid CAS check URL: %w", err)
	}
	// Replace any configured query so the sole parameter is the user ID.
	u.RawQuery = url.Values{"user_id": {strconv.FormatInt(userID, 10)}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "telegram-antispam-blocklist/1.0 (+https://github.com/stufently/telegram-antispam)")
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}
	resp, err := c.transport.RoundTrip(req)
	if err != nil {
		return false, casTransportError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusUnauthorized {
		return false, fmt.Errorf("CAS check: status 401 (API key missing or rejected)")
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		// The target is left out: it carries the user ID.
		return false, casEndpointError(fmt.Sprintf("redirect %d", resp.StatusCode))
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return false, casEndpointError(fmt.Sprintf("status %d", resp.StatusCode))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Errorf("CAS check: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, casBodyLimit))
	if err != nil {
		return false, casTransportError(err)
	}
	if len(body) >= casBodyLimit {
		return false, fmt.Errorf("CAS check: response reached %d-byte limit", casBodyLimit)
	}
	var result struct {
		OK *bool `json:"ok"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return false, fmt.Errorf("CAS check: invalid JSON: %w", err)
	}
	if result.OK == nil {
		return false, fmt.Errorf("CAS check: missing boolean ok")
	}
	return *result.OK, nil
}

// casTransportError names a failed exchange without quoting what the server sent:
// a malformed reply may echo the request, that is the user ID or the API key.
func casTransportError(err error) error {
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return errors.New("CAS check: timeout")
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return fmt.Errorf("CAS check: %w", op)
	}
	return errors.New("CAS check: connection failed or malformed reply")
}
