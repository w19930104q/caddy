// Copyright 2026 Matthew Holt and The Caddy Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package cache implements a bounded in-memory HTTP response cache.
package cache

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const (
	defaultMaxCacheBytes   int64          = 64 << 20
	defaultMaxCacheEntries                = 1000
	defaultCacheTTL        caddy.Duration = caddy.Duration(30 * time.Second)
	janitorInterval                       = time.Minute
)

func init() {
	caddy.RegisterModule(&Cache{})
}

// Cache is a production-oriented in-memory HTTP cache for GET responses.
//
// It honors no-store responses and request no-cache directives, separates
// personalized representations by configured identity and Vary headers,
// answers conditional requests from stored validators, and bounds memory
// with LRU eviction.
type Cache struct {
	// MaxSize is the maximum number of response body bytes retained by this
	// handler. A response larger than MaxSize is streamed but not cached.
	// Zero uses the default of 64 MiB.
	MaxSize int64 `json:"max_size,omitempty"`

	// MaxEntries is the maximum number of cached responses. Zero uses the
	// default of 1000 entries.
	MaxEntries int `json:"max_entries,omitempty"`

	// DefaultTTL is the freshness lifetime applied when a response has no
	// explicit max-age, s-maxage, or Expires. Zero uses the default of 30s.
	// Responses with no-cache or max-age=0 are not treated as fresh.
	DefaultTTL caddy.Duration `json:"default_ttl,omitempty"`

	// Vary lists additional request headers whose values are included in the
	// cache key. Response Vary headers are also honored automatically.
	Vary []string `json:"vary,omitempty"`

	// KeyHeaders is an alias for Vary for configurations that prefer a
	// key-oriented field name.
	KeyHeaders []string `json:"key_headers,omitempty"`

	logger    *zap.Logger
	store     *cacheStore
	varyMu    sync.RWMutex
	extraVary map[string]struct{}
	stopOnce  sync.Once
	stopCh    chan struct{}

	// Clock overrides the wall clock and is intended for deterministic
	// tests. It is not part of JSON configuration.
	Clock func() time.Time `json:"-"`

	hits        atomic.Int64
	misses      atomic.Int64
	bypasses    atomic.Int64
	stored      atomic.Int64
	notModified atomic.Int64
}

// CaddyModule returns the Caddy module information.
func (c *Cache) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.cache",
		New: func() caddy.Module { return new(Cache) },
	}
}

// Provision initializes the cache and its background expiration sweep.
func (c *Cache) Provision(ctx caddy.Context) error {
	c.logger = ctx.Logger()
	return c.ensure()
}

// Validate checks the cache configuration.
func (c *Cache) Validate() error {
	return c.normalize()
}

// Cleanup stops the background expiration sweep.
func (c *Cache) Cleanup() error {
	c.stopOnce.Do(func() {
		if c.stopCh != nil {
			close(c.stopCh)
		}
	})
	return nil
}

func (c *Cache) normalize() error {
	if c.MaxSize == 0 {
		c.MaxSize = defaultMaxCacheBytes
	}
	if c.MaxSize < 0 {
		return fmt.Errorf("max_size must not be negative")
	}
	if c.MaxEntries == 0 {
		c.MaxEntries = defaultMaxCacheEntries
	}
	if c.MaxEntries < 0 {
		return fmt.Errorf("max_entries must not be negative")
	}
	if c.DefaultTTL == 0 {
		c.DefaultTTL = defaultCacheTTL
	}
	if c.DefaultTTL < 0 {
		return fmt.Errorf("default_ttl must not be negative")
	}
	c.Vary = normalizeHeaderNames(c.Vary)
	c.KeyHeaders = normalizeHeaderNames(c.KeyHeaders)
	return nil
}

func (c *Cache) ensure() error {
	if err := c.normalize(); err != nil {
		return err
	}
	if c.store == nil {
		c.store = newCacheStore(c.MaxSize, c.MaxEntries)
		c.extraVary = make(map[string]struct{})
		c.stopCh = make(chan struct{})
		go c.runJanitor()
	}
	return nil
}

func (c *Cache) runJanitor() {
	ticker := time.NewTicker(janitorInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			removed := c.store.PurgeExpired(c.now())
			if removed > 0 && c.logger != nil {
				c.logger.Debug("expired cache entries removed", zap.Int("count", removed))
			}
		case <-c.stopCh:
			return
		}
	}
}

func (c *Cache) now() time.Time {
	if c.Clock != nil {
		return c.Clock()
	}
	return time.Now()
}

func (c *Cache) varyHeaderNames() []string {
	c.varyMu.RLock()
	extras := make([]string, 0, len(c.extraVary))
	for name := range c.extraVary {
		extras = append(extras, name)
	}
	c.varyMu.RUnlock()
	return mergeHeaderNames(defaultVaryHeaders, c.Vary, c.KeyHeaders, extras)
}

func (c *Cache) rememberVary(names []string) {
	if len(names) == 0 || names[0] == "*" {
		return
	}
	c.varyMu.Lock()
	if c.extraVary == nil {
		c.extraVary = make(map[string]struct{})
	}
	for _, name := range names {
		c.extraVary[name] = struct{}{}
	}
	c.varyMu.Unlock()
}

// ServeHTTP serves a fresh cached response when possible; otherwise it
// invokes the next handler and stores a cacheable response while streaming it.
func (c *Cache) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if err := c.ensure(); err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}
	if r.Method != http.MethodGet {
		return next.ServeHTTP(w, r)
	}

	requestNoStore, requestNoCache := requestCacheDirectives(r)
	if requestNoStore {
		w.Header().Set("X-Cache", "BYPASS")
		c.bypasses.Add(1)
		return next.ServeHTTP(w, r)
	}

	key := cacheKey(r, c.varyHeaderNames())
	if !requestNoCache {
		if entry := c.store.Get(key); entry != nil && entry.Fresh(c.now()) {
			if _, matched := conditionalStatus(r, entry); matched {
				c.writeNotModified(w, entry)
				c.hits.Add(1)
				c.notModified.Add(1)
				return nil
			}
			c.writeEntry(w, entry, c.now())
			c.hits.Add(1)
			return nil
		}
	}

	c.misses.Add(1)
	capture := newResponseCapture(w, c.MaxSize)
	if err := next.ServeHTTP(capture, r); err != nil {
		capture.discardBuffer()
		return err
	}

	entry := c.newEntry(capture, r, c.now())
	capture.discardBuffer()
	if entry != nil {
		c.rememberVary(entry.Vary)
		entry.Key = cacheKey(r, c.varyHeaderNames())
		if c.store.Set(entry) {
			c.stored.Add(1)
		}
	}
	return nil
}

func (c *Cache) newEntry(capture *responseCapture, r *http.Request, now time.Time) *Entry {
	body := capture.bufferedBody()
	if body == nil || capture.status != http.StatusOK || capture.header == nil {
		return nil
	}
	bodyCopy := append([]byte(nil), body...)
	headers := capture.header.Clone()
	vary := parseVary(headers)
	return &Entry{
		Key:          "",
		Status:       capture.status,
		Header:       headers,
		Body:         bodyCopy,
		CreatedAt:    now,
		FreshUntil:   computeFreshUntil(headers, now, time.Duration(c.DefaultTTL)),
		ETag:         strings.TrimSpace(headers.Get("Etag")),
		LastModified: parseHTTPTime(headers.Get("Last-Modified")),
		Vary:         vary,
	}
}

func (c *Cache) writeEntry(w http.ResponseWriter, entry *Entry, now time.Time) {
	headers := prepareCachedHeaders(entry.Header)
	for name, values := range headers {
		w.Header()[name] = append([]string(nil), values...)
	}
	w.Header().Set("X-Cache", "HIT")
	w.Header().Set("Age", strconv.FormatInt(ageSeconds(now, entry.CreatedAt), 10))
	w.WriteHeader(entry.Status)
	_, _ = w.Write(entry.Body)
}

func (c *Cache) writeNotModified(w http.ResponseWriter, entry *Entry) {
	headers := prepareCachedHeaders(entry.Header)
	delete(headers, "Content-Length")
	for name, values := range headers {
		w.Header()[name] = append([]string(nil), values...)
	}
	w.Header().Set("X-Cache", "HIT")
	w.Header().Set("Age", strconv.FormatInt(ageSeconds(c.now(), entry.CreatedAt), 10))
	w.WriteHeader(http.StatusNotModified)
}

func ageSeconds(now, created time.Time) int64 {
	age := int64(now.Sub(created).Seconds())
	if age < 0 {
		return 0
	}
	return age
}

// Stats is a snapshot of handler-local cache counters and store occupancy.
type Stats struct {
	Hits        int64
	Misses      int64
	Bypasses    int64
	Stored      int64
	NotModified int64
	Entries     int
	Bytes       int64
	Evictions   int64
}

// Stats returns current cache statistics.
func (c *Cache) Stats() Stats {
	entries, bytes, evictions := c.store.Stats()
	return Stats{
		Hits:        c.hits.Load(),
		Misses:      c.misses.Load(),
		Bypasses:    c.bypasses.Load(),
		Stored:      c.stored.Load(),
		NotModified: c.notModified.Load(),
		Entries:     entries,
		Bytes:       bytes,
		Evictions:   evictions,
	}
}

var (
	_ caddy.Provisioner           = (*Cache)(nil)
	_ caddy.Validator             = (*Cache)(nil)
	_ caddy.CleanerUpper          = (*Cache)(nil)
	_ caddyhttp.MiddlewareHandler = (*Cache)(nil)
)
