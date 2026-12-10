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

package cache

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func newTestCache(t *testing.T, mutate func(*Cache)) *Cache {
	t.Helper()
	c := &Cache{
		MaxSize:    1 << 20,
		MaxEntries: 100,
		DefaultTTL: caddy.Duration(time.Minute),
	}
	if mutate != nil {
		mutate(c)
	}
	if err := c.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision cache: %v", err)
	}
	t.Cleanup(func() { _ = c.Cleanup() })
	return c
}

func cacheRequest(t *testing.T, c *Cache, req *http.Request, next caddyhttp.Handler) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	if err := c.ServeHTTP(rec, req, next); err != nil {
		t.Fatalf("ServeHTTP returned error: %v", err)
	}
	return rec
}

func newGetRequest(target string) *http.Request {
	return httptest.NewRequest(http.MethodGet, target, nil)
}

func TestCacheHitStoresAndServesResponse(t *testing.T) {
	var upstreamCalls int32
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		atomic.AddInt32(&upstreamCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte(`{"answer":42}`))
		return nil
	})
	c := newTestCache(t, nil)

	first := cacheRequest(t, c, newGetRequest("http://example.com/api/answer"), next)
	if first.Code != http.StatusOK {
		t.Fatalf("first status = %d, want 200", first.Code)
	}
	if body := first.Body.String(); body != `{"answer":42}` {
		t.Fatalf("first body = %q", body)
	}
	if got := first.Header().Get("X-Cache"); got != "MISS" {
		t.Fatalf("first X-Cache = %q, want MISS", got)
	}
	if calls := atomic.LoadInt32(&upstreamCalls); calls != 1 {
		t.Fatalf("upstream calls after first = %d, want 1", calls)
	}

	second := cacheRequest(t, c, newGetRequest("http://example.com/api/answer"), next)
	if second.Code != http.StatusOK {
		t.Fatalf("second status = %d, want 200", second.Code)
	}
	if body := second.Body.String(); body != `{"answer":42}` {
		t.Fatalf("second body = %q", body)
	}
	if got := second.Header().Get("X-Cache"); got != "HIT" {
		t.Fatalf("second X-Cache = %q, want HIT", got)
	}
	if calls := atomic.LoadInt32(&upstreamCalls); calls != 1 {
		t.Fatalf("upstream calls after hit = %d, want 1", calls)
	}
	if age := second.Header().Get("Age"); age == "" {
		t.Error("cached response is missing Age header")
	}
}

func TestCacheConditionalRequests(t *testing.T) {
	var upstreamCalls int32
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		atomic.AddInt32(&upstreamCalls, 1)
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("ETag", `"abc-123"`)
		w.Header().Set("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")
		_, _ = w.Write([]byte("fresh representation"))
		return nil
	})
	c := newTestCache(t, nil)
	cacheRequest(t, c, newGetRequest("http://example.com/api/item"), next)

	t.Run("matching etag returns 304", func(t *testing.T) {
		req := newGetRequest("http://example.com/api/item")
		req.Header.Set("If-None-Match", `W/"abc-123"`)
		rec := cacheRequest(t, c, req, next)
		if rec.Code != http.StatusNotModified {
			t.Fatalf("status = %d, want 304; body=%q", rec.Code, rec.Body.String())
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("304 body = %q, want empty", rec.Body.String())
		}
		if got := rec.Header().Get("ETag"); got != `"abc-123"` {
			t.Errorf("ETag = %q, want cached validator", got)
		}
		if got := rec.Header().Get("X-Cache"); got != "HIT" {
			t.Errorf("X-Cache = %q, want HIT", got)
		}
		if calls := atomic.LoadInt32(&upstreamCalls); calls != 1 {
			t.Fatalf("upstream calls = %d, want 1", calls)
		}
	})

	t.Run("non-matching etag returns cached 200", func(t *testing.T) {
		req := newGetRequest("http://example.com/api/item")
		req.Header.Set("If-None-Match", `"different"`)
		rec := cacheRequest(t, c, req, next)
		if rec.Code != http.StatusOK || rec.Body.String() != "fresh representation" {
			t.Fatalf("unexpected response code=%d body=%q", rec.Code, rec.Body.String())
		}
		if calls := atomic.LoadInt32(&upstreamCalls); calls != 1 {
			t.Fatalf("upstream calls = %d, want 1", calls)
		}
	})

	t.Run("matching last modified returns 304", func(t *testing.T) {
		req := newGetRequest("http://example.com/api/item")
		req.Header.Set("If-Modified-Since", "Wed, 21 Oct 2015 07:28:00 GMT")
		rec := cacheRequest(t, c, req, next)
		if rec.Code != http.StatusNotModified {
			t.Fatalf("status = %d, want 304", rec.Code)
		}
	})

	t.Run("older modified date returns cached 200", func(t *testing.T) {
		req := newGetRequest("http://example.com/api/item")
		req.Header.Set("If-Modified-Since", "Tue, 20 Oct 2015 07:28:00 GMT")
		rec := cacheRequest(t, c, req, next)
		if rec.Code != http.StatusOK || rec.Body.String() != "fresh representation" {
			t.Fatalf("unexpected response code=%d body=%q", rec.Code, rec.Body.String())
		}
	})
}

func TestNoStoreContentIsNeverCached(t *testing.T) {
	for _, tc := range []struct {
		name       string
		responseCC string
		requestCC  string
		wantCache  string
	}{
		{name: "response no-store", responseCC: "no-store", wantCache: "BYPASS"},
		{name: "request no-store", responseCC: "public, max-age=60", requestCC: "no-store", wantCache: "BYPASS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int32
			next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				atomic.AddInt32(&calls, 1)
				if tc.responseCC != "" {
					w.Header().Set("Cache-Control", tc.responseCC)
				}
				_, _ = fmt.Fprintf(w, "call-%d", atomic.LoadInt32(&calls))
				return nil
			})
			c := newTestCache(t, nil)

			for i := 0; i < 2; i++ {
				req := newGetRequest("http://example.com/api/private")
				if tc.requestCC != "" {
					req.Header.Set("Cache-Control", tc.requestCC)
				}
				rec := cacheRequest(t, c, req, next)
				if got := rec.Header().Get("X-Cache"); got != tc.wantCache {
					t.Errorf("request %d X-Cache = %q, want %q", i+1, got, tc.wantCache)
				}
			}
			if calls := atomic.LoadInt32(&calls); calls != 2 {
				t.Fatalf("upstream calls = %d, want 2", calls)
			}
			if stats := c.Stats(); stats.Entries != 0 || stats.Stored != 0 {
				t.Fatalf("cache stored entries=%d stored-counter=%d, want zero", stats.Entries, stats.Stored)
			}
		})
	}
}

func TestPersonalizedRequestsUseSeparateKeys(t *testing.T) {
	t.Run("cookie identity is keyed by default", func(t *testing.T) {
		var calls int32
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			atomic.AddInt32(&calls, 1)
			w.Header().Set("Cache-Control", "public, max-age=60")
			_, _ = fmt.Fprintf(w, "hello %s", r.Cookies())
			cookie := r.Header.Get("Cookie")
			_, _ = fmt.Fprintf(w, "cookie=%s", cookie)
			return nil
		})
		c := newTestCache(t, nil)

		alice := newGetRequest("http://example.com/api/me")
		alice.Header.Set("Cookie", "session=alice")
		bob := newGetRequest("http://example.com/api/me")
		bob.Header.Set("Cookie", "session=bob")

		recAlice := cacheRequest(t, c, alice, next)
		recBob := cacheRequest(t, c, bob, next)
		if !strings.Contains(recAlice.Body.String(), "session=alice") {
			t.Fatalf("alice body = %q", recAlice.Body.String())
		}
		if !strings.Contains(recBob.Body.String(), "session=bob") {
			t.Fatalf("bob body = %q", recBob.Body.String())
		}
		if calls := atomic.LoadInt32(&calls); calls != 2 {
			t.Fatalf("initial personalized calls = %d, want 2", calls)
		}

		recAliceAgain := cacheRequest(t, c, alice, next)
		recBobAgain := cacheRequest(t, c, bob, next)
		if recAliceAgain.Header().Get("X-Cache") != "HIT" || recBobAgain.Header().Get("X-Cache") != "HIT" {
			t.Fatalf("repeat headers alice=%q bob=%q, want HIT/HIT", recAliceAgain.Header().Get("X-Cache"), recBobAgain.Header().Get("X-Cache"))
		}
		if recAliceAgain.Body.String() != recAlice.Body.String() || recBobAgain.Body.String() != recBob.Body.String() {
			t.Fatal("personalized cached bodies changed")
		}
		if calls := atomic.LoadInt32(&calls); calls != 2 {
			t.Fatalf("calls after repeat = %d, want 2", calls)
		}
	})

	t.Run("response vary header learns additional key", func(t *testing.T) {
		var calls int32
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			atomic.AddInt32(&calls, 1)
			w.Header().Set("Cache-Control", "public, max-age=60")
			w.Header().Set("Vary", "X-User-ID")
			_, _ = fmt.Fprintf(w, "user=%s", r.Header.Get("X-User-ID"))
			return nil
		})
		c := newTestCache(t, nil)

		first := newGetRequest("http://example.com/api/profile")
		first.Header.Set("X-User-ID", "ada")
		cacheRequest(t, c, first, next)

		again := newGetRequest("http://example.com/api/profile")
		again.Header.Set("X-User-ID", "ada")
		rec := cacheRequest(t, c, again, next)
		if rec.Header().Get("X-Cache") != "HIT" {
			t.Fatalf("same Vary dimension X-Cache = %q, want HIT", rec.Header().Get("X-Cache"))
		}

		other := newGetRequest("http://example.com/api/profile")
		other.Header.Set("X-User-ID", "grace")
		recOther := cacheRequest(t, c, other, next)
		if recOther.Body.String() != "user=grace" || recOther.Header().Get("X-Cache") != "MISS" {
			t.Fatalf("other user response code/body/cache = %d %q %q", recOther.Code, recOther.Body.String(), recOther.Header().Get("X-Cache"))
		}
		if calls := atomic.LoadInt32(&calls); calls != 2 {
			t.Fatalf("upstream calls = %d, want 2", calls)
		}
	})
}

func TestCacheLRUEvictionByEntriesAndBytes(t *testing.T) {
	t.Run("max entries", func(t *testing.T) {
		c := newTestCache(t, func(c *Cache) {
			c.MaxSize = 1 << 20
			c.MaxEntries = 3
		})
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			w.Header().Set("Cache-Control", "public, max-age=60")
			_, _ = fmt.Fprintf(w, "body-%s", strings.TrimPrefix(r.URL.Path, "/"))
			return nil
		})
		keys := make([]string, 4)
		for i := 0; i < 4; i++ {
			req := newGetRequest(fmt.Sprintf("http://example.com/%d", i))
			cacheRequest(t, c, req, next)
			keys[i] = cacheKey(req, c.varyHeaderNames())
		}
		if entries, _, evictions := c.store.Stats(); entries != 3 || evictions == 0 {
			t.Fatalf("store stats entries=%d evictions=%d, want 3 and >0", entries, evictions)
		}
		if c.store.Get(keys[0]) != nil {
			t.Error("least recently used /0 entry was not evicted")
		}
		for i := 1; i < 4; i++ {
			if c.store.Get(keys[i]) == nil {
				t.Errorf("entry /%d was unexpectedly evicted", i)
			}
		}
	})

	t.Run("max bytes", func(t *testing.T) {
		c := newTestCache(t, func(c *Cache) {
			c.MaxSize = 20
			c.MaxEntries = 100
		})
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			w.Header().Set("Cache-Control", "public, max-age=60")
			_, _ = fmt.Fprint(w, "0123456789") // ten bytes
			return nil
		})
		keys := make([]string, 3)
		for i := 0; i < 3; i++ {
			req := newGetRequest(fmt.Sprintf("http://example.com/byte-%d", i))
			cacheRequest(t, c, req, next)
			keys[i] = cacheKey(req, c.varyHeaderNames())
		}
		if entries, bytes, _ := c.store.Stats(); entries != 2 || bytes != 20 {
			t.Fatalf("store stats entries=%d bytes=%d, want 2 entries and 20 bytes", entries, bytes)
		}
		if c.store.Get(keys[0]) != nil {
			t.Error("oldest byte entry was not evicted")
		}
		if c.store.Get(keys[1]) == nil || c.store.Get(keys[2]) == nil {
			t.Error("newer byte entries should remain")
		}
	})

	t.Run("response larger than limit is not cached", func(t *testing.T) {
		var calls int32
		c := newTestCache(t, func(c *Cache) { c.MaxSize = 4 })
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			atomic.AddInt32(&calls, 1)
			w.Header().Set("Cache-Control", "public, max-age=60")
			_, _ = fmt.Fprint(w, "too-large-body")
			return nil
		})
		req := newGetRequest("http://example.com/large")
		cacheRequest(t, c, req, next)
		cacheRequest(t, c, req, next)
		if calls := atomic.LoadInt32(&calls); calls != 2 {
			t.Fatalf("large response upstream calls = %d, want 2", calls)
		}
		if stats := c.Stats(); stats.Entries != 0 {
			t.Fatalf("entries = %d, want 0", stats.Entries)
		}
	})
}

func TestCacheDoesNotCacheNonGet(t *testing.T) {
	var calls int32
	c := newTestCache(t, nil)
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		atomic.AddInt32(&calls, 1)
		_, _ = fmt.Fprint(w, "created")
		return nil
	})
	for range 2 {
		req := httptest.NewRequest(http.MethodPost, "http://example.com/api/create", strings.NewReader("{}"))
		rec := cacheRequest(t, c, req, next)
		if rec.Code != http.StatusOK || rec.Body.String() != "created" {
			t.Fatalf("unexpected POST response %d %q", rec.Code, rec.Body.String())
		}
	}
	if calls := atomic.LoadInt32(&calls); calls != 2 {
		t.Fatalf("POST calls = %d, want 2", calls)
	}
}

func TestCacheControlAndETagHelpers(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	headers := http.Header{}
	headers.Set("Cache-Control", "public, max-age=30")
	if got := computeFreshUntil(headers, now, time.Minute); !got.Equal(now.Add(30 * time.Second)) {
		t.Errorf("max-age freshness = %v, want %v", got, now.Add(30*time.Second))
	}

	headers = http.Header{}
	headers.Set("Cache-Control", "no-cache")
	if got := computeFreshUntil(headers, now, time.Minute); !got.IsZero() {
		t.Errorf("no-cache freshness = %v, want zero", got)
	}

	if !etagListMatches(`W/"abc", "def"`, `"abc"`) {
		t.Error("weak ETag should match strong stored opaque tag for conditional request")
	}
	if etagListMatches(`"nope"`, `"abc"`) {
		t.Error("non-matching ETag was accepted")
	}
	if !etagListMatches("*", `"abc"`) {
		t.Error("wildcard If-None-Match should match an existing entry")
	}
}
