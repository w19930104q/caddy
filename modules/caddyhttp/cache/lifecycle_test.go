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
	"net/http"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

func TestCacheValidateAppliesDefaultsAndRejectsNegativeValues(t *testing.T) {
	c := &Cache{}
	if err := c.Validate(); err != nil {
		t.Fatalf("zero config validation failed: %v", err)
	}
	if c.MaxSize != defaultMaxCacheBytes {
		t.Errorf("default MaxSize = %d, want %d", c.MaxSize, defaultMaxCacheBytes)
	}
	if c.MaxEntries != defaultMaxCacheEntries {
		t.Errorf("default MaxEntries = %d, want %d", c.MaxEntries, defaultMaxCacheEntries)
	}
	if c.DefaultTTL != defaultCacheTTL {
		t.Errorf("default DefaultTTL = %s, want %s", time.Duration(c.DefaultTTL), time.Duration(defaultCacheTTL))
	}

	for _, tc := range []struct {
		name   string
		mutate func(*Cache)
	}{
		{name: "negative max size", mutate: func(c *Cache) { c.MaxSize = -1 }},
		{name: "negative max entries", mutate: func(c *Cache) { c.MaxEntries = -1 }},
		{name: "negative ttl", mutate: func(c *Cache) { c.DefaultTTL = caddy.Duration(-time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := &Cache{}
			tc.mutate(invalid)
			if err := invalid.Validate(); err == nil {
				t.Fatal("expected validation error, got nil")
			}
		})
	}
}

func TestCacheCleanupIsIdempotent(t *testing.T) {
	c := newTestCache(t, nil)
	if err := c.Cleanup(); err != nil {
		t.Fatalf("first cleanup failed: %v", err)
	}
	if err := c.Cleanup(); err != nil {
		t.Fatalf("second cleanup failed: %v", err)
	}
}

func TestCacheStorePurgeExpired(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	store := newCacheStore(1024, 10)
	old := &Entry{Key: "old", Body: []byte("old"), CreatedAt: now.Add(-time.Hour), FreshUntil: now.Add(-time.Minute)}
	fresh := &Entry{Key: "fresh", Body: []byte("fresh"), CreatedAt: now, FreshUntil: now.Add(time.Hour)}
	if !store.Set(old) || !store.Set(fresh) {
		t.Fatal("setting test entries failed")
	}

	if removed := store.PurgeExpired(now); removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if store.Get(old.Key) != nil {
		t.Error("expired entry was not removed")
	}
	if store.Get(fresh.Key) == nil {
		t.Error("fresh entry was removed")
	}
}

func TestComputeFreshUntilExpiresAndHeuristic(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	expires := httpHeaderWith("Expires", "Mon, 20 Nov 2023 00:00:00 GMT")
	got := computeFreshUntil(expires, now, time.Minute)
	want := time.Unix(1700438400, 0)
	if !got.Equal(want) {
		t.Errorf("Expires freshness = %s, want %s", got, want)
	}

	lastModified := httpHeaderWith("Last-Modified", "Mon, 20 Nov 2023 00:00:00 GMT", "Date", "Mon, 20 Nov 2023 01:00:00 GMT")
	got = computeFreshUntil(lastModified, now, 0)
	// The origin age is one hour; the RFC-style heuristic is 10% = six minutes.
	want = now.Add(6 * time.Minute)
	if !got.Equal(want) {
		t.Errorf("heuristic freshness = %s, want %s", got, want)
	}
}

func httpHeaderWith(values ...string) http.Header {
	h := make(http.Header)
	for i := 0; i < len(values); i += 2 {
		h.Set(values[i], values[i+1])
	}
	return h
}
