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
	"container/list"
	"net/http"
	"sync"
	"time"
)

// Entry is one cached HTTP response.
type Entry struct {
	// Key is the normalized request key used to store the entry.
	Key string

	// Status is the response status code.
	Status int

	// Header is a snapshot of the response headers.
	Header http.Header

	// Body is the complete response body.
	Body []byte

	// CreatedAt is when the entry was stored.
	CreatedAt time.Time

	// FreshUntil is the exclusive end of the explicit or computed freshness
	// lifetime. A zero value means the entry has no freshness lifetime and
	// remains reusable until evicted.
	FreshUntil time.Time

	// ETag is the response's entity tag, when present.
	ETag string

	// LastModified is the response's Last-Modified time, when valid.
	LastModified time.Time

	// Vary lists the request header field names named by the response Vary
	// header.
	Vary []string
}

// Size returns the number of response body bytes retained by the entry.
func (e *Entry) Size() int64 {
	return int64(len(e.Body))
}

// Fresh reports whether the entry is still within its freshness lifetime.
// Entries without a freshness deadline are considered fresh until evicted
// or explicitly bypassed by a request cache-control directive.
func (e *Entry) Fresh(now time.Time) bool {
	return e.FreshUntil.IsZero() || now.Before(e.FreshUntil)
}

// cacheStore is a bounded LRU store. Byte accounting covers response bodies;
// MaxEntries separately bounds the number of header/entry allocations.
type cacheStore struct {
	mu         sync.Mutex
	maxBytes   int64
	maxEntries int
	totalBytes int64
	evictions  int64
	items      map[string]*list.Element
	lru        *list.List
}

func newCacheStore(maxBytes int64, maxEntries int) *cacheStore {
	return &cacheStore{
		maxBytes:   maxBytes,
		maxEntries: maxEntries,
		items:      make(map[string]*list.Element),
		lru:        list.New(),
	}
}

// Get returns the entry for key and marks it as recently used.
func (s *cacheStore) Get(key string) *Entry {
	s.mu.Lock()
	defer s.mu.Unlock()

	element, ok := s.items[key]
	if !ok {
		return nil
	}
	s.lru.MoveToFront(element)
	return element.Value.(*Entry)
}

// Set stores entry and evicts least-recently-used entries until both limits
// are satisfied. It returns false when the entry alone exceeds maxBytes.
func (s *cacheStore) Set(entry *Entry) bool {
	if entry == nil || entry.Size() > s.maxBytes {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if oldElement, ok := s.items[entry.Key]; ok {
		s.removeElementLocked(oldElement)
	}

	element := s.lru.PushFront(entry)
	s.items[entry.Key] = element
	s.totalBytes += entry.Size()

	for s.totalBytes > s.maxBytes || len(s.items) > s.maxEntries {
		oldest := s.lru.Back()
		if oldest == nil {
			break
		}
		s.removeElementLocked(oldest)
	}

	return true
}

// PurgeExpired removes entries whose freshness deadline has passed. It returns
// the number of removed entries.
func (s *cacheStore) PurgeExpired(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	var removed int
	for key, element := range s.items {
		entry := element.Value.(*Entry)
		if !entry.Fresh(now) {
			s.removeElementLocked(element)
			delete(s.items, key)
			removed++
		}
	}
	return removed
}

// Stats returns current store occupancy and the number of LRU evictions.
func (s *cacheStore) Stats() (entries int, bytes int64, evictions int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items), s.totalBytes, s.evictions
}

func (s *cacheStore) removeElementLocked(element *list.Element) {
	entry := element.Value.(*Entry)
	key := entry.Key
	if current, ok := s.items[key]; ok && current == element {
		delete(s.items, key)
	}
	s.lru.Remove(element)
	s.totalBytes -= entry.Size()
	if s.totalBytes < 0 {
		s.totalBytes = 0
	}
	s.evictions++
}
