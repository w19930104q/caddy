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

package ratelimit

import (
	"container/list"
	"slices"
	"sync"
	"time"
)

// rateDecision describes whether a request may proceed and, when it may not,
// how long the client should wait before another request can fit in the
// sliding window.
type rateDecision struct {
	Allowed    bool
	RetryAfter time.Duration
	Remaining  int
	Count      int
}

// keyState stores the timestamps of accepted requests for one rate-limit key.
type keyState struct {
	key      string
	events   []time.Time
	lastSeen time.Time
}

// prune removes timestamps outside the trailing sliding window. The cutoff is
// exclusive at the window boundary, so an event exactly one window old is no
// longer counted.
func (k *keyState) prune(cutoff time.Time) {
	k.events = slices.DeleteFunc(k.events, func(event time.Time) bool {
		return !event.After(cutoff)
	})
}

// slidingWindowLimiter keeps an independent sliding-window counter for each
// key. The number of keys is bounded by maxKeys; least-recently-used keys are
// evicted when the bound is reached. Inactive keys are also removed by both
// request-driven pruning and the optional background sweeper.
type slidingWindowLimiter struct {
	mu        sync.Mutex
	limit     int
	window    time.Duration
	idleTTL   time.Duration
	maxKeys   int
	now       func() time.Time
	keys      map[string]*list.Element
	lru       *list.List
	stopCh    chan struct{}
	doneCh    chan struct{}
	closeOnce sync.Once
}

func newSlidingWindowLimiter(limit int, window, idleTTL time.Duration, maxKeys int, now func() time.Time) *slidingWindowLimiter {
	if now == nil {
		now = time.Now
	}
	return &slidingWindowLimiter{
		limit:   limit,
		window:  window,
		idleTTL: idleTTL,
		maxKeys: maxKeys,
		now:     now,
		keys:    make(map[string]*list.Element),
		lru:     list.New(),
	}
}

// allow records a request if the key is still within its quota. Rejected
// requests are not added to the window because they did not consume a slot.
func (l *slidingWindowLimiter) allow(key string) rateDecision {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	cutoff := now.Add(-l.window)

	element, exists := l.keys[key]
	if !exists {
		l.sweepLocked(now)
		if l.lru.Len() >= l.maxKeys {
			l.evictOldestLocked()
		}

		state := &keyState{key: key}
		element = l.lru.PushFront(state)
		l.keys[key] = element
	}

	state := element.Value.(*keyState)
	state.prune(cutoff)
	l.lru.MoveToFront(element)
	state.lastSeen = now

	count := len(state.events)
	if count >= l.limit {
		retryAfter := state.events[0].Add(l.window).Sub(now)
		if retryAfter <= 0 {
			retryAfter = time.Second
		}
		return rateDecision{
			Allowed:    false,
			RetryAfter: retryAfter,
			Count:      count,
		}
	}

	state.events = append(state.events, now)
	return rateDecision{
		Allowed:   true,
		Remaining: l.limit - count - 1,
		Count:     count + 1,
	}
}

// sweep removes keys that have not been active for idleTTL. It returns the
// number of removed keys.
func (l *slidingWindowLimiter) sweep() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sweepLocked(l.now())
}

func (l *slidingWindowLimiter) sweepLocked(now time.Time) int {
	removed := 0
	for element := l.lru.Back(); element != nil; {
		previous := element.Prev()
		state := element.Value.(*keyState)
		state.prune(now.Add(-l.window))
		if now.Sub(state.lastSeen) >= l.idleTTL {
			delete(l.keys, state.key)
			l.lru.Remove(element)
			removed++
		}
		element = previous
	}
	return removed
}

func (l *slidingWindowLimiter) evictOldestLocked() {
	oldest := l.lru.Back()
	if oldest == nil {
		return
	}
	state := oldest.Value.(*keyState)
	delete(l.keys, state.key)
	l.lru.Remove(oldest)
}

// start runs the periodic inactive-key cleanup. It is safe to call more than
// once; only the first call starts the goroutine.
func (l *slidingWindowLimiter) start() {
	l.mu.Lock()
	if l.stopCh != nil {
		l.mu.Unlock()
		return
	}
	l.stopCh = make(chan struct{})
	l.doneCh = make(chan struct{})
	stopCh := l.stopCh
	doneCh := l.doneCh
	l.mu.Unlock()

	interval := min(l.idleTTL/2, time.Minute)
	interval = max(interval, time.Second)

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				l.sweep()
			case <-stopCh:
				close(doneCh)
				return
			}
		}
	}()
}

// close stops the background sweeper and waits for it to exit.
func (l *slidingWindowLimiter) close() {
	l.closeOnce.Do(func() {
		l.mu.Lock()
		stopCh := l.stopCh
		doneCh := l.doneCh
		l.mu.Unlock()
		if stopCh == nil {
			return
		}
		close(stopCh)
		<-doneCh
	})
}
