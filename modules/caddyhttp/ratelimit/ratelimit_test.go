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
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

type fakeClock struct {
	nanos atomic.Int64
}

func (c *fakeClock) Now() time.Time {
	return time.Unix(0, c.nanos.Load()).UTC()
}

func (c *fakeClock) Advance(d time.Duration) {
	c.nanos.Add(int64(d))
}

func keyCount(limiter *slidingWindowLimiter) int {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	return len(limiter.keys)
}

func TestSlidingWindowRollsForward(t *testing.T) {
	clock := &fakeClock{}
	limiter := newSlidingWindowLimiter(2, time.Second, 2*time.Second, 10, clock.Now)

	decision := limiter.allow("client")
	if !decision.Allowed || decision.Remaining != 1 {
		t.Fatalf("first request: allowed=%t remaining=%d, want allowed with 1 remaining", decision.Allowed, decision.Remaining)
	}

	clock.Advance(500 * time.Millisecond)
	decision = limiter.allow("client")
	if !decision.Allowed || decision.Remaining != 0 {
		t.Fatalf("second request: allowed=%t remaining=%d, want allowed with 0 remaining", decision.Allowed, decision.Remaining)
	}

	decision = limiter.allow("client")
	if decision.Allowed {
		t.Fatal("third request was allowed; want 429 decision after limit")
	}
	if decision.RetryAfter != 500*time.Millisecond {
		t.Fatalf("retry after = %v, want 500ms", decision.RetryAfter)
	}

	// At exactly one window after the first event, that event leaves the
	// window while the event at 500ms remains.
	clock.Advance(500 * time.Millisecond)
	decision = limiter.allow("client")
	if !decision.Allowed {
		t.Fatalf("request after window roll was rejected: %+v", decision)
	}
}

func TestSlidingWindowKeysAreIndependent(t *testing.T) {
	limiter := newSlidingWindowLimiter(1, time.Minute, 2*time.Minute, 10, time.Now)

	if decision := limiter.allow("a"); !decision.Allowed {
		t.Fatal("first key-a request was rejected")
	}
	if decision := limiter.allow("a"); decision.Allowed {
		t.Fatal("second key-a request was allowed")
	}
	if decision := limiter.allow("b"); !decision.Allowed {
		t.Fatal("key-b request was rejected by key-a's counter")
	}
}

func TestSlidingWindowEvictsLeastRecentlyUsedKey(t *testing.T) {
	clock := &fakeClock{}
	limiter := newSlidingWindowLimiter(2, time.Minute, time.Hour, 2, clock.Now)

	limiter.allow("a")
	clock.Advance(time.Second)
	limiter.allow("b")
	clock.Advance(time.Second)
	limiter.allow("c")

	if got := keyCount(limiter); got != 2 {
		t.Fatalf("key count = %d, want 2", got)
	}
	if _, ok := limiter.keys["a"]; ok {
		t.Error("oldest key a was not evicted when max_keys was reached")
	}
	if _, ok := limiter.keys["b"]; !ok {
		t.Error("key b was unexpectedly evicted")
	}
	if _, ok := limiter.keys["c"]; !ok {
		t.Error("new key c was not retained")
	}

	// Accessing b makes it more recent than c; adding a again evicts c.
	limiter.allow("b")
	clock.Advance(time.Second)
	limiter.allow("a")
	if _, ok := limiter.keys["c"]; ok {
		t.Error("least-recently-used key c was not evicted on new insertion")
	}
	if _, ok := limiter.keys["a"]; !ok || keyCount(limiter) != 2 {
		t.Fatalf("LRU state after reinsertion is wrong: keys=%v count=%d", limiter.keys, keyCount(limiter))
	}
}

func TestSlidingWindowSweepsInactiveKeys(t *testing.T) {
	clock := &fakeClock{}
	limiter := newSlidingWindowLimiter(10, 50*time.Millisecond, 100*time.Millisecond, 10, clock.Now)

	limiter.allow("inactive")
	clock.Advance(101 * time.Millisecond)

	if removed := limiter.sweep(); removed != 1 {
		t.Fatalf("sweep removed %d keys, want 1", removed)
	}
	if got := keyCount(limiter); got != 0 {
		t.Fatalf("key count after sweep = %d, want 0", got)
	}
}

func TestSlidingWindowConcurrentAccess(t *testing.T) {
	limiter := newSlidingWindowLimiter(1_000, time.Minute, time.Hour, 64, time.Now)

	var wg sync.WaitGroup
	for goroutine := 0; goroutine < 16; goroutine++ {
		wg.Add(1)
		go func(goroutine int) {
			defer wg.Done()
			for request := 0; request < 1_000; request++ {
				key := fmt.Sprintf("key-%d", request%32)
				_ = limiter.allow(key)
			}
		}(goroutine)
	}
	wg.Wait()

	if got := keyCount(limiter); got > 32 {
		t.Fatalf("tracked key count = %d, want at most 32", got)
	}
}

func TestRateLimitHandlerClientIP(t *testing.T) {
	clock := &fakeClock{}
	handler := &RateLimit{
		Limit:   2,
		Window:  caddy.Duration(time.Second),
		MaxKeys: 10,
		IdleTTL: caddy.Duration(2 * time.Second),
		Clock:   clock.Now,
	}

	var nextCalls int
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		nextCalls++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream"))
		return nil
	})

	for request := 0; request < 2; request++ {
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		req.RemoteAddr = "203.0.113.10:51234"

		if err := handler.ServeHTTP(recorder, req, next); err != nil {
			t.Fatalf("request %d returned error: %v", request+1, err)
		}
		if recorder.Code != http.StatusOK || recorder.Body.String() != "upstream" {
			t.Fatalf("request %d: code=%d body=%q, want 200 upstream", request+1, recorder.Code, recorder.Body.String())
		}
	}

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.RemoteAddr = "203.0.113.10:51234"
	if err := handler.ServeHTTP(recorder, req, next); err != nil {
		t.Fatalf("rate-limited request returned error: %v", err)
	}
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("third request code = %d, want 429", recorder.Code)
	}
	if retryAfter := recorder.Header().Get(retryAfterHeader); retryAfter != "1" {
		t.Fatalf("Retry-After = %q, want 1", retryAfter)
	}
	if nextCalls != 2 {
		t.Fatalf("next handler calls = %d, want 2", nextCalls)
	}

	otherRecorder := httptest.NewRecorder()
	otherReq := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	otherReq.RemoteAddr = "203.0.113.11:51234"
	if err := handler.ServeHTTP(otherRecorder, otherReq, next); err != nil {
		t.Fatalf("request from another IP returned error: %v", err)
	}
	if otherRecorder.Code != http.StatusOK {
		t.Fatalf("another client code = %d, want 200", otherRecorder.Code)
	}
}

func TestRateLimitHandlerUsesResolvedClientIPVar(t *testing.T) {
	handler := &RateLimit{
		Limit:   1,
		Window:  caddy.Duration(time.Minute),
		MaxKeys: 10,
		IdleTTL: caddy.Duration(2 * time.Minute),
	}

	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	ctx := context.WithValue(req.Context(), caddyhttp.VarsCtxKey, map[string]any{
		caddyhttp.ClientIPVarKey: "198.51.100.7",
	})
	req = req.WithContext(ctx)

	recorder := httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })
	if err := handler.ServeHTTP(recorder, req, next); err != nil {
		t.Fatal(err)
	}

	if len(handler.limiter.keys) != 1 {
		t.Fatalf("tracked keys = %d, want 1", len(handler.limiter.keys))
	}
	var key string
	for tracked := range handler.limiter.keys {
		key = tracked
	}
	if !strings.Contains(key, "198.51.100.7") || strings.Contains(key, "10.0.0.1") {
		t.Fatalf("key = %q, want resolved client IP variable rather than direct peer", key)
	}
}

func TestRateLimitHandlerCountsByHeader(t *testing.T) {
	clock := &fakeClock{}
	handler := &RateLimit{
		Limit:   1,
		Window:  caddy.Duration(time.Second),
		Key:     "header:X-API-Key",
		MaxKeys: 10,
		IdleTTL: caddy.Duration(2 * time.Second),
		Clock:   clock.Now,
	}
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})

	send := func(headerValue string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		req.RemoteAddr = "192.0.2.1:1234"
		if headerValue != "" {
			req.Header.Set("x-api-key", headerValue)
		}
		if err := handler.ServeHTTP(recorder, req, next); err != nil {
			t.Fatalf("request with header %q returned error: %v", headerValue, err)
		}
		return recorder
	}

	if recorder := send("key-a"); recorder.Code != http.StatusOK {
		t.Fatalf("first key-a request code = %d, want 200", recorder.Code)
	}
	if recorder := send("key-a"); recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("second key-a request code = %d, want 429", recorder.Code)
	}
	if retryAfter := send("key-b").Code; retryAfter != http.StatusOK {
		t.Fatalf("key-b request code = %d, want 200 because header keys are isolated", retryAfter)
	}
	if recorder := send(""); recorder.Code != http.StatusOK {
		t.Fatalf("first request without header code = %d, want 200", recorder.Code)
	}
	if recorder := send(""); recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("second request without header code = %d, want 429", recorder.Code)
	}
}

func TestRateLimitRulesAreIndependentAcrossHandlerInstances(t *testing.T) {
	newHandler := func() *RateLimit {
		return &RateLimit{
			Limit:   1,
			Window:  caddy.Duration(time.Minute),
			MaxKeys: 10,
			IdleTTL: caddy.Duration(2 * time.Minute),
		}
	}

	first := newHandler()
	second := newHandler()
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})
	send := func(handler *RateLimit) int {
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://site.example/", nil)
		req.RemoteAddr = "198.51.100.20:1234"
		if err := handler.ServeHTTP(recorder, req, next); err != nil {
			t.Fatal(err)
		}
		return recorder.Code
	}

	if code := send(first); code != http.StatusOK {
		t.Fatalf("first rule initial request code = %d, want 200", code)
	}
	if code := send(first); code != http.StatusTooManyRequests {
		t.Fatalf("first rule repeated request code = %d, want 429", code)
	}
	if code := send(second); code != http.StatusOK {
		t.Fatalf("second site rule request code = %d, want 200; counters must not be shared", code)
	}
}

func TestParseCaddyfile(t *testing.T) {
	t.Run("block configuration", func(t *testing.T) {
		input := `rate_limit {
			limit 3
			window 2s
			key header X-API-Key
			max_keys 7
			idle_ttl 3s
		}`
		dispenser := caddyfile.NewTestDispenser(input)
		handler, err := parseCaddyfile(httpcaddyfile.Helper{Dispenser: dispenser})
		if err != nil {
			t.Fatalf("parseCaddyfile returned error: %v", err)
		}
		rl, ok := handler.(*RateLimit)
		if !ok {
			t.Fatalf("handler type = %T, want *RateLimit", handler)
		}
		if rl.Limit != 3 || rl.Window != caddy.Duration(2*time.Second) ||
			rl.Key != "header:X-API-Key" || rl.MaxKeys != 7 ||
			rl.IdleTTL != caddy.Duration(3*time.Second) {
			t.Fatalf("unexpected parsed config: %+v", rl)
		}
	})

	t.Run("inline arguments", func(t *testing.T) {
		input := `rate_limit 5 1m header X-Token`
		dispenser := caddyfile.NewTestDispenser(input)
		handler, err := parseCaddyfile(httpcaddyfile.Helper{Dispenser: dispenser})
		if err != nil {
			t.Fatalf("parseCaddyfile returned error: %v", err)
		}
		rl := handler.(*RateLimit)
		if rl.Limit != 5 || rl.Window != caddy.Duration(time.Minute) || rl.Key != "header:X-Token" {
			t.Fatalf("unexpected inline config: %+v", rl)
		}
	})

	t.Run("unknown subdirective", func(t *testing.T) {
		input := `rate_limit {
			bogus value
		}`
		dispenser := caddyfile.NewTestDispenser(input)
		if _, err := parseCaddyfile(httpcaddyfile.Helper{Dispenser: dispenser}); err == nil {
			t.Fatal("expected error for unknown subdirective, got none")
		}
	})
}

func TestRateLimitModuleJSONAndLifecycle(t *testing.T) {
	info := RateLimit{}.CaddyModule()
	if info.ID != "http.handlers.rate_limit" {
		t.Fatalf("module ID = %q, want http.handlers.rate_limit", info.ID)
	}

	module := info.New()
	rl, ok := module.(*RateLimit)
	if !ok {
		t.Fatalf("New returned %T, want *RateLimit", module)
	}

	config := `{
		"limit": 4,
		"window": "250ms",
		"key": "header:X-Test",
		"max_keys": 3,
		"idle_ttl": "1s"
	}`
	if err := json.Unmarshal([]byte(config), rl); err != nil {
		t.Fatalf("unmarshaling JSON config: %v", err)
	}

	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	if err := rl.Provision(ctx); err != nil {
		t.Fatalf("Provision returned error: %v", err)
	}
	if err := rl.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	if err := rl.Cleanup(); err != nil {
		t.Fatalf("Cleanup returned error: %v", err)
	}
}

func TestRateLimitValidateDefaultsAndBounds(t *testing.T) {
	rl := &RateLimit{Limit: 10, Window: caddy.Duration(time.Second)}
	if err := rl.Validate(); err != nil {
		t.Fatalf("Validate with defaults returned error: %v", err)
	}
	if rl.MaxKeys != defaultMaxKeys {
		t.Errorf("MaxKeys default = %d, want %d", rl.MaxKeys, defaultMaxKeys)
	}
	if want := caddy.Duration(2 * time.Second); rl.IdleTTL != want {
		t.Errorf("IdleTTL default = %s, want %s", time.Duration(rl.IdleTTL), time.Duration(want))
	}
	if rl.Key != keyClientIP {
		t.Errorf("Key default = %q, want %q", rl.Key, keyClientIP)
	}

	for _, tc := range []struct {
		name   string
		modify func(*RateLimit)
	}{
		{name: "zero limit", modify: func(r *RateLimit) { r.Limit = 0 }},
		{name: "zero window", modify: func(r *RateLimit) { r.Window = 0 }},
		{name: "negative max keys", modify: func(r *RateLimit) { r.MaxKeys = -1 }},
		{name: "idle ttl shorter than window", modify: func(r *RateLimit) {
			r.IdleTTL = caddy.Duration(500 * time.Millisecond)
		}},
		{name: "empty header name", modify: func(r *RateLimit) { r.Key = "header:" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := &RateLimit{Limit: 10, Window: caddy.Duration(time.Second)}
			tc.modify(invalid)
			if err := invalid.Validate(); err == nil {
				t.Fatal("expected validation error, got none")
			}
		})
	}
}

func TestRetryAfterUsesIntegerSeconds(t *testing.T) {
	// The HTTP Retry-After delta-seconds header is an integer; the handler
	// rounds a fractional wait upward so clients do not retry before a slot
	// can open.
	clock := &fakeClock{}
	rl := &RateLimit{
		Limit:   1,
		Window:  caddy.Duration(1500 * time.Millisecond),
		Clock:   clock.Now,
		MaxKeys: 1,
		IdleTTL: caddy.Duration(3 * time.Second),
	}
	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.RemoteAddr = "192.0.2.1:1"
	next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })

	first := httptest.NewRecorder()
	if err := rl.ServeHTTP(first, req, next); err != nil {
		t.Fatal(err)
	}
	second := httptest.NewRecorder()
	if err := rl.ServeHTTP(second, req, next); err != nil {
		t.Fatal(err)
	}
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("code = %d, want 429", second.Code)
	}
	got := second.Header().Get(retryAfterHeader)
	seconds, err := strconv.Atoi(got)
	if err != nil || seconds < 2 {
		t.Fatalf("Retry-After = %q, want an integer of at least 2 seconds", got)
	}
}
