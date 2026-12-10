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

package integration

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddytest"
)

type cacheSampleBackend struct {
	data        atomic.Int64
	personal    atomic.Int64
	noStore     atomic.Int64
	conditional atomic.Int64
}

func (b *cacheSampleBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
	switch r.URL.Path {
	case "/api/data":
		calls := b.data.Add(1)
		time.Sleep(300 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("ETag", `"data-v1"`)
		_, _ = fmt.Fprintf(w, `{"endpoint":"data","calls":%d}`, calls)

	case "/api/personal":
		b.personal.Add(1)
		user := r.Header.Get("X-User-ID")
		if user == "" {
			user = "anonymous"
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("Vary", "X-User-ID, Cookie")
		_, _ = fmt.Fprintf(w, `{"user":%q}`, user)

	case "/api/no-store":
		calls := b.noStore.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, `{"call":%d}`, calls)

	case "/api/conditional":
		b.conditional.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("ETag", `"conditional-v1"`)
		w.Header().Set("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")
		_, _ = io.WriteString(w, "conditional body")

	default:
		http.NotFound(w, r)
	}
}

func TestHTTPCacheHandlerWithSampleBackend(t *testing.T) {
	backend := &cacheSampleBackend{}
	upstream := httptest.NewServer(backend)
	t.Cleanup(upstream.Close)
	upstreamPort := strings.TrimPrefix(upstream.URL, "http://127.0.0.1:")

	tester := caddytest.NewTester(t)
	tester.InitServer(fmt.Sprintf(`
{
	admin localhost:2999
}

http://127.0.0.1:19136 {
	cache {
		max_size 1MiB
		max_entries 100
		default_ttl 1m
		vary X-User-ID
	}
	reverse_proxy 127.0.0.1:%s
}
`, upstreamPort), "caddyfile")

	requestTimed := func(req *http.Request) (*http.Response, string, time.Duration) {
		t.Helper()
		start := time.Now()
		resp, err := tester.Client.Do(req)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("request %s: %v", req.URL, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read response body: %v", err)
		}
		return resp, string(body), elapsed
	}

	dataURL := "http://127.0.0.1:19136/api/data"
	firstReq, err := http.NewRequest(http.MethodGet, dataURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	firstResp, firstBody, missElapsed := requestTimed(firstReq)
	if firstResp.StatusCode != http.StatusOK || firstBody != `{"endpoint":"data","calls":1}` {
		t.Fatalf("first data response = %d %q", firstResp.StatusCode, firstBody)
	}
	if got := firstResp.Header.Get("X-Cache"); got != "MISS" {
		t.Errorf("first X-Cache = %q, want MISS", got)
	}
	if missElapsed < 250*time.Millisecond {
		t.Errorf("miss elapsed = %s, expected the slow sample backend delay", missElapsed)
	}

	secondReq, _ := http.NewRequest(http.MethodGet, dataURL, nil)
	secondResp, secondBody, hitElapsed := requestTimed(secondReq)
	if secondResp.StatusCode != http.StatusOK || secondBody != firstBody {
		t.Fatalf("cached data response = %d %q, want %q", secondResp.StatusCode, secondBody, firstBody)
	}
	if got := secondResp.Header.Get("X-Cache"); got != "HIT" {
		t.Errorf("second X-Cache = %q, want HIT", got)
	}
	if hitElapsed > 150*time.Millisecond {
		t.Errorf("cache hit elapsed = %s, want明显 faster than slow upstream", hitElapsed)
	}
	if hitElapsed >= missElapsed/2 {
		t.Errorf("cache hit %s is not at least twice as fast as miss %s", hitElapsed, missElapsed)
	}
	if calls := backend.data.Load(); calls != 1 {
		t.Errorf("data backend calls = %d, want 1", calls)
	}
	t.Logf("data latency: miss=%s hit=%s", missElapsed, hitElapsed)

	conditionalReq, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:19136/api/conditional", nil)
	conditionalResp, conditionalBody, _ := requestTimed(conditionalReq)
	if conditionalResp.StatusCode != http.StatusOK || conditionalBody != "conditional body" {
		t.Fatalf("conditional warmup response = %d %q", conditionalResp.StatusCode, conditionalBody)
	}

	revalidateReq, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:19136/api/conditional", nil)
	revalidateReq.Header.Set("If-None-Match", `"conditional-v1"`)
	revalidateResp, revalidateBody, _ := requestTimed(revalidateReq)
	if revalidateResp.StatusCode != http.StatusNotModified {
		t.Fatalf("conditional response status = %d, want 304; body=%q", revalidateResp.StatusCode, revalidateBody)
	}
	if revalidateBody != "" {
		t.Errorf("304 body = %q, want empty", revalidateBody)
	}
	if got := revalidateResp.Header.Get("ETag"); got != `"conditional-v1"` {
		t.Errorf("304 ETag = %q, want cached validator", got)
	}
	if got := revalidateResp.Header.Get("X-Cache"); got != "HIT" {
		t.Errorf("304 X-Cache = %q, want HIT", got)
	}
	if calls := backend.conditional.Load(); calls != 1 {
		t.Errorf("conditional backend calls = %d, want 1", calls)
	}

	noStoreURL := "http://127.0.0.1:19136/api/no-store"
	noStoreResp1, noStoreBody1, _ := requestTimed(mustNewCacheRequest(t, http.MethodGet, noStoreURL))
	if noStoreResp1.StatusCode != http.StatusOK || noStoreBody1 != `{"call":1}` {
		t.Fatalf("no-store first response = %d %q", noStoreResp1.StatusCode, noStoreBody1)
	}
	if got := noStoreResp1.Header.Get("X-Cache"); got != "BYPASS" {
		t.Errorf("no-store first X-Cache = %q, want BYPASS", got)
	}
	noStoreResp2, noStoreBody2, _ := requestTimed(mustNewCacheRequest(t, http.MethodGet, noStoreURL))
	if noStoreResp2.StatusCode != http.StatusOK || noStoreBody2 != `{"call":2}` {
		t.Fatalf("no-store second response = %d %q, want fresh call 2", noStoreResp2.StatusCode, noStoreBody2)
	}
	if got := noStoreResp2.Header.Get("X-Cache"); got != "BYPASS" {
		t.Errorf("no-store second X-Cache = %q, want BYPASS", got)
	}
	if calls := backend.noStore.Load(); calls != 2 {
		t.Errorf("no-store backend calls = %d, want 2", calls)
	}

	for _, user := range []string{"alice", "bob"} {
		req := mustNewCacheRequest(t, http.MethodGet, "http://127.0.0.1:19136/api/personal")
		req.Header.Set("X-User-ID", user)
		resp, body, _ := requestTimed(req)
		wantBody := fmt.Sprintf(`{"user":%q}`, user)
		if resp.StatusCode != http.StatusOK || body != wantBody {
			t.Fatalf("personal %s first = %d %q, want %s", user, resp.StatusCode, body, wantBody)
		}
		if got := resp.Header.Get("X-Cache"); got != "MISS" {
			t.Errorf("personal %s first X-Cache = %q, want MISS", user, got)
		}

		repeat := mustNewCacheRequest(t, http.MethodGet, "http://127.0.0.1:19136/api/personal")
		repeat.Header.Set("X-User-ID", user)
		repeatResp, repeatBody, _ := requestTimed(repeat)
		if repeatResp.StatusCode != http.StatusOK || repeatBody != wantBody {
			t.Fatalf("personal %s repeat = %d %q", user, repeatResp.StatusCode, repeatBody)
		}
		if got := repeatResp.Header.Get("X-Cache"); got != "HIT" {
			t.Errorf("personal %s repeat X-Cache = %q, want HIT", user, got)
		}
	}
	if calls := backend.personal.Load(); calls != 2 {
		t.Errorf("personal backend calls = %d, want one per user", calls)
	}
}

func mustNewCacheRequest(t *testing.T, method, target string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatalf("create request %s: %v", target, err)
	}
	return req
}
