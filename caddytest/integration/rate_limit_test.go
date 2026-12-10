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
	"net/http"
	"testing"

	"github.com/caddyserver/caddy/v2/caddytest"
)

// TestRateLimitHandler exercises the registered Caddy module through the real
// Caddy HTTP pipeline. The two sites use separate handler instances and separate
// key sources, so exhausting the first site's client-IP quota must not affect
// the second site's header-keyed counters.
func TestRateLimitHandler(t *testing.T) {
	tester := caddytest.NewTester(t)
	tester.InitServer(`
{
	admin localhost:2999
}

http://127.0.0.1:19091 {
	rate_limit {
		limit 2
		window 1m
		key client_ip
		max_keys 100
		idle_ttl 2m
	}
	respond "site-a"
}

http://127.0.0.1:19092 {
	rate_limit {
		limit 2
		window 1m
		key header X-API-Key
		max_keys 100
		idle_ttl 2m
	}
	respond "site-b"
}
`, "caddyfile")

	for range 2 {
		tester.AssertGetResponse("http://127.0.0.1:19091/", http.StatusOK, "site-a")
	}

	resp, _ := tester.AssertGetResponse(
		"http://127.0.0.1:19091/",
		http.StatusTooManyRequests,
		"rate limit exceeded\n",
	)
	if retryAfter := resp.Header.Get("Retry-After"); retryAfter == "" {
		t.Error("429 response from site A is missing Retry-After")
	}

	sendHeaderRequest := func(apiKey string, expectedCode int) *http.Response {
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:19092/", nil)
		if err != nil {
			t.Fatalf("creating request: %v", err)
		}
		req.Header.Set("X-API-Key", apiKey)
		resp, _ := tester.AssertResponse(req, expectedCode, map[bool]string{
			true:  "site-b",
			false: "rate limit exceeded\n",
		}[expectedCode == http.StatusOK])
		return resp
	}

	for range 2 {
		sendHeaderRequest("integration-key", http.StatusOK)
	}

	limited := sendHeaderRequest("integration-key", http.StatusTooManyRequests)
	if retryAfter := limited.Header.Get("Retry-After"); retryAfter == "" {
		t.Error("429 response from site B is missing Retry-After")
	}

	// A different header value is a different counter, and site B's state is
	// separate from site A's client-IP state.
	sendHeaderRequest("another-key", http.StatusOK)
}
