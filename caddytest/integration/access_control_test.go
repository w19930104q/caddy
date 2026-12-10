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
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddytest"
)

func TestAccessControlOrderedRulesAndHotReload(t *testing.T) {
	tester := caddytest.NewTester(t)

	initialConfig := `{
	admin localhost:2999
	auto_https off
}

http://localhost:19080 {
	access_control {
		default deny
		rule allow {
			source 127.0.0.1
			path /public/*
			method GET
		}
		rule deny {
			path /internal/*
		}
		rule allow {
			source 127.0.0.1
			path /internal/*
			method GET
		}
	}
	respond "ok"
}
`
	tester.InitServer(initialConfig, "caddyfile")

	tester.AssertGetResponse("http://localhost:19080/public/hello", http.StatusOK, "ok")

	internalReq, err := http.NewRequest(http.MethodGet, "http://localhost:19080/internal/secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp := tester.AssertResponseCode(internalReq, http.StatusForbidden)
	_ = resp.Body.Close()

	otherReq, err := http.NewRequest(http.MethodGet, "http://localhost:19080/other", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp = tester.AssertResponseCode(otherReq, http.StatusForbidden)
	_ = resp.Body.Close()

	// Replace the running configuration through the admin API. The process and
	// listener stay up; the new ordered rule set becomes active immediately.
	updatedConfig := `{
	admin localhost:2999
	auto_https off
}

http://localhost:19080 {
	access_control {
		default deny
		rule allow {
			source 127.0.0.1
			path /internal/*
			method GET
		}
	}
	respond "ok"
}
`
	loadReq, err := http.NewRequest(http.MethodPost, "http://localhost:2999/load", strings.NewReader(updatedConfig))
	if err != nil {
		t.Fatal(err)
	}
	loadReq.Header.Set("Content-Type", "text/caddyfile")
	loadResp, err := tester.Client.Do(loadReq)
	if err != nil {
		t.Fatalf("loading updated config: %v", err)
	}
	_ = loadResp.Body.Close()
	if loadResp.StatusCode != http.StatusOK {
		t.Fatalf("loading updated config returned status %d", loadResp.StatusCode)
	}

	tester.AssertGetResponse("http://localhost:19080/internal/secret", http.StatusOK, "ok")

	otherReq, err = http.NewRequest(http.MethodGet, "http://localhost:19080/other", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp = tester.AssertResponseCode(otherReq, http.StatusForbidden)
	_ = resp.Body.Close()
}
