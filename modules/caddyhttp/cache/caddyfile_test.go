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
	"encoding/json"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
)

func TestCaddyfileAdaptCache(t *testing.T) {
	caddyfile := `localhost:19160 {
	cache /api/* {
		max_size 10MiB
		max_entries 42
		default_ttl 5s
		vary X-User-ID Cookie
	}
	reverse_proxy 127.0.0.1:29999
}
`
	result, warnings, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(caddyfile), nil)
	if err != nil {
		t.Fatalf("adapt Caddyfile: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected adaptation warnings: %v", warnings)
	}

	var config any
	if err := json.Unmarshal(result, &config); err != nil {
		t.Fatalf("unmarshal adapted JSON: %v\n%s", err, result)
	}

	var found bool
	var walk func(any)
	walk = func(value any) {
		switch node := value.(type) {
		case map[string]any:
			if handlerName, ok := node["handler"].(string); ok && handlerName == "cache" {
				found = true
				raw, err := json.Marshal(node)
				if err != nil {
					t.Fatalf("marshal cache handler: %v", err)
				}
				var cacheModule Cache
				if err := json.Unmarshal(raw, &cacheModule); err != nil {
					t.Fatalf("unmarshal cache module: %v", err)
				}
				if cacheModule.MaxSize != 10<<20 {
					t.Errorf("MaxSize = %d, want %d", cacheModule.MaxSize, 10<<20)
				}
				if cacheModule.MaxEntries != 42 {
					t.Errorf("MaxEntries = %d, want 42", cacheModule.MaxEntries)
				}
				if time.Duration(cacheModule.DefaultTTL) != 5*time.Second {
					t.Errorf("DefaultTTL = %s, want 5s", time.Duration(cacheModule.DefaultTTL))
				}
				if len(cacheModule.Vary) != 2 || cacheModule.Vary[0] != "X-User-ID" || cacheModule.Vary[1] != "Cookie" {
					t.Errorf("Vary = %#v, want [X-User-ID Cookie]", cacheModule.Vary)
				}
			}
			for _, child := range node {
				walk(child)
			}
		case []any:
			for _, child := range node {
				walk(child)
			}
		}
	}
	walk(config)
	if !found {
		t.Fatalf("adapted config does not contain cache handler: %s", result)
	}
}
