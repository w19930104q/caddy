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

package accesscontrol_test

import (
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp/accesscontrol"
)

const benchmarkRuleCount = 10000

func distinctBenchmarkRules(n int) []accesscontrol.Rule {
	rules := make([]accesscontrol.Rule, n)
	for i := 0; i < n; i++ {
		rules[i] = accesscontrol.Rule{
			Name:    fmt.Sprintf("rule-%d", i),
			Action:  "allow",
			Sources: []string{fmt.Sprintf("10.%d.%d.%d/32", i/65536, i/256, i%256)},
			Paths:   []string{fmt.Sprintf("/api/items/%d", i)},
			Methods: []string{"GET"},
		}
	}
	return rules
}

func broadBenchmarkRules(n int) []accesscontrol.Rule {
	rules := make([]accesscontrol.Rule, n)
	for i := 0; i < n; i++ {
		rules[i] = accesscontrol.Rule{
			Name:    fmt.Sprintf("broad-rule-%d", i),
			Action:  "allow",
			Sources: []string{"0.0.0.0/0"},
			Paths:   []string{"*"},
			Methods: []string{"GET"},
		}
	}
	return rules
}

// BenchmarkEngineTenThousandDistinctIndexes exercises indexed exact path and
// /32 source lookups followed by ordered bitset intersection.
func BenchmarkEngineTenThousandDistinctIndexes(b *testing.B) {
	engine, err := accesscontrol.NewEngine(distinctBenchmarkRules(benchmarkRuleCount), "deny")
	if err != nil {
		b.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/items/9999", nil)
	req.RemoteAddr = "10.0.0.1:1234"

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = engine.Evaluate(req)
	}
}

// BenchmarkEngineTenThousandBroadRules exercises the worst index fan-out where
// every rule matches every dimension and the first rule must win.
func BenchmarkEngineTenThousandBroadRules(b *testing.B) {
	engine, err := accesscontrol.NewEngine(broadBenchmarkRules(benchmarkRuleCount), "deny")
	if err != nil {
		b.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/internal/orders", nil)
	req.RemoteAddr = "203.0.113.10:1234"

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = engine.Evaluate(req)
	}
}
