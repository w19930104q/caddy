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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/accesscontrol"
)

func internalAPIRules() []accesscontrol.Rule {
	return []accesscontrol.Rule{
		{
			Name:    "internal-and-partners",
			Action:  "allow",
			Sources: []string{"private_ranges", "203.0.113.10", "198.51.100.20"},
			Paths:   []string{"/internal/*"},
			Methods: []string{"GET", "POST"},
		},
		{
			Name:   "all-other-internal-paths",
			Action: "deny",
			Paths:  []string{"/internal/*"},
		},
	}
}

func testRequest(method, target, remoteAddr string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = remoteAddr
	return req
}

func TestEngineInternalAPIOrderAndDefaults(t *testing.T) {
	engine, err := accesscontrol.NewEngine(internalAPIRules(), "deny")
	require.NoError(t, err)

	tests := []struct {
		name       string
		method     string
		target     string
		remoteAddr string
		wantAction accesscontrol.Action
		wantIndex  int
		wantMatch  bool
	}{
		{
			name:       "private IPv4 gets allow",
			method:     http.MethodGet,
			target:     "/internal/orders",
			remoteAddr: "10.0.1.23:41000",
			wantAction: accesscontrol.ActionAllow,
			wantIndex:  0,
			wantMatch:  true,
		},
		{
			name:       "loopback gets allow",
			method:     http.MethodGet,
			target:     "/internal/orders",
			remoteAddr: "127.0.0.1:52000",
			wantAction: accesscontrol.ActionAllow,
			wantIndex:  0,
			wantMatch:  true,
		},
		{
			name:       "first partner gets POST allow",
			method:     http.MethodPost,
			target:     "/internal/orders",
			remoteAddr: "203.0.113.10:52000",
			wantAction: accesscontrol.ActionAllow,
			wantIndex:  0,
			wantMatch:  true,
		},
		{
			name:       "second partner gets GET allow",
			method:     http.MethodGet,
			target:     "/internal/reports",
			remoteAddr: "198.51.100.20:52000",
			wantAction: accesscontrol.ActionAllow,
			wantIndex:  0,
			wantMatch:  true,
		},
		{
			name:       "similar partner address falls through to deny rule",
			method:     http.MethodGet,
			target:     "/internal/orders",
			remoteAddr: "203.0.113.9:52000",
			wantAction: accesscontrol.ActionDeny,
			wantIndex:  1,
			wantMatch:  true,
		},
		{
			name:       "public source hits ordered deny for internal path",
			method:     http.MethodGet,
			target:     "/internal/orders",
			remoteAddr: "203.0.113.99:52000",
			wantAction: accesscontrol.ActionDeny,
			wantIndex:  1,
			wantMatch:  true,
		},
		{
			name:       "internal source with unsupported method hits later deny",
			method:     http.MethodDelete,
			target:     "/internal/orders",
			remoteAddr: "10.0.0.1:52000",
			wantAction: accesscontrol.ActionDeny,
			wantIndex:  1,
			wantMatch:  true,
		},
		{
			name:       "request outside protected path uses default deny",
			method:     http.MethodGet,
			target:     "/public/health",
			remoteAddr: "203.0.113.99:52000",
			wantAction: accesscontrol.ActionDeny,
			wantIndex:  -1,
			wantMatch:  false,
		},
		{
			name:       "normalized traversal cannot bypass prefix",
			method:     http.MethodGet,
			target:     "/internal/../internal/orders",
			remoteAddr: "10.0.0.1:52000",
			wantAction: accesscontrol.ActionAllow,
			wantIndex:  0,
			wantMatch:  true,
		},
		{
			name:       "case-insensitive path matches",
			method:     http.MethodGet,
			target:     "/INTERNAL/Orders",
			remoteAddr: "10.0.0.1:52000",
			wantAction: accesscontrol.ActionAllow,
			wantIndex:  0,
			wantMatch:  true,
		},
		{
			name:       "prefix wildcard requires path separator semantics",
			method:     http.MethodGet,
			target:     "/internal-backup",
			remoteAddr: "10.0.0.1:52000",
			wantAction: accesscontrol.ActionDeny,
			wantIndex:  -1,
			wantMatch:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			decision := engine.Evaluate(testRequest(tc.method, tc.target, tc.remoteAddr))
			assert.Equal(t, tc.wantAction, decision.Action)
			assert.Equal(t, tc.wantIndex, decision.RuleIndex)
			assert.Equal(t, tc.wantMatch, decision.Matched)
		})
	}
}

func TestEngineFirstMatchingRuleWins(t *testing.T) {
	engine, err := accesscontrol.NewEngine([]accesscontrol.Rule{
		{
			Action:  "deny",
			Sources: []string{"10.0.0.0/8"},
			Paths:   []string{"/secret"},
		},
		{
			Action:  "allow",
			Sources: []string{"10.0.0.1"},
			Paths:   []string{"/secret"},
		},
	}, "allow")
	require.NoError(t, err)

	decision := engine.Evaluate(testRequest(http.MethodGet, "/secret", "10.0.0.1:1234"))
	assert.Equal(t, accesscontrol.ActionDeny, decision.Action)
	assert.Equal(t, 0, decision.RuleIndex)

	decision = engine.Evaluate(testRequest(http.MethodGet, "/other", "10.0.0.1:1234"))
	assert.Equal(t, accesscontrol.ActionAllow, decision.Action)
	assert.Equal(t, -1, decision.RuleIndex)
}

func TestEnginePathAndMethodMatchers(t *testing.T) {
	engine, err := accesscontrol.NewEngine([]accesscontrol.Rule{
		{Action: "allow", Paths: []string{"/api/v1/*"}},
		{Action: "allow", Paths: []string{"*.txt"}},
		{Action: "allow", Paths: []string{"/search/*/result"}},
		{Action: "allow", Paths: []string{"*report*"}},
		{Action: "allow", Methods: []string{"POST"}},
	}, "deny")
	require.NoError(t, err)

	tests := []struct {
		method string
		target string
		want   bool
	}{
		{http.MethodGet, "/api/v1/users/42", true},
		{http.MethodGet, "/api/v1/", true},
		{http.MethodGet, "/static/notes.txt", true},
		{http.MethodGet, "/static/notes.TXT", true},
		{http.MethodGet, "/search/books/result", true},
		{http.MethodGet, "/quarterly-report.pdf", true},
		{http.MethodGet, "/search/books/author/result", false},
		{http.MethodGet, "/api/v2/users", false},
		{http.MethodGet, "/static/notes.png", false},
		{http.MethodGet, "/health", false},
		{http.MethodPost, "/anything", true},
		{http.MethodDelete, "/anything", false},
	}

	for _, tc := range tests {
		req := testRequest(tc.method, tc.target, "203.0.113.1:1234")
		assert.Equal(t, tc.want, engine.Match(req), "%s %s", tc.method, tc.target)
	}
}

func TestEngineIPv6SourceAndPrivateRanges(t *testing.T) {
	engine, err := accesscontrol.NewEngine([]accesscontrol.Rule{
		{Action: "allow", Sources: []string{"private_ranges", "2001:db8::2"}},
	}, "deny")
	require.NoError(t, err)

	assert.True(t, engine.Match(testRequest(http.MethodGet, "/internal", "[fd00::1]:443")))
	assert.True(t, engine.Match(testRequest(http.MethodGet, "/internal", "[::1]:443")))
	assert.True(t, engine.Match(testRequest(http.MethodGet, "/internal", "[2001:db8::2]:443")))
	assert.False(t, engine.Match(testRequest(http.MethodGet, "/internal", "[2001:db8::3]:443")))
}

func TestEngineSupportsMoreThanOneBitsetWord(t *testing.T) {
	rules := make([]accesscontrol.Rule, 100)
	for i := range rules {
		rules[i] = accesscontrol.Rule{
			Action:  "allow",
			Methods: []string{http.MethodGet},
			Paths:   []string{fmt.Sprintf("/rule-%d", i)},
		}
	}
	engine, err := accesscontrol.NewEngine(rules, "deny")
	require.NoError(t, err)

	decision := engine.Evaluate(testRequest(http.MethodGet, "/rule-99", "127.0.0.1:1234"))
	assert.Equal(t, accesscontrol.ActionAllow, decision.Action)
	assert.Equal(t, 99, decision.RuleIndex)
}

func TestNewEngineRejectsInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name          string
		rules         []accesscontrol.Rule
		defaultPolicy string
	}{
		{
			name:          "invalid action",
			rules:         []accesscontrol.Rule{{Action: "maybe"}},
			defaultPolicy: "deny",
		},
		{
			name:          "invalid source",
			rules:         []accesscontrol.Rule{{Action: "allow", Sources: []string{"not-an-ip"}}},
			defaultPolicy: "deny",
		},
		{
			name:          "empty path",
			rules:         []accesscontrol.Rule{{Action: "allow", Paths: []string{" "}}},
			defaultPolicy: "deny",
		},
		{
			name:          "invalid default policy",
			rules:         nil,
			defaultPolicy: "maybe",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := accesscontrol.NewEngine(tc.rules, tc.defaultPolicy)
			require.Error(t, err)
		})
	}
}

type recordingNextHandler struct {
	called bool
}

func (h *recordingNextHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) error {
	h.called = true
	w.WriteHeader(http.StatusOK)
	_, err := w.Write([]byte("upstream response"))
	return err
}

func TestAccessControlHandlerAllowsAndDenies(t *testing.T) {
	handler := &accesscontrol.AccessControl{
		Rules:         internalAPIRules(),
		DefaultPolicy: "deny",
	}
	require.NoError(t, handler.Provision(caddy.Context{}))

	next := &recordingNextHandler{}
	recorder := httptest.NewRecorder()
	req := testRequest(http.MethodGet, "/internal/orders", "10.0.0.1:1234")
	require.NoError(t, handler.ServeHTTP(recorder, req, next))
	assert.True(t, next.called)
	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.Equal(t, "upstream response", recorder.Body.String())

	next = &recordingNextHandler{}
	recorder = httptest.NewRecorder()
	req = testRequest(http.MethodGet, "/internal/orders", "203.0.113.99:1234")
	err := handler.ServeHTTP(recorder, req, next)
	require.Error(t, err)
	var handlerError caddyhttp.HandlerError
	require.True(t, errors.As(err, &handlerError))
	assert.Equal(t, http.StatusForbidden, handlerError.StatusCode)
	assert.False(t, next.called)
}

func TestAccessControlHandlerCustomDenyStatus(t *testing.T) {
	handler := &accesscontrol.AccessControl{
		Rules:          []accesscontrol.Rule{{Action: "deny", Paths: []string{"/private"}}},
		DefaultPolicy:  "allow",
		DenyStatusCode: http.StatusTeapot,
	}
	require.NoError(t, handler.Provision(caddy.Context{}))

	err := handler.ServeHTTP(httptest.NewRecorder(), testRequest(http.MethodGet, "/private", "127.0.0.1:1"), &recordingNextHandler{})
	require.Error(t, err)
	var handlerError caddyhttp.HandlerError
	require.True(t, errors.As(err, &handlerError))
	assert.Equal(t, http.StatusTeapot, handlerError.StatusCode)
}

func TestAccessControlValidatesDenyStatusCode(t *testing.T) {
	for _, status := range []int{0, http.StatusForbidden, http.StatusTeapot} {
		handler := &accesscontrol.AccessControl{DenyStatusCode: status}
		require.NoError(t, handler.Validate())
	}

	for _, status := range []int{99, 600} {
		handler := &accesscontrol.AccessControl{DenyStatusCode: status}
		require.Error(t, handler.Validate())
	}
}

func TestAccessControlUpdateRulesIsAtomicAndKeepsOldEngineOnError(t *testing.T) {
	handler := &accesscontrol.AccessControl{DefaultPolicy: "deny"}
	require.NoError(t, handler.Provision(caddy.Context{}))

	initialRules := []accesscontrol.Rule{{
		Action:  "allow",
		Sources: []string{"127.0.0.1"},
		Paths:   []string{"/"},
	}}
	require.NoError(t, handler.UpdateRules(initialRules))

	next := &recordingNextHandler{}
	req := testRequest(http.MethodGet, "/", "127.0.0.1:1234")
	require.NoError(t, handler.ServeHTTP(httptest.NewRecorder(), req, next))
	assert.True(t, next.called)

	newRules := []accesscontrol.Rule{{
		Action:  "deny",
		Sources: []string{"127.0.0.1"},
		Paths:   []string{"/"},
	}}
	require.NoError(t, handler.UpdateRules(newRules))

	err := handler.ServeHTTP(httptest.NewRecorder(), req, &recordingNextHandler{})
	require.Error(t, err)

	invalidRules := []accesscontrol.Rule{{Action: "invalid"}}
	require.Error(t, handler.UpdateRules(invalidRules))
	err = handler.ServeHTTP(httptest.NewRecorder(), req, &recordingNextHandler{})
	require.Error(t, err)
	var handlerError caddyhttp.HandlerError
	require.True(t, errors.As(err, &handlerError))
	assert.Equal(t, http.StatusForbidden, handlerError.StatusCode)
}

func TestAccessControlConcurrentRequestsAndUpdates(t *testing.T) {
	handler := &accesscontrol.AccessControl{DefaultPolicy: "deny"}

	var updaterWg sync.WaitGroup
	updaterWg.Add(1)
	go func() {
		defer updaterWg.Done()
		for i := 0; i < 100; i++ {
			action := accesscontrol.ActionAllow
			if i%2 == 0 {
				action = accesscontrol.ActionDeny
			}
			_ = handler.UpdateRules([]accesscontrol.Rule{{
				Action:  string(action),
				Sources: []string{"127.0.0.1"},
				Paths:   []string{"/"},
			}})
		}
	}()

	var requestWg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		requestWg.Add(1)
		go func() {
			defer requestWg.Done()
			next := &recordingNextHandler{}
			for i := 0; i < 100; i++ {
				req := testRequest(http.MethodGet, "/", "127.0.0.1:1234")
				_ = handler.ServeHTTP(httptest.NewRecorder(), req, next)
			}
		}()
	}

	requestWg.Wait()
	updaterWg.Wait()
}
