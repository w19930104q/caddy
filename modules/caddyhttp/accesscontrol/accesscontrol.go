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

package accesscontrol

import (
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	caddy.RegisterModule(&AccessControl{})
}

// AccessControl is an HTTP middleware that evaluates an ordered list of
// source, path, and method rules. The first matching rule determines whether
// the request is allowed or denied; requests without a matching rule use
// DefaultPolicy.
//
// The compiled rule set is immutable after provisioning. A Caddy configuration
// reload builds a new instance and swaps the active handler chain without
// restarting the process. UpdateRules and SetRules also atomically replace the
// compiled rules on a running instance for embedders that manage rules directly.
type AccessControl struct {
	// Rules are evaluated in order. The first rule whose source, path, and
	// method constraints all match decides the request.
	Rules []Rule `json:"rules,omitempty"`

	// DefaultPolicy is applied when no rule matches: "allow" or "deny".
	// An empty value defaults to "deny".
	DefaultPolicy string `json:"default_policy,omitempty"`

	// DenyStatusCode is the HTTP status returned for denied requests.
	// It defaults to 403 Forbidden.
	DenyStatusCode int `json:"deny_status_code,omitempty"`

	logger   *zap.Logger
	engine   atomic.Pointer[Engine]
	configMu sync.Mutex
}

// CaddyModule returns the Caddy module information.
func (m *AccessControl) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.access_control",
		New: func() caddy.Module { return new(AccessControl) },
	}
}

// Provision compiles and indexes the configured rules.
func (m *AccessControl) Provision(ctx caddy.Context) error {
	m.logger = ctx.Logger()
	engine, err := NewEngine(m.Rules, m.DefaultPolicy)
	if err != nil {
		return err
	}
	m.engine.Store(engine)
	return nil
}

// Validate checks the rule configuration before the handler is used.
func (m *AccessControl) Validate() error {
	_, err := NewEngine(m.Rules, m.DefaultPolicy)
	if err != nil {
		return err
	}
	if m.DenyStatusCode != 0 && (m.DenyStatusCode < 100 || m.DenyStatusCode > 599) {
		return fmt.Errorf("deny_status_code must be an HTTP status code between 100 and 599")
	}
	return nil
}

// UnmarshalCaddyfile parses the access_control Caddyfile directive.
//
// Syntax:
//
//	access_control {
//	    default deny
//	    deny_status 403
//	    rule allow {
//	        name partner-api
//	        source private_ranges 203.0.113.10
//	        path /internal/*
//	        method GET POST
//	    }
//	    deny {
//	        path /internal/*
//	    }
//	}
func (m *AccessControl) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume directive name
	return m.parseCaddyfileBlock(d)
}

// UpdateRules atomically replaces the active rules and optional default policy.
// If defaultPolicy is omitted, the handler's current DefaultPolicy is retained.
func (m *AccessControl) UpdateRules(rules []Rule, defaultPolicy ...string) error {
	m.configMu.Lock()
	defer m.configMu.Unlock()

	policy := m.DefaultPolicy
	if len(defaultPolicy) > 0 {
		policy = defaultPolicy[0]
	}
	engine, err := NewEngine(rules, policy)
	if err != nil {
		return err
	}
	m.Rules = rules
	m.DefaultPolicy = policy
	m.engine.Store(engine)
	return nil
}

// SetRules atomically replaces the active rules while retaining the current
// default policy.
func (m *AccessControl) SetRules(rules []Rule) error {
	return m.UpdateRules(rules)
}

// ServeHTTP evaluates the active rule set and either rejects the request or
// passes it to the next handler.
func (m *AccessControl) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	engine, err := m.currentEngine()
	if err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}

	decision := engine.Evaluate(r)
	if decision.Action == ActionAllow {
		return next.ServeHTTP(w, r)
	}

	status := m.DenyStatusCode
	if status < 100 || status > 599 {
		status = http.StatusForbidden
	}

	if m.logger != nil {
		m.logger.Debug("access control denied request",
			zap.String("action", string(decision.Action)),
			zap.Int("rule_index", decision.RuleIndex),
			zap.String("rule_name", decision.RuleName),
			zap.String("source", requestSourceAddr(r).String()),
			zap.String("method", r.Method),
			zap.String("path", r.URL.Path),
			zap.Int("status", status),
		)
	}

	return caddyhttp.Error(status, fmt.Errorf("request denied by access control policy"))
}

func (m *AccessControl) currentEngine() (*Engine, error) {
	if engine := m.engine.Load(); engine != nil {
		return engine, nil
	}

	m.configMu.Lock()
	defer m.configMu.Unlock()

	if engine := m.engine.Load(); engine != nil {
		return engine, nil
	}
	engine, err := NewEngine(m.Rules, m.DefaultPolicy)
	if err != nil {
		return nil, err
	}
	m.engine.Store(engine)
	return engine, nil
}

var (
	_ caddy.Module                = (*AccessControl)(nil)
	_ caddy.Provisioner           = (*AccessControl)(nil)
	_ caddy.Validator             = (*AccessControl)(nil)
	_ caddyfile.Unmarshaler       = (*AccessControl)(nil)
	_ caddyhttp.MiddlewareHandler = (*AccessControl)(nil)
)
