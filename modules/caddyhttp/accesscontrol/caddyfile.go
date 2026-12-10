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
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	httpcaddyfile.RegisterHandlerDirective("access_control", parseCaddyfile)
	httpcaddyfile.RegisterHandlerDirective("acl", parseCaddyfile)

	// Access decisions must happen before request rewriting and upstream
	// handlers so a denied request cannot reach a protected internal API.
	httpcaddyfile.RegisterDirectiveOrder("access_control", httpcaddyfile.Before, "redir")
	httpcaddyfile.RegisterDirectiveOrder("acl", httpcaddyfile.Before, "redir")
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	m := new(AccessControl)
	if err := m.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *AccessControl) parseCaddyfileBlock(d *caddyfile.Dispenser) error {
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch strings.ToLower(d.Val()) {
		case "default", "default_policy", "default_action":
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.DefaultPolicy = d.Val()

		case "deny_status", "deny_status_code", "status":
			if !d.NextArg() {
				return d.ArgErr()
			}
			status, err := strconv.Atoi(d.Val())
			if err != nil {
				return d.Errf("invalid deny status %q: %v", d.Val(), err)
			}
			m.DenyStatusCode = status

		case "rule":
			rule, err := parseCaddyfileRule(d, "")
			if err != nil {
				return err
			}
			m.Rules = append(m.Rules, rule)

		case "allow", "permit", "accept":
			rule, err := parseCaddyfileRule(d, string(ActionAllow))
			if err != nil {
				return err
			}
			m.Rules = append(m.Rules, rule)

		case "deny", "block", "reject":
			rule, err := parseCaddyfileRule(d, string(ActionDeny))
			if err != nil {
				return err
			}
			m.Rules = append(m.Rules, rule)

		default:
			return d.Errf("unrecognized access_control subdirective: %s", d.Val())
		}
	}
	return nil
}

func parseCaddyfileRule(d *caddyfile.Dispenser, explicitAction string) (Rule, error) {
	rule := Rule{Action: explicitAction}

	// The "rule" keyword may be followed by its action on the same line:
	// rule allow { ... }
	if explicitAction == "" {
		args := d.RemainingArgs()
		if len(args) > 0 {
			rule.Action = args[0]
		}
	}

	for nesting := d.Nesting(); d.NextBlock(nesting); {
		key := strings.ToLower(d.Val())
		values := d.RemainingArgs()

		switch key {
		case "name":
			if len(values) != 1 {
				return rule, d.ArgErr()
			}
			rule.Name = values[0]

		case "action", "decision", "effect":
			if len(values) != 1 {
				return rule, d.ArgErr()
			}
			rule.Action = values[0]

		case "source", "sources", "ip", "ips", "client_ip", "client_ips",
			"remote_ip", "remote_ips", "ip_range", "ip_ranges", "cidr", "cidrs", "ranges":
			rule.Sources = append(rule.Sources, splitCaddyfileValues(values...)...)

		case "path", "paths", "path_pattern", "path_patterns", "uri", "uris",
			"url_path", "url_paths":
			rule.Paths = append(rule.Paths, splitCaddyfileValues(values...)...)

		case "method", "methods", "http_method", "http_methods":
			rule.Methods = append(rule.Methods, splitCaddyfileValues(values...)...)

		default:
			return rule, d.Errf("unrecognized rule subdirective: %s", d.Val())
		}
	}

	if rule.Action == "" {
		return rule, d.Err("rule requires an action: use 'rule allow', 'rule deny', or an 'action' subdirective")
	}
	return rule, nil
}

func splitCaddyfileValues(values ...string) []string {
	var result []string
	for _, value := range values {
		for part := range strings.SplitSeq(value, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				result = append(result, part)
			}
		}
	}
	return result
}
