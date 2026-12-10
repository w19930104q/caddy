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
	"strconv"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	httpcaddyfile.RegisterHandlerDirective("rate_limit", parseCaddyfile)

	// Run after variable/mapping directives so placeholder keys can use their
	// values, but before request manipulation, authentication, responses, and
	// reverse proxies so abusive traffic is rejected before downstream work.
	httpcaddyfile.RegisterDirectiveOrder("rate_limit", httpcaddyfile.After, "vars")
}

// parseCaddyfile sets up the rate_limit handler from Caddyfile tokens.
//
// Syntax:
//
//	rate_limit [<matcher>] [<limit> <window> [key...]] {
//	    limit <n>
//	    window <duration>
//	    key client_ip|remote_ip|header <name>|header:<name>|<placeholder>
//	    header <name>
//	    max_keys <n>
//	    idle_ttl <duration>
//	}
//
// The default key is client_ip. The optional matcher is handled by the
// standard handler-directive adapter and may be a path or a named matcher.
func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	h.Next() // consume directive name

	rl := new(RateLimit)

	args := h.RemainingArgs()
	if len(args) > 0 {
		limit, err := strconv.Atoi(args[0])
		if err != nil {
			return nil, h.Errf("parsing limit: %v", err)
		}
		if limit <= 0 {
			return nil, h.Err("limit must be greater than zero")
		}
		rl.Limit = limit

		if len(args) < 2 {
			return nil, h.ArgErr()
		}
		window, err := caddy.ParseDuration(args[1])
		if err != nil {
			return nil, h.Errf("parsing window: %v", err)
		}
		if window <= 0 {
			return nil, h.Err("window must be greater than zero")
		}
		rl.Window = caddy.Duration(window)

		if len(args) > 2 {
			applyKeyArgs(rl, args[2:])
		}
	}

	for h.NextBlock(0) {
		switch h.Val() {
		case "limit", "max_requests", "requests", "threshold":
			value, err := parsePositiveIntArg(h.Dispenser, "limit")
			if err != nil {
				return nil, err
			}
			rl.Limit = value

		case "window", "interval", "period", "duration":
			value, err := parsePositiveDurationArg(h.Dispenser, "window")
			if err != nil {
				return nil, err
			}
			rl.Window = caddy.Duration(value)

		case "key", "key_by", "by":
			keyArgs := h.RemainingArgs()
			if len(keyArgs) == 0 {
				return nil, h.ArgErr()
			}
			applyKeyArgs(rl, keyArgs)

		case "header", "header_name":
			keyArgs := h.RemainingArgs()
			if len(keyArgs) == 0 {
				return nil, h.ArgErr()
			}
			rl.Header = keyArgs[0]

		case "client_ip":
			rl.Key = keyClientIP

		case "remote_ip":
			rl.Key = keyRemoteIP

		case "max_keys", "max_entries", "capacity":
			value, err := parseNonNegativeIntArg(h.Dispenser, "max_keys")
			if err != nil {
				return nil, err
			}
			rl.MaxKeys = value

		case "idle_ttl", "idle_timeout", "expiration", "expire_after":
			value, err := parsePositiveDurationArg(h.Dispenser, "idle_ttl")
			if err != nil {
				return nil, err
			}
			rl.IdleTTL = caddy.Duration(value)

		default:
			return nil, h.Errf("unrecognized rate_limit subdirective: %s", h.Val())
		}
	}

	return rl, nil
}

func applyKeyArgs(rl *RateLimit, args []string) {
	if len(args) == 2 && strings.EqualFold(args[0], "header") {
		rl.Key = "header:" + args[1]
		return
	}
	rl.Key = strings.Join(args, " ")
}

func parsePositiveIntArg(d *caddyfile.Dispenser, field string) (int, error) {
	value, err := parseIntArg(d, field)
	if err != nil {
		return 0, err
	}
	if value <= 0 {
		return 0, d.Errf("%s must be greater than zero", field)
	}
	return value, nil
}

func parseNonNegativeIntArg(d *caddyfile.Dispenser, field string) (int, error) {
	value, err := parseIntArg(d, field)
	if err != nil {
		return 0, err
	}
	if value < 0 {
		return 0, d.Errf("%s must not be negative", field)
	}
	return value, nil
}

func parseIntArg(d *caddyfile.Dispenser, field string) (int, error) {
	if !d.NextArg() {
		return 0, d.ArgErr()
	}
	value, err := strconv.Atoi(d.Val())
	if err != nil {
		return 0, d.Errf("parsing %s: %v", field, err)
	}
	return value, nil
}

func parsePositiveDurationArg(d *caddyfile.Dispenser, field string) (time.Duration, error) {
	if !d.NextArg() {
		return 0, d.ArgErr()
	}
	value, err := caddy.ParseDuration(d.Val())
	if err != nil {
		return 0, d.Errf("parsing %s: %v", field, err)
	}
	if value <= 0 {
		return 0, d.Errf("%s must be greater than zero", field)
	}
	return value, nil
}
