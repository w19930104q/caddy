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
	"strconv"

	"github.com/dustin/go-humanize"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	httpcaddyfile.RegisterHandlerDirective("cache", parseCaddyfile)

	// Cache responses before compression and terminal handlers so the stored
	// representation matches what clients receive, while keeping the cache
	// outside reverse_proxy and file_server.
	httpcaddyfile.RegisterDirectiveOrder("cache", httpcaddyfile.Before, "encode")
}

// parseCaddyfile sets up the cache handler from Caddyfile tokens. Syntax:
//
//	cache [<matcher>] {
//	    max_size <size>
//	    max_entries <count>
//	    default_ttl <duration>
//	    vary <header> [<header>...]
//	}
func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	h.Next() // consume directive name

	c := new(Cache)
	for nesting := h.Nesting(); h.NextBlock(nesting); {
		switch h.Val() {
		case "max_size", "size":
			var size string
			if !h.AllArgs(&size) {
				return nil, h.ArgErr()
			}
			parsed, err := humanize.ParseBytes(size)
			if err != nil {
				return nil, h.Errf("parsing max_size: %v", err)
			}
			c.MaxSize = int64(parsed)

		case "max_entries", "max_keys", "capacity":
			value, err := parseIntArg(h, "max_entries")
			if err != nil {
				return nil, err
			}
			c.MaxEntries = value

		case "default_ttl", "ttl", "freshness":
			var value string
			if !h.AllArgs(&value) {
				return nil, h.ArgErr()
			}
			duration, err := caddy.ParseDuration(value)
			if err != nil {
				return nil, h.Errf("parsing default_ttl: %v", err)
			}
			c.DefaultTTL = caddy.Duration(duration)

		case "vary", "key_headers", "key_by":
			names := h.RemainingArgs()
			if len(names) == 0 {
				return nil, h.ArgErr()
			}
			c.Vary = append(c.Vary, names...)

		default:
			return nil, h.Errf("unrecognized cache subdirective: %s", h.Val())
		}
	}

	return c, nil
}

func parseIntArg(h httpcaddyfile.Helper, field string) (int, error) {
	if !h.NextArg() {
		return 0, h.ArgErr()
	}
	value, err := strconv.Atoi(h.Val())
	if err != nil {
		return 0, h.Errf("parsing %s: %v", field, err)
	}
	if value <= 0 {
		return 0, h.Errf("%s must be greater than zero", field)
	}
	return value, nil
}
