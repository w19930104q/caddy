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

// Package ratelimit implements a sliding-window HTTP rate limiting handler.
package ratelimit

import (
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const (
	defaultMaxKeys   = 100_000
	keyClientIP      = "client_ip"
	keyRemoteIP      = "remote_ip"
	keySeparator     = "\x00"
	retryAfterHeader = "Retry-After"
)

func init() {
	caddy.RegisterModule(RateLimit{})
}

// RateLimit limits requests by client address or a request header using a
// rolling time window. Each configured handler has its own counters and key
// store, so separate routes or sites do not share quota state.
type RateLimit struct {
	// Limit is the maximum number of requests accepted for one key during
	// Window. Requests beyond this limit receive HTTP 429.
	Limit int `json:"limit,omitempty"`

	// Window is the rolling time interval over which requests are counted.
	// A request falls out of the count once it is older than Window.
	Window caddy.Duration `json:"window,omitempty"`

	// Key selects the value used to group requests. The default is
	// client_ip, which uses Caddy's resolved client IP and therefore honors
	// configured trusted proxies. Use remote_ip for the direct peer address,
	// header:<Name> to count a request header, or a Caddy placeholder such as
	// {http.request.header.X-API-Key}. A bare HTTP header name is also
	// accepted as shorthand for header:<Name>.
	Key string `json:"key,omitempty"`

	// Header is a convenience field equivalent to Key "header:<Header>".
	Header string `json:"header,omitempty"`

	// MaxKeys is the maximum number of distinct keys tracked by this
	// handler. When the limit is reached, the least recently active key is
	// evicted. Zero uses the built-in default of 100000.
	MaxKeys int `json:"max_keys,omitempty"`

	// IdleTTL is how long an inactive key's state is retained before
	// background cleanup removes it. It must be at least Window so a sliding
	// window is never discarded while its events are still relevant. Zero
	// defaults to twice Window.
	IdleTTL caddy.Duration `json:"idle_ttl,omitempty"`

	// Clock overrides the wall clock and is intended for deterministic
	// tests. It is not part of JSON configuration.
	Clock func() time.Time `json:"-"`

	logger  *zap.Logger
	limiter *slidingWindowLimiter
}

// RateLimiter is an alias for RateLimit for callers that prefer the noun
// form of the handler name.
type RateLimiter = RateLimit

// CaddyModule returns the Caddy module information.
func (RateLimit) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.rate_limit",
		New: func() caddy.Module { return new(RateLimit) },
	}
}

// Provision validates and initializes the handler's private counter store.
func (r *RateLimit) Provision(ctx caddy.Context) error {
	r.logger = ctx.Logger()
	if err := r.normalize(); err != nil {
		return err
	}
	if r.limiter == nil {
		r.limiter = newSlidingWindowLimiter(
			r.Limit,
			time.Duration(r.Window),
			time.Duration(r.IdleTTL),
			r.MaxKeys,
			r.Clock,
		)
	}
	r.limiter.start()
	return nil
}

// Validate ensures the rate limit configuration is usable.
func (r *RateLimit) Validate() error {
	return r.normalize()
}

// Cleanup stops the background key sweeper.
func (r *RateLimit) Cleanup() error {
	if r.limiter != nil {
		r.limiter.close()
	}
	return nil
}

func (r *RateLimit) normalize() error {
	if r.Limit <= 0 {
		return fmt.Errorf("limit must be greater than zero")
	}
	if r.Window <= 0 {
		return fmt.Errorf("window must be greater than zero")
	}
	if r.MaxKeys < 0 {
		return fmt.Errorf("max_keys must not be negative")
	}
	if r.MaxKeys == 0 {
		r.MaxKeys = defaultMaxKeys
	}
	if r.IdleTTL <= 0 {
		r.IdleTTL = caddy.Duration(2 * time.Duration(r.Window))
	}
	if time.Duration(r.IdleTTL) < time.Duration(r.Window) {
		return fmt.Errorf("idle_ttl (%s) must be at least window (%s)", time.Duration(r.IdleTTL), time.Duration(r.Window))
	}

	r.Key = strings.TrimSpace(r.Key)
	r.Header = strings.TrimSpace(r.Header)
	if r.Key == "" {
		if r.Header != "" {
			r.Key = "header:" + r.Header
		} else {
			r.Key = keyClientIP
		}
	}
	if strings.HasPrefix(strings.ToLower(r.Key), "header:") {
		name := strings.TrimSpace(r.Key[len("header:"):])
		if name == "" {
			return fmt.Errorf("header key requires a header name")
		}
		r.Key = "header:" + name
	}
	return nil
}

func (r *RateLimit) ensureLimiter() (*slidingWindowLimiter, error) {
	if r.limiter == nil {
		if err := r.normalize(); err != nil {
			return nil, err
		}
		r.limiter = newSlidingWindowLimiter(
			r.Limit,
			time.Duration(r.Window),
			time.Duration(r.IdleTTL),
			r.MaxKeys,
			r.Clock,
		)
	}
	return r.limiter, nil
}

// ServeHTTP applies the rate limit before invoking the next handler. When the
// quota is exceeded, it writes 429 and Retry-After directly and does not call
// the next handler.
func (r *RateLimit) ServeHTTP(w http.ResponseWriter, req *http.Request, next caddyhttp.Handler) error {
	limiter, err := r.ensureLimiter()
	if err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}

	key := r.keyFor(req)
	decision := limiter.allow(key)
	if decision.Allowed {
		return next.ServeHTTP(w, req)
	}

	retrySeconds := max(1, int(math.Ceil(decision.RetryAfter.Seconds())))

	header := w.Header()
	header.Set(retryAfterHeader, strconv.Itoa(retrySeconds))
	header.Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = io.WriteString(w, "rate limit exceeded\n")

	if r.logger != nil {
		keyType, _, _ := strings.Cut(key, keySeparator)
		r.logger.Debug("rate limit exceeded",
			zap.String("key_type", keyType),
			zap.Duration("retry_after", decision.RetryAfter),
			zap.Int("limit", r.Limit),
		)
	}
	return nil
}

func (r *RateLimit) keyFor(req *http.Request) string {
	key := r.Key
	switch {
	case strings.EqualFold(key, keyClientIP), strings.EqualFold(key, "client-ip"):
		return "ip" + keySeparator + r.clientIP(req)
	case strings.EqualFold(key, keyRemoteIP), strings.EqualFold(key, "remote-ip"):
		return "ip" + keySeparator + hostFromAddr(req.RemoteAddr)
	case strings.HasPrefix(key, "header:"):
		name := strings.TrimSpace(strings.TrimPrefix(key, "header:"))
		return headerKey(name, req.Header.Get(name))
	case strings.Contains(key, "{"):
		value := key
		if repl, ok := req.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer); ok && repl != nil {
			value = repl.ReplaceAll(key, "")
		}
		return "placeholder" + keySeparator + value
	case isHeaderToken(key):
		return headerKey(key, req.Header.Get(key))
	default:
		return "literal" + keySeparator + key
	}
}

func (r *RateLimit) clientIP(req *http.Request) string {
	if value, ok := caddyhttp.GetVar(req.Context(), caddyhttp.ClientIPVarKey).(string); ok {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return hostFromAddr(req.RemoteAddr)
}

func hostFromAddr(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	return strings.Trim(host, "[]")
}

func headerKey(name, value string) string {
	return "header" + keySeparator +
		textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(name)) + keySeparator +
		value
}

// isHeaderToken reports whether s has the grammar of an HTTP header field
// name token. This lets Caddyfile users write "key X-API-Key" as a concise
// header selection while keeping explicit source names unambiguous.
func isHeaderToken(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for _, r := range s {
		if r > 127 || !isTokenRune(r) {
			return false
		}
	}
	return true
}

func isTokenRune(r rune) bool {
	return r >= 'a' && r <= 'z' ||
		r >= 'A' && r <= 'Z' ||
		r >= '0' && r <= '9' ||
		strings.ContainsRune("!#$%&'*+-.^_`|~", r)
}

var (
	_ caddy.Provisioner           = (*RateLimit)(nil)
	_ caddy.Validator             = (*RateLimit)(nil)
	_ caddy.CleanerUpper          = (*RateLimit)(nil)
	_ caddyhttp.MiddlewareHandler = (*RateLimit)(nil)
)
