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
	"fmt"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// defaultVaryHeaders are request headers that are always part of the cache
// key. Accept-Encoding keeps compressed and uncompressed representations
// separate; Authorization and Cookie isolate personalized responses even
// when the origin does not send a Vary header.
var defaultVaryHeaders = []string{
	"Accept-Encoding",
	"Authorization",
	"Cookie",
}

type cacheControl struct {
	noStore    bool
	noCache    bool
	maxAge     time.Duration
	hasMaxAge  bool
	sMaxAge    time.Duration
	hasSMaxAge bool
}

func normalizeHeaderNames(names []string) []string {
	seen := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		name = textproto.CanonicalMIMEHeaderKey(name)
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

func mergeHeaderNames(groups ...[]string) []string {
	var merged []string
	for _, group := range groups {
		merged = append(merged, group...)
	}
	return normalizeHeaderNames(merged)
}

func cacheKey(r *http.Request, varyHeaders []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "method=%q;", r.Method)
	if r.TLS != nil {
		b.WriteString("scheme=\"https\";")
	} else {
		b.WriteString("scheme=\"http\";")
	}
	fmt.Fprintf(&b, "host=%q;", r.Host)
	if r.URL != nil {
		fmt.Fprintf(&b, "path=%q;", r.URL.EscapedPath())
		fmt.Fprintf(&b, "query=%q;", r.URL.RawQuery)
	} else {
		b.WriteString("path=\"\";query=\"\";")
	}
	for _, name := range varyHeaders {
		values := r.Header.Values(name)
		fmt.Fprintf(&b, "header=%q;values=%q;", name, strings.Join(values, "\x1f"))
	}
	return b.String()
}

func parseCacheControl(headers http.Header) cacheControl {
	var cc cacheControl
	for _, field := range headers.Values("Cache-Control") {
		for directive := range strings.SplitSeq(field, ",") {
			directive = strings.TrimSpace(directive)
			if directive == "" {
				continue
			}
			name, value, _ := strings.Cut(directive, "=")
			name = strings.ToLower(strings.TrimSpace(name))
			value = strings.TrimSpace(value)
			switch name {
			case "no-store":
				cc.noStore = true
			case "no-cache":
				cc.noCache = true
			case "max-age":
				if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 {
					cc.maxAge = time.Duration(seconds) * time.Second
					cc.hasMaxAge = true
				}
			case "s-maxage":
				if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 {
					cc.sMaxAge = time.Duration(seconds) * time.Second
					cc.hasSMaxAge = true
				}
			}
		}
	}
	return cc
}

func requestCacheDirectives(r *http.Request) (noStore bool, noCache bool) {
	for _, field := range r.Header.Values("Cache-Control") {
		for directive := range strings.SplitSeq(field, ",") {
			name, value, ok := strings.Cut(strings.TrimSpace(directive), "=")
			name = strings.ToLower(strings.TrimSpace(name))
			switch name {
			case "no-store":
				noStore = true
			case "no-cache":
				noCache = true
			case "max-age":
				if ok && value == "0" {
					noCache = true
				}
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Pragma")), "no-cache") {
		noCache = true
	}
	return noStore, noCache
}

func parseHTTPTime(value string) time.Time {
	if value == "" {
		return time.Time{}
	}
	parsed, err := http.ParseTime(value)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

func computeFreshUntil(headers http.Header, now time.Time, defaultTTL time.Duration) time.Time {
	cc := parseCacheControl(headers)
	if cc.noCache {
		return time.Time{}
	}
	if cc.hasSMaxAge {
		return now.Add(cc.sMaxAge)
	}
	if cc.hasMaxAge {
		return now.Add(cc.maxAge)
	}
	if expires := parseHTTPTime(headers.Get("Expires")); !expires.IsZero() {
		return expires
	}
	if defaultTTL > 0 {
		return now.Add(defaultTTL)
	}
	if lastModified := parseHTTPTime(headers.Get("Last-Modified")); !lastModified.IsZero() {
		date := parseHTTPTime(headers.Get("Date"))
		if date.IsZero() {
			date = now
		}
		age := date.Sub(lastModified)
		if age > 0 {
			return now.Add(age / 10)
		}
	}
	return time.Time{}
}

func parseVary(headers http.Header) []string {
	var names []string
	for _, field := range headers.Values("Vary") {
		for name := range strings.SplitSeq(field, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if strings.EqualFold(name, "*") {
				return []string{"*"}
			}
			names = append(names, name)
		}
	}
	return normalizeHeaderNames(names)
}

func variesWildcard(headers http.Header) bool {
	for _, field := range headers.Values("Vary") {
		for name := range strings.SplitSeq(field, ",") {
			if strings.EqualFold(strings.TrimSpace(name), "*") {
				return true
			}
		}
	}
	return false
}

func responseCacheable(status int, headers http.Header) bool {
	if status != http.StatusOK {
		return false
	}
	cc := parseCacheControl(headers)
	if cc.noStore || variesWildcard(headers) {
		return false
	}
	return true
}

func conditionalStatus(r *http.Request, entry *Entry) (int, bool) {
	if ifNoneMatch := r.Header.Get("If-None-Match"); ifNoneMatch != "" {
		if etagListMatches(ifNoneMatch, entry.ETag) {
			return http.StatusNotModified, true
		}
		return 0, false
	}
	if ifModifiedSince := r.Header.Get("If-Modified-Since"); ifModifiedSince != "" && !entry.LastModified.IsZero() {
		modifiedSince, err := http.ParseTime(ifModifiedSince)
		if err == nil && !entry.LastModified.After(modifiedSince) {
			return http.StatusNotModified, true
		}
	}
	return 0, false
}

func etagListMatches(requestList, storedETag string) bool {
	requestTags := splitETagList(requestList)
	storedTags := splitETagList(storedETag)
	for _, requested := range requestTags {
		if requested == "*" {
			return true
		}
		for _, stored := range storedTags {
			if etagEquivalent(requested, stored) {
				return true
			}
		}
	}
	return false
}

func splitETagList(value string) []string {
	var tags []string
	var current strings.Builder
	inQuotes := false
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c == '"':
			inQuotes = !inQuotes
			current.WriteByte(c)
		case c == ',' && !inQuotes:
			if tag := strings.TrimSpace(current.String()); tag != "" {
				tags = append(tags, tag)
			}
			current.Reset()
		default:
			current.WriteByte(c)
		}
	}
	if tag := strings.TrimSpace(current.String()); tag != "" {
		tags = append(tags, tag)
	}
	return tags
}

func etagEquivalent(a, b string) bool {
	return normalizeETag(a) == normalizeETag(b)
}

func normalizeETag(tag string) string {
	tag = strings.TrimSpace(tag)
	if len(tag) >= 2 && strings.EqualFold(tag[:2], "W/") {
		tag = strings.TrimSpace(tag[2:])
	}
	return strings.Trim(tag, `"`)
}

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

func isHopByHopHeader(name string) bool {
	_, ok := hopByHopHeaders[textproto.CanonicalMIMEHeaderKey(name)]
	return ok
}

func prepareCachedHeaders(headers http.Header) http.Header {
	prepared := headers.Clone()
	for name := range prepared {
		if isHopByHopHeader(name) {
			delete(prepared, name)
		}
	}
	delete(prepared, "X-Cache")
	delete(prepared, "Age")
	return prepared
}
