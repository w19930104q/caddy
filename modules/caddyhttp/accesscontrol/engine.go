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

// Package accesscontrol implements an ordered, high-throughput request
// access-control handler.
package accesscontrol

import (
	"context"
	"fmt"
	"math/bits"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/internal"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// Action is the decision returned by a matching rule or the default policy.
type Action string

const (
	// ActionAllow permits the request to continue to the next handler.
	ActionAllow Action = "allow"

	// ActionDeny rejects the request.
	ActionDeny Action = "deny"
)

// Rule is one ordered access-control entry. Every non-empty dimension is an
// AND constraint; an empty dimension matches every value. Rules are evaluated
// in configuration order and the first rule that matches wins.
type Rule struct {
	// Name is an optional human-readable label used in logs and errors.
	Name string `json:"name,omitempty"`

	// Action is the decision to apply when the rule matches: "allow" or "deny".
	Action string `json:"action"`

	// Sources are client IP addresses or CIDR ranges. The special value
	// "private_ranges" expands to Caddy's private and loopback ranges.
	Sources []string `json:"sources,omitempty"`

	// Source is a singular alias for Sources.
	Source []string `json:"source,omitempty"`

	// ClientIPs is an alias for Sources.
	ClientIPs []string `json:"client_ips,omitempty"`

	// RemoteIPs is an alias for Sources using the direct peer address.
	RemoteIPs []string `json:"remote_ips,omitempty"`

	// IPRanges is an alias for Sources.
	IPRanges []string `json:"ip_ranges,omitempty"`

	// CIDRs is an alias for Sources.
	CIDRs []string `json:"cidrs,omitempty"`

	// Paths are request path patterns. Caddy-style "*" wildcards are supported.
	// Matching is normalized and case-insensitive.
	Paths []string `json:"paths,omitempty"`

	// Path is a singular alias for Paths.
	Path []string `json:"path,omitempty"`

	// PathPatterns is an alias for Paths.
	PathPatterns []string `json:"path_patterns,omitempty"`

	// URLPaths is an alias for Paths.
	URLPaths []string `json:"url_paths,omitempty"`

	// URIs is an alias for Paths.
	URIs []string `json:"uris,omitempty"`

	// Methods are HTTP methods, matched case-insensitively.
	Methods []string `json:"methods,omitempty"`

	// Method is a singular alias for Methods.
	Method []string `json:"method,omitempty"`

	// HTTPMethods is an alias for Methods.
	HTTPMethods []string `json:"http_methods,omitempty"`
}

// Decision describes the result of evaluating a request against an Engine.
type Decision struct {
	// Action is the final allow or deny decision.
	Action Action

	// RuleIndex is the zero-based index of the first matching rule, or -1
	// when the default policy was used.
	RuleIndex int

	// RuleName is the optional name of the matching rule.
	RuleName string

	// Matched reports whether a configured rule matched.
	Matched bool
}

// Allowed reports whether the decision permits the request.
func (d Decision) Allowed() bool {
	return d.Action == ActionAllow
}

// Engine is an immutable compiled rule set. Compilation moves all parsing and
// index construction out of the request path.
type Engine struct {
	rules         []compiledRule
	defaultAction Action
	ruleCount     int

	sourceAny  bitset
	sourceTrie ipTrie

	methodBits map[string]bitset
	methodAny  bitset

	pathAny     bitset
	pathExact   map[string][]int
	pathPrefix  *pathTrie
	pathSuffix  *pathTrie
	pathComplex []compiledPath
}

type compiledRule struct {
	index          int
	name           string
	action         Action
	sourcePrefixes []netip.Prefix
	methods        []string
	paths          []compiledPath
}

type pathKind uint8

const (
	pathGlob pathKind = iota
	pathExact
	pathPrefix
	pathSuffix
	pathSubstring
	pathAny
)

type compiledPath struct {
	ruleIndex int
	pattern   string
	literal   string
	kind      pathKind
}

type bitset []uint64

func newBitset(n int) bitset {
	return make(bitset, (n+63)/64)
}

func (b bitset) set(i int) {
	b[i>>6] |= 1 << uint(i&63)
}

func (b bitset) firstSet() int {
	for wordIndex, word := range b {
		if word != 0 {
			return wordIndex*64 + bits.TrailingZeros64(word)
		}
	}
	return -1
}

func cloneBitset(in bitset) bitset {
	if in == nil {
		return nil
	}
	out := make(bitset, len(in))
	copy(out, in)
	return out
}

// NewEngine compiles rules and the default policy. An empty default policy
// defaults to deny so an unconfigured match cannot expose a protected route.
func NewEngine(rules []Rule, defaultPolicy string) (*Engine, error) {
	defaultAction, err := normalizePolicy(defaultPolicy, "default_policy")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(defaultPolicy) == "" {
		defaultAction = ActionDeny
	}

	e := &Engine{
		rules:         make([]compiledRule, 0, len(rules)),
		defaultAction: defaultAction,
		ruleCount:     len(rules),
		methodBits:    make(map[string]bitset),
		pathExact:     make(map[string][]int),
		pathPrefix:    newPathTrie(),
		pathSuffix:    newPathTrie(),
	}
	e.sourceAny = newBitset(len(rules))
	e.methodAny = newBitset(len(rules))
	e.pathAny = newBitset(len(rules))

	for i, rule := range rules {
		cr, err := compileRule(i, rule)
		if err != nil {
			return nil, err
		}
		e.rules = append(e.rules, cr)
		e.indexRule(cr)
	}

	return e, nil
}

// DefaultAction returns the policy used when no rule matches.
func (e *Engine) DefaultAction() Action {
	return e.defaultAction
}

// RuleCount returns the number of compiled rules.
func (e *Engine) RuleCount() int {
	return len(e.rules)
}

// Evaluate returns the first matching rule's decision or the default policy.
func (e *Engine) Evaluate(r *http.Request) Decision {
	if e == nil {
		return Decision{Action: ActionDeny, RuleIndex: -1}
	}

	candidates := cloneBitset(e.sourceAny)
	if source := requestSourceAddr(r); source.IsValid() {
		e.sourceTrie.matchingRules(source, func(ruleIndex int) {
			candidates.set(ruleIndex)
		})
	}

	method := strings.ToUpper(r.Method)
	exactMethods := e.methodBits[method]
	for wordIndex := range candidates {
		methodMatches := e.methodAny[wordIndex]
		if wordIndex < len(exactMethods) {
			methodMatches |= exactMethods[wordIndex]
		}
		candidates[wordIndex] &= methodMatches
	}

	pathMatches := cloneBitset(e.pathAny)
	requestPath := normalizeRequestPath(r)
	for _, ruleIndex := range e.pathExact[requestPath] {
		pathMatches.set(ruleIndex)
	}
	e.pathPrefix.walk(requestPath, func(ruleIndex int) {
		pathMatches.set(ruleIndex)
	})
	e.pathSuffix.walkReverse(requestPath, func(ruleIndex int) {
		pathMatches.set(ruleIndex)
	})
	for _, compiled := range e.pathComplex {
		if compiled.matches(requestPath, r) {
			pathMatches.set(compiled.ruleIndex)
		}
	}

	for wordIndex := range candidates {
		candidates[wordIndex] &= pathMatches[wordIndex]
	}

	ruleIndex := candidates.firstSet()
	if ruleIndex < 0 || ruleIndex >= len(e.rules) {
		return Decision{Action: e.defaultAction, RuleIndex: -1}
	}
	rule := e.rules[ruleIndex]
	return Decision{
		Action:    rule.action,
		RuleIndex: ruleIndex,
		RuleName:  rule.name,
		Matched:   true,
	}
}

// Match reports whether the request is allowed by the engine.
func (e *Engine) Match(r *http.Request) bool {
	return e.Evaluate(r).Allowed()
}

func (e *Engine) indexRule(rule compiledRule) {
	i := rule.index

	if len(rule.sourcePrefixes) == 0 {
		e.sourceAny.set(i)
	} else {
		for _, prefix := range rule.sourcePrefixes {
			e.sourceTrie.insert(prefix, i)
		}
	}

	if len(rule.methods) == 0 {
		e.methodAny.set(i)
	} else {
		for _, method := range rule.methods {
			mask := e.methodBits[method]
			if mask == nil {
				mask = newBitset(e.ruleCount)
				e.methodBits[method] = mask
			}
			mask.set(i)
		}
	}

	if len(rule.paths) == 0 {
		e.pathAny.set(i)
		return
	}
	for _, compiled := range rule.paths {
		switch compiled.kind {
		case pathExact:
			e.pathExact[compiled.pattern] = append(e.pathExact[compiled.pattern], i)
		case pathPrefix:
			e.pathPrefix.insert(compiled.literal, i)
		case pathSuffix:
			e.pathSuffix.insertReversed(compiled.literal, i)
		case pathAny:
			e.pathAny.set(i)
		case pathSubstring, pathGlob:
			e.pathComplex = append(e.pathComplex, compiled)
		}
	}
}

func compileRule(index int, rule Rule) (compiledRule, error) {
	action, err := normalizeRuleAction(rule.Action)
	if err != nil {
		return compiledRule{}, fmt.Errorf("rule %d: %w", index+1, err)
	}

	sourceValues := combineStringLists(
		rule.Sources, rule.Source, rule.ClientIPs, rule.RemoteIPs, rule.IPRanges, rule.CIDRs,
	)
	prefixes := make([]netip.Prefix, 0, len(sourceValues))
	for _, value := range sourceValues {
		if strings.EqualFold(value, "private_ranges") {
			for _, cidr := range internal.PrivateRangesCIDR() {
				prefix, parseErr := caddyhttp.CIDRExpressionToPrefix(cidr)
				if parseErr != nil {
					return compiledRule{}, fmt.Errorf("rule %d: invalid private range %q: %w", index+1, cidr, parseErr)
				}
				prefixes = append(prefixes, prefix)
			}
			continue
		}
		prefix, parseErr := caddyhttp.CIDRExpressionToPrefix(value)
		if parseErr != nil {
			return compiledRule{}, fmt.Errorf("rule %d: invalid source %q: %w", index+1, value, parseErr)
		}
		prefixes = append(prefixes, prefix)
	}

	methodValues := combineStringLists(rule.Methods, rule.Method, rule.HTTPMethods)
	methods := make([]string, 0, len(methodValues))
	for _, method := range methodValues {
		method = strings.ToUpper(method)
		if method == "" {
			return compiledRule{}, fmt.Errorf("rule %d: method must not be empty", index+1)
		}
		methods = append(methods, method)
	}

	pathValues := combineStringLists(rule.Paths, rule.Path, rule.PathPatterns, rule.URLPaths, rule.URIs)
	paths := make([]compiledPath, 0, len(pathValues))
	for _, value := range pathValues {
		compiled, compileErr := compilePath(index, value)
		if compileErr != nil {
			return compiledRule{}, fmt.Errorf("rule %d: %w", index+1, compileErr)
		}
		paths = append(paths, compiled)
	}

	return compiledRule{
		index:          index,
		name:           strings.TrimSpace(rule.Name),
		action:         action,
		sourcePrefixes: prefixes,
		methods:        methods,
		paths:          paths,
	}, nil
}

func normalizeRuleAction(value string) (Action, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case string(ActionAllow), "permit", "accept", "true", "yes":
		return ActionAllow, nil
	case string(ActionDeny), "block", "reject", "false", "no":
		return ActionDeny, nil
	case "":
		return "", fmt.Errorf("action must be %q or %q", ActionAllow, ActionDeny)
	default:
		return "", fmt.Errorf("invalid action %q; expected %q or %q", value, ActionAllow, ActionDeny)
	}
}

func normalizePolicy(value, field string) (Action, error) {
	if strings.TrimSpace(value) == "" {
		return "", nil
	}
	action, err := normalizeRuleAction(value)
	if err != nil {
		return "", fmt.Errorf("%s: %w", field, err)
	}
	return action, nil
}

func combineStringLists(lists ...[]string) []string {
	var combined []string
	for _, list := range lists {
		for _, value := range list {
			for part := range strings.SplitSeq(value, ",") {
				combined = append(combined, strings.TrimSpace(part))
			}
		}
	}
	return combined
}

func compilePath(ruleIndex int, raw string) (compiledPath, error) {
	pattern := strings.TrimSpace(raw)
	if pattern == "" {
		return compiledPath{}, fmt.Errorf("path pattern must not be empty")
	}
	if pattern != "*" && !strings.HasPrefix(pattern, "/") && !strings.HasPrefix(pattern, "*") {
		pattern = "/" + pattern
	}
	pattern = strings.ToLower(pattern)
	pattern = caddyhttp.CleanPath(pattern, !strings.Contains(pattern, "//"))

	compiled := compiledPath{ruleIndex: ruleIndex, pattern: pattern}
	switch {
	case pattern == "*":
		compiled.kind = pathAny
	case !strings.Contains(pattern, "*"):
		compiled.kind = pathExact
	case strings.Count(pattern, "*") == 2 && strings.HasPrefix(pattern, "*") && strings.HasSuffix(pattern, "*"):
		compiled.kind = pathSubstring
		compiled.literal = pattern[1 : len(pattern)-1]
	case strings.Count(pattern, "*") == 1 && strings.HasPrefix(pattern, "*"):
		compiled.kind = pathSuffix
		compiled.literal = pattern[1:]
	case strings.Count(pattern, "*") == 1 && strings.HasSuffix(pattern, "*"):
		compiled.kind = pathPrefix
		compiled.literal = pattern[:len(pattern)-1]
	default:
		compiled.kind = pathGlob
	}
	return compiled, nil
}

func normalizeRequestPath(r *http.Request) string {
	requestPath := "/"
	if r != nil && r.URL != nil && r.URL.Path != "" {
		requestPath = r.URL.Path
	}
	requestPath = strings.ToLower(requestPath)
	return caddyhttp.CleanPath(requestPath, true)
}

func (p compiledPath) matches(requestPath string, r *http.Request) bool {
	switch p.kind {
	case pathAny:
		return true
	case pathExact:
		return p.pattern == requestPath
	case pathPrefix:
		return strings.HasPrefix(requestPath, p.literal)
	case pathSuffix:
		return strings.HasSuffix(requestPath, p.literal)
	case pathSubstring:
		return strings.Contains(requestPath, p.literal)
	case pathGlob:
		if strings.ContainsAny(p.pattern, "{}%") {
			return matchCaddyPathPattern(p.pattern, r)
		}
		matched, err := path.Match(p.pattern, requestPath)
		return err == nil && matched
	default:
		return false
	}
}

func matchCaddyPathPattern(pattern string, r *http.Request) bool {
	matcher := caddyhttp.MatchPath{pattern}
	if r.Context().Value(caddy.ReplacerCtxKey) == nil {
		ctx := context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer())
		r = r.WithContext(ctx)
	}
	return matcher.Match(r)
}

func requestSourceAddr(r *http.Request) netip.Addr {
	if r == nil {
		return netip.Addr{}
	}
	if clientIP, ok := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string); ok && clientIP != "" {
		if host, _, err := net.SplitHostPort(clientIP); err == nil {
			clientIP = host
		}
		if host, _, hadZone := strings.Cut(clientIP, "%"); hadZone {
			clientIP = host
		}
		if addr, err := netip.ParseAddr(clientIP); err == nil {
			return addr
		}
	}

	address := r.RemoteAddr
	if host, _, err := net.SplitHostPort(address); err == nil {
		address = host
	}
	if host, _, hadZone := strings.Cut(address, "%"); hadZone {
		address = host
	}
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return netip.Addr{}
	}
	return addr
}

type ipTrie struct {
	root ipTrieNode
}

type ipTrieNode struct {
	children [2]*ipTrieNode
	rules    []int
}

func (t *ipTrie) insert(prefix netip.Prefix, ruleIndex int) {
	prefix = prefix.Masked()
	addr := prefix.Addr()
	node := &t.root

	if addr.Is4() {
		bytes := addr.As4()
		for bitIndex := range prefix.Bits() {
			bit := (bytes[bitIndex/8] >> (7 - bitIndex%8)) & 1
			node = node.child(bit)
		}
	} else {
		bytes := addr.As16()
		for bitIndex := range prefix.Bits() {
			bit := (bytes[bitIndex/8] >> (7 - bitIndex%8)) & 1
			node = node.child(bit)
		}
	}
	node.rules = append(node.rules, ruleIndex)
}

func (n *ipTrieNode) child(bit byte) *ipTrieNode {
	if n.children[bit] == nil {
		n.children[bit] = &ipTrieNode{}
	}
	return n.children[bit]
}

func (t *ipTrie) matchingRules(addr netip.Addr, emit func(int)) {
	node := &t.root
	for _, ruleIndex := range node.rules {
		emit(ruleIndex)
	}

	if addr.Is4() {
		bytes := addr.As4()
		for bitIndex := range 32 {
			bit := (bytes[bitIndex/8] >> (7 - bitIndex%8)) & 1
			node = node.children[bit]
			if node == nil {
				return
			}
			for _, ruleIndex := range node.rules {
				emit(ruleIndex)
			}
		}
		return
	}

	bytes := addr.As16()
	for bitIndex := range 128 {
		bit := (bytes[bitIndex/8] >> (7 - bitIndex%8)) & 1
		node = node.children[bit]
		if node == nil {
			return
		}
		for _, ruleIndex := range node.rules {
			emit(ruleIndex)
		}
	}
}

type pathTrie struct {
	root pathTrieNode
}

type pathTrieNode struct {
	children map[byte]*pathTrieNode
	rules    []int
}

func newPathTrie() *pathTrie {
	return &pathTrie{root: pathTrieNode{children: make(map[byte]*pathTrieNode)}}
}

func (t *pathTrie) insert(literal string, ruleIndex int) {
	node := &t.root
	for i := 0; i < len(literal); i++ {
		node = node.child(literal[i])
	}
	node.rules = append(node.rules, ruleIndex)
}

func (t *pathTrie) insertReversed(literal string, ruleIndex int) {
	node := &t.root
	for i := len(literal) - 1; i >= 0; i-- {
		node = node.child(literal[i])
	}
	node.rules = append(node.rules, ruleIndex)
}

func (n *pathTrieNode) child(ch byte) *pathTrieNode {
	if n.children == nil {
		n.children = make(map[byte]*pathTrieNode)
	}
	if n.children[ch] == nil {
		n.children[ch] = &pathTrieNode{children: make(map[byte]*pathTrieNode)}
	}
	return n.children[ch]
}

func (t *pathTrie) walk(path string, emit func(int)) {
	node := &t.root
	for i := 0; i < len(path); i++ {
		next := node.children[path[i]]
		if next == nil {
			return
		}
		node = next
		for _, ruleIndex := range node.rules {
			emit(ruleIndex)
		}
	}
}

func (t *pathTrie) walkReverse(path string, emit func(int)) {
	node := &t.root
	for i := len(path) - 1; i >= 0; i-- {
		next := node.children[path[i]]
		if next == nil {
			return
		}
		node = next
		for _, ruleIndex := range node.rules {
			emit(ruleIndex)
		}
	}
}
