// Copyright 2015 Matthew Holt and The Caddy Authors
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

package logging

import (
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// DefaultRedactionMask is the replacement used when a matched value does not
// specify another replacement.
const DefaultRedactionMask = "REDACTED"

func init() {
	caddy.RegisterModule(RedactionCore{})
}

// RedactionPattern matches sensitive text inside string values.
type RedactionPattern struct {
	// Pattern is a Go regular expression applied to string values.
	Pattern string `json:"pattern"`

	// Replacement replaces each match. If empty, matched text is replaced
	// with the configured mask.
	Replacement string `json:"replacement,omitempty"`
}

// RedactionConfig selects log fields and value patterns to mask before a
// log entry reaches an encoder, sampler, exported core, or writer.
type RedactionConfig struct {
	// Mask is the literal replacement for matched values. It defaults to
	// REDACTED.
	Mask string `json:"mask,omitempty"`

	// Fields are dotted zap field paths, using ">" as the nesting separator.
	// A matching field's complete value is replaced with Mask.
	Fields []string `json:"fields,omitempty"`

	// Keys are object field, header, or query parameter names matched
	// case-insensitively at any nesting depth.
	Keys []string `json:"keys,omitempty"`

	// QueryParameters are query string parameter names whose values are
	// masked while preserving the query string's parameter names and order.
	QueryParameters []string `json:"query_parameters,omitempty"`

	// Headers are HTTP header names whose logged values are masked.
	Headers []string `json:"headers,omitempty"`

	// Patterns are regular expressions applied to string values.
	Patterns []RedactionPattern `json:"patterns,omitempty"`
}

// RedactionCore is a zapcore.Core wrapper that masks configured fields
// before delegating an entry to the underlying logging pipeline.
type RedactionCore struct {
	RedactionConfig

	// Inner is the core that receives the redacted fields.
	Inner zapcore.Core `json:"-"`

	compiled *redactor `json:"-"`
}

// CaddyModule returns the Caddy module information.
func (RedactionCore) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "caddy.logging.cores.redaction",
		New: func() caddy.Module { return new(RedactionCore) },
	}
}

// Provision compiles the redaction rules.
func (rc *RedactionCore) Provision(_ caddy.Context) error {
	r, err := rc.RedactionConfig.compile()
	if err != nil {
		return err
	}
	rc.compiled = r
	return nil
}

// UnmarshalCaddyfile sets up the core from Caddyfile tokens. Syntax:
//
//	redaction {
//	    mask <text>
//	    field <dotted-field-path> [<path>...]
//	    key <name> [<name>...]
//	    query <parameter-name> [<name>...]
//	    header <header-name> [<name>...]
//	    pattern <regexp> [<replacement>]
//	}
func (rc *RedactionCore) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	cfg, err := ParseRedactionCaddyfile(d)
	if err != nil {
		return err
	}
	r, err := cfg.compile()
	if err != nil {
		return err
	}
	rc.RedactionConfig = *cfg
	rc.compiled = r
	return nil
}

// NewRedactionCore compiles cfg and wraps inner.
func NewRedactionCore(cfg *RedactionConfig, inner zapcore.Core) (*RedactionCore, error) {
	if cfg == nil {
		cfg = new(RedactionConfig)
	}
	r, err := cfg.compile()
	if err != nil {
		return nil, err
	}
	return &RedactionCore{
		RedactionConfig: *cfg,
		Inner:           inner,
		compiled:        r,
	}, nil
}

// WrapLogCore returns a redacting core around inner. It lets the Caddy
// logging pipeline place this module before encoder, sampling, and other
// core processing without creating an import cycle.
func (rc *RedactionCore) WrapLogCore(inner zapcore.Core) zapcore.Core {
	r := rc.redactor()
	return &RedactionCore{
		RedactionConfig: rc.RedactionConfig,
		Inner:           inner,
		compiled:        r,
	}
}

func (rc *RedactionCore) redactor() *redactor {
	if rc.compiled != nil {
		return rc.compiled
	}
	r, err := rc.RedactionConfig.compile()
	if err != nil {
		// Provision and constructors validate configuration before use.
		return &redactor{mask: DefaultRedactionMask}
	}
	rc.compiled = r
	return r
}

// Enabled reports whether the wrapped core enables level.
func (rc *RedactionCore) Enabled(level zapcore.Level) bool {
	return rc.Inner.Enabled(level)
}

// Level returns the wrapped core's level, when available.
func (rc *RedactionCore) Level() zapcore.Level {
	return zapcore.LevelOf(rc.Inner)
}

// With returns a redacting core with the supplied context fields.
func (rc *RedactionCore) With(fields []zapcore.Field) zapcore.Core {
	r := rc.redactor()
	return &RedactionCore{
		RedactionConfig: rc.RedactionConfig,
		Inner:           rc.Inner.With(r.redactFields(fields)),
		compiled:        r,
	}
}

// Check adds a pre-write transformation so per-entry fields are redacted
// before any core stored on the CheckedEntry writes them.
func (rc *RedactionCore) Check(entry zapcore.Entry, checked *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if !rc.Inner.Enabled(entry.Level) {
		return checked
	}
	checked = rc.Inner.Check(entry, checked)
	if checked == nil {
		return nil
	}
	r := rc.redactor()
	return checked.Before(entry, func(_ zapcore.Entry, fields []zapcore.Field) (zapcore.Entry, []zapcore.Field) {
		return checked.Entry, r.redactFields(fields)
	})
}

// Write redacts fields and delegates to the wrapped core.
func (rc *RedactionCore) Write(entry zapcore.Entry, fields []zapcore.Field) error {
	return rc.Inner.Write(entry, rc.redactor().redactFields(fields))
}

// Sync flushes the wrapped core.
func (rc *RedactionCore) Sync() error {
	return rc.Inner.Sync()
}

// ParseRedactionCaddyfile parses a redaction block. The dispenser must be
// positioned at the directive or module name.
func ParseRedactionCaddyfile(d *caddyfile.Dispenser) (*RedactionConfig, error) {
	d.Next() // consume directive or module name
	cfg := new(RedactionConfig)

	for d.NextBlock(0) {
		switch d.Val() {
		case "mask":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			cfg.Mask = d.Val()

		case "field", "fields":
			cfg.Fields = append(cfg.Fields, d.RemainingArgs()...)

		case "key", "keys":
			cfg.Keys = append(cfg.Keys, d.RemainingArgs()...)

		case "query", "query_parameter", "query_parameters":
			cfg.QueryParameters = append(cfg.QueryParameters, d.RemainingArgs()...)

		case "header", "headers":
			cfg.Headers = append(cfg.Headers, d.RemainingArgs()...)

		case "pattern":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			pattern := RedactionPattern{Pattern: d.Val()}
			if d.NextArg() {
				pattern.Replacement = d.Val()
			}
			cfg.Patterns = append(cfg.Patterns, pattern)

		default:
			return nil, d.Errf("unrecognized redaction subdirective: %s", d.Val())
		}
	}

	return cfg, nil
}

type compiledPattern struct {
	re          *regexp.Regexp
	replacement string
}

type redactor struct {
	mask            string
	fields          map[string]struct{}
	keys            map[string]struct{}
	queryParameters map[string]struct{}
	headers         map[string]struct{}
	patterns        []compiledPattern
}

func (c *RedactionConfig) compile() (*redactor, error) {
	if c == nil {
		c = new(RedactionConfig)
	}
	mask := c.Mask
	if mask == "" {
		mask = DefaultRedactionMask
	}

	r := &redactor{
		mask:            mask,
		fields:          make(map[string]struct{}, len(c.Fields)),
		keys:            make(map[string]struct{}, len(c.Keys)),
		queryParameters: make(map[string]struct{}, len(c.QueryParameters)),
		headers:         make(map[string]struct{}, len(c.Headers)),
	}
	for _, field := range c.Fields {
		r.fields[normalizePath(field)] = struct{}{}
	}
	for _, key := range c.Keys {
		r.keys[strings.ToLower(key)] = struct{}{}
	}
	for _, parameter := range c.QueryParameters {
		r.queryParameters[strings.ToLower(parameter)] = struct{}{}
	}
	for _, header := range c.Headers {
		r.headers[strings.ToLower(header)] = struct{}{}
	}

	for _, pattern := range c.Patterns {
		re, err := regexp.Compile(pattern.Pattern)
		if err != nil {
			return nil, fmt.Errorf("compiling redaction pattern %q: %w", pattern.Pattern, err)
		}
		replacement := pattern.Replacement
		if replacement == "" {
			replacement = mask
		}
		r.patterns = append(r.patterns, compiledPattern{re: re, replacement: replacement})
	}

	return r, nil
}

func normalizePath(path string) string {
	return strings.ToLower(strings.ReplaceAll(path, ".", ">"))
}

func joinPath(parent, key string) string {
	if parent == "" {
		return key
	}
	return parent + ">" + key
}

func pathLeaf(path string) string {
	if i := strings.LastIndexAny(path, ">."); i >= 0 {
		return path[i+1:]
	}
	return path
}

func isURIPath(path string) bool {
	switch pathLeaf(path) {
	case "uri", "request_uri", "request-target", "requesttarget", "target", "url":
		return true
	default:
		return false
	}
}

func isQueryPath(path string) bool {
	return pathLeaf(path) == "query"
}

func (r *redactor) queryNameMatches(name string) bool {
	name = strings.ToLower(name)
	if _, ok := r.queryParameters[name]; ok {
		return true
	}
	if _, ok := r.keys[name]; ok {
		return true
	}
	_, wildcardQuery := r.queryParameters["*"]
	_, wildcardKeys := r.keys["*"]
	return wildcardQuery || wildcardKeys
}

func (r *redactor) headerNameMatches(name string) bool {
	name = strings.ToLower(name)
	if _, ok := r.headers[name]; ok {
		return true
	}
	_, ok := r.keys[name]
	return ok
}

func (r *redactor) redactString(fullPath, key, value string) string {
	path := normalizePath(fullPath)
	if _, ok := r.fields[path]; ok {
		return r.mask
	}

	leaf := strings.ToLower(pathLeaf(path))
	if _, ok := r.keys[leaf]; ok {
		return r.mask
	}
	if strings.Contains(path, "header") && r.headerNameMatches(leaf) {
		return r.mask
	}
	if _, ok := r.queryParameters[leaf]; ok {
		return r.mask
	}

	if isQueryPath(path) {
		value = r.redactRawQuery(value)
	} else if isURIPath(path) {
		value = r.redactURI(value)
	}

	for _, pattern := range r.patterns {
		value = pattern.re.ReplaceAllString(value, pattern.replacement)
	}
	return value
}

func (r *redactor) redactURI(rawURI string) string {
	prefix, query, foundQuery := strings.Cut(rawURI, "?")
	if !foundQuery {
		return r.redactURLUserInfo(rawURI)
	}
	prefix = r.redactURLUserInfo(prefix)

	if strings.HasPrefix(rawURI, "/") || !strings.Contains(rawURI, "://") {
		// A request target is parsed like the server's request line. In
		// particular, a raw '#' remains part of the query component.
		return prefix + "?" + r.redactRawQuery(query)
	}

	queryPart, fragment, foundFragment := strings.Cut(query, "#")
	if foundFragment {
		return prefix + "?" + r.redactRawQuery(queryPart) + "#" + fragment
	}
	return prefix + "?" + r.redactRawQuery(query)
}

func (r *redactor) redactURLUserInfo(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.User == nil {
		return rawURL
	}
	username := parsed.User.Username()
	parsed.User = url.UserPassword(username, r.mask)
	return parsed.String()
}

func (r *redactor) redactRawQuery(rawQuery string) string {
	parts := strings.Split(rawQuery, "&")
	for i, part := range parts {
		namePart, _, hasValue := strings.Cut(part, "=")
		name, err := url.QueryUnescape(namePart)
		if err != nil {
			name = namePart
		}
		if !r.queryNameMatches(name) {
			continue
		}
		if hasValue {
			parts[i] = namePart + "=" + r.mask
		} else {
			parts[i] = namePart + "=" + r.mask
		}
	}
	return strings.Join(parts, "&")
}

func (r *redactor) redactFields(fields []zapcore.Field) []zapcore.Field {
	if r == nil || len(fields) == 0 {
		return fields
	}
	redacted := slices.Clone(fields)
	changed := false
	for i := range redacted {
		if field, ok := r.redactField(redacted[i], ""); ok {
			redacted[i] = field
			changed = true
		}
	}
	if !changed {
		return fields
	}
	return redacted
}

func (r *redactor) redactField(field zapcore.Field, parent string) (zapcore.Field, bool) {
	path := joinPath(parent, field.Key)

	switch field.Type {
	case zapcore.StringType:
		value := r.redactString(path, field.Key, field.String)
		if value == field.String {
			return field, false
		}
		field.String = value
		return field, true

	case zapcore.ByteStringType:
		value, ok := field.Interface.([]byte)
		if !ok {
			return field, false
		}
		redacted := r.redactString(path, field.Key, string(value))
		if redacted == string(value) {
			return field, false
		}
		field.Interface = []byte(redacted)
		return field, true

	case zapcore.ObjectMarshalerType, zapcore.InlineMarshalerType:
		obj, ok := field.Interface.(zapcore.ObjectMarshaler)
		if !ok {
			return field, false
		}
		field.Interface = redactingObjectMarshaler{redactor: r, object: obj, path: path}
		return field, true

	case zapcore.ArrayMarshalerType:
		array, ok := field.Interface.(zapcore.ArrayMarshaler)
		if !ok {
			return field, false
		}
		field.Interface = redactingArrayMarshaler{redactor: r, array: array, path: path}
		return field, true

	case zapcore.ReflectType:
		redacted := r.redactReflected(path, field.Interface)
		if reflect.DeepEqual(redacted, field.Interface) {
			return field, false
		}
		field.Interface = redacted
		return field, true

	case zapcore.StringerType:
		stringer, ok := field.Interface.(fmt.Stringer)
		if !ok {
			return field, false
		}
		value := r.redactString(path, field.Key, stringer.String())
		if value == stringer.String() {
			return field, false
		}
		return zap.String(field.Key, value), true

	case zapcore.ErrorType:
		err, ok := field.Interface.(error)
		if !ok {
			return field, false
		}
		value := r.redactString(path, field.Key, err.Error())
		if value == err.Error() {
			return field, false
		}
		return zap.String(field.Key, value), true

	case zapcore.UnknownType,
		zapcore.BinaryType,
		zapcore.BoolType,
		zapcore.Complex128Type,
		zapcore.Complex64Type,
		zapcore.DurationType,
		zapcore.Float64Type,
		zapcore.Float32Type,
		zapcore.Int64Type,
		zapcore.Int32Type,
		zapcore.Int16Type,
		zapcore.Int8Type,
		zapcore.TimeType,
		zapcore.TimeFullType,
		zapcore.Uint64Type,
		zapcore.Uint32Type,
		zapcore.Uint16Type,
		zapcore.Uint8Type,
		zapcore.UintptrType,
		zapcore.NamespaceType,
		zapcore.SkipType:
		return field, false
	}
	return field, false
}

func (r *redactor) redactReflected(path string, value any) any {
	if value == nil {
		return nil
	}
	rv := reflect.ValueOf(value)
	switch rv.Kind() {
	case reflect.String:
		return r.redactString(path, pathLeaf(path), rv.String())

	case reflect.Slice, reflect.Array:
		if rv.Type().Elem().Kind() == reflect.String {
			result := make([]string, rv.Len())
			for i := range result {
				result[i] = r.redactString(joinPath(path, fmt.Sprintf("[%d]", i)), "", rv.Index(i).String())
			}
			return result
		}
		result := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
		for i := 0; i < rv.Len(); i++ {
			item := r.redactReflected(joinPath(path, fmt.Sprintf("[%d]", i)), rv.Index(i).Interface())
			result.Index(i).Set(reflect.ValueOf(item))
		}
		return result.Interface()

	case reflect.Map:
		result := reflect.MakeMapWithSize(rv.Type(), rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			key := fmt.Sprint(iter.Key().Interface())
			redactedValue := r.redactReflected(joinPath(path, key), iter.Value().Interface())
			result.SetMapIndex(iter.Key(), reflect.ValueOf(redactedValue))
		}
		return result.Interface()

	case reflect.Invalid,
		reflect.Bool,
		reflect.Int,
		reflect.Int8,
		reflect.Int16,
		reflect.Int32,
		reflect.Int64,
		reflect.Uint,
		reflect.Uint8,
		reflect.Uint16,
		reflect.Uint32,
		reflect.Uint64,
		reflect.Uintptr,
		reflect.Float32,
		reflect.Float64,
		reflect.Complex64,
		reflect.Complex128,
		reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Pointer,
		reflect.Struct,
		reflect.UnsafePointer:
		return value
	}
	return value
}

type redactingObjectMarshaler struct {
	redactor *redactor
	object   zapcore.ObjectMarshaler
	path     string
}

func (m redactingObjectMarshaler) MarshalLogObject(encoder zapcore.ObjectEncoder) error {
	return m.object.MarshalLogObject(redactingObjectEncoder{
		ObjectEncoder: encoder,
		redactor:      m.redactor,
		path:          m.path,
	})
}

type redactingObjectEncoder struct {
	zapcore.ObjectEncoder
	redactor *redactor
	path     string
}

func (e redactingObjectEncoder) AddString(key, value string) {
	path := joinPath(e.path, key)
	e.ObjectEncoder.AddString(key, e.redactor.redactString(path, key, value))
}

func (e redactingObjectEncoder) AddByteString(key string, value []byte) {
	path := joinPath(e.path, key)
	e.ObjectEncoder.AddByteString(key, []byte(e.redactor.redactString(path, key, string(value))))
}

func (e redactingObjectEncoder) AddObject(key string, object zapcore.ObjectMarshaler) error {
	path := joinPath(e.path, key)
	return e.ObjectEncoder.AddObject(key, redactingObjectMarshaler{
		redactor: e.redactor,
		object:   object,
		path:     path,
	})
}

func (e redactingObjectEncoder) AddArray(key string, array zapcore.ArrayMarshaler) error {
	path := joinPath(e.path, key)
	return e.ObjectEncoder.AddArray(key, redactingArrayMarshaler{
		redactor: e.redactor,
		array:    array,
		path:     path,
	})
}

func (e redactingObjectEncoder) AddReflected(key string, value any) error {
	path := joinPath(e.path, key)
	return e.ObjectEncoder.AddReflected(key, e.redactor.redactReflected(path, value))
}

type redactingArrayMarshaler struct {
	redactor *redactor
	array    zapcore.ArrayMarshaler
	path     string
}

func (m redactingArrayMarshaler) MarshalLogArray(encoder zapcore.ArrayEncoder) error {
	return m.array.MarshalLogArray(redactingArrayEncoder{
		ArrayEncoder: encoder,
		redactor:     m.redactor,
		path:         m.path,
	})
}

type redactingArrayEncoder struct {
	zapcore.ArrayEncoder
	redactor *redactor
	path     string
}

func (e redactingArrayEncoder) AppendString(value string) {
	e.ArrayEncoder.AppendString(e.redactor.redactString(e.path, "", value))
}

func (e redactingArrayEncoder) AppendByteString(value []byte) {
	e.ArrayEncoder.AppendByteString([]byte(e.redactor.redactString(e.path, "", string(value))))
}

func (e redactingArrayEncoder) AppendObject(object zapcore.ObjectMarshaler) error {
	return e.ArrayEncoder.AppendObject(redactingObjectMarshaler{
		redactor: e.redactor,
		object:   object,
		path:     e.path + "[]",
	})
}

func (e redactingArrayEncoder) AppendArray(array zapcore.ArrayMarshaler) error {
	return e.ArrayEncoder.AppendArray(redactingArrayMarshaler{
		redactor: e.redactor,
		array:    array,
		path:     e.path + "[]",
	})
}

func (e redactingArrayEncoder) AppendReflected(value any) error {
	return e.ArrayEncoder.AppendReflected(e.redactor.redactReflected(e.path, value))
}

var (
	_ caddy.Module          = (*RedactionCore)(nil)
	_ caddy.Provisioner     = (*RedactionCore)(nil)
	_ caddyfile.Unmarshaler = (*RedactionCore)(nil)
	_ zapcore.Core          = (*RedactionCore)(nil)
)
