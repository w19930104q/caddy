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
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/internal"
)

func TestRedactorQueryAndFieldMasking(t *testing.T) {
	r, err := (&RedactionConfig{
		Mask:            "***",
		Fields:          []string{"request>secret"},
		Keys:            []string{"token"},
		QueryParameters: []string{"password", "passwd"},
		Headers:         []string{"Authorization"},
		Patterns: []RedactionPattern{
			{Pattern: `secret-[a-z0-9]+`, Replacement: "secret-***"},
		},
	}).compile()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		path string
		in   string
		want string
	}{
		{
			name: "query password preserves order and other parameters",
			path: "request>uri",
			in:   "/login?user=alice&password=hunter2&remember=true",
			want: "/login?user=alice&password=***&remember=true",
		},
		{
			name: "case-insensitive query name and escaped value",
			path: "request>uri",
			in:   "/auth?Password=p%40ss&next=%2F",
			want: "/auth?Password=***&next=%2F",
		},
		{
			name: "key rule applies to query parameters",
			path: "request>uri",
			in:   "/callback?token=abc123&code=ok",
			want: "/callback?token=***&code=ok",
		},
		{
			name: "dotted field path replaces whole value",
			path: "request>secret",
			in:   "do-not-log",
			want: "***",
		},
		{
			name: "authorization header value",
			path: "request>headers>Authorization",
			in:   "Basic dXNlcjpwYXNz",
			want: "***",
		},
		{
			name: "regex pattern masks value substring",
			path: "request>message",
			in:   "token secret-abcd1234 expired",
			want: "token secret-*** expired",
		},
		{
			name: "unrelated query value unchanged",
			path: "request>uri",
			in:   "/items?page=2&sort=name",
			want: "/items?page=2&sort=name",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := r.redactString(tc.path, pathLeaf(tc.path), tc.in)
			if got != tc.want {
				t.Fatalf("redactString() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRedactorWildcardQueryParameters(t *testing.T) {
	r, err := (&RedactionConfig{Mask: "REDACTED", QueryParameters: []string{"*"}}).compile()
	if err != nil {
		t.Fatal(err)
	}
	got := r.redactString("request>uri", "uri", "/search?q=go&lang=en")
	want := "/search?q=REDACTED&lang=REDACTED"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

type redactionTestRequest struct {
	URI     string
	Headers http.Header
}

func (r redactionTestRequest) MarshalLogObject(enc zapcore.ObjectEncoder) error {
	enc.AddString("uri", r.URI)
	return enc.AddObject("headers", internal.LoggableHTTPHeader{
		Header:               r.Headers,
		ShouldLogCredentials: true,
	})
}

func TestRedactionCoreMasksContextObjectAndEncodedOutput(t *testing.T) {
	var output bytes.Buffer
	encoder := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	inner := zapcore.NewCore(encoder, zapcore.AddSync(&output), zapcore.InfoLevel)
	core, err := NewRedactionCore(&RedactionConfig{
		Mask:            "***",
		QueryParameters: []string{"password", "token"},
		Headers:         []string{"Authorization"},
	}, inner)
	if err != nil {
		t.Fatal(err)
	}

	logger := zap.New(core).With(zap.Object("request", redactionTestRequest{
		URI: "/login?username=alice&password=hunter2&token=secret-token&ok=1",
		Headers: http.Header{
			"Authorization": []string{"Basic YWxpY2U6aHVudGVyMg=="},
			"User-Agent":    []string{"redaction-test"},
		},
	}))
	logger.Info("handled request", zap.Int("status", http.StatusOK))

	logLine := output.String()
	for _, secret := range []string{"hunter2", "secret-token", "YWxpY2U6aHVudGVyMg=="} {
		if strings.Contains(logLine, secret) {
			t.Fatalf("encoded log contains plaintext %q: %s", secret, logLine)
		}
	}
	for _, want := range []string{
		`"uri":"/login?username=alice&password=***&token=***&ok=1"`,
		`"Authorization":["***"]`,
		`"User-Agent":["redaction-test"]`,
		`"status":200`,
	} {
		if !strings.Contains(logLine, want) {
			t.Fatalf("log output does not contain %s:\n%s", want, logLine)
		}
	}
}

type recordingCore struct {
	fields [][]zapcore.Field
}

func (c *recordingCore) Enabled(zapcore.Level) bool { return true }
func (c *recordingCore) With(fields []zapcore.Field) zapcore.Core {
	return &recordingCore{fields: append(c.fields, fields)}
}
func (c *recordingCore) Check(entry zapcore.Entry, checked *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	return checked.AddCore(entry, c)
}
func (c *recordingCore) Write(_ zapcore.Entry, fields []zapcore.Field) error {
	c.fields = append(c.fields, slicesCloneFields(fields))
	return nil
}
func (c *recordingCore) Sync() error { return nil }

func slicesCloneFields(fields []zapcore.Field) []zapcore.Field {
	return append([]zapcore.Field(nil), fields...)
}

func TestRedactionCoreRemainsMaskedThroughSamplingAndExport(t *testing.T) {
	var output bytes.Buffer
	mainEncoder := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	mainCore := zapcore.NewCore(mainEncoder, zapcore.AddSync(&output), zapcore.InfoLevel)
	sampledMain := zapcore.NewSamplerWithOptions(mainCore, time.Hour, 1, 0)
	exporter := &recordingCore{}
	pipeline := zapcore.NewTee(sampledMain, exporter)
	core, err := NewRedactionCore(&RedactionConfig{
		Mask:            "REDACTED",
		QueryParameters: []string{"password"},
	}, pipeline)
	if err != nil {
		t.Fatal(err)
	}

	logger := zap.New(core)
	for i := 0; i < 5; i++ {
		logger.Info("handled request", zap.String("uri", "/login?password=plain-secret&page=1"))
	}

	logOutput := output.String()
	if strings.Contains(logOutput, "plain-secret") {
		t.Fatalf("sampled file/encoder output leaked secret:\n%s", logOutput)
	}
	if count := strings.Count(logOutput, "password=REDACTED"); count != 1 {
		t.Fatalf("sampled output should contain one masked URI, got %d:\n%s", count, logOutput)
	}

	if len(exporter.fields) == 0 {
		t.Fatal("export core received no entries")
	}
	for _, fields := range exporter.fields {
		for _, field := range fields {
			if field.Key == "uri" && strings.Contains(field.String, "plain-secret") {
				t.Fatalf("export core received plaintext field: %#v", field)
			}
			if field.Key == "uri" && !strings.Contains(field.String, "password=REDACTED") {
				t.Fatalf("export core received unmasked URI: %q", field.String)
			}
		}
	}
}

func TestParseRedactionCaddyfile(t *testing.T) {
	d := caddyfile.NewTestDispenser(`redact {
		mask "****"
		field request>uri request>headers>Authorization
		key token session
		query password passwd
		header Authorization X-API-Key
		pattern ` + "`secret-[a-z]+`" + ` REDACTED
	}`)
	cfg, err := ParseRedactionCaddyfile(d)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mask != "****" {
		t.Fatalf("mask = %q", cfg.Mask)
	}
	if len(cfg.Fields) != 2 || cfg.Fields[0] != "request>uri" || cfg.Fields[1] != "request>headers>Authorization" {
		t.Fatalf("unexpected fields: %#v", cfg.Fields)
	}
	if len(cfg.Keys) != 2 || cfg.Keys[0] != "token" || cfg.Keys[1] != "session" {
		t.Fatalf("unexpected keys: %#v", cfg.Keys)
	}
	if len(cfg.QueryParameters) != 2 || cfg.QueryParameters[0] != "password" || cfg.QueryParameters[1] != "passwd" {
		t.Fatalf("unexpected query parameters: %#v", cfg.QueryParameters)
	}
	if len(cfg.Headers) != 2 || cfg.Headers[0] != "Authorization" || cfg.Headers[1] != "X-API-Key" {
		t.Fatalf("unexpected headers: %#v", cfg.Headers)
	}
	if len(cfg.Patterns) != 1 || cfg.Patterns[0].Pattern != "secret-[a-z]+" || cfg.Patterns[0].Replacement != "REDACTED" {
		t.Fatalf("unexpected patterns: %#v", cfg.Patterns)
	}
}
