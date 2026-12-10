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

package requestbody

import (
	"bytes"
	"compress/flate"
	stdgzip "compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func newRequestBodySetRequest(t *testing.T) (*http.Request, *caddy.Replacer) {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "https://example.com/upload", nil)
	repl := caddy.NewReplacer()
	ctx := context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl)

	return req.WithContext(ctx), repl
}

// TestRequestBodySetKeepsUnknownPlaceholders is a regression test for the JSON
// case: a set body is user-supplied and commonly JSON, so braces the replacer
// does not recognize must survive the expansion instead of being blanked, the
// same known-placeholder policy the respond body already follows.
func TestRequestBodySetKeepsUnknownPlaceholders(t *testing.T) {
	const jsonBody = `{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}`

	rb := RequestBody{Set: jsonBody}

	req, _ := newRequestBodySetRequest(t)

	var gotBody string
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return err
		}
		gotBody = string(body)
		return nil
	})

	err := rb.ServeHTTP(httptest.NewRecorder(), req, next)
	if err != nil {
		t.Fatalf("did not expect an error, but got: %v", err)
	}

	if gotBody != jsonBody {
		t.Errorf("set body was mangled by placeholder expansion: got %q, want %q", gotBody, jsonBody)
	}
}

// TestRequestBodySetStillReplacesKnownPlaceholders guards the other direction:
// keeping unknown braces intact must not stop real placeholders from being
// replaced.
func TestRequestBodySetStillReplacesKnownPlaceholders(t *testing.T) {
	rb := RequestBody{Set: `{"token":"{caddy_request_body_test_token}"}`}
	want := `{"token":"s3cret"}`

	req, repl := newRequestBodySetRequest(t)
	repl.Set("caddy_request_body_test_token", "s3cret")

	var gotBody string
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return err
		}
		gotBody = string(body)
		return nil
	})

	err := rb.ServeHTTP(httptest.NewRecorder(), req, next)
	if err != nil {
		t.Fatalf("did not expect an error, but got: %v", err)
	}

	if gotBody != want {
		t.Errorf("known placeholder not expanded: got %q, want %q", gotBody, want)
	}
}

func TestRequestBodyDecompressSkipsReplacedBody(t *testing.T) {
	const replacedBody = `{"replaced":true}`
	rb := RequestBody{Decompress: true, Set: replacedBody}
	req, _ := newRequestBodySetRequest(t)
	req.Body = io.NopCloser(strings.NewReader("plain replacement"))
	req.Header.Set("Content-Encoding", "gzip")

	var gotBody string
	next := caddyhttp.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return err
		}
		gotBody = string(body)
		return nil
	})

	if err := rb.ServeHTTP(httptest.NewRecorder(), req, next); err != nil {
		t.Fatalf("did not expect an error, but got: %v", err)
	}
	if gotBody != replacedBody {
		t.Errorf("body = %q, want %q", gotBody, replacedBody)
	}
}

// TestRequestBodySetHeaderPlaceholders verifies that HTTP request header placeholders
// resolve to an empty string when absent under ReplaceKnown, and expand to the header
// value when present, so the backend never receives literal placeholder braces.
func TestRequestBodySetHeaderPlaceholders(t *testing.T) {
	for _, tc := range []struct {
		name     string
		setBody  string
		setupReq func(req *http.Request)
		wantBody string
	}{
		{
			name:     "absent header resolves to empty string",
			setBody:  `{"api_key":"{http.request.header.X-Api-Key}"}`,
			wantBody: `{"api_key":""}`,
		},
		{
			name:    "present header resolves to value",
			setBody: `{"api_key":"{http.request.header.X-Api-Key}"}`,
			setupReq: func(req *http.Request) {
				req.Header.Set("X-Api-Key", "secret-token")
			},
			wantBody: `{"api_key":"secret-token"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rb := RequestBody{Set: tc.setBody}

			req := httptest.NewRequest(http.MethodPost, "https://example.com/upload", nil)
			if tc.setupReq != nil {
				tc.setupReq(req)
			}
			_ = caddyhttp.NewTestReplacer(req)

			var gotBody string
			next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					return err
				}
				gotBody = string(body)
				return nil
			})

			err := rb.ServeHTTP(httptest.NewRecorder(), req, next)
			if err != nil {
				t.Fatalf("did not expect an error, but got: %v", err)
			}

			if gotBody != tc.wantBody {
				t.Errorf("got %q, want %q", gotBody, tc.wantBody)
			}
		})
	}
}

// TestRequestBodyMaxSize verifies that a declared Content-Length over the limit
// is rejected before the next handler runs, while bodies of unknown length still
// fail on read, both with the same 413 error.
func TestRequestBodyMaxSize(t *testing.T) {
	const maxSize = 8

	for _, tc := range []struct {
		name          string
		body          string
		contentLength int64
		wantNext      bool
		wantErr       bool
	}{
		{
			name:          "declared length over the limit",
			body:          "0123456789",
			contentLength: 10,
			wantErr:       true,
		},
		{
			name:          "declared length within the limit",
			body:          "01234567",
			contentLength: 8,
			wantNext:      true,
		},
		{
			name:          "unknown length over the limit",
			body:          "0123456789",
			contentLength: -1,
			wantNext:      true,
			wantErr:       true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rb := RequestBody{MaxSize: maxSize}

			req := httptest.NewRequest(http.MethodPost, "https://example.com/upload", strings.NewReader(tc.body))
			req.ContentLength = tc.contentLength
			if tc.contentLength < 0 {
				req.TransferEncoding = []string{"chunked"}
			}

			var nextCalled bool
			next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				nextCalled = true
				_, err := io.ReadAll(r.Body)
				return err
			})

			err := rb.ServeHTTP(httptest.NewRecorder(), req, next)

			if nextCalled != tc.wantNext {
				t.Errorf("next handler called = %t, want %t", nextCalled, tc.wantNext)
			}

			if !tc.wantErr {
				if err != nil {
					t.Fatalf("did not expect an error, but got: %v", err)
				}
				return
			}

			he, ok := errors.AsType[caddyhttp.HandlerError](err)
			if !ok || he.StatusCode != http.StatusRequestEntityTooLarge {
				t.Fatalf("want a %d handler error, got: %v", http.StatusRequestEntityTooLarge, err)
			}
			if mbe, ok := errors.AsType[*http.MaxBytesError](err); !ok || mbe.Limit != maxSize {
				t.Errorf("want a *http.MaxBytesError with limit %d, got: %v", maxSize, err)
			}
		})
	}
}

func TestRequestBodyDecompress(t *testing.T) {
	const plainBody = "the quick brown fox jumps over the lazy dog"

	for _, tc := range []struct {
		name             string
		encoding         string
		compress         func(*testing.T, []byte) []byte
		wantErr          bool
		wantEncoding     string
		hasContentLength bool
	}{
		{
			name:     "gzip",
			encoding: "gzip",
			compress: compressGzip,
		},
		{
			name:     "zlib deflate",
			encoding: "deflate",
			compress: compressZlib,
		},
		{
			name:     "raw deflate",
			encoding: "deflate",
			compress: compressRawDeflate,
		},
		{
			name:     "brotli",
			encoding: "br",
			compress: compressBrotli,
		},
		{
			name:     "case-insensitive encoding",
			encoding: "GZIP",
			compress: compressGzip,
		},
		{
			name:             "identity encoding passes through",
			encoding:         "identity",
			compress:         func(_ *testing.T, body []byte) []byte { return body },
			wantEncoding:     "identity",
			hasContentLength: true,
		},
		{
			name:             "unsupported encoding passes through",
			encoding:         "zstd",
			compress:         func(_ *testing.T, body []byte) []byte { return body },
			wantEncoding:     "zstd",
			hasContentLength: true,
		},
		{
			name:     "invalid compressed data",
			encoding: "gzip",
			compress: func(_ *testing.T, _ []byte) []byte {
				return []byte("not gzip data")
			},
			wantErr: true,
		},
		{
			name:     "invalid brotli data",
			encoding: "br",
			compress: func(_ *testing.T, _ []byte) []byte {
				return []byte("not brotli data")
			},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rb := RequestBody{Decompress: true}
			compressedBody := tc.compress(t, []byte(plainBody))
			req := httptest.NewRequest(http.MethodPost, "https://example.com/upload", bytes.NewReader(compressedBody))
			req.Header.Set("Content-Encoding", tc.encoding)

			var gotBody []byte
			var gotEncoding string
			var gotContentLength int64
			next := caddyhttp.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
				gotEncoding = r.Header.Get("Content-Encoding")
				gotContentLength = r.ContentLength
				var err error
				gotBody, err = io.ReadAll(r.Body)
				return err
			})

			err := rb.ServeHTTP(httptest.NewRecorder(), req, next)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error, but got none")
				}
				he, ok := errors.AsType[caddyhttp.HandlerError](err)
				if !ok || he.StatusCode != http.StatusBadRequest {
					t.Fatalf("want a %d handler error, got: %v", http.StatusBadRequest, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("did not expect an error, but got: %v", err)
			}

			if string(gotBody) != plainBody {
				t.Errorf("body = %q, want %q", gotBody, plainBody)
			}
			if gotEncoding != tc.wantEncoding {
				t.Errorf("Content-Encoding = %q, want %q", gotEncoding, tc.wantEncoding)
			}
			if tc.hasContentLength {
				if gotContentLength != int64(len(compressedBody)) {
					t.Fatalf("Content-Length = %d, want %d", gotContentLength, len(compressedBody))
				}
				return
			}
			if gotContentLength != -1 {
				t.Errorf("Content-Length = %d, want unknown length", gotContentLength)
			}
		})
	}
}

func TestRequestBodyDecompressDisabledByDefault(t *testing.T) {
	plainBody := []byte("compressed request body")
	compressedBody := compressGzip(t, plainBody)
	rb := RequestBody{}
	req := httptest.NewRequest(http.MethodPost, "https://example.com/upload", bytes.NewReader(compressedBody))
	req.Header.Set("Content-Encoding", "gzip")

	var gotBody []byte
	var gotEncoding string
	next := caddyhttp.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
		gotEncoding = r.Header.Get("Content-Encoding")
		var err error
		gotBody, err = io.ReadAll(r.Body)
		return err
	})

	if err := rb.ServeHTTP(httptest.NewRecorder(), req, next); err != nil {
		t.Fatalf("did not expect an error, but got: %v", err)
	}
	if !bytes.Equal(gotBody, compressedBody) {
		t.Errorf("body was changed when decompression was disabled")
	}
	if gotEncoding != "gzip" {
		t.Errorf("Content-Encoding = %q, want gzip", gotEncoding)
	}
}

func TestRequestBodyDecompressMaxSize(t *testing.T) {
	const maxSize = 8
	plainBody := bytes.Repeat([]byte("a"), maxSize+1)

	for _, tc := range []struct {
		name     string
		encoding string
		compress func(*testing.T, []byte) []byte
	}{
		{name: "gzip", encoding: "gzip", compress: compressGzip},
		{name: "deflate", encoding: "deflate", compress: compressZlib},
		{name: "brotli", encoding: "br", compress: compressBrotli},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rb := RequestBody{Decompress: true, MaxSize: maxSize}
			req := httptest.NewRequest(http.MethodPost, "https://example.com/upload", bytes.NewReader(tc.compress(t, plainBody)))
			req.Header.Set("Content-Encoding", tc.encoding)

			next := caddyhttp.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
				_, err := io.ReadAll(r.Body)
				return err
			})

			err := rb.ServeHTTP(httptest.NewRecorder(), req, next)
			he, ok := errors.AsType[caddyhttp.HandlerError](err)
			if !ok || he.StatusCode != http.StatusRequestEntityTooLarge {
				t.Fatalf("want a %d handler error, got: %v", http.StatusRequestEntityTooLarge, err)
			}
			if mbe, ok := errors.AsType[*http.MaxBytesError](err); !ok || mbe.Limit != maxSize {
				t.Errorf("want a *http.MaxBytesError with limit %d, got: %v", maxSize, err)
			}
		})
	}
}

func TestRequestBodyDecompressAllowsExactMaxSize(t *testing.T) {
	const maxSize = 8
	plainBody := []byte("12345678")
	rb := RequestBody{Decompress: true, MaxSize: maxSize}
	req := httptest.NewRequest(http.MethodPost, "https://example.com/upload", bytes.NewReader(compressGzip(t, plainBody)))
	req.Header.Set("Content-Encoding", "gzip")

	next := caddyhttp.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return err
		}
		if !bytes.Equal(body, plainBody) {
			t.Errorf("body = %q, want %q", body, plainBody)
		}
		return nil
	})

	if err := rb.ServeHTTP(httptest.NewRecorder(), req, next); err != nil {
		t.Fatalf("a body exactly at the limit should be accepted, got: %v", err)
	}
}

func TestRequestBodyDecompressMultipleEncodings(t *testing.T) {
	plainBody := []byte("layered content encoding")
	body := compressBrotli(t, compressGzip(t, plainBody))

	rb := RequestBody{Decompress: true}
	req := httptest.NewRequest(http.MethodPost, "https://example.com/upload", bytes.NewReader(body))
	req.Header.Set("Content-Encoding", "gzip, br")

	var gotBody []byte
	var gotEncoding string
	next := caddyhttp.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
		gotEncoding = r.Header.Get("Content-Encoding")
		var err error
		gotBody, err = io.ReadAll(r.Body)
		return err
	})

	if err := rb.ServeHTTP(httptest.NewRecorder(), req, next); err != nil {
		t.Fatalf("did not expect an error, but got: %v", err)
	}
	if string(gotBody) != string(plainBody) {
		t.Errorf("body = %q, want %q", gotBody, plainBody)
	}
	if gotEncoding != "" {
		t.Errorf("Content-Encoding = %q, want empty", gotEncoding)
	}
}

func TestRequestBodyDecompressUnsupportedMixedEncodingPassesThrough(t *testing.T) {
	body := []byte("compressed and opaque")
	rb := RequestBody{Decompress: true}
	req := httptest.NewRequest(http.MethodPost, "https://example.com/upload", bytes.NewReader(body))
	req.Header.Set("Content-Encoding", "gzip, zstd")

	var gotBody []byte
	var gotEncoding string
	next := caddyhttp.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
		gotEncoding = r.Header.Get("Content-Encoding")
		var err error
		gotBody, err = io.ReadAll(r.Body)
		return err
	})

	if err := rb.ServeHTTP(httptest.NewRecorder(), req, next); err != nil {
		t.Fatalf("did not expect an error, but got: %v", err)
	}
	if !bytes.Equal(gotBody, body) {
		t.Errorf("body = %q, want unchanged %q", gotBody, body)
	}
	if gotEncoding != "gzip, zstd" {
		t.Errorf("Content-Encoding = %q, want unchanged", gotEncoding)
	}
}

func compressGzip(t *testing.T, body []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := stdgzip.NewWriter(&compressed)
	if _, err := writer.Write(body); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return compressed.Bytes()
}

func compressZlib(t *testing.T, body []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := zlib.NewWriter(&compressed)
	if _, err := writer.Write(body); err != nil {
		t.Fatalf("zlib write: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("zlib close: %v", err)
	}
	return compressed.Bytes()
}

func compressRawDeflate(t *testing.T, body []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		t.Fatalf("deflate writer: %v", err)
	}
	if _, err := writer.Write(body); err != nil {
		t.Fatalf("deflate write: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("deflate close: %v", err)
	}
	return compressed.Bytes()
}

func compressBrotli(t *testing.T, body []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := brotli.NewWriter(&compressed)
	if _, err := writer.Write(body); err != nil {
		t.Fatalf("brotli write: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("brotli close: %v", err)
	}
	return compressed.Bytes()
}
