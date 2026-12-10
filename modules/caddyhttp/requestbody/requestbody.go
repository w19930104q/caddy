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
	"bufio"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/andybalholm/brotli"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	caddy.RegisterModule(RequestBody{})
}

// RequestBody is a middleware for manipulating the request body.
type RequestBody struct {
	// Decompress decompresses supported Content-Encoding values before the
	// body reaches later handlers. Unsupported encodings are forwarded unchanged.
	Decompress bool `json:"decompress,omitempty"`

	// MaxSize is the maximum number of bytes a later handler may read from the body.
	// When decompression is enabled, this is the number of decompressed bytes.
	// If more bytes are read, an error with HTTP status 413 is returned.
	// Requests declaring a larger Content-Length get the same error
	// before any later handler runs.
	MaxSize int64 `json:"max_size,omitempty"`

	// This field permit to replace body on the fly
	// EXPERIMENTAL. Subject to change/removal.
	Set string `json:"set,omitempty"`
}

// CaddyModule returns the Caddy module information.
func (RequestBody) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.request_body",
		New: func() caddy.Module { return new(RequestBody) },
	}
}

func (rb RequestBody) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	replacedBody := false
	if rb.Set != "" {
		if r.Body != nil {
			err := r.Body.Close()
			if err != nil {
				return err
			}
		}
		repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
		// Only known placeholders are replaced: the body is user-supplied and
		// often JSON, whose braces would otherwise be read as placeholders and
		// blanked, sending an empty body instead. This matches the respond body.
		newBody := repl.ReplaceKnown(rb.Set, "")
		r.Body = io.NopCloser(strings.NewReader(newBody))
		r.ContentLength = int64(len(newBody))
		replacedBody = true
	}
	if r.Body == nil {
		return next.ServeHTTP(w, r)
	}
	decompressed := false
	if rb.Decompress && !replacedBody {
		body, encodings, didDecompress, err := decompressRequestBody(r.Body, r.Header.Values("Content-Encoding"))
		if err != nil {
			return caddyhttp.Error(http.StatusBadRequest, err)
		}
		if didDecompress {
			r.Body = body
			r.ContentLength = -1
			r.Header.Del("Content-Length")
			if len(encodings) == 0 {
				r.Header.Del("Content-Encoding")
			} else {
				r.Header.Set("Content-Encoding", strings.Join(encodings, ", "))
			}
			decompressed = true
		}
	}
	if rb.MaxSize > 0 {
		// Wrap before rejecting: error routes get this request and may read the body.
		// The limit counts decoded bytes because the decompressing reader stays streamed.
		if decompressed {
			r.Body = decompressErrorWrapper{errorWrapper{http.MaxBytesReader(w, r.Body, rb.MaxSize)}}
		} else {
			r.Body = errorWrapper{http.MaxBytesReader(w, r.Body, rb.MaxSize)}
		}
		if r.ContentLength > rb.MaxSize {
			return caddyhttp.Error(http.StatusRequestEntityTooLarge, &http.MaxBytesError{Limit: rb.MaxSize})
		}
	} else if decompressed {
		r.Body = decompressErrorWrapper{r.Body}
	}
	return next.ServeHTTP(w, r)
}

func decompressRequestBody(body io.ReadCloser, encodingHeaders []string) (io.ReadCloser, []string, bool, error) {
	encodings, supported := parseContentEncodings(encodingHeaders)
	if !supported || len(encodings) == 0 {
		return body, encodings, false, nil
	}

	currentBody := body
	decompressedAny := false
	remainingEncodings := encodings

	for _, encoding := range slices.Backward(encodings) {
		decoder, err := newDecompressionReader(encoding, currentBody)
		if err != nil {
			_ = currentBody.Close()
			return nil, nil, false, err
		}
		currentBody = decompressingReadCloser{decoder: decoder, underlying: currentBody}
		remainingEncodings = remainingEncodings[:len(remainingEncodings)-1]
		decompressedAny = true
	}

	return currentBody, remainingEncodings, decompressedAny, nil
}

func parseContentEncodings(headers []string) ([]string, bool) {
	var encodings []string
	for _, header := range headers {
		for encoding := range strings.SplitSeq(header, ",") {
			encoding = strings.ToLower(strings.TrimSpace(encoding))
			if encoding == "" || encoding == "identity" {
				continue
			}
			encodings = append(encodings, encoding)
		}
	}

	for _, encoding := range encodings {
		if !isSupportedContentEncoding(encoding) {
			return encodings, false
		}
	}
	return encodings, true
}

func isSupportedContentEncoding(encoding string) bool {
	switch encoding {
	case "gzip", "deflate", "br":
		return true
	default:
		return false
	}
}

func newDecompressionReader(encoding string, body io.Reader) (io.Reader, error) {
	switch encoding {
	case "gzip":
		return gzip.NewReader(body)
	case "deflate":
		return newDeflateReader(body)
	case "br":
		return brotli.NewReader(body), nil
	default:
		return nil, errors.New("unsupported content encoding")
	}
}

func newDeflateReader(body io.Reader) (io.Reader, error) {
	bufferedBody := bufio.NewReader(body)
	header, err := bufferedBody.Peek(2)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(header) >= 2 && header[0]&0x0f == 0x08 && (int(header[0])<<8+int(header[1]))%31 == 0 {
		return zlib.NewReader(bufferedBody)
	}
	return flate.NewReader(bufferedBody), nil
}

type decompressingReadCloser struct {
	decoder    io.Reader
	underlying io.Closer
}

func (d decompressingReadCloser) Read(p []byte) (int, error) {
	return d.decoder.Read(p)
}

func (d decompressingReadCloser) Close() error {
	if closer, ok := d.decoder.(io.Closer); ok {
		return errors.Join(closer.Close(), d.underlying.Close())
	}
	return d.underlying.Close()
}

type decompressErrorWrapper struct {
	io.ReadCloser
}

func (d decompressErrorWrapper) Read(p []byte) (int, error) {
	n, err := d.ReadCloser.Read(p)
	var maxBytesError *http.MaxBytesError
	var handlerError caddyhttp.HandlerError
	if err != nil && !errors.Is(err, io.EOF) && !errors.As(err, &maxBytesError) && !errors.As(err, &handlerError) {
		err = caddyhttp.Error(http.StatusBadRequest, err)
	}
	return n, err
}

// errorWrapper wraps errors that are returned from Read()
// so that they can be associated with a proper status code.
type errorWrapper struct {
	io.ReadCloser
}

func (ew errorWrapper) Read(p []byte) (n int, err error) {
	n, err = ew.ReadCloser.Read(p)
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		err = caddyhttp.Error(http.StatusRequestEntityTooLarge, err)
	}
	return n, err
}

// Interface guard
var _ caddyhttp.MiddlewareHandler = (*RequestBody)(nil)
