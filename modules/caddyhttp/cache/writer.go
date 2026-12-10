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
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
)

var responseBufferPool = sync.Pool{
	New: func() any {
		return new(bytes.Buffer)
	},
}

// responseCapture streams a miss response to the client while retaining a
// bounded copy for the cache. It never buffers the complete response before
// forwarding it, so a cache miss adds only a small per-write copy cost.
type responseCapture struct {
	http.ResponseWriter

	maxBody int64
	status  int
	header  http.Header
	buf     *bytes.Buffer

	capturing bool
	overflow  bool
}

func newResponseCapture(w http.ResponseWriter, maxBody int64) *responseCapture {
	return &responseCapture{
		ResponseWriter: w,
		maxBody:        maxBody,
	}
}

func (c *responseCapture) WriteHeader(status int) {
	if c.status != 0 {
		return
	}
	c.status = status

	header := c.Header()
	if responseCacheable(status, header) {
		c.capturing = true
		c.header = header.Clone()
		if declaredLength, err := strconv.ParseInt(header.Get("Content-Length"), 10, 64); err == nil && declaredLength > c.maxBody {
			c.discardBuffer()
			c.capturing = false
		} else {
			c.buf = responseBufferPool.Get().(*bytes.Buffer)
			c.buf.Reset()
		}
		header.Set("X-Cache", "MISS")
	} else {
		header.Set("X-Cache", "BYPASS")
	}

	c.ResponseWriter.WriteHeader(status)
}

func (c *responseCapture) Write(p []byte) (int, error) {
	c.WriteHeader(http.StatusOK)
	n, err := c.ResponseWriter.Write(p)
	if c.capturing && err == nil {
		if int64(c.buf.Len()+len(p)) <= c.maxBody {
			_, _ = c.buf.Write(p)
		} else {
			c.overflow = true
			c.discardBuffer()
			c.capturing = false
		}
	}
	return n, err
}

func (c *responseCapture) Flush() {
	if flusher, ok := c.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (c *responseCapture) Push(target string, opts *http.PushOptions) error {
	if pusher, ok := c.ResponseWriter.(http.Pusher); ok {
		return pusher.Push(target, opts)
	}
	return http.ErrNotSupported
}

func (c *responseCapture) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hijacker, ok := c.ResponseWriter.(http.Hijacker); ok {
		c.capturing = false
		c.overflow = true
		c.discardBuffer()
		return hijacker.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (c *responseCapture) Unwrap() http.ResponseWriter {
	return c.ResponseWriter
}

func (c *responseCapture) discardBuffer() {
	if c.buf != nil {
		c.buf.Reset()
		responseBufferPool.Put(c.buf)
		c.buf = nil
	}
}

func (c *responseCapture) bufferedBody() []byte {
	if c.buf == nil || c.overflow || !c.capturing {
		return nil
	}
	return c.buf.Bytes()
}

var (
	_ http.ResponseWriter = (*responseCapture)(nil)
	_ http.Flusher        = (*responseCapture)(nil)
	_ http.Pusher         = (*responseCapture)(nil)
	_ io.Writer           = (*responseCapture)(nil)
)
