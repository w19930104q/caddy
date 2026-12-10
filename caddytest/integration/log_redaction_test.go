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

package integration

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddytest"
)

func TestAccessLogRedactionAcrossFileAndForwarder(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test requires running Caddy")
	}

	secretPassword := "hunter2-secret"
	secretToken := "token-secret-value"
	secretAuth := "Basic YWxpY2U6aHVudGVyMi1zZWNyZXQ="

	forwarder, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer forwarder.Close()
	forwarderPort := forwarder.Addr().(*net.TCPAddr).Port

	forwardedLogs := make(chan string, 8)
	go func() {
		for {
			conn, err := forwarder.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				scanner := bufio.NewScanner(conn)
				scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
				for scanner.Scan() {
					forwardedLogs <- scanner.Text()
				}
			}(conn)
		}
	}()

	logFile := filepath.Join(t.TempDir(), "access.log")
	logFileJSON, err := json.Marshal(logFile)
	if err != nil {
		t.Fatal(err)
	}

	redactionConfig := `{
		"module": "redaction",
		"mask": "***",
		"query_parameters": ["password", "token"],
		"headers": ["Authorization"]
	}`
	config := fmt.Sprintf(`{
		"admin": {"listen": "127.0.0.1:2999"},
		"logging": {
			"logs": {
				"default": {
					"exclude": ["http.log.access.redact-file", "http.log.access.redact-net"]
				},
				"redact-file": {
					"writer": {"output": "file", "filename": %s},
					"encoder": {"format": "json"},
					"sampling": {"interval": 1000000000, "first": 1, "thereafter": 0},
					"redaction": %s,
					"include": ["http.log.access.redact-file"]
				},
				"redact-net": {
					"writer": {"output": "net", "address": "127.0.0.1:%d", "soft_start": true},
					"encoder": {"format": "json"},
					"redaction": %s,
					"include": ["http.log.access.redact-net"]
				}
			}
		},
		"apps": {
			"http": {
				"servers": {
					"srv0": {
						"listen": [":9081"],
						"routes": [
							{"handle": [{"handler": "static_response", "body": "ok", "status_code": 200}]}
						],
						"logs": {
							"logger_names": {"127.0.0.1": ["redact-file", "redact-net"]},
							"should_log_credentials": true
						}
					}
				}
			}
		}
	}`, string(logFileJSON), redactionConfig, forwarderPort, redactionConfig)

	tester := caddytest.NewTester(t)
	t.Cleanup(func() {
		tester.InitServer(`{"admin": {"listen": "127.0.0.1:2999"}}`, "json")
	})
	tester.InitServer(config, "json")

	req, err := http.NewRequest(http.MethodGet,
		"http://127.0.0.1:9081/login?username=alice&password="+secretPassword+"&token="+secretToken+"&page=1",
		nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", secretAuth)
	resp, err := tester.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	fileLine := waitForLogLine(t, logFile, 5*time.Second)
	netLine := waitForForwardedLog(t, forwardedLogs, 5*time.Second)

	for name, line := range map[string]string{"file": fileLine, "forwarder": netLine} {
		for _, secret := range []string{secretPassword, secretToken, secretAuth} {
			if strings.Contains(line, secret) {
				t.Fatalf("%s log outlet contains plaintext %q: %s", name, secret, line)
			}
		}
		var entry struct {
			Msg     string `json:"msg"`
			Status  int    `json:"status"`
			Request struct {
				Method  string `json:"method"`
				Host    string `json:"host"`
				URI     string `json:"uri"`
				Headers struct {
					Authorization []string `json:"Authorization"`
				} `json:"headers"`
			} `json:"request"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("%s log is not valid JSON: %v\nline: %s", name, err, line)
		}
		if entry.Msg != "handled request" || entry.Status != http.StatusOK {
			t.Fatalf("%s log has unexpected envelope: %#v", name, entry)
		}
		if entry.Request.Method != http.MethodGet || entry.Request.Host != "127.0.0.1:9081" {
			t.Fatalf("%s log has unexpected request metadata: %#v", name, entry.Request)
		}
		wantURI := "/login?username=alice&password=***&token=***&page=1"
		if entry.Request.URI != wantURI {
			t.Fatalf("%s URI = %q, want %q", name, entry.Request.URI, wantURI)
		}
		if len(entry.Request.Headers.Authorization) != 1 || entry.Request.Headers.Authorization[0] != "***" {
			t.Fatalf("%s Authorization = %#v, want [***]", name, entry.Request.Headers.Authorization)
		}
	}
}

func waitForLogLine(t *testing.T, path string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil && len(bytes.TrimSpace(data)) > 0 {
			lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
			return string(lines[len(lines)-1])
		}
		time.Sleep(25 * time.Millisecond)
	}
	data, _ := os.ReadFile(path)
	t.Fatalf("timed out waiting for log file %s; contents:\n%s", path, data)
	return ""
}

func waitForForwardedLog(t *testing.T, logs <-chan string, timeout time.Duration) string {
	t.Helper()
	select {
	case line := <-logs:
		return line
	case <-time.After(timeout):
		t.Fatal("timed out waiting for forwarded log line")
		return ""
	}
}
