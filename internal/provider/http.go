package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// maxProviderLogChars is the uniform OOM safety ceiling applied by all log providers.
// Display/AI truncation is handled centrally by the report formatter using an adaptive total budget.
const maxProviderLogChars = 8192

func basicAuthHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
}

func doHTTP(ctx context.Context, client *http.Client, method, rawURL string, body io.Reader, headers map[string]string, maxBytes int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, 0, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	return raw, resp.StatusCode, err
}

func doHTTPJSON(ctx context.Context, client *http.Client, method, rawURL string, payload any, headers map[string]string, maxBytes int64) ([]byte, int, error) {
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
		body = bytes.NewReader(b)
	}
	return doHTTP(ctx, client, method, rawURL, body, headers, maxBytes)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" && t != "<nil>" {
			return t
		}
	}
	return ""
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func matchesAnySubstr(target string, filters []string) bool {
	lower := strings.ToLower(target)
	return slices.ContainsFunc(filters, func(f string) bool {
		return f != "" && strings.Contains(lower, strings.ToLower(f))
	})
}

func detectLogLevel(msg string) string {
	u := strings.ToUpper(msg)
	switch {
	case strings.Contains(u, `"LEVEL":"ERROR"`) || strings.Contains(u, " ERROR ") || strings.HasPrefix(u, "ERROR ") || strings.Contains(u, "FATAL") || strings.Contains(u, "PANIC"):
		return "ERROR"
	case strings.Contains(u, `"LEVEL":"WARN"`) || strings.Contains(u, " WARN ") || strings.HasPrefix(u, "WARN "):
		return "WARN"
	default:
		return "INFO"
	}
}

// extractTraceID pulls a trace/correlation/request/process ID from a JSON log line without stripping fields.
func extractTraceID(raw string) string {
	if !strings.HasPrefix(strings.TrimSpace(raw), "{") {
		return ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return ""
	}
	return firstNonEmpty(fmt.Sprint(m["trace_id"]), fmt.Sprint(m["correlation_id"]), fmt.Sprint(m["request_id"]), fmt.Sprint(m["process_id"]))
}
