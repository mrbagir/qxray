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

	"github.com/mrbagir/qxray/internal/redact"
)

func basicAuthHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

type logFieldSpec struct {
	key string
	cap int
}

var (
	structuredLogFields = []logFieldSpec{
		{"level", 16}, {"caller", 60}, {"message", 220}, {"msg", 220},
		{"error", 280}, {"response_code", 32}, {"response", 320}, {"trace_id", 64}, {"process_id", 64}, {"request", 200},
	}
	hyperdxJSONFields = []logFieldSpec{
		{"level", 260}, {"trace_id", 260}, {"process_id", 260}, {"message", 260}, {"msg", 260},
		{"error", 260}, {"response", 260}, {"request", 260},
	}
	clickhouseLogFields = []logFieldSpec{
		{"level", 180}, {"trace_id", 180}, {"message", 180}, {"request", 180}, {"response", 180},
	}
)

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

func formatLogFields(m map[string]any, fields []logFieldSpec, boostMessageURLs bool) string {
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		v := m[f.key]
		if v == nil {
			continue
		}
		s := strings.TrimSpace(fmt.Sprint(v))
		if s == "" || s == "<nil>" || (boostMessageURLs && s == "{}") {
			continue
		}
		capLen := f.cap
		if boostMessageURLs && f.key == "message" && (strings.Contains(s, "http://") || strings.Contains(s, "https://")) && capLen < 360 {
			capLen = 360
		}
		parts = append(parts, fmt.Sprintf("%s=%s", f.key, truncateStr(redact.Text(s), capLen)))
	}
	return strings.Join(parts, " | ")
}

// compactJSONLog strips repetitive JSON boilerplate and orders error/response fields before request.
func compactJSONLog(raw string) string {
	if !strings.HasPrefix(strings.TrimSpace(raw), "{") {
		return raw
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return raw
	}
	return firstNonEmpty(formatLogFields(m, structuredLogFields, true), raw)
}

func extractLogSummaryAndTraceID(raw string) (string, string) {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return raw, ""
	}
	tid := firstNonEmpty(fmt.Sprint(m["trace_id"]), fmt.Sprint(m["correlation_id"]), fmt.Sprint(m["request_id"]), fmt.Sprint(m["process_id"]))
	return firstNonEmpty(formatLogFields(m, hyperdxJSONFields, false), raw), tid
}
