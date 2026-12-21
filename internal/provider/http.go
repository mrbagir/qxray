package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// maxProviderLogChars is the uniform OOM safety ceiling applied by all log providers.
// Display/AI truncation is handled centrally by the report formatter using an adaptive total budget.
const maxProviderLogChars = 8192

var (
	ansiEscapeRe     = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	explicitLevelRe  = regexp.MustCompile(`(?i)(?:"(?:level|lvl|severity|severitytext)"\s*:\s*(?:"([a-z]+)"|(\d+))|(?:^|[\s|])(?:level|lvl|severity)=["']?([a-z]+)["']?(?:[\s|,]|$))`)
	plainErrLevelRe  = regexp.MustCompile(`(?:^|[\s\[(|])(?:FATAL|PANIC|CRITICAL|ERROR|ERR)(?:[\s\])|:]|$)|(?i)(?:^|[\s\[])(?:panic:|traceback \(most recent call last\):)`)
	plainWarnLevelRe = regexp.MustCompile(`(?:^|[\s\[(|])(?:WARNING|WARN)(?:[\s\])|:]|$)`)
	traceIDKVRe      = regexp.MustCompile(`(?i)(?:trace_?id|correlation_?id|request_?id|x-request-id|process_?id)["']?\s*[:=]\s*["']?([A-Za-z0-9_.-]{4,64})`)
	nestedTraceIDRe  = regexp.MustCompile(`(?i)"trace"\s*:\s*\{\s*"id"\s*:\s*"([A-Za-z0-9_.-]{4,64})"`)
	ctxValueTraceRe  = regexp.MustCompile(`(?i)WithValue\((?:trace_?id|correlation_?id|request_?id|process_?id)\s*,\s*([A-Za-z0-9_.-]{4,64})\)`)
)

func stripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}
	return ansiEscapeRe.ReplaceAllString(s, "")
}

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
	clean := stripANSI(msg)
	if m := explicitLevelRe.FindStringSubmatch(clean); len(m) > 0 {
		if word := strings.ToLower(firstNonEmpty(m[1], m[3])); word != "" {
			switch word {
			case "fatal", "panic", "critical", "crit", "error", "err", "dpanic":
				return "ERROR"
			case "warn", "warning":
				return "WARN"
			default:
				return "INFO"
			}
		}
		if num := m[2]; num != "" {
			switch num {
			case "50", "60":
				return "ERROR"
			case "40":
				return "WARN"
			default:
				return "INFO"
			}
		}
	}
	switch {
	case plainErrLevelRe.MatchString(clean):
		return "ERROR"
	case plainWarnLevelRe.MatchString(clean):
		return "WARN"
	default:
		return "INFO"
	}
}

// extractTraceID extracts a trace/correlation/request/process ID from JSON (snake_case, camelCase, nested),
// logfmt, or plain-text log lines without stripping fields.
func extractTraceID(raw string) string {
	for _, m := range traceIDKVRe.FindAllStringSubmatch(raw, -1) {
		if len(m) > 1 {
			if val := cleanExtractedTraceID(m[1]); val != "" {
				return val
			}
		}
	}
	if m := nestedTraceIDRe.FindStringSubmatch(raw); len(m) > 1 {
		if val := cleanExtractedTraceID(m[1]); val != "" {
			return val
		}
	}
	if m := ctxValueTraceRe.FindStringSubmatch(raw); len(m) > 1 {
		if val := cleanExtractedTraceID(m[1]); val != "" {
			return val
		}
	}
	return ""
}

func cleanExtractedTraceID(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "null", "none", "undefined", "false", "true":
		return ""
	default:
		return strings.TrimSpace(s)
	}
}
