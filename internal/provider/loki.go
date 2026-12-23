package provider

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
	"github.com/mrbagir/qxray/internal/redact"
)

// LokiClient executes strictly read-only LogQL queries against Grafana Loki (/loki/api/v1/query_range).
type LokiClient struct {
	profile config.EnvProfile
	http    *http.Client
}

func NewLokiClient(p config.EnvProfile) *LokiClient {
	return &LokiClient{profile: p, http: newHTTPClient(12 * time.Second)}
}

func (c *LokiClient) Configured() bool {
	return strings.TrimSpace(c.profile.LokiURL) != ""
}

func (c *LokiClient) headers() map[string]string {
	h := map[string]string{"Accept": "application/json"}
	switch {
	case c.profile.LokiToken != "":
		h["Authorization"] = "Bearer " + c.profile.LokiToken
	case c.profile.LokiUser != "":
		h["Authorization"] = basicAuthHeader(c.profile.LokiUser, c.profile.LokiPassword)
	}
	if c.profile.LokiOrgID != "" {
		h["X-Scope-OrgID"] = c.profile.LokiOrgID
	}
	return h
}

func (c *LokiClient) Ping(ctx context.Context) error {
	if !c.Configured() {
		return fmt.Errorf("loki not configured (set LOKI_URL)")
	}
	base := strings.TrimRight(c.profile.LokiURL, "/")
	raw, status, err := doHTTP(ctx, c.http, http.MethodGet, base+"/ready", nil, c.headers(), 1<<20)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound {
		raw, status, err = doHTTP(ctx, c.http, http.MethodGet, base+"/loki/api/v1/labels", nil, c.headers(), 1<<20)
		if err != nil {
			return err
		}
	}
	if status >= 400 {
		return fmt.Errorf("loki HTTP %d: %s", status, truncateStr(redact.Text(string(raw)), 160))
	}
	return nil
}

// Query searches logs in Grafana Loki using LogQL with optional namespace/app selectors and regex/OR line filtering.
func (c *LokiClient) Query(ctx context.Context, ns, textQuery string, apps []string, minutes, limit int) ([]probe.LogEntry, error) {
	if !c.Configured() {
		return nil, fmt.Errorf("loki not configured")
	}
	minutes, limit = cmp.Or(max(minutes, 0), 60), cmp.Or(max(limit, 0), 80)

	selector := buildLokiSelector(ns, apps)
	lineFilter := buildLokiLineFilter(textQuery)
	entries, err := c.queryRange(ctx, selector+lineFilter, minutes, limit)
	if err != nil {
		return nil, err
	}
	// If namespace label didn't match (e.g. non-K8s Loki streams), retry once without namespace matcher.
	if len(entries) == 0 && strings.TrimSpace(ns) != "" {
		fallbackSel := buildLokiSelector("", apps)
		if fallbackSel != selector {
			if retryEntries, rErr := c.queryRange(ctx, fallbackSel+lineFilter, minutes, limit); rErr == nil {
				entries = retryEntries
			}
		}
	}
	return entries, nil
}

func (c *LokiClient) queryRange(ctx context.Context, logQL string, minutes, limit int) ([]probe.LogEntry, error) {
	now := time.Now().UTC()
	q := url.Values{
		"query":     {logQL},
		"start":     {strconv.FormatInt(now.Add(-time.Duration(minutes)*time.Minute).UnixNano(), 10)},
		"end":       {strconv.FormatInt(now.UnixNano(), 10)},
		"limit":     {strconv.Itoa(limit)},
		"direction": {"BACKWARD"},
	}
	u := strings.TrimRight(c.profile.LokiURL, "/") + "/loki/api/v1/query_range?" + q.Encode()
	raw, status, err := doHTTP(ctx, c.http, http.MethodGet, u, nil, c.headers(), 8<<20)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		return nil, fmt.Errorf("loki HTTP %d: %s", status, truncateStr(redact.Text(string(raw)), 180))
	}

	var parsed struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Stream map[string]string `json:"stream"`
				Values [][]string        `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}

	out := make([]probe.LogEntry, 0, limit)
	for _, stream := range parsed.Data.Result {
		app := firstNonEmpty(stream.Stream["app"], stream.Stream["service_name"], stream.Stream["container"], stream.Stream["job"])
		ns := firstNonEmpty(stream.Stream["namespace"], stream.Stream["k8s_namespace_name"])
		pod := firstNonEmpty(stream.Stream["pod"], stream.Stream["pod_name"], stream.Stream["instance"])
		for _, pair := range stream.Values {
			if len(pair) < 2 {
				continue
			}
			ts := formatLokiNanos(pair[0])
			rawLine := redact.Text(pair[1])
			out = append(out, probe.LogEntry{
				Timestamp: ts,
				Namespace: ns,
				App:       app,
				Pod:       pod,
				TraceID:   extractTraceID(rawLine),
				Level:     firstNonEmpty(strings.ToUpper(stream.Stream["level"]), detectLogLevel(rawLine)),
				Message:   truncateStr(rawLine, maxProviderLogChars),
			})
			if len(out) >= limit {
				return normalizeLogEntries(out), nil
			}
		}
	}
	return normalizeLogEntries(out), nil
}

func buildLokiSelector(ns string, apps []string) string {
	var matchers []string
	if n := strings.TrimSpace(ns); n != "" {
		matchers = append(matchers, fmt.Sprintf(`namespace="%s"`, escapeLogQLString(n)))
	}
	if len(apps) > 0 {
		escaped := make([]string, 0, len(apps))
		for _, a := range apps {
			if a = strings.TrimSpace(a); a != "" {
				escaped = append(escaped, regexp.QuoteMeta(a))
			}
		}
		if len(escaped) > 0 {
			matchers = append(matchers, fmt.Sprintf(`app=~"(?i).*(%s).*"`, escapeLogQLString(strings.Join(escaped, "|"))))
		}
	}
	if len(matchers) == 0 {
		matchers = append(matchers, `job=~".+"`)
	}
	return "{" + strings.Join(matchers, ", ") + "}"
}

func buildLokiLineFilter(textQuery string) string {
	f := probe.ParseLogFilter(textQuery)
	if len(f.Branches) == 0 {
		return ` |~ "(?i)(error|fatal|panic|warn)"`
	}
	branches := make([]string, 0, len(f.Branches))
	for _, andParts := range f.Branches {
		escaped := make([]string, len(andParts))
		for i, p := range andParts {
			escaped[i] = regexp.QuoteMeta(p)
		}
		branches = append(branches, strings.Join(escaped, ".*"))
	}
	return fmt.Sprintf(` |~ "(?i)(%s)"`, escapeLogQLString(strings.Join(branches, "|")))
}

func escapeLogQLString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

func formatLokiNanos(nsStr string) string {
	n, err := strconv.ParseInt(strings.TrimSpace(nsStr), 10, 64)
	if err != nil {
		return nsStr
	}
	return time.Unix(0, n).UTC().Format(time.RFC3339)
}
