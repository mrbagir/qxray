package provider

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
	"github.com/mrbagir/qxray/internal/redact"
)

var dailyIndexSuffixRe = regexp.MustCompile(`-\d{4}\.\d{2}\.\d{2}$`)

// KibanaClient executes strictly read-only log searches against Kibana (/internal/search/es)
// or direct Elasticsearch (/<index>/_search).
type KibanaClient struct {
	profile config.EnvProfile
	http    *http.Client
}

func NewKibanaClient(p config.EnvProfile) *KibanaClient {
	return &KibanaClient{profile: p, http: newHTTPClient(10 * time.Second)}
}

func (c *KibanaClient) Configured() bool {
	return strings.TrimSpace(c.profile.KibanaURL) != "" || strings.TrimSpace(c.profile.ElasticURL) != ""
}

func (c *KibanaClient) useDirectES() bool {
	return strings.TrimSpace(c.profile.ElasticURL) != "" && strings.TrimSpace(c.profile.KibanaURL) == ""
}

func (c *KibanaClient) headers(withJSON, isKibana bool) map[string]string {
	h := map[string]string{"Accept": "application/json"}
	if isKibana {
		h["kbn-xsrf"] = "true"
	}
	if withJSON {
		h["Content-Type"] = "application/json"
	}
	switch {
	case c.profile.ElasticAPIKey != "":
		h["Authorization"] = "ApiKey " + c.profile.ElasticAPIKey
	case c.profile.ElasticUser != "":
		h["Authorization"] = basicAuthHeader(c.profile.ElasticUser, c.profile.ElasticPassword)
	}
	return h
}

func (c *KibanaClient) Ping(ctx context.Context) error {
	if !c.Configured() {
		return fmt.Errorf("kibana/elasticsearch not configured (set KIBANA_URL or ELASTIC_URL)")
	}
	if c.useDirectES() {
		u := strings.TrimRight(c.profile.ElasticURL, "/") + "/"
		raw, status, err := doHTTP(ctx, c.http, http.MethodGet, u, nil, c.headers(false, false), 1<<20)
		if err != nil {
			return err
		}
		if status >= 400 {
			return fmt.Errorf("elasticsearch HTTP %d: %s", status, truncateStr(redact.Text(string(raw)), 160))
		}
		return nil
	}
	u := strings.TrimRight(c.profile.KibanaURL, "/") + "/api/status"
	raw, status, err := doHTTP(ctx, c.http, http.MethodGet, u, nil, c.headers(false, true), 1<<20)
	if err != nil {
		return err
	}
	if status >= 400 {
		return fmt.Errorf("kibana HTTP %d: %s", status, truncateStr(redact.Text(string(raw)), 160))
	}
	return nil
}

// Query searches logs via Kibana or direct Elasticsearch.
func (c *KibanaClient) Query(ctx context.Context, textQuery string, apps []string, minutes, limit int) ([]probe.LogEntry, error) {
	if !c.Configured() {
		return nil, fmt.Errorf("kibana/elasticsearch not configured")
	}
	minutes, limit = cmp.Or(max(minutes, 0), 180), cmp.Or(max(limit, 0), 80)
	now := time.Now()
	indexPattern, usedDateScope := c.resolveIndexPattern(now, minutes)

	entries, shardsTotal, err := c.searchIndex(ctx, indexPattern, textQuery, apps, now, minutes, limit)
	if err != nil {
		return nil, err
	}
	// If daily-sharded pattern matched zero shards, retry broad wildcard once.
	if usedDateScope && shardsTotal == 0 {
		entries, _, err = c.searchIndex(ctx, "*", textQuery, apps, now, minutes, limit)
		if err != nil {
			return nil, err
		}
	}
	return entries, nil
}

func (c *KibanaClient) resolveIndexPattern(now time.Time, minutes int) (string, bool) {
	if explicit := strings.TrimSpace(c.profile.ElasticIndex); explicit != "" {
		return explicit, false
	}
	env := c.profile.Name
	if env == "" || env == "default" || minutes > 7*1440 {
		return "*", false
	}

	start := now.Add(-time.Duration(minutes) * time.Minute)
	var dates []string
	addDate := func(t time.Time) {
		d := t.Format("2006.01.02")
		if !slices.Contains(dates, d) {
			dates = append(dates, d)
		}
	}
	for cursor := now; !cursor.Before(start.Add(-24 * time.Hour)); cursor = cursor.Add(-24 * time.Hour) {
		addDate(cursor)
		addDate(cursor.UTC())
		if cursor.Format("2006.01.02") == start.Format("2006.01.02") && cursor.UTC().Format("2006.01.02") == start.UTC().Format("2006.01.02") {
			break
		}
	}
	patterns := make([]string, len(dates))
	for i, d := range dates {
		patterns[i] = fmt.Sprintf("*%s*-%s", env, d)
	}
	return strings.Join(patterns, ","), true
}

func (c *KibanaClient) searchIndex(ctx context.Context, index, textQuery string, apps []string, now time.Time, minutes, limit int) ([]probe.LogEntry, int, error) {
	startTime := now.UTC().Add(-time.Duration(minutes) * time.Minute).Format(time.RFC3339)
	endTime := now.UTC().Format(time.RFC3339)

	must := make([]any, 0, 2)
	qTrim := strings.TrimSpace(textQuery)
	if qTrim == "" {
		must = append(must, map[string]any{
			"query_string": map[string]any{
				"query": `level:(error OR fatal OR panic OR warn) OR message:(panic OR "runtime error")`,
			},
		})
	} else {
		must = append(must, map[string]any{
			"query_string": map[string]any{"query": buildESQueryString(qTrim)},
		})
	}
	if len(apps) > 0 {
		should := make([]any, 0, len(apps))
		for _, a := range apps {
			if a = strings.TrimSpace(a); a != "" {
				should = append(should, map[string]any{
					"query_string": map[string]any{"query": quoteESQuery(a)},
				})
			}
		}
		if len(should) > 0 {
			must = append(must, map[string]any{
				"bool": map[string]any{"should": should, "minimum_should_match": 1},
			})
		}
	}

	esBody := map[string]any{
		"size": limit,
		"sort": []map[string]any{{"@timestamp": map[string]any{"order": "desc"}}},
		"query": map[string]any{
			"bool": map[string]any{
				"must": must,
				"filter": []map[string]any{
					{"range": map[string]any{"@timestamp": map[string]any{"gte": startTime, "lte": endTime}}},
				},
			},
		},
	}

	type esHit struct {
		Index  string         `json:"_index"`
		Source map[string]any `json:"_source"`
	}
	type esResp struct {
		Error  any `json:"error"`
		Shards struct {
			Total int `json:"total"`
		} `json:"_shards"`
		Hits struct {
			Hits []esHit `json:"hits"`
		} `json:"hits"`
	}

	var result esResp
	if c.useDirectES() {
		u := strings.TrimRight(c.profile.ElasticURL, "/") + "/" + url.PathEscape(index) + "/_search?ignore_unavailable=true"
		raw, status, err := doHTTPJSON(ctx, c.http, http.MethodPost, u, esBody, c.headers(true, false), 8<<20)
		if err != nil {
			return nil, 0, err
		}
		if status >= 400 {
			return nil, 0, fmt.Errorf("elasticsearch HTTP %d: %s", status, truncateStr(redact.Text(string(raw)), 180))
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			return nil, 0, err
		}
	} else {
		payload := map[string]any{
			"params": map[string]any{
				"index":              index,
				"ignore_unavailable": true,
				"body":               esBody,
			},
		}
		u := strings.TrimRight(c.profile.KibanaURL, "/") + "/internal/search/es"
		raw, status, err := doHTTPJSON(ctx, c.http, http.MethodPost, u, payload, c.headers(true, true), 8<<20)
		if err != nil {
			return nil, 0, err
		}
		if status >= 400 {
			return nil, 0, fmt.Errorf("kibana HTTP %d: %s", status, truncateStr(redact.Text(string(raw)), 180))
		}
		var wrapped struct {
			RawResponse esResp `json:"rawResponse"`
		}
		if err := json.Unmarshal(raw, &wrapped); err != nil {
			return nil, 0, err
		}
		result = wrapped.RawResponse
	}

	if result.Error != nil {
		return nil, 0, fmt.Errorf("elasticsearch error: %s", truncateStr(redact.Text(fmt.Sprint(result.Error)), 180))
	}

	hits := result.Hits.Hits
	out := make([]probe.LogEntry, 0, len(hits))
	for _, h := range hits {
		src := h.Source
		rawBytes, _ := json.Marshal(src)
		rawRedacted := redact.Text(string(rawBytes))
		lvl := strings.ToUpper(firstNonEmpty(fmt.Sprint(src["level"]), detectLogLevel(rawRedacted)))
		out = append(out, probe.LogEntry{
			Timestamp: firstNonEmpty(fmt.Sprint(src["@timestamp"]), fmt.Sprint(src["timestamp"])),
			Namespace: firstNonEmpty(fmt.Sprint(src["namespace"]), c.profile.K8SNamespace),
			App:       firstNonEmpty(fmt.Sprint(src["app"]), fmt.Sprint(src["service"]), fmt.Sprint(src["service_name"]), extractAppFromIndex(h.Index), fmt.Sprint(src["@log_name"])),
			Pod:       firstNonEmpty(fmt.Sprint(src["pod_name"]), fmt.Sprint(src["hostname"])),
			TraceID:   firstNonEmpty(fmt.Sprint(src["trace_id"]), fmt.Sprint(src["correlation_id"]), fmt.Sprint(src["process_id"]), extractTraceID(rawRedacted)),
			Level:     lvl,
			Message:   truncateStr(firstNonEmpty(rawRedacted, redact.Text(fmt.Sprint(src["message"]))), maxProviderLogChars),
		})
	}
	return out, result.Shards.Total, nil
}

var esWildcardSplitRe = regexp.MustCompile(`\.\*|\.\+`)

func buildESQueryString(qTrim string) string {
	terms := probe.SplitGrepTerms(qTrim)
	if len(terms) == 0 {
		return quoteESQuery(qTrim)
	}
	clauses := make([]string, 0, len(terms))
	for _, t := range terms {
		if esWildcardSplitRe.MatchString(t) {
			var parts []string
			for _, p := range esWildcardSplitRe.Split(t, -1) {
				if p = strings.TrimSpace(p); p != "" {
					parts = append(parts, quoteESQuery(p))
				}
			}
			if len(parts) > 1 {
				clauses = append(clauses, "("+strings.Join(parts, " AND ")+")")
				continue
			}
			if len(parts) == 1 {
				clauses = append(clauses, parts[0])
				continue
			}
		}
		clauses = append(clauses, quoteESQuery(t))
	}
	return strings.Join(clauses, " OR ")
}

func quoteESQuery(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func extractAppFromIndex(index string) string {
	base := dailyIndexSuffixRe.ReplaceAllString(strings.TrimSpace(index), "")
	skip := map[string]bool{"v1": true, "v2": true, "dev": true, "staging": true, "prod": true, "zap": true, "service": true, "log": true, "logs": true, "logstash": true}
	var parts []string
	for _, seg := range strings.Split(base, ".") {
		if s := strings.TrimSpace(seg); s != "" && !skip[strings.ToLower(s)] {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "-")
}
