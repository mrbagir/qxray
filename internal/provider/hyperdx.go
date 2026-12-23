package provider

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
	"github.com/mrbagir/qxray/internal/redact"
)

// HyperDXClient queries HyperDX (via Personal API Access Key) or direct ClickHouse HTTP API.
type HyperDXClient struct {
	profile       config.EnvProfile
	http          *http.Client
	mu            sync.Mutex
	resolvedBase  string
	sourceID      string
	sourceName    string
	lastPingEmpty bool
}

func NewHyperDXClient(p config.EnvProfile) *HyperDXClient {
	return &HyperDXClient{profile: p, http: newHTTPClient(14 * time.Second)}
}

func (c *HyperDXClient) Configured() bool {
	return (c.profile.HyperDXURL != "" && c.profile.HyperDXAPIKey != "") || c.profile.ClickHouseURL != ""
}

func (c *HyperDXClient) LastPingEmpty() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastPingEmpty
}

func (c *HyperDXClient) LastSourceName() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return cmp.Or(c.sourceName, strings.TrimSpace(c.profile.HyperDXTable), strings.TrimSpace(c.profile.HyperDXSourceID))
}

func (c *HyperDXClient) Ping(ctx context.Context) error {
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if c.profile.ClickHouseURL != "" {
		entries, err := c.queryClickHouse(pctx, c.profile.K8SNamespace, "", nil, 60, 1, false)
		if err == nil {
			c.mu.Lock()
			c.lastPingEmpty = len(entries) == 0
			c.mu.Unlock()
		}
		return err
	}
	if c.profile.HyperDXURL != "" && c.profile.HyperDXAPIKey != "" {
		entries, err := c.queryHyperDX(pctx, c.profile.K8SNamespace, "", nil, 60, 1, false)
		if err == nil {
			c.mu.Lock()
			c.lastPingEmpty = len(entries) == 0
			c.mu.Unlock()
		}
		return err
	}
	return fmt.Errorf("hyperdx not configured (set HYPERDX_URL + HYPERDX_API_KEY or CLICKHOUSE_URL)")
}

// Query searches logs using Direct ClickHouse (if configured) or HyperDX Personal API access key.
func (c *HyperDXClient) Query(ctx context.Context, ns, textQuery string, apps []string, minutes, limit int) ([]probe.LogEntry, string, error) {
	errorsOnly := strings.TrimSpace(textQuery) == ""
	var chErr error
	if c.profile.ClickHouseURL != "" {
		entries, err := c.queryClickHouse(ctx, ns, textQuery, apps, minutes, limit, errorsOnly)
		if err == nil {
			return entries, "hyperdx:clickhouse", nil
		}
		chErr = err
	}
	if c.profile.HyperDXURL != "" && c.profile.HyperDXAPIKey != "" {
		entries, err := c.queryHyperDX(ctx, ns, textQuery, apps, minutes, limit, errorsOnly)
		if err != nil {
			return nil, "", err
		}
		return entries, "hyperdx:api", nil
	}
	if chErr != nil {
		return nil, "", chErr
	}
	return nil, "", fmt.Errorf("hyperdx not configured")
}

func buildHyperDXWhere(ns, textQuery string, apps []string, errorsOnly bool) string {
	var parts []string
	if n := strings.TrimSpace(ns); n != "" {
		parts = append(parts, fmt.Sprintf("namespace = '%s'", probe.EscapeSQLStr(n)))
	}
	if len(apps) > 0 {
		quoted := make([]string, len(apps))
		for i, a := range apps {
			quoted[i] = "'" + probe.EscapeSQLStr(a) + "'"
		}
		parts = append(parts, fmt.Sprintf("app IN (%s)", strings.Join(quoted, ", ")))
	}
	if q := strings.TrimSpace(textQuery); q == "" {
		if errorsOnly {
			parts = append(parts, "(lower(JSONExtractString(log, 'level')) IN ('error', 'fatal', 'panic', 'warn') OR log ILIKE '%panic:%' OR log ILIKE '%runtime error:%')")
		}
	} else if clause := probe.BuildSQLGrepClause(q); clause != "" {
		parts = append(parts, clause)
	}
	if len(parts) == 0 {
		return "1=1"
	}
	return strings.Join(parts, " AND ")
}

func (c *HyperDXClient) queryClickHouse(ctx context.Context, ns, textQuery string, apps []string, minutes, limit int, errorsOnly bool) ([]probe.LogEntry, error) {
	minutes, limit = cmp.Or(max(minutes, 0), 10), cmp.Or(max(limit, 0), 80)
	table := cmp.Or(strings.TrimSpace(c.profile.HyperDXTable), "default.otel_logs")
	sql := fmt.Sprintf(`SELECT timestamp,
       JSONExtractString(log, 'trace_id') AS trace_id,
       JSONExtractString(log, 'level') AS level,
       JSONExtractString(log, 'message') AS message,
       JSONExtractString(log, 'request') AS request,
       JSONExtractString(log, 'response') AS response,
       app, namespace, pod_name
FROM %s
WHERE timestamp >= now() - INTERVAL %d MINUTE
  AND (%s)
ORDER BY timestamp DESC
LIMIT %d
FORMAT JSON`, table, minutes, buildHyperDXWhere(ns, textQuery, apps, errorsOnly), limit)

	headers := map[string]string{}
	if c.profile.ClickHouseUser != "" {
		headers["Authorization"] = basicAuthHeader(c.profile.ClickHouseUser, c.profile.ClickHousePassword)
	}
	raw, status, err := doHTTP(ctx, c.http, http.MethodPost, strings.TrimRight(c.profile.ClickHouseURL, "/"), strings.NewReader(sql), headers, 8<<20)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		return nil, fmt.Errorf("clickhouse HTTP %d: %s", status, truncateStr(redact.Text(string(raw)), 180))
	}
	var parsed struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	out := make([]probe.LogEntry, 0, len(parsed.Data))
	for _, r := range parsed.Data {
		rawBytes, _ := json.Marshal(r)
		msg := redact.Text(firstNonEmpty(fmt.Sprint(r["message"]), string(rawBytes)))
		out = append(out, probe.LogEntry{
			Timestamp: firstNonEmpty(fmt.Sprint(r["timestamp"])),
			Namespace: firstNonEmpty(fmt.Sprint(r["namespace"])),
			App:       firstNonEmpty(fmt.Sprint(r["app"])),
			Pod:       firstNonEmpty(fmt.Sprint(r["pod_name"])),
			TraceID:   firstNonEmpty(fmt.Sprint(r["trace_id"])),
			Level:     strings.ToUpper(firstNonEmpty(fmt.Sprint(r["level"]), detectLogLevel(msg))),
			Message:   truncateStr(msg, maxProviderLogChars),
		})
	}
	return normalizeLogEntries(out), nil
}

type hyperdxSource struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Disabled bool   `json:"disabled"`
	From     struct {
		DatabaseName string `json:"databaseName"`
		TableName    string `json:"tableName"`
	} `json:"from"`
}

func (c *HyperDXClient) hyperDXHeaders(withJSON bool) map[string]string {
	h := map[string]string{
		"Authorization": "Bearer " + c.profile.HyperDXAPIKey,
		"Accept":        "application/json",
	}
	if withJSON {
		h["Content-Type"] = "application/json"
	}
	return h
}

func (c *HyperDXClient) resolveHyperDXEndpoint(ctx context.Context) (string, string, error) {
	baseURL := strings.TrimRight(c.profile.HyperDXURL, "/")

	c.mu.Lock()
	cachedBase, cachedSrc := c.resolvedBase, c.sourceID
	c.mu.Unlock()
	if cachedBase != "" && cachedSrc != "" {
		return baseURL + cachedBase + "/search", cachedSrc, nil
	}
	if c.profile.HyperDXSearchPath != "" && c.profile.HyperDXSourceID != "" {
		return baseURL + c.profile.HyperDXSearchPath, c.profile.HyperDXSourceID, nil
	}

	var candidates []string
	for _, rawBase := range []string{strings.TrimSuffix(c.profile.HyperDXSearchPath, "/search"), "/api/v2", "/api/api/v2"} {
		if p := strings.TrimRight(strings.TrimSpace(rawBase), "/"); p != "" && !slices.Contains(candidates, p) {
			candidates = append(candidates, p)
		}
	}

	for _, base := range candidates {
		raw, status, err := doHTTP(ctx, c.http, http.MethodGet, baseURL+base+"/sources", nil, c.hyperDXHeaders(false), 4<<20)
		if err != nil {
			return "", "", err
		}
		if status == http.StatusNotFound {
			continue
		}
		if status >= 400 {
			return "", "", fmt.Errorf("hyperdx sources HTTP %d: %s", status, truncateStr(redact.Text(string(raw)), 180))
		}
		var parsed struct {
			Data []hyperdxSource `json:"data"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return "", "", err
		}
		pickedID, pickedName := pickHyperDXSource(parsed.Data, c.profile.HyperDXSourceID, c.profile.HyperDXTable)
		if pickedID == "" {
			return "", "", fmt.Errorf("hyperdx returned no usable log sources")
		}
		c.mu.Lock()
		c.resolvedBase, c.sourceID, c.sourceName = base, pickedID, pickedName
		c.mu.Unlock()
		return baseURL + base + "/search", pickedID, nil
	}
	return "", "", fmt.Errorf("hyperdx sources endpoint not found (tried %s)", strings.Join(candidates, ", "))
}

func pickHyperDXSource(sources []hyperdxSource, explicitID, targetTable string) (string, string) {
	labelOf := func(s hyperdxSource) string {
		if name := strings.TrimSpace(s.Name); name != "" {
			return name
		}
		if s.From.DatabaseName != "" && s.From.TableName != "" {
			return s.From.DatabaseName + "." + s.From.TableName
		}
		return s.ID
	}
	if explicitID != "" {
		for _, s := range sources {
			if s.ID == explicitID {
				return explicitID, labelOf(s)
			}
		}
		return explicitID, explicitID
	}
	var logID, logName, anyID, anyName string
	for _, s := range sources {
		if s.Disabled {
			continue
		}
		if targetTable != "" && strings.EqualFold(s.From.DatabaseName+"."+s.From.TableName, targetTable) {
			return s.ID, labelOf(s)
		}
		if logID == "" && strings.EqualFold(s.Kind, "log") {
			logID, logName = s.ID, labelOf(s)
		}
		if anyID == "" {
			anyID, anyName = s.ID, labelOf(s)
		}
	}
	if logID != "" {
		return logID, logName
	}
	return anyID, anyName
}

func (c *HyperDXClient) queryHyperDX(ctx context.Context, ns, textQuery string, apps []string, minutes, limit int, errorsOnly bool) ([]probe.LogEntry, error) {
	minutes, limit = cmp.Or(max(minutes, 0), 10), cmp.Or(max(limit, 0), 80)
	searchURL, sourceID, err := c.resolveHyperDXEndpoint(ctx)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	payload := map[string]any{
		"sourceId":      sourceID,
		"startTime":     now.Add(-time.Duration(minutes) * time.Minute).Format(time.RFC3339),
		"endTime":       now.Format(time.RFC3339),
		"limit":         limit,
		"where":         buildHyperDXWhere(ns, textQuery, apps, errorsOnly),
		"whereLanguage": "sql",
	}
	raw, status, err := doHTTPJSON(ctx, c.http, http.MethodPost, searchURL, payload, c.hyperDXHeaders(true), 8<<20)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		return nil, fmt.Errorf("hyperdx HTTP %d: %s", status, truncateStr(redact.Text(string(raw)), 180))
	}

	var parsed struct {
		Data []map[string]any `json:"data"`
		Rows json.RawMessage  `json:"rows"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	rows := parsed.Data
	if len(rows) == 0 && len(parsed.Rows) > 0 && parsed.Rows[0] == '[' {
		_ = json.Unmarshal(parsed.Rows, &rows)
	}
	rows = rows[:min(len(rows), limit)]

	out := make([]probe.LogEntry, 0, len(rows))
	for _, r := range rows {
		rawLog := redact.Text(firstNonEmpty(fmt.Sprint(r["log"]), fmt.Sprint(r["body"]), fmt.Sprint(r["message"])))
		out = append(out, probe.LogEntry{
			Timestamp: firstNonEmpty(fmt.Sprint(r["timestamp"]), fmt.Sprint(r["ts"])),
			Namespace: firstNonEmpty(fmt.Sprint(r["namespace"])),
			App:       firstNonEmpty(fmt.Sprint(r["app"]), fmt.Sprint(r["service"])),
			Pod:       firstNonEmpty(fmt.Sprint(r["pod_name"])),
			TraceID:   extractTraceID(rawLog),
			Level:     detectLogLevel(rawLog),
			Message:   truncateStr(rawLog, maxProviderLogChars),
		})
	}
	return normalizeLogEntries(out), nil
}
