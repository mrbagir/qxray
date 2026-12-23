package probe

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeBackend struct {
	mu             sync.Mutex
	env            string
	ns             string
	caps           Capabilities
	targetedCalls  int
	broadCalls     int
	lastTargets    []K8sTarget
	lastGrep       string
	lastTailPerPod int
	lastPrevious   bool
	lastBroadQuery string
	lastBroadLimit int
	noPods         bool
	querySQLs      []string
	redisPatterns  []string
	rundeckCalls   int
	queryHandler   func(dbAlias, sqlText string, args ...any) (*QueryResult, error)
	logs           []LogEntry
	targetedLogErr error
	broadLogErr    error
	queues         []RabbitQueueInfo
	deploys        []K8sDeployInfo
	pods           []K8sPodInfo
	k8sEvents      []K8sEventInfo
	emptyEndpoints []string
	redisChannels  []RedisChannelInfo
	redisStreams   []RedisStreamInfo
	used           []string
}

func (f *fakeBackend) EnvName() string            { return f.env }
func (f *fakeBackend) Namespace() string          { return f.ns }
func (f *fakeBackend) Capabilities() Capabilities { return f.caps }
func (f *fakeBackend) ProvidersUsed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.used)
}
func (f *fakeBackend) record(p string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Contains(f.used, p) {
		f.used = append(f.used, p)
	}
}
func (f *fakeBackend) QueryDB(_ context.Context, dbAlias, sqlText string, args ...any) (*QueryResult, error) {
	f.mu.Lock()
	f.querySQLs = append(f.querySQLs, dbAlias+":"+sqlText)
	f.mu.Unlock()
	f.record("direct:postgres")
	if f.queryHandler != nil {
		return f.queryHandler(dbAlias, sqlText, args...)
	}
	return &QueryResult{RowCount: 0, Provider: "direct:postgres:" + dbAlias}, nil
}
func (f *fakeBackend) CheckRedis(_ context.Context, prefixes, _, _ []string) (*RedisSnapshot, error) {
	f.mu.Lock()
	f.redisPatterns = append(f.redisPatterns, prefixes...)
	f.mu.Unlock()
	f.record("direct:redis")
	var keys []string
	for _, p := range prefixes {
		keys = append(keys, "key:"+p)
	}
	return &RedisSnapshot{
		Connected: true,
		Keys:      keys,
		Channels:  f.redisChannels,
		Streams:   f.redisStreams,
		Provider:  "direct:redis",
	}, nil
}
func (f *fakeBackend) CheckRabbitMQ(_ context.Context, _ []string) ([]RabbitQueueInfo, error) {
	f.record("direct:rabbitmq")
	if len(f.queues) > 0 {
		return f.queues, nil
	}
	return []RabbitQueueInfo{{Name: "orders.retry", Consumers: 0, MessagesReady: 4}}, nil
}
func (f *fakeBackend) CheckRundeck(_ context.Context, _ string) ([]RundeckJobInfo, []RundeckExecInfo, error) {
	f.mu.Lock()
	f.rundeckCalls++
	f.mu.Unlock()
	f.record("direct:rundeck")
	return nil, nil, nil
}
func (f *fakeBackend) CheckK8s(_ context.Context, _ string, _ []string, _ map[string][]string) (*K8sSnapshot, error) {
	f.record("direct:k8s")
	if f.noPods {
		return &K8sSnapshot{}, nil
	}
	if len(f.deploys) > 0 || len(f.pods) > 0 || len(f.k8sEvents) > 0 || len(f.emptyEndpoints) > 0 {
		return &K8sSnapshot{
			Deployments:    f.deploys,
			Pods:           f.pods,
			WarningEvents:  f.k8sEvents,
			EmptyEndpoints: f.emptyEndpoints,
		}, nil
	}
	return &K8sSnapshot{
		Deployments: []K8sDeployInfo{{Name: "order-api", Desired: 1, Ready: 1}},
		Pods:        []K8sPodInfo{{Name: "order-api-1", Phase: "Running", Ready: true}},
	}, nil
}
func (f *fakeBackend) FetchTargetedLogs(_ context.Context, _ string, targets []K8sTarget, grep string, _, tailPerPod int, previous bool) ([]LogEntry, string, error) {
	f.mu.Lock()
	f.targetedCalls++
	f.lastTargets = targets
	f.lastGrep = grep
	f.lastTailPerPod = tailPerPod
	f.lastPrevious = previous
	f.mu.Unlock()
	f.record("direct:k8s-logs")
	return f.logs, "direct:k8s-logs", f.targetedLogErr
}
func (f *fakeBackend) BroadLogSearch(_ context.Context, _, textQuery string, _ []string, _, limit int) ([]LogEntry, string, error) {
	f.mu.Lock()
	f.broadCalls++
	f.lastBroadQuery = textQuery
	f.lastBroadLimit = limit
	f.mu.Unlock()
	if f.broadLogErr != nil {
		return nil, "", f.broadLogErr
	}
	f.record("loki:logs")
	return f.logs, "loki:logs", nil
}

func TestRegistryExtendsPresetsAndDefaultPreset(t *testing.T) {
	cfgDir := t.TempDir()
	presetsDir := filepath.Join(cfgDir, "presets")
	wsDir := filepath.Join(cfgDir, "workspaces")
	_ = os.MkdirAll(presetsDir, 0o755)
	_ = os.MkdirAll(wsDir, 0o755)

	basePreset := `
name: company-base
default: true
lookup:
  - id: entity_header
    db: default
    when: numeric
    sql: "SELECT id, entity_type, trace_id, customer_id FROM entities WHERE id = $1 LIMIT 1"
    params: ["id"]
    extract:
      entity_type: entity_type
      trace_id: trace_id
      customer_id: customer_id
queries:
  - id: customer_check
    db: default
    when: customer_id
    sql: "SELECT id, email FROM customers WHERE id = $1 LIMIT 1"
    params: ["customer_id"]
redis_prefixes: ["base:*"]
`
	childWS := `
name: orders
extends: company-base
match:
  entity_types: ["ORDER_PAY"]
  prefixes: ["ORD-"]
queries:
  - id: order_items
    db: billing
    sql: "SELECT id, status, error_message FROM order_items WHERE order_id = $1 LIMIT 5"
    params: ["id"]
k8s:
  deployments: ["order-api"]
redis_prefixes: ["order:*"]
`
	if err := os.WriteFile(filepath.Join(presetsDir, "company-base.yaml"), []byte(basePreset), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "orders.yaml"), []byte(childWS), 0o644); err != nil {
		t.Fatal(err)
	}

	reg, err := LoadRegistry(cfgDir, "")
	if err != nil {
		t.Fatalf("LoadRegistry failed: %v", err)
	}
	if reg.DefaultPreset() == nil || reg.DefaultPreset().Name != "company-base" {
		t.Fatalf("expected default preset company-base, got %+v", reg.DefaultPreset())
	}

	ws := reg.ResolveWorkspace("", "ORD-9001", "", nil)
	if ws == nil || ws.Name != "orders" {
		t.Fatalf("expected orders workspace via prefix match, got %+v", ws)
	}
	if len(ws.Lookup) != 1 || ws.Lookup[0].ID != "entity_header" {
		t.Fatalf("expected inherited lookup query, got %+v", ws.Lookup)
	}
	if len(ws.Queries) != 2 || ws.Queries[0].ID != "customer_check" || ws.Queries[1].ID != "order_items" {
		t.Fatalf("expected merged queries [customer_check, order_items], got %+v", ws.Queries)
	}
	if !slices.Equal(ws.RedisPrefixes, []string{"base:*", "order:*"}) {
		t.Fatalf("expected merged redis prefixes, got %v", ws.RedisPrefixes)
	}
}

func TestRegistryDetectsCircularExtends(t *testing.T) {
	cfgDir := t.TempDir()
	wsDir := filepath.Join(cfgDir, "workspaces")
	_ = os.MkdirAll(wsDir, 0o755)
	_ = os.WriteFile(filepath.Join(wsDir, "a.yaml"), []byte("name: a\nextends: b\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "b.yaml"), []byte("name: b\nextends: a\n"), 0o644)

	_, err := LoadRegistry(cfgDir, "")
	if err == nil || !strings.Contains(err.Error(), "circular extends") {
		t.Fatalf("expected circular extends error, got %v", err)
	}
}

func TestInvestigateLookupChainingAutoCorrelatesLogsAndZeroNoise(t *testing.T) {
	cfgDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(cfgDir, "presets"), 0o755)
	_ = os.MkdirAll(filepath.Join(cfgDir, "workspaces"), 0o755)

	base := `
name: base
default: true
lookup:
  - id: header
    db: default
    when: numeric
    sql: "SELECT id, kind, trace_id, customer_id FROM entities WHERE id = $1 LIMIT 1"
    params: ["id"]
    extract:
      entity_type: kind
      trace_id: trace_id
      customer_id: customer_id
`
	child := `
name: checkout
extends: base
match:
  entity_types: ["CHECKOUT"]
queries:
  - id: payment_rows
    db: billing
    when: customer_id
    sql: "SELECT id, error_message FROM payments WHERE customer_id = $1 LIMIT 5"
    params: ["customer_id"]
k8s:
  deployments: ["checkout-api"]
`
	_ = os.WriteFile(filepath.Join(cfgDir, "presets", "base.yaml"), []byte(base), 0o644)
	_ = os.WriteFile(filepath.Join(cfgDir, "workspaces", "checkout.yaml"), []byte(child), 0o644)

	reg, err := LoadRegistry(cfgDir, "")
	if err != nil {
		t.Fatal(err)
	}

	fb := &fakeBackend{
		env:  "staging",
		ns:   "staging-ns",
		caps: Capabilities{DB: true, K8s: true, Logs: true}, // RabbitMQ, Redis, Rundeck NOT configured
		queryHandler: func(dbAlias, sqlText string, args ...any) (*QueryResult, error) {
			if strings.Contains(sqlText, "FROM entities") {
				return &QueryResult{
					RowCount: 1,
					Provider: "direct:postgres:default",
					Rows: []map[string]any{{
						"id":          int64(42001),
						"kind":        "CHECKOUT",
						"trace_id":    "trc-998877",
						"customer_id": int64(777),
					}},
				}, nil
			}
			if dbAlias == "billing" {
				if len(args) != 1 || args[0] != int64(777) {
					t.Errorf("expected extracted customer_id=777, got %v", args)
				}
				return &QueryResult{
					RowCount: 1,
					Provider: "direct:postgres:billing",
					Rows:     []map[string]any{{"id": 1, "error_message": "card declined"}},
				}, nil
			}
			return &QueryResult{Provider: "direct:postgres:" + dbAlias}, nil
		},
		logs: []LogEntry{{App: "checkout-api", Level: "ERROR", Message: "context deadline exceeded calling payment-gateway"}},
	}

	eng := NewEngine(fb, reg)
	rep := eng.Investigate(context.Background(), "42001", "", false, nil)

	if rep.Workspace != "checkout" {
		t.Fatalf("expected auto-routed workspace checkout from lookup entity_type, got %q", rep.Workspace)
	}
	if rep.Context.TraceID != "trc-998877" || rep.Context.Vars["customer_id"] != "777" {
		t.Fatalf("expected extracted trace_id and customer_id, got %+v", rep.Context)
	}
	if !strings.Contains(fb.lastGrep, "42001") || !strings.Contains(fb.lastGrep, "trc-998877") {
		t.Fatalf("expected auto-correlated grep with both id and trace_id, got %q", fb.lastGrep)
	}
	// Zero-noise: RabbitMQ, Redis, Rundeck must not appear in stages when unconfigured.
	for _, st := range rep.Stages {
		if strings.Contains(st.Name, "RabbitMQ") || strings.Contains(st.Name, "Redis") || strings.Contains(st.Name, "Rundeck") {
			t.Fatalf("expected unconfigured provider stage skipped, got %q", st.Name)
		}
	}
	if rep.Verdict.Status != "CRITICAL" {
		t.Fatalf("expected CRITICAL verdict from DB error + timeout rule, got %+v", rep.Verdict)
	}
}

func TestInvestigateNoProvidersReturnsIncomplete(t *testing.T) {
	reg, _ := LoadRegistry("", "")
	fb := &fakeBackend{env: "default", caps: Capabilities{}}
	rep := NewEngine(fb, reg).Investigate(context.Background(), "12345", "", false, nil)
	if rep.Verdict.Status != "INCOMPLETE" || len(rep.Gaps) == 0 {
		t.Fatalf("expected INCOMPLETE with setup gap when no providers configured, got %+v", rep)
	}

	// Only Rundeck configured with empty rundeck_filter -> 0 stages run -> must still be INCOMPLETE, never HEALTHY.
	reg.Workspaces["orders"] = WorkspaceSpec{Name: "orders", Queries: []YAMLQuery{{ID: "q1", SQL: "SELECT 1"}}}
	fb2 := &fakeBackend{env: "default", caps: Capabilities{Rundeck: true}}
	rep2 := NewEngine(fb2, reg).Investigate(context.Background(), "12345", "orders", false, nil)
	if rep2.Verdict.Status != "INCOMPLETE" {
		t.Fatalf("expected INCOMPLETE when 0 stages executed, got %+v", rep2.Verdict)
	}
}

func TestEngineRecentLogRoutingAndFastPath(t *testing.T) {
	reg, err := LoadRegistry("", "")
	if err != nil {
		t.Fatal(err)
	}
	reg.Workspaces["orders"] = WorkspaceSpec{
		Name: "orders",
		K8s:  WorkspaceK8sConfig{Deployments: []string{"order-api"}},
		RecentQueries: []YAMLQuery{
			{ID: "latest_orders", DB: "default", SQL: "SELECT id FROM orders LIMIT 3"},
		},
	}

	t.Run("targeted_workspace_uses_k8s_and_recent_queries", func(t *testing.T) {
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging-ns",
			caps: Capabilities{DB: true, K8s: true, Logs: true, RabbitMQ: true},
			logs: []LogEntry{{App: "order-api", Level: "ERROR", Message: "context deadline exceeded"}},
		}
		rep := NewEngine(fb, reg).Recent(context.Background(), 15, "orders", "", "", 0, false)
		if fb.targetedCalls != 1 || fb.broadCalls != 0 {
			t.Fatalf("expected targeted K8s logs first, got targeted=%d broad=%d", fb.targetedCalls, fb.broadCalls)
		}
		if len(fb.querySQLs) != 1 {
			t.Fatalf("expected recent_queries executed, got %v", fb.querySQLs)
		}
		if rep.Verdict.Status != "CRITICAL" {
			t.Fatalf("expected CRITICAL from timeout rule, got %+v", rep.Verdict)
		}
	})

	t.Run("grep_fast_path_skips_health_and_sets_2000_tail", func(t *testing.T) {
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging-ns",
			caps: Capabilities{DB: true, K8s: true, Logs: true, RabbitMQ: true},
			logs: []LogEntry{{App: "order-api", Level: "INFO", Message: "matched keyword"}},
		}
		rep := NewEngine(fb, reg).Recent(context.Background(), 30, "", "order-api", "foo|bar", 0, true)
		if fb.lastTailPerPod != 2000 || !fb.lastPrevious {
			t.Fatalf("expected tail=2000 previous=true, got tail=%d prev=%v", fb.lastTailPerPod, fb.lastPrevious)
		}
		if len(rep.Stages) != 1 || rep.Stages[0].Name != "1. Recent Logs" {
			t.Fatalf("expected logs-only fast-path, got stages=%+v", rep.Stages)
		}
	})

	t.Run("general_without_workspace_uses_broad_search", func(t *testing.T) {
		fb := &fakeBackend{env: "staging", ns: "staging-ns", caps: Capabilities{Logs: true}}
		_ = NewEngine(fb, reg).Recent(context.Background(), 10, "", "", "", 0, false)
		if fb.broadCalls != 1 || fb.targetedCalls != 0 {
			t.Fatalf("expected broad search, got broad=%d targeted=%d", fb.broadCalls, fb.targetedCalls)
		}
	})
}

func TestEngineTraceNoLogsReturnsIncomplete(t *testing.T) {
	reg, _ := LoadRegistry("", "")
	fb := &fakeBackend{env: "staging", ns: "staging-ns", caps: Capabilities{Logs: true}}
	rep := NewEngine(fb, reg).Trace(context.Background(), "trc-missing-123", "", "", 180)
	if rep.Verdict.Status != "INCOMPLETE" {
		t.Fatalf("expected INCOMPLETE when no logs found, got %+v", rep.Verdict)
	}
}

func TestParseStageFilter(t *testing.T) {
	f, err := ParseStageFilter("db,k8s,logs")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Names(), []string{"db", "k8s"}) {
		t.Fatalf("unexpected filter names: %v", f.Names())
	}
	if _, err := ParseStageFilter("invalid_stage"); err == nil {
		t.Fatal("expected error for invalid stage")
	}
}

func TestGrepMatcherAndSQLClause(t *testing.T) {
	m := CompileGrepMatcher(`timeout\|refused`)
	if !m("Connection REFUSED") || !m("request timeout") || m("all ok") {
		t.Fatal("BRE alternation matcher failed")
	}
	sql := BuildSQLGrepClause(`alpha\|beta`)
	if sql != "(log ILIKE '%alpha%' OR log ILIKE '%beta%')" {
		t.Fatalf("unexpected SQL grep clause: %q", sql)
	}
}

func TestExtractRowError(t *testing.T) {
	if got := extractRowError(map[string]any{"error_message": "insufficient funds"}); got != "error_message=insufficient funds" {
		t.Fatalf("unexpected flat error: %q", got)
	}
	if got := extractRowError(map[string]any{"response_payload": `{"errorCode":"E502","message":"upstream failed"}`}); !strings.Contains(got, "E502") {
		t.Fatalf("unexpected json error: %q", got)
	}
	if got := extractRowError(map[string]any{"response_payload": `{"responseCode":"200","message":"ok"}`}); got != "" {
		t.Fatalf("expected success json ignored, got %q", got)
	}
}

func TestStrictYAMLKnownFieldsAndSurfaceLoadErrorGap(t *testing.T) {
	cfgDir := t.TempDir()
	wsDir := filepath.Join(cfgDir, "workspaces")
	_ = os.MkdirAll(wsDir, 0o755)
	brokenYAML := "name: legacy\nunknown_section:\n  deployments: [\"api\"]\n"
	if err := os.WriteFile(filepath.Join(wsDir, "legacy.yaml"), []byte(brokenYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	reg, err := LoadRegistry(cfgDir, "")
	if err == nil || !strings.Contains(err.Error(), "unknown_section") {
		t.Fatalf("expected strict KnownFields error mentioning unknown_section, got %v", err)
	}

	fb := &fakeBackend{env: "staging", ns: "staging", caps: Capabilities{K8s: true, Logs: true}}
	rep := NewEngine(fb, reg).Investigate(context.Background(), "12345", "", false, nil)
	if !slices.ContainsFunc(rep.Gaps, func(g Gap) bool {
		return g.Reason == "yaml_validation_errors" && strings.Contains(g.Hint, "unknown_section")
	}) {
		t.Fatalf("expected yaml_validation_errors gap surfaced to report, got gaps=%+v", rep.Gaps)
	}
}

func TestResolveQueryParamsTextSuffix(t *testing.T) {
	rctx := ResolvedContext{ID: "9001", Vars: map[string]string{"customer_id": "777"}}
	args := resolveQueryParams([]string{"id", "id_text", "customer_id", "customer_id_text"}, rctx)
	if args[0] != int64(9001) || args[1] != "9001" || args[2] != int64(777) || args[3] != "777" {
		t.Fatalf("unexpected resolved params: %#v", args)
	}
}

func TestInvestigateSkipsUnfilteredRabbitMQAndCapsFindings(t *testing.T) {
	reg, _ := LoadRegistry("", "")
	fb := &fakeBackend{env: "staging", ns: "staging", caps: Capabilities{RabbitMQ: true, K8s: true, Logs: true}}
	rep := NewEngine(fb, reg).Investigate(context.Background(), "12345", "", false, nil)
	for _, st := range rep.Stages {
		if strings.Contains(st.Name, "RabbitMQ") {
			t.Fatalf("expected generic check without rabbitmq_queues to skip RabbitMQ stage, got %+v", rep.Stages)
		}
	}

	// Explicit --only rabbit still runs RabbitMQ.
	only, _ := ParseStageFilter("rabbit")
	repOnly := NewEngine(fb, reg).Investigate(context.Background(), "12345", "", false, only)
	if len(repOnly.Stages) != 1 || !strings.Contains(repOnly.Stages[0].Name, "RabbitMQ") {
		t.Fatalf("expected --only rabbit to run RabbitMQ stage, got %+v", repOnly.Stages)
	}
}

func TestEngineRecentGrepEmptyReturnsIncompleteWithScannedPods(t *testing.T) {
	reg, _ := LoadRegistry("", "")
	recentStart := time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339)
	fb := &fakeBackend{
		env:  "staging",
		ns:   "staging",
		caps: Capabilities{K8s: true, Logs: true},
		logs: nil,
		pods: []K8sPodInfo{
			{Name: "payments-api-abc", Phase: "Running", Ready: true, StartedAt: recentStart, Age: "2m"},
		},
	}
	rep := NewEngine(fb, reg).Recent(context.Background(), 60, "", "payments-api", "missing-trace-uuid", 500, false)
	if rep.Verdict.Status != "INCOMPLETE" {
		t.Fatalf("expected INCOMPLETE verdict for 0-match recent --grep, got %+v", rep.Verdict)
	}
	if !slices.ContainsFunc(rep.Gaps, func(g Gap) bool {
		return g.Reason == "no_logs_found" && strings.Contains(g.Hint, "possible restart/deploy")
	}) {
		t.Fatalf("expected no_logs_found gap mentioning recent pod start, got gaps=%+v", rep.Gaps)
	}
	if len(rep.Stages) == 0 || rep.Stages[0].Data["scanned_pods"] == nil {
		t.Fatalf("expected scanned_pods in stage data, got %+v", rep.Stages)
	}
}

func TestEngineRecentCatchesInfoLevelRuleMatchAndIncludesSample(t *testing.T) {
	reg, _ := LoadRegistry("", "")

	t.Run("info_level_downstream_rejection_caught", func(t *testing.T) {
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{K8s: true, Logs: true},
			logs: []LogEntry{
				{Timestamp: "2026-12-19T07:03:25Z", Pod: "pay-api-1", Level: "INFO", Message: `gateway response={"errorCode":"ERR-99","message":"rejected"}`},
			},
		}
		rep := NewEngine(fb, reg).Recent(context.Background(), 20, "", "pay-api", "", 120, false)
		if rep.Verdict.Status != "CRITICAL" {
			t.Fatalf("expected CRITICAL verdict for INFO log matching downstream rule, got %+v", rep.Verdict)
		}
		if len(rep.Timeline) == 0 {
			t.Fatal("expected rule-matched INFO log in timeline")
		}
	})

	t.Run("app_without_alerts_returns_recent_sample", func(t *testing.T) {
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{K8s: true, Logs: true},
			logs: []LogEntry{
				{Timestamp: "2026-12-19T07:01:00Z", Pod: "pay-api-1", Level: "INFO", Message: "health check ok"},
				{Timestamp: "2026-12-19T07:02:00Z", Pod: "pay-api-1", Level: "INFO", Message: "processed batch 12"},
			},
		}
		rep := NewEngine(fb, reg).Recent(context.Background(), 20, "", "pay-api", "", 120, false)
		if rep.Verdict.Status != "HEALTHY" {
			t.Fatalf("expected HEALTHY verdict, got %+v", rep.Verdict)
		}
		if len(rep.Stages) == 0 || rep.Stages[0].Data["recent_sample"] == nil {
			t.Fatalf("expected recent_sample when app has non-alert logs, got %+v", rep.Stages)
		}
	})
}

func TestInvestigateSkipsUnfilteredK8sAndCapsFindings(t *testing.T) {
	reg, _ := LoadRegistry("", "")
	unhealthy := make([]K8sDeployInfo, 15)
	for i := range unhealthy {
		unhealthy[i] = K8sDeployInfo{Name: "svc-" + string(rune('a'+i)), Desired: 1, Ready: 0}
	}
	fb := &fakeBackend{
		env:     "staging",
		ns:      "staging",
		caps:    Capabilities{K8s: true, Logs: true},
		deploys: unhealthy,
	}

	// Generic check without workspace targets skips cluster-wide K8s health scan.
	rep := NewEngine(fb, reg).Investigate(context.Background(), "12345", "", false, nil)
	if len(rep.Findings) != 0 {
		t.Fatalf("expected 0 K8s findings on unfiltered generic check, got %d: %+v", len(rep.Findings), rep.Findings)
	}

	// Explicit --only k8s runs K8s health scan and caps findings at 10 + 1 summary.
	only, _ := ParseStageFilter("k8s")
	repOnly := NewEngine(fb, reg).Investigate(context.Background(), "12345", "", false, only)
	if len(repOnly.Findings) != 11 {
		t.Fatalf("expected 11 capped K8s findings (10 + 1 summary), got %d", len(repOnly.Findings))
	}
}

func TestClusterLogsNormalizesLeadingTimestampsAndUUIDs(t *testing.T) {
	logs := []LogEntry{
		{App: "api", Message: "2026-12-19 10:01:02.123 [req=4f8fe084-c01f-4723-8bfb-a9c54eca361d] ERROR db connection timeout order=990011"},
		{App: "api", Message: "2026-12-19 10:02:15.987 [req=11111111-2222-3333-4444-555555555555] ERROR db connection timeout order=990022"},
		{App: "api", Message: "2026-12-19 10:03:44.001 [req=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee] ERROR db connection timeout order=990033"},
	}
	clusters, _, _ := clusterLogs(logs)
	if len(clusters) != 1 || clusters[0]["count"] != 3 {
		t.Fatalf("expected 3 identical errors with different timestamps/UUIDs grouped into 1 cluster (count=3), got %+v", clusters)
	}
}

func TestEngineK8sDeepDiagnosticsAndRedisPubSubStreams(t *testing.T) {
	reg, _ := LoadRegistry("", "")
	reg.Workspaces["payments"] = WorkspaceSpec{
		Name:          "payments",
		Match:         WorkspaceMatch{Prefixes: []string{"PAY-"}},
		K8s:           WorkspaceK8sConfig{Deployments: []string{"pay-api"}},
		RedisChannels: []string{"EXPORT_EVENTS"},
		RedisStreams:  []string{"orders:stream"},
	}
	fb := &fakeBackend{
		env:  "staging",
		ns:   "staging",
		caps: Capabilities{K8s: true, Redis: true, Logs: true},
		deploys: []K8sDeployInfo{
			{Name: "pay-api", Desired: 1, Ready: 1},
		},
		pods: []K8sPodInfo{
			{Name: "pay-api-crash", Phase: "Running", Ready: false, Restarts: 4, Reason: "CrashLoopBackOff", LastTerminated: "OOMKilled (exit 137)"},
			{Name: "pay-api-recovered", Phase: "Running", Ready: true, Restarts: 1, LastTerminated: "OOMKilled (exit 137)"},
		},
		k8sEvents: []K8sEventInfo{
			{Object: "Pod/pay-api-crash", Reason: "BackOff", Message: "Back-off restarting failed container", Count: 5},
		},
		emptyEndpoints: []string{"pay-api-svc"},
		redisChannels: []RedisChannelInfo{
			{Name: "EXPORT_EVENTS", Subscribers: 0},
		},
		redisStreams: []RedisStreamInfo{
			{
				Name:   "orders:stream",
				Exists: true,
				Length: 120,
				Groups: []RedisStreamGroupInfo{
					{Name: "workers", Consumers: 0, Pending: 15, Lag: 40},
				},
			},
		},
	}

	rep := NewEngine(fb, reg).Investigate(context.Background(), "PAY-100", "", false, nil)
	if rep.Verdict.Status != "CRITICAL" {
		t.Fatalf("expected CRITICAL verdict, got %+v", rep.Verdict)
	}
	wantCats := map[string]bool{
		"K8S_POD":      false,
		"K8S_ENDPOINT": false,
		"K8S_EVENT":    false,
		"REDIS_PUBSUB": false,
		"REDIS_STREAM": false,
	}
	for _, f := range rep.Findings {
		if _, ok := wantCats[f.Category]; ok {
			wantCats[f.Category] = true
		}
	}
	for cat, seen := range wantCats {
		if !seen {
			t.Fatalf("expected finding category %s, got findings=%+v", cat, rep.Findings)
		}
	}
}

func TestResolveWorkspaceWithReason(t *testing.T) {
	reg, _ := LoadRegistry("", "")
	reg.Workspaces["billing"] = WorkspaceSpec{
		Name: "billing",
		Match: WorkspaceMatch{
			Prefixes:    []string{"INV-"},
			EntityTypes: []string{"INVOICE"},
			Apps:        []string{"billing-api"},
		},
	}
	if ws, reason := reg.ResolveWorkspaceWithReason("", "INV-99", "", nil); ws == nil || ws.Name != "billing" || reason != "prefix:INV-" {
		t.Fatalf("expected prefix match, got ws=%v reason=%q", ws, reason)
	}
	if ws, reason := reg.ResolveWorkspaceWithReason("", "", "INVOICE_PAY", nil); ws == nil || reason != "entity_type:INVOICE" {
		t.Fatalf("expected entity_type match, got ws=%v reason=%q", ws, reason)
	}
	if ws, reason := reg.ResolveWorkspaceWithReason("", "", "", []string{"prod-billing-api"}); ws == nil || reason != "app:billing-api" {
		t.Fatalf("expected app match, got ws=%v reason=%q", ws, reason)
	}
	if ws, reason := reg.ResolveWorkspaceWithReason("", "UNKNOWN-1", "", nil); ws != nil || reason != "" {
		t.Fatalf("expected no match, got ws=%v reason=%q", ws, reason)
	}
}

func TestMultiAppTraceAndRecentSelectsLatestRelevantLogs(t *testing.T) {
	reg, _ := LoadRegistry("", "")

	t.Run("trace_with_multi_app_uses_targeted_k8s_logs", func(t *testing.T) {
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{K8s: true, Logs: true},
			logs: []LogEntry{{Timestamp: "2026-12-21T02:25:18Z", Pod: "pichu-1", Level: "ERROR", Message: "trc-123 failed"}},
		}
		rep := NewEngine(fb, reg).Trace(context.Background(), "trc-123", "", "pichu, pachirisu, pichu", 60)
		if fb.targetedCalls != 1 || fb.broadCalls != 0 {
			t.Fatalf("expected targeted K8s log fetch for trace --app, got targeted=%d broad=%d", fb.targetedCalls, fb.broadCalls)
		}
		if len(fb.lastTargets) != 2 || fb.lastTargets[0].Deployment != "pichu" || fb.lastTargets[1].Deployment != "pachirisu" {
			t.Fatalf("unexpected targets: %+v", fb.lastTargets)
		}
		if len(rep.Timeline) != 1 {
			t.Fatalf("expected 1 timeline entry, got %d", len(rep.Timeline))
		}
	})

	t.Run("recent_with_multi_app_and_many_logs_picks_newest_errors", func(t *testing.T) {
		logs := make([]LogEntry, 40)
		for i := range logs {
			lvl := "INFO"
			msg := "routine line"
			if i == 0 || i == 39 {
				lvl = "ERROR"
				msg = "failure at index"
			}
			logs[i] = LogEntry{Timestamp: "2026-12-21T02:00:00Z", Pod: "svc-1", Level: lvl, Message: msg}
		}
		logs[39].Message = "latest critical failure"
		fb := &fakeBackend{env: "staging", ns: "staging", caps: Capabilities{K8s: true, Logs: true}, logs: logs}
		rep := NewEngine(fb, reg).Recent(context.Background(), 30, "", "svc-a,svc-b", "failure|routine", 500, false)
		if len(fb.lastTargets) != 2 || fb.lastTargets[0].Deployment != "svc-a" || fb.lastTargets[1].Deployment != "svc-b" {
			t.Fatalf("expected 2 targets for comma-separated --app, got %+v", fb.lastTargets)
		}
		if len(rep.Timeline) == 0 || rep.Timeline[len(rep.Timeline)-1].Event != "latest critical failure" {
			t.Fatalf("expected newest error preserved in timeline, got %+v", rep.Timeline)
		}
	})
}

func TestWorkspaceQueriesSkipEmptyParamsOnTraceMiss(t *testing.T) {
	reg, _ := LoadRegistry("", "")
	reg.Workspaces["billing"] = WorkspaceSpec{
		Name: "billing",
		Queries: []YAMLQuery{{
			ID:     "tx_by_task",
			DB:     "billing",
			SQL:    "SELECT id FROM tx WHERE task_id = $1 LIMIT 5",
			Params: []string{"task_id"},
		}},
	}
	fb := &fakeBackend{env: "staging", ns: "staging", caps: Capabilities{DB: true, Logs: true}}
	rep := NewEngine(fb, reg).Trace(context.Background(), "a96e24c7-1e35-49e4-ad74-a8025b0c2ce5", "billing", "", 60)
	if len(fb.querySQLs) != 0 {
		t.Fatalf("expected query with empty param skipped, got executed=%v", fb.querySQLs)
	}
	for _, g := range rep.Gaps {
		if g.Reason == "query_errors" {
			t.Fatalf("expected no query_errors gap when param is empty, got %+v", g)
		}
	}
}

func TestUnfilteredProbesIgnoreSucceededPodsAndCompactLargeData(t *testing.T) {
	reg, _ := LoadRegistry("", "")
	deploys := make([]K8sDeployInfo, 40)
	pods := make([]K8sPodInfo, 40)
	queues := make([]RabbitQueueInfo, 40)
	for i := range 40 {
		deploys[i] = K8sDeployInfo{Name: "svc-" + string(rune('a'+i%26)), Desired: 1, Ready: 1}
		pods[i] = K8sPodInfo{Name: "pod-" + string(rune('a'+i%26)), Phase: "Running", Ready: true}
		queues[i] = RabbitQueueInfo{Name: "q-" + string(rune('a'+i%26)), Consumers: 1, MessagesReady: 0}
	}
	// Completed CronJob pod (phase=Succeeded, ready=false) must NOT trigger a finding.
	pods[0] = K8sPodInfo{Name: "cron-job-1", Phase: "Succeeded", Ready: false}
	// One real unhealthy pod + one stuck queue to verify problem items are preserved.
	pods[1] = K8sPodInfo{Name: "api-crash", Phase: "Running", Ready: false, Reason: "CrashLoopBackOff"}
	queues[0] = RabbitQueueInfo{Name: "orders.dlq", Consumers: 0, MessagesReady: 3}

	fb := &fakeBackend{
		env:     "staging",
		ns:      "staging",
		caps:    Capabilities{K8s: true, RabbitMQ: true, Logs: true},
		deploys: deploys,
		pods:    pods,
		queues:  queues,
	}
	rep := NewEngine(fb, reg).Recent(context.Background(), 10, "", "", "", 10, false)
	for _, f := range rep.Findings {
		if strings.Contains(f.Message, "cron-job-1") {
			t.Fatalf("expected Succeeded CronJob pod ignored, got finding %+v", f)
		}
	}
	for _, st := range rep.Stages {
		switch st.Name {
		case "3. RabbitMQ Queues":
			if st.Data["healthy_queues"] != 39 {
				t.Fatalf("expected healthy_queues=39, got %+v", st.Data)
			}
			qs, _ := st.Data["queues"].([]RabbitQueueInfo)
			if len(qs) != 1 || qs[0].Name != "orders.dlq" {
				t.Fatalf("expected only 1 problem queue in unfiltered data, got %+v", qs)
			}
		case "6. Kubernetes & Logs":
			if st.Data["healthy_pods"] != 39 || st.Data["healthy_deployments"] != 40 {
				t.Fatalf("expected healthy_pods=39 healthy_deployments=40, got %+v", st.Data)
			}
			ps, _ := st.Data["pods"].([]K8sPodInfo)
			if len(ps) != 1 || ps[0].Name != "api-crash" {
				t.Fatalf("expected only 1 problem pod in unfiltered data, got %+v", ps)
			}
		}
	}
}

func TestDownstreamRuleExcludesSuccessCodesAndIncludesProof(t *testing.T) {
	reg, err := LoadRegistry("", "")
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}

	t.Run("success_code_va_00_not_flagged", func(t *testing.T) {
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{K8s: true, Logs: true},
			logs: []LogEntry{
				{Timestamp: "2026-12-21T03:38:06Z", Pod: "pay-api-1", Level: "INFO", Message: `{"code":200,"data":{"errorCode":"VA-00","responseCode":"00","responseMessage":"Transaction Successfully"}}`},
				{Timestamp: "2026-12-21T03:38:06Z", Pod: "pay-api-1", Level: "INFO", Message: `{"response":"{\"response\":{\"errorCode\":\"VA-00\",\"responseCode\":\"00\"}}"}`},
				{Timestamp: "2026-12-21T03:38:07Z", Pod: "pay-api-1", Level: "INFO", Message: `{"error_code":"OK","status":200}`},
			},
		}
		rep := NewEngine(fb, reg).Recent(context.Background(), 60, "", "pay-api", "VA-00|OK", 500, false)
		for _, f := range rep.Findings {
			if f.Category == "DOWNSTREAM" {
				t.Fatalf("expected success errorCode not flagged as DOWNSTREAM, got %+v", f)
			}
		}
	})

	t.Run("real_rejection_includes_proof_and_stays_in_timeline", func(t *testing.T) {
		logs := make([]LogEntry, 25)
		logs[0] = LogEntry{Timestamp: "2026-12-21T03:01:41Z", Pod: "pay-api-1", Level: "INFO", Message: `{"response":"{\"response\":{\"errorCode\":\"VA-14\",\"responseCode\":\"14\",\"responseMessage\":\"Mismatch\"}}"}`}
		for i := 1; i < len(logs); i++ {
			logs[i] = LogEntry{Timestamp: "2026-12-21T03:02:00Z", Pod: "pay-api-1", Level: "INFO", Message: "routine notification line"}
		}
		fb := &fakeBackend{env: "staging", ns: "staging", caps: Capabilities{K8s: true, Logs: true}, logs: logs}
		rep := NewEngine(fb, reg).Recent(context.Background(), 60, "", "pay-api", "routine|VA-14", 500, false)
		if rep.Verdict.Status != "CRITICAL" {
			t.Fatalf("expected CRITICAL verdict, got %+v", rep.Verdict)
		}
		foundProof := false
		for _, f := range rep.Findings {
			if f.Category == "DOWNSTREAM" && strings.Contains(f.Message, "rule=downstream_rejection") && strings.Contains(f.Message, "source=pay-api-1") && strings.Contains(f.Message, "VA-14") {
				foundProof = true
			}
		}
		if !foundProof {
			t.Fatalf("expected finding with rule/source/match proof, got %+v", rep.Findings)
		}
		inTimeline := slices.ContainsFunc(rep.Timeline, func(ev TimelineEvent) bool { return strings.Contains(ev.Event, "VA-14") })
		if !inTimeline {
			t.Fatalf("expected rule-matched log prioritized into timeline, got %+v", rep.Timeline)
		}
	})

	t.Run("mixed_batch_success_and_error_still_flagged", func(t *testing.T) {
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{K8s: true, Logs: true},
			logs: []LogEntry{{Timestamp: "2026-12-21T03:10:00Z", Pod: "pay-api-1", Level: "INFO", Message: `[{"errorCode":"VA-00"},{"errorCode":"VA-14"}]`}},
		}
		rep := NewEngine(fb, reg).Recent(context.Background(), 60, "", "pay-api", "VA-", 500, false)
		if rep.Verdict.Status != "CRITICAL" {
			t.Fatalf("expected CRITICAL verdict on mixed batch line, got %+v", rep.Verdict)
		}
	})
}

func TestGenericCheckZeroEvidenceIsIncompleteAndTailHintOnZeroGrep(t *testing.T) {
	reg, _ := LoadRegistry("", "")

	t.Run("generic_check_zero_evidence_incomplete", func(t *testing.T) {
		fb := &fakeBackend{env: "staging", ns: "staging", caps: Capabilities{Logs: true}}
		rep := NewEngine(fb, reg).Investigate(context.Background(), "001201004697301", "", false, nil)
		if rep.Verdict.Status != "INCOMPLETE" {
			t.Fatalf("expected INCOMPLETE verdict when no workspace matched and 0 evidence found, got %+v", rep.Verdict)
		}
	})

	t.Run("small_explicit_tail_with_zero_grep_adds_hint", func(t *testing.T) {
		fb := &fakeBackend{env: "staging", ns: "staging", caps: Capabilities{K8s: true, Logs: true}}
		rep := NewEngine(fb, reg).Recent(context.Background(), 60, "", "pay-api", "001201004697301", 60, false)
		hasHint := slices.ContainsFunc(rep.Gaps, func(g Gap) bool {
			return g.Reason == "no_logs_found" && strings.Contains(g.Hint, "--tail 60 only scanned the last 60 raw lines")
		})
		if !hasHint {
			t.Fatalf("expected --tail hint in no_logs_found gap, got %+v", rep.Gaps)
		}
	})
}

func TestNoMatchingPodsGapAndDynamicWindowHintsAndBroadTail(t *testing.T) {
	reg, _ := LoadRegistry("", "")

	t.Run("recent_grep_missing_app_reports_no_matching_pods", func(t *testing.T) {
		fb := &fakeBackend{env: "staging", ns: "app-staging", caps: Capabilities{K8s: true, Logs: true}, noPods: true}
		rep := NewEngine(fb, reg).Recent(context.Background(), 60, "", "nonexistent-svc", "err", 0, false)
		if rep.Verdict.Status != "INCOMPLETE" {
			t.Fatalf("expected INCOMPLETE verdict, got %+v", rep.Verdict)
		}
		if !slices.ContainsFunc(rep.Gaps, func(g Gap) bool {
			return g.Reason == "no_matching_pods" && strings.Contains(g.Hint, "nonexistent-svc") && strings.Contains(g.Hint, "app-staging")
		}) {
			t.Fatalf("expected no_matching_pods gap with app and namespace, got %+v", rep.Gaps)
		}
	})

	t.Run("recent_without_grep_missing_app_reports_no_matching_pods", func(t *testing.T) {
		fb := &fakeBackend{env: "staging", ns: "app-staging", caps: Capabilities{K8s: true, Logs: true}, noPods: true}
		rep := NewEngine(fb, reg).Recent(context.Background(), 10, "", "nonexistent-svc", "", 0, false)
		if rep.Verdict.Status != "INCOMPLETE" || !slices.ContainsFunc(rep.Gaps, func(g Gap) bool { return g.Reason == "no_matching_pods" }) {
			t.Fatalf("expected INCOMPLETE + no_matching_pods, got verdict=%+v gaps=%+v", rep.Verdict, rep.Gaps)
		}
	})

	t.Run("trace_missing_app_reports_no_matching_pods", func(t *testing.T) {
		fb := &fakeBackend{env: "staging", ns: "app-staging", caps: Capabilities{K8s: true, Logs: true}, noPods: true}
		rep := NewEngine(fb, reg).Trace(context.Background(), "trc-404", "", "nonexistent-svc", 1440)
		if rep.Verdict.Status != "INCOMPLETE" || !slices.ContainsFunc(rep.Gaps, func(g Gap) bool { return g.Reason == "no_matching_pods" }) {
			t.Fatalf("expected INCOMPLETE + no_matching_pods on trace, got verdict=%+v gaps=%+v", rep.Verdict, rep.Gaps)
		}
	})

	t.Run("trace_30d_does_not_suggest_narrower_window", func(t *testing.T) {
		fb := &fakeBackend{env: "prod", ns: "prod", caps: Capabilities{Logs: true}}
		rep := NewEngine(fb, reg).Trace(context.Background(), "trc-old", "", "", 30*24*60)
		if strings.Contains(rep.Verdict.Summary, "--last 24h") || strings.Contains(rep.Verdict.Summary, "--last 7d") {
			t.Fatalf("expected 30d verdict not to suggest narrower 24h/7d window, got %q", rep.Verdict.Summary)
		}
		if !strings.Contains(rep.Verdict.Summary, "already searched >=7d") {
			t.Fatalf("expected >=7d advice in verdict, got %q", rep.Verdict.Summary)
		}
	})

	t.Run("recent_broad_search_honors_explicit_tail", func(t *testing.T) {
		fb := &fakeBackend{env: "prod", ns: "prod", caps: Capabilities{Logs: true}}
		_ = NewEngine(fb, reg).Recent(context.Background(), 60, "", "", "timeout", 5, false)
		if fb.lastBroadLimit != 5 {
			t.Fatalf("expected BroadLogSearch limit=5 for --tail 5, got %d", fb.lastBroadLimit)
		}
	})
}

func TestTraceAppsRuleSnippetAndWorkspaceDBDeduplication(t *testing.T) {
	reg, _ := LoadRegistry("", "")

	t.Run("trace_populates_apps_and_prefers_pod_in_timeline", func(t *testing.T) {
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{Logs: true},
			logs: []LogEntry{
				{Timestamp: "2026-12-22T02:51:28Z", App: "billing-worker", Pod: "billing-worker-74d5cb75dd-rb8cj", Level: "ERROR", Message: "rpc error: code = Internal"},
				{Timestamp: "2026-12-22T02:51:29Z", Pod: "gateway-1", Level: "INFO", Message: "finished"},
			},
		}
		rep := NewEngine(fb, reg).Trace(context.Background(), "trc-123", "", "", 180)
		if !slices.Equal(rep.Context.Apps, []string{"billing-worker", "gateway-1"}) {
			t.Fatalf("unexpected Context.Apps: %v", rep.Context.Apps)
		}
		if len(rep.Stages) == 0 || !strings.Contains(rep.Stages[0].Summary, "across 2 app(s)") {
			t.Fatalf("expected 'across 2 app(s)' in trace summary, got %+v", rep.Stages)
		}
		if len(rep.Timeline) == 0 || rep.Timeline[0].Source != "billing-worker-74d5cb75dd-rb8cj" {
			t.Fatalf("expected exact pod name in timeline source, got %+v", rep.Timeline)
		}
	})

	t.Run("rule_match_snippet_unescapes_quotes", func(t *testing.T) {
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{K8s: true, Logs: true},
			logs: []LogEntry{{Timestamp: "2026-12-22T02:51:28Z", Pod: "pay-api-1", Level: "INFO", Message: `{"response":"{\"response\":{\"errorCode\":\"ES-005\"}}"}`}},
		}
		rep := NewEngine(fb, reg).Recent(context.Background(), 60, "", "pay-api", "ES-005", 500, false)
		want := `match='"errorCode":"ES-005"'`
		if !slices.ContainsFunc(rep.Findings, func(f Finding) bool { return f.Category == "DOWNSTREAM" && strings.Contains(f.Message, want) }) {
			t.Fatalf("expected clean match snippet %s in findings, got %+v", want, rep.Findings)
		}
	})

	t.Run("trace_zero_logs_verdict_hints_app_when_unset", func(t *testing.T) {
		fb := &fakeBackend{env: "staging", ns: "staging", caps: Capabilities{Logs: true}}
		repNoApp := NewEngine(fb, reg).Trace(context.Background(), "trc-missing", "", "", 7*24*60)
		if !strings.Contains(repNoApp.Verdict.Summary, "--app <deployment>") {
			t.Fatalf("expected --app hint in verdict when no --app passed, got %q", repNoApp.Verdict.Summary)
		}
		repWithApp := NewEngine(fb, reg).Trace(context.Background(), "trc-missing", "", "billing-worker", 24*60)
		if strings.Contains(repWithApp.Verdict.Summary, "--app <deployment>") {
			t.Fatalf("did not expect --app hint when --app was already provided, got %q", repWithApp.Verdict.Summary)
		}
	})

	t.Run("workspace_db_deduplicates_identical_row_errors", func(t *testing.T) {
		wsReg := &Registry{
			Workspaces: map[string]WorkspaceSpec{
				"payments": {
					Name: "payments",
					Queries: []YAMLQuery{{
						ID:     "tx_rows",
						DB:     "default",
						SQL:    "SELECT id, error_message FROM tx WHERE task_id = $1",
						Params: []string{"task_id"},
					}},
				},
			},
		}
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{DB: true},
			queryHandler: func(_, _ string, _ ...any) (*QueryResult, error) {
				return &QueryResult{
					Provider: "direct:postgres:app",
					RowCount: 3,
					Rows: []map[string]any{
						{"id": 1, "error_message": "Duplicate External ID"},
						{"id": 2, "error_message": "Duplicate External ID"},
						{"id": 3, "error_message": "Insufficient Balance"},
					},
				}, nil
			},
		}
		rep := NewEngine(fb, wsReg).Investigate(context.Background(), "12345", "payments", false, nil)
		var dbFindings []string
		for _, f := range rep.Findings {
			if f.Category == "WORKSPACE_DB" {
				dbFindings = append(dbFindings, f.Message)
			}
		}
		want := []string{
			"payments.tx_rows: error_message=Duplicate External ID (2 rows)",
			"payments.tx_rows: error_message=Insufficient Balance",
		}
		if !slices.Equal(dbFindings, want) {
			t.Fatalf("got WORKSPACE_DB findings %v, want %v", dbFindings, want)
		}
	})

	t.Run("workspace_db_fails_fast_per_unreachable_db_alias", func(t *testing.T) {
		wsReg := &Registry{
			Workspaces: map[string]WorkspaceSpec{
				"payments": {
					Name: "payments",
					Queries: []YAMLQuery{
						{ID: "q1", DB: "default", SQL: "SELECT 1 WHERE id = $1", Params: []string{"task_id"}},
						{ID: "q2", DB: "default", SQL: "SELECT 2 WHERE id = $1", Params: []string{"task_id"}},
						{ID: "q3", DB: "default", SQL: "SELECT 3 WHERE id = $1", Params: []string{"task_id"}},
						{ID: "q_other", DB: "audit", SQL: "SELECT 4 WHERE id = $1", Params: []string{"task_id"}},
					},
				},
			},
		}
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{DB: true},
			queryHandler: func(dbAlias, _ string, _ ...any) (*QueryResult, error) {
				if dbAlias == "default" {
					return nil, errors.New("failed to connect to `database=app`: dial error: timeout: context deadline exceeded")
				}
				return &QueryResult{Provider: "direct:postgres:audit", RowCount: 0}, nil
			},
		}
		rep := NewEngine(fb, wsReg).Investigate(context.Background(), "12345", "payments", false, nil)
		// Only q1 (on default) + q_other (on audit) should execute; q2 & q3 skipped on unreachable default DB.
		if len(fb.querySQLs) != 2 {
			t.Fatalf("expected 2 DB executions (1 on unreachable default + 1 on audit), got %d: %v", len(fb.querySQLs), fb.querySQLs)
		}
		if !slices.ContainsFunc(rep.Gaps, func(g Gap) bool {
			return g.Probe == "workspace.payments" && g.Reason == "unreachable" && strings.Contains(g.Hint, "skipped 2 remaining")
		}) {
			t.Fatalf("expected unreachable gap with skipped count, got %+v", rep.Gaps)
		}
	})

	t.Run("workspace_db_sql_error_still_runs_remaining_and_reports_query_errors", func(t *testing.T) {
		wsReg := &Registry{
			Workspaces: map[string]WorkspaceSpec{
				"payments": {
					Name: "payments",
					Queries: []YAMLQuery{
						{ID: "bad_sql", DB: "default", SQL: "SELECT * FROM missing WHERE id = $1", Params: []string{"task_id"}},
						{ID: "next_sql", DB: "default", SQL: "SELECT * FROM other WHERE id = $1", Params: []string{"task_id"}},
					},
				},
			},
		}
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{DB: true},
			queryHandler: func(_, _ string, _ ...any) (*QueryResult, error) {
				return nil, errors.New(`ERROR: relation "missing" does not exist (SQLSTATE 42P01)`)
			},
		}
		rep := NewEngine(fb, wsReg).Investigate(context.Background(), "12345", "payments", false, nil)
		if len(fb.querySQLs) != 2 {
			t.Fatalf("expected SQL error NOT to short-circuit subsequent queries, got %d executions", len(fb.querySQLs))
		}
		if !slices.ContainsFunc(rep.Gaps, func(g Gap) bool { return g.Probe == "workspace.payments" && g.Reason == "query_errors" }) {
			t.Fatalf("expected query_errors gap for SQLSTATE error, got %+v", rep.Gaps)
		}
	})

	t.Run("json_response_ignores_prefixed_zero_success_codes", func(t *testing.T) {
		okRow := map[string]any{
			"response": map[string]any{
				"response": map[string]any{
					"errorCode":       "PAY-00",
					"responseCode":    "00",
					"responseMessage": "Approved or Completed Successfully",
				},
			},
		}
		if got := extractRowError(okRow); got != "" {
			t.Fatalf("expected prefixed zero errorCode PAY-00 ignored, got %q", got)
		}
		failRow := map[string]any{
			"response": map[string]any{
				"response": map[string]any{
					"errorCode":       "GW-999",
					"responseCode":    "99",
					"responseMessage": "Invalid ExternalId",
				},
			},
		}
		if got := extractRowError(failRow); !strings.Contains(got, "GW-999") || !strings.Contains(got, "Invalid ExternalId") {
			t.Fatalf("expected GW-999 error extracted, got %q", got)
		}
	})

	t.Run("trace_summary_counts_only_apps_with_matched_logs", func(t *testing.T) {
		fbMatch := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{K8s: true, Logs: true},
			logs: []LogEntry{{Timestamp: "2026-12-23T02:29:00Z", App: "svc-a", Pod: "svc-a-1", Level: "ERROR", Message: "boom"}},
		}
		rep := NewEngine(fbMatch, reg).Trace(context.Background(), "trc-1", "", "svc-a,svc-b,svc-c", 60)
		if len(rep.Context.Apps) != 3 {
			t.Fatalf("expected Context.Apps to retain explicit apps, got %v", rep.Context.Apps)
		}
		if len(rep.Stages) == 0 || !strings.Contains(rep.Stages[0].Summary, "1 log entries across 1 app(s)") {
			t.Fatalf("expected summary to count only 1 matched app, got %+v", rep.Stages)
		}

		fbEmpty := &fakeBackend{env: "staging", ns: "staging", caps: Capabilities{K8s: true, Logs: true}}
		repEmpty := NewEngine(fbEmpty, reg).Trace(context.Background(), "trc-2", "", "svc-a,svc-b", 60)
		if len(repEmpty.Stages) == 0 || !strings.Contains(repEmpty.Stages[0].Summary, "0 log entries across 0 app(s)") {
			t.Fatalf("expected 0 matched apps when no logs found, got %+v", repEmpty.Stages)
		}
	})
}

func TestNormalizeEntityInputAndCorrelationGrep(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "hex_short_hash_lower", raw: "4f8fe084", want: "4f8fe084"},
		{name: "hex_short_hash_a96", raw: "a96e24c7", want: "a96e24c7"},
		{name: "hex_short_hash_upper", raw: "F4A943AB", want: "F4A943AB"},
		{name: "hex_leading_letter_digits", raw: "a1234567", want: "a1234567"},
		{name: "uuid_unchanged", raw: "550e8400-e29b-41d4-a716-446655440000", want: "550e8400-e29b-41d4-a716-446655440000"},
		{name: "pure_digits", raw: "20948750", want: "20948750"},
		{name: "prefixed_numeric_code", raw: "ORD20948750", want: "20948750"},
		{name: "prefixed_numeric_with_dash_suffix", raw: "INV20957675-1", want: "20957675"},
		{name: "prefixed_separator_numeric", raw: "TXN-001234", want: "001234"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeEntityInput(tc.raw); got != tc.want {
				t.Fatalf("normalizeEntityInput(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}

	t.Run("correlation_grep_skips_short_derived_tokens", func(t *testing.T) {
		got := buildCorrelationGrep(ResolvedContext{
			RawInput: "4f8fe084",
			ID:       "4",
			TraceID:  "trc-998877",
			Vars:     map[string]string{"process_id": "12", "external_id": "EXT-999"},
		})
		if got != "4f8fe084|trc-998877|EXT-999" {
			t.Fatalf("unexpected correlation grep: %q", got)
		}
	})

	t.Run("hex_id_does_not_match_numeric_query", func(t *testing.T) {
		rctx := ResolvedContext{RawInput: "4f8fe084", ID: normalizeEntityInput("4f8fe084")}
		if matchesQueryWhen("numeric", rctx) {
			t.Fatalf("hex id %q must not match numeric query condition", rctx.ID)
		}
	})
}

func TestTypedContractsAndPartialDBErrors(t *testing.T) {
	t.Run("gap_reason_guidance_class_exhaustive", func(t *testing.T) {
		valid := map[string]bool{"setup": true, "config": true, "connectivity": true, "discovery": true, "info": true}
		for _, r := range AllGapReasons() {
			cls := r.GuidanceClass()
			if !valid[cls] {
				t.Fatalf("unexpected GuidanceClass %q for %q", cls, r)
			}
		}
		if GapLogFetchError.GuidanceClass() != "connectivity" || GapPartialLogFetch.GuidanceClass() != "connectivity" {
			t.Fatalf("log fetch errors must map to connectivity guidance")
		}
	})

	t.Run("partial_db_outage_still_emits_gap_and_warn", func(t *testing.T) {
		reg, _ := LoadRegistry("", "")
		reg.Workspaces["orders"] = WorkspaceSpec{
			Name: "orders",
			Lookup: []YAMLQuery{
				{ID: "dup_err", DB: "primary", SQL: "SELECT id, error_message FROM orders WHERE id = $1", Params: []string{"id"}},
			},
			Queries: []YAMLQuery{
				{ID: "ok_query", DB: "primary", SQL: "SELECT id FROM orders WHERE id = $1", Params: []string{"id"}},
				{ID: "dead_db_query", DB: "analytics", SQL: "SELECT id FROM events WHERE id = $1", Params: []string{"id"}},
			},
		}
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{DB: true},
			queryHandler: func(alias, sqlText string, args ...any) (*QueryResult, error) {
				if alias == "analytics" {
					return nil, errors.Join(ErrUnreachable, errors.New("dial tcp 10.0.0.5:5432: i/o timeout"))
				}
				return &QueryResult{
					Columns:  []string{"id", "error_message"},
					Rows:     []map[string]any{{"id": 1, "error_message": "gateway timeout"}, {"id": 2, "error_message": "gateway timeout"}},
					RowCount: 2,
					Provider: "direct:postgres:primary",
				}, nil
			},
		}
		rep := NewEngine(fb, reg).Investigate(context.Background(), "12345", "orders", false, StageFilter{})
		// Lookup DB findings must be deduplicated just like Workspace DB.
		lookupErrs := 0
		for _, f := range rep.Findings {
			if f.Category == "LOOKUP_DB" && strings.Contains(f.Message, "(2 rows)") {
				lookupErrs++
			}
		}
		if lookupErrs != 1 {
			t.Fatalf("expected deduplicated LOOKUP_DB finding with (2 rows), got findings=%+v", rep.Findings)
		}
		// Partial outage in Stage 2 (1 alias succeeded, 1 alias unreachable) must emit GapUnreachable!
		if !slices.ContainsFunc(rep.Gaps, func(g Gap) bool { return g.Probe == "workspace.orders" && g.Reason == GapUnreachable }) {
			t.Fatalf("expected workspace.orders unreachable gap even when another DB alias returned rows, got gaps=%+v", rep.Gaps)
		}
	})

	t.Run("stage6_broad_log_error_emits_log_fetch_error_gap", func(t *testing.T) {
		reg, _ := LoadRegistry("", "")
		fb := &fakeBackend{
			env:         "staging",
			ns:          "staging",
			caps:        Capabilities{Logs: true},
			broadLogErr: errors.New("hyperdx timeout"),
		}
		rep := NewEngine(fb, reg).Investigate(context.Background(), "4f8fe084", "", false, StageFilter{})
		if !slices.ContainsFunc(rep.Gaps, func(g Gap) bool { return g.Probe == "logs.broad" && g.Reason == GapLogFetchError }) {
			t.Fatalf("expected logs.broad log_fetch_error gap, got gaps=%+v", rep.Gaps)
		}
	})

	t.Run("partial_log_error_preserves_entries_and_emits_gap", func(t *testing.T) {
		reg, _ := LoadRegistry("", "")
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{K8s: true, Logs: true},
			logs: []LogEntry{{Timestamp: "2026-12-23T02:00:00Z", App: "pay-api", Pod: "pay-api-1", Level: "ERROR", Message: "boom"}},
			targetedLogErr: &PartialLogError{
				FailedPods: []string{"pay-api-2"},
				TotalPods:  2,
				Err:        errors.New("context deadline exceeded"),
			},
		}
		rep := NewEngine(fb, reg).Trace(context.Background(), "trc-partial", "", "pay-api", 60)
		if len(rep.Timeline) != 1 {
			t.Fatalf("expected collected logs preserved on partial failure, got timeline=%+v", rep.Timeline)
		}
		if !slices.ContainsFunc(rep.Gaps, func(g Gap) bool { return g.Probe == "log.trace" && g.Reason == GapPartialLogFetch }) {
			t.Fatalf("expected partial_log_fetch gap, got gaps=%+v", rep.Gaps)
		}
	})

	t.Run("trace_and_recent_use_workspace_k8s_targets_consistently", func(t *testing.T) {
		reg, _ := LoadRegistry("", "")
		reg.Workspaces["payments"] = WorkspaceSpec{
			Name: "payments",
			K8s:  WorkspaceK8sConfig{Deployments: []string{"pay-api"}},
		}
		fbTrace := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{K8s: true, Logs: true},
			logs: []LogEntry{{Timestamp: "2026-12-23T02:00:00Z", App: "pay-api", Pod: "pay-api-1", Level: "INFO", Message: "trc-ws-1 ok"}},
		}
		_ = NewEngine(fbTrace, reg).Trace(context.Background(), "trc-ws-1", "payments", "", 60)
		if fbTrace.targetedCalls != 1 || fbTrace.broadCalls != 0 {
			t.Fatalf("expected Trace with -w workspace targets to use FetchTargetedLogs, targeted=%d broad=%d", fbTrace.targetedCalls, fbTrace.broadCalls)
		}

		fbRecent := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{K8s: true, Logs: true},
			logs: []LogEntry{{Timestamp: "2026-12-23T02:00:00Z", App: "pay-api", Pod: "pay-api-1", Level: "INFO", Message: "routine"}},
		}
		repRecent := NewEngine(fbRecent, reg).Recent(context.Background(), 30, "payments", "", "", 100, false)
		if len(repRecent.Stages) == 0 || repRecent.Stages[0].Data["recent_sample"] == nil {
			t.Fatalf("expected Recent with -w workspace targets to include recent_sample, got %+v", repRecent.Stages)
		}
	})

	t.Run("parse_log_filter_and_sql_grep_clause_parity", func(t *testing.T) {
		got := BuildSQLGrepClause(`Inquiry.*Payment|Timeout.+504`)
		want := `((log ILIKE '%Inquiry%' AND log ILIKE '%Payment%') OR (log ILIKE '%Timeout%' AND log ILIKE '%504%'))`
		if got != want {
			t.Fatalf("BuildSQLGrepClause = %q, want %q", got, want)
		}
	})
}

func TestDeclarativeFailWhenAndDetectErrorsOptOut(t *testing.T) {
	t.Run("validation_rejects_incomplete_or_bad_fail_when", func(t *testing.T) {
		badCases := []string{
			"name: ws\nqueries:\n  - id: q1\n    sql: SELECT 1\n    fail_when:\n      - not_in: ['OK']\n",
			"name: ws\nqueries:\n  - id: q1\n    sql: SELECT 1\n    fail_when:\n      - column: status\n",
			"name: ws\nqueries:\n  - id: q1\n    sql: SELECT 1\n    fail_when:\n      - column: status\n        in: ['FAIL']\n        severity: INFO\n",
			"name: ws\nqueries:\n  - id: q1\n    sql: SELECT 1\n    fail_when:\n      - column: status\n        regex: '['\n",
		}
		for _, raw := range badCases {
			if _, err := ParseAndValidateWorkspace([]byte(raw)); err == nil {
				t.Fatalf("expected validation error for:\n%s", raw)
			}
		}
	})

	t.Run("fail_when_bypasses_heuristics_and_supports_warn_and_opt_out", func(t *testing.T) {
		raw := `
name: billing
queries:
  - id: payment_state
    sql: "SELECT id, status_code, status_text, error_message FROM payments WHERE id = $1"
    params: ["id"]
    fail_when:
      - column: status_code
        in: ["PENDING"]
        severity: WARN
        message_column: status_text
      - column: status_code
        not_in: ["00", "OK", "PENDING"]
        severity: CRIT
        message_column: status_text
  - id: audit_history
    sql: "SELECT id, error_message FROM audit WHERE id = $1"
    params: ["id"]
    detect_errors: false
`
		spec, err := ParseAndValidateWorkspace([]byte(raw))
		if err != nil {
			t.Fatalf("valid fail_when YAML rejected: %v", err)
		}
		reg, _ := LoadRegistry("", "")
		reg.Workspaces["billing"] = *spec
		fb := &fakeBackend{
			env:  "staging",
			ns:   "staging",
			caps: Capabilities{DB: true},
			queryHandler: func(_, sqlText string, _ ...any) (*QueryResult, error) {
				if strings.Contains(sqlText, "audit") {
					return &QueryResult{
						Rows:     []map[string]any{{"id": 1, "error_message": "old historical failure"}},
						RowCount: 1,
						Provider: "direct:postgres:default",
					}, nil
				}
				return &QueryResult{
					Rows: []map[string]any{
						// Even though error_message is non-empty, status_code=00 passes fail_when -> NO finding!
						{"id": 1, "status_code": "00", "status_text": "approved", "error_message": "legacy warning"},
						// PENDING matches WARN rule
						{"id": 2, "status_code": "PENDING", "status_text": "awaiting bank", "error_message": ""},
						// 99 matches not_in CRIT rule
						{"id": 3, "status_code": "99", "status_text": "declined", "error_message": ""},
					},
					RowCount: 3,
					Provider: "direct:postgres:default",
				}, nil
			},
		}
		rep := NewEngine(fb, reg).Investigate(context.Background(), "1001", "billing", false, StageFilter{})
		if len(rep.Findings) != 2 {
			t.Fatalf("expected exactly 2 findings (1 WARN + 1 CRIT, 0 from audit_history or status_code=00), got %+v", rep.Findings)
		}
		if rep.Findings[0].Severity != SeverityWarn || !strings.Contains(rep.Findings[0].Message, "status_code=PENDING (awaiting bank)") {
			t.Fatalf("unexpected WARN finding: %+v", rep.Findings[0])
		}
		if rep.Findings[1].Severity != SeverityCrit || !strings.Contains(rep.Findings[1].Message, "status_code=99 (declined)") {
			t.Fatalf("unexpected CRIT finding: %+v", rep.Findings[1])
		}
	})
}
