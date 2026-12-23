package report

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/mrbagir/qxray/internal/probe"
)

type replayBackend struct {
	mu             sync.Mutex
	caps           probe.Capabilities
	queryHandler   func(alias, sql string, args ...any) (*probe.QueryResult, error)
	logs           []probe.LogEntry
	targetedLogErr error
	deploys        []probe.K8sDeployInfo
	pods           []probe.K8sPodInfo
	executedSQLs   []string
	greps          []string
}

func (b *replayBackend) EnvName() string                  { return "staging" }
func (b *replayBackend) Namespace() string                { return "staging" }
func (b *replayBackend) Capabilities() probe.Capabilities { return b.caps }
func (b *replayBackend) ProvidersUsed() []string {
	return []string{"direct:postgres", "direct:k8s", "direct:k8s-logs"}
}
func (b *replayBackend) QueryDB(_ context.Context, alias, sqlText string, args ...any) (*probe.QueryResult, error) {
	b.mu.Lock()
	b.executedSQLs = append(b.executedSQLs, sqlText)
	b.mu.Unlock()
	if b.queryHandler != nil {
		return b.queryHandler(alias, sqlText, args...)
	}
	return &probe.QueryResult{RowCount: 0, Provider: "direct:postgres:" + alias}, nil
}
func (b *replayBackend) CheckRedis(context.Context, []string, []string, []string) (*probe.RedisSnapshot, error) {
	return &probe.RedisSnapshot{Connected: true, Provider: "direct:redis"}, nil
}
func (b *replayBackend) CheckRabbitMQ(context.Context, []string) ([]probe.RabbitQueueInfo, error) {
	return nil, nil
}
func (b *replayBackend) CheckRundeck(context.Context, string) ([]probe.RundeckJobInfo, []probe.RundeckExecInfo, error) {
	return nil, nil, nil
}
func (b *replayBackend) CheckK8s(_ context.Context, _ string, _ []string, _ map[string][]string) (*probe.K8sSnapshot, error) {
	return &probe.K8sSnapshot{Deployments: b.deploys, Pods: b.pods}, nil
}
func (b *replayBackend) FetchTargetedLogs(_ context.Context, _ string, _ []probe.K8sTarget, grep string, _, _ int, _ bool) ([]probe.LogEntry, string, error) {
	b.mu.Lock()
	b.greps = append(b.greps, grep)
	b.mu.Unlock()
	return b.logs, "direct:k8s-logs", b.targetedLogErr
}
func (b *replayBackend) BroadLogSearch(_ context.Context, _, textQuery string, _ []string, _, _ int) ([]probe.LogEntry, string, error) {
	b.mu.Lock()
	b.greps = append(b.greps, textQuery)
	b.mu.Unlock()
	return b.logs, "loki:logs", nil
}

// TestEndToEndReplayScenarios verifies full Engine -> Report (Text & AI Bundle) invariants
// across anonymized real-world incident scenarios.
func TestEndToEndReplayScenarios(t *testing.T) {
	t.Run("hex_short_hash_never_poisons_sql_or_grep", func(t *testing.T) {
		reg, _ := probe.LoadRegistry("", "")
		reg.Workspaces["payments"] = probe.WorkspaceSpec{
			Name: "payments",
			K8s:  probe.WorkspaceK8sConfig{Deployments: []string{"pay-api"}},
			Queries: []probe.YAMLQuery{
				{ID: "numeric_only", When: "numeric", SQL: "SELECT * FROM payments WHERE id = $1", Params: []string{"id"}},
				{ID: "by_ref", When: "raw_input", SQL: "SELECT * FROM payments WHERE ref = $1", Params: []string{"raw_input"}},
			},
		}
		fb := &replayBackend{caps: probe.Capabilities{DB: true, K8s: true, Logs: true}}
		rep := probe.NewEngine(fb, reg).Investigate(context.Background(), "4f8fe084", "payments", false, probe.StageFilter{})
		if len(fb.executedSQLs) != 1 || !strings.Contains(fb.executedSQLs[0], "WHERE ref = $1") {
			t.Fatalf("expected only raw_input query executed (not numeric id=4), got %v", fb.executedSQLs)
		}
		if len(fb.greps) == 0 || fb.greps[0] != "4f8fe084" {
			t.Fatalf("expected clean pass-1 grep '4f8fe084' without '|4', got %v", fb.greps)
		}
		if rep.Context.ID != "4f8fe084" {
			t.Fatalf("expected Context.ID=4f8fe084, got %q", rep.Context.ID)
		}
	})

	t.Run("partial_k8s_timeout_preserves_logs_and_triggers_connectivity_guidance", func(t *testing.T) {
		reg, _ := probe.LoadRegistry("", "")
		reg.Workspaces["payments"] = probe.WorkspaceSpec{
			Name: "payments",
			K8s:  probe.WorkspaceK8sConfig{Deployments: []string{"pay-api"}},
		}
		fb := &replayBackend{
			caps: probe.Capabilities{K8s: true, Logs: true},
			logs: []probe.LogEntry{{Timestamp: "2026-12-23T01:00:00Z", App: "pay-api", Pod: "pay-api-1", Level: "ERROR", Message: "upstream 504"}},
			targetedLogErr: &probe.PartialLogError{
				FailedPods: []string{"pay-api-2"},
				TotalPods:  2,
				Err:        errors.New("context deadline exceeded"),
			},
		}
		rep := probe.NewEngine(fb, reg).Trace(context.Background(), "trc-replay-1", "payments", "", 60)
		out, err := RenderAIBundle(rep)
		if err != nil {
			t.Fatal(err)
		}
		var b aiBundle
		if err := json.Unmarshal([]byte(out), &b); err != nil {
			t.Fatal(err)
		}
		if len(b.Timeline) != 1 || b.AIGuidance.Action != "check_connectivity_or_env" {
			t.Fatalf("expected preserved timeline + check_connectivity_or_env, got timeline=%d action=%q", len(b.Timeline), b.AIGuidance.Action)
		}
	})

	t.Run("partial_db_outage_and_redaction_and_bounded_bundle", func(t *testing.T) {
		rawWS := `
name: orders
queries:
  - id: order_rows
    db: primary
    sql: "SELECT id, status_code, payload FROM orders WHERE id = $1"
    params: ["id"]
    fail_when:
      - column: status_code
        not_in: ["00", "OK"]
        severity: CRIT
  - id: analytics_down
    db: analytics
    sql: "SELECT id FROM events WHERE id = $1"
    params: ["id"]
`
		spec, err := probe.ParseAndValidateWorkspace([]byte(rawWS))
		if err != nil {
			t.Fatal(err)
		}
		reg, _ := probe.LoadRegistry("", "")
		reg.Workspaces["orders"] = *spec

		rows := make([]map[string]any, 35)
		for i := range rows {
			rows[i] = map[string]any{
				"id":          i + 1,
				"status_code": "99",
				"payload":     map[string]any{"Authorization": []string{"Basic CANARY_SECRET_999"}, "blob": strings.Repeat("a", 3000)},
			}
		}
		fb := &replayBackend{
			caps: probe.Capabilities{DB: true},
			queryHandler: func(alias, _ string, _ ...any) (*probe.QueryResult, error) {
				if alias == "analytics" {
					return nil, errors.Join(probe.ErrUnreachable, errors.New("dial timeout"))
				}
				return &probe.QueryResult{Rows: rows, RowCount: len(rows), Provider: "direct:postgres:primary"}, nil
			},
		}
		rep := probe.NewEngine(fb, reg).Investigate(context.Background(), "20948750", "orders", false, probe.StageFilter{})
		aiOut, err := RenderAIBundle(rep)
		if err != nil {
			t.Fatal(err)
		}
		txtOut := RenderText(rep)
		if len(aiOut) > 48000 {
			t.Fatalf("expected bounded AI bundle <= 48KB, got %d", len(aiOut))
		}
		if strings.Contains(aiOut, "CANARY_SECRET_999") || strings.Contains(txtOut, "CANARY_SECRET_999") {
			t.Fatal("canary secret leaked in replay output")
		}
		if rep.Verdict.Status != "CRITICAL" {
			t.Fatalf("expected CRITICAL verdict from fail_when, got %+v", rep.Verdict)
		}
		var b aiBundle
		if err := json.Unmarshal([]byte(aiOut), &b); err != nil {
			t.Fatal(err)
		}
		if b.AIGuidance.Action != "check_connectivity_or_env" {
			t.Fatalf("expected connectivity guidance on partial analytics DB outage, got %q", b.AIGuidance.Action)
		}
	})

	t.Run("all_gap_reasons_produce_valid_ai_guidance", func(t *testing.T) {
		validActions := map[string]bool{
			"setup_env_and_doctor":           true,
			"auto_fix_config_and_retry":      true,
			"check_connectivity_or_env":      true,
			"fill_gaps_and_propose_yaml":     true,
			"extend_workspace_if_incomplete": true,
		}
		for _, reason := range probe.AllGapReasons() {
			rep := &probe.Report{
				Mode:          "check",
				Env:           "staging",
				ProvidersUsed: []string{"direct:k8s"},
				Gaps:          []probe.Gap{{Probe: "test", Reason: reason, Hint: "hint"}},
			}
			out, err := RenderAIBundle(rep)
			if err != nil {
				t.Fatalf("reason %q render failed: %v", reason, err)
			}
			var b aiBundle
			if err := json.Unmarshal([]byte(out), &b); err != nil {
				t.Fatalf("reason %q invalid JSON: %v", reason, err)
			}
			if !validActions[b.AIGuidance.Action] {
				t.Fatalf("reason %q produced unexpected action %q", reason, b.AIGuidance.Action)
			}
		}
	})
}
