package report

import (
	"testing"
	"time"

	"github.com/mrbagir/qxray/internal/probe"
)

func TestHashTargetAndClassifiers(t *testing.T) {
	if HashTarget("") != "" {
		t.Fatal("expected empty hash for empty string")
	}
	if len(HashTarget("ORD-12345")) != 12 {
		t.Fatalf("expected 12 hex chars, got %q", HashTarget("ORD-12345"))
	}
	if ClassifyInputKind("550e8400-e29b-41d4-a716-446655440000") != "uuid" {
		t.Fatal("expected uuid")
	}
	if ClassifyInputKind("123456") != "numeric" {
		t.Fatal("expected numeric")
	}
	if ClassifyInputKind("ORD-12345") != "prefixed_id" {
		t.Fatal("expected prefixed_id")
	}
	if ClassifyInputKind("free text query") != "free_text" {
		t.Fatal("expected free_text")
	}
	if ClassifyErrorKind("not configured (set LOKI_URL)") != "not_configured" {
		t.Fatal("expected not_configured")
	}
	if ClassifyErrorKind("sqlguard rejected query") != "sqlguard_rejected" {
		t.Fatal("expected sqlguard_rejected")
	}
}

func TestRecordExecutionAndSummarize(t *testing.T) {
	t.Setenv("QXRAY_TELEMETRY_OFF", "")
	dir := t.TempDir()
	now := time.Now().UTC()

	_ = RecordExecution(dir, ExecutionEvent{
		Timestamp: now.Add(-2 * time.Minute).Format(time.RFC3339),
		Command:   "check", Env: "staging", Workspace: "orders", Format: "ai",
		TargetHash: HashTarget("ORD-1"), DurationMs: 400, OutputBytes: 2048,
	})
	_ = RecordExecution(dir, ExecutionEvent{
		Timestamp: now.Add(-1 * time.Minute).Format(time.RFC3339),
		Command:   "check", Env: "staging", Workspace: "orders", Format: "ai",
		TargetHash: HashTarget("ORD-1"), DurationMs: 600, OutputBytes: 1024,
	})
	RecordDoctor(dir, "1.0.0", "text", "staging", "native:primary", []probe.DoctorCheck{
		{Name: "direct:postgres (app)", Configured: true, Reachable: true, LatencyMs: 40},
		{Name: "direct:redis", Configured: false, Reachable: false, Detail: "not configured"},
	}, 45, 0)

	events, err := LoadEvents(dir, now.Add(-1*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 recorded events, got %d", len(events))
	}
	summary := SummarizeEvents(events, "1h")
	if summary.CheckTotal != 2 || summary.CheckRepeat5m != 1 || summary.AvgAIOutputBytes != 1536 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if len(summary.TopStageErrors) != 0 {
		t.Fatalf("expected unconfigured doctor check not recorded as stage error, got %+v", summary.TopStageErrors)
	}
}
