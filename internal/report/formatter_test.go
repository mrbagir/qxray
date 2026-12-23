package report

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/mrbagir/qxray/internal/probe"
)

func TestRenderAIBundleGuidanceAndCompaction(t *testing.T) {
	t.Run("setup_guidance_when_no_providers", func(t *testing.T) {
		out, err := RenderAIBundle(&probe.Report{
			Mode: "check", Env: "default", Verdict: probe.Verdict{Status: "INCOMPLETE"},
		})
		if err != nil {
			t.Fatal(err)
		}
		var b aiBundle
		if err := json.Unmarshal([]byte(out), &b); err != nil {
			t.Fatal(err)
		}
		if b.AIGuidance.Action != "setup_env_and_doctor" {
			t.Fatalf("expected setup_env_and_doctor, got %q", b.AIGuidance.Action)
		}
	})

	t.Run("compacts_healthy_k8s_and_sample_logs", func(t *testing.T) {
		rep := &probe.Report{
			Mode:          "check",
			Env:           "staging",
			Workspace:     "orders",
			ProvidersUsed: []string{"direct:k8s", "loki:logs"},
			Stages: []probe.StageResult{
				{
					Name: "6. Kubernetes & Logs", Status: probe.SeverityOK, Provider: "direct:k8s",
					Data: map[string]any{
						"deployments": []probe.K8sDeployInfo{
							{Name: "order-api", Desired: 1, Ready: 1},
							{Name: "broken-worker", Desired: 1, Ready: 0},
						},
						"pods": []probe.K8sPodInfo{
							{Name: "order-api-1", Phase: "Running", Ready: true, Restarts: 0},
							{Name: "broken-worker-1", Phase: "CrashLoopBackOff", Ready: false, Restarts: 3},
						},
						"matched_logs": []probe.LogEntry{
							{App: "order-api", Level: "INFO", Message: "routine ping", Raw: `{"ping":1}`},
							{App: "order-api", Level: "INFO", Message: "routine ping", Raw: `{"ping":1}`},
							{App: "order-api", Level: "INFO", Message: "API responseCode=502 payload", Raw: `{"responseCode":"502"}`},
						},
					},
				},
			},
		}
		out, err := RenderAIBundle(rep)
		if err != nil {
			t.Fatal(err)
		}
		var parsed struct {
			Evidence []struct {
				Data map[string]any `json:"data"`
			} `json:"evidence"`
			AIGuidance aiGuidance `json:"ai_guidance"`
		}
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.AIGuidance.Action != "extend_workspace_if_incomplete" {
			t.Fatalf("unexpected guidance action: %q", parsed.AIGuidance.Action)
		}
		data := parsed.Evidence[0].Data
		if data["healthy_deployments"].(float64) != 1 || data["healthy_pods"].(float64) != 1 {
			t.Fatalf("expected healthy counts collapsed to 1, got %+v", data)
		}
		logs := data["matched_logs"].([]any)
		if len(logs) != 2 {
			t.Fatalf("expected deduplicated 2 matched_logs, got %d", len(logs))
		}
		if _, hasRaw := logs[0].(map[string]any)["raw"]; hasRaw {
			t.Fatalf("expected routine INFO raw stripped, got %+v", logs[0])
		}
		if logs[1].(map[string]any)["raw"] == "" {
			t.Fatalf("expected high-signal payload log to retain raw, got %+v", logs[1])
		}
	})
}

func TestRenderTextShowsSetupHintWhenNoProviders(t *testing.T) {
	out := RenderText(&probe.Report{Mode: "check", Env: "staging", Input: "ORD-1"})
	if !strings.Contains(out, "qxray setup --env staging") {
		t.Fatalf("expected setup hint in text output, got:\n%s", out)
	}
}

func TestRenderAIBundleCompactsRabbitMQAndAutoFixGuidance(t *testing.T) {
	queues := make([]probe.RabbitQueueInfo, 0, 120)
	for i := range 100 {
		queues = append(queues, probe.RabbitQueueInfo{Name: "ok-q", Consumers: 2, MessagesReady: i % 3})
	}
	for range 20 {
		queues = append(queues, probe.RabbitQueueInfo{Name: "stuck-q", Consumers: 0, MessagesReady: 5})
	}

	rep := &probe.Report{
		Mode:          "recent",
		Env:           "staging",
		ProvidersUsed: []string{"direct:rabbitmq"},
		Stages: []probe.StageResult{
			{Name: "3. RabbitMQ Queues", Status: probe.SeverityCrit, Provider: "direct:rabbitmq", Data: map[string]any{"queues": queues}},
		},
		Gaps: []probe.Gap{{Probe: "workspace.yaml", Reason: "yaml_validation_errors", Hint: "field unknown not found"}},
	}

	out, err := RenderAIBundle(rep)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Evidence []struct {
			Data map[string]any `json:"data"`
		} `json:"evidence"`
		AIGuidance aiGuidance `json:"ai_guidance"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.AIGuidance.Action != "auto_fix_config_and_retry" {
		t.Fatalf("expected auto_fix_config_and_retry guidance, got %q", parsed.AIGuidance.Action)
	}
	data := parsed.Evidence[0].Data
	if data["healthy_queues"].(float64) != 100 || data["problem_queues_total"].(float64) != 20 {
		t.Fatalf("expected compacted RabbitMQ counts, got %+v", data)
	}
	if got := len(data["queues"].([]any)); got != 15 {
		t.Fatalf("expected problem queues capped at 15, got %d", got)
	}
}

func TestAdaptiveLogBudget(t *testing.T) {
	t.Run("few_logs_preserve_full_payload", func(t *testing.T) {
		body := `{"inquiryId":"INQ-999","payload":"` + strings.Repeat("a", 2500) + `"}`
		tl := compactTimeline([]probe.TimelineEvent{
			{Source: "svc-a", Event: body},
			{Source: "svc-b", Event: body},
		})
		if len(tl) != 2 || !strings.Contains(tl[0].Event, "INQ-999") || len(tl[0].Event) != len(body) {
			t.Fatalf("expected 2-entry timeline to keep full %d-char payload, got len=%d", len(body), len(tl[0].Event))
		}
	})

	t.Run("many_logs_scale_down_within_total_budget", func(t *testing.T) {
		entries := make([]probe.LogEntry, 12)
		for i := range entries {
			entries[i] = probe.LogEntry{
				App:     "svc",
				Level:   "ERROR",
				Message: strings.Repeat(string(rune('a'+i)), 3000),
			}
		}
		got := compactMatchedLogs(entries)
		if len(got) != 12 {
			t.Fatalf("expected 12 entries, got %d", len(got))
		}
		// 12000 / 12 = 1000 chars + "..."
		if len(got[0].Message) != 1003 {
			t.Fatalf("expected each of 12 entries truncated to 1003 chars, got %d", len(got[0].Message))
		}
	})

	t.Run("floor_and_ceiling_clamping", func(t *testing.T) {
		if b := waterFillBudgets([]int{10000}, aiLogTotalBudget, aiLogMinPerEntry, aiLogMaxPerEntry); b[0] != aiLogMaxPerEntry {
			t.Fatalf("expected maxPer %d for 1 huge entry, got %d", aiLogMaxPerEntry, b[0])
		}
		many := make([]int, 100)
		for i := range many {
			many[i] = 5000
		}
		if b := waterFillBudgets(many, aiLogTotalBudget, aiLogMinPerEntry, aiLogMaxPerEntry); b[0] != aiLogMinPerEntry {
			t.Fatalf("expected minPer %d for 100 huge entries, got %d", aiLogMinPerEntry, b[0])
		}
	})

	t.Run("water_fill_gives_unused_budget_to_long_entries", func(t *testing.T) {
		events := make([]probe.TimelineEvent, 0, 11)
		for i := range 9 {
			events = append(events, probe.TimelineEvent{
				Source: "svc-a",
				Event:  strings.Repeat(string(rune('a'+i)), 600),
			})
		}
		important := strings.Repeat("x", 1400) + ` externalId="726625769314"`
		events = append(events,
			probe.TimelineEvent{Source: "svc-a", Event: important},
			probe.TimelineEvent{Source: "svc-a", Event: strings.Repeat("z", 3000)},
		)
		tl := compactTimeline(events)
		if len(tl) != 11 {
			t.Fatalf("expected 11 timeline entries, got %d", len(tl))
		}
		if !strings.Contains(tl[9].Event, `externalId="726625769314"`) || len(tl[9].Event) != len(important) {
			t.Fatalf("expected 1425-char payload preserved untruncated via water-filling, got len=%d", len(tl[9].Event))
		}
	})
}

func TestRenderTextShowsScannedPodsAndCompactsPreCompactedData(t *testing.T) {
	rep := &probe.Report{
		Input:         "last=7d grep=abc",
		Env:           "staging",
		Mode:          "recent",
		ProvidersUsed: []string{"direct:k8s-logs"},
		Verdict:       probe.Verdict{Status: "INCOMPLETE", Summary: "No logs matched"},
		Stages: []probe.StageResult{{
			Name:     "1. Recent Logs",
			Status:   probe.SeverityWarn,
			Provider: "direct:k8s-logs",
			Summary:  "0 matched log(s)",
			Data: map[string]any{
				"scanned_pods": []probe.K8sPodInfo{
					{Name: "api-1", Phase: "Running", Ready: true, Restarts: 1, Age: "3h12m"},
				},
			},
		}},
	}
	txt := RenderText(rep)
	if !strings.Contains(txt, "SCANNED PODS:") || !strings.Contains(txt, "api-1 (phase=Running ready=true restarts=1 age=3h12m)") {
		t.Fatalf("expected SCANNED PODS block in RenderText, got:\n%s", txt)
	}

	compacted := compactStageData(probe.StageResult{
		Name: "6. Kubernetes & Logs",
		Kind: probe.StageKindK8s,
		Data: map[string]any{
			"healthy_pods": 50,
			"pods": []probe.K8sPodInfo{
				{Name: "cron-done", Phase: "Succeeded", Ready: false},
				{Name: "crash-1", Phase: "Running", Ready: false, Reason: "CrashLoopBackOff"},
			},
			"deployments": []probe.K8sDeployInfo{
				{Name: "scaled-zero", Desired: 0, Ready: 0},
				{Name: "down-api", Desired: 1, Ready: 0},
			},
		},
	}, false)
	if compacted["healthy_pods"] != 51 {
		t.Fatalf("expected healthy_pods=51 (50 pre-counted + 1 Succeeded), got %v", compacted["healthy_pods"])
	}
	if compacted["healthy_deployments"] != 1 {
		t.Fatalf("expected unfiltered Desired==0 deployment counted healthy, got %v", compacted["healthy_deployments"])
	}
	pods, _ := compacted["pods"].([]probe.K8sPodInfo)
	if len(pods) != 1 || pods[0].Name != "crash-1" {
		t.Fatalf("expected only crash-1 kept, got %+v", pods)
	}
}

func TestRenderAIBundleDedupsTimelineLogsAndSeparatesConnectivityGuidance(t *testing.T) {
	t.Run("omits_duplicate_stage_logs_when_timeline_present", func(t *testing.T) {
		rep := &probe.Report{
			Mode:          "check",
			Env:           "staging",
			Workspace:     "orders",
			ProvidersUsed: []string{"direct:k8s", "direct:k8s-logs"},
			Timeline: []probe.TimelineEvent{
				{Timestamp: "2026-12-22T07:00:00Z", Source: "order-api-1", Level: "ERROR", Event: "upstream failed"},
			},
			Stages: []probe.StageResult{
				{
					Name: "0. Trace Logs", Status: probe.SeverityOK, Provider: "direct:k8s-logs",
					Data: map[string]any{
						"apps":        []string{"order-api"},
						"sample_logs": []probe.LogEntry{{App: "order-api", Pod: "order-api-1", Level: "ERROR", Message: "upstream failed"}},
					},
				},
				{
					Name: "6. Kubernetes & Logs", Status: probe.SeverityOK, Provider: "direct:k8s",
					Data: map[string]any{
						"healthy_pods": 2,
						"matched_logs": []probe.LogEntry{{App: "order-api", Pod: "order-api-1", Level: "ERROR", Message: "upstream failed"}},
					},
				},
			},
		}
		out, err := RenderAIBundle(rep)
		if err != nil {
			t.Fatal(err)
		}
		var parsed struct {
			Timeline []probe.TimelineEvent `json:"timeline"`
			Evidence []struct {
				Name string         `json:"name"`
				Data map[string]any `json:"data"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatal(err)
		}
		if len(parsed.Timeline) != 1 {
			t.Fatalf("expected timeline preserved, got %+v", parsed.Timeline)
		}
		if _, dup := parsed.Evidence[0].Data["sample_logs"]; dup || parsed.Evidence[0].Data["sample_logs_count"].(float64) != 1 {
			t.Fatalf("expected sample_logs replaced by count, got %+v", parsed.Evidence[0].Data)
		}
		if _, dup := parsed.Evidence[1].Data["matched_logs"]; dup || parsed.Evidence[1].Data["matched_logs_count"].(float64) != 1 {
			t.Fatalf("expected matched_logs replaced by count, got %+v", parsed.Evidence[1].Data)
		}
	})

	t.Run("unreachable_gap_uses_connectivity_guidance_not_yaml_autofix", func(t *testing.T) {
		for _, reason := range []probe.GapReason{probe.GapUnreachable, probe.GapLogFetchError, probe.GapPartialLogFetch} {
			rep := &probe.Report{
				Mode:          "check",
				Env:           "staging",
				ProvidersUsed: []string{"direct:k8s"},
				Gaps:          []probe.Gap{{Probe: "k8s.logs", Reason: reason, Hint: "timeout"}},
			}
			out, err := RenderAIBundle(rep)
			if err != nil {
				t.Fatal(err)
			}
			var b aiBundle
			if err := json.Unmarshal([]byte(out), &b); err != nil {
				t.Fatal(err)
			}
			if b.AIGuidance.Action != "check_connectivity_or_env" {
				t.Fatalf("reason %q: expected check_connectivity_or_env guidance, got %q", reason, b.AIGuidance.Action)
			}
			if strings.Contains(out, "auto_fix_config_and_retry") {
				t.Fatalf("reason %q: did not expect YAML auto-fix guidance on connectivity timeout", reason)
			}
		}
	})
}

func TestBoundedDBEvidenceAndHistoryRotation(t *testing.T) {
	t.Run("db_stage_data_bounded_in_ai_bundle", func(t *testing.T) {
		rows := make([]map[string]any, 40)
		for i := range rows {
			rows[i] = map[string]any{
				"id":      i + 1,
				"payload": strings.Repeat("x", 4000),
			}
		}
		rep := &probe.Report{
			Mode:          "check",
			Env:           "staging",
			ProvidersUsed: []string{"direct:postgres"},
			Stages: []probe.StageResult{{
				Name:     "2. Workspace DB (orders)",
				Kind:     probe.StageKindWorkspaceDB,
				Status:   probe.SeverityOK,
				Provider: "direct:postgres:default",
				Data:     map[string]any{"big_query": rows},
			}},
		}
		out, err := RenderAIBundle(rep)
		if err != nil {
			t.Fatal(err)
		}
		if len(out) > 40000 {
			t.Fatalf("expected AI bundle bounded below 40KB, got %d bytes", len(out))
		}
		if !strings.Contains(out, `"big_query_meta"`) || !strings.Contains(out, `"truncated": true`) {
			t.Fatalf("expected big_query_meta truncation metadata in AI bundle")
		}
	})

	t.Run("save_history_rotates_to_200_latest_snapshots_only", func(t *testing.T) {
		cfgDir := t.TempDir()
		histDir := cfgDir + "/history"
		if err := os.MkdirAll(histDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(histDir+"/events.jsonl", []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for i := range 205 {
			name := fmt.Sprintf("20261201-%06d-run.json", i)
			if err := os.WriteFile(histDir+"/"+name, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := SaveHistory(cfgDir, "20261223-999999-latest", map[string]string{"ok": "1"}); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(histDir)
		if err != nil {
			t.Fatal(err)
		}
		jsonCount, hasEvents := 0, false
		for _, e := range entries {
			if e.Name() == "events.jsonl" {
				hasEvents = true
			}
			if strings.HasSuffix(e.Name(), ".json") {
				jsonCount++
			}
		}
		if jsonCount != maxHistorySnapshots || !hasEvents {
			t.Fatalf("expected %d .json snapshots and events.jsonl intact, got jsonCount=%d hasEvents=%v", maxHistorySnapshots, jsonCount, hasEvents)
		}
		if _, err := os.Stat(histDir + "/20261201-000000-run.json"); !os.IsNotExist(err) {
			t.Fatal("expected oldest snapshot pruned")
		}
	})
}
