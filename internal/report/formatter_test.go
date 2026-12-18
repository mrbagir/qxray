package report

import (
	"encoding/json"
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
