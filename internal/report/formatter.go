package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/mrbagir/qxray/internal/probe"
	"github.com/mrbagir/qxray/internal/redact"
)

type aiStage struct {
	Name     string         `json:"name"`
	Status   probe.Severity `json:"status"`
	Provider string         `json:"provider"`
	Summary  string         `json:"summary"`
	Data     map[string]any `json:"data,omitempty"`
}

type aiGuidance struct {
	Action string   `json:"action"`
	Steps  []string `json:"steps"`
}

type aiBundle struct {
	RunID         string                `json:"run_id"`
	Mode          string                `json:"mode"`
	Input         string                `json:"input"`
	Env           string                `json:"env"`
	Workspace     string                `json:"workspace,omitempty"`
	ProvidersUsed []string              `json:"providers_used"`
	Context       probe.ResolvedContext `json:"context"`
	Verdict       probe.Verdict         `json:"verdict"`
	Findings      []probe.Finding       `json:"findings"`
	Timeline      []probe.TimelineEvent `json:"timeline,omitempty"`
	Evidence      []aiStage             `json:"evidence"`
	Gaps          []probe.Gap           `json:"gaps,omitempty"`
	DurationMs    int64                 `json:"duration_ms"`
	AIGuidance    aiGuidance            `json:"ai_guidance"`
}

var (
	setupGuidanceSteps = []string{
		"No infrastructure providers were reachable. Run 'qxray doctor --env <env>' first to see which credentials or kubeconfig routes are missing.",
		"Compare existing .env key names (NEVER print raw secret values) against ~/.config/qxray/.env.example (run 'qxray init' if missing) to detect missing or outdated variable names. Ask the user for confirmation before updating .env (single-quoted values, mode 0600), then re-run 'qxray doctor --env <env>' and retry the original qxray command.",
		"Humans in an interactive terminal can run 'qxray setup' (interactive wizard with auto-detection and masked secret input).",
		"Do NOT edit workspace YAML files until at least one provider is reachable.",
	}
	autoFixGuidanceSteps = []string{
		"YAML validation or query errors were detected in gaps. For personal files under ~/.config/qxray/workspaces/ or ~/.config/qxray/presets/, automatically fix them now: run 'qxray schema' (and 'qxray discover --env <env> --format json' if tables/deployments changed), update the YAML to valid fields/queries, verify with 'qxray validate <file>', re-run the original qxray command, and summarize what you fixed at the end.",
		"Always ask explicit user confirmation before modifying repo-tracked ./.qxray.yaml or global ~/.config/qxray/rules/*.yaml.",
	}
	connectivityGuidanceSteps = []string{
		"One or more infrastructure providers were unreachable or timed out (see gaps). Do NOT edit workspace YAML files for network/VPN timeouts.",
		"Run 'qxray doctor --env <env>' to check provider reachability and verify VPN/network access.",
		"If credentials may exist under outdated/different key names in .env, inspect .env key names (NEVER print secret values) against ~/.config/qxray/.env.example, ask user confirmation before updating .env (mode 0600, single-quoted), and retry.",
	}
	extendGuidanceSteps = []string{
		"If no workspace matched or a table/deployment was missing, run 'qxray discover --env <env> --format json' (or inspect project models/manifests) and 'qxray schema' to automatically create or update ~/.config/qxray/workspaces/<name>.yaml, verify with 'qxray validate <file>' (strictly read-only SQL), re-run qxray, and summarize the YAML update at the end of your reply.",
		"Use 'extends: <preset>' (or a base preset with 'default: true') in ~/.config/qxray/presets/<preset>.yaml when multiple services share base lookup queries.",
		"Always ask the user for explicit confirmation before creating or modifying ./.qxray.yaml inside a Git repo or global ~/.config/qxray/rules/*.yaml.",
	}
)

func FormatJSON(v any, indent bool) (string, error) {
	var (
		b   []byte
		err error
	)
	if indent {
		b, err = json.MarshalIndent(v, "", "  ")
	} else {
		b, err = json.Marshal(v)
	}
	if err != nil {
		return "", err
	}
	return string(redact.JSON(b)), nil
}

const maxHistorySnapshots = 200

// SaveHistory persists a JSON snapshot into <configDir>/history/<runID>.json and keeps the latest 200 snapshots.
func SaveHistory(configDir, runID string, rep any) (string, error) {
	if configDir == "" || runID == "" {
		return "", nil
	}
	dir := filepath.Join(configDir, "history")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	out, err := FormatJSON(rep, true)
	if err != nil {
		return "", err
	}
	target := filepath.Join(dir, runID+".json")
	if err := os.WriteFile(target, []byte(out), 0o600); err != nil {
		return "", err
	}
	pruneHistory(dir, maxHistorySnapshots)
	return target, nil
}

func pruneHistory(dir string, keep int) {
	if keep <= 0 {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var snaps []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			snaps = append(snaps, e.Name())
		}
	}
	if len(snaps) <= keep {
		return
	}
	slices.Sort(snaps)
	for _, name := range snaps[:len(snaps)-keep] {
		_ = os.Remove(filepath.Join(dir, name))
	}
}

// RenderText formats a Report into a concise terminal summary.
func RenderText(rep *probe.Report) string {
	if rep == nil {
		return ""
	}
	ws := cmp.Or(rep.Workspace, "-")
	var b strings.Builder
	fmt.Fprintf(&b, "=== QXRAY [%s] env=%s mode=%s workspace=%s (%dms) ===\n", rep.Input, rep.Env, rep.Mode, ws, rep.DurationMs)
	fmt.Fprintf(&b, "VERDICT : [%s] %s\n", rep.Verdict.Status, rep.Verdict.Summary)
	if len(rep.ProvidersUsed) > 0 {
		fmt.Fprintf(&b, "SOURCES : %s\n", strings.Join(rep.ProvidersUsed, ", "))
	}

	if len(rep.Findings) > 0 {
		b.WriteString("\nFINDINGS:\n")
		for _, f := range rep.Findings {
			fmt.Fprintf(&b, "  [%s] (%s) %s\n", f.Severity, f.Category, f.Message)
		}
	}
	if len(rep.Stages) > 0 {
		b.WriteString("\nSTAGES:\n")
		for _, st := range rep.Stages {
			fmt.Fprintf(&b, "  - %-26s [%-4s] (%dms) %s\n", st.Name, st.Status, st.DurationMs, st.Summary)
		}
	}
	for _, st := range rep.Stages {
		if pods, ok := st.Data["scanned_pods"].([]probe.K8sPodInfo); ok && len(pods) > 0 {
			b.WriteString("\nSCANNED PODS:\n")
			for _, p := range pods[:min(len(pods), 6)] {
				fmt.Fprintf(&b, "  - %s (phase=%s ready=%v restarts=%d age=%s)\n", p.Name, p.Phase, p.Ready, p.Restarts, cmp.Or(p.Age, "unknown"))
			}
			if len(pods) > 6 {
				fmt.Fprintf(&b, "  ... and %d more pod(s)\n", len(pods)-6)
			}
			break
		}
	}
	if len(rep.Timeline) > 0 {
		b.WriteString("\nTIMELINE:\n")
		shown := rep.Timeline[:min(len(rep.Timeline), 15)]
		lengths := make([]int, len(shown))
		for i, ev := range shown {
			lengths[i] = len(ev.Event)
		}
		budgets := waterFillBudgets(lengths, textLogTotalBudget, textLogMinPerEntry, textLogMaxPerEntry)
		for i, ev := range shown {
			fmt.Fprintf(&b, "  %s [%s] %s\n", ev.Timestamp, ev.Source, truncateText(ev.Event, budgets[i]))
		}
	}
	if len(rep.ProvidersUsed) == 0 {
		env := cmp.Or(rep.Env, "default")
		fmt.Fprintf(&b, "\nNEXT STEPS (setup .env / kubeconfig):\n")
		fmt.Fprintf(&b, "  1. Run 'qxray setup --env %s' (interactive wizard) OR 'qxray init' and edit ~/.config/qxray/.env\n", env)
		fmt.Fprintf(&b, "  2. Verify connectivity: qxray doctor --env %s\n", env)
	} else if len(rep.Gaps) > 0 {
		b.WriteString("\nGAPS (unverified / incomplete):\n")
		showSchemaTip := false
		for _, g := range rep.Gaps {
			if g.Reason == probe.GapNoWorkspace || g.Reason.GuidanceClass() == "config" {
				showSchemaTip = true
			}
			fmt.Fprintf(&b, "  ! %s (%s) -> %s\n", g.Probe, g.Reason, g.Hint)
		}
		if showSchemaTip {
			b.WriteString("  Tip: Run 'qxray discover' + 'qxray schema' to create a workspace YAML, then verify with 'qxray validate <file>'.\n")
		}
	} else if ws != "-" {
		fmt.Fprintf(&b, "\nTip: Missing tables or deployments for %s? Run 'qxray discover' and 'qxray validate <file>' to extend ~/.config/qxray/workspaces/%s.yaml.\n", ws, ws)
	}
	return redact.Text(b.String())
}

// RenderAIBundle produces a token-efficient JSON Evidence Bundle optimized for AI coding agents.
func RenderAIBundle(rep *probe.Report) (string, error) {
	if rep == nil {
		return "{}", nil
	}
	timeline := compactTimeline(rep.Timeline)
	hasTimeline := len(timeline) > 0
	evidence := make([]aiStage, 0, len(rep.Stages))
	for _, st := range rep.Stages {
		entry := aiStage{Name: st.Name, Status: st.Status, Provider: st.Provider, Summary: st.Summary}
		if len(st.Data) > 0 {
			if compacted := compactStageData(st, hasTimeline); len(compacted) > 0 {
				entry.Data = compacted
			}
		}
		evidence = append(evidence, entry)
	}

	guidance := aiGuidance{Action: "setup_env_and_doctor", Steps: setupGuidanceSteps}
	if len(rep.ProvidersUsed) > 0 {
		hasConfigErr := slices.ContainsFunc(rep.Gaps, func(g probe.Gap) bool {
			return g.Reason.GuidanceClass() == "config"
		})
		hasConnectivityErr := slices.ContainsFunc(rep.Gaps, func(g probe.Gap) bool {
			return g.Reason.GuidanceClass() == "connectivity"
		})
		switch {
		case hasConfigErr:
			guidance = aiGuidance{Action: "auto_fix_config_and_retry", Steps: autoFixGuidanceSteps}
		case hasConnectivityErr:
			guidance = aiGuidance{Action: "check_connectivity_or_env", Steps: connectivityGuidanceSteps}
		case len(rep.Gaps) > 0:
			guidance = aiGuidance{Action: "fill_gaps_and_propose_yaml", Steps: extendGuidanceSteps}
		default:
			guidance = aiGuidance{Action: "extend_workspace_if_incomplete", Steps: extendGuidanceSteps}
		}
	}

	return FormatJSON(aiBundle{
		RunID:         rep.RunID,
		Mode:          rep.Mode,
		Input:         rep.Input,
		Env:           rep.Env,
		Workspace:     rep.Workspace,
		ProvidersUsed: rep.ProvidersUsed,
		Context:       rep.Context,
		Verdict:       rep.Verdict,
		Findings:      rep.Findings,
		Timeline:      timeline,
		Evidence:      evidence,
		Gaps:          rep.Gaps,
		DurationMs:    rep.DurationMs,
		AIGuidance:    guidance,
	}, true)
}

func compactStageData(st probe.StageResult, omitDuplicateLogs bool) map[string]any {
	data := st.Data
	_, hasHealthyQueues := data["healthy_queues"]
	if queues, ok := data["queues"].([]probe.RabbitQueueInfo); ok || hasHealthyQueues {
		var problem []probe.RabbitQueueInfo
		healthy, _ := data["healthy_queues"].(int)
		for _, q := range queues {
			if q.IsProblem() {
				problem = append(problem, q)
			} else {
				healthy++
			}
		}
		out := map[string]any{"healthy_queues": healthy}
		if prevTotal, ok := data["problem_queues_total"].(int); ok && prevTotal > len(problem) {
			out["problem_queues_total"] = prevTotal
		}
		if len(problem) > 0 {
			if len(problem) > 15 {
				if _, hasTotal := out["problem_queues_total"]; !hasTotal {
					out["problem_queues_total"] = len(problem)
				}
				problem = problem[:15]
			}
			out["queues"] = problem
		}
		return out
	}

	if jobs, ok := data["jobs"].([]probe.RundeckJobInfo); ok && (st.Kind == probe.StageKindRundeck || (st.Kind == "" && strings.Contains(strings.ToLower(st.Name), "rundeck"))) {
		var problemJobs []probe.RundeckJobInfo
		for _, j := range jobs {
			if j.IsProblem() {
				problemJobs = append(problemJobs, j)
			}
		}
		out := map[string]any{"total_jobs": len(jobs)}
		if len(problemJobs) > 0 {
			out["problem_jobs"] = problemJobs
		}
		if running, ok := data["running"].([]probe.RundeckExecInfo); ok && len(running) > 0 {
			out["running"] = running
		}
		return out
	}

	_, hasDeploys := data["deployments"]
	_, hasPods := data["pods"]
	_, hasHealthyDeploys := data["healthy_deployments"]
	_, hasHealthyPods := data["healthy_pods"]
	if hasDeploys || hasPods || hasHealthyDeploys || hasHealthyPods {
		out := make(map[string]any)
		if deploys, ok := data["deployments"].([]probe.K8sDeployInfo); ok || hasHealthyDeploys {
			var keep []probe.K8sDeployInfo
			healthy, _ := data["healthy_deployments"].(int)
			for _, d := range deploys {
				if d.IsProblem(st.Filtered) {
					keep = append(keep, d)
				} else {
					healthy++
				}
			}
			out["healthy_deployments"] = healthy
			if prevTotal, ok := data["problem_deployments_total"].(int); ok && prevTotal > len(keep) {
				out["problem_deployments_total"] = prevTotal
			}
			if len(keep) > 0 {
				out["deployments"] = keep
			}
		}
		if pods, ok := data["pods"].([]probe.K8sPodInfo); ok || hasHealthyPods {
			var keep []probe.K8sPodInfo
			healthy, _ := data["healthy_pods"].(int)
			for _, p := range pods {
				if p.IsProblem() {
					keep = append(keep, p)
				} else {
					healthy++
				}
			}
			out["healthy_pods"] = healthy
			if prevTotal, ok := data["problem_pods_total"].(int); ok && prevTotal > len(keep) {
				out["problem_pods_total"] = prevTotal
			}
			if len(keep) > 0 {
				out["pods"] = keep
			}
		}
		if evs, ok := data["warning_events"].([]probe.K8sEventInfo); ok && len(evs) > 0 {
			out["warning_events"] = evs[:min(len(evs), 10)]
		}
		if empty, ok := data["empty_endpoints"].([]string); ok && len(empty) > 0 {
			out["empty_endpoints"] = empty
		}
		if logs, ok := data["matched_logs"]; ok {
			if typed, ok := logs.([]probe.LogEntry); ok {
				if omitDuplicateLogs {
					out["matched_logs_count"] = len(typed)
				} else {
					out["matched_logs"] = compactMatchedLogs(typed)
				}
			} else if !omitDuplicateLogs {
				out["matched_logs"] = logs
			}
		}
		return out
	}

	if logs, ok := data["sample_logs"].([]probe.LogEntry); ok {
		out := maps.Clone(data)
		if omitDuplicateLogs {
			delete(out, "sample_logs")
			out["sample_logs_count"] = len(logs)
		} else {
			out["sample_logs"] = compactMatchedLogs(logs)
		}
		return out
	}
	if logs, ok := data["recent_sample"].([]probe.LogEntry); ok {
		out := maps.Clone(data)
		out["recent_sample"] = compactMatchedLogs(logs)
		return out
	}

	if st.Kind == probe.StageKindLookupDB || st.Kind == probe.StageKindWorkspaceDB {
		return compactDBStageData(data)
	}
	return data
}

const (
	aiLogTotalBudget   = 12000
	aiLogMinPerEntry   = 300
	aiLogMaxPerEntry   = 4000
	aiDBTotalBudget    = 24000
	aiDBMinPerQuery    = 2000
	aiDBMaxCellChars   = 2000
	textLogTotalBudget = 8000
	textLogMinPerEntry = 240
	textLogMaxPerEntry = 2000
)

func compactDBStageData(data map[string]any) map[string]any {
	keys := slices.Sorted(maps.Keys(data))
	var queryKeys []string
	out := make(map[string]any, len(data))
	for _, k := range keys {
		if _, ok := data[k].([]map[string]any); ok {
			queryKeys = append(queryKeys, k)
		} else {
			out[k] = data[k]
		}
	}
	if len(queryKeys) == 0 {
		return data
	}

	sanitized := make([][]map[string]any, len(queryKeys))
	rowSizes := make([][]int, len(queryKeys))
	queryTotals := make([]int, len(queryKeys))
	for i, k := range queryKeys {
		rows := data[k].([]map[string]any)
		sanitized[i] = make([]map[string]any, len(rows))
		rowSizes[i] = make([]int, len(rows))
		for rIdx, row := range rows {
			clean := compactDBRow(row)
			sanitized[i][rIdx] = clean
			b, _ := json.Marshal(clean)
			rowSizes[i][rIdx] = len(b)
			queryTotals[i] += len(b)
		}
	}

	budgets := waterFillBudgets(queryTotals, aiDBTotalBudget, aiDBMinPerQuery, aiDBTotalBudget)
	for i, k := range queryKeys {
		rows := sanitized[i]
		budget := budgets[i]
		kept := make([]map[string]any, 0, len(rows))
		used := 0
		for rIdx, row := range rows {
			sz := rowSizes[i][rIdx]
			if len(kept) > 0 && used+sz > budget {
				break
			}
			kept = append(kept, row)
			used += sz
		}
		out[k] = kept
		if len(kept) < len(rows) {
			out[k+"_meta"] = map[string]any{
				"total_rows": len(rows),
				"shown_rows": len(kept),
				"truncated":  true,
			}
		}
	}
	return out
}

func compactDBRow(row map[string]any) map[string]any {
	out := make(map[string]any, len(row))
	for k, v := range row {
		switch x := v.(type) {
		case string:
			out[k] = truncateText(x, aiDBMaxCellChars)
		case map[string]any, []any:
			if b, err := json.Marshal(x); err == nil && len(b) > aiDBMaxCellChars {
				out[k] = truncateText(string(b), aiDBMaxCellChars)
				continue
			}
			out[k] = x
		default:
			out[k] = v
		}
	}
	return out
}

// waterFillBudgets allocates totalBudget across entries so short lines only consume
// their actual length and unused characters flow to longer lines, clamped to [minPer, maxPer].
func waterFillBudgets(lengths []int, totalBudget, minPer, maxPer int) []int {
	n := len(lengths)
	if n == 0 {
		return nil
	}
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	slices.SortFunc(idx, func(a, b int) int { return cmp.Compare(lengths[a], lengths[b]) })

	out := make([]int, n)
	remaining := totalBudget
	for pos, orig := range idx {
		left := n - pos
		share := min(max(remaining/left, minPer), maxPer)
		if lengths[orig] <= share {
			out[orig] = lengths[orig]
			remaining = max(remaining-lengths[orig], 0)
		} else {
			for _, rest := range idx[pos:] {
				out[rest] = share
			}
			break
		}
	}
	return out
}

func truncateText(s string, maxChars int) string {
	if maxChars <= 0 || len(s) <= maxChars {
		return s
	}
	if utf8.RuneCountInString(s) <= maxChars {
		return s
	}
	n := 0
	for i := range s {
		if n == maxChars {
			return s[:i] + "..."
		}
		n++
	}
	return s
}

func compactMatchedLogs(items []probe.LogEntry) []probe.LogEntry {
	seen := make(map[string]bool, len(items))
	out := make([]probe.LogEntry, 0, len(items))
	for _, l := range items {
		key := l.App + "\x00" + l.Message
		if seen[key] {
			continue
		}
		seen[key] = true
		if !isHighSignalLog(l) {
			l.Raw = ""
		}
		out = append(out, l)
	}
	lengths := make([]int, len(out))
	for i, l := range out {
		lengths[i] = max(len(l.Message), len(l.Raw))
	}
	budgets := waterFillBudgets(lengths, aiLogTotalBudget, aiLogMinPerEntry, aiLogMaxPerEntry)
	for i := range out {
		out[i].Message = truncateText(out[i].Message, budgets[i])
		if out[i].Raw != "" {
			out[i].Raw = truncateText(out[i].Raw, budgets[i])
		}
	}
	return out
}

func isHighSignalLog(l probe.LogEntry) bool {
	switch strings.ToUpper(l.Level) {
	case "ERROR", "WARN", "FATAL", "PANIC":
		return true
	}
	combined := strings.ToLower(l.Message + " " + l.Raw)
	return slices.ContainsFunc(probe.HighSignalLogKeywords, func(kw string) bool { return strings.Contains(combined, kw) })
}

func compactTimeline(items []probe.TimelineEvent) []probe.TimelineEvent {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(items))
	out := make([]probe.TimelineEvent, 0, min(len(items), 18))
	for _, ev := range items {
		key := ev.Source + "\x00" + ev.Event
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ev)
		if len(out) >= 18 {
			break
		}
	}
	lengths := make([]int, len(out))
	for i, ev := range out {
		lengths[i] = len(ev.Event)
	}
	budgets := waterFillBudgets(lengths, aiLogTotalBudget, aiLogMinPerEntry, aiLogMaxPerEntry)
	for i := range out {
		out[i].Event = truncateText(out[i].Event, budgets[i])
	}
	return out
}
