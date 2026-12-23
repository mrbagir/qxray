package report

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/mrbagir/qxray/internal/probe"
)

var (
	uuidKindRe       = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	numericKindRe    = regexp.MustCompile(`^[0-9]+$`)
	prefixedIDKindRe = regexp.MustCompile(`^[A-Za-z]{2,12}[-_]?[0-9]{3,}$`)
)

const maxEventsFileBytes = 10 << 20 // 10 MB

// StageMetric records anonymized execution status and latency for one probe stage.
type StageMetric struct {
	Name       string `json:"name"`
	Provider   string `json:"provider,omitempty"`
	Status     string `json:"status"`
	DurationMs int64  `json:"duration_ms,omitempty"`
	ErrKind    string `json:"err_kind,omitempty"`
}

// GapMetric records a missing capability or unreachable probe without raw hints.
type GapMetric struct {
	Probe  string `json:"probe"`
	Reason string `json:"reason"`
}

// ExecutionEvent stores local-only metadata about a single qxray CLI invocation (zero PII/secrets).
type ExecutionEvent struct {
	Timestamp     string         `json:"ts"`
	Version       string         `json:"qxray_version,omitempty"`
	OS            string         `json:"os"`
	Command       string         `json:"command"`
	Env           string         `json:"env,omitempty"`
	Workspace     string         `json:"workspace,omitempty"`
	WorkspaceFlag string         `json:"workspace_flag,omitempty"`
	Format        string         `json:"format,omitempty"`
	PreviousFlag  bool           `json:"previous_flag,omitempty"`
	HasApp        bool           `json:"has_app,omitempty"`
	HasGrep       bool           `json:"has_grep,omitempty"`
	OnlyStages    []string       `json:"only_stages,omitempty"`
	K8sRoute      string         `json:"k8s_route,omitempty"`
	TargetHash    string         `json:"target_hash,omitempty"`
	InputKind     string         `json:"input_kind,omitempty"`
	Verdict       string         `json:"verdict,omitempty"`
	ExitCode      int            `json:"exit_code"`
	DurationMs    int64          `json:"duration_ms"`
	OutputBytes   int            `json:"output_bytes,omitempty"`
	ProvidersUsed []string       `json:"providers_used,omitempty"`
	Stages        []StageMetric  `json:"stages,omitempty"`
	Gaps          []GapMetric    `json:"gaps,omitempty"`
	Findings      map[string]int `json:"findings,omitempty"`
	ValidateKind  string         `json:"validate_kind,omitempty"`
	ValidateValid *bool          `json:"validate_valid,omitempty"`
	ErrorKind     string         `json:"error_kind,omitempty"`
}

// CountItem represents a ranked count in telemetry summaries.
type CountItem struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// TelemetrySummary aggregates local execution metadata over a time window.
type TelemetrySummary struct {
	Window           string         `json:"window"`
	TotalRuns        int            `json:"total_runs"`
	ByCommand        map[string]int `json:"by_command"`
	ByWorkspace      map[string]int `json:"by_workspace,omitempty"`
	ByEnv            map[string]int `json:"by_env,omitempty"`
	CheckTotal       int            `json:"check_total"`
	CheckRepeat5m    int            `json:"check_repeat_5m"`
	ValidatePassed   int            `json:"validate_passed"`
	ValidateFailed   int            `json:"validate_failed"`
	AvgDurationMs    int64          `json:"avg_duration_ms"`
	MaxOutputBytes   int            `json:"max_output_bytes"`
	AvgAIOutputBytes int            `json:"avg_ai_output_bytes"`
	TopGaps          []CountItem    `json:"top_gaps,omitempty"`
	TopStageErrors   []CountItem    `json:"top_stage_errors,omitempty"`
	TopFindings      []CountItem    `json:"top_findings,omitempty"`
}

// HashTarget returns a 12-hex-char SHA-256 prefix of raw, or "" if blank.
func HashTarget(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:6])
}

// ClassifyInputKind categorizes raw user input shape without storing any PII.
func ClassifyInputKind(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.ContainsAny(s, " \t\n\r") {
		return "free_text"
	}
	switch {
	case uuidKindRe.MatchString(s):
		return "uuid"
	case numericKindRe.MatchString(s):
		return "numeric"
	case prefixedIDKindRe.MatchString(s):
		return "prefixed_id"
	default:
		return "other"
	}
}

var errorKindRules = []struct {
	kind   string
	tokens []string
}{
	{"sqlguard_rejected", []string{"select-only", "sqlguard", "forbidden keyword", "read-only sql"}},
	{"http_401", []string{"http 401", "unauthorized"}},
	{"http_403", []string{"http 403", "forbidden"}},
	{"http_404", []string{"http 404", "not found"}},
	{"http_500", []string{"http 500"}},
	{"http_502", []string{"http 502"}},
	{"http_503", []string{"http 503"}},
	{"timeout", []string{"timeout", "deadline exceeded"}},
	{"connection_refused", []string{"connection refused"}},
	{"yaml_parse", []string{"yaml", "unmarshal"}},
	{"not_configured", []string{"not configured"}},
	{"query_error", []string{"query", "sql"}},
}

// ClassifyErrorKind maps an error or summary string into a canonical bucket without leaking details.
func ClassifyErrorKind(text string) string {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return ""
	}
	for _, r := range errorKindRules {
		if slices.ContainsFunc(r.tokens, func(tok string) bool { return strings.Contains(lower, tok) }) {
			return r.kind
		}
	}
	return "other"
}

// TelemetryDisabled reports whether local execution metadata recording is turned off via env.
func TelemetryDisabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("QXRAY_TELEMETRY_OFF")))
	return v == "1" || v == "true" || v == "yes"
}

// EventsFilePath returns the path to the local execution events JSONL file.
func EventsFilePath(configDir string) string {
	return filepath.Join(configDir, "history", "events.jsonl")
}

// ReportMeta carries non-PII CLI flags and active provider route metadata for telemetry.
type ReportMeta struct {
	HasApp     bool
	HasGrep    bool
	OnlyStages []string
	K8sRoute   string
}

// RecordReport converts a completed diagnostic Report into anonymized local telemetry.
func RecordReport(configDir, ver, cmd, format, wsFlag, rawTarget string, previous bool, meta ReportMeta, rep *probe.Report, outBytes int) {
	if rep == nil {
		return
	}
	stages := make([]StageMetric, 0, len(rep.Stages))
	for _, st := range rep.Stages {
		sm := StageMetric{Name: st.Name, Provider: st.Provider, Status: string(st.Status), DurationMs: st.DurationMs}
		if st.Provider == "none" && st.Status != probe.SeverityInfo {
			sm.ErrKind = ClassifyErrorKind(st.Summary)
		} else if st.Status != probe.SeverityOK && st.Status != probe.SeverityInfo {
			if ek := ClassifyErrorKind(st.Summary); ek != "" && ek != "other" {
				sm.ErrKind = ek
			}
		}
		stages = append(stages, sm)
	}
	gaps := make([]GapMetric, len(rep.Gaps))
	for i, g := range rep.Gaps {
		gaps[i] = GapMetric{Probe: g.Probe, Reason: string(g.Reason)}
	}
	findings := make(map[string]int)
	for _, f := range rep.Findings {
		findings[string(f.Severity)+":"+f.Category]++
	}
	inputKind := ""
	if cmd == "check" || cmd == "trace" {
		inputKind = ClassifyInputKind(rawTarget)
	}
	_ = RecordExecution(configDir, ExecutionEvent{
		Version:       ver,
		Command:       cmd,
		Env:           rep.Env,
		Workspace:     rep.Workspace,
		WorkspaceFlag: wsFlag,
		Format:        strings.ToLower(strings.TrimSpace(format)),
		PreviousFlag:  previous,
		HasApp:        meta.HasApp,
		HasGrep:       meta.HasGrep,
		OnlyStages:    meta.OnlyStages,
		K8sRoute:      meta.K8sRoute,
		TargetHash:    HashTarget(rawTarget),
		InputKind:     inputKind,
		Verdict:       rep.Verdict.Status,
		DurationMs:    rep.DurationMs,
		OutputBytes:   outBytes,
		ProvidersUsed: rep.ProvidersUsed,
		Stages:        stages,
		Gaps:          gaps,
		Findings:      findings,
	})
}

// RecordDoctor records anonymized connectivity check metrics from `qxray doctor`.
func RecordDoctor(configDir, ver, format, envName, k8sRoute string, checks []probe.DoctorCheck, durMs int64, exitCode int) {
	stages := make([]StageMetric, 0, len(checks))
	for _, c := range checks {
		if !c.Configured {
			continue
		}
		sm := StageMetric{Name: c.Name, Status: "OK", DurationMs: c.LatencyMs}
		if !c.Reachable {
			sm.Status = "FAIL"
			sm.ErrKind = ClassifyErrorKind(c.Detail)
		}
		stages = append(stages, sm)
	}
	_ = RecordExecution(configDir, ExecutionEvent{
		Version:    ver,
		Command:    "doctor",
		Env:        envName,
		Format:     strings.ToLower(strings.TrimSpace(format)),
		K8sRoute:   k8sRoute,
		ExitCode:   exitCode,
		DurationMs: durMs,
		Stages:     stages,
	})
}

// RecordExecution appends a single ExecutionEvent to <configDir>/history/events.jsonl locally.
func RecordExecution(configDir string, ev ExecutionEvent) error {
	if configDir == "" || TelemetryDisabled() {
		return nil
	}
	ev.Timestamp = cmp.Or(ev.Timestamp, time.Now().UTC().Format(time.RFC3339))
	ev.OS = cmp.Or(ev.OS, runtime.GOOS+"/"+runtime.GOARCH)

	dir := filepath.Join(configDir, "history")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, "events.jsonl")
	if info, err := os.Stat(path); err == nil && info.Size() > maxEventsFileBytes {
		_ = os.Rename(path, path+".1")
	}

	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// LoadEvents reads local execution events from events.jsonl filtered by optional since timestamp.
func LoadEvents(configDir string, since time.Time) ([]ExecutionEvent, error) {
	if configDir == "" {
		return nil, nil
	}
	f, err := os.Open(EventsFilePath(configDir))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []ExecutionEvent
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev ExecutionEvent
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		if !since.IsZero() {
			if ts, pErr := time.Parse(time.RFC3339, ev.Timestamp); pErr == nil && ts.Before(since) {
				continue
			}
		}
		out = append(out, ev)
	}
	return out, scanner.Err()
}

// SummarizeEvents aggregates execution events into a TelemetrySummary.
func SummarizeEvents(events []ExecutionEvent, windowLabel string) TelemetrySummary {
	s := TelemetrySummary{
		Window:      windowLabel,
		TotalRuns:   len(events),
		ByCommand:   make(map[string]int),
		ByWorkspace: make(map[string]int),
		ByEnv:       make(map[string]int),
	}
	if len(events) == 0 {
		return s
	}

	var totalDur int64
	var aiBytesSum, aiCount int
	lastCheckByTarget := make(map[string]time.Time)
	gapCounts := make(map[string]int)
	stageErrCounts := make(map[string]int)
	findingCounts := make(map[string]int)

	for _, ev := range events {
		s.ByCommand[ev.Command]++
		if ev.Workspace != "" {
			s.ByWorkspace[ev.Workspace]++
		}
		if ev.Env != "" {
			s.ByEnv[ev.Env]++
		}
		totalDur += ev.DurationMs
		s.MaxOutputBytes = max(s.MaxOutputBytes, ev.OutputBytes)
		if strings.EqualFold(ev.Format, "ai") && ev.OutputBytes > 0 {
			aiBytesSum += ev.OutputBytes
			aiCount++
		}

		if ev.Command == "check" {
			s.CheckTotal++
			if ev.TargetHash != "" {
				if ts, err := time.Parse(time.RFC3339, ev.Timestamp); err == nil {
					if prev, ok := lastCheckByTarget[ev.TargetHash]; ok && ts.Sub(prev) <= 5*time.Minute && ts.Sub(prev) >= 0 {
						s.CheckRepeat5m++
					}
					lastCheckByTarget[ev.TargetHash] = ts
				}
			}
		}
		if ev.Command == "validate" && ev.ValidateValid != nil {
			if *ev.ValidateValid {
				s.ValidatePassed++
			} else {
				s.ValidateFailed++
			}
		}
		for _, g := range ev.Gaps {
			gapCounts[g.Probe+":"+g.Reason]++
		}
		for _, st := range ev.Stages {
			if st.ErrKind != "" {
				stageErrCounts[st.Name+":"+st.ErrKind]++
			}
		}
		for k, cnt := range ev.Findings {
			findingCounts[k] += cnt
		}
	}

	s.AvgDurationMs = totalDur / int64(len(events))
	if aiCount > 0 {
		s.AvgAIOutputBytes = aiBytesSum / aiCount
	}
	s.TopGaps = topCounts(gapCounts, 8)
	s.TopStageErrors = topCounts(stageErrCounts, 8)
	s.TopFindings = topCounts(findingCounts, 8)
	return s
}

func topCounts(m map[string]int, limit int) []CountItem {
	if len(m) == 0 {
		return nil
	}
	items := make([]CountItem, 0, len(m))
	for k, v := range m {
		items = append(items, CountItem{Key: k, Count: v})
	}
	slices.SortFunc(items, func(a, b CountItem) int {
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return cmp.Compare(a.Key, b.Key)
	})
	if limit > 0 {
		return items[:min(len(items), limit)]
	}
	return items
}

// RenderStatsText formats a TelemetrySummary for terminal output.
func RenderStatsText(s TelemetrySummary, path string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "qxray local telemetry (%s) | file=%s\n", s.Window, path)
	if s.TotalRuns == 0 {
		b.WriteString("\nNo local execution events recorded yet.\n")
		return b.String()
	}

	fmt.Fprintf(&b, "\nTotal runs: %d | Avg duration: %dms | Max output: %dB", s.TotalRuns, s.AvgDurationMs, s.MaxOutputBytes)
	if s.AvgAIOutputBytes > 0 {
		fmt.Fprintf(&b, " | Avg --format ai: %dB", s.AvgAIOutputBytes)
	}
	b.WriteByte('\n')

	if s.CheckTotal > 0 {
		fmt.Fprintf(&b, "Check 1-shot: %d/%d (repeat <=5m: %d)\n", s.CheckTotal-s.CheckRepeat5m, s.CheckTotal, s.CheckRepeat5m)
	}
	if s.ValidatePassed+s.ValidateFailed > 0 {
		fmt.Fprintf(&b, "Validate: %d passed, %d failed\n", s.ValidatePassed, s.ValidateFailed)
	}

	writeSection := func(title string, width int, items []CountItem) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n[%s]\n", title)
		for _, it := range items {
			fmt.Fprintf(&b, "  %-*s %d\n", width, it.Key, it.Count)
		}
	}
	writeSection("COMMANDS", 28, topCounts(s.ByCommand, 10))
	writeSection("WORKSPACES", 28, topCounts(s.ByWorkspace, 10))
	writeSection("ENVIRONMENTS", 28, topCounts(s.ByEnv, 10))
	writeSection("TOP GAPS", 44, s.TopGaps)
	writeSection("TOP STAGE ERRORS", 44, s.TopStageErrors)
	writeSection("TOP FINDINGS", 44, s.TopFindings)
	return b.String()
}
