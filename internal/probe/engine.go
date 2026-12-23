package probe

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

type Engine struct {
	backend  InfraBackend
	registry *Registry
}

func NewEngine(backend InfraBackend, registry *Registry) *Engine {
	return &Engine{backend: backend, registry: registry}
}

// StageFilter restricts which probe stages run during Investigate.
// An empty map means all configured stages are enabled.
type StageFilter map[string]bool

var (
	escapedQuoteRe = regexp.MustCompile(`\\+"`)
	stageAliases   = map[string]string{
		"lookup":    "lookup",
		"db":        "db",
		"workspace": "db",
		"rabbit":    "rabbit",
		"rabbitmq":  "rabbit",
		"redis":     "redis",
		"rundeck":   "rundeck",
		"k8s":       "k8s",
		"pods":      "k8s",
		"logs":      "k8s",
	}
)

// ParseStageFilter parses a comma-separated --only list into canonical stage names.
func ParseStageFilter(raw string) (StageFilter, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	out := make(StageFilter)
	for _, tok := range strings.Split(trimmed, ",") {
		k := strings.ToLower(strings.TrimSpace(tok))
		if k == "" {
			continue
		}
		canon, ok := stageAliases[k]
		if !ok {
			return nil, fmt.Errorf("invalid --only stage %q: expected lookup, db, rabbit, redis, rundeck, or k8s", strings.TrimSpace(tok))
		}
		out[canon] = true
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func (f StageFilter) want(stage string) bool {
	return len(f) == 0 || f[stage]
}

// Names returns the sorted canonical stage names enabled in the filter.
func (f StageFilter) Names() []string {
	if len(f) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(f))
}

// Investigate runs multi-stage diagnostics for an entity ID, reference, or identifier.
func (e *Engine) Investigate(ctx context.Context, rawInput, workspaceHint string, previous bool, only StageFilter) *Report {
	start := time.Now()
	caps := e.backend.Capabilities()
	rep := &Report{
		RunID:     fmt.Sprintf("%s-%s", start.Format("20060102-150405"), sanitizeID(rawInput)),
		Timestamp: start,
		Mode:      "check",
		Input:     rawInput,
		Env:       e.backend.EnvName(),
		Context: ResolvedContext{
			ID:       normalizeEntityInput(rawInput),
			RawInput: strings.TrimSpace(rawInput),
		},
	}

	e.appendLoadErrorGap(rep)
	if !caps.Any() {
		rep.Workspace = cmp.Or(strings.TrimSpace(workspaceHint), "generic")
		rep.Gaps = append(rep.Gaps, Gap{
			Probe:  "env.config",
			Reason: GapNoProviders,
			Hint:   "No infrastructure providers are configured. Run 'qxray setup' (interactive) or 'qxray doctor' to check your .env / kubeconfig.",
		})
		finalizeReport(rep, e.backend.ProvidersUsed(), start)
		return rep
	}

	// Stage 1: Declarative Lookup DB (from matched workspace or default preset) to extract entity_type/trace_id/vars
	initialWS := e.registry.ResolveWorkspace(workspaceHint, rawInput, "", nil)
	defPreset := e.registry.DefaultPreset()
	lookupSource := initialWS
	if lookupSource == nil {
		lookupSource = defPreset
	}
	if only.want("lookup") && caps.DB && lookupSource != nil && len(lookupSource.Lookup) > 0 {
		st, findings, timeline, gap := e.runLookupQueries(ctx, lookupSource.Name, lookupSource.Lookup, &rep.Context)
		rep.Timeline = append(rep.Timeline, timeline...)
		appendStage(nil, rep, st, findings, gap)
	}

	ws := e.registry.ResolveWorkspace(workspaceHint, rawInput, rep.Context.EntityType, rep.Context.Apps)
	if ws == nil && defPreset != nil {
		ws = defPreset
	}
	if ws != nil {
		rep.Workspace = ws.Name
	} else {
		rep.Workspace = "generic"
		rep.Gaps = append(rep.Gaps, Gap{
			Probe:  "workspace.yaml",
			Reason: GapNoWorkspace,
			Hint:   "No matching ./.qxray.yaml or ~/.config/qxray/workspaces/<name>.yaml found. Run 'qxray discover --format json' or 'qxray schema' to create one and verify with 'qxray validate <file>'.",
		})
	}

	e.runParallelStages(ctx, rep, ws, caps, previous, only)
	finalizeReport(rep, e.backend.ProvidersUsed(), start)
	return rep
}

// Trace starts from a trace/request/correlation ID via targeted K8s pod logs (when --app is set)
// or broad log search, extracts entity IDs/apps, then runs configured probes.
func (e *Engine) Trace(ctx context.Context, traceID, workspaceHint, appFilter string, lastMinutes int) *Report {
	start := time.Now()
	if lastMinutes <= 0 {
		lastMinutes = 180
	}
	caps := e.backend.Capabilities()
	rep := &Report{
		RunID:     fmt.Sprintf("%s-trace-%s", start.Format("20060102-150405"), sanitizeID(traceID)),
		Timestamp: start,
		Mode:      "trace",
		Input:     traceID,
		Env:       e.backend.EnvName(),
		Context:   ResolvedContext{TraceID: traceID, RawInput: traceID, LastWindowMinute: lastMinutes},
	}
	e.appendLoadErrorGap(rep)

	wsHint := e.registry.ResolveWorkspace(workspaceHint, "", "", nil)
	targetNS, targets := wsHint.ResolveK8sTargets(e.backend.EnvName(), e.backend.Namespace())
	explicitApps := splitCSVApps(appFilter)
	if len(explicitApps) > 0 {
		targets = make([]K8sTarget, 0, len(explicitApps))
		for _, a := range explicitApps {
			targets = append(targets, K8sTarget{Deployment: a})
		}
	}
	var targetApps []string
	for _, t := range targets {
		if t.Deployment != "" {
			targetApps = append(targetApps, t.Deployment)
		}
	}

	var (
		logs []LogEntry
		prov string
		err  error
	)
	if len(targets) > 0 {
		logs, prov, err = e.backend.FetchTargetedLogs(ctx, targetNS, targets, traceID, lastMinutes, 2000, false)
	} else {
		logs, prov, err = e.backend.BroadLogSearch(ctx, targetNS, traceID, targetApps, lastMinutes, 80)
	}
	traceDur := time.Since(start)
	var partialTraceErr *PartialLogError
	isPartialTrace := errors.As(err, &partialTraceErr)
	if err != nil && !isPartialTrace {
		st, gap := failStage("0. Trace Logs", StageKindLogs, SeverityWarn, "Failed to trace identifier in logs: "+err.Error(), traceDur,
			"log.trace", GapUnreachable, "Configure LOKI_URL, KIBANA_URL/ELASTIC_URL, HYPERDX_URL+HYPERDX_API_KEY, or Kubernetes access in .env and run 'qxray doctor'.")
		appendStage(nil, rep, st, nil, gap)
	} else {
		appSet := make(map[string]struct{})
		matchedAppSet := make(map[string]struct{})
		for _, a := range explicitApps {
			appSet[a] = struct{}{}
		}
		for _, l := range logs {
			if app := cmp.Or(strings.TrimSpace(l.App), strings.TrimSpace(l.Pod)); app != "" {
				appSet[app] = struct{}{}
				matchedAppSet[app] = struct{}{}
			}
			if rep.Context.ID == "" {
				if m := entityIDExtractRe.FindStringSubmatch(l.Message + " " + l.Raw); len(m) > 1 {
					rep.Context.ID = m[1]
				}
			}
		}
		rep.Context.Apps = slices.Sorted(maps.Keys(appSet))
		selected := selectRelevantLogs(logs, 15, e.matchesAnyLogRule)
		appendLogTimeline(rep, selected, len(selected))

		status := SeverityOK
		var gap *Gap
		stageData := map[string]any{
			"apps":         rep.Context.Apps,
			"sample_logs":  selected,
			"matched_rows": len(logs),
		}
		if isPartialTrace {
			status = SeverityWarn
			gap = &Gap{Probe: "log.trace", Reason: GapPartialLogFetch, Hint: partialTraceErr.Error()}
		} else if len(logs) == 0 {
			status = SeverityWarn
			if len(targets) > 0 && caps.K8s {
				pods, noPods := e.inspectTargetPods(ctx, targetNS, targets)
				if noPods {
					gap = e.noMatchingPodsGap("log.trace", targetNS, targetDeploymentNames(targets))
				} else {
					hint := fmt.Sprintf("No logs matched %q in the last %d minutes (%s).", traceID, lastMinutes, widenWindowAdvice(lastMinutes))
					if len(pods) > 0 {
						stageData["scanned_pods"] = pods[:min(len(pods), 10)]
						if podsStartedWithinWindow(pods, lastMinutes) {
							hint += " Note: one or more scanned pods started within the lookback window (possible restart/deploy); older container logs may be gone."
						}
					}
					gap = &Gap{Probe: "log.trace", Reason: GapNoLogsFound, Hint: hint}
				}
			} else {
				hint := fmt.Sprintf("No logs matched %q in the last %d minutes (%s", traceID, lastMinutes, widenWindowAdvice(lastMinutes))
				if len(explicitApps) == 0 {
					hint += ", or pass --app <deployment1,deployment2> to search live K8s pod logs"
				}
				hint += ")."
				gap = &Gap{Probe: "log.trace", Reason: GapNoLogsFound, Hint: hint}
			}
		}
		appendStage(nil, rep, StageResult{
			Name:       "0. Trace Logs",
			Kind:       StageKindLogs,
			Status:     status,
			Provider:   prov,
			Summary:    fmt.Sprintf("%d log entries across %d app(s); extracted id=%q", len(logs), len(matchedAppSet), rep.Context.ID),
			DurationMs: traceDur.Milliseconds(),
			Data:       stageData,
		}, nil, gap)
		e.evaluateLogRules(rep, logs)
	}

	ws := e.registry.ResolveWorkspace(workspaceHint, rep.Context.ID, rep.Context.EntityType, rep.Context.Apps)
	defPreset := e.registry.DefaultPreset()
	if ws == nil {
		ws = defPreset
	}
	if ws != nil && caps.DB && len(ws.Lookup) > 0 && rep.Context.ID != "" {
		st, findings, timeline, gap := e.runLookupQueries(ctx, ws.Name, ws.Lookup, &rep.Context)
		rep.Timeline = append(rep.Timeline, timeline...)
		appendStage(nil, rep, st, findings, gap)
		if refined := e.registry.ResolveWorkspace(workspaceHint, rep.Context.ID, rep.Context.EntityType, rep.Context.Apps); refined != nil {
			ws = refined
		}
	}

	rep.Workspace = "generic"
	if ws != nil {
		rep.Workspace = ws.Name
	}
	if rep.Context.ID != "" || ws != nil {
		e.runParallelStages(ctx, rep, ws, caps, false, nil)
	}

	finalizeReport(rep, e.backend.ProvidersUsed(), start)
	return rep
}

// Recent scans errors & anomalies in the last N minutes without needing an entity ID.
// Log routing policy:
//   - Targeted (-w <workspace>, ./.qxray.yaml, or --app): live Kubernetes pod logs FIRST.
//   - General (no workspace & no --app): broad log search (Loki / HyperDX / Kibana / K8s).
func (e *Engine) Recent(ctx context.Context, lastMinutes int, workspaceHint, appFilter, grep string, tailPerPod int, previous bool) *Report {
	start := time.Now()
	if lastMinutes <= 0 {
		lastMinutes = 10
	}
	caps := e.backend.Capabilities()

	ws := e.registry.ResolveWorkspace(workspaceHint, "", "", nil)
	wsName := ""
	if ws != nil {
		wsName = ws.Name
	}
	grepStr := strings.TrimSpace(grep)
	explicitTail := tailPerPod
	if tailPerPod <= 0 {
		if grepStr != "" {
			tailPerPod = 2000
		} else {
			tailPerPod = 120
		}
	}
	inputLabel := fmt.Sprintf("last=%dm workspace=%s app=%s", lastMinutes, cmp.Or(wsName, "*"), cmp.Or(strings.TrimSpace(appFilter), "*"))
	if grepStr != "" {
		inputLabel += " grep=" + grepStr
	}

	rep := &Report{
		RunID:     fmt.Sprintf("%s-recent-%dm", start.Format("20060102-150405"), lastMinutes),
		Timestamp: start,
		Mode:      "recent",
		Input:     inputLabel,
		Env:       e.backend.EnvName(),
		Workspace: wsName,
		Context:   ResolvedContext{LastWindowMinute: lastMinutes},
	}
	e.appendLoadErrorGap(rep)

	targetNS, targets := ws.ResolveK8sTargets(e.backend.EnvName(), e.backend.Namespace())
	explicitApps := splitCSVApps(appFilter)
	if len(explicitApps) > 0 {
		rep.Context.Apps = explicitApps
		targets = make([]K8sTarget, 0, len(explicitApps))
		for _, a := range explicitApps {
			targets = append(targets, K8sTarget{Deployment: a})
		}
	} else {
		for _, t := range targets {
			rep.Context.Apps = append(rep.Context.Apps, t.Deployment)
		}
	}
	appName := strings.Join(explicitApps, ",")

	var mu sync.Mutex
	g, gctx := errgroup.WithContext(ctx)

	// 1. Recent Logs
	g.Go(func() error {
		stStart := time.Now()
		var (
			logs []LogEntry
			prov string
			err  error
		)
		if len(targets) > 0 {
			logs, prov, err = e.backend.FetchTargetedLogs(gctx, targetNS, targets, grepStr, lastMinutes, tailPerPod, previous)
		} else {
			broadLimit := 100
			if explicitTail > 0 {
				broadLimit = min(explicitTail, 200)
			}
			logs, prov, err = e.backend.BroadLogSearch(gctx, targetNS, grepStr, nil, lastMinutes, broadLimit)
		}

		var partialRecentErr *PartialLogError
		isPartialRecent := errors.As(err, &partialRecentErr)
		if err != nil && !isPartialRecent {
			st, gap := failStage("1. Recent Logs", StageKindLogs, SeverityWarn, "Failed to fetch recent logs: "+err.Error(), time.Since(stStart),
				"recent.logs", GapUnreachable, "Configure LOKI_URL, KIBANA_URL/ELASTIC_URL, HYPERDX_URL+HYPERDX_API_KEY, or Kubernetes access in .env and run 'qxray doctor'.")
			appendStage(&mu, rep, st, nil, gap)
			return nil
		}

		matched := e.filterAlertOrRuleLogs(logs)
		if grepStr != "" {
			matched = logs
		}
		clusters, ids, traces := clusterLogs(matched)

		st := SeverityOK
		var findings []Finding
		var gap *Gap
		stageData := map[string]any{
			"clusters":            clusters,
			"extracted_ids":       ids,
			"extracted_trace_ids": traces,
		}
		if isPartialRecent {
			st = SeverityWarn
			gap = &Gap{Probe: "recent.logs", Reason: GapPartialLogFetch, Hint: partialRecentErr.Error()}
		}
		if len(matched) > 0 {
			st = SeverityWarn
			if len(clusters) > 0 {
				label := "error/warn log(s)"
				if grepStr != "" {
					label = fmt.Sprintf("matched log(s) (grep=%q)", grepStr)
				}
				findings = append(findings, Finding{
					Severity: SeverityWarn,
					Category: "RECENT_LOGS",
					Message:  fmt.Sprintf("%d %s (of %d lines) in the last %dm; top cluster (%vx): %v", len(matched), label, len(logs), lastMinutes, clusters[0]["count"], clusters[0]["signature"]),
				})
			}
		} else if grepStr != "" {
			st = SeverityWarn
			if caps.K8s && len(targets) > 0 {
				pods, noPods := e.inspectTargetPods(gctx, targetNS, targets)
				if noPods {
					gap = e.noMatchingPodsGap("recent.logs", targetNS, targetDeploymentNames(targets))
				} else {
					hint := fmt.Sprintf("No logs matched grep=%q in the last %dm via %s (%s, add -p/--previous, or check another log provider).", grepStr, lastMinutes, prov, widenWindowAdvice(lastMinutes))
					if explicitTail > 0 && explicitTail < 500 {
						hint += fmt.Sprintf(" Note: --tail %d only scanned the last %d raw lines per pod before --grep; omit --tail or increase it to search deeper.", explicitTail, explicitTail)
					}
					if len(pods) > 0 {
						stageData["scanned_pods"] = pods[:min(len(pods), 10)]
						if podsStartedWithinWindow(pods, lastMinutes) {
							hint += " Note: one or more scanned pods started within the lookback window (possible restart/deploy); older container logs may be gone."
						}
					}
					gap = &Gap{Probe: "recent.logs", Reason: GapNoLogsFound, Hint: hint}
				}
			} else {
				hint := fmt.Sprintf("No logs matched grep=%q in the last %dm via %s (%s, add -p/--previous, or check another log provider).", grepStr, lastMinutes, prov, widenWindowAdvice(lastMinutes))
				gap = &Gap{Probe: "recent.logs", Reason: GapNoLogsFound, Hint: hint}
			}
		} else if len(logs) == 0 && caps.K8s && len(targets) > 0 {
			if _, noPods := e.inspectTargetPods(gctx, targetNS, targets); noPods {
				st = SeverityWarn
				gap = e.noMatchingPodsGap("recent.logs", targetNS, targetDeploymentNames(targets))
			}
		} else if len(targets) > 0 && len(logs) > 0 {
			stageData["recent_sample"] = logs[max(0, len(logs)-5):]
		}
		summaryText := fmt.Sprintf("%d error/warn (of %d total) in %d cluster(s) over the last %dm", len(matched), len(logs), len(clusters), lastMinutes)
		if grepStr != "" {
			summaryText = fmt.Sprintf("%d matched log(s) (grep=%q) in %d cluster(s) over the last %dm", len(matched), grepStr, len(clusters), lastMinutes)
		}

		mu.Lock()
		defer mu.Unlock()
		rep.Stages = append(rep.Stages, StageResult{
			Name:       "1. Recent Logs",
			Kind:       StageKindLogs,
			Status:     st,
			Provider:   prov,
			Summary:    summaryText,
			DurationMs: time.Since(stStart).Milliseconds(),
			Data:       stageData,
		})
		rep.Findings = append(rep.Findings, findings...)
		if gap != nil {
			rep.Gaps = append(rep.Gaps, *gap)
		}
		selected := selectRelevantLogs(matched, 15, e.matchesAnyLogRule)
		appendLogTimeline(rep, selected, len(selected))
		e.evaluateLogRules(rep, matched)
		return nil
	})

	// Fast-path: when --grep is active, focus strictly on log search.
	if grepStr == "" {
		if caps.DB && ws != nil && len(ws.RecentQueries) > 0 && appName == "" {
			goStage(g, &mu, rep, func() (StageResult, []Finding, *Gap) {
				return e.runWorkspaceQueries(gctx, ws.Name, fmt.Sprintf("2. Recent DB (%s)", ws.Name), "workspace_recent."+ws.Name, ws.RecentQueries, rep.Context)
			})
		}
		if caps.K8s {
			goStage(g, &mu, rep, func() (StageResult, []Finding, *Gap) {
				var reqEnvs map[string][]string
				if ws != nil {
					reqEnvs = ws.K8s.RequiredEnvs
				}
				return e.runK8sHealthProbe(gctx, targetNS, rep.Context.Apps, reqEnvs)
			})
		}
		if caps.RabbitMQ {
			goStage(g, &mu, rep, func() (StageResult, []Finding, *Gap) {
				qFilters := rep.Context.Apps
				if ws != nil && len(ws.RabbitMQQueues) > 0 {
					qFilters = ws.RabbitMQQueues
				}
				return e.runRabbitProbe(gctx, qFilters)
			})
		}
		if caps.Redis && ws != nil && (len(ws.RedisChannels) > 0 || len(ws.RedisStreams) > 0) {
			goStage(g, &mu, rep, func() (StageResult, []Finding, *Gap) {
				return e.runRedisProbe(gctx, ws.RedisPrefixes, ws.RedisChannels, ws.RedisStreams)
			})
		}
	}

	_ = g.Wait()
	sortStages(rep.Stages)
	finalizeReport(rep, e.backend.ProvidersUsed(), start)
	return rep
}

func (e *Engine) runParallelStages(ctx context.Context, rep *Report, ws *WorkspaceSpec, caps Capabilities, previous bool, only StageFilter) {
	var mu sync.Mutex
	g, gctx := errgroup.WithContext(ctx)

	// Stage 2: Declarative Workspace YAML Queries
	if only.want("db") && caps.DB && ws != nil && len(ws.Queries) > 0 {
		goStage(g, &mu, rep, func() (StageResult, []Finding, *Gap) {
			return e.runWorkspaceQueries(gctx, ws.Name, fmt.Sprintf("2. Workspace DB (%s)", ws.Name), "workspace."+ws.Name, ws.Queries, rep.Context)
		})
	}

	var queueFilters, redisPrefixes, redisChannels, redisStreams []string
	var rundeckFilter string
	if ws != nil {
		queueFilters = ws.RabbitMQQueues
		rundeckFilter = ws.RundeckFilter
		redisPrefixes = ws.RedisPrefixes
		redisChannels = ws.RedisChannels
		redisStreams = ws.RedisStreams
	}

	// Stages 3-5: Only run configured providers (zero-noise; skip global RabbitMQ scan during check unless workspace filters or --only rabbit)
	if only.want("rabbit") && caps.RabbitMQ && (len(queueFilters) > 0 || (len(only) > 0 && only["rabbit"])) {
		goStage(g, &mu, rep, func() (StageResult, []Finding, *Gap) { return e.runRabbitProbe(gctx, queueFilters) })
	}
	if only.want("redis") && caps.Redis {
		goStage(g, &mu, rep, func() (StageResult, []Finding, *Gap) {
			return e.runRedisProbe(gctx, redisPrefixes, redisChannels, redisStreams)
		})
	}
	if only.want("rundeck") && caps.Rundeck && strings.TrimSpace(rundeckFilter) != "" {
		goStage(g, &mu, rep, func() (StageResult, []Finding, *Gap) { return e.runRundeckProbe(gctx, rundeckFilter) })
	}

	// Stage 6: Kubernetes Pods/Deployments & Auto-Correlated Logs
	if only.want("k8s") && (caps.K8s || caps.Logs) {
		g.Go(func() error {
			stStart := time.Now()
			targetNS, targets := ws.ResolveK8sTargets(e.backend.EnvName(), e.backend.Namespace())
			deployFilters := make([]string, 0, len(targets))
			for _, t := range targets {
				deployFilters = append(deployFilters, t.Deployment)
			}
			if len(deployFilters) == 0 && len(rep.Context.Apps) > 0 {
				deployFilters = rep.Context.Apps
			}

			var (
				st       StageResult
				findings []Finding
				gap      *Gap
			)
			// Skip unfiltered cluster-wide K8s health scan during check unless workspace defines targets, apps were discovered, or --only k8s was requested.
			runK8sHealth := caps.K8s && (len(deployFilters) > 0 || (len(only) > 0 && only["k8s"]))
			if runK8sHealth {
				var reqEnvs map[string][]string
				if ws != nil {
					reqEnvs = ws.K8s.RequiredEnvs
				}
				st, findings, gap = e.runK8sHealthProbe(gctx, targetNS, deployFilters, reqEnvs)
			} else {
				st = StageResult{Name: "6. Kubernetes & Logs", Kind: StageKindK8s, Status: SeverityOK, Provider: "logs", Summary: "Log correlation check (skipped unfiltered cluster-wide K8s scan)"}
			}

			var logEntries []LogEntry
			var logGap *Gap
			logLimit := 15
			corrPattern := buildCorrelationGrep(rep.Context)
			if rep.Mode == "check" && corrPattern != "" {
				if len(targets) > 0 {
					pass1Ctx, pass1Cancel := stageBudget(gctx, 13*time.Second, 2*time.Second)
					entries, prov, lErr := e.backend.FetchTargetedLogs(pass1Ctx, targetNS, targets, corrPattern, 60, 500, previous)
					pass1Cancel()
					var partialErr *PartialLogError
					if lErr == nil {
						logEntries = entries
					} else if errors.As(lErr, &partialErr) {
						logEntries = entries
						logGap = &Gap{
							Probe:  "k8s.logs",
							Reason: GapPartialLogFetch,
							Hint:   partialErr.Error(),
						}
					} else {
						logGap = &Gap{
							Probe:  "k8s.logs",
							Reason: GapLogFetchError,
							Hint:   fmt.Sprintf("Targeted pod log fetch incomplete (%v); try 'qxray recent --env %s --app <deployment> --grep %q'.", lErr, e.backend.EnvName(), corrPattern),
						}
					}
					if len(logEntries) == 0 && lErr == nil && prov == "direct:k8s-logs" {
						deadline, hasDeadline := gctx.Deadline()
						if !hasDeadline || time.Until(deadline) >= 8*time.Second {
							pass2Ctx, pass2Cancel := stageBudget(gctx, 8*time.Second, 2*time.Second)
							if entries, _, lErr := e.backend.FetchTargetedLogs(pass2Ctx, targetNS, targets, "", 60, 150, previous); lErr == nil {
								logEntries = e.filterAlertOrRuleLogs(entries)
								logLimit = 8
							}
							pass2Cancel()
						}
					}
				} else if caps.Logs {
					broadCtx, broadCancel := stageBudget(gctx, 12*time.Second, 2*time.Second)
					entries, prov, lErr := e.backend.BroadLogSearch(broadCtx, targetNS, corrPattern, deployFilters, 180, 40)
					broadCancel()
					if lErr == nil {
						logEntries = entries
						if !runK8sHealth && prov != "" {
							st.Provider = prov
							st.Summary = fmt.Sprintf("%d correlated log entries", len(entries))
						}
					} else {
						logGap = &Gap{
							Probe:  "logs.broad",
							Reason: GapLogFetchError,
							Hint:   fmt.Sprintf("Broad log search incomplete (%v); check log providers with 'qxray doctor --env %s'.", lErr, e.backend.EnvName()),
						}
					}
				}
			}
			st.DurationMs = time.Since(stStart).Milliseconds()

			mu.Lock()
			defer mu.Unlock()
			if len(logEntries) > 0 {
				if st.Data == nil {
					st.Data = map[string]any{}
				}
				selected := selectRelevantLogs(logEntries, logLimit, e.matchesAnyLogRule)
				st.Data["matched_logs"] = selected
				appendLogTimeline(rep, selected, len(selected))
				e.evaluateLogRules(rep, logEntries)
			}
			appendStage(nil, rep, st, findings, gap)
			if logGap != nil {
				rep.Gaps = append(rep.Gaps, *logGap)
			}
			return nil
		})
	}

	_ = g.Wait()
	sortStages(rep.Stages)
}

// filterAlertOrRuleLogs retains ERROR/WARN/FATAL/PANIC entries as well as INFO-level logs
// that match an active incident signature rule (e.g., downstream errorCode rejections logged at INFO).
func (e *Engine) filterAlertOrRuleLogs(logs []LogEntry) []LogEntry {
	out := make([]LogEntry, 0, len(logs))
	for _, l := range logs {
		switch strings.ToUpper(l.Level) {
		case "ERROR", "WARN", "FATAL", "PANIC":
			out = append(out, l)
			continue
		}
		if e.matchesAnyLogRule(l) {
			out = append(out, l)
		}
	}
	return out
}

func (r IncidentRule) matchLog(l LogEntry) (string, bool) {
	re := r.compiledRe
	if re == nil {
		if r.MatchLogRegex == "" {
			return "", false
		}
		var err error
		if re, err = regexp.Compile(r.MatchLogRegex); err != nil {
			return "", false
		}
	}
	exRe := r.compiledExclRe
	if exRe == nil && r.ExcludeLogRegex != "" {
		exRe, _ = regexp.Compile(r.ExcludeLogRegex)
	}
	for _, text := range []string{l.Message, l.Raw} {
		if text == "" {
			continue
		}
		matches := re.FindAllString(text, -1)
		if len(matches) == 0 {
			continue
		}
		if exRe != nil && exRe.MatchString(text) {
			// Skip when the line is excluded; if a single line contains multiple matches
			// (e.g. batch JSON with both success VA-00 and failure VA-14), keep any non-excluded match.
			nonExcl := ""
			for _, m := range matches {
				if !exRe.MatchString(m) {
					nonExcl = m
					break
				}
			}
			if nonExcl == "" || !slices.ContainsFunc(matches, func(m string) bool { return exRe.MatchString(m) }) {
				continue
			}
			return nonExcl, true
		}
		return matches[0], true
	}
	return "", false
}

func (e *Engine) matchesAnyLogRule(l LogEntry) bool {
	if e.registry == nil {
		return false
	}
	for _, rule := range e.registry.Rules {
		if _, ok := rule.matchLog(l); ok {
			return true
		}
	}
	return false
}

func (e *Engine) evaluateLogRules(rep *Report, logs []LogEntry) {
	if len(logs) == 0 || e.registry == nil {
		return
	}
	matched := make(map[string]bool)
	for _, rule := range e.registry.Rules {
		if rule.MatchLogRegex == "" || matched[rule.ID] {
			continue
		}
		for _, l := range logs {
			if snippet, ok := rule.matchLog(l); ok {
				matched[rule.ID] = true
				snippet = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(escapedQuoteRe.ReplaceAllString(snippet, `"`))
				if len(snippet) > 80 {
					snippet = snippet[:80] + "..."
				}
				src := cmp.Or(strings.TrimSpace(l.Pod), strings.TrimSpace(l.App))
				msg := rule.Message
				if src != "" {
					msg += fmt.Sprintf(" [rule=%s source=%s match='%s']", rule.ID, src, snippet)
				} else {
					msg += fmt.Sprintf(" [rule=%s match='%s']", rule.ID, snippet)
				}
				if rule.Hint != "" {
					msg += " Hint: " + rule.Hint
				}
				rep.Findings = append(rep.Findings, Finding{Severity: rule.Severity, Category: rule.Category, Message: msg})
				break
			}
		}
	}
}

func hasAnyCheckEvidence(stages []StageResult) bool {
	for _, st := range stages {
		if st.Data == nil {
			continue
		}
		if keys, ok := st.Data["keys"].([]string); ok && len(keys) > 0 {
			return true
		}
		if deploys, ok := st.Data["deployments"].([]K8sDeployInfo); ok && len(deploys) > 0 {
			return true
		}
		if pods, ok := st.Data["pods"].([]K8sPodInfo); ok && len(pods) > 0 {
			return true
		}
		if logs, ok := st.Data["matched_logs"].([]LogEntry); ok && len(logs) > 0 {
			return true
		}
		if st.Kind == StageKindLookupDB || st.Kind == StageKindWorkspaceDB {
			if len(st.Data) > 0 {
				return true
			}
		}
	}
	return false
}

func finalizeReport(rep *Report, providers []string, start time.Time) {
	slices.Sort(providers)
	rep.ProvidersUsed = providers
	rep.DurationMs = time.Since(start).Milliseconds()

	critCount, warnCount := 0, 0
	var critMsg, warnMsg string
	for _, f := range rep.Findings {
		switch f.Severity {
		case SeverityCrit:
			critCount++
			critMsg = cmp.Or(critMsg, f.Message)
		case SeverityWarn:
			warnCount++
			warnMsg = cmp.Or(warnMsg, f.Message)
		}
	}

	switch {
	case critCount > 0:
		rep.Verdict = Verdict{Status: "CRITICAL", Summary: fmt.Sprintf("%d critical finding(s): %s", critCount, critMsg)}
	case warnCount > 0:
		rep.Verdict = Verdict{Status: "WARNING", Summary: fmt.Sprintf("%d warning(s): %s", warnCount, warnMsg)}
	case len(rep.ProvidersUsed) == 0 && (len(rep.Gaps) > 0 || len(rep.Stages) == 0):
		rep.Verdict = Verdict{Status: "INCOMPLETE", Summary: "No infrastructure providers were reachable; check 'gaps' and run 'qxray doctor'."}
	case rep.Mode == "trace" && slices.ContainsFunc(rep.Gaps, func(g Gap) bool { return g.Reason == GapNoMatchingPods }) && rep.Context.ID == "":
		rep.Verdict = Verdict{Status: "INCOMPLETE", Summary: "No running pods matched the requested --app filter in this namespace (run 'qxray discover' to check actual deployment names)."}
	case rep.Mode == "trace" && slices.ContainsFunc(rep.Gaps, func(g Gap) bool { return g.Reason == GapNoLogsFound }) && rep.Context.ID == "":
		mins := cmp.Or(rep.Context.LastWindowMinute, 180)
		advice := widenWindowAdvice(mins)
		if len(rep.Context.Apps) == 0 {
			advice += ", or pass --app <deployment> to search live K8s pod logs"
		}
		rep.Verdict = Verdict{Status: "INCOMPLETE", Summary: fmt.Sprintf("No logs matched this trace identifier in the last %d minutes (%s).", mins, advice)}
	case rep.Mode == "recent" && slices.ContainsFunc(rep.Gaps, func(g Gap) bool { return g.Reason == GapNoMatchingPods }):
		rep.Verdict = Verdict{Status: "INCOMPLETE", Summary: "No running pods matched the requested --app filter in this namespace (run 'qxray discover' to check actual deployment names)."}
	case rep.Mode == "recent" && slices.ContainsFunc(rep.Gaps, func(g Gap) bool { return g.Reason == GapNoLogsFound }):
		mins := cmp.Or(rep.Context.LastWindowMinute, 10)
		rep.Verdict = Verdict{Status: "INCOMPLETE", Summary: fmt.Sprintf("No logs matched the grep pattern in the last %d minutes (%s, add -p, or check scanned_pods age).", mins, widenWindowAdvice(mins))}
	case rep.Mode == "check" && len(rep.Timeline) == 0 && slices.ContainsFunc(rep.Gaps, func(g Gap) bool { return g.Reason == GapNoWorkspace }) && !hasAnyCheckEvidence(rep.Stages):
		rep.Verdict = Verdict{Status: "INCOMPLETE", Summary: "No workspace matched this input and 0 correlated logs or cache keys were found (use 'qxray workspace list', pass -w <workspace>, or run 'qxray recent --app <svc> --grep <id>')."}
	default:
		rep.Verdict = Verdict{Status: "HEALTHY", Summary: "No critical anomalies detected across executed probes."}
	}
}

func goStage(g *errgroup.Group, mu *sync.Mutex, rep *Report, fn func() (StageResult, []Finding, *Gap)) {
	g.Go(func() error {
		st, findings, gap := fn()
		appendStage(mu, rep, st, findings, gap)
		return nil
	})
}

func appendStage(mu *sync.Mutex, rep *Report, st StageResult, findings []Finding, gap *Gap) {
	if mu != nil {
		mu.Lock()
		defer mu.Unlock()
	}
	rep.Stages = append(rep.Stages, st)
	rep.Findings = append(rep.Findings, findings...)
	if gap != nil {
		rep.Gaps = append(rep.Gaps, *gap)
	}
}

func appendLogTimeline(rep *Report, logs []LogEntry, limit int) {
	for _, l := range logs[:min(len(logs), limit)] {
		rep.Timeline = append(rep.Timeline, TimelineEvent{
			Timestamp: l.Timestamp,
			Source:    cmp.Or(strings.TrimSpace(l.Pod), strings.TrimSpace(l.App), "log"),
			Level:     l.Level,
			Event:     l.Message,
		})
	}
}

func (e *Engine) appendLoadErrorGap(rep *Report) {
	if e.registry == nil || len(e.registry.LoadErrors) == 0 {
		return
	}
	rep.Gaps = append(rep.Gaps, Gap{
		Probe:  "workspace.yaml",
		Reason: GapYAMLValidation,
		Hint:   strings.Join(e.registry.LoadErrors, "; ") + " — Run 'qxray schema' for valid fields, update the YAML file, and verify with 'qxray validate <file>'.",
	})
}

func sortStages(stages []StageResult) {
	slices.SortFunc(stages, func(a, b StageResult) int { return cmp.Compare(a.Name, b.Name) })
}

func targetDeploymentNames(targets []K8sTarget) []string {
	filters := make([]string, 0, len(targets))
	for _, t := range targets {
		if t.Deployment != "" {
			filters = append(filters, t.Deployment)
		}
	}
	return filters
}

func (e *Engine) inspectTargetPods(ctx context.Context, targetNS string, targets []K8sTarget) (pods []K8sPodInfo, noMatchingPods bool) {
	filters := targetDeploymentNames(targets)
	if len(filters) == 0 {
		return nil, false
	}
	snap, err := e.backend.CheckK8s(ctx, targetNS, filters, nil)
	if err != nil || snap == nil {
		return nil, false
	}
	if len(snap.Pods) == 0 {
		return nil, true
	}
	return snap.Pods, false
}

func (e *Engine) noMatchingPodsGap(probeName, targetNS string, apps []string) *Gap {
	ns := cmp.Or(strings.TrimSpace(targetNS), e.backend.Namespace(), "default")
	filterHint := ""
	if len(apps) > 0 {
		filterHint = fmt.Sprintf(" --filter %s", apps[0])
	}
	return &Gap{
		Probe:  probeName,
		Reason: GapNoMatchingPods,
		Hint:   fmt.Sprintf("No pods matched app filter [%s] in namespace %s (0 pods scanned). Run 'qxray discover --env %s%s' to check actual deployment names.", strings.Join(apps, ","), ns, e.backend.EnvName(), filterHint),
	}
}

func podsStartedWithinWindow(pods []K8sPodInfo, lastMinutes int) bool {
	cutoff := time.Now().Add(-time.Duration(lastMinutes) * time.Minute)
	return slices.ContainsFunc(pods, func(p K8sPodInfo) bool {
		t, err := time.Parse(time.RFC3339, p.StartedAt)
		return err == nil && t.After(cutoff)
	})
}

func widenWindowAdvice(lastMinutes int) string {
	switch {
	case lastMinutes < 24*60:
		return "try widening with --last 24h or --last 7d"
	case lastMinutes < 7*24*60:
		return "try widening with --last 7d"
	default:
		return "already searched >=7d; verify --env or run 'qxray doctor'"
	}
}

// stageBudget allocates up to maxDur while leaving reserve headroom before parent's deadline so
// inner provider streaming timeouts (e.g. 12s K8s log reads) are not prematurely clipped.
func stageBudget(parent context.Context, maxDur, reserve time.Duration) (context.Context, context.CancelFunc) {
	budget := maxDur
	if deadline, ok := parent.Deadline(); ok {
		rem := time.Until(deadline) - reserve
		if rem > 0 && rem < budget {
			budget = rem
		}
	}
	return context.WithTimeout(parent, budget)
}
