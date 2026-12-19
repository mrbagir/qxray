package probe

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"
)

func failStage(name string, status Severity, summary string, dur time.Duration, probeName, reason, hint string) (StageResult, *Gap) {
	return StageResult{
		Name:       name,
		Status:     status,
		Provider:   "none",
		Summary:    summary,
		DurationMs: dur.Milliseconds(),
	}, &Gap{Probe: probeName, Reason: reason, Hint: hint}
}

func (e *Engine) runLookupQueries(ctx context.Context, wsName string, queries []YAMLQuery, rctx *ResolvedContext) (StageResult, []Finding, []TimelineEvent, *Gap) {
	start := time.Now()
	results := make(map[string]any)
	var errs []string
	var findings []Finding
	var timeline []TimelineEvent
	totalRows, executed, lastProv := 0, 0, ""

	for _, q := range queries {
		if !matchesQueryWhen(q.When, *rctx) {
			continue
		}
		executed++
		res, err := e.backend.QueryDB(ctx, q.DB, q.SQL, resolveQueryParams(q.Params, *rctx)...)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", q.ID, err))
			continue
		}
		lastProv = res.Provider
		totalRows += res.RowCount
		if res.RowCount > 0 {
			results[q.ID] = res.Rows
			applyQueryExtracts(q.Extract, res.Rows[0], rctx)
			for _, row := range res.Rows {
				if errMsg := extractRowError(row); errMsg != "" {
					findings = append(findings, Finding{
						Severity: SeverityCrit,
						Category: "LOOKUP_DB",
						Message:  fmt.Sprintf("%s.%s: %s", wsName, q.ID, errMsg),
					})
				}
			}
			if ts := nonNilStr(res.Rows[0]["created_at"]); ts != "" {
				timeline = append(timeline, TimelineEvent{
					Timestamp: ts,
					Source:    wsName + "." + q.ID,
					Level:     "INFO",
					Event:     fmt.Sprintf("Matched lookup %s (status=%s type=%s)", q.ID, nonNilStr(res.Rows[0]["status"]), cmp.Or(rctx.EntityType, "-")),
				})
			}
		}
	}

	if executed == 0 {
		return StageResult{
			Name:       "1. Lookup DB",
			Status:     SeverityInfo,
			Provider:   "none",
			Summary:    fmt.Sprintf("Skipped (%d lookup queries did not match input condition)", len(queries)),
			DurationMs: time.Since(start).Milliseconds(),
		}, nil, nil, nil
	}

	status := SeverityOK
	var gap *Gap
	if len(errs) > 0 && totalRows == 0 {
		status = SeverityWarn
		gap = &Gap{Probe: "lookup." + wsName, Reason: "query_errors", Hint: strings.Join(errs, "; ")}
	}
	provLabel := cmp.Or(lastProv, "sql")
	if lastProv == "" && len(errs) > 0 {
		provLabel = "none"
	}
	return StageResult{
		Name:       "1. Lookup DB",
		Status:     status,
		Provider:   provLabel,
		Summary:    fmt.Sprintf("%d row(s) across %d lookup queries (%d errors)", totalRows, executed, len(errs)),
		Data:       results,
		DurationMs: time.Since(start).Milliseconds(),
	}, findings, timeline, gap
}

func (e *Engine) runWorkspaceQueries(ctx context.Context, wsName, stageName, gapProbe string, queries []YAMLQuery, rctx ResolvedContext) (StageResult, []Finding, *Gap) {
	start := time.Now()
	results := make(map[string]any)
	var errs []string
	var findings []Finding
	totalRows, executed, lastProv := 0, 0, ""

	for _, q := range queries {
		if !matchesQueryWhen(q.When, rctx) {
			continue
		}
		executed++
		res, err := e.backend.QueryDB(ctx, q.DB, q.SQL, resolveQueryParams(q.Params, rctx)...)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", q.ID, err))
			continue
		}
		lastProv = res.Provider
		totalRows += res.RowCount
		if res.RowCount > 0 {
			results[q.ID] = res.Rows
			for _, row := range res.Rows {
				if errMsg := extractRowError(row); errMsg != "" {
					findings = append(findings, Finding{
						Severity: SeverityCrit,
						Category: "WORKSPACE_DB",
						Message:  fmt.Sprintf("%s.%s: %s", wsName, q.ID, errMsg),
					})
				}
			}
		}
	}

	if executed == 0 {
		return StageResult{
			Name:       stageName,
			Status:     SeverityInfo,
			Provider:   "none",
			Summary:    fmt.Sprintf("Skipped (%d queries did not match when condition)", len(queries)),
			DurationMs: time.Since(start).Milliseconds(),
		}, nil, nil
	}

	status := SeverityOK
	var gap *Gap
	if len(errs) > 0 && totalRows == 0 {
		status = SeverityWarn
		gap = &Gap{Probe: gapProbe, Reason: "query_errors", Hint: strings.Join(errs, "; ")}
	}
	provLabel := cmp.Or(lastProv, "sql")
	if lastProv == "" && len(errs) > 0 {
		provLabel = "none"
	}
	return StageResult{
		Name:       stageName,
		Status:     status,
		Provider:   provLabel,
		Summary:    fmt.Sprintf("%d total row(s) across %d queries (%d errors)", totalRows, executed, len(errs)),
		Data:       results,
		DurationMs: time.Since(start).Milliseconds(),
	}, findings, gap
}

func (e *Engine) runRabbitProbe(ctx context.Context, filters []string) (StageResult, []Finding, *Gap) {
	start := time.Now()
	queues, err := e.backend.CheckRabbitMQ(ctx, filters)
	if err != nil {
		st, gap := failStage("3. RabbitMQ Queues", SeverityWarn, "RabbitMQ unreachable: "+err.Error(), time.Since(start),
			"direct.rabbitmq", "unreachable", "Check RABBITMQ_MGMT_URL / RABBITMQ_USER / RABBITMQ_PASSWORD in .env and run 'qxray doctor'.")
		return st, nil, gap
	}

	const maxRabbitFindings = 10
	var findings []Finding
	status := SeverityOK
	extraIssues := 0
	for _, q := range queues {
		if q.Consumers == 0 && q.MessagesReady > 0 {
			status = SeverityCrit
			if len(findings) < maxRabbitFindings {
				findings = append(findings, Finding{Severity: SeverityCrit, Category: "RABBITMQ", Message: fmt.Sprintf("Queue %s has %d ready message(s) with 0 active consumers.", q.Name, q.MessagesReady)})
			} else {
				extraIssues++
			}
		} else if q.MessagesUnacked > 50 {
			if status != SeverityCrit {
				status = SeverityWarn
			}
			if len(findings) < maxRabbitFindings {
				findings = append(findings, Finding{Severity: SeverityWarn, Category: "RABBITMQ", Message: fmt.Sprintf("Queue %s has %d unacknowledged messages.", q.Name, q.MessagesUnacked)})
			} else {
				extraIssues++
			}
		}
	}
	if extraIssues > 0 {
		findings = append(findings, Finding{Severity: status, Category: "RABBITMQ", Message: fmt.Sprintf("...and %d more queue(s) with 0 consumers or high unacked backlog.", extraIssues)})
	}
	return StageResult{
		Name:       "3. RabbitMQ Queues",
		Status:     status,
		Provider:   "direct:rabbitmq",
		Summary:    fmt.Sprintf("Checked %d matching queue(s)", len(queues)),
		Data:       map[string]any{"queues": queues},
		DurationMs: time.Since(start).Milliseconds(),
	}, findings, nil
}

func (e *Engine) runRedisProbe(ctx context.Context, prefixes []string) (StageResult, []Finding, *Gap) {
	start := time.Now()
	patterns := prefixes
	if len(patterns) == 0 {
		patterns = []string{""}
	}

	var keys []string
	seen := make(map[string]struct{})
	okAll := true
	prov := ""
	for _, pat := range patterns {
		ok, batch, p, err := e.backend.CheckRedis(ctx, pat)
		if err != nil {
			st, gap := failStage("4. Redis Cache", SeverityWarn, "Redis unreachable: "+err.Error(), time.Since(start),
				"redis", "unreachable", "Check REDIS_URL or REDIS_ADDR in .env and verify with 'qxray doctor'.")
			return st, nil, gap
		}
		if !ok {
			okAll = false
		}
		if p != "" {
			prov = p
		}
		for _, k := range batch {
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			keys = append(keys, k)
		}
	}

	st := SeverityOK
	if !okAll {
		st = SeverityCrit
	}
	return StageResult{
		Name:       "4. Redis Cache",
		Status:     st,
		Provider:   prov,
		Summary:    fmt.Sprintf("connected=%v matched_keys=%d", okAll, len(keys)),
		Data:       map[string]any{"keys": keys},
		DurationMs: time.Since(start).Milliseconds(),
	}, nil, nil
}

func (e *Engine) runRundeckProbe(ctx context.Context, filter string) (StageResult, []Finding, *Gap) {
	start := time.Now()
	jobs, running, err := e.backend.CheckRundeck(ctx, filter)
	if err != nil {
		st, gap := failStage("5. Rundeck Scheduler", SeverityInfo, "Rundeck unreachable: "+err.Error(), time.Since(start),
			"direct.rundeck", "unreachable", "Check RUNDECK_URL and RUNDECK_TOKEN in .env if this workload depends on scheduled jobs.")
		return st, nil, gap
	}

	var findings []Finding
	status := SeverityOK
	for _, j := range jobs {
		if j.Scheduled && (!j.ScheduleEnabled || !j.Enabled) {
			status = SeverityWarn
			findings = append(findings, Finding{Severity: SeverityWarn, Category: "RUNDECK", Message: fmt.Sprintf("Scheduled job %s/%s is DISABLED/PAUSED.", j.Project, j.Name)})
		}
	}
	return StageResult{
		Name:       "5. Rundeck Scheduler",
		Status:     status,
		Provider:   "direct:rundeck",
		Summary:    fmt.Sprintf("%d job(s), %d running execution(s)", len(jobs), len(running)),
		Data:       map[string]any{"jobs": jobs, "running": running},
		DurationMs: time.Since(start).Milliseconds(),
	}, findings, nil
}

func (e *Engine) runK8sHealthProbe(ctx context.Context, ns string, filters []string, reqEnvs map[string][]string) (StageResult, []Finding, *Gap) {
	start := time.Now()
	deploys, pods, err := e.backend.CheckK8s(ctx, ns, filters, reqEnvs)
	if err != nil {
		st, gap := failStage("6. Kubernetes & Logs", SeverityWarn, "Kubernetes API unreachable: "+err.Error(), time.Since(start),
			"direct.k8s", "unreachable", "Configure ~/.kube/config or set K8S_SERVER / K8S_TOKEN (or K8S_USER + K8S_PASSWORD) in .env and run 'qxray doctor'.")
		return st, nil, gap
	}

	const maxK8sFindings = 10
	var findings []Finding
	suppressed := 0
	addFinding := func(f Finding) {
		if len(findings) < maxK8sFindings {
			findings = append(findings, f)
		} else {
			suppressed++
		}
	}
	status := SeverityOK
	for _, d := range deploys {
		if (d.Desired > 0 && d.Ready == 0) || (len(filters) > 0 && d.Desired == 0) {
			status = SeverityCrit
			addFinding(Finding{Severity: SeverityCrit, Category: "K8S_POD", Message: fmt.Sprintf("Deployment %s is running at %d/%d replicas.", d.Name, d.Ready, d.Desired)})
		}
		if len(d.MissingEnvs) > 0 {
			status = SeverityCrit
			addFinding(Finding{Severity: SeverityCrit, Category: "K8S_ENV", Message: fmt.Sprintf("Deployment %s is missing required env vars: %s", d.Name, strings.Join(d.MissingEnvs, ", "))})
		}
	}
	for _, p := range pods {
		if !p.Ready || p.Phase != "Running" {
			if status != SeverityCrit {
				status = SeverityWarn
			}
			addFinding(Finding{Severity: SeverityWarn, Category: "K8S_POD", Message: fmt.Sprintf("Pod %s phase=%s ready=%v restarts=%d", p.Name, p.Phase, p.Ready, p.Restarts)})
		}
	}
	if suppressed > 0 {
		findings = append(findings, Finding{
			Severity: status,
			Category: "K8S_POD",
			Message:  fmt.Sprintf("... and %d more unhealthy deployment(s)/pod(s) in namespace %s (omitted for brevity).", suppressed, cmp.Or(strings.TrimSpace(ns), e.backend.Namespace(), "default")),
		})
	}

	return StageResult{
		Name:       "6. Kubernetes & Logs",
		Status:     status,
		Provider:   "direct:k8s",
		Summary:    fmt.Sprintf("%d deployment(s), %d pod(s) in namespace %s", len(deploys), len(pods), cmp.Or(strings.TrimSpace(ns), e.backend.Namespace(), "default")),
		Data:       map[string]any{"deployments": deploys, "pods": pods},
		DurationMs: time.Since(start).Milliseconds(),
	}, findings, nil
}
