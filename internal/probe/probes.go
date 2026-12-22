package probe

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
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

func hasEmptyQueryParam(args []any) bool {
	return slices.ContainsFunc(args, func(a any) bool {
		s, ok := a.(string)
		return ok && strings.TrimSpace(s) == ""
	})
}

func isDBUnreachableErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	lower := strings.ToLower(err.Error())
	for _, tok := range []string{
		"failed to connect", "dial error", "dial tcp", "connection refused",
		"no such host", "i/o timeout", "context deadline exceeded",
		"network is unreachable", "connection reset by peer", "bad connection",
	} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func (e *Engine) runLookupQueries(ctx context.Context, wsName string, queries []YAMLQuery, rctx *ResolvedContext) (StageResult, []Finding, []TimelineEvent, *Gap) {
	start := time.Now()
	results := make(map[string]any)
	var errs []string
	var findings []Finding
	var timeline []TimelineEvent
	unreachableDB := make(map[string]int)
	totalRows, executed, connErrs, sqlErrs, lastProv := 0, 0, 0, 0, ""

	for _, q := range queries {
		if !matchesQueryWhen(q.When, *rctx) {
			continue
		}
		args := resolveQueryParams(q.Params, *rctx)
		if hasEmptyQueryParam(args) {
			continue
		}
		dbKey := cmp.Or(strings.TrimSpace(q.DB), "default")
		if _, dead := unreachableDB[dbKey]; dead {
			unreachableDB[dbKey]++
			continue
		}
		executed++
		res, err := e.backend.QueryDB(ctx, q.DB, q.SQL, args...)
		if err != nil {
			if isDBUnreachableErr(err) {
				connErrs++
				unreachableDB[dbKey] = 0
				errs = append(errs, fmt.Sprintf("db %s unreachable: %v", dbKey, err))
			} else {
				sqlErrs++
				errs = append(errs, fmt.Sprintf("%s: %v", q.ID, err))
			}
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

	totalSkipped := 0
	for _, n := range unreachableDB {
		totalSkipped += n
	}
	status := SeverityOK
	var gap *Gap
	if len(errs) > 0 && totalRows == 0 {
		status = SeverityWarn
		gap = buildDBQueryGap("lookup."+wsName, errs, connErrs, sqlErrs, totalSkipped)
	}
	provLabel := cmp.Or(lastProv, "sql")
	if lastProv == "" && len(errs) > 0 {
		provLabel = "none"
	}
	summary := fmt.Sprintf("%d row(s) across %d lookup queries (%d errors)", totalRows, executed, len(errs))
	if totalSkipped > 0 {
		summary = fmt.Sprintf("%d row(s) across %d/%d lookup queries (%d errors, %d skipped on unreachable db)", totalRows, executed, executed+totalSkipped, len(errs), totalSkipped)
	}
	return StageResult{
		Name:       "1. Lookup DB",
		Status:     status,
		Provider:   provLabel,
		Summary:    summary,
		Data:       results,
		DurationMs: time.Since(start).Milliseconds(),
	}, findings, timeline, gap
}

func (e *Engine) runWorkspaceQueries(ctx context.Context, wsName, stageName, gapProbe string, queries []YAMLQuery, rctx ResolvedContext) (StageResult, []Finding, *Gap) {
	start := time.Now()
	results := make(map[string]any)
	var errs []string
	var findings []Finding
	unreachableDB := make(map[string]int)
	totalRows, executed, connErrs, sqlErrs, lastProv := 0, 0, 0, 0, ""

	for _, q := range queries {
		if !matchesQueryWhen(q.When, rctx) {
			continue
		}
		args := resolveQueryParams(q.Params, rctx)
		if hasEmptyQueryParam(args) {
			continue
		}
		dbKey := cmp.Or(strings.TrimSpace(q.DB), "default")
		if _, dead := unreachableDB[dbKey]; dead {
			unreachableDB[dbKey]++
			continue
		}
		executed++
		res, err := e.backend.QueryDB(ctx, q.DB, q.SQL, args...)
		if err != nil {
			if isDBUnreachableErr(err) {
				connErrs++
				unreachableDB[dbKey] = 0
				errs = append(errs, fmt.Sprintf("db %s unreachable: %v", dbKey, err))
			} else {
				sqlErrs++
				errs = append(errs, fmt.Sprintf("%s: %v", q.ID, err))
			}
			continue
		}
		lastProv = res.Provider
		totalRows += res.RowCount
		if res.RowCount > 0 {
			results[q.ID] = res.Rows
			var errOrder []string
			errCounts := make(map[string]int)
			for _, row := range res.Rows {
				if errMsg := extractRowError(row); errMsg != "" {
					if errCounts[errMsg] == 0 {
						errOrder = append(errOrder, errMsg)
					}
					errCounts[errMsg]++
				}
			}
			for _, errMsg := range errOrder {
				msg := fmt.Sprintf("%s.%s: %s", wsName, q.ID, errMsg)
				if n := errCounts[errMsg]; n > 1 {
					msg += fmt.Sprintf(" (%d rows)", n)
				}
				findings = append(findings, Finding{
					Severity: SeverityCrit,
					Category: "WORKSPACE_DB",
					Message:  msg,
				})
			}
		}
	}

	if executed == 0 {
		return StageResult{
			Name:       stageName,
			Status:     SeverityInfo,
			Provider:   "none",
			Summary:    fmt.Sprintf("Skipped (%d queries did not match when condition or lacked required params)", len(queries)),
			DurationMs: time.Since(start).Milliseconds(),
		}, nil, nil
	}

	totalSkipped := 0
	for _, n := range unreachableDB {
		totalSkipped += n
	}
	status := SeverityOK
	var gap *Gap
	if len(errs) > 0 && totalRows == 0 {
		status = SeverityWarn
		gap = buildDBQueryGap(gapProbe, errs, connErrs, sqlErrs, totalSkipped)
	}
	provLabel := cmp.Or(lastProv, "sql")
	if lastProv == "" && len(errs) > 0 {
		provLabel = "none"
	}
	summary := fmt.Sprintf("%d total row(s) across %d queries (%d errors)", totalRows, executed, len(errs))
	if totalSkipped > 0 {
		summary = fmt.Sprintf("%d total row(s) across %d/%d queries (%d errors, %d skipped on unreachable db)", totalRows, executed, executed+totalSkipped, len(errs), totalSkipped)
	}
	return StageResult{
		Name:       stageName,
		Status:     status,
		Provider:   provLabel,
		Summary:    summary,
		Data:       results,
		DurationMs: time.Since(start).Milliseconds(),
	}, findings, gap
}

func buildDBQueryGap(probeName string, errs []string, connErrs, sqlErrs, skipped int) *Gap {
	hint := strings.Join(errs, "; ")
	if skipped > 0 {
		hint += fmt.Sprintf(" (skipped %d remaining query/queries on unreachable db)", skipped)
	}
	if sqlErrs == 0 && connErrs > 0 {
		return &Gap{
			Probe:  probeName,
			Reason: "unreachable",
			Hint:   hint + " — Verify VPN/network connectivity and DB credentials with 'qxray doctor'.",
		}
	}
	return &Gap{Probe: probeName, Reason: "query_errors", Hint: hint}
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
	var problemQueues []RabbitQueueInfo
	healthyQueues := 0
	status := SeverityOK
	extraIssues := 0
	for _, q := range queues {
		if q.Consumers == 0 && q.MessagesReady > 0 {
			status = SeverityCrit
			problemQueues = append(problemQueues, q)
			if len(findings) < maxRabbitFindings {
				findings = append(findings, Finding{Severity: SeverityCrit, Category: "RABBITMQ", Message: fmt.Sprintf("Queue %s has %d ready message(s) with 0 active consumers.", q.Name, q.MessagesReady)})
			} else {
				extraIssues++
			}
		} else if q.MessagesUnacked > 50 {
			if status != SeverityCrit {
				status = SeverityWarn
			}
			problemQueues = append(problemQueues, q)
			if len(findings) < maxRabbitFindings {
				findings = append(findings, Finding{Severity: SeverityWarn, Category: "RABBITMQ", Message: fmt.Sprintf("Queue %s has %d unacknowledged messages.", q.Name, q.MessagesUnacked)})
			} else {
				extraIssues++
			}
		} else {
			healthyQueues++
		}
	}
	if extraIssues > 0 {
		findings = append(findings, Finding{Severity: status, Category: "RABBITMQ", Message: fmt.Sprintf("...and %d more queue(s) with 0 consumers or high unacked backlog.", extraIssues)})
	}
	data := map[string]any{"queues": queues}
	if len(filters) == 0 && len(queues) > 30 {
		data = map[string]any{
			"total_queues":   len(queues),
			"healthy_queues": healthyQueues,
		}
		if len(problemQueues) > 0 {
			if len(problemQueues) > 20 {
				data["problem_queues_total"] = len(problemQueues)
				problemQueues = problemQueues[:20]
			}
			data["queues"] = problemQueues
		}
	}
	return StageResult{
		Name:       "3. RabbitMQ Queues",
		Status:     status,
		Provider:   "direct:rabbitmq",
		Summary:    fmt.Sprintf("Checked %d matching queue(s)", len(queues)),
		Data:       data,
		DurationMs: time.Since(start).Milliseconds(),
	}, findings, nil
}

func (e *Engine) runRedisProbe(ctx context.Context, prefixes, channels, streams []string) (StageResult, []Finding, *Gap) {
	start := time.Now()
	snap, err := e.backend.CheckRedis(ctx, prefixes, channels, streams)
	if err != nil {
		st, gap := failStage("4. Redis Cache", SeverityWarn, "Redis unreachable: "+err.Error(), time.Since(start),
			"redis", "unreachable", "Check REDIS_URL or REDIS_ADDR in .env and verify with 'qxray doctor'.")
		return st, nil, gap
	}
	if snap == nil {
		snap = &RedisSnapshot{}
	}

	status := SeverityOK
	var findings []Finding
	if !snap.Connected {
		status = SeverityCrit
	}
	for _, ch := range snap.Channels {
		if ch.Subscribers == 0 {
			status = SeverityCrit
			findings = append(findings, Finding{
				Severity: SeverityCrit,
				Category: "REDIS_PUBSUB",
				Message:  fmt.Sprintf("Redis Pub/Sub channel %s has 0 active subscribers.", ch.Name),
			})
		}
	}
	for _, s := range snap.Streams {
		if !s.Exists {
			if status != SeverityCrit {
				status = SeverityWarn
			}
			findings = append(findings, Finding{
				Severity: SeverityWarn,
				Category: "REDIS_STREAM",
				Message:  fmt.Sprintf("Redis stream %s does not exist or has no entries/consumer groups.", s.Name),
			})
			continue
		}
		for _, g := range s.Groups {
			if g.Consumers == 0 && (g.Pending > 0 || g.Lag > 0) {
				status = SeverityCrit
				findings = append(findings, Finding{
					Severity: SeverityCrit,
					Category: "REDIS_STREAM",
					Message:  fmt.Sprintf("Redis stream %s group %s has 0 active consumers (pending=%d, lag=%d).", s.Name, g.Name, g.Pending, g.Lag),
				})
			} else if g.Pending > 50 || g.Lag > 100 {
				if status != SeverityCrit {
					status = SeverityWarn
				}
				findings = append(findings, Finding{
					Severity: SeverityWarn,
					Category: "REDIS_STREAM",
					Message:  fmt.Sprintf("Redis stream %s group %s has high backlog (pending=%d, lag=%d, consumers=%d).", s.Name, g.Name, g.Pending, g.Lag, g.Consumers),
				})
			}
		}
	}

	data := map[string]any{"keys": snap.Keys}
	summary := fmt.Sprintf("connected=%v matched_keys=%d", snap.Connected, len(snap.Keys))
	if len(snap.Channels) > 0 {
		data["channels"] = snap.Channels
		summary += fmt.Sprintf(" channels=%d", len(snap.Channels))
	}
	if len(snap.Streams) > 0 {
		data["streams"] = snap.Streams
		summary += fmt.Sprintf(" streams=%d", len(snap.Streams))
	}
	return StageResult{
		Name:       "4. Redis Cache",
		Status:     status,
		Provider:   snap.Provider,
		Summary:    summary,
		Data:       data,
		DurationMs: time.Since(start).Milliseconds(),
	}, findings, nil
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
	snap, err := e.backend.CheckK8s(ctx, ns, filters, reqEnvs)
	if err != nil {
		st, gap := failStage("6. Kubernetes & Logs", SeverityWarn, "Kubernetes API unreachable: "+err.Error(), time.Since(start),
			"direct.k8s", "unreachable", "Configure ~/.kube/config or set K8S_SERVER / K8S_TOKEN (or K8S_USER + K8S_PASSWORD) in .env and run 'qxray doctor'.")
		return st, nil, gap
	}
	if snap == nil {
		snap = &K8sSnapshot{}
	}
	deploys, pods := snap.Deployments, snap.Pods
	targetNS := cmp.Or(strings.TrimSpace(ns), e.backend.Namespace(), "default")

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
		if p.Phase == "Succeeded" {
			continue
		}
		if !p.Ready || p.Phase != "Running" {
			sev := SeverityWarn
			if isCriticalPodReason(p.Reason) || isCriticalPodReason(p.LastTerminated) {
				sev = SeverityCrit
				status = SeverityCrit
			} else if status != SeverityCrit {
				status = SeverityWarn
			}
			detail := fmt.Sprintf("Pod %s phase=%s ready=%v restarts=%d", p.Name, p.Phase, p.Ready, p.Restarts)
			if p.Reason != "" {
				detail += " reason=" + p.Reason
			}
			if p.LastTerminated != "" {
				detail += " last_terminated=" + p.LastTerminated
			}
			if p.Message != "" {
				detail += " (" + p.Message + ")"
			}
			addFinding(Finding{Severity: sev, Category: "K8S_POD", Message: detail})
		} else if p.Restarts > 0 && isCriticalPodReason(p.LastTerminated) {
			if status != SeverityCrit {
				status = SeverityWarn
			}
			addFinding(Finding{
				Severity: SeverityWarn,
				Category: "K8S_POD",
				Message:  fmt.Sprintf("Pod %s restarted (%d×): last_terminated=%s", p.Name, p.Restarts, p.LastTerminated),
			})
		}
	}
	for _, svc := range snap.EmptyEndpoints {
		status = SeverityCrit
		addFinding(Finding{
			Severity: SeverityCrit,
			Category: "K8S_ENDPOINT",
			Message:  fmt.Sprintf("Service %s has 0 ready endpoints in namespace %s.", svc, targetNS),
		})
	}
	for _, ev := range snap.WarningEvents {
		if !isHighSignalK8sEvent(ev.Reason) {
			continue
		}
		if status != SeverityCrit {
			status = SeverityWarn
		}
		addFinding(Finding{
			Severity: SeverityWarn,
			Category: "K8S_EVENT",
			Message:  fmt.Sprintf("K8s Warning %s on %s (%dx): %s", ev.Reason, ev.Object, max(ev.Count, 1), ev.Message),
		})
	}
	if suppressed > 0 {
		findings = append(findings, Finding{
			Severity: status,
			Category: "K8S_POD",
			Message:  fmt.Sprintf("... and %d more Kubernetes finding(s) in namespace %s (omitted for brevity).", suppressed, targetNS),
		})
	}

	data := map[string]any{"deployments": deploys, "pods": pods}
	if len(filters) == 0 && (len(deploys) > 30 || len(pods) > 30) {
		var problemDeploys []K8sDeployInfo
		healthyDeploys := 0
		for _, d := range deploys {
			if (d.Desired > 0 && d.Ready == 0) || len(d.MissingEnvs) > 0 || len(d.EnvValues) > 0 {
				problemDeploys = append(problemDeploys, d)
			} else {
				healthyDeploys++
			}
		}
		var problemPods []K8sPodInfo
		healthyPods := 0
		for _, p := range pods {
			if p.Phase != "Succeeded" && (!p.Ready || p.Phase != "Running" || p.Restarts > 0 || p.Reason != "" || p.LastTerminated != "") {
				problemPods = append(problemPods, p)
			} else {
				healthyPods++
			}
		}
		data = map[string]any{
			"total_deployments":   len(deploys),
			"healthy_deployments": healthyDeploys,
			"total_pods":          len(pods),
			"healthy_pods":        healthyPods,
		}
		if len(problemDeploys) > 0 {
			if len(problemDeploys) > 25 {
				data["problem_deployments_total"] = len(problemDeploys)
				problemDeploys = problemDeploys[:25]
			}
			data["deployments"] = problemDeploys
		}
		if len(problemPods) > 0 {
			if len(problemPods) > 25 {
				data["problem_pods_total"] = len(problemPods)
				problemPods = problemPods[:25]
			}
			data["pods"] = problemPods
		}
	}
	summary := fmt.Sprintf("%d deployment(s), %d pod(s) in namespace %s", len(deploys), len(pods), targetNS)
	if len(snap.WarningEvents) > 0 {
		data["warning_events"] = snap.WarningEvents
		summary += fmt.Sprintf(", %d warning event(s)", len(snap.WarningEvents))
	}
	if len(snap.EmptyEndpoints) > 0 {
		data["empty_endpoints"] = snap.EmptyEndpoints
		summary += fmt.Sprintf(", %d empty endpoint(s)", len(snap.EmptyEndpoints))
	}
	return StageResult{
		Name:       "6. Kubernetes & Logs",
		Status:     status,
		Provider:   "direct:k8s",
		Summary:    summary,
		Data:       data,
		DurationMs: time.Since(start).Milliseconds(),
	}, findings, nil
}

func isCriticalPodReason(reason string) bool {
	u := strings.ToUpper(reason)
	for _, tok := range []string{"OOMKILLED", "CRASHLOOPBACKOFF", "IMAGEPULLBACKOFF", "ERRIMAGEPULL", "CREATECONTAINERCONFIGERROR", "CREATECONTAINERERROR", "INVALIDIMAGENAME"} {
		if strings.Contains(u, tok) {
			return true
		}
	}
	return false
}

func isHighSignalK8sEvent(reason string) bool {
	switch reason {
	case "OOMKilling", "BackOff", "Failed", "FailedScheduling", "FailedMount", "Unhealthy", "FailedCreate", "FailedAttachVolume":
		return true
	default:
		return false
	}
}
