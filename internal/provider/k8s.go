package provider

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrbagir/qxray/internal/probe"
	"github.com/mrbagir/qxray/internal/redact"
	"golang.org/x/sync/errgroup"
)

var (
	knownSidecarContainers = []string{
		"fluentbit", "fluent-bit", "istio-proxy", "envoy", "vault-agent",
		"filebeat", "otel-collector", "datadog", "jaeger-agent", "linkerd-proxy",
	}
	sensitiveEnvTokens = []string{
		"PASS", "SECRET", "TOKEN", "API_KEY", "APIKEY",
		"ACCESS_KEY", "PRIVATE_KEY", "AUTH", "DSN", "PWD", "CRED", "CERT",
	}
	k8sDeploymentPodSuffixRe = regexp.MustCompile(`-[a-z0-9]{8,10}-[a-z0-9]{5}$`)
)

func (c *K8sClient) Ping(ctx context.Context) error {
	_, err := c.doGet(ctx, "/apis/apps/v1/namespaces/"+url.PathEscape(c.namespace)+"/deployments?limit=1")
	return err
}

func (c *K8sClient) resolveNS(ns string) string {
	return cmp.Or(strings.TrimSpace(ns), c.namespace, "default")
}

func (c *K8sClient) ListDeployments(ctx context.Context, ns string, nameFilters []string, reqEnvs map[string][]string) ([]probe.K8sDeployInfo, error) {
	targetNS := c.resolveNS(ns)
	raw, err := c.doGet(ctx, "/apis/apps/v1/namespaces/"+url.PathEscape(targetNS)+"/deployments")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Replicas *int `json:"replicas"`
				Template struct {
					Spec struct {
						Containers []struct {
							Env []struct {
								Name  string `json:"name"`
								Value string `json:"value"`
							} `json:"env"`
							EnvFrom []struct {
								ConfigMapRef *struct {
									Name string `json:"name"`
								} `json:"configMapRef"`
								SecretRef *struct {
									Name string `json:"name"`
								} `json:"secretRef"`
							} `json:"envFrom"`
						} `json:"containers"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
			Status struct {
				ReadyReplicas int `json:"readyReplicas"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}

	out := make([]probe.K8sDeployInfo, 0)
	for _, it := range list.Items {
		name := it.Metadata.Name
		if len(nameFilters) > 0 && !matchesAnySubstr(name, nameFilters) {
			continue
		}
		desired := 1
		if it.Spec.Replicas != nil {
			desired = *it.Spec.Replicas
		}

		envSet := make(map[string]bool)
		envVals := make(map[string]string)
		var cmNames []string
		hasSecretEnvFrom := false
		for _, ctr := range it.Spec.Template.Spec.Containers {
			for _, e := range ctr.Env {
				envSet[e.Name] = true
				if e.Value != "" {
					envVals[e.Name] = e.Value
				}
			}
			for _, ef := range ctr.EnvFrom {
				if ef.ConfigMapRef != nil && ef.ConfigMapRef.Name != "" {
					cmNames = append(cmNames, ef.ConfigMapRef.Name)
				}
				if ef.SecretRef != nil && ef.SecretRef.Name != "" {
					hasSecretEnvFrom = true
				}
			}
		}

		var missing []string
		reqKeySet := make(map[string]bool)
		matchedPatterns := false
		for pattern, keys := range reqEnvs {
			if matchesDeployPattern(name, pattern) {
				matchedPatterns = true
				for _, k := range keys {
					reqKeySet[k] = true
					if !envSet[k] {
						missing = append(missing, k)
					}
				}
			}
		}
		if matchedPatterns && len(cmNames) > 0 {
			for _, cm := range cmNames {
				for k, v := range c.fetchConfigMapData(ctx, targetNS, cm) {
					envSet[k] = true
					if _, exists := envVals[k]; !exists {
						envVals[k] = v
					}
				}
			}
			missing = slices.DeleteFunc(missing, func(k string) bool { return envSet[k] })
		}
		if len(missing) > 0 && hasSecretEnvFrom && len(cmNames) == 0 {
			missing = nil
		}

		var safeEnvValues map[string]string
		for k := range reqKeySet {
			if val, ok := envVals[k]; ok {
				if safeEnvValues == nil {
					safeEnvValues = make(map[string]string)
				}
				if matchesAnySubstr(k, sensitiveEnvTokens) {
					safeEnvValues[k] = "<REDACTED>"
				} else {
					safeEnvValues[k] = redact.Text(val)
				}
			}
		}
		out = append(out, probe.K8sDeployInfo{
			Name:        name,
			Desired:     desired,
			Ready:       it.Status.ReadyReplicas,
			MissingEnvs: missing,
			EnvValues:   safeEnvValues,
		})
	}
	return out, nil
}

type k8sContainerState struct {
	Waiting *struct {
		Reason  string `json:"reason"`
		Message string `json:"message"`
	} `json:"waiting"`
	Terminated *struct {
		Reason   string `json:"reason"`
		ExitCode int    `json:"exitCode"`
		Message  string `json:"message"`
	} `json:"terminated"`
}

type k8sContainerStatus struct {
	Name         string            `json:"name"`
	Ready        bool              `json:"ready"`
	RestartCount int               `json:"restartCount"`
	State        k8sContainerState `json:"state"`
	LastState    k8sContainerState `json:"lastState"`
}

func (c *K8sClient) ListPods(ctx context.Context, ns string, nameFilters []string) ([]probe.K8sPodInfo, error) {
	targetNS := c.resolveNS(ns)
	raw, err := c.doGet(ctx, "/api/v1/namespaces/"+url.PathEscape(targetNS)+"/pods")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name              string            `json:"name"`
				CreationTimestamp string            `json:"creationTimestamp"`
				Annotations       map[string]string `json:"annotations"`
				Labels            map[string]string `json:"labels"`
			} `json:"metadata"`
			Spec struct {
				Containers []struct {
					Name string `json:"name"`
				} `json:"containers"`
			} `json:"spec"`
			Status struct {
				Phase                 string               `json:"phase"`
				Reason                string               `json:"reason"`
				Message               string               `json:"message"`
				StartTime             string               `json:"startTime"`
				InitContainerStatuses []k8sContainerStatus `json:"initContainerStatuses"`
				ContainerStatuses     []k8sContainerStatus `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}

	out := make([]probe.K8sPodInfo, 0)
	for _, it := range list.Items {
		if len(nameFilters) > 0 && !matchesAnySubstr(it.Metadata.Name, nameFilters) {
			continue
		}
		ready := len(it.Status.ContainerStatuses) > 0
		restarts := 0
		reason, lastTerm, msg := it.Status.Reason, "", it.Status.Message
		inspectStatus := func(cs k8sContainerStatus, isInit bool) {
			if cs.State.Waiting != nil && cs.State.Waiting.Reason != "" {
				r := cs.State.Waiting.Reason
				if isInit {
					r = "Init:" + r
				}
				reason = cmp.Or(reason, r)
				msg = cmp.Or(msg, cs.State.Waiting.Message)
			} else if cs.State.Terminated != nil && cs.State.Terminated.Reason != "" && cs.State.Terminated.ExitCode != 0 {
				r := fmt.Sprintf("%s (exit %d)", cs.State.Terminated.Reason, cs.State.Terminated.ExitCode)
				reason = cmp.Or(reason, r)
				msg = cmp.Or(msg, cs.State.Terminated.Message)
			}
			if cs.LastState.Terminated != nil && cs.LastState.Terminated.Reason != "" {
				lt := fmt.Sprintf("%s (exit %d)", cs.LastState.Terminated.Reason, cs.LastState.Terminated.ExitCode)
				lastTerm = cmp.Or(lastTerm, lt)
				msg = cmp.Or(msg, cs.LastState.Terminated.Message)
			}
		}
		for _, cs := range it.Status.InitContainerStatuses {
			restarts += cs.RestartCount
			inspectStatus(cs, true)
		}
		for _, cs := range it.Status.ContainerStatuses {
			ready = ready && cs.Ready
			restarts += cs.RestartCount
			inspectStatus(cs, false)
		}
		ctrNames := make([]string, 0, len(it.Spec.Containers))
		for _, ctr := range it.Spec.Containers {
			if ctr.Name != "" {
				ctrNames = append(ctrNames, ctr.Name)
			}
		}
		startedAt := firstNonEmpty(it.Status.StartTime, it.Metadata.CreationTimestamp)
		if msg != "" {
			msg = truncateStr(redact.Text(strings.TrimSpace(msg)), 220)
		}
		out = append(out, probe.K8sPodInfo{
			Name:           it.Metadata.Name,
			Phase:          it.Status.Phase,
			Ready:          ready,
			Restarts:       restarts,
			Reason:         reason,
			LastTerminated: lastTerm,
			Message:        msg,
			StartedAt:      startedAt,
			Age:            formatPodAge(startedAt),
			Containers:     ctrNames,
			GitCommit: firstNonEmpty(
				it.Metadata.Annotations["app.openshift.io/vcs-ref"],
				it.Metadata.Annotations["git.commit"],
				it.Metadata.Labels["git-commit"],
			),
		})
	}
	return out, nil
}

// ListWarningEvents returns recent Warning events in the namespace (optionally filtered by involved object name).
func (c *K8sClient) ListWarningEvents(ctx context.Context, ns string, nameFilters []string) ([]probe.K8sEventInfo, error) {
	targetNS := c.resolveNS(ns)
	raw, err := c.doGet(ctx, "/api/v1/namespaces/"+url.PathEscape(targetNS)+"/events?fieldSelector=type%3DWarning")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				CreationTimestamp string `json:"creationTimestamp"`
			} `json:"metadata"`
			InvolvedObject struct {
				Kind string `json:"kind"`
				Name string `json:"name"`
			} `json:"involvedObject"`
			Reason        string `json:"reason"`
			Message       string `json:"message"`
			Count         int    `json:"count"`
			LastTimestamp string `json:"lastTimestamp"`
			EventTime     string `json:"eventTime"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}

	cutoff := time.Now().UTC().Add(-24 * time.Hour)
	out := make([]probe.K8sEventInfo, 0, min(len(list.Items), 12))
	for _, it := range list.Items {
		if len(nameFilters) > 0 && !matchesAnySubstr(it.InvolvedObject.Name, nameFilters) {
			continue
		}
		lastSeen := firstNonEmpty(it.LastTimestamp, it.EventTime, it.Metadata.CreationTimestamp)
		if t, tErr := time.Parse(time.RFC3339, lastSeen); tErr == nil && t.Before(cutoff) {
			continue
		}
		obj := it.InvolvedObject.Name
		if it.InvolvedObject.Kind != "" {
			obj = it.InvolvedObject.Kind + "/" + obj
		}
		out = append(out, probe.K8sEventInfo{
			Object:   obj,
			Reason:   it.Reason,
			Message:  truncateStr(redact.Text(strings.TrimSpace(it.Message)), 240),
			Count:    it.Count,
			LastSeen: lastSeen,
		})
	}
	slices.SortFunc(out, func(a, b probe.K8sEventInfo) int { return cmp.Compare(b.LastSeen, a.LastSeen) })
	return out[:min(len(out), 12)], nil
}

// ListEmptyEndpoints returns Service names matching nameFilters that have 0 ready endpoint addresses.
func (c *K8sClient) ListEmptyEndpoints(ctx context.Context, ns string, nameFilters []string) ([]string, error) {
	if len(nameFilters) == 0 {
		return nil, nil
	}
	targetNS := c.resolveNS(ns)
	raw, err := c.doGet(ctx, "/api/v1/namespaces/"+url.PathEscape(targetNS)+"/endpoints")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Subsets []struct {
				Addresses []json.RawMessage `json:"addresses"`
			} `json:"subsets"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	var empty []string
	for _, it := range list.Items {
		if !matchesAnySubstr(it.Metadata.Name, nameFilters) {
			continue
		}
		readyAddrs := 0
		for _, sub := range it.Subsets {
			readyAddrs += len(sub.Addresses)
		}
		if readyAddrs == 0 {
			empty = append(empty, it.Metadata.Name)
		}
	}
	slices.Sort(empty)
	return empty, nil
}

func formatPodAge(rfc3339 string) string {
	if rfc3339 == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		return ""
	}
	d := max(time.Since(t), 0)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

// FetchWorkspaceLogs fetches pod logs in parallel for matching deployments/containers
// and automatically pulls previous=true logs when pod.Restarts > 0, target.Previous, or forcePrevious is set.
func (c *K8sClient) FetchWorkspaceLogs(ctx context.Context, ns string, targets []probe.K8sTarget, minutes, tailPerPod int, grep string, forcePrevious bool) ([]probe.LogEntry, error) {
	targetNS := c.resolveNS(ns)
	names := make([]string, 0, len(targets))
	for _, t := range targets {
		if t.Deployment != "" {
			names = append(names, t.Deployment)
		}
	}

	pods, err := c.ListPods(ctx, targetNS, names)
	if err != nil || len(pods) == 0 {
		return nil, err
	}
	pods = selectPodsRoundRobin(pods, targets, 8)
	if len(pods) == 0 {
		return nil, nil
	}

	var mu sync.Mutex
	var all []probe.LogEntry
	var failedPods []string
	var okPods int
	var lastErr error
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(4)

	fetchWithFallback := func(podName, ctr string, sinceSec, tail int, prev, optionalPrev bool) {
		entries, lErr := c.FetchPodLogs(gctx, targetNS, podName, ctr, sinceSec, tail, grep, prev)
		if lErr != nil && ctr != "" && gctx.Err() == nil && (strings.Contains(lErr.Error(), "HTTP 400") || strings.Contains(lErr.Error(), "HTTP 404")) {
			entries, lErr = c.FetchPodLogs(gctx, targetNS, podName, "", sinceSec, tail, grep, prev)
		}
		if lErr != nil && optionalPrev && (strings.Contains(lErr.Error(), "HTTP 400") || strings.Contains(lErr.Error(), "HTTP 404")) {
			return
		}
		mu.Lock()
		if lErr == nil {
			okPods++
			all = append(all, entries...)
		} else {
			lastErr = lErr
			if !slices.Contains(failedPods, podName) {
				failedPods = append(failedPods, podName)
			}
		}
		mu.Unlock()
	}

	for _, p := range pods {
		matched := matchK8sTarget(p.Name, targets)
		g.Go(func() error {
			ctr := pickAppContainer(matched.Container, p.Containers)
			fetchWithFallback(p.Name, ctr, minutes*60, tailPerPod, false, false)
			explicitPrev := forcePrevious || matched.Previous
			if gctx.Err() == nil && (p.Restarts > 0 || explicitPrev) {
				prevTail := 80
				if tailPerPod > 0 {
					prevTail = min(tailPerPod, 80)
				}
				fetchWithFallback(p.Name, ctr, 0, prevTail, true, !explicitPrev)
			}
			return nil
		})
	}
	_ = g.Wait()
	sortLogEntriesAsc(all)
	if okPods == 0 && lastErr != nil {
		return nil, lastErr
	}
	if len(failedPods) > 0 && lastErr != nil {
		slices.Sort(failedPods)
		if len(all) == 0 {
			return nil, fmt.Errorf("pod log fetch failed for %s (%d/%d pod(s)): %w", strings.Join(failedPods[:min(len(failedPods), 3)], ", "), len(failedPods), len(pods), lastErr)
		}
		return all, &probe.PartialLogError{FailedPods: failedPods, TotalPods: len(pods), Err: lastErr}
	}
	return all, nil
}

// matchK8sTarget deterministically selects the longest matching deployment target for a pod name.
func matchK8sTarget(podName string, targets []probe.K8sTarget) probe.K8sTarget {
	lowerPod := strings.ToLower(podName)
	var best probe.K8sTarget
	bestLen := 0
	for _, t := range targets {
		dep := strings.ToLower(strings.TrimSpace(t.Deployment))
		if dep != "" && strings.Contains(lowerPod, dep) && len(dep) > bestLen {
			best = t
			bestLen = len(dep)
		}
	}
	return best
}

// selectPodsRoundRobin excludes completed (Succeeded) pods, sorts deterministically (Ready first, then Name),
// and distributes the pod cap evenly across requested deployment targets so long-named services are never starved.
func selectPodsRoundRobin(pods []probe.K8sPodInfo, targets []probe.K8sTarget, capPods int) []probe.K8sPodInfo {
	active := make([]probe.K8sPodInfo, 0, len(pods))
	for _, p := range pods {
		if p.Phase == "Succeeded" {
			continue
		}
		active = append(active, p)
	}
	if len(active) == 0 {
		return nil
	}
	slices.SortStableFunc(active, func(a, b probe.K8sPodInfo) int {
		if a.Ready != b.Ready {
			if a.Ready {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Name, b.Name)
	})
	if len(active) <= capPods || len(targets) <= 1 {
		return active[:min(len(active), capPods)]
	}

	buckets := make([][]probe.K8sPodInfo, len(targets)+1)
	for _, p := range active {
		lowerPod := strings.ToLower(p.Name)
		bestIdx, bestLen := len(targets), 0
		for i, t := range targets {
			dep := strings.ToLower(strings.TrimSpace(t.Deployment))
			if dep != "" && strings.Contains(lowerPod, dep) && len(dep) > bestLen {
				bestIdx, bestLen = i, len(dep)
			}
		}
		buckets[bestIdx] = append(buckets[bestIdx], p)
	}

	selected := make([]probe.K8sPodInfo, 0, capPods)
	for round := 0; len(selected) < capPods; round++ {
		added := false
		for _, b := range buckets {
			if round < len(b) {
				selected = append(selected, b[round])
				added = true
				if len(selected) >= capPods {
					break
				}
			}
		}
		if !added {
			break
		}
	}
	return selected
}

func sortLogEntriesAsc(entries []probe.LogEntry) {
	if len(entries) < 2 {
		return
	}
	slices.SortStableFunc(entries, func(a, b probe.LogEntry) int {
		ta, okA := parseLogTimestamp(a.Timestamp)
		tb, okB := parseLogTimestamp(b.Timestamp)
		if okA && okB {
			if ta.Before(tb) {
				return -1
			}
			if ta.After(tb) {
				return 1
			}
			return 0
		}
		return cmp.Compare(a.Timestamp, b.Timestamp)
	})
}

func parseLogTimestamp(ts string) (time.Time, bool) {
	s := strings.TrimSpace(ts)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func (c *K8sClient) FetchPodLogs(ctx context.Context, ns, podName, container string, sinceSeconds, tailLines int, grep string, previous bool) ([]probe.LogEntry, error) {
	targetNS := c.resolveNS(ns)
	if tailLines <= 0 {
		tailLines = 150
	}
	q := url.Values{"tailLines": {strconv.Itoa(tailLines)}, "timestamps": {"true"}}
	if previous {
		q.Set("previous", "true")
	} else if sinceSeconds > 0 {
		q.Set("sinceSeconds", strconv.Itoa(sinceSeconds))
	}
	if container != "" {
		q.Set("container", container)
	}

	raw, err := c.doGet(ctx, "/api/v1/namespaces/"+url.PathEscape(targetNS)+"/pods/"+url.PathEscape(podName)+"/log?"+q.Encode())
	if err != nil {
		return nil, err
	}
	matchGrep := probe.CompileGrepMatcher(grep)
	lines := strings.Split(string(raw), "\n")
	includeIdx := make([]bool, len(lines))
	lineTS := make([]time.Time, len(lines))
	for idx, rawLine := range lines {
		if tsStr, _ := splitK8sTimestamp(strings.TrimSpace(rawLine)); tsStr != "" {
			if parsed, pErr := time.Parse(time.RFC3339Nano, tsStr); pErr == nil {
				lineTS[idx] = parsed
			}
		}
	}
	includeStackAfter := func(startIdx, maxLines int) {
		for s := startIdx + 1; s < len(lines) && s <= startIdx+maxLines; s++ {
			_, body := splitK8sTimestamp(lines[s])
			if !isStackTraceLine(body) {
				break
			}
			includeIdx[s] = true
		}
	}
	const (
		maxContextBack    = 2 * time.Second
		maxContextFwd     = 15 * time.Second
		postAlertQuietGap = 2 * time.Second
	)
	withinContextTime := func(ref, target time.Time) bool {
		if ref.IsZero() || target.IsZero() {
			return true
		}
		if d := target.Sub(ref); d < 0 {
			return -d <= maxContextBack
		} else {
			return d <= maxContextFwd
		}
	}
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, body := splitK8sTimestamp(line); body == "" {
			continue
		}
		if matchGrep == nil {
			includeIdx[i] = true
			continue
		}
		if !matchGrep(line) {
			continue
		}
		includeIdx[i] = true
		includeStackAfter(i, 12)
		matchTrace := extractTraceID(line)
		sameTrace := func(other string) bool {
			if matchTrace == "" {
				return true
			}
			otherTrace := extractTraceID(other)
			return otherTrace == "" || strings.EqualFold(otherTrace, matchTrace)
		}
		includeErrCtx := func(j, minK, maxK int, lvl string) {
			includeIdx[j] = true
			if lvl == "ERROR" {
				includeStackAfter(j, 8)
			}
			for k := max(minK, j-2); k <= min(maxK, j+1); k++ {
				if withinContextTime(lineTS[i], lineTS[k]) && sameTrace(lines[k]) {
					includeIdx[k] = true
				}
			}
		}
		if lvl := detectLogLevel(line); lvl == "ERROR" || lvl == "WARN" {
			for k := max(0, i-2); k < i; k++ {
				if withinContextTime(lineTS[i], lineTS[k]) && sameTrace(lines[k]) {
					includeIdx[k] = true
				}
			}
		}
		// Backward context: only include nearby errors within the same request window (<=2s).
		for j := i - 1; j >= max(0, i-4); j-- {
			if !withinContextTime(lineTS[i], lineTS[j]) || !sameTrace(lines[j]) {
				break
			}
			if lvl := detectLogLevel(lines[j]); lvl == "ERROR" || lvl == "WARN" {
				includeErrCtx(j, max(0, i-4), i, lvl)
			}
		}
		// Forward context: scan up to 15 lines / 15s for the matched request's response/error burst.
		foundFwdAlert := false
		for j := i + 1; j <= min(len(lines)-1, i+15); j++ {
			if !withinContextTime(lineTS[i], lineTS[j]) || !sameTrace(lines[j]) {
				break
			}
			if foundFwdAlert && !lineTS[j].IsZero() && !lineTS[j-1].IsZero() && lineTS[j].Sub(lineTS[j-1]) > postAlertQuietGap {
				break
			}
			if lvl := detectLogLevel(lines[j]); lvl == "ERROR" || lvl == "WARN" {
				foundFwdAlert = true
				includeErrCtx(j, i, min(len(lines)-1, i+15), lvl)
			}
		}
	}

	appName := k8sDeploymentPodSuffixRe.ReplaceAllString(podName, "")
	podLabel := podName
	if previous {
		podLabel += ":previous"
	}
	entries := make([]probe.LogEntry, 0)
	for i, line := range lines {
		if !includeIdx[i] {
			continue
		}
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		ts, body := splitK8sTimestamp(line)
		if body == "" {
			continue
		}
		redacted := redact.Text(stripANSI(body))
		entries = append(entries, probe.LogEntry{
			Timestamp: ts,
			Namespace: targetNS,
			App:       appName,
			Pod:       podLabel,
			TraceID:   extractTraceID(redacted),
			Level:     detectLogLevel(redacted),
			Message:   truncateStr(redacted, maxProviderLogChars),
		})
	}
	return entries, nil
}

func isStackTraceLine(body string) bool {
	if body == "" {
		return false
	}
	if body[0] == '\t' || strings.HasPrefix(body, "  ") {
		return true
	}
	trimmed := strings.TrimSpace(body)
	return strings.HasPrefix(trimmed, "at ") ||
		strings.HasPrefix(trimmed, "Caused by:") ||
		strings.HasPrefix(trimmed, "File \"") ||
		strings.HasPrefix(trimmed, "goroutine ") ||
		strings.HasPrefix(trimmed, "... ")
}

func (c *K8sClient) fetchConfigMapData(ctx context.Context, ns, name string) map[string]string {
	raw, err := c.doGet(ctx, "/api/v1/namespaces/"+url.PathEscape(ns)+"/configmaps/"+url.PathEscape(name))
	if err != nil {
		return nil
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if json.Unmarshal(raw, &cm) != nil {
		return nil
	}
	return cm.Data
}

func pickAppContainer(explicit string, containers []string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	if len(containers) == 0 {
		return ""
	}
	if len(containers) == 1 {
		return containers[0]
	}
	for _, c := range containers {
		if !matchesAnySubstr(c, knownSidecarContainers) {
			return c
		}
	}
	return containers[0]
}

// matchesDeployPattern matches exact deployment name or env-prefixed variant (e.g. "orders-api" matches "staging-orders-api").
func matchesDeployPattern(deployName, pattern string) bool {
	d := strings.ToLower(strings.TrimSpace(deployName))
	p := strings.ToLower(strings.TrimSpace(pattern))
	return d != "" && p != "" && (d == p || strings.HasSuffix(d, "-"+p))
}

func splitK8sTimestamp(line string) (string, string) {
	if idx := strings.IndexByte(line, ' '); idx > 15 && idx < 40 && strings.Contains(line[:idx], "T") {
		return line[:idx], strings.TrimSpace(line[idx+1:])
	}
	if len(line) > 15 && len(line) < 40 && strings.Contains(line, "T") {
		if _, err := time.Parse(time.RFC3339Nano, line); err == nil {
			return line, ""
		}
	}
	return "", line
}
