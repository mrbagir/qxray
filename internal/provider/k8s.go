package provider

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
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
				Phase             string `json:"phase"`
				StartTime         string `json:"startTime"`
				ContainerStatuses []struct {
					Ready        bool `json:"ready"`
					RestartCount int  `json:"restartCount"`
				} `json:"containerStatuses"`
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
		for _, cs := range it.Status.ContainerStatuses {
			ready = ready && cs.Ready
			restarts += cs.RestartCount
		}
		ctrNames := make([]string, 0, len(it.Spec.Containers))
		for _, ctr := range it.Spec.Containers {
			if ctr.Name != "" {
				ctrNames = append(ctrNames, ctr.Name)
			}
		}
		startedAt := firstNonEmpty(it.Status.StartTime, it.Metadata.CreationTimestamp)
		out = append(out, probe.K8sPodInfo{
			Name:       it.Metadata.Name,
			Phase:      it.Status.Phase,
			Ready:      ready,
			Restarts:   restarts,
			StartedAt:  startedAt,
			Age:        formatPodAge(startedAt),
			Containers: ctrNames,
			GitCommit: firstNonEmpty(
				it.Metadata.Annotations["app.openshift.io/vcs-ref"],
				it.Metadata.Annotations["git.commit"],
				it.Metadata.Labels["git-commit"],
			),
		})
	}
	return out, nil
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
	targetByDeploy := make(map[string]probe.K8sTarget, len(targets))
	for _, t := range targets {
		if t.Deployment != "" {
			names = append(names, t.Deployment)
			targetByDeploy[strings.ToLower(t.Deployment)] = t
		}
	}

	pods, err := c.ListPods(ctx, targetNS, names)
	if err != nil || len(pods) == 0 {
		return nil, err
	}
	slices.SortStableFunc(pods, func(a, b probe.K8sPodInfo) int {
		if a.Ready != b.Ready {
			if a.Ready {
				return -1
			}
			return 1
		}
		return cmp.Compare(len(a.Name), len(b.Name))
	})
	pods = pods[:min(len(pods), 8)]

	var mu sync.Mutex
	var all []probe.LogEntry
	var okPods int
	var lastErr error
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(4)

	fetchWithFallback := func(podName, ctr string, sinceSec, tail int, prev bool) {
		entries, lErr := c.FetchPodLogs(gctx, targetNS, podName, ctr, sinceSec, tail, grep, prev)
		if lErr != nil && ctr != "" && gctx.Err() == nil {
			entries, lErr = c.FetchPodLogs(gctx, targetNS, podName, "", sinceSec, tail, grep, prev)
		}
		mu.Lock()
		if lErr == nil {
			okPods++
			all = append(all, entries...)
		} else {
			lastErr = lErr
		}
		mu.Unlock()
	}

	for _, p := range pods {
		var matched probe.K8sTarget
		lowerPod := strings.ToLower(p.Name)
		for dep, t := range targetByDeploy {
			if strings.Contains(lowerPod, dep) {
				matched = t
				break
			}
		}
		g.Go(func() error {
			ctr := pickAppContainer(matched.Container, p.Containers)
			fetchWithFallback(p.Name, ctr, minutes*60, tailPerPod, false)
			if gctx.Err() == nil && (p.Restarts > 0 || forcePrevious || matched.Previous) {
				prevTail := 80
				if tailPerPod > 0 {
					prevTail = min(tailPerPod, 80)
				}
				fetchWithFallback(p.Name, ctr, 0, prevTail, true)
			}
			return nil
		})
	}
	_ = g.Wait()
	if okPods == 0 && lastErr != nil {
		return nil, lastErr
	}
	return all, nil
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
	includeStackAfter := func(startIdx, maxLines int) {
		for s := startIdx + 1; s < len(lines) && s <= startIdx+maxLines; s++ {
			_, body := splitK8sTimestamp(lines[s])
			if !isStackTraceLine(body) {
				break
			}
			includeIdx[s] = true
		}
	}
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if matchGrep == nil {
			includeIdx[i] = true
			continue
		}
		if matchGrep(line) {
			includeIdx[i] = true
			includeStackAfter(i, 12)
			for j := max(0, i-5); j <= min(len(lines)-1, i+5); j++ {
				if lvl := detectLogLevel(lines[j]); lvl == "ERROR" || lvl == "WARN" {
					includeIdx[j] = true
					if lvl == "ERROR" {
						includeStackAfter(j, 8)
					}
					for k := max(0, j-2); k <= min(len(lines)-1, j+1); k++ {
						includeIdx[k] = true
					}
				}
			}
		}
	}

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
		redacted := redact.Text(stripANSI(body))
		entries = append(entries, probe.LogEntry{
			Timestamp: ts,
			Namespace: targetNS,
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
	return "", line
}
