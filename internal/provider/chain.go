package provider

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
	"golang.org/x/sync/errgroup"
)

// DiscoveryResult holds read-only metadata discovered across configured providers (`qxray discover`).
type DiscoveryResult struct {
	Env            string   `json:"env"`
	Namespace      string   `json:"namespace,omitempty"`
	Filter         string   `json:"filter,omitempty"`
	DBDriver       string   `json:"db_driver,omitempty"`
	Databases      []string `json:"databases,omitempty"`
	DBTables       []string `json:"db_tables,omitempty"`
	K8sDeployments []string `json:"k8s_deployments,omitempty"`
	RabbitQueues   []string `json:"rabbitmq_queues,omitempty"`
	Errors         []string `json:"errors,omitempty"`
}

// Chain orchestrates direct infrastructure clients and log providers, implementing probe.InfraBackend.
type Chain struct {
	Profile  config.EnvProfile
	SQL      *SQLClient
	Redis    *RedisClient
	RabbitMQ *RabbitMQClient
	Rundeck  *RundeckClient
	K8s      *K8sClient
	Loki     *LokiClient
	HyperDX  *HyperDXClient
	Kibana   *KibanaClient

	mu   sync.Mutex
	used map[string]bool
}

var _ probe.InfraBackend = (*Chain)(nil)

func NewChain(p config.EnvProfile) *Chain {
	return &Chain{
		Profile:  p,
		SQL:      NewSQLClient(p),
		Redis:    NewRedisClient(p),
		RabbitMQ: NewRabbitMQClient(p),
		Rundeck:  NewRundeckClient(p),
		K8s:      NewK8sClient(p),
		Loki:     NewLokiClient(p),
		HyperDX:  NewHyperDXClient(p),
		Kibana:   NewKibanaClient(p),
		used:     make(map[string]bool),
	}
}

// Close releases pooled provider resources (such as per-run SQL connection pools).
func (c *Chain) Close() {
	if c != nil && c.SQL != nil {
		c.SQL.Close()
	}
}

func (c *Chain) EnvName() string   { return c.Profile.Name }
func (c *Chain) Namespace() string { return c.K8s.Namespace() }

func (c *Chain) Capabilities() probe.Capabilities {
	return probe.Capabilities{
		DB:       c.SQL.Configured(),
		Redis:    c.Redis.Configured(),
		RabbitMQ: c.RabbitMQ.Configured(),
		Rundeck:  c.Rundeck.Configured(),
		K8s:      c.K8s.Configured(),
		Logs:     c.Loki.Configured() || c.HyperDX.Configured() || c.Kibana.Configured() || c.K8s.Configured(),
	}
}

func (c *Chain) recordUsed(name string) {
	c.mu.Lock()
	c.used[name] = true
	c.mu.Unlock()
}

func (c *Chain) ProvidersUsed() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(maps.Keys(c.used))
}

func (c *Chain) QueryDB(ctx context.Context, dbAlias, sqlText string, args ...any) (*probe.QueryResult, error) {
	res, err := c.SQL.Query(ctx, dbAlias, sqlText, args...)
	if err != nil {
		return nil, err
	}
	drv, _, _ := c.Profile.ResolveDB(dbAlias)
	c.recordUsed("direct:" + drv)
	return res, nil
}

func (c *Chain) CheckRedis(ctx context.Context, prefixes, channels, streams []string) (*probe.RedisSnapshot, error) {
	snap, err := c.Redis.Inspect(ctx, prefixes, channels, streams, 30)
	if err != nil {
		return nil, err
	}
	c.recordUsed("direct:redis")
	return snap, nil
}

func (c *Chain) CheckRabbitMQ(ctx context.Context, filters []string) ([]probe.RabbitQueueInfo, error) {
	qs, err := c.RabbitMQ.ListQueues(ctx, filters)
	if err != nil {
		return nil, err
	}
	c.recordUsed("direct:rabbitmq")
	return qs, nil
}

func (c *Chain) CheckRundeck(ctx context.Context, wildcard string) ([]probe.RundeckJobInfo, []probe.RundeckExecInfo, error) {
	jobs, running, err := c.Rundeck.Inspect(ctx, wildcard)
	if err != nil {
		return nil, nil, err
	}
	c.recordUsed("direct:rundeck")
	return jobs, running, nil
}

func (c *Chain) CheckK8s(ctx context.Context, ns string, nameFilters []string, reqEnvs map[string][]string) (*probe.K8sSnapshot, error) {
	deploys, err := c.K8s.ListDeployments(ctx, ns, nameFilters, reqEnvs)
	if err != nil {
		return nil, err
	}
	snap := &probe.K8sSnapshot{Deployments: deploys}
	var g errgroup.Group
	g.Go(func() error {
		if pods, pErr := c.K8s.ListPods(ctx, ns, nameFilters); pErr == nil {
			snap.Pods = pods
		}
		return nil
	})
	g.Go(func() error {
		if evs, eErr := c.K8s.ListWarningEvents(ctx, ns, nameFilters); eErr == nil {
			snap.WarningEvents = evs
		}
		return nil
	})
	if len(nameFilters) > 0 {
		g.Go(func() error {
			if empty, epErr := c.K8s.ListEmptyEndpoints(ctx, ns, nameFilters); epErr == nil {
				snap.EmptyEndpoints = empty
			}
			return nil
		})
	}
	_ = g.Wait()
	c.recordUsed("direct:k8s")
	return snap, nil
}

// FetchTargetedLogs prioritizes live Kubernetes pod logs for workspace/app-specific searches,
// falling back to configured external log aggregators if K8s fails OR returns 0 matches for a non-empty grep/trace query.
func (c *Chain) FetchTargetedLogs(ctx context.Context, ns string, targets []probe.K8sTarget, grep string, minutes, tailPerPod int, previous bool) ([]probe.LogEntry, string, error) {
	apps := make([]string, 0, len(targets))
	for _, t := range targets {
		if t.Deployment != "" {
			apps = append(apps, t.Deployment)
		}
	}

	var k8sErr error
	if c.K8s.Configured() && len(targets) > 0 {
		entries, err := c.K8s.FetchWorkspaceLogs(ctx, ns, targets, minutes, tailPerPod, grep, previous)
		var partial *probe.PartialLogError
		if err == nil {
			c.recordUsed("direct:k8s-logs")
			if len(entries) > 0 || strings.TrimSpace(grep) == "" || !c.hasExternalLogProvider() {
				return entries, "direct:k8s-logs", nil
			}
			// K8s returned 0 matches for a search term (e.g. rotated/restarted pod); check historical aggregators if deadline allows.
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) >= 3*time.Second {
				if aggEntries, aggProv, aggErr := c.broadLogSearch(ctx, ns, grep, apps, minutes, 100, false); aggErr == nil && len(aggEntries) > 0 {
					return aggEntries, aggProv, nil
				}
			}
			return entries, "direct:k8s-logs", nil
		}
		if errors.As(err, &partial) {
			c.recordUsed("direct:k8s-logs")
			return entries, "direct:k8s-logs", err
		}
		k8sErr = err
	}
	entries, prov, err := c.broadLogSearch(ctx, ns, grep, apps, minutes, 100, k8sErr == nil)
	if err == nil && len(entries) == 0 && k8sErr != nil {
		return nil, "", k8sErr
	}
	return entries, prov, err
}

func (c *Chain) hasExternalLogProvider() bool {
	return c.Loki.Configured() || c.HyperDX.Configured() || c.Kibana.Configured()
}

// BroadLogSearch queries configured log aggregators (Loki, HyperDX/ClickHouse, Kibana/Elasticsearch,
// and K8s pod logs as fallback), honoring optional QXRAY_LOG_PROVIDER preference.
func (c *Chain) BroadLogSearch(ctx context.Context, ns, textQuery string, apps []string, minutes, limit int) ([]probe.LogEntry, string, error) {
	return c.broadLogSearch(ctx, ns, textQuery, apps, minutes, limit, true)
}

func (c *Chain) broadLogSearch(ctx context.Context, ns, textQuery string, apps []string, minutes, limit int, allowK8sFallback bool) ([]probe.LogEntry, string, error) {
	order := []string{"loki", "hyperdx", "kibana", "k8s"}
	if pref := c.Profile.PreferredLogSource; pref != "" {
		if pref == "elastic" || pref == "elasticsearch" {
			pref = "kibana"
		}
		if pref == "clickhouse" {
			pref = "hyperdx"
		}
		if idx := slices.Index(order, pref); idx > 0 {
			order = append([]string{pref}, slices.Delete(order, idx, idx+1)...)
		}
	}

	explicitPref := c.Profile.PreferredLogSource != ""
	wantMatch := strings.TrimSpace(textQuery) != "" && !explicitPref

	var tried []string
	var emptyTried []string
	for _, kind := range order {
		switch kind {
		case "loki":
			if !c.Loki.Configured() {
				continue
			}
			entries, err := c.Loki.Query(ctx, ns, textQuery, apps, minutes, limit)
			if err == nil {
				c.recordUsed("loki:logs")
				if len(entries) > 0 || !wantMatch {
					return entries, "loki:logs", nil
				}
				emptyTried = append(emptyTried, "loki:logs")
				continue
			}
			tried = append(tried, "loki: "+err.Error())

		case "hyperdx":
			if !c.HyperDX.Configured() {
				continue
			}
			entries, prov, err := c.HyperDX.Query(ctx, ns, textQuery, apps, minutes, limit)
			if err == nil {
				c.recordUsed(prov)
				if len(entries) > 0 || !wantMatch {
					return entries, prov, nil
				}
				emptyTried = append(emptyTried, prov)
				continue
			}
			tried = append(tried, "hyperdx: "+err.Error())

		case "kibana":
			if !c.Kibana.Configured() {
				continue
			}
			entries, err := c.Kibana.Query(ctx, textQuery, apps, minutes, limit)
			if err == nil {
				prov := "kibana:logs"
				if c.Kibana.useDirectES() {
					prov = "elastic:logs"
				}
				c.recordUsed(prov)
				if len(entries) > 0 || !wantMatch {
					return entries, prov, nil
				}
				emptyTried = append(emptyTried, prov)
				continue
			}
			tried = append(tried, "kibana/elastic: "+err.Error())

		case "k8s":
			if !allowK8sFallback || !c.K8s.Configured() {
				continue
			}
			// Avoid pulling an arbitrary 5-pod sample when an external aggregator already responded with 0 matches and no apps were specified.
			if len(emptyTried) > 0 && len(apps) == 0 {
				continue
			}
			if entries, prov, ok := c.fallbackK8sBroadLogs(ctx, ns, apps, textQuery, minutes, limit); ok {
				if len(entries) > 0 || (len(tried) == 0 && len(emptyTried) == 0) {
					return entries, prov, nil
				}
				if len(emptyTried) > 0 {
					emptyTried = append(emptyTried, prov)
				} else {
					tried = append(tried, "k8s sample pods: 0 matches")
				}
			} else {
				tried = append(tried, "k8s: unavailable")
			}
		}
	}

	if len(emptyTried) > 0 {
		return []probe.LogEntry{}, strings.Join(emptyTried, ","), nil
	}
	if len(tried) > 0 {
		return nil, "", fmt.Errorf("no log provider reachable (%s)", strings.Join(tried, "; "))
	}
	return nil, "", fmt.Errorf("no log provider configured (set LOKI_URL, KIBANA_URL, ELASTIC_URL, HYPERDX_URL+HYPERDX_API_KEY, or Kubernetes access)")
}

func (c *Chain) fallbackK8sBroadLogs(ctx context.Context, ns string, apps []string, textQuery string, minutes, limit int) ([]probe.LogEntry, string, bool) {
	tail := min(max(limit, 100), 1000)
	if len(apps) == 0 {
		pods, err := c.K8s.ListPods(ctx, ns, nil)
		if err != nil || len(pods) == 0 {
			return nil, "", false
		}
		pods = selectPodsRoundRobin(pods, nil, 5)
		if len(pods) == 0 {
			return nil, "", false
		}
		var mu sync.Mutex
		var all []probe.LogEntry
		g, gctx := errgroup.WithContext(ctx)
		g.SetLimit(4)
		for _, p := range pods {
			g.Go(func() error {
				ctr := pickAppContainer("", p.Containers)
				if entries, lErr := c.K8s.FetchPodLogs(gctx, ns, p.Name, ctr, minutes*60, tail, textQuery, false); lErr == nil {
					mu.Lock()
					all = append(all, entries...)
					mu.Unlock()
				}
				return nil
			})
		}
		_ = g.Wait()
		all = normalizeLogEntries(all)
		c.recordUsed("direct:k8s-logs")
		return all, "direct:k8s-logs", true
	}
	targets := make([]probe.K8sTarget, len(apps))
	for i, a := range apps {
		targets[i] = probe.K8sTarget{Deployment: a}
	}
	entries, err := c.K8s.FetchWorkspaceLogs(ctx, ns, targets, minutes, tail, textQuery, false)
	var partial *probe.PartialLogError
	if err != nil && !errors.As(err, &partial) {
		return nil, "", false
	}
	c.recordUsed("direct:k8s-logs")
	return entries, "direct:k8s-logs", true
}

// Doctor checks connectivity and latency across configured infrastructure and log providers.
func (c *Chain) Doctor(ctx context.Context) []probe.DoctorCheck {
	type target struct {
		tier       int
		name       string
		configured bool
		fn         func(context.Context) error
	}
	kibanaName := "kibana:logs"
	if c.Kibana.useDirectES() {
		kibanaName = "elastic:logs"
	}
	targets := []target{
		{1, c.SQL.DefaultLabel(), c.SQL.Configured(), func(ctx context.Context) error { return c.SQL.Ping(ctx, "default") }},
		{1, "direct:redis", c.Redis.Configured(), c.Redis.Ping},
		{1, "direct:rabbitmq", c.RabbitMQ.Configured(), c.RabbitMQ.Ping},
		{1, "direct:k8s (" + c.K8s.Namespace() + ")", c.K8s.Configured(), c.K8s.Ping},
		{1, "direct:rundeck", c.Rundeck.Configured(), c.Rundeck.Ping},
		{2, "loki:logs", c.Loki.Configured(), c.Loki.Ping},
		{2, "hyperdx:logs", c.HyperDX.Configured(), c.HyperDX.Ping},
		{2, kibanaName, c.Kibana.Configured(), c.Kibana.Ping},
	}

	checks := make([]probe.DoctorCheck, len(targets))
	g, gctx := errgroup.WithContext(ctx)
	for i, t := range targets {
		if !t.configured {
			checks[i] = probe.DoctorCheck{
				Tier:       t.tier,
				Name:       t.name,
				Configured: false,
				Reachable:  false,
				Detail:     "not configured",
			}
			continue
		}
		g.Go(func() error {
			start := time.Now()
			err := t.fn(gctx)
			detail := "ok"
			if err != nil {
				detail = err.Error()
			} else if strings.HasPrefix(t.name, "direct:k8s") {
				if route := c.K8s.ActiveRoute(); route != "" {
					detail = "ok (" + route + ")"
				}
			} else if t.name == "hyperdx:logs" {
				src := c.HyperDX.LastSourceName()
				if c.HyperDX.LastPingEmpty() {
					ns := strings.TrimSpace(c.Profile.K8SNamespace)
					switch {
					case ns != "" && src != "":
						detail = fmt.Sprintf("ok (0 logs in last 60m for ns %s, source=%q)", ns, src)
					case ns != "":
						detail = fmt.Sprintf("ok (0 logs in last 60m for ns %s)", ns)
					case src != "":
						detail = fmt.Sprintf("ok (0 logs in last 60m, source=%q)", src)
					default:
						detail = "ok (0 logs in last 60m)"
					}
				} else if src != "" {
					detail = fmt.Sprintf("ok (source=%q)", src)
				}
			}
			checks[i] = probe.DoctorCheck{
				Tier:       t.tier,
				Name:       t.name,
				Configured: true,
				Reachable:  err == nil,
				Detail:     detail,
				LatencyMs:  time.Since(start).Milliseconds(),
			}
			return nil
		})
	}
	_ = g.Wait()
	return checks
}

// Discover gathers read-only schema/topology hints (databases, DB tables, K8s deployments, RabbitMQ queues)
// so humans and AI agents can bootstrap ./.qxray.yaml quickly. Optional filter supports regex or OR alternation (a|b).
func (c *Chain) Discover(ctx context.Context, ns, filter string) DiscoveryResult {
	filterTrim := strings.TrimSpace(filter)
	matchFilter := probe.CompileGrepMatcher(filterTrim)
	filterSlice := func(items []string, limit int) []string {
		if matchFilter == nil {
			if limit > 0 && len(items) > limit {
				return items[:limit]
			}
			return items
		}
		var out []string
		for _, item := range items {
			if matchFilter(item) {
				out = append(out, item)
				if limit > 0 && len(out) >= limit {
					break
				}
			}
		}
		return out
	}

	res := DiscoveryResult{
		Env:       c.Profile.Name,
		Namespace: c.K8s.resolveNS(ns),
		Filter:    filterTrim,
	}
	var mu sync.Mutex
	g, gctx := errgroup.WithContext(ctx)

	if c.SQL.Configured() {
		drv, _, _ := c.Profile.ResolveDB("default")
		res.DBDriver = drv
		tableFetchLimit := 80
		if matchFilter != nil {
			tableFetchLimit = 300
		}
		g.Go(func() error {
			tables, err := c.SQL.ListTables(gctx, "default", tableFetchLimit)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				res.Errors = append(res.Errors, "db: "+err.Error())
			} else {
				res.DBTables = filterSlice(tables, 80)
			}
			return nil
		})
		g.Go(func() error {
			dbs, err := c.SQL.ListDatabases(gctx, 200)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				res.Databases = filterSlice(dbs, 80)
			}
			return nil
		})
	}
	if c.K8s.Configured() {
		g.Go(func() error {
			deploys, err := c.K8s.ListDeployments(gctx, ns, nil, nil)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				res.Errors = append(res.Errors, "k8s: "+err.Error())
			} else {
				names := make([]string, 0, len(deploys))
				for _, d := range deploys {
					names = append(names, d.Name)
				}
				slices.Sort(names)
				res.K8sDeployments = filterSlice(names, 0)
			}
			return nil
		})
	}
	if c.RabbitMQ.Configured() {
		g.Go(func() error {
			qs, err := c.RabbitMQ.ListQueues(gctx, nil)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				res.Errors = append(res.Errors, "rabbitmq: "+err.Error())
			} else {
				names := make([]string, 0, len(qs))
				for _, q := range qs {
					names = append(names, q.Name)
				}
				slices.Sort(names)
				res.RabbitQueues = filterSlice(names, 50)
			}
			return nil
		})
	}
	_ = g.Wait()
	return res
}
