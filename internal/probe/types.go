package probe

import (
	"cmp"
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ErrUnreachable marks network, dial, or timeout errors where an infrastructure provider could not be reached.
var ErrUnreachable = errors.New("provider unreachable")

// PartialLogError indicates that some pods returned logs while one or more pods failed or timed out.
type PartialLogError struct {
	FailedPods []string
	TotalPods  int
	Err        error
}

func (e *PartialLogError) Error() string {
	if e == nil {
		return ""
	}
	shown := e.FailedPods[:min(len(e.FailedPods), 3)]
	msg := "partial pod log fetch: failed for " + strings.Join(shown, ", ") + " (" + strconv.Itoa(len(e.FailedPods)) + "/" + strconv.Itoa(e.TotalPods) + " pod(s))"
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *PartialLogError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

type Severity string

const (
	SeverityCrit Severity = "CRIT"
	SeverityWarn Severity = "WARN"
	SeverityOK   Severity = "OK"
	SeverityInfo Severity = "INFO"
)

// GapReason identifies why a probe or stage could not be fully verified.
type GapReason string

const (
	GapNoProviders        GapReason = "no_providers_configured"
	GapNoWorkspace        GapReason = "no_workspace_config"
	GapYAMLValidation     GapReason = "yaml_validation_errors"
	GapQueryErrors        GapReason = "query_errors"
	GapUnreachable        GapReason = "unreachable"
	GapLogFetchError      GapReason = "log_fetch_error"
	GapPartialLogFetch    GapReason = "partial_log_fetch"
	GapNoLogsFound        GapReason = "no_logs_found"
	GapNoMatchingPods     GapReason = "no_matching_pods"
	GapDefaultEnvFallback GapReason = "default_env_fallback"
)

// AllGapReasons returns every registered GapReason constant for exhaustiveness verification.
func AllGapReasons() []GapReason {
	return []GapReason{
		GapNoProviders, GapNoWorkspace, GapYAMLValidation, GapQueryErrors,
		GapUnreachable, GapLogFetchError, GapPartialLogFetch, GapNoLogsFound,
		GapNoMatchingPods, GapDefaultEnvFallback,
	}
}

// GuidanceClass maps a GapReason to its AI/CLI remediation class:
// "setup" | "config" | "connectivity" | "discovery" | "info".
func (r GapReason) GuidanceClass() string {
	switch r {
	case GapNoProviders:
		return "setup"
	case GapYAMLValidation, GapQueryErrors:
		return "config"
	case GapUnreachable, GapLogFetchError, GapPartialLogFetch:
		return "connectivity"
	case GapNoWorkspace, GapNoLogsFound, GapNoMatchingPods:
		return "discovery"
	case GapDefaultEnvFallback:
		return "info"
	default:
		return "discovery"
	}
}

// StageKind identifies the semantic category of a StageResult without parsing its display Name.
type StageKind string

const (
	StageKindLookupDB    StageKind = "lookup_db"
	StageKindWorkspaceDB StageKind = "workspace_db"
	StageKindRabbitMQ    StageKind = "rabbitmq"
	StageKindRedis       StageKind = "redis"
	StageKindRundeck     StageKind = "rundeck"
	StageKindK8s         StageKind = "k8s"
	StageKindLogs        StageKind = "logs"
)

// Capabilities reports which infrastructure providers are configured for the active environment.
type Capabilities struct {
	DB       bool
	Redis    bool
	RabbitMQ bool
	Rundeck  bool
	K8s      bool
	Logs     bool
}

// Any reports whether at least one provider is configured.
func (c Capabilities) Any() bool {
	return c.DB || c.Redis || c.RabbitMQ || c.Rundeck || c.K8s || c.Logs
}

// InfraBackend decouples the probe engine from concrete provider clients.
type InfraBackend interface {
	EnvName() string
	Namespace() string
	Capabilities() Capabilities
	ProvidersUsed() []string
	QueryDB(ctx context.Context, dbAlias, sqlText string, args ...any) (*QueryResult, error)
	CheckRedis(ctx context.Context, prefixes, channels, streams []string) (*RedisSnapshot, error)
	CheckRabbitMQ(ctx context.Context, filters []string) ([]RabbitQueueInfo, error)
	CheckRundeck(ctx context.Context, wildcard string) ([]RundeckJobInfo, []RundeckExecInfo, error)
	CheckK8s(ctx context.Context, ns string, nameFilters []string, reqEnvs map[string][]string) (*K8sSnapshot, error)
	FetchTargetedLogs(ctx context.Context, ns string, targets []K8sTarget, grep string, minutes, tailPerPod int, previous bool) ([]LogEntry, string, error)
	BroadLogSearch(ctx context.Context, ns, textQuery string, apps []string, minutes, limit int) ([]LogEntry, string, error)
}

type RabbitQueueInfo struct {
	Name            string `json:"name"`
	Consumers       int    `json:"consumers"`
	MessagesReady   int    `json:"messages_ready"`
	MessagesUnacked int    `json:"messages_unacked"`
}

// IsProblem reports whether this queue has zero consumers with ready messages or high unacked backlog.
func (q RabbitQueueInfo) IsProblem() bool {
	return (q.Consumers == 0 && q.MessagesReady > 0) || q.MessagesUnacked > 50
}

type RundeckJobInfo struct {
	Name            string `json:"name"`
	Project         string `json:"project"`
	Scheduled       bool   `json:"scheduled"`
	ScheduleEnabled bool   `json:"schedule_enabled"`
	Enabled         bool   `json:"enabled"`
}

// IsProblem reports whether this scheduled Rundeck job is disabled or paused.
func (j RundeckJobInfo) IsProblem() bool {
	return j.Scheduled && (!j.ScheduleEnabled || !j.Enabled)
}

type RundeckExecInfo struct {
	ID      int    `json:"id"`
	Status  string `json:"status"`
	Project string `json:"project"`
}

type K8sDeployInfo struct {
	Name        string            `json:"name"`
	Desired     int               `json:"desired"`
	Ready       int               `json:"ready"`
	MissingEnvs []string          `json:"missing_envs,omitempty"`
	EnvValues   map[string]string `json:"env_values,omitempty"`
}

// IsProblem reports whether this deployment has 0 ready replicas, missing required env vars, or captured env values.
// When filtered is true, explicitly targeted deployments scaled to Desired == 0 are also flagged.
func (d K8sDeployInfo) IsProblem(filtered bool) bool {
	return (d.Desired > 0 && d.Ready == 0) || (filtered && d.Desired == 0) || len(d.MissingEnvs) > 0 || len(d.EnvValues) > 0
}

type K8sPodInfo struct {
	Name           string   `json:"name"`
	Phase          string   `json:"phase"`
	Ready          bool     `json:"ready"`
	Restarts       int      `json:"restarts"`
	Reason         string   `json:"reason,omitempty"`
	LastTerminated string   `json:"last_terminated,omitempty"`
	Message        string   `json:"message,omitempty"`
	StartedAt      string   `json:"started_at,omitempty"`
	Age            string   `json:"age,omitempty"`
	GitCommit      string   `json:"git_commit,omitempty"`
	Containers     []string `json:"-"`
}

// IsProblem reports whether this pod is unhealthy, restarted, or carries a failure reason.
func (p K8sPodInfo) IsProblem() bool {
	return p.Phase != "Succeeded" && (!p.Ready || p.Phase != "Running" || p.Restarts > 0 || p.Reason != "" || p.LastTerminated != "")
}

type K8sEventInfo struct {
	Object   string `json:"object"`
	Reason   string `json:"reason"`
	Message  string `json:"message"`
	Count    int    `json:"count,omitempty"`
	LastSeen string `json:"last_seen,omitempty"`
}

type K8sSnapshot struct {
	Deployments    []K8sDeployInfo `json:"deployments,omitempty"`
	Pods           []K8sPodInfo    `json:"pods,omitempty"`
	WarningEvents  []K8sEventInfo  `json:"warning_events,omitempty"`
	EmptyEndpoints []string        `json:"empty_endpoints,omitempty"`
}

type RedisChannelInfo struct {
	Name        string `json:"name"`
	Subscribers int64  `json:"subscribers"`
}

type RedisStreamGroupInfo struct {
	Name      string `json:"name"`
	Consumers int64  `json:"consumers"`
	Pending   int64  `json:"pending"`
	Lag       int64  `json:"lag"`
}

type RedisStreamInfo struct {
	Name   string                 `json:"name"`
	Exists bool                   `json:"exists"`
	Length int64                  `json:"length"`
	Groups []RedisStreamGroupInfo `json:"groups,omitempty"`
}

type RedisSnapshot struct {
	Connected bool               `json:"connected"`
	Keys      []string           `json:"keys,omitempty"`
	Channels  []RedisChannelInfo `json:"channels,omitempty"`
	Streams   []RedisStreamInfo  `json:"streams,omitempty"`
	Provider  string             `json:"provider"`
}

// Report is the unified Evidence Bundle produced for CLI, AI output, and local history.
type Report struct {
	RunID         string          `json:"run_id"`
	Timestamp     time.Time       `json:"timestamp"`
	Mode          string          `json:"mode"` // check | trace | recent
	Input         string          `json:"input"`
	Env           string          `json:"env"`
	Workspace     string          `json:"workspace,omitempty"`
	ProvidersUsed []string        `json:"providers_used"`
	Context       ResolvedContext `json:"context"`
	Verdict       Verdict         `json:"verdict"`
	Findings      []Finding       `json:"findings"`
	Timeline      []TimelineEvent `json:"timeline,omitempty"`
	Stages        []StageResult   `json:"stages"`
	Gaps          []Gap           `json:"gaps,omitempty"`
	DurationMs    int64           `json:"duration_ms"`
}

// ResolvedContext holds extracted correlation identifiers shared across all probes.
type ResolvedContext struct {
	ID               string            `json:"id,omitempty"`
	RawInput         string            `json:"raw_input,omitempty"`
	EntityType       string            `json:"entity_type,omitempty"`
	TraceID          string            `json:"trace_id,omitempty"`
	Vars             map[string]string `json:"vars,omitempty"`
	Apps             []string          `json:"apps,omitempty"`
	LastWindowMinute int               `json:"last_window_minutes,omitempty"`
}

type Verdict struct {
	Status  string `json:"status"` // CRITICAL | WARNING | HEALTHY | INCOMPLETE
	Summary string `json:"summary"`
}

type Finding struct {
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	Message  string   `json:"message"`
}

type TimelineEvent struct {
	Timestamp string `json:"ts"`
	Source    string `json:"source"`
	Level     string `json:"level,omitempty"`
	Event     string `json:"event"`
}

type StageResult struct {
	Name       string         `json:"name"`
	Kind       StageKind      `json:"-"`
	Filtered   bool           `json:"-"`
	Status     Severity       `json:"status"`
	Provider   string         `json:"provider"`
	Summary    string         `json:"summary"`
	Data       map[string]any `json:"data,omitempty"`
	DurationMs int64          `json:"duration_ms"`
}

// Gap explicitly tells humans and AI agents what could not be verified and how to complete it.
type Gap struct {
	Probe  string    `json:"probe"`
	Reason GapReason `json:"reason"`
	Hint   string    `json:"hint"`
}

type QueryResult struct {
	Columns   []string         `json:"columns"`
	Rows      []map[string]any `json:"rows"`
	RowCount  int              `json:"row_count"`
	Truncated bool             `json:"truncated,omitempty"`
	Provider  string           `json:"provider"`
}

type LogEntry struct {
	Timestamp string `json:"ts"`
	Namespace string `json:"namespace,omitempty"`
	App       string `json:"app,omitempty"`
	Pod       string `json:"pod,omitempty"`
	TraceID   string `json:"trace_id,omitempty"`
	Level     string `json:"level,omitempty"`
	Message   string `json:"message"`
	Raw       string `json:"raw,omitempty"`
}

type DoctorCheck struct {
	Tier       int    `json:"tier"`
	Name       string `json:"name"`
	Configured bool   `json:"configured"`
	Reachable  bool   `json:"reachable"`
	Detail     string `json:"detail"`
	LatencyMs  int64  `json:"latency_ms"`
}

// WorkspaceSpec defines a declarative YAML workspace or reusable preset.
type WorkspaceSpec struct {
	Name           string             `yaml:"name" json:"name"`
	Description    string             `yaml:"description,omitempty" json:"description,omitempty"`
	Extends        string             `yaml:"extends,omitempty" json:"extends,omitempty"`
	Default        bool               `yaml:"default,omitempty" json:"default,omitempty"`
	SourcePath     string             `yaml:"-" json:"source_path,omitempty"`
	Match          WorkspaceMatch     `yaml:"match,omitempty" json:"match,omitempty"`
	Lookup         []YAMLQuery        `yaml:"lookup,omitempty" json:"lookup,omitempty"`
	Queries        []YAMLQuery        `yaml:"queries,omitempty" json:"queries,omitempty"`
	RecentQueries  []YAMLQuery        `yaml:"recent_queries,omitempty" json:"recent_queries,omitempty"`
	K8s            WorkspaceK8sConfig `yaml:"k8s,omitempty" json:"k8s,omitempty"`
	RabbitMQQueues []string           `yaml:"rabbitmq_queues,omitempty" json:"rabbitmq_queues,omitempty"`
	RundeckFilter  string             `yaml:"rundeck_filter,omitempty" json:"rundeck_filter,omitempty"`
	RedisPrefixes  []string           `yaml:"redis_prefixes,omitempty" json:"redis_prefixes,omitempty"`
	RedisChannels  []string           `yaml:"redis_channels,omitempty" json:"redis_channels,omitempty"`
	RedisStreams   []string           `yaml:"redis_streams,omitempty" json:"redis_streams,omitempty"`
}

type WorkspaceMatch struct {
	EntityTypes []string `yaml:"entity_types,omitempty" json:"entity_types,omitempty"`
	Prefixes    []string `yaml:"prefixes,omitempty" json:"prefixes,omitempty"`
	Apps        []string `yaml:"apps,omitempty" json:"apps,omitempty"`
}

type FailWhenRule struct {
	Column        string         `yaml:"column" json:"column"`
	In            []string       `yaml:"in,omitempty" json:"in,omitempty"`
	NotIn         []string       `yaml:"not_in,omitempty" json:"not_in,omitempty"`
	Regex         string         `yaml:"regex,omitempty" json:"regex,omitempty"`
	Severity      Severity       `yaml:"severity,omitempty" json:"severity,omitempty"`
	MessageColumn string         `yaml:"message_column,omitempty" json:"message_column,omitempty"`
	compiledRe    *regexp.Regexp `yaml:"-" json:"-"`
}

type YAMLQuery struct {
	ID           string            `yaml:"id" json:"id"`
	DB           string            `yaml:"db,omitempty" json:"db,omitempty"`
	SQL          string            `yaml:"sql" json:"sql"`
	Params       []string          `yaml:"params,omitempty" json:"params,omitempty"`
	When         string            `yaml:"when,omitempty" json:"when,omitempty"`
	Extract      map[string]string `yaml:"extract,omitempty" json:"extract,omitempty"`
	Description  string            `yaml:"description,omitempty" json:"description,omitempty"`
	DetectErrors *bool             `yaml:"detect_errors,omitempty" json:"detect_errors,omitempty"`
	FailWhen     []FailWhenRule    `yaml:"fail_when,omitempty" json:"fail_when,omitempty"`
}

// WorkspaceK8sConfig configures Kubernetes/OpenShift deployments and containers per environment.
type WorkspaceK8sConfig struct {
	Deployments  []string                   `yaml:"deployments,omitempty" json:"deployments,omitempty"`
	RequiredEnvs map[string][]string        `yaml:"required_envs,omitempty" json:"required_envs,omitempty"`
	Environments map[string]WorkspaceK8sEnv `yaml:"environments,omitempty" json:"environments,omitempty"`
}

type WorkspaceK8sEnv struct {
	Namespace string      `yaml:"namespace,omitempty" json:"namespace,omitempty"`
	Targets   []K8sTarget `yaml:"targets,omitempty" json:"targets,omitempty"`
}

type K8sTarget struct {
	Deployment string `yaml:"deployment" json:"deployment"`
	Container  string `yaml:"container,omitempty" json:"container,omitempty"`
	Previous   bool   `yaml:"previous,omitempty" json:"previous,omitempty"`
}

// ResolveK8sTargets returns the namespace and deployment/container list for a given environment.
func (w *WorkspaceSpec) ResolveK8sTargets(env, defaultNS string) (string, []K8sTarget) {
	if w == nil {
		return defaultNS, nil
	}
	if envCfg, ok := w.K8s.Environments[env]; ok && len(envCfg.Targets) > 0 {
		return cmp.Or(envCfg.Namespace, defaultNS), envCfg.Targets
	}
	targets := make([]K8sTarget, 0, len(w.K8s.Deployments))
	for _, d := range w.K8s.Deployments {
		if d != "" {
			targets = append(targets, K8sTarget{Deployment: d})
		}
	}
	return defaultNS, targets
}

// RuleFile defines declarative incident signatures evaluated against collected evidence & logs.
type RuleFile struct {
	Rules []IncidentRule `yaml:"rules" json:"rules"`
}

type IncidentRule struct {
	ID              string   `yaml:"id" json:"id"`
	Category        string   `yaml:"category" json:"category"`
	Severity        Severity `yaml:"severity" json:"severity"`
	MatchLogRegex   string   `yaml:"match_log_regex,omitempty" json:"match_log_regex,omitempty"`
	ExcludeLogRegex string   `yaml:"exclude_log_regex,omitempty" json:"exclude_log_regex,omitempty"`
	Message         string   `yaml:"message" json:"message"`
	Hint            string   `yaml:"hint,omitempty" json:"hint,omitempty"`
	compiledRe      *regexp.Regexp
	compiledExclRe  *regexp.Regexp
}
