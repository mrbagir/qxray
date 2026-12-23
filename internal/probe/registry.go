package probe

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	embedfs "github.com/mrbagir/qxray/embed"
	"gopkg.in/yaml.v3"
)

// Registry holds all loaded Presets, WorkspaceSpecs, and IncidentRules.
// Resolution order: explicit flag/path -> local ./.qxray.yaml -> ~/.config/qxray/workspaces/<name>.yaml -> default preset.
type Registry struct {
	ConfigDir      string
	LocalWorkspace *WorkspaceSpec
	Presets        map[string]WorkspaceSpec
	Workspaces     map[string]WorkspaceSpec
	Rules          []IncidentRule
	LoadErrors     []string
}

// LoadRegistry loads embedded rules, overlays ~/.config/qxray/{presets,workspaces,rules}/,
// resolves `extends` inheritance chains, and optionally loads ./.qxray.yaml.
func LoadRegistry(configDir, localWorkspacePath string) (*Registry, error) {
	reg := &Registry{
		ConfigDir:  configDir,
		Presets:    make(map[string]WorkspaceSpec),
		Workspaces: make(map[string]WorkspaceSpec),
	}

	// 1. Embedded rules
	if entries, err := fs.ReadDir(embedfs.FS, "rules"); err == nil {
		for _, e := range entries {
			if e.IsDir() || !isYAMLFile(e.Name()) {
				continue
			}
			raw, err := fs.ReadFile(embedfs.FS, "rules/"+e.Name())
			if err != nil {
				return nil, err
			}
			rf, err := ParseAndValidateRules(raw)
			if err != nil {
				return nil, fmt.Errorf("embedded rules %s: %w", e.Name(), err)
			}
			reg.Rules = append(reg.Rules, rf.Rules...)
		}
	}

	// 2. User presets, workspaces, and rules (isolated per file so one broken file doesn't poison others)
	rawPresets := make(map[string]WorkspaceSpec)
	rawWorkspaces := make(map[string]WorkspaceSpec)
	if configDir != "" {
		reg.loadDir(filepath.Join(configDir, "presets"), "preset", func(path string, raw []byte) error {
			spec, err := ParseAndValidateWorkspace(raw)
			if err != nil {
				return err
			}
			spec.SourcePath = path
			rawPresets[strings.ToLower(spec.Name)] = *spec
			return nil
		})

		reg.loadDir(filepath.Join(configDir, "workspaces"), "workspace", func(path string, raw []byte) error {
			spec, err := ParseAndValidateWorkspace(raw)
			if err != nil {
				return err
			}
			spec.SourcePath = path
			rawWorkspaces[strings.ToLower(spec.Name)] = *spec
			return nil
		})

		ruleByID := make(map[string]int, len(reg.Rules))
		for i, r := range reg.Rules {
			ruleByID[r.ID] = i
		}
		reg.loadDir(filepath.Join(configDir, "rules"), "user rules", func(_ string, raw []byte) error {
			rf, err := ParseAndValidateRules(raw)
			if err != nil {
				return err
			}
			for _, r := range rf.Rules {
				if idx, exists := ruleByID[r.ID]; exists {
					reg.Rules[idx] = r
				} else {
					ruleByID[r.ID] = len(reg.Rules)
					reg.Rules = append(reg.Rules, r)
				}
			}
			return nil
		})
	}

	// 3. Project-local ./.qxray.yaml (highest precedence when active)
	var rawLocal *WorkspaceSpec
	if localWorkspacePath != "" {
		if spec, err := loadWorkspaceFile(localWorkspacePath); err != nil {
			reg.LoadErrors = append(reg.LoadErrors, fmt.Sprintf("local workspace %s: %v", localWorkspacePath, err))
		} else {
			rawLocal = spec
		}
	}

	// 4. Resolve `extends` inheritance across presets, workspaces, and local workspace
	for _, k := range slices.Sorted(maps.Keys(rawPresets)) {
		if merged, err := resolveExtends(rawPresets[k], rawPresets, rawWorkspaces, nil); err != nil {
			reg.LoadErrors = append(reg.LoadErrors, fmt.Sprintf("preset %s: %v", rawPresets[k].SourcePath, err))
		} else {
			reg.Presets[k] = merged
		}
	}
	for _, k := range slices.Sorted(maps.Keys(rawWorkspaces)) {
		if merged, err := resolveExtends(rawWorkspaces[k], rawPresets, rawWorkspaces, nil); err != nil {
			reg.LoadErrors = append(reg.LoadErrors, fmt.Sprintf("workspace %s: %v", rawWorkspaces[k].SourcePath, err))
		} else {
			reg.Workspaces[k] = merged
		}
	}
	if rawLocal != nil {
		if merged, err := resolveExtends(*rawLocal, rawPresets, rawWorkspaces, nil); err != nil {
			reg.LoadErrors = append(reg.LoadErrors, fmt.Sprintf("local workspace %s: %v", rawLocal.SourcePath, err))
		} else {
			reg.LocalWorkspace = &merged
			reg.Workspaces[strings.ToLower(merged.Name)] = merged
		}
	}

	if len(reg.LoadErrors) > 0 {
		return reg, fmt.Errorf("%s", strings.Join(reg.LoadErrors, "\n"))
	}
	return reg, nil
}

func resolveExtends(spec WorkspaceSpec, presets, workspaces map[string]WorkspaceSpec, seen []string) (WorkspaceSpec, error) {
	parentName := strings.ToLower(strings.TrimSpace(spec.Extends))
	if parentName == "" {
		return spec, nil
	}
	if len(seen) >= 5 {
		return WorkspaceSpec{}, fmt.Errorf("extends depth limit exceeded at %q", spec.Name)
	}
	curKey := strings.ToLower(strings.TrimSpace(spec.Name))
	if slices.Contains(seen, curKey) || curKey == parentName {
		return WorkspaceSpec{}, fmt.Errorf("circular extends reference involving %q -> %q", spec.Name, spec.Extends)
	}
	parent, ok := presets[parentName]
	if !ok {
		parent, ok = workspaces[parentName]
	}
	if !ok {
		return WorkspaceSpec{}, fmt.Errorf("extends target %q not found in presets/ or workspaces/", spec.Extends)
	}
	resolvedParent, err := resolveExtends(parent, presets, workspaces, append(seen, curKey))
	if err != nil {
		return WorkspaceSpec{}, err
	}
	return mergeWorkspaces(resolvedParent, spec), nil
}

func mergeWorkspaces(parent, child WorkspaceSpec) WorkspaceSpec {
	out := WorkspaceSpec{
		Name:        child.Name,
		Description: cmp.Or(child.Description, parent.Description),
		Extends:     child.Extends,
		Default:     child.Default,
		SourcePath:  child.SourcePath,
		Match: WorkspaceMatch{
			EntityTypes: appendUnique(parent.Match.EntityTypes, child.Match.EntityTypes),
			Prefixes:    appendUnique(parent.Match.Prefixes, child.Match.Prefixes),
			Apps:        appendUnique(parent.Match.Apps, child.Match.Apps),
		},
		Lookup:         mergeQueries(parent.Lookup, child.Lookup),
		Queries:        mergeQueries(parent.Queries, child.Queries),
		RecentQueries:  mergeQueries(parent.RecentQueries, child.RecentQueries),
		K8s:            mergeK8sConfig(parent.K8s, child.K8s),
		RabbitMQQueues: appendUnique(parent.RabbitMQQueues, child.RabbitMQQueues),
		RundeckFilter:  cmp.Or(child.RundeckFilter, parent.RundeckFilter),
		RedisPrefixes:  appendUnique(parent.RedisPrefixes, child.RedisPrefixes),
		RedisChannels:  appendUnique(parent.RedisChannels, child.RedisChannels),
		RedisStreams:   appendUnique(parent.RedisStreams, child.RedisStreams),
	}
	return out
}

func mergeQueries(parent, child []YAMLQuery) []YAMLQuery {
	if len(parent) == 0 {
		return slices.Clone(child)
	}
	out := slices.Clone(parent)
	idxByID := make(map[string]int, len(out))
	for i, q := range out {
		idxByID[q.ID] = i
	}
	for _, q := range child {
		if idx, exists := idxByID[q.ID]; exists {
			out[idx] = q
		} else {
			idxByID[q.ID] = len(out)
			out = append(out, q)
		}
	}
	return out
}

func mergeK8sConfig(parent, child WorkspaceK8sConfig) WorkspaceK8sConfig {
	out := WorkspaceK8sConfig{
		Deployments: appendUnique(parent.Deployments, child.Deployments),
	}
	if len(parent.RequiredEnvs) > 0 || len(child.RequiredEnvs) > 0 {
		out.RequiredEnvs = make(map[string][]string, len(parent.RequiredEnvs)+len(child.RequiredEnvs))
		for k, v := range parent.RequiredEnvs {
			out.RequiredEnvs[k] = slices.Clone(v)
		}
		for k, v := range child.RequiredEnvs {
			out.RequiredEnvs[k] = appendUnique(out.RequiredEnvs[k], v)
		}
	}
	if len(parent.Environments) > 0 || len(child.Environments) > 0 {
		out.Environments = make(map[string]WorkspaceK8sEnv, len(parent.Environments)+len(child.Environments))
		for env, cfg := range parent.Environments {
			out.Environments[env] = cfg
		}
		for env, cfg := range child.Environments {
			if prev, exists := out.Environments[env]; exists {
				merged := WorkspaceK8sEnv{
					Namespace: cmp.Or(cfg.Namespace, prev.Namespace),
					Targets:   slices.Clone(prev.Targets),
				}
				if len(cfg.Targets) > 0 {
					merged.Targets = slices.Clone(cfg.Targets)
				}
				out.Environments[env] = merged
			} else {
				out.Environments[env] = cfg
			}
		}
	}
	return out
}

func appendUnique(base, extra []string) []string {
	out := slices.Clone(base)
	for _, s := range extra {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func (r *Registry) loadDir(dir, label string, parseFn func(path string, raw []byte) error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !isYAMLFile(e.Name()) {
			continue
		}
		fullPath := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(fullPath)
		if err == nil {
			err = parseFn(fullPath, raw)
		}
		if err != nil {
			r.LoadErrors = append(r.LoadErrors, fmt.Sprintf("%s %s: %v", label, fullPath, err))
		}
	}
}

func loadWorkspaceFile(path string) (*WorkspaceSpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	spec, err := ParseAndValidateWorkspace(raw)
	if err != nil {
		return nil, err
	}
	spec.SourcePath = path
	return spec, nil
}

// AvailableWorkspaces returns sorted names of all valid loaded workspaces.
func (r *Registry) AvailableWorkspaces() []string {
	if r == nil || len(r.Workspaces) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(r.Workspaces))
}

// DefaultPreset returns the preset marked with `default: true`, if any.
func (r *Registry) DefaultPreset() *WorkspaceSpec {
	if r == nil {
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(r.Presets)) {
		p := r.Presets[name]
		if p.Default {
			return &p
		}
	}
	return nil
}

// ResolveWorkspace resolves a workspace using priority:
// 1) Explicit flag/hint (name or file path)
// 2) Project-local ./.qxray.yaml
// 3) Auto-match by entity_type, input prefix, or app names from ~/.config/qxray/workspaces/
func (r *Registry) ResolveWorkspace(hint, rawInput, entityType string, apps []string) *WorkspaceSpec {
	ws, _ := r.ResolveWorkspaceWithReason(hint, rawInput, entityType, apps)
	return ws
}

// ResolveWorkspaceWithReason resolves a workspace and returns why it matched
// (e.g. "explicit", "local", "entity_type:...", "prefix:...", "app:...").
func (r *Registry) ResolveWorkspaceWithReason(hint, rawInput, entityType string, apps []string) (*WorkspaceSpec, string) {
	if r == nil {
		return nil, ""
	}
	if h := strings.TrimSpace(hint); h != "" {
		if isYAMLFile(h) {
			if spec, err := loadWorkspaceFile(h); err == nil {
				if merged, mErr := resolveExtends(*spec, r.Presets, r.Workspaces, nil); mErr == nil {
					return &merged, "explicit"
				}
				return spec, "explicit"
			}
		}
		if w, ok := r.Workspaces[strings.ToLower(h)]; ok {
			return &w, "explicit"
		}
		if p, ok := r.Presets[strings.ToLower(h)]; ok {
			return &p, "explicit"
		}
		if r.ConfigDir != "" {
			if spec, err := loadWorkspaceFile(filepath.Join(r.ConfigDir, "workspaces", filepath.Base(h)+".yaml")); err == nil {
				if merged, mErr := resolveExtends(*spec, r.Presets, r.Workspaces, nil); mErr == nil {
					return &merged, "explicit"
				}
				return spec, "explicit"
			}
		}
		return nil, ""
	}

	if r.LocalWorkspace != nil {
		return r.LocalWorkspace, "local"
	}

	upperIn := strings.ToUpper(strings.TrimSpace(rawInput))
	upperType := strings.ToUpper(strings.TrimSpace(entityType))

	for _, name := range slices.Sorted(maps.Keys(r.Workspaces)) {
		w := r.Workspaces[name]
		if reason := matchWorkspaceReason(w.Match, upperIn, upperType, apps); reason != "" {
			return &w, reason
		}
	}
	return nil, ""
}

func matchWorkspaceReason(m WorkspaceMatch, upperIn, upperType string, apps []string) string {
	if upperType != "" {
		for _, et := range m.EntityTypes {
			if et != "" && strings.Contains(upperType, strings.ToUpper(et)) {
				return "entity_type:" + et
			}
		}
	}
	if upperIn != "" {
		for _, p := range m.Prefixes {
			if p != "" && strings.HasPrefix(upperIn, strings.ToUpper(p)) {
				return "prefix:" + p
			}
		}
	}
	for _, app := range apps {
		lowerApp := strings.ToLower(app)
		for _, wa := range m.Apps {
			if wa != "" && strings.Contains(lowerApp, strings.ToLower(wa)) {
				return "app:" + wa
			}
		}
	}
	return ""
}

func decodeStrictYAML(raw []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func ParseAndValidateWorkspace(raw []byte) (*WorkspaceSpec, error) {
	var spec WorkspaceSpec
	if err := decodeStrictYAML(raw, &spec); err != nil {
		return nil, fmt.Errorf("invalid YAML syntax or unknown field: %w (run 'qxray schema' for valid fields)", err)
	}
	if strings.TrimSpace(spec.Name) == "" {
		return nil, fmt.Errorf("workspace 'name' is required")
	}
	if err := validateYAMLQueries("lookup", spec.Lookup); err != nil {
		return nil, err
	}
	if err := validateYAMLQueries("query", spec.Queries); err != nil {
		return nil, err
	}
	if err := validateYAMLQueries("recent_query", spec.RecentQueries); err != nil {
		return nil, err
	}
	return &spec, nil
}

func validateYAMLQueries(kind string, queries []YAMLQuery) error {
	for i := range queries {
		q := &queries[i]
		if strings.TrimSpace(q.ID) == "" {
			return fmt.Errorf("%s 'id' is required", kind)
		}
		if err := ValidateReadOnlySQL(q.SQL); err != nil {
			return fmt.Errorf("%s %q failed read-only SQL check: %w", kind, q.ID, err)
		}
		for j := range q.FailWhen {
			r := &q.FailWhen[j]
			if strings.TrimSpace(r.Column) == "" {
				return fmt.Errorf("%s %q fail_when[%d] requires 'column'", kind, q.ID, j)
			}
			if len(r.In) == 0 && len(r.NotIn) == 0 && strings.TrimSpace(r.Regex) == "" {
				return fmt.Errorf("%s %q fail_when[%d] requires at least one of 'in', 'not_in', or 'regex'", kind, q.ID, j)
			}
			if sev := strings.ToUpper(strings.TrimSpace(string(r.Severity))); sev != "" {
				if sev != string(SeverityCrit) && sev != string(SeverityWarn) {
					return fmt.Errorf("%s %q fail_when[%d] has invalid severity %q (expected CRIT or WARN)", kind, q.ID, j, r.Severity)
				}
				r.Severity = Severity(sev)
			}
			if strings.TrimSpace(r.Regex) != "" {
				re, err := regexp.Compile(r.Regex)
				if err != nil {
					return fmt.Errorf("%s %q fail_when[%d] has invalid regex: %w", kind, q.ID, j, err)
				}
				r.compiledRe = re
			}
		}
	}
	return nil
}

func ParseAndValidateRules(raw []byte) (*RuleFile, error) {
	var rf RuleFile
	if err := decodeStrictYAML(raw, &rf); err != nil {
		return nil, fmt.Errorf("invalid YAML syntax or unknown field: %w (run 'qxray schema' for valid fields)", err)
	}
	if len(rf.Rules) == 0 {
		return nil, fmt.Errorf("rules list cannot be empty")
	}
	for i := range rf.Rules {
		r := &rf.Rules[i]
		if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Message) == "" {
			return nil, fmt.Errorf("each rule requires 'id' and 'message'")
		}
		if r.MatchLogRegex != "" {
			re, err := regexp.Compile(r.MatchLogRegex)
			if err != nil {
				return nil, fmt.Errorf("rule %q has invalid regex: %w", r.ID, err)
			}
			r.compiledRe = re
		}
		if r.ExcludeLogRegex != "" {
			exRe, err := regexp.Compile(r.ExcludeLogRegex)
			if err != nil {
				return nil, fmt.Errorf("rule %q has invalid exclude_log_regex: %w", r.ID, err)
			}
			r.compiledExclRe = exRe
		}
	}
	return &rf, nil
}

func isYAMLFile(name string) bool {
	l := strings.ToLower(name)
	return strings.HasSuffix(l, ".yaml") || strings.HasSuffix(l, ".yml")
}
