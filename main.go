package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	embedfs "github.com/mrbagir/qxray/embed"
	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
	"github.com/mrbagir/qxray/internal/provider"
	"github.com/mrbagir/qxray/internal/redact"
	"github.com/mrbagir/qxray/internal/report"
)

// version is overridden at release build time via -ldflags "-X main.version=vX.Y.Z".
var version = "dev"

type silentExitError struct{ code int }

func (e silentExitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

func main() {
	if len(os.Args) < 2 {
		printUsage()
		return
	}

	cmd, args := strings.ToLower(os.Args[1]), os.Args[2:]
	var err error
	switch cmd {
	case "check":
		err = runCheck(args)
	case "trace":
		err = runTrace(args)
	case "recent":
		err = runRecent(args)
	case "query":
		err = runQuery(args)
	case "discover":
		err = runDiscover(args)
	case "doctor":
		err = runDoctor(args)
	case "init":
		err = runInit(args)
	case "setup":
		err = runSetup(args)
	case "validate":
		err = runValidate(args)
	case "workspace", "ws":
		err = runWorkspace(args)
	case "stats":
		err = runStats(args)
	case "schema":
		err = runSchema()
	case "update":
		err = runUpdate(args)
	case "version", "-v", "--version":
		fmt.Printf("qxray %s\n", formatVersion())
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", cmd)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		var se silentExitError
		if errors.As(err, &se) {
			os.Exit(se.code)
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

type commonFlags struct {
	env, workspace, format, envFile string
	previous                        bool
}

func (c *commonFlags) bind(fset *flag.FlagSet, withWorkspace, withPrevious, allowAI bool) {
	fset.StringVar(&c.env, "env", "", "Target environment name (e.g. dev, staging, prod; defaults to QXRAY_DEFAULT_ENV or 'default')")
	if withWorkspace {
		fset.StringVar(&c.workspace, "workspace", "", "Workspace name or YAML path (defaults to ./.qxray.yaml or ~/.config/qxray/workspaces/<name>.yaml)")
		fset.StringVar(&c.workspace, "w", "", "Shorthand for --workspace")
	}
	if withPrevious {
		fset.BoolVar(&c.previous, "previous", false, "Also fetch previous terminated container logs (kubectl logs -p)")
		fset.BoolVar(&c.previous, "p", false, "Shorthand for --previous")
	}
	fmtHelp := "Output format: text | json"
	if allowAI {
		fmtHelp += " | ai"
	}
	fset.StringVar(&c.format, "format", "text", fmtHelp)
	fset.StringVar(&c.envFile, "env-file", "", "Explicit .env file path")
}

func (c *commonFlags) validate(allowAI bool) error {
	var err error
	if strings.TrimSpace(c.env) != "" {
		if c.env, err = config.ParseEnv(c.env); err != nil {
			return err
		}
	}
	allowed := []string{"text", "json"}
	if allowAI {
		allowed = append(allowed, "ai")
	}
	c.format, err = parseEnum("--format", c.format, "text", allowed...)
	return err
}

func resolveEnvFlag(cfg *config.Config, rawEnv string) string {
	if s := strings.TrimSpace(rawEnv); s != "" {
		return s
	}
	return cfg.DefaultEnv()
}

func runProbeCmd(cmd string, cf commonFlags, timeout time.Duration, rawTarget string, meta report.ReportMeta, run func(context.Context, *probe.Engine) *probe.Report) error {
	cfg, chain, eng, err := buildEngine(cf.envFile, cf.env, cf.workspace, cf.format)
	if err != nil {
		return err
	}
	defer chain.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	rep := run(ctx, eng)
	if strings.TrimSpace(cf.env) == "" && cfg.Get("QXRAY_DEFAULT_ENV", "") == "" {
		if avail := cfg.DiscoverEnvs(); len(avail) > 0 && !(len(avail) == 1 && avail[0] == "default") {
			rep.Gaps = append(rep.Gaps, probe.Gap{
				Probe:  "env",
				Reason: probe.GapDefaultEnvFallback,
				Hint:   fmt.Sprintf("Ran with env=default because --env was omitted; discovered environments in .env: %s. Re-run with --env <name> or set QXRAY_DEFAULT_ENV in .env.", strings.Join(avail, ", ")),
			})
		}
	}
	_, _ = report.SaveHistory(cfg.ConfigDir, rep.RunID, rep)
	outBytes, pErr := printReport(rep, cf.format)
	meta.K8sRoute = chain.K8s.ActiveRoute()
	report.RecordReport(cfg.ConfigDir, formatVersion(), cmd, cf.format, cf.workspace, rawTarget, cf.previous, meta, rep, outBytes)
	return pErr
}

func runCheck(args []string) error {
	fset := flag.NewFlagSet("check", flag.ExitOnError)
	var cf commonFlags
	cf.bind(fset, true, true, true)
	onlyRaw := fset.String("only", "", "Run only selected stages (comma-separated: lookup,db,rabbit,redis,rundeck,k8s)")
	_ = fset.Parse(reorderFlags(fset, args))

	if fset.NArg() < 1 {
		return fmt.Errorf("usage: qxray check <id|ref> [--env <env>] [-w workspace] [--only stages] [-p] [--format text|json|ai]")
	}
	input := strings.TrimSpace(fset.Arg(0))
	if input == "" {
		return fmt.Errorf("id/ref cannot be empty")
	}
	if err := cf.validate(true); err != nil {
		return err
	}
	only, err := probe.ParseStageFilter(*onlyRaw)
	if err != nil {
		return err
	}
	if strings.ContainsAny(input, " \t\n\r") {
		_ = report.RecordExecution(config.DefaultConfigDir(), report.ExecutionEvent{
			Version:    formatVersion(),
			Command:    "check",
			Env:        cmp.Or(cf.env, "default"),
			Format:     cf.format,
			TargetHash: report.HashTarget(input),
			InputKind:  "free_text",
			ExitCode:   1,
			ErrorKind:  "invalid_input",
		})
		return fmt.Errorf("qxray check expects an identifier without spaces, got %q — to search logs by text, run: qxray recent --last 1d --grep %q", input, input)
	}
	if only == nil && report.ClassifyInputKind(input) == "uuid" {
		if cf.format == "text" {
			fmt.Fprintf(os.Stderr, "note: UUID detected; running trace mode (use 'qxray trace %s --last 24h' to widen window)\n", input)
		}
		return runProbeCmd("trace", cf, 25*time.Second, input, report.ReportMeta{}, func(ctx context.Context, eng *probe.Engine) *probe.Report {
			return eng.Trace(ctx, input, cf.workspace, "", 180)
		})
	}
	return runProbeCmd("check", cf, 25*time.Second, input, report.ReportMeta{OnlyStages: only.Names()}, func(ctx context.Context, eng *probe.Engine) *probe.Report {
		return eng.Investigate(ctx, input, cf.workspace, cf.previous, only)
	})
}

func runTrace(args []string) error {
	fset := flag.NewFlagSet("trace", flag.ExitOnError)
	var cf commonFlags
	cf.bind(fset, true, false, true)
	last := fset.String("last", "3h", "Lookback window (e.g. 30m, 3h, 24h, 7d)")
	app := fset.String("app", "", "Optional comma-separated app/deployment filter (checks live K8s pod logs first)")
	_ = fset.Parse(reorderFlags(fset, args))

	if fset.NArg() < 1 {
		return fmt.Errorf("usage: qxray trace <trace_id> [--last 3h|24h|7d] [--app svc1,svc2] [--env <env>] [-w workspace] [--format text|json|ai]")
	}
	tid := strings.TrimSpace(fset.Arg(0))
	if tid == "" {
		return fmt.Errorf("trace_id cannot be empty")
	}
	mins, err := parseDurationMinutes(*last)
	if err != nil {
		return err
	}
	if err := cf.validate(true); err != nil {
		return err
	}
	meta := report.ReportMeta{HasApp: strings.TrimSpace(*app) != ""}
	return runProbeCmd("trace", cf, 25*time.Second, tid, meta, func(ctx context.Context, eng *probe.Engine) *probe.Report {
		return eng.Trace(ctx, tid, cf.workspace, *app, mins)
	})
}

func runRecent(args []string) error {
	fset := flag.NewFlagSet("recent", flag.ExitOnError)
	var cf commonFlags
	cf.bind(fset, true, true, true)
	last := fset.String("last", "10m", "Lookback window (e.g. 10m, 30m, 1h, 1d)")
	app := fset.String("app", "", "Optional comma-separated app/deployment filter (uses live K8s pod logs first)")
	grep := fset.String("grep", "", "Optional regex/OR keyword filter across logs")
	fset.StringVar(grep, "g", "", "Shorthand for --grep")
	tail := fset.Int("tail", 0, "Raw log lines scanned per pod before --grep filtering (default: 120, or 2000 with --grep)")
	_ = fset.Parse(reorderFlags(fset, args))

	mins, err := parseDurationMinutes(*last)
	if err != nil {
		return err
	}
	if *tail < 0 {
		return fmt.Errorf("invalid --tail %d: must be >= 0", *tail)
	}
	if err := cf.validate(true); err != nil {
		return err
	}
	meta := report.ReportMeta{HasApp: strings.TrimSpace(*app) != "", HasGrep: strings.TrimSpace(*grep) != ""}
	return runProbeCmd("recent", cf, 25*time.Second, cmp.Or(strings.TrimSpace(*app), *grep), meta, func(ctx context.Context, eng *probe.Engine) *probe.Report {
		return eng.Recent(ctx, mins, cf.workspace, *app, *grep, *tail, cf.previous)
	})
}

func runDoctor(args []string) error {
	fset := flag.NewFlagSet("doctor", flag.ExitOnError)
	var cf commonFlags
	cf.bind(fset, false, false, false)
	all := fset.Bool("all", false, "Check all environments discovered from .env (or QXRAY_ENVS)")
	_ = fset.Parse(reorderFlags(fset, args))
	if err := cf.validate(false); err != nil {
		return err
	}
	if *all && strings.TrimSpace(cf.env) != "" {
		return fmt.Errorf("cannot combine --all with --env")
	}

	cfg, err := config.Load(cf.envFile)
	if err != nil {
		return err
	}

	localWS := config.FindLocalWorkspace()
	localWSErr := ""
	if localWS != "" {
		if raw, rErr := os.ReadFile(localWS); rErr != nil {
			localWSErr = rErr.Error()
		} else if _, vErr := probe.ParseAndValidateWorkspace(raw); vErr != nil {
			localWSErr = vErr.Error()
		}
	}

	if *all {
		return runDoctorAll(cfg, cf.format, localWS, localWSErr)
	}

	envName := resolveEnvFlag(cfg, cf.env)
	chain := provider.NewChain(cfg.Profile(envName))
	defer chain.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	start := time.Now()
	checks := chain.Doctor(ctx)
	reachable := slices.ContainsFunc(checks, func(c probe.DoctorCheck) bool { return c.Reachable })

	exitCode := 0
	if !reachable {
		exitCode = 1
	}
	report.RecordDoctor(cfg.ConfigDir, formatVersion(), cf.format, chain.Profile.Name, chain.K8s.ActiveRoute(), checks, time.Since(start).Milliseconds(), exitCode)

	if cf.format == "json" {
		payload := map[string]any{"env_file": cfg.EnvFile, "local_workspace": localWS, "env": chain.Profile.Name, "checks": checks}
		if localWSErr != "" {
			payload["local_workspace_error"] = localWSErr
		}
		if !reachable {
			payload["next_step"] = fmt.Sprintf("Run 'qxray setup --env %s' (interactive) or 'qxray init' and fill ~/.config/qxray/.env, then re-run 'qxray doctor --env %s'.", chain.Profile.Name, chain.Profile.Name)
		}
		out, err := report.FormatJSON(payload, true)
		if err != nil {
			return err
		}
		fmt.Println(out)
	} else {
		fmt.Printf("qxray doctor | env=%s | env_file=%s\n", chain.Profile.Name, cmp.Or(cfg.EnvFile, "(none - using process env/kubeconfig)"))
		printLocalWorkspaceLine(localWS, localWSErr)
		fmt.Println()
		printDoctorChecks(checks)
		if !reachable {
			fmt.Printf("\nNext steps (no providers reachable):\n")
			if cfg.EnvFile == "" {
				fmt.Printf("  1. Interactive setup: qxray setup --env %s\n", chain.Profile.Name)
				fmt.Printf("     (or non-interactive: qxray init && cp %s %s)\n", filepath.Join(cfg.ConfigDir, ".env.example"), filepath.Join(cfg.ConfigDir, ".env"))
			} else {
				fmt.Printf("  1. Update credentials in %s (or run 'qxray setup --env %s --env-file %s')\n", cfg.EnvFile, chain.Profile.Name, cfg.EnvFile)
			}
			fmt.Printf("  2. Re-check: qxray doctor --env %s\n", chain.Profile.Name)
		}
	}
	if exitCode != 0 {
		return silentExitError{code: exitCode}
	}
	return nil
}

type doctorEnvResult struct {
	Env       string              `json:"env"`
	Reachable bool                `json:"reachable"`
	Checks    []probe.DoctorCheck `json:"checks"`
}

func runDoctorAll(cfg *config.Config, format, localWS, localWSErr string) error {
	envs := cfg.DiscoverEnvs()
	results := make([]doctorEnvResult, len(envs))
	routes := make([]string, len(envs))
	durations := make([]int64, len(envs))

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	var g errgroup.Group
	g.SetLimit(4)
	for i, envName := range envs {
		g.Go(func() error {
			chain := provider.NewChain(cfg.Profile(envName))
			defer chain.Close()
			start := time.Now()
			checks := chain.Doctor(ctx)
			results[i] = doctorEnvResult{
				Env:       chain.Profile.Name,
				Reachable: slices.ContainsFunc(checks, func(c probe.DoctorCheck) bool { return c.Reachable }),
				Checks:    checks,
			}
			routes[i] = chain.K8s.ActiveRoute()
			durations[i] = time.Since(start).Milliseconds()
			return nil
		})
	}
	_ = g.Wait()

	var okCount, failCount, skipCount, reachableEnvs int
	for i, res := range results {
		ec := 0
		if res.Reachable {
			reachableEnvs++
		} else {
			ec = 1
		}
		report.RecordDoctor(cfg.ConfigDir, formatVersion(), format, res.Env, routes[i], res.Checks, durations[i], ec)
		for _, c := range res.Checks {
			if !c.Configured {
				skipCount++
			} else if c.Reachable {
				okCount++
			} else {
				failCount++
			}
		}
	}

	exitCode := 0
	if reachableEnvs == 0 {
		exitCode = 1
	}

	if format == "json" {
		payload := map[string]any{
			"env_file":        cfg.EnvFile,
			"local_workspace": localWS,
			"environments":    results,
			"summary": map[string]int{
				"environments":           len(results),
				"reachable_environments": reachableEnvs,
				"ok":                     okCount,
				"fail":                   failCount,
				"skip":                   skipCount,
			},
		}
		if localWSErr != "" {
			payload["local_workspace_error"] = localWSErr
		}
		out, err := report.FormatJSON(payload, true)
		if err != nil {
			return err
		}
		fmt.Println(out)
	} else {
		fmt.Printf("qxray doctor --all | envs=%s | env_file=%s\n", strings.Join(envs, ","), cmp.Or(cfg.EnvFile, "(none - using process env/kubeconfig)"))
		printLocalWorkspaceLine(localWS, localWSErr)
		for _, res := range results {
			fmt.Printf("\n[%s]\n", res.Env)
			printDoctorChecks(res.Checks)
		}
		fmt.Printf("\nSummary: %d env(s) (%d reachable) | %d OK, %d FAIL, %d SKIP\n", len(results), reachableEnvs, okCount, failCount, skipCount)
	}
	if exitCode != 0 {
		return silentExitError{code: exitCode}
	}
	return nil
}

func printLocalWorkspaceLine(localWS, localWSErr string) {
	if localWS == "" {
		return
	}
	if localWSErr != "" {
		fmt.Printf("local_workspace=%s (INVALID: %s)\n", localWS, localWSErr)
		return
	}
	fmt.Printf("local_workspace=%s\n", localWS)
}

func printDoctorChecks(checks []probe.DoctorCheck) {
	for _, c := range checks {
		status := "SKIP"
		if c.Configured {
			status = "FAIL"
			if c.Reachable {
				status = "OK  "
			}
		}
		fmt.Printf("  %-4s  %-34s %4dms  %s\n", status, c.Name, c.LatencyMs, redact.Text(c.Detail))
	}
}

func runInit(args []string) error {
	fset := flag.NewFlagSet("init", flag.ExitOnError)
	local := fset.Bool("local", false, "Create a starter ./.qxray.yaml in the current directory")
	interactive := fset.Bool("interactive", false, "Run the interactive .env setup wizard (same as 'qxray setup')")
	fset.BoolVar(interactive, "i", false, "Shorthand for --interactive")
	_ = fset.Parse(reorderFlags(fset, args))

	if *interactive {
		return runSetup(nil)
	}
	if *local {
		target := config.LocalWorkspaceFile
		if err := scaffoldWorkspaceFile(target, "", false); err != nil {
			return err
		}
		fmt.Printf("Created %s (starter template — customize lookup/queries/k8s before running 'qxray validate')\n", target)
		return nil
	}

	dir := config.DefaultConfigDir()
	exampleEnv, err := ensureConfigDir(dir)
	if err != nil {
		return err
	}
	fmt.Printf("Initialized %s\n", dir)
	fmt.Println("  - presets/      (reusable base YAML presets referenced via `extends:`)")
	fmt.Println("  - workspaces/   (service workspace YAML files, or ./.qxray.yaml per repo)")
	fmt.Println("  - rules/        (custom incident signature rules)")
	fmt.Println("  - history/      (saved diagnostic snapshots & local telemetry)")
	fmt.Printf("  - %s\n\nNext steps:\n", exampleEnv)
	fmt.Printf("  1. Interactive setup: qxray setup\n")
	fmt.Printf("     (or manual: cp %s %s and fill DB / K8s / log credentials)\n", exampleEnv, filepath.Join(dir, ".env"))
	fmt.Println("  2. Verify connectivity: qxray doctor")
	return nil
}

func runValidate(args []string) (err error) {
	start := time.Now()
	fset := flag.NewFlagSet("validate", flag.ExitOnError)
	kind := fset.String("kind", "", "Optional YAML kind: workspace | rule (auto-detected if omitted)")
	fset.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: qxray validate [file] [--kind workspace|rule]\nValidates YAML syntax and enforces strictly read-only SQL (write/DDL queries are blocked).\n")
		fset.PrintDefaults()
	}
	_ = fset.Parse(reorderFlags(fset, args))

	valKind, wsName := "registry", ""
	defer func() {
		valid := err == nil
		ev := report.ExecutionEvent{
			Version: formatVersion(), Command: "validate", Workspace: wsName,
			DurationMs: time.Since(start).Milliseconds(), ValidateKind: valKind, ValidateValid: &valid,
		}
		if err != nil {
			ev.ExitCode = 1
			ev.ErrorKind = report.ClassifyErrorKind(err.Error())
		}
		_ = report.RecordExecution(config.DefaultConfigDir(), ev)
	}()

	if fset.NArg() > 0 {
		targetPath := fset.Arg(0)
		wsName = strings.TrimSuffix(filepath.Base(targetPath), filepath.Ext(targetPath))
		raw, rErr := os.ReadFile(targetPath)
		if rErr != nil {
			return rErr
		}
		detected := strings.ToLower(strings.TrimSpace(*kind))
		if detected == "" {
			if strings.Contains(string(raw), "\nrules:") || strings.HasPrefix(strings.TrimSpace(string(raw)), "rules:") {
				detected = "rule"
			} else {
				detected = "workspace"
			}
		}
		switch detected {
		case "rule", "rules":
			valKind = "rule"
			if _, vErr := probe.ParseAndValidateRules(raw); vErr != nil {
				return vErr
			}
			fmt.Printf("OK: valid rule YAML (%s)\n", targetPath)
		case "workspace", "workspaces", "preset", "presets":
			valKind = "workspace"
			if _, vErr := probe.ParseAndValidateWorkspace(raw); vErr != nil {
				return annotateReadOnlyErr(vErr)
			}
			fmt.Printf("OK: valid workspace YAML (%s)\n", targetPath)
		default:
			valKind = detected
			return fmt.Errorf("kind must be 'workspace' or 'rule', got %q", detected)
		}
		return nil
	}

	localWS := config.FindLocalWorkspace()
	reg, lErr := probe.LoadRegistry(config.DefaultConfigDir(), localWS)
	if lErr != nil {
		return annotateReadOnlyErr(lErr)
	}
	fmt.Printf("OK: loaded %d preset(s), %d workspace(s), and %d incident rule(s)\n", len(reg.Presets), len(reg.Workspaces), len(reg.Rules))
	if localWS != "" {
		fmt.Printf("  * local workspace active: %s\n", localWS)
	}
	for _, name := range reg.AvailableWorkspaces() {
		w := reg.Workspaces[name]
		fmt.Printf("  - workspace %-16s (%d lookup, %d queries) [%s]\n", name, len(w.Lookup), len(w.Queries), w.SourcePath)
	}
	return nil
}

func annotateReadOnlyErr(err error) error {
	if err != nil && report.ClassifyErrorKind(err.Error()) == "sqlguard_rejected" {
		return fmt.Errorf("%w (qxray is strictly read-only; run state-changing queries outside qxray)", err)
	}
	return err
}

func runStats(args []string) error {
	fset := flag.NewFlagSet("stats", flag.ExitOnError)
	last := fset.String("last", "7d", "Lookback window (e.g. 24h, 7d, 30d, all)")
	format := fset.String("format", "text", "Output format: text | json")
	fset.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: qxray stats [--last 7d] [--format text|json]

Metrics:
  Check 1-shot      Checks whose target_hash was not repeated within 5 minutes (repeat <=5m)
  Avg --format ai   Average AI Evidence Bundle payload size in bytes
  top_gaps          Missing configs or unreachable probes across runs
  top_stage_errors  Stage-level error categories (e.g. http_401, http_502, timeout)

Disable recording locally with QXRAY_TELEMETRY_OFF=1.
`)
		fset.PrintDefaults()
	}
	_ = fset.Parse(reorderFlags(fset, args))

	fmtMode, err := parseEnum("--format", *format, "text", "text", "json")
	if err != nil {
		return err
	}
	since, err := parseStatsWindow(*last)
	if err != nil {
		return err
	}

	configDir := config.DefaultConfigDir()
	events, err := report.LoadEvents(configDir, since)
	if err != nil {
		return err
	}
	summary := report.SummarizeEvents(events, *last)
	if fmtMode == "json" {
		out, err := report.FormatJSON(summary, true)
		if err != nil {
			return err
		}
		fmt.Println(out)
		return nil
	}
	fmt.Print(report.RenderStatsText(summary, report.EventsFilePath(configDir)))
	return nil
}

func runSchema() error {
	wsRaw, err := fs.ReadFile(embedfs.FS, "workspaces/sample.yaml")
	if err != nil {
		return err
	}
	ruleRaw, err := fs.ReadFile(embedfs.FS, "rules/core_rules.yaml")
	if err != nil {
		return err
	}
	fmt.Printf("# Workspace / Preset YAML Schema (./.qxray.yaml, ~/.config/qxray/workspaces/<name>.yaml, or presets/<name>.yaml)\n%s\n# Incident Rules YAML Schema (~/.config/qxray/rules/<name>.yaml)\n%s", wsRaw, ruleRaw)
	return nil
}

func buildEngine(envFile, env, wsFlag, format string) (*config.Config, *provider.Chain, *probe.Engine, error) {
	cfg, err := config.Load(envFile)
	if err != nil {
		return nil, nil, nil, err
	}
	localWS := config.FindLocalWorkspace()
	reg, loadErr := probe.LoadRegistry(cfg.ConfigDir, localWS)
	if reg == nil {
		return nil, nil, nil, loadErr
	}

	if wsTrim := strings.TrimSpace(wsFlag); wsTrim != "" {
		if reg.ResolveWorkspace(wsTrim, "", "", nil) == nil {
			avail := cmp.Or(strings.Join(reg.AvailableWorkspaces(), ", "), "(none)")
			if loadErr != nil {
				return nil, nil, nil, fmt.Errorf("workspace %q not found or failed to load (available: %s)\n%v\nTip: run 'qxray schema' for valid YAML fields, fix the file, and verify with 'qxray validate <file>'", wsTrim, avail, loadErr)
			}
			return nil, nil, nil, fmt.Errorf("workspace %q not found (available: %s; run 'qxray validate' to inspect)", wsTrim, avail)
		}
	} else if loadErr != nil && localWS != "" && reg.LocalWorkspace == nil {
		return nil, nil, nil, loadErr
	} else if loadErr != nil && format == "text" {
		fmt.Fprintf(os.Stderr, "warning: some workspace/rule files had errors (run 'qxray validate' for details)\n")
	}

	envName := resolveEnvFlag(cfg, env)
	chain := provider.NewChain(cfg.Profile(envName))
	return cfg, chain, probe.NewEngine(chain, reg), nil
}

func parseEnum(flagName, raw, def string, allowed ...string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return def, nil
	}
	if slices.Contains(allowed, v) {
		return v, nil
	}
	expected := strings.Join(allowed[:len(allowed)-1], ", ") + " or " + allowed[len(allowed)-1]
	if len(allowed) > 2 {
		expected = strings.Join(allowed[:len(allowed)-1], ", ") + ", or " + allowed[len(allowed)-1]
	}
	return "", fmt.Errorf("invalid %s %q: expected %s", flagName, raw, expected)
}

func printReport(rep *probe.Report, format string) (int, error) {
	switch format {
	case "json":
		out, err := report.FormatJSON(rep, true)
		if err != nil {
			return 0, err
		}
		fmt.Println(out)
		return len(out), nil
	case "ai":
		out, err := report.RenderAIBundle(rep)
		if err != nil {
			return 0, err
		}
		fmt.Println(out)
		return len(out), nil
	default:
		out := report.RenderText(rep)
		fmt.Print(out)
		return len(out), nil
	}
}

// reorderFlags lets flags appear either before or after positional arguments,
// querying fset so boolean flags never drift from registered flag definitions.
func reorderFlags(fset *flag.FlagSet, args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && !isBoolFlag(fset, a) && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func isBoolFlag(fset *flag.FlagSet, arg string) bool {
	name := strings.TrimLeft(arg, "-")
	if name == "h" || name == "help" {
		return true
	}
	if fset == nil {
		return false
	}
	fl := fset.Lookup(name)
	if fl == nil {
		return false
	}
	bf, ok := fl.Value.(interface{ IsBoolFlag() bool })
	return ok && bf.IsBoolFlag()
}

func parseWindowDuration(s string) (time.Duration, error) {
	if daysStr, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(daysStr)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid days")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration")
	}
	return d, nil
}

func parseStatsWindow(s string) (time.Time, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" || s == "all" {
		return time.Time{}, nil
	}
	d, err := parseWindowDuration(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid --last window %q: expected e.g. 24h, 7d, 30d, or 'all'", s)
	}
	return time.Now().UTC().Add(-d), nil
}

func parseDurationMinutes(s string) (int, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return 10, nil
	}
	if d, err := parseWindowDuration(s); err == nil {
		return max(int(d.Minutes()), 1), nil
	}
	if n, err := strconv.Atoi(s); err == nil {
		if n <= 0 {
			return 0, fmt.Errorf("invalid --last duration %q: must be > 0", s)
		}
		return n, nil
	}
	return 0, fmt.Errorf("invalid --last duration %q: expected e.g. 10m, 1h, 1d, or integer minutes", s)
}

func printUsage() {
	fmt.Println(`qxray — Fast Backend Diagnostics for Humans & AI

Usage:
  qxray check <id|ref>      [--env <env>] [-w workspace] [--only stages] [-p] [--format text|json|ai] [--env-file path]
  qxray trace <trace_id>    [--last 3h|24h|7d] [--app svc1,svc2] [--env <env>] [-w workspace] [--format text|json|ai] [--env-file path]
  qxray recent              [--last 10m|1h|1d] [--grep pattern] [--tail N] [-w workspace] [--app svc1,svc2] [-p] [--env <env>] [--format text|json|ai] [--env-file path]
  qxray query "<SELECT>"    [--env <env>] [--db alias|dbname] [--limit 50] [--format text|json|ai] [--env-file path]
  qxray discover            [--env <env>] [--ns namespace] [--filter pattern] [--format text|json] [--env-file path]
  qxray doctor              [--env <env> | --all] [--format text|json] [--env-file path]
  qxray setup               [--env <env>] [--env-file path] Interactive .env setup wizard (masked secrets, mode 0600)
  qxray init [--local|-i]   Initialize ~/.config/qxray/ (use --local for ./.qxray.yaml, -i for interactive setup)
  qxray schema              Print declarative workspace, preset, and incident rule YAML templates
  qxray workspace [cmd]     Inspect or scaffold workspaces/presets (list | show <name> | match <id> | new <name>)
  qxray validate [file]     Validate ./.qxray.yaml, presets/workspaces/rules, or a specific YAML file (read-only SQL enforced)
  qxray stats [--last 7d]   Show local execution metadata summary (no remote upload)
  qxray update [--check]    Check for and install the latest version from Git (--repo url, --branch name, --force)
  qxray version

Quickstart:
  1. qxray doctor                  # auto-detects DATABASE_URL, REDIS_URL, and ~/.kube/config
  2. qxray setup --env dev         # optional interactive .env wizard
  3. qxray discover --format json  # inspect DB tables & K8s deployments to draft ./.qxray.yaml
  4. qxray check <id|ref> --format ai`)
}
