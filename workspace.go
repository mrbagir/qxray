package main

import (
	"cmp"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	embedfs "github.com/mrbagir/qxray/embed"
	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
	"github.com/mrbagir/qxray/internal/report"
	"gopkg.in/yaml.v3"
)

var validWorkspaceNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

func runWorkspace(args []string) error {
	sub := "list"
	subArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(args[0])
		subArgs = args[1:]
	}
	switch sub {
	case "list", "ls":
		return runWorkspaceList(subArgs)
	case "show":
		return runWorkspaceShow(subArgs)
	case "match":
		return runWorkspaceMatch(subArgs)
	case "new":
		return runWorkspaceNew(subArgs)
	case "help", "-h", "--help":
		printWorkspaceUsage()
		return nil
	default:
		return fmt.Errorf("unknown workspace subcommand %q (expected: list | show | match | new)", sub)
	}
}

func printWorkspaceUsage() {
	fmt.Println(`Usage:
  qxray workspace [list] [--format text|json]
  qxray workspace show <name|path> [--format yaml|json]
  qxray workspace match [<id|ref>] [--type <entity_type>] [--app <svc>] [--format text|json]
  qxray workspace new <name> [--preset | --local]`)
}

type workspaceSummary struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Extends     string   `json:"extends,omitempty"`
	Default     bool     `json:"default,omitempty"`
	Local       bool     `json:"local,omitempty"`
	Prefixes    []string `json:"prefixes,omitempty"`
	EntityTypes []string `json:"entity_types,omitempty"`
	Apps        []string `json:"apps,omitempty"`
	Queries     int      `json:"queries"`
	Lookup      int      `json:"lookup"`
	SourcePath  string   `json:"source_path,omitempty"`
}

func runWorkspaceList(args []string) error {
	fset := flag.NewFlagSet("workspace list", flag.ExitOnError)
	formatFlag := fset.String("format", "text", "Output format: text | json")
	_ = fset.Parse(reorderFlags(fset, args))
	format, err := parseEnum("--format", *formatFlag, "text", "text", "json")
	if err != nil {
		return err
	}

	cfgDir := config.DefaultConfigDir()
	localPath := config.FindLocalWorkspace()
	reg, _ := probe.LoadRegistry(cfgDir, localPath)

	presets := make([]workspaceSummary, 0, len(reg.Presets))
	for _, k := range slices.Sorted(maps.Keys(reg.Presets)) {
		presets = append(presets, summarizeWorkspace(reg.Presets[k], false))
	}
	workspaces := make([]workspaceSummary, 0, len(reg.Workspaces))
	for _, k := range slices.Sorted(maps.Keys(reg.Workspaces)) {
		w := reg.Workspaces[k]
		isLocal := reg.LocalWorkspace != nil && w.SourcePath == reg.LocalWorkspace.SourcePath
		workspaces = append(workspaces, summarizeWorkspace(w, isLocal))
	}

	if format == "json" {
		payload := map[string]any{
			"config_dir":      cfgDir,
			"local_workspace": localPath,
			"presets":         presets,
			"workspaces":      workspaces,
			"load_errors":     reg.LoadErrors,
		}
		out, fErr := report.FormatJSON(payload, true)
		if fErr != nil {
			return fErr
		}
		fmt.Println(out)
		return nil
	}

	fmt.Printf("qxray workspace list | config_dir=%s\n", cfgDir)
	if localPath != "" {
		fmt.Printf("local_workspace=%s\n", localPath)
	}
	if len(presets) > 0 {
		fmt.Println("\nPRESETS:")
		for _, p := range presets {
			defTag := ""
			if p.Default {
				defTag = " [default]"
			}
			extTag := ""
			if p.Extends != "" {
				extTag = " extends=" + p.Extends
			}
			fmt.Printf("  %-22s lookup=%d queries=%d%s%s (%s)\n", p.Name, p.Lookup, p.Queries, defTag, extTag, p.SourcePath)
		}
	}
	fmt.Println("\nWORKSPACES:")
	if len(workspaces) == 0 {
		fmt.Println("  (none — create one with 'qxray workspace new <name>' or 'qxray init --local')")
	}
	for _, w := range workspaces {
		var meta []string
		if w.Local {
			meta = append(meta, "local")
		}
		if w.Extends != "" {
			meta = append(meta, "extends="+w.Extends)
		}
		if len(w.Prefixes) > 0 {
			meta = append(meta, "prefixes="+strings.Join(w.Prefixes, ","))
		}
		if len(w.EntityTypes) > 0 {
			meta = append(meta, "types="+strings.Join(w.EntityTypes, ","))
		}
		if len(w.Apps) > 0 {
			meta = append(meta, "apps="+strings.Join(w.Apps, ","))
		}
		metaStr := cmp.Or(strings.Join(meta, " | "), fmt.Sprintf("queries=%d", w.Queries))
		fmt.Printf("  %-22s %s\n", w.Name, metaStr)
	}
	if len(reg.LoadErrors) > 0 {
		fmt.Println("\nLOAD ERRORS:")
		for _, e := range reg.LoadErrors {
			fmt.Printf("  ! %s\n", e)
		}
	}
	return nil
}

func summarizeWorkspace(w probe.WorkspaceSpec, isLocal bool) workspaceSummary {
	return workspaceSummary{
		Name:        w.Name,
		Description: w.Description,
		Extends:     w.Extends,
		Default:     w.Default,
		Local:       isLocal,
		Prefixes:    w.Match.Prefixes,
		EntityTypes: w.Match.EntityTypes,
		Apps:        w.Match.Apps,
		Queries:     len(w.Queries),
		Lookup:      len(w.Lookup),
		SourcePath:  w.SourcePath,
	}
}

func runWorkspaceShow(args []string) error {
	fset := flag.NewFlagSet("workspace show", flag.ExitOnError)
	formatFlag := fset.String("format", "yaml", "Output format: yaml | json")
	_ = fset.Parse(reorderFlags(fset, args))
	if fset.NArg() < 1 {
		return fmt.Errorf("usage: qxray workspace show <name|path> [--format yaml|json]")
	}
	format, err := parseEnum("--format", *formatFlag, "yaml", "yaml", "json")
	if err != nil {
		return err
	}

	target := strings.TrimSpace(fset.Arg(0))
	reg, _ := probe.LoadRegistry(config.DefaultConfigDir(), config.FindLocalWorkspace())
	spec := reg.ResolveWorkspace(target, "", "", nil)
	if spec == nil {
		avail := cmp.Or(strings.Join(reg.AvailableWorkspaces(), ", "), "(none)")
		return fmt.Errorf("workspace or preset %q not found (available: %s)", target, avail)
	}

	if format == "json" {
		out, fErr := report.FormatJSON(spec, true)
		if fErr != nil {
			return fErr
		}
		fmt.Println(out)
		return nil
	}
	raw, err := yaml.Marshal(spec)
	if err != nil {
		return err
	}
	if spec.SourcePath != "" {
		fmt.Printf("# resolved workspace: %s (source: %s)\n", spec.Name, spec.SourcePath)
	}
	fmt.Print(string(raw))
	return nil
}

func runWorkspaceMatch(args []string) error {
	fset := flag.NewFlagSet("workspace match", flag.ExitOnError)
	entityType := fset.String("type", "", "Optional entity_type to test against match.entity_types")
	app := fset.String("app", "", "Optional app/service name to test against match.apps")
	formatFlag := fset.String("format", "text", "Output format: text | json")
	_ = fset.Parse(reorderFlags(fset, args))
	format, err := parseEnum("--format", *formatFlag, "text", "text", "json")
	if err != nil {
		return err
	}

	rawInput := strings.TrimSpace(fset.Arg(0))
	var apps []string
	if a := strings.TrimSpace(*app); a != "" {
		apps = []string{a}
	}
	if rawInput == "" && strings.TrimSpace(*entityType) == "" && len(apps) == 0 {
		return fmt.Errorf("usage: qxray workspace match <id|ref> [--type <entity_type>] [--app <svc>] [--format text|json]")
	}

	reg, _ := probe.LoadRegistry(config.DefaultConfigDir(), config.FindLocalWorkspace())
	ws, reason := reg.ResolveWorkspaceWithReason("", rawInput, *entityType, apps)
	matchedName, sourcePath, extendsName := "generic", "", ""
	if ws != nil {
		matchedName, sourcePath, extendsName = ws.Name, ws.SourcePath, ws.Extends
	} else if dp := reg.DefaultPreset(); dp != nil {
		matchedName, reason, sourcePath = dp.Name, "default_preset", dp.SourcePath
	} else {
		reason = "none"
	}

	if format == "json" {
		out, fErr := report.FormatJSON(map[string]any{
			"input":       rawInput,
			"entity_type": strings.TrimSpace(*entityType),
			"app":         strings.TrimSpace(*app),
			"workspace":   matchedName,
			"matched_by":  reason,
			"extends":     extendsName,
			"source_path": sourcePath,
		}, true)
		if fErr != nil {
			return fErr
		}
		fmt.Println(out)
		return nil
	}
	fmt.Printf("workspace=%s | matched_by=%s", matchedName, reason)
	if sourcePath != "" {
		fmt.Printf(" | source=%s", sourcePath)
	}
	fmt.Println()
	return nil
}

func runWorkspaceNew(args []string) error {
	fset := flag.NewFlagSet("workspace new", flag.ExitOnError)
	local := fset.Bool("local", false, "Create ./.qxray.yaml in the current directory instead of ~/.config/qxray/workspaces/")
	preset := fset.Bool("preset", false, "Create a reusable preset under ~/.config/qxray/presets/")
	_ = fset.Parse(reorderFlags(fset, args))

	if *local && *preset {
		return fmt.Errorf("cannot combine --local with --preset")
	}
	if fset.NArg() < 1 {
		return fmt.Errorf("usage: qxray workspace new <name> [--preset | --local]")
	}
	name := strings.TrimSpace(fset.Arg(0))
	if !validWorkspaceNameRe.MatchString(name) {
		return fmt.Errorf("invalid workspace name %q: use letters, digits, '-' or '_' (max 64 chars)", name)
	}

	target := config.LocalWorkspaceFile
	if !*local {
		subDir := "workspaces"
		if *preset {
			subDir = "presets"
		}
		dir := filepath.Join(config.DefaultConfigDir(), subDir)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		target = filepath.Join(dir, name+".yaml")
	}
	if err := scaffoldWorkspaceFile(target, name, *preset); err != nil {
		return err
	}
	fmt.Printf("Created %s\nNext steps:\n  1. Edit queries/k8s/queues in %s\n  2. Validate: qxray validate %s\n", target, target, target)
	return nil
}

func scaffoldWorkspaceFile(targetPath, name string, isPreset bool) error {
	if _, err := os.Stat(targetPath); err == nil {
		return fmt.Errorf("%s already exists", targetPath)
	}
	sampleRaw, err := fs.ReadFile(embedfs.FS, "workspaces/sample.yaml")
	if err != nil {
		return err
	}
	content := string(sampleRaw)
	if name != "" {
		content = strings.Replace(content, "name: orders-sample", "name: "+name, 1)
	}
	if isPreset {
		content = strings.Replace(content, "# extends: base-preset", "# default: false  # Set to true to apply lookup/queries automatically when no workspace matches", 1)
	}
	if _, err := probe.ParseAndValidateWorkspace([]byte(content)); err != nil {
		return fmt.Errorf("starter template validation failed: %w", err)
	}
	return os.WriteFile(targetPath, []byte(content), 0o644)
}
