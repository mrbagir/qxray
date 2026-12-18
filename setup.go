package main

import (
	"bufio"
	"cmp"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	embedfs "github.com/mrbagir/qxray/embed"
	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/provider"
	"golang.org/x/term"
)

type setupIO struct {
	in         *bufio.Reader
	out        io.Writer
	readSecret func() (string, error)
}

func (s *setupIO) readLine() (string, error) {
	line, err := s.in.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (s *setupIO) prompt(label, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(s.out, "  %s [%s]: ", label, def)
	} else {
		fmt.Fprintf(s.out, "  %s: ", label)
	}
	val, err := s.readLine()
	if err != nil {
		return "", err
	}
	if val == "" {
		return def, nil
	}
	return val, nil
}

func (s *setupIO) promptSecret(label string, alreadySet bool) (string, error) {
	if alreadySet {
		fmt.Fprintf(s.out, "  %s [already set — Enter to keep]: ", label)
	} else {
		fmt.Fprintf(s.out, "  %s: ", label)
	}
	if s.readSecret != nil {
		val, err := s.readSecret()
		fmt.Fprintln(s.out)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(val), nil
	}
	return s.readLine()
}

func (s *setupIO) confirm(label string, defaultYes bool) (bool, error) {
	hint := "y/N"
	if defaultYes {
		hint = "Y/n"
	}
	fmt.Fprintf(s.out, "%s [%s]: ", label, hint)
	ans, err := s.readLine()
	if err != nil {
		return false, err
	}
	ans = strings.ToLower(strings.TrimSpace(ans))
	if ans == "" {
		return defaultYes, nil
	}
	return ans == "y" || ans == "yes", nil
}

func ensureConfigDir(dir string) (string, error) {
	sampleRaw, err := fs.ReadFile(embedfs.FS, "workspaces/sample.yaml")
	if err != nil {
		return "", err
	}
	envTemplate, err := fs.ReadFile(embedfs.FS, "env.example")
	if err != nil {
		return "", err
	}
	for _, sub := range []string{"presets", "workspaces", "rules", "history"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			return "", err
		}
	}
	samplePath := filepath.Join(dir, "workspaces", "sample.yaml")
	if _, err := os.Stat(samplePath); os.IsNotExist(err) {
		_ = os.WriteFile(samplePath, sampleRaw, 0o644)
	}
	exampleEnv := filepath.Join(dir, ".env.example")
	if err := os.WriteFile(exampleEnv, envTemplate, 0o600); err != nil {
		return "", err
	}
	return exampleEnv, nil
}

func runSetup(args []string) error {
	fset := flag.NewFlagSet("setup", flag.ExitOnError)
	envFlag := fset.String("env", "dev", "Target environment name to configure (e.g. dev, staging, prod)")
	envFile := fset.String("env-file", "", "Target .env file path (defaults to ~/.config/qxray/.env)")
	skipDoctor := fset.Bool("no-doctor", false, "Skip running 'qxray doctor' after saving .env")
	_ = fset.Parse(reorderFlags(fset, args))

	defaultEnv, err := config.ParseEnv(*envFlag)
	if err != nil {
		return err
	}

	cfgDir := config.DefaultConfigDir()
	targetPath := config.ExpandHome(strings.TrimSpace(*envFile))
	if targetPath == "" {
		targetPath = filepath.Join(cfgDir, ".env")
	}

	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("qxray setup requires an interactive terminal (TTY). For non-interactive/AI setup, run 'qxray init' and populate %s (mode 0600, single-quoted values), then verify with 'qxray doctor --env %s'", targetPath, defaultEnv)
	}

	if _, err := ensureConfigDir(cfgDir); err != nil {
		return err
	}

	stdinFD := int(os.Stdin.Fd())
	ioHelper := &setupIO{
		in:  bufio.NewReader(os.Stdin),
		out: os.Stdout,
		readSecret: func() (string, error) {
			b, err := term.ReadPassword(stdinFD)
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
	}

	kubeSrv, kubeNS := provider.DetectKubeInfo()
	chosenEnv, updatedKeys, err := runInteractiveSetup(ioHelper, targetPath, defaultEnv, kubeSrv, kubeNS)
	if err != nil {
		return err
	}
	if len(updatedKeys) == 0 {
		fmt.Println("\nNo changes made.")
		return nil
	}

	fmt.Printf("\nSaved %d setting(s) to %s (mode 0600): %s\n", len(updatedKeys), targetPath, strings.Join(updatedKeys, ", "))
	if *skipDoctor {
		return nil
	}
	fmt.Printf("\nRunning 'qxray doctor --env %s --env-file %s'...\n\n", chosenEnv, targetPath)
	return runDoctor([]string{"--env", chosenEnv, "--env-file", targetPath})
}

type setupSession struct {
	io          *setupIO
	existing    map[string]string
	updates     map[string]string
	orderedKeys []string
	err         error
}

func (s *setupSession) set(k, v string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return
	}
	if _, exists := s.updates[k]; !exists {
		s.orderedKeys = append(s.orderedKeys, k)
	}
	s.updates[k] = v
}

func (s *setupSession) confirm(label string, defaultYes bool) bool {
	if s.err != nil {
		return false
	}
	ok, err := s.io.confirm(label, defaultYes)
	if err != nil {
		s.err = err
		return false
	}
	return ok
}

func (s *setupSession) ask(label, key, def string) string {
	if s.err != nil {
		return ""
	}
	val, err := s.io.prompt(label, cmp.Or(s.existing[key], def))
	if err != nil {
		s.err = err
		return ""
	}
	s.set(key, val)
	return strings.TrimSpace(val)
}

func (s *setupSession) askSecret(label, key string, altKeys ...string) {
	if s.err != nil {
		return
	}
	alreadySet := s.existing[key] != "" || slices.ContainsFunc(altKeys, func(k string) bool { return s.existing[k] != "" })
	val, err := s.io.promptSecret(label, alreadySet)
	if err != nil {
		s.err = err
		return
	}
	s.set(key, val)
}

func runInteractiveSetup(ioHelper *setupIO, targetPath, defaultEnv, detectedK8s, detectedNS string) (string, []string, error) {
	existing := make(map[string]string)
	var existingCfg *config.Config
	if _, err := os.Stat(targetPath); err == nil {
		if cfg, err := config.Load(targetPath); err == nil && cfg != nil {
			existing = cfg.Values
			existingCfg = cfg
		}
	}

	fmt.Fprintf(ioHelper.out, "qxray interactive setup -> %s\n", targetPath)
	fmt.Fprintln(ioHelper.out, "Press Enter to accept defaults or skip optional sections. Secrets are hidden and saved single-quoted (mode 0600).")
	fmt.Fprintln(ioHelper.out)

	var env string
	for {
		rawEnv, err := ioHelper.prompt("Target environment (e.g. dev, staging, prod)", defaultEnv)
		if err != nil {
			return "", nil, err
		}
		parsed, pErr := config.ParseEnv(rawEnv)
		if pErr == nil {
			env = parsed
			break
		}
		fmt.Fprintf(ioHelper.out, "  ! %v\n", pErr)
	}

	envKey := strings.ToUpper(strings.ReplaceAll(env, "-", "_"))
	isIsolated := existingCfg.IsIsolatedEnv(env)
	scopedKey := func(base string) string {
		if isIsolated || env != "default" {
			return base + "_" + envKey
		}
		return base
	}
	s := &setupSession{io: ioHelper, existing: existing, updates: make(map[string]string)}

	// 1. SQL Database (PostgreSQL or MySQL/MariaDB)
	fmt.Fprintln(ioHelper.out)
	if s.confirm(fmt.Sprintf("1/4 Configure SQL Database (PostgreSQL / MySQL) for %s?", env), !isIsolated) {
		prefix := "DB_" + envKey + "_"
		urlKey := prefix + "URL"
		if s.confirm("  Use a single connection URI (e.g. postgres://... or mysql://...)?", true) {
			s.askSecret("Database URI ("+urlKey+")", urlKey, "DATABASE_URL")
		} else {
			drv := strings.ToLower(s.ask("Driver (postgres|mysql)", prefix+"DRIVER", "postgres"))
			if s.ask("DB Host ("+prefix+"HOST)", prefix+"HOST", "") != "" {
				defPort := "5432"
				if drv == "mysql" {
					defPort = "3306"
				}
				s.ask("DB Port", prefix+"PORT", defPort)
				s.ask("DB User", prefix+"USER", "")
				s.askSecret("DB Password", prefix+"PASSWORD")
				s.ask("Database Name", prefix+"NAME", "")
			}
		}
	}

	// 2. Kubernetes / OpenShift
	fmt.Fprintln(ioHelper.out)
	if s.confirm(fmt.Sprintf("2/4 Configure Kubernetes / OpenShift for %s?", env), !isIsolated) {
		srvDef, nsDef := "", ""
		if !isIsolated {
			srvDef, nsDef = detectedK8s, detectedNS
		}
		if s.ask("K8s API Server URL (leave blank to auto-use ~/.kube/config)", scopedKey("K8S_SERVER"), srvDef) != "" {
			s.ask("K8s Namespace (K8S_NS_"+envKey+")", "K8S_NS_"+envKey, nsDef)
			s.askSecret("K8s Bearer Token (optional if using kubeconfig or user/pass)", scopedKey("K8S_TOKEN"))
			if s.confirm("  Configure OpenShift OAuth / Web Console 443 user/password?", false) {
				s.ask("Username", scopedKey("K8S_USER"), "")
				s.askSecret("Password", scopedKey("K8S_PASSWORD"))
				s.ask("Console IdP hint (optional)", scopedKey("K8S_IDP"), "")
			}
		} else if nsDef != "" {
			s.ask("K8s Namespace (K8S_NS_"+envKey+")", "K8S_NS_"+envKey, nsDef)
		}
	}

	// 3. Log Aggregator (Grafana Loki / Kibana / Elasticsearch / HyperDX)
	fmt.Fprintln(ioHelper.out)
	if s.confirm("3/4 Configure a Log Aggregator (Loki / Kibana / Elasticsearch / HyperDX)?", true) {
		if s.ask("Grafana Loki URL (optional)", scopedKey("LOKI_URL"), "") != "" {
			s.ask("Loki User (optional)", scopedKey("LOKI_USER"), "")
			s.askSecret("Loki Password or Bearer Token (optional)", scopedKey("LOKI_PASSWORD"), scopedKey("LOKI_TOKEN"))
		}
		if s.ask("Kibana URL (optional)", scopedKey("KIBANA_URL"), "") != "" {
			s.ask("Kibana User (optional)", scopedKey("KIBANA_USER"), "")
			s.askSecret("Kibana Password (optional)", scopedKey("KIBANA_PASSWORD"))
		} else if s.ask("Direct Elasticsearch URL (optional)", scopedKey("ELASTIC_URL"), "") != "" {
			s.askSecret("Elasticsearch API Key (optional)", scopedKey("ELASTIC_API_KEY"))
		}
		if s.ask("HyperDX URL (optional)", scopedKey("HYPERDX_URL"), "") != "" {
			s.askSecret("HyperDX Personal API Access Key (NOT Ingestion key)", scopedKey("HYPERDX_API_KEY"))
		}
	}

	// 4. Optional infra (Redis, RabbitMQ, Rundeck)
	fmt.Fprintln(ioHelper.out)
	if s.confirm("4/4 Configure optional Redis / RabbitMQ / Rundeck?", false) {
		if s.ask("Redis Addr or URL (e.g. localhost:6379)", scopedKey("REDIS_ADDR"), "") != "" {
			s.askSecret("Redis Password", scopedKey("REDIS_PASSWORD"), scopedKey("REDIS_PASS"))
		}
		if s.ask("RabbitMQ Management URL", scopedKey("RABBITMQ_MGMT_URL"), "") != "" {
			s.ask("RabbitMQ User", scopedKey("RABBITMQ_USER"), "")
			s.askSecret("RabbitMQ Password", scopedKey("RABBITMQ_PASSWORD"))
		}
		if s.ask("Rundeck URL", scopedKey("RUNDECK_URL"), "") != "" {
			s.askSecret("Rundeck Token", scopedKey("RUNDECK_TOKEN"))
		}
	}

	if s.err != nil {
		return "", nil, s.err
	}
	if len(s.updates) == 0 {
		return env, nil, nil
	}
	template, _ := fs.ReadFile(embedfs.FS, "env.example")
	if err := config.UpsertDotEnv(targetPath, template, s.updates, s.orderedKeys); err != nil {
		return "", nil, fmt.Errorf("write %s: %w", targetPath, err)
	}
	return env, slices.Clone(s.orderedKeys), nil
}
