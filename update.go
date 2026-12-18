package main

import (
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/redact"
)

const (
	updateConfigFile    = "update.json"
	defaultUpdateRepo   = "https://github.com/mrbagir/qxray.git"
	defaultUpdateBranch = "main"
)

type updateConfig struct {
	Repo   string `json:"repo"`
	Branch string `json:"branch,omitempty"`
}

func buildRevision() (rev string, dirty bool) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", false
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = strings.TrimSpace(s.Value)
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	return rev, dirty
}

func shortRev(rev string) string {
	rev = strings.TrimSpace(rev)
	if len(rev) > 7 {
		return rev[:7]
	}
	return cmp.Or(rev, "unknown")
}

func resolvedVersion() string {
	if version != "" && version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return cmp.Or(version, "dev")
}

func formatVersion() string {
	v := resolvedVersion()
	rev, dirty := buildRevision()
	if rev == "" {
		return v
	}
	s := shortRev(rev)
	if dirty {
		s += "-dirty"
	}
	return fmt.Sprintf("%s (%s)", v, s)
}

func loadUpdateConfig(configDir string) updateConfig {
	if configDir == "" {
		return updateConfig{}
	}
	raw, err := os.ReadFile(filepath.Join(configDir, updateConfigFile))
	if err != nil {
		return updateConfig{}
	}
	var uc updateConfig
	_ = json.Unmarshal(raw, &uc)
	return uc
}

func saveUpdateConfig(configDir string, uc updateConfig) {
	if configDir == "" || strings.TrimSpace(uc.Repo) == "" {
		return
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return
	}
	if raw, err := json.MarshalIndent(uc, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(configDir, updateConfigFile), append(raw, '\n'), 0o600)
	}
}

func resolveUpdateTarget(cfg *config.Config, repoFlag, branchFlag string) (string, string) {
	saved := loadUpdateConfig(cfg.ConfigDir)
	repo := cmp.Or(
		strings.TrimSpace(repoFlag),
		strings.TrimSpace(cfg.Get("QXRAY_UPDATE_REPO", "")),
		strings.TrimSpace(saved.Repo),
		defaultUpdateRepo,
	)
	branch := cmp.Or(
		strings.TrimSpace(branchFlag),
		strings.TrimSpace(cfg.Get("QXRAY_UPDATE_BRANCH", "")),
		strings.TrimSpace(saved.Branch),
		defaultUpdateBranch,
	)
	return repo, branch
}

func runUpdate(args []string) error {
	fset := flag.NewFlagSet("update", flag.ExitOnError)
	checkOnly := fset.Bool("check", false, "Only check if a newer version is available without installing")
	force := fset.Bool("force", false, "Reinstall even if already on the latest commit")
	repoFlag := fset.String("repo", "", "Git repository URL (defaults to https://github.com/mrbagir/qxray.git)")
	branchFlag := fset.String("branch", "", "Git branch to track (default: main)")
	envFile := fset.String("env-file", "", "Explicit .env file path")
	_ = fset.Parse(reorderFlags(fset, args))

	if _, err := exec.LookPath("git"); err != nil {
		return fmt.Errorf("git is required for 'qxray update' but was not found in PATH")
	}
	if !*checkOnly {
		if _, err := exec.LookPath("go"); err != nil {
			return fmt.Errorf("go toolchain is required for 'qxray update' (or download a prebuilt binary from https://github.com/mrbagir/qxray/releases)")
		}
	}

	cfg, err := config.Load(*envFile)
	if err != nil {
		return err
	}
	repo, branch := resolveUpdateTarget(cfg, *repoFlag, *branchFlag)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Clean up any leftover Windows .old binary from a previous self-update.
	if exe, eErr := os.Executable(); eErr == nil {
		_ = os.Remove(exe + ".old")
	}

	out, err := runGitWithFallbackAuth(ctx, cfg, "ls-remote", "--heads", repo, "refs/heads/"+branch)
	if err != nil {
		return fmt.Errorf("failed to check remote %s (branch %s): %w", redact.Text(repo), branch, err)
	}
	remoteRev, err := parseLSRemoteHash(string(out), branch)
	if err != nil {
		return err
	}

	localRev, dirty := buildRevision()
	if localRev != "" && localRev == remoteRev && !dirty && !*force {
		saveUpdateConfig(cfg.ConfigDir, updateConfig{Repo: repo, Branch: branch})
		fmt.Printf("Already up to date: qxray %s\n", formatVersion())
		return nil
	}

	if *checkOnly {
		fmt.Printf("Update available: %s -> %s (branch %s)\nRun 'qxray update' to install.\n", shortRev(localRev), shortRev(remoteRev), branch)
		return nil
	}

	tmpDir, err := os.MkdirTemp("", "qxray-update-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	fmt.Printf("Updating qxray (%s -> %s) from %s (branch %s)...\n", shortRev(localRev), shortRev(remoteRev), redact.Text(repo), branch)
	if _, err := runGitWithFallbackAuth(ctx, cfg, "clone", "--depth", "1", "--branch", branch, repo, tmpDir); err != nil {
		return fmt.Errorf("git clone failed: %w", err)
	}

	if err := installFromDir(ctx, tmpDir); err != nil {
		return err
	}

	saveUpdateConfig(cfg.ConfigDir, updateConfig{Repo: repo, Branch: branch})
	fmt.Printf("Updated qxray to %s. Run 'qxray version' to verify.\n", shortRev(remoteRev))
	return nil
}

func parseLSRemoteHash(out, branch string) (string, error) {
	wantRef := "refs/heads/" + branch
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == wantRef && len(fields[0]) >= 7 {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("branch %q not found on remote repository", branch)
}

func runGitWithFallbackAuth(ctx context.Context, cfg *config.Config, gitArgs ...string) ([]byte, error) {
	out, err := execGit(ctx, nil, gitArgs...)
	if err == nil {
		return out, nil
	}
	user, pass := "", ""
	if cfg != nil {
		user, pass = cfg.Get("QXRAY_UPDATE_USER", ""), cfg.Get("QXRAY_UPDATE_PASSWORD", "")
	}
	if user == "" || pass == "" {
		return nil, fmt.Errorf("%s", truncateUpdateErr(string(out), err))
	}
	if runtime.GOOS != "windows" {
		if askpass, cleanup, aErr := createAskPassScript(); aErr == nil {
			defer cleanup()
			extraEnv := []string{
				"GIT_ASKPASS=" + askpass,
				"QXRAY_GIT_USER=" + user,
				"QXRAY_GIT_PASS=" + pass,
			}
			out2, err2 := execGit(ctx, extraEnv, append([]string{"-c", "credential.helper="}, gitArgs...)...)
			if err2 == nil {
				return out2, nil
			}
			return nil, fmt.Errorf("%s", truncateUpdateErr(string(out2), err2))
		}
	}
	return nil, fmt.Errorf("%s", truncateUpdateErr(string(out), err))
}

func execGit(ctx context.Context, extraEnv []string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	cmd.Env = append(cmd.Env, extraEnv...)
	return cmd.CombinedOutput()
}

func createAskPassScript() (string, func(), error) {
	f, err := os.CreateTemp("", "qxray-askpass-*")
	if err != nil {
		return "", nil, err
	}
	path := f.Name()
	script := "#!/bin/sh\ncase \"$1\" in\n  *Username*|*username*) printf '%s\\n' \"$QXRAY_GIT_USER\" ;;\n  *) printf '%s\\n' \"$QXRAY_GIT_PASS\" ;;\nesac\n"
	if _, err := f.WriteString(script); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", nil, err
	}
	_ = f.Close()
	if err := os.Chmod(path, 0o700); err != nil {
		_ = os.Remove(path)
		return "", nil, err
	}
	return path, func() { _ = os.Remove(path) }, nil
}

func installFromDir(ctx context.Context, dir string) error {
	var renamedFrom, renamedTo string
	if runtime.GOOS == "windows" {
		if exe, err := os.Executable(); err == nil && strings.HasSuffix(strings.ToLower(exe), ".exe") {
			backup := exe + ".old"
			_ = os.Remove(backup)
			if os.Rename(exe, backup) == nil {
				renamedFrom, renamedTo = exe, backup
			}
		}
	}

	cmd := exec.CommandContext(ctx, "go", "install", ".")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		if renamedTo != "" {
			_ = os.Rename(renamedTo, renamedFrom)
		}
		return fmt.Errorf("go install failed: %s", truncateUpdateErr(string(out), err))
	}
	return nil
}

func truncateUpdateErr(output string, err error) string {
	cleaned := strings.TrimSpace(redact.Text(output))
	if cleaned == "" {
		return redact.Text(err.Error())
	}
	var kept []string
	for _, ln := range strings.Split(cleaned, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" || strings.Contains(t, "'credential-manager' is not a git command") {
			continue
		}
		kept = append(kept, t)
	}
	msg := strings.Join(kept, " | ")
	if msg == "" {
		msg = cleaned
	}
	if len(msg) > 220 {
		msg = msg[:220] + "..."
	}
	return msg
}
