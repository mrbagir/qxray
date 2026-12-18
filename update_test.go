package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/mrbagir/qxray/internal/config"
)

func TestParseLSRemoteHash(t *testing.T) {
	out := "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\trefs/heads/main\n"
	got, err := parseLSRemoteHash(out, "main")
	if err != nil || got != "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678" {
		t.Fatalf("parseLSRemoteHash = (%q, %v)", got, err)
	}
	if _, err := parseLSRemoteHash(out, "develop"); err == nil {
		t.Fatal("expected error for missing branch")
	}
}

func TestResolveUpdateTargetPrecedence(t *testing.T) {
	cfgDir := t.TempDir()
	saveUpdateConfig(cfgDir, updateConfig{Repo: "https://saved.example/qxray.git", Branch: "release"})
	cfg := &config.Config{
		ConfigDir: cfgDir,
		Values:    map[string]string{"QXRAY_UPDATE_REPO": "https://env.example/qxray.git"},
	}

	repo, branch := resolveUpdateTarget(cfg, "https://flag.example/qxray.git", "dev")
	if repo != "https://flag.example/qxray.git" || branch != "dev" {
		t.Fatalf("flag precedence failed: repo=%q branch=%q", repo, branch)
	}

	repo, branch = resolveUpdateTarget(cfg, "", "")
	if repo != "https://env.example/qxray.git" || branch != "release" {
		t.Fatalf("env/saved precedence failed: repo=%q branch=%q", repo, branch)
	}

	emptyCfg := &config.Config{ConfigDir: t.TempDir()}
	repo, branch = resolveUpdateTarget(emptyCfg, "", "")
	if repo != defaultUpdateRepo || branch != defaultUpdateBranch {
		t.Fatalf("expected default github repo/main, got repo=%q branch=%q", repo, branch)
	}
}

func TestLSRemoteAgainstLocalGitRepo(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repoDir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "README.md")
	run("commit", "-m", "init")

	out, err := runGitWithFallbackAuth(context.Background(), &config.Config{}, "ls-remote", "--heads", repoDir, "refs/heads/main")
	if err != nil {
		t.Fatalf("ls-remote failed: %v", err)
	}
	hash, err := parseLSRemoteHash(string(out), "main")
	if err != nil || len(hash) != 40 {
		t.Fatalf("unexpected hash=%q err=%v", hash, err)
	}
}
