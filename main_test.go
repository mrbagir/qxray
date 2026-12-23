package main

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mrbagir/qxray/internal/probe"
)

func TestReorderFlags(t *testing.T) {
	newSet := func() *flag.FlagSet {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.String("env", "staging", "")
		fs.String("repo", "", "")
		fs.Bool("p", false, "")
		fs.Bool("previous", false, "")
		fs.Bool("check", false, "")
		fs.Bool("force", false, "")
		fs.Bool("no-doctor", false, "")
		fs.Bool("i", false, "")
		return fs
	}

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "flags_after_positional",
			args: []string{"12345", "--env", "dev", "-p"},
			want: []string{"--env", "dev", "-p", "12345"},
		},
		{
			name: "bool_flag_does_not_eat_positional",
			args: []string{"--check", "extra_arg"},
			want: []string{"--check", "extra_arg"},
		},
		{
			name: "short_bool_flag_and_value_flag",
			args: []string{"target", "-i", "--repo=https://example.git", "--no-doctor"},
			want: []string{"-i", "--repo=https://example.git", "--no-doctor", "target"},
		},
		{
			name: "double_dash_stops_reordering",
			args: []string{"target", "--force", "--", "--env", "prod"},
			want: []string{"--force", "target", "--", "--env", "prod"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := reorderFlags(newSet(), tc.args)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("reorderFlags(%v) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}

func TestParseDurationMinutes(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		want    int
		wantErr bool
	}{
		{name: "empty_default", input: "", want: 10},
		{name: "minutes", input: "30m", want: 30},
		{name: "hours", input: "3h", want: 180},
		{name: "days", input: "7d", want: 10080},
		{name: "raw_int", input: "45", want: 45},
		{name: "sub_minute_clamps_to_1", input: "30s", want: 1},
		{name: "zero_rejected", input: "0", wantErr: true},
		{name: "negative_rejected", input: "-5m", wantErr: true},
		{name: "invalid_days", input: "0d", wantErr: true},
		{name: "garbage", input: "abc", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseDurationMinutes(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %d", tc.input, got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("parseDurationMinutes(%q) = (%d, %v), want (%d, nil)", tc.input, got, err, tc.want)
			}
		})
	}
}

func TestParseStatsWindow(t *testing.T) {
	t.Run("all_returns_zero", func(t *testing.T) {
		got, err := parseStatsWindow("all")
		if err != nil || !got.IsZero() {
			t.Fatalf("expected zero time for all, got (%v, %v)", got, err)
		}
	})
	t.Run("seven_days", func(t *testing.T) {
		before := time.Now().UTC().Add(-7*24*time.Hour - time.Second)
		got, err := parseStatsWindow("7d")
		after := time.Now().UTC().Add(-7*24*time.Hour + time.Second)
		if err != nil || got.Before(before) || got.After(after) {
			t.Fatalf("unexpected 7d timestamp: (%v, %v)", got, err)
		}
	})
	t.Run("invalid_rejected", func(t *testing.T) {
		if _, err := parseStatsWindow("invalid"); err == nil {
			t.Fatal("expected error for invalid window")
		}
	})
}

func TestParseEnum(t *testing.T) {
	if got, err := parseEnum("--format", " AI ", "text", "text", "json", "ai"); err != nil || got != "ai" {
		t.Fatalf("unexpected parseEnum result: (%q, %v)", got, err)
	}
	if got, err := parseEnum("--format", "", "text", "text", "json"); err != nil || got != "text" {
		t.Fatalf("unexpected parseEnum default: (%q, %v)", got, err)
	}
	if _, err := parseEnum("--format", "xml", "text", "text", "json", "ai"); err == nil {
		t.Fatal("expected error for invalid enum value")
	}
}

func TestRunDoctorAllWithEnvRejected(t *testing.T) {
	if err := runDoctor([]string{"--all", "--env", "dev"}); err == nil {
		t.Fatal("expected error when combining --all and --env")
	}
}

func TestRunQueryGuardsAndFormatting(t *testing.T) {
	t.Run("write_sql_rejected", func(t *testing.T) {
		if err := runQuery([]string{"DELETE FROM orders WHERE id = 1"}); err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Fatalf("expected read-only rejection, got %v", err)
		}
	})
	t.Run("invalid_limit_rejected", func(t *testing.T) {
		if err := runQuery([]string{"--limit", "0", "SELECT 1"}); err == nil {
			t.Fatal("expected error for --limit 0")
		}
		if err := runQuery([]string{"--limit", "501", "SELECT 1"}); err == nil {
			t.Fatal("expected error for --limit 501")
		}
	})
	t.Run("table_and_record_formatting", func(t *testing.T) {
		res := &probe.QueryResult{
			Columns:   []string{"id", "status"},
			Rows:      []map[string]any{{"id": 42, "status": "FAILED"}},
			RowCount:  1,
			Truncated: true,
			Provider:  "direct:postgres:app",
		}
		txt := formatQueryText("dev", "default", res, 12)
		if !strings.Contains(txt, "(truncated)") || !strings.Contains(txt, "FAILED") {
			t.Fatalf("unexpected table text: %s", txt)
		}

		wide := &probe.QueryResult{
			Columns:  []string{"c1", "c2", "c3", "c4", "c5", "c6", "c7"},
			Rows:     []map[string]any{{"c1": 1, "c2": 2, "c3": 3, "c4": 4, "c5": 5, "c6": 6, "c7": "seven"}},
			RowCount: 1,
			Provider: "direct:postgres:app",
		}
		wideTxt := formatQueryText("dev", "default", wide, 5)
		if !strings.Contains(wideTxt, "--- row 1 ---") || !strings.Contains(wideTxt, "c7: seven") {
			t.Fatalf("unexpected wide record text: %s", wideTxt)
		}
	})
}

func TestWorkspaceSubcommands(t *testing.T) {
	t.Run("invalid_name_and_conflicting_flags", func(t *testing.T) {
		if err := runWorkspace([]string{"new", "../evil"}); err == nil {
			t.Fatal("expected path traversal workspace name rejected")
		}
		if err := runWorkspace([]string{"new", "billing", "--local", "--preset"}); err == nil {
			t.Fatal("expected --local + --preset rejected")
		}
		if err := runWorkspace([]string{"bogus"}); err == nil {
			t.Fatal("expected unknown workspace subcommand rejected")
		}
	})

	t.Run("scaffold_new_workspace_and_reject_overwrite", func(t *testing.T) {
		tmpHome := t.TempDir()
		t.Setenv("HOME", tmpHome)
		t.Setenv("USERPROFILE", tmpHome)

		if err := runWorkspace([]string{"new", "billing"}); err != nil {
			t.Fatalf("workspace new billing failed: %v", err)
		}
		if err := runWorkspace([]string{"new", "billing"}); err == nil {
			t.Fatal("expected duplicate workspace new to reject overwrite")
		}
		if err := runWorkspace([]string{"new", "base-core", "--preset"}); err != nil {
			t.Fatalf("workspace new --preset failed: %v", err)
		}
		if err := runWorkspace([]string{"list", "--format", "json"}); err != nil {
			t.Fatalf("workspace list json failed: %v", err)
		}
		if err := runWorkspace([]string{"show", "billing", "--format", "yaml"}); err != nil {
			t.Fatalf("workspace show yaml failed: %v", err)
		}
		if err := runWorkspace([]string{"match", "ORD-123", "--format", "json"}); err != nil {
			t.Fatalf("workspace match json failed: %v", err)
		}
	})
}

func TestCLISubcommandsSmoke(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)
	t.Setenv("QXRAY_TELEMETRY_OFF", "1")

	t.Run("init_and_schema_and_stats", func(t *testing.T) {
		if err := runInit(nil); err != nil {
			t.Fatalf("runInit failed: %v", err)
		}
		if err := runSchema(); err != nil {
			t.Fatalf("runSchema failed: %v", err)
		}
		if err := runStats([]string{"--format", "json", "--last", "7d"}); err != nil {
			t.Fatalf("runStats json failed: %v", err)
		}
		if err := runStats([]string{"--format", "text"}); err != nil {
			t.Fatalf("runStats text failed: %v", err)
		}
	})

	t.Run("validate_workspace_and_rules_and_reject_invalid", func(t *testing.T) {
		dir := t.TempDir()
		goodWS := filepath.Join(dir, "orders.yaml")
		if err := os.WriteFile(goodWS, []byte("name: orders\nqueries:\n  - id: q1\n    sql: SELECT 1\n    fail_when:\n      - column: status\n        not_in: ['OK']\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := runValidate([]string{goodWS}); err != nil {
			t.Fatalf("expected valid workspace accepted, got %v", err)
		}
		badWS := filepath.Join(dir, "bad.yaml")
		if err := os.WriteFile(badWS, []byte("name: bad\nqueries:\n  - id: q1\n    sql: DELETE FROM orders\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := runValidate([]string{badWS}); err == nil {
			t.Fatal("expected write SQL workspace rejected by runValidate")
		}
	})

	t.Run("probe_commands_validate_args_and_formats", func(t *testing.T) {
		if err := runCheck(nil); err == nil {
			t.Fatal("expected runCheck without args to fail")
		}
		if err := runTrace(nil); err == nil {
			t.Fatal("expected runTrace without args to fail")
		}
		if err := runRecent([]string{"--format", "xml"}); err == nil {
			t.Fatal("expected runRecent invalid format to fail")
		}
		emptyEnv := filepath.Join(tmpHome, "empty.env")
		if err := os.WriteFile(emptyEnv, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := runCheck([]string{"4f8fe084", "--format", "ai", "--env-file", emptyEnv}); err != nil {
			t.Fatalf("expected unconfigured check to return clean INCOMPLETE report without error, got %v", err)
		}
	})
}
