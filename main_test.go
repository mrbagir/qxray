package main

import (
	"flag"
	"slices"
	"testing"
	"time"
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
