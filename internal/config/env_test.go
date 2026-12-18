package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseEnv(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"", "default"},
		{"dev", "dev"},
		{"Staging", "staging"},
		{"uat", "uat"},
		{"prod-us", "prod-us"},
		{"qa_1", "qa_1"},
	}
	for _, tc := range valid {
		got, err := ParseEnv(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseEnv(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	for _, bad := range []string{"-bad", "has space", "a/b", "prod$1"} {
		if _, err := ParseEnv(bad); err == nil {
			t.Fatalf("expected error for invalid env %q", bad)
		}
	}
}

func TestProfileProdAndCustomIsolation(t *testing.T) {
	cfg := &Config{
		Values: map[string]string{
			"DATABASE_URL":        "postgres://dev:pass@127.0.0.1:5432/app",
			"K8S_SERVER":          "https://api.nonprod.local:6443",
			"REDIS_URL":           "redis://127.0.0.1:6379/0",
			"LOKI_URL":            "http://loki.local:3100",
			"KIBANA_URL_PROD":     "http://kibana.prod.local:5601",
			"DB_PROD_URL":         "postgres://ro:secret@prod-db.local:5432/orders",
			"QXRAY_ISOLATED_ENVS": "canary,sandbox",
		},
	}

	prod := cfg.Profile("prod")
	if !prod.Isolated {
		t.Fatal("expected prod to be isolated")
	}
	if prod.K8SServer != "" || prod.RedisURL != "" || prod.LokiURL != "" {
		t.Fatalf("expected prod not to inherit shared creds: k8s=%q redis=%q loki=%q", prod.K8SServer, prod.RedisURL, prod.LokiURL)
	}
	if prod.KibanaURL != "http://kibana.prod.local:5601" {
		t.Fatalf("expected scoped KIBANA_URL_PROD, got %q", prod.KibanaURL)
	}
	drv, dsn, name := prod.ResolveDB("default")
	if drv != "postgres" || dsn != "postgres://ro:secret@prod-db.local:5432/orders" || name != "orders" {
		t.Fatalf("unexpected prod DB: driver=%q dsn=%q name=%q", drv, dsn, name)
	}

	canary := cfg.Profile("canary")
	if !canary.Isolated || canary.DBConfigured() {
		t.Fatalf("expected custom isolated env canary not to inherit DATABASE_URL: isolated=%v db=%v", canary.Isolated, canary.DBConfigured())
	}

	staging := cfg.Profile("staging")
	if staging.Isolated || !staging.DBConfigured() || staging.LokiURL != "http://loki.local:3100" {
		t.Fatalf("expected non-isolated staging to inherit shared fallback: %+v", staging)
	}
}

func TestResolveDBPostgresMySQLAndAliases(t *testing.T) {
	cfg := &Config{
		Values: map[string]string{
			"DB_STAGING_URL":          "mysql://appuser:p%40ss@10.0.0.5:3306/orders",
			"DB_STAGING_BILLING_NAME": "billing_db",
			"DB_STAGING_AUDIT_URL":    "postgres://audit:pw@10.0.0.9:5432/audit_db?sslmode=require",
		},
	}
	p := cfg.Profile("staging")

	drv, dsn, name := p.ResolveDB("default")
	if drv != "mysql" || !strings.Contains(dsn, "tcp(10.0.0.5:3306)/orders") || !strings.Contains(dsn, "parseTime=true") || name != "orders" {
		t.Fatalf("unexpected default mysql DB: drv=%q dsn=%q name=%q", drv, dsn, name)
	}

	drv2, dsn2, name2 := p.ResolveDB("billing")
	if drv2 != "mysql" || !strings.Contains(dsn2, "tcp(10.0.0.5:3306)/billing_db") || name2 != "billing_db" {
		t.Fatalf("unexpected billing alias DB: drv=%q dsn=%q name=%q", drv2, dsn2, name2)
	}

	drv3, dsn3, name3 := p.ResolveDB("audit")
	if drv3 != "postgres" || !strings.Contains(dsn3, "10.0.0.9:5432/audit_db") || name3 != "audit" {
		t.Fatalf("unexpected cross-driver audit alias DB: drv=%q dsn=%q name=%q", drv3, dsn3, name3)
	}
}

func TestParseDotEnvHandlesBOMExportAndInlineComments(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".env")
	raw := "\xef\xbb\xbfexport DB_DEV_HOST='127.0.0.1' # local host\r\n" +
		"DB_DEV_PORT=5432 # port\r\n" +
		"DB_DEV_PASSWORD='p@ss#word!123' # secret\r\n" +
		"QUOTED_ESC=\"my\\\"pass\" # trailing\r\n" +
		"UNQUOTED_HASH=a=b#123\r\n"
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := parseDotEnv(p)
	if err != nil {
		t.Fatalf("parseDotEnv failed: %v", err)
	}
	checks := map[string]string{
		"DB_DEV_HOST":     "127.0.0.1",
		"DB_DEV_PORT":     "5432",
		"DB_DEV_PASSWORD": "p@ss#word!123",
		"QUOTED_ESC":      `my"pass`,
		"UNQUOTED_HASH":   "a=b#123",
	}
	for k, want := range checks {
		if got[k] != want {
			t.Fatalf("key %s = %q, want %q", k, got[k], want)
		}
	}
}

func TestUpsertDotEnvAndRoundTripSpecialChars(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	tmpl := []byte("# Header comment\nDB_DEV_HOST=''\nDB_DEV_PASSWORD=''\n# K8S_FALLBACK_USER=''\nUNTOUCHED='keep_me'\n")

	updates := map[string]string{
		"DB_DEV_HOST":       "10.0.0.1",
		"DB_DEV_PASSWORD":   `p@ss!w0rd'#$\\`,
		"K8S_FALLBACK_USER": "svc_acct",
		"EXTRA_KEY":         "hello!world",
	}
	order := []string{"DB_DEV_HOST", "DB_DEV_PASSWORD", "K8S_FALLBACK_USER", "EXTRA_KEY"}
	if err := UpsertDotEnv(envPath, tmpl, updates, order); err != nil {
		t.Fatalf("UpsertDotEnv failed: %v", err)
	}

	info, err := os.Stat(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", perm)
	}

	got, err := parseDotEnv(envPath)
	if err != nil {
		t.Fatalf("parseDotEnv failed: %v", err)
	}
	for k, want := range updates {
		if got[k] != want {
			t.Fatalf("round-trip %s = %q, want %q", k, got[k], want)
		}
	}
	if got["UNTOUCHED"] != "keep_me" {
		t.Fatalf("expected UNTOUCHED preserved, got %q", got["UNTOUCHED"])
	}

	if err := UpsertDotEnv(envPath, tmpl, map[string]string{"DB_DEV_HOST": "10.0.0.2"}, []string{"DB_DEV_HOST"}); err != nil {
		t.Fatalf("second UpsertDotEnv failed: %v", err)
	}
	got2, err := parseDotEnv(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if got2["DB_DEV_HOST"] != "10.0.0.2" || got2["DB_DEV_PASSWORD"] != updates["DB_DEV_PASSWORD"] || got2["EXTRA_KEY"] != "hello!world" {
		t.Fatalf("unexpected values after second upsert: %+v", got2)
	}
}
