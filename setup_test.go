package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mrbagir/qxray/internal/config"
)

func TestRunInteractiveSetup(t *testing.T) {
	t.Run("staging_uri_k8s_loki", func(t *testing.T) {
		envPath := filepath.Join(t.TempDir(), ".env")
		answers := strings.Join([]string{
			"staging",                // target env
			"y",                      // configure SQL
			"y",                      // use single URI
			"y",                      // configure K8s
			"",                       // accept auto-detected K8S_SERVER
			"",                       // accept auto-detected K8S_NS
			"n",                      // skip OpenShift user/pass
			"y",                      // configure log aggregator
			"http://loki.local:3100", // loki url
			"lokiuser",               // loki user
			"",                       // skip kibana
			"",                       // skip elastic
			"",                       // skip hyperdx
			"n",                      // skip optional infra
		}, "\n") + "\n"

		secrets := []string{"postgres://ro:p@ss!@db.local:5432/orders", "k8s-tok-123", "loki!pw"}
		secIdx := 0
		var out bytes.Buffer
		ioHelper := &setupIO{
			in:  bufio.NewReader(strings.NewReader(answers)),
			out: &out,
			readSecret: func() (string, error) {
				v := secrets[secIdx]
				secIdx++
				return v, nil
			},
		}

		env, keys, err := runInteractiveSetup(ioHelper, envPath, "dev", "https://k8s.staging.local:6443", "staging-ns")
		if err != nil {
			t.Fatalf("runInteractiveSetup failed: %v", err)
		}
		if env != "staging" || len(keys) == 0 {
			t.Fatalf("unexpected setup result: env=%q keys=%v", env, keys)
		}
		info, err := os.Stat(envPath)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 .env file, err=%v mode=%v", err, info.Mode().Perm())
		}

		cfg, err := config.Load(envPath)
		if err != nil {
			t.Fatal(err)
		}
		p := cfg.Profile("staging")
		drv, dsn, name := p.ResolveDB("default")
		if drv != "postgres" || !strings.Contains(dsn, "db.local:5432/orders") || name != "orders" {
			t.Fatalf("unexpected DB profile: drv=%q dsn=%q name=%q", drv, dsn, name)
		}
		if p.K8SServer != "https://k8s.staging.local:6443" || p.K8SNamespace != "staging-ns" || p.K8SToken != "k8s-tok-123" {
			t.Fatalf("unexpected K8s profile: %+v", p)
		}
		if p.LokiURL != "http://loki.local:3100" || p.LokiUser != "lokiuser" || p.LokiPassword != "loki!pw" {
			t.Fatalf("unexpected Loki profile: %+v", p)
		}
	})

	t.Run("prod_isolates_and_scopes_keys", func(t *testing.T) {
		envPath := filepath.Join(t.TempDir(), ".env")
		answers := strings.Join([]string{
			"prod",                    // target env
			"n",                       // skip SQL
			"n",                       // skip K8s
			"y",                       // configure log aggregator
			"",                        // skip loki
			"http://kibana.prod:5601", // kibana url
			"elastic",                 // kibana user
			"",                        // skip hyperdx
			"n",                       // skip optional infra
		}, "\n") + "\n"

		secrets := []string{"prod!kib"}
		secIdx := 0
		var out bytes.Buffer
		ioHelper := &setupIO{
			in:  bufio.NewReader(strings.NewReader(answers)),
			out: &out,
			readSecret: func() (string, error) {
				v := secrets[secIdx]
				secIdx++
				return v, nil
			},
		}

		env, _, err := runInteractiveSetup(ioHelper, envPath, "dev", "https://k8s.nonprod:6443", "dev-ns")
		if err != nil || env != "prod" {
			t.Fatalf("expected prod setup ok, got env=%q err=%v", env, err)
		}
		cfg, err := config.Load(envPath)
		if err != nil {
			t.Fatal(err)
		}
		p := cfg.Profile("prod")
		if !p.Isolated || p.KibanaURL != "http://kibana.prod:5601" || p.ElasticPassword != "prod!kib" || p.K8SServer != "" {
			t.Fatalf("unexpected prod profile: %+v", p)
		}
	})
}
