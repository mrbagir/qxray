package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mrbagir/qxray/internal/config"
)

func TestRundeckClientPingAndInspect(t *testing.T) {
	t.Run("unconfigured", func(t *testing.T) {
		c := NewRundeckClient(config.EnvProfile{Name: "staging"})
		if c.Configured() {
			t.Fatal("expected unconfigured RundeckClient")
		}
		if err := c.Ping(context.Background()); err == nil {
			t.Fatal("expected Ping error when unconfigured")
		}
		if _, _, err := c.Inspect(context.Background(), "*"); err == nil {
			t.Fatal("expected Inspect error when unconfigured")
		}
	})

	t.Run("ping_and_inspect_projects_jobs_executions", func(t *testing.T) {
		var seenToken string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenToken = r.Header.Get("X-Rundeck-Auth-Token")
			switch r.URL.Path {
			case "/api/40/system/info":
				_, _ = w.Write([]byte(`{"system":{"rundeck":{"version":"4.0"}}}`))
			case "/api/40/projects":
				_, _ = w.Write([]byte(`[{"name":"billing-prod"},{"name":"ignored-proj"}]`))
			case "/api/40/project/billing-prod/jobs":
				_, _ = w.Write([]byte(`[{"name":"settle-daily","project":"billing-prod","scheduled":true,"scheduleEnabled":false,"enabled":true}]`))
			case "/api/40/project/billing-prod/executions/running":
				_, _ = w.Write([]byte(`{"executions":[{"id":99,"status":"running","project":"billing-prod"}]}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		c := NewRundeckClient(config.EnvProfile{Name: "prod", RundeckURL: srv.URL, RundeckToken: "rd-tok-1"})
		if !c.Configured() {
			t.Fatal("expected configured RundeckClient")
		}
		if err := c.Ping(context.Background()); err != nil {
			t.Fatalf("Rundeck Ping failed: %v", err)
		}
		jobs, running, err := c.Inspect(context.Background(), "billing*")
		if err != nil {
			t.Fatalf("Rundeck Inspect failed: %v", err)
		}
		if seenToken != "rd-tok-1" {
			t.Fatalf("expected auth token header, got %q", seenToken)
		}
		if len(jobs) != 1 || jobs[0].Name != "settle-daily" || !jobs[0].IsProblem() {
			t.Fatalf("unexpected Rundeck jobs: %+v", jobs)
		}
		if len(running) != 1 || running[0].ID != 99 {
			t.Fatalf("unexpected running executions: %+v", running)
		}
	})

	t.Run("http_error_propagated", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()

		c := NewRundeckClient(config.EnvProfile{Name: "prod", RundeckURL: srv.URL, RundeckToken: "bad"})
		if err := c.Ping(context.Background()); err == nil {
			t.Fatal("expected HTTP 401 error from Ping")
		}
	})
}
