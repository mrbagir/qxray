package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrbagir/qxray/internal/config"
)

func TestLokiClientPingAndQuery(t *testing.T) {
	var queries []string
	var seenOrg, seenAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenOrg = r.Header.Get("X-Scope-OrgID")
		seenAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/ready":
			_, _ = w.Write([]byte("ready"))
		case "/loki/api/v1/query_range":
			q := r.URL.Query().Get("query")
			queries = append(queries, q)
			// Simulate non-K8s Loki stream without namespace label on first call, return result on fallback call.
			if strings.Contains(q, `namespace="staging"`) {
				_, _ = w.Write([]byte(`{"status":"success","data":{"result":[]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"success","data":{"result":[{"stream":{"app":"order-api","level":"error"},"values":[["1700000000000000000","{\"message\":\"db deadlock\",\"trace_id\":\"trc-loki-1\"}"]]}]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := NewLokiClient(config.EnvProfile{
		Name:      "staging",
		LokiURL:   srv.URL,
		LokiToken: "loki-tok-1",
		LokiOrgID: "tenant-a",
	})
	if err := c.Ping(context.Background()); err != nil {
		t.Fatalf("Loki Ping failed: %v", err)
	}
	entries, err := c.Query(context.Background(), "staging", `deadlock\|timeout`, []string{"order-api"}, 30, 10)
	if err != nil {
		t.Fatalf("Loki Query failed: %v", err)
	}
	if seenAuth != "Bearer loki-tok-1" || seenOrg != "tenant-a" {
		t.Fatalf("unexpected headers: auth=%q org=%q", seenAuth, seenOrg)
	}
	if len(queries) != 2 || !strings.Contains(queries[0], `(?i)(deadlock|timeout)`) {
		t.Fatalf("expected namespace retry and OR LogQL filter, got %v", queries)
	}
	if len(entries) != 1 || entries[0].App != "order-api" || entries[0].TraceID != "trc-loki-1" {
		t.Fatalf("unexpected Loki entries: %+v", entries)
	}

	if got := buildLokiLineFilter(`Inquiry.*Payment|Timeout.+504`); got != ` |~ "(?i)(Inquiry.*Payment|Timeout.*504)"` {
		t.Fatalf("unexpected Loki wildcard filter: %q", got)
	}
}
