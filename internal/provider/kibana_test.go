package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrbagir/qxray/internal/config"
)

func TestKibanaAndDirectElasticQuery(t *testing.T) {
	t.Run("kibana_daily_fallback_and_grep_alternation", func(t *testing.T) {
		var seenQueries []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/internal/search/es" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var body struct {
				Params struct {
					Index string `json:"index"`
					Body  struct {
						Query struct {
							Bool struct {
								Must []map[string]map[string]any `json:"must"`
							} `json:"bool"`
						} `json:"query"`
					} `json:"body"`
				} `json:"params"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Params.Body.Query.Bool.Must) > 0 {
				if qs, ok := body.Params.Body.Query.Bool.Must[0]["query_string"]; ok {
					seenQueries = append(seenQueries, qs["query"].(string))
				}
			}
			if body.Params.Index != "*" {
				_, _ = w.Write([]byte(`{"rawResponse":{"_shards":{"total":0},"hits":{"hits":[]}}}`))
				return
			}
			_, _ = w.Write([]byte(`{"rawResponse":{"_shards":{"total":1},"hits":{"hits":[{"_index":"v2.prod.order-api-2026.01.01","_source":{"@timestamp":"2026-01-01T00:00:00Z","level":"ERROR","trace_id":"trc-9","message":"upstream timeout"}}]}}}`))
		}))
		defer srv.Close()

		c := NewKibanaClient(config.EnvProfile{Name: "prod", KibanaURL: srv.URL, ElasticUser: "elastic", ElasticPassword: "pw"})
		entries, err := c.Query(context.Background(), `timeout\|refused`, nil, 60, 10)
		if err != nil {
			t.Fatalf("Kibana Query failed: %v", err)
		}
		if len(entries) != 1 || entries[0].App != "order-api" || entries[0].TraceID != "trc-9" {
			t.Fatalf("unexpected Kibana entries: %+v", entries)
		}
		if len(seenQueries) == 0 || !strings.Contains(seenQueries[0], `"timeout" OR "refused"`) {
			t.Fatalf("expected OR query_string, got %v", seenQueries)
		}
	})

	t.Run("direct_elasticsearch_with_api_key", func(t *testing.T) {
		var seenAuth, seenPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenAuth = r.Header.Get("Authorization")
			seenPath = r.URL.Path
			_, _ = w.Write([]byte(`{"_shards":{"total":1},"hits":{"hits":[{"_index":"logs-app","_source":{"@timestamp":"2026-01-01T00:00:00Z","service":"billing-svc","level":"WARN","message":"slow query"}}]}}`))
		}))
		defer srv.Close()

		c := NewKibanaClient(config.EnvProfile{Name: "default", ElasticURL: srv.URL, ElasticAPIKey: "es-key-123", ElasticIndex: "logs-*"})
		entries, err := c.Query(context.Background(), "slow", nil, 30, 5)
		if err != nil {
			t.Fatalf("Direct Elastic Query failed: %v", err)
		}
		if seenAuth != "ApiKey es-key-123" || !strings.HasSuffix(seenPath, "/_search") || len(entries) != 1 || entries[0].App != "billing-svc" {
			t.Fatalf("unexpected direct ES result: auth=%q path=%q entries=%+v", seenAuth, seenPath, entries)
		}
	})
}

func TestExtractAppFromIndex(t *testing.T) {
	if got := extractAppFromIndex("v2.prod.payments-service-2026.01.05"); got != "payments-service" {
		t.Fatalf("got %q, want payments-service", got)
	}
}

func TestBuildESQueryString(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain_phrase", "Timeout while waiting", `"Timeout while waiting"`},
		{"or_alternation", `timeout\|refused`, `"timeout" OR "refused"`},
		{"regex_wildcard_to_and", `Inquiry.*PLN|PLN.*Timeout`, `("Inquiry" AND "PLN") OR ("PLN" AND "Timeout")`},
		{"regex_plus_to_and", `error.+68`, `("error" AND "68")`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := buildESQueryString(tc.in); got != tc.want {
				t.Fatalf("buildESQueryString(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
