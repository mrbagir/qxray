package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
)

// TestLogProviderConformanceMatrix verifies the uniform cross-provider contract across all 4 log providers
// (K8s, Loki, Kibana, HyperDX): chronological ASC sort, grep parity, ANSI stripping, secret redaction,
// App/Level/TraceID normalization, empty-vs-error semantics, and UTF-8 safe truncation.
func TestLogProviderConformanceMatrix(t *testing.T) {
	const (
		ansiOlder = "\x1b[31mERROR\x1b[0m Inquiry Payment trace_id=trc-conf-1 Authorization:[Basic dXNlcjpzZWNyZXQ=]"
		ansiNewer = "\x1b[33mWARN\x1b[0m Timeout 504 trace_id=trc-conf-2 Bearer supersecretvalue123456"
	)
	hugeUTF8 := "ERROR trace_id=trc-big " + strings.Repeat("é", maxProviderLogChars+50)

	type providerHarness struct {
		name      string
		query     func(ctx context.Context, grep string) ([]probe.LogEntry, error)
		queryErr  func(ctx context.Context) error
		queryZero func(ctx context.Context) ([]probe.LogEntry, error)
		queryHuge func(ctx context.Context) ([]probe.LogEntry, error)
	}

	buildK8s := func(t *testing.T) providerHarness {
		t.Helper()
		var seenMode string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if seenMode == "err" {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			if r.URL.Path == "/api/v1/namespaces/staging/pods" {
				_, _ = w.Write([]byte(`{"items":[
					{"metadata":{"name":"pay-api-7f9b8c7d6-abcde"},"status":{"phase":"Running","containerStatuses":[{"name":"app","ready":true}]}},
					{"metadata":{"name":"pay-api-7f9b8c7d6-fghij"},"status":{"phase":"Running","containerStatuses":[{"name":"app","ready":true}]}}
				]}`))
				return
			}
			switch seenMode {
			case "zero":
				_, _ = w.Write([]byte("2026-12-23T01:00:00Z routine ping\n"))
			case "huge":
				_, _ = w.Write([]byte("2026-12-23T01:00:00Z " + hugeUTF8 + "\n"))
			default:
				if strings.Contains(r.URL.Path, "abcde") {
					_, _ = w.Write([]byte("2026-12-23T01:02:00Z " + ansiNewer + "\n"))
				} else {
					_, _ = w.Write([]byte("2026-12-23T01:01:00Z " + ansiOlder + "\n"))
				}
			}
		}))
		t.Cleanup(srv.Close)
		c := NewK8sClient(config.EnvProfile{K8SServer: srv.URL, K8SToken: "tok", K8SNamespace: "staging"})
		return providerHarness{
			name: "k8s",
			query: func(ctx context.Context, grep string) ([]probe.LogEntry, error) {
				seenMode = "ok"
				return c.FetchWorkspaceLogs(ctx, "staging", []probe.K8sTarget{{Deployment: "pay-api"}}, 60, 100, grep, false)
			},
			queryErr: func(ctx context.Context) error {
				seenMode = "err"
				_, err := c.FetchWorkspaceLogs(ctx, "staging", []probe.K8sTarget{{Deployment: "pay-api"}}, 60, 100, "Inquiry", false)
				return err
			},
			queryZero: func(ctx context.Context) ([]probe.LogEntry, error) {
				seenMode = "zero"
				return c.FetchWorkspaceLogs(ctx, "staging", []probe.K8sTarget{{Deployment: "pay-api"}}, 60, 100, "nonexistent", false)
			},
			queryHuge: func(ctx context.Context) ([]probe.LogEntry, error) {
				seenMode = "huge"
				return c.FetchWorkspaceLogs(ctx, "staging", []probe.K8sTarget{{Deployment: "pay-api"}}, 60, 100, "", false)
			},
		}
	}

	buildLoki := func(t *testing.T) providerHarness {
		t.Helper()
		var seenMode string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch seenMode {
			case "err":
				w.WriteHeader(http.StatusBadGateway)
			case "zero":
				_, _ = w.Write([]byte(`{"status":"success","data":{"result":[]}}`))
			case "huge":
				b, _ := json.Marshal(map[string]any{
					"status": "success",
					"data": map[string]any{
						"result": []map[string]any{{
							"stream": map[string]string{"pod": "pay-api-7f9b8c7d6-abcde"},
							"values": [][]string{{"1766451600000000000", hugeUTF8}},
						}},
					},
				})
				_, _ = w.Write(b)
			default:
				// Return DESC order (newer first) like real Loki BACKWARD queries.
				q := r.URL.Query().Get("query")
				if strings.Contains(q, "Inquiry") && !strings.Contains(q, `Inquiry.*Payment`) {
					t.Errorf("loki expected wildcard regex Inquiry.*Payment, got %q", q)
				}
				b, _ := json.Marshal(map[string]any{
					"status": "success",
					"data": map[string]any{
						"result": []map[string]any{{
							"stream": map[string]string{"pod": "pay-api-7f9b8c7d6-abcde"},
							"values": [][]string{
								{"1766451720000000000", ansiNewer},
								{"1766451660000000000", ansiOlder},
							},
						}},
					},
				})
				_, _ = w.Write(b)
			}
		}))
		t.Cleanup(srv.Close)
		c := NewLokiClient(config.EnvProfile{LokiURL: srv.URL})
		return providerHarness{
			name: "loki",
			query: func(ctx context.Context, grep string) ([]probe.LogEntry, error) {
				seenMode = "ok"
				return c.Query(ctx, "staging", grep, []string{"pay-api"}, 60, 50)
			},
			queryErr: func(ctx context.Context) error {
				seenMode = "err"
				_, err := c.Query(ctx, "staging", "Inquiry", []string{"pay-api"}, 60, 50)
				return err
			},
			queryZero: func(ctx context.Context) ([]probe.LogEntry, error) {
				seenMode = "zero"
				return c.Query(ctx, "staging", "nonexistent", []string{"pay-api"}, 60, 50)
			},
			queryHuge: func(ctx context.Context) ([]probe.LogEntry, error) {
				seenMode = "huge"
				return c.Query(ctx, "staging", "", []string{"pay-api"}, 60, 50)
			},
		}
	}

	buildKibana := func(t *testing.T) providerHarness {
		t.Helper()
		var seenMode string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch seenMode {
			case "err":
				w.WriteHeader(http.StatusBadGateway)
			case "zero":
				_, _ = w.Write([]byte(`{"_shards":{"total":1},"hits":{"hits":[]}}`))
			case "huge":
				b, _ := json.Marshal(map[string]any{
					"_shards": map[string]int{"total": 1},
					"hits": map[string]any{
						"hits": []map[string]any{{
							"_index": "logs-pay-api",
							"_source": map[string]any{
								"@timestamp": "2026-12-23T01:00:00Z",
								"pod_name":   "pay-api-7f9b8c7d6-abcde",
								"message":    hugeUTF8,
							},
						}},
					},
				})
				_, _ = w.Write(b)
			default:
				// Return DESC order (newer first) like real Elasticsearch sort desc.
				b, _ := json.Marshal(map[string]any{
					"_shards": map[string]int{"total": 1},
					"hits": map[string]any{
						"hits": []map[string]any{
							{
								"_index": "logs-pay-api",
								"_source": map[string]any{
									"@timestamp": "2026-12-23T01:02:00Z",
									"pod_name":   "pay-api-7f9b8c7d6-abcde",
									"message":    ansiNewer,
								},
							},
							{
								"_index": "logs-pay-api",
								"_source": map[string]any{
									"@timestamp": "2026-12-23T01:01:00Z",
									"pod_name":   "pay-api-7f9b8c7d6-abcde",
									"message":    ansiOlder,
								},
							},
						},
					},
				})
				_, _ = w.Write(b)
			}
		}))
		t.Cleanup(srv.Close)
		c := NewKibanaClient(config.EnvProfile{ElasticURL: srv.URL, ElasticIndex: "logs-*"})
		return providerHarness{
			name: "kibana",
			query: func(ctx context.Context, grep string) ([]probe.LogEntry, error) {
				seenMode = "ok"
				return c.Query(ctx, grep, []string{"pay-api"}, 60, 50)
			},
			queryErr: func(ctx context.Context) error {
				seenMode = "err"
				_, err := c.Query(ctx, "Inquiry", []string{"pay-api"}, 60, 50)
				return err
			},
			queryZero: func(ctx context.Context) ([]probe.LogEntry, error) {
				seenMode = "zero"
				return c.Query(ctx, "nonexistent", []string{"pay-api"}, 60, 50)
			},
			queryHuge: func(ctx context.Context) ([]probe.LogEntry, error) {
				seenMode = "huge"
				return c.Query(ctx, "", []string{"pay-api"}, 60, 50)
			},
		}
	}

	buildHyperDX := func(t *testing.T) providerHarness {
		t.Helper()
		var seenMode string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch seenMode {
			case "err":
				w.WriteHeader(http.StatusBadGateway)
			case "zero":
				_, _ = w.Write([]byte(`{"data":[]}`))
			case "huge":
				b, _ := json.Marshal(map[string]any{
					"data": []map[string]any{{
						"timestamp": "2026-12-23T01:00:00Z",
						"pod_name":  "pay-api-7f9b8c7d6-abcde",
						"message":   hugeUTF8,
					}},
				})
				_, _ = w.Write(b)
			default:
				// Return DESC order (newer first) like ClickHouse ORDER BY timestamp DESC.
				b, _ := json.Marshal(map[string]any{
					"data": []map[string]any{
						{
							"timestamp": "2026-12-23T01:02:00Z",
							"pod_name":  "pay-api-7f9b8c7d6-abcde",
							"message":   ansiNewer,
						},
						{
							"timestamp": "2026-12-23T01:01:00Z",
							"pod_name":  "pay-api-7f9b8c7d6-abcde",
							"message":   ansiOlder,
						},
					},
				})
				_, _ = w.Write(b)
			}
		}))
		t.Cleanup(srv.Close)
		c := NewHyperDXClient(config.EnvProfile{ClickHouseURL: srv.URL})
		return providerHarness{
			name: "hyperdx",
			query: func(ctx context.Context, grep string) ([]probe.LogEntry, error) {
				seenMode = "ok"
				entries, _, err := c.Query(ctx, "staging", grep, []string{"pay-api"}, 60, 50)
				return entries, err
			},
			queryErr: func(ctx context.Context) error {
				seenMode = "err"
				_, _, err := c.Query(ctx, "staging", "Inquiry", []string{"pay-api"}, 60, 50)
				return err
			},
			queryZero: func(ctx context.Context) ([]probe.LogEntry, error) {
				seenMode = "zero"
				entries, _, err := c.Query(ctx, "staging", "nonexistent", []string{"pay-api"}, 60, 50)
				return entries, err
			},
			queryHuge: func(ctx context.Context) ([]probe.LogEntry, error) {
				seenMode = "huge"
				entries, _, err := c.Query(ctx, "staging", "", []string{"pay-api"}, 60, 50)
				return entries, err
			},
		}
	}

	harnesses := []providerHarness{buildK8s(t), buildLoki(t), buildKibana(t), buildHyperDX(t)}
	for _, h := range harnesses {
		t.Run(h.name, func(t *testing.T) {
			// Invariants 1-5: ASC order, wildcard+OR grep, ANSI stripped, secrets redacted, App/Level/TraceID normalized.
			entries, err := h.query(context.Background(), `Inquiry.*Payment|Timeout.+504`)
			if err != nil {
				t.Fatalf("%s query failed: %v", h.name, err)
			}
			if len(entries) != 2 {
				t.Fatalf("%s expected 2 entries, got %d: %+v", h.name, len(entries), entries)
			}
			if !strings.Contains(entries[0].Message, "Inquiry Payment") || !strings.Contains(entries[1].Message, "Timeout 504") {
				t.Fatalf("%s expected ASC chronological order (older then newer), got %+v", h.name, entries)
			}
			for i, e := range entries {
				if strings.Contains(e.Message, "\x1b[") {
					t.Fatalf("%s entry[%d] leaked ANSI escape: %q", h.name, i, e.Message)
				}
				if strings.Contains(e.Message, "dXNlcjpzZWNyZXQ=") || strings.Contains(e.Message, "supersecretvalue123456") {
					t.Fatalf("%s entry[%d] leaked secret: %q", h.name, i, e.Message)
				}
				if e.App == "" || e.Level == "" || e.TraceID == "" {
					t.Fatalf("%s entry[%d] missing normalized fields (App=%q Level=%q TraceID=%q)", h.name, i, e.App, e.Level, e.TraceID)
				}
			}

			// Invariant 6: empty vs error semantics.
			zero, err := h.queryZero(context.Background())
			if err != nil || len(zero) != 0 {
				t.Fatalf("%s zero query expected (0, nil), got (%d, %v)", h.name, len(zero), err)
			}
			if err := h.queryErr(context.Background()); err == nil {
				t.Fatalf("%s expected error on HTTP 502, got nil", h.name)
			}

			// Invariant 7: UTF-8 safe truncation under maxProviderLogChars.
			huge, err := h.queryHuge(context.Background())
			if err != nil || len(huge) == 0 {
				t.Fatalf("%s huge query failed: len=%d err=%v", h.name, len(huge), err)
			}
			if !utf8.ValidString(huge[0].Message) {
				t.Fatalf("%s huge log truncation corrupted UTF-8", h.name)
			}
			if utf8.RuneCountInString(huge[0].Message) > maxProviderLogChars+3 {
				t.Fatalf("%s huge log exceeded rune ceiling: %d", h.name, utf8.RuneCountInString(huge[0].Message))
			}
		})
	}
}
