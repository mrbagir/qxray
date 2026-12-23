package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
)

func TestK8sAutoReloginOn401(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "nonexistent"))
	var authCalls atomic.Int32
	var srvURL string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(map[string]string{"authorization_endpoint": srvURL + "/oauth/authorize"})
		case "/oauth/authorize":
			authCalls.Add(1)
			u, p, ok := r.BasicAuth()
			if !ok || u != "svc_user" || p != "secret123" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Location", srvURL+"/oauth/token/implicit#access_token=fresh_token_123&expires_in=86400")
			w.WriteHeader(http.StatusFound)
		case "/apis/apps/v1/namespaces/dev/deployments":
			if r.Header.Get("Authorization") != "Bearer fresh_token_123" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"order-api"},"spec":{"replicas":1},"status":{"readyReplicas":1}}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	client := NewK8sClient(config.EnvProfile{
		Name:         "dev",
		K8SServer:    srv.URL,
		K8SToken:     "expired_token",
		K8SUser:      "svc_user",
		K8SPassword:  "secret123",
		K8SNamespace: "dev",
	})

	deploys, err := client.ListDeployments(context.Background(), "dev", nil, nil)
	if err != nil {
		t.Fatalf("expected auto re-login to succeed, got error: %v", err)
	}
	if len(deploys) != 1 || deploys[0].Name != "order-api" {
		t.Fatalf("unexpected deployments: %+v", deploys)
	}
	if authCalls.Load() != 1 || client.getToken() != "fresh_token_123" {
		t.Fatalf("expected 1 OAuth call and refreshed token, got calls=%d tok=%q", authCalls.Load(), client.getToken())
	}
}

func TestK8sLoadsKubeconfigNamespace(t *testing.T) {
	kcPath := filepath.Join(t.TempDir(), "kubeconfig")
	kcYAML := `
current-context: staging-ctx
contexts:
  - name: staging-ctx
    context:
      cluster: staging-cluster
      user: staging-user
      namespace: payments-staging
clusters:
  - name: staging-cluster
    cluster:
      server: https://k8s.staging.local:6443
users:
  - name: staging-user
    user:
      token: kc-tok-1
`
	if err := os.WriteFile(kcPath, []byte(kcYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kcPath)

	srv, ns := DetectKubeInfo()
	if srv != "https://k8s.staging.local:6443" || ns != "payments-staging" {
		t.Fatalf("DetectKubeInfo = (%q, %q), want (https://k8s.staging.local:6443, payments-staging)", srv, ns)
	}

	client := NewK8sClient(config.EnvProfile{Name: "staging"})
	if !client.Configured() || client.Namespace() != "payments-staging" {
		t.Fatalf("expected kubeconfig auto-discovery configured with ns=payments-staging, got configured=%v ns=%q", client.Configured(), client.Namespace())
	}

	// Isolated prod must NOT inherit default kubeconfig unless K8S_CONTEXT is explicitly set.
	prodClient := NewK8sClient(config.EnvProfile{Name: "prod", Isolated: true})
	if prodClient.Configured() {
		t.Fatal("expected isolated prod client not to inherit kubeconfig")
	}
}

func TestHyperDXPersonalAPIKeyAndSourceDiscovery(t *testing.T) {
	var seenAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/api/v2/sources":
			w.WriteHeader(http.StatusNotFound)
		case "/api/api/v2/sources":
			_, _ = w.Write([]byte(`{"data":[{"id":"src-log-1","kind":"log","from":{"databaseName":"logs","tableName":"app_logs"}}]}`))
		case "/api/api/v2/search":
			_, _ = w.Write([]byte(`{"data":[{"timestamp":"2026-01-01T00:00:00Z","app":"order-api","namespace":"dev","log":"{\"level\":\"ERROR\",\"trace_id\":\"trc-1\",\"message\":\"timeout\"}"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewHyperDXClient(config.EnvProfile{
		Name:          "dev",
		HyperDXURL:    srv.URL,
		HyperDXAPIKey: "hdx-pat-secret",
	})
	entries, prov, err := client.Query(context.Background(), "dev", "timeout", nil, 30, 10)
	if err != nil {
		t.Fatalf("HyperDX Query failed: %v", err)
	}
	if prov != "hyperdx:api" || seenAuth != "Bearer hdx-pat-secret" || len(entries) != 1 || entries[0].TraceID != "trc-1" {
		t.Fatalf("unexpected HyperDX result: prov=%q auth=%q entries=%+v", prov, seenAuth, entries)
	}
}

func TestK8sFallbackOrderAndSessionCache(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))

	var consoleLoginHits, k8sProxyHits atomic.Int32
	consoleSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/auth/login":
			_, _ = w.Write([]byte(`<a href="/login?idp=LDAP+Login">LDAP Login</a><a href="/login?idp=Local+Login">Local Login</a>`))
		case r.URL.Path == "/login" && r.Method == http.MethodGet:
			idp := r.URL.Query().Get("idp")
			_, _ = w.Write([]byte(`<form action="/login?idp=` + url.QueryEscape(idp) + `" method="post"><input name="csrf" value="abc"></form>`))
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			consoleLoginHits.Add(1)
			_ = r.ParseForm()
			if r.URL.Query().Get("idp") == "Local Login" && r.FormValue("username") == "svc_local" && r.FormValue("password") == "localpass" {
				http.SetCookie(w, &http.Cookie{Name: "openshift-session-token", Value: "sess_ok", Path: "/"})
				http.Redirect(w, r, "/", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/":
			_, _ = w.Write([]byte("ok"))
		case strings.HasPrefix(r.URL.Path, "/api/kubernetes/"):
			k8sProxyHits.Add(1)
			ck, err := r.Cookie("openshift-session-token")
			if err != nil || ck.Value != "sess_ok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"billing-api"},"spec":{"replicas":1},"status":{"readyReplicas":1}}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer consoleSrv.Close()

	// Native server rejects all auth so client falls through primary native -> primary console -> fallback console.
	nativeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer nativeSrv.Close()

	profile := config.EnvProfile{
		Name:                "staging",
		ConfigDir:           cfgDir,
		K8SServer:           nativeSrv.URL,
		K8SConsoleURL:       consoleSrv.URL,
		K8SNamespace:        "staging",
		K8SUser:             "10001",
		K8SPassword:         "badpass",
		K8SIDP:              "LDAP Login",
		K8SFallbackUser:     "svc_local",
		K8SFallbackPassword: "localpass",
		K8SFallbackIDP:      "Local Login",
	}

	c1 := NewK8sClient(profile)
	deploys, err := c1.ListDeployments(context.Background(), "staging", nil, nil)
	if err != nil || len(deploys) != 1 || c1.ActiveRoute() != "console:fallback" {
		t.Fatalf("expected console:fallback success, err=%v route=%q deploys=%+v", err, c1.ActiveRoute(), deploys)
	}
	loginsAfterFirst := consoleLoginHits.Load()

	// Second client reuses cached session without re-logging in.
	c2 := NewK8sClient(profile)
	if _, err := c2.ListDeployments(context.Background(), "staging", nil, nil); err != nil {
		t.Fatalf("warm cached session failed: %v", err)
	}
	if consoleLoginHits.Load() != loginsAfterFirst || k8sProxyHits.Load() < 2 {
		t.Fatalf("expected cached session reused without extra login (logins=%d->%d, proxyHits=%d)", loginsAfterFirst, consoleLoginHits.Load(), k8sProxyHits.Load())
	}
}

func TestK8sFetchPodLogsSupportsRegexAndBREAlternation(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("2026-01-01T10:00:00Z INFO unrelated line 0\n" +
			"2026-01-01T10:00:01Z INFO unrelated line 1\n" +
			"2026-01-01T10:00:02Z INFO unrelated line 2\n" +
			"2026-01-01T10:00:03Z INFO unrelated line 3\n" +
			"2026-01-01T10:00:04Z INFO payment timeout\n" +
			"2026-01-01T10:00:05Z INFO upstream refused\n"))
	}))
	defer srv.Close()

	c := NewK8sClient(config.EnvProfile{Name: "dev", K8SServer: srv.URL, K8SToken: "tok", K8SNamespace: "dev"})
	entries, err := c.FetchPodLogs(context.Background(), "dev", "order-api-1", "app", 60, 100, `timeout\|refused`, false)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 matched log entries, err=%v got=%+v", err, entries)
	}
}

func TestConvertMySQLPlaceholders(t *testing.T) {
	got, gotArgs, err := convertMySQLPlaceholders("SELECT * FROM orders WHERE id = $1 AND user_id = $2 LIMIT 5", []any{10, 20})
	want := "SELECT * FROM orders WHERE id = ? AND user_id = ? LIMIT 5"
	if err != nil || got != want || len(gotArgs) != 2 || gotArgs[0] != 10 || gotArgs[1] != 20 {
		t.Fatalf("got=%q args=%v err=%v, want=%q", got, gotArgs, err, want)
	}
	repSQL, repArgs, err := convertMySQLPlaceholders("SELECT '$100' AS tag FROM orders WHERE id = $1 OR ref = $1 AND status = $2", []any{"abc", "FAILED"})
	wantRep := "SELECT '$100' AS tag FROM orders WHERE id = ? OR ref = ? AND status = ?"
	if err != nil || repSQL != wantRep || len(repArgs) != 3 || repArgs[0] != "abc" || repArgs[1] != "abc" || repArgs[2] != "FAILED" {
		t.Fatalf("repeated placeholder failed: sql=%q args=%v err=%v", repSQL, repArgs, err)
	}
	if _, _, err := convertMySQLPlaceholders("SELECT * FROM orders WHERE id = $2", []any{10}); err == nil {
		t.Fatalf("expected out-of-range placeholder error")
	}
	native := "SELECT * FROM orders WHERE id = ?"
	nSQL, nArgs, err := convertMySQLPlaceholders(native, []any{10})
	if err != nil || nSQL != native || len(nArgs) != 1 {
		t.Fatalf("expected native ? query unchanged, got=%q args=%v err=%v", nSQL, nArgs, err)
	}
}

func TestNormalizeDBValueRedactsJSONTextAndArrays(t *testing.T) {
	in := `{"Authorization":["Basic dXNlcjpzZWNyZXQ="],"api_key":["SECRET_K1"],"status":"ok"}`
	out, ok := normalizeDBValue(in).(string)
	if !ok {
		t.Fatalf("expected string result, got %T", normalizeDBValue(in))
	}
	if strings.Contains(out, "dXNlcjpzZWNyZXQ=") || strings.Contains(out, "SECRET_K1") {
		t.Fatalf("secret leaked in normalizeDBValue string JSON: %s", out)
	}
	if !strings.Contains(out, `"status":"ok"`) {
		t.Fatalf("safe field altered: %s", out)
	}
}

func TestBroadLogSearchDoesNotMaskAggregatorFailureWithEmptyK8sFallback(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	lokiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusGatewayTimeout)
	}))
	defer lokiSrv.Close()

	k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/pods") {
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"pod-1"},"spec":{"containers":[{"name":"app"}]},"status":{"phase":"Running","containerStatuses":[{"ready":true}]}}]}`))
			return
		}
		_, _ = w.Write([]byte("2026-01-01T00:00:00Z INFO unrelated line\n"))
	}))
	defer k8sSrv.Close()

	ch := NewChain(config.EnvProfile{
		Name:         "staging",
		LokiURL:      lokiSrv.URL,
		K8SServer:    k8sSrv.URL,
		K8SToken:     "tok",
		K8SNamespace: "staging",
	})
	if _, _, err := ch.BroadLogSearch(context.Background(), "staging", "trc-missing", nil, 60, 20); err == nil {
		t.Fatal("expected error surfacing Loki 504 instead of empty K8s sample")
	}
	_ = probe.SeverityOK
}

func TestK8sCircuitBreakerWithoutConsoleCreds(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	// Start and immediately close a server so dials fail fast with connection refused.
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	c := NewK8sClient(config.EnvProfile{
		Name:          "dev",
		K8SServer:     deadURL,
		K8SConsoleURL: "https://console.example.local", // set/derived, but NO user/password creds
		K8SToken:      "tok-only",
		K8SNamespace:  "dev",
	})

	if _, err := c.ListDeployments(context.Background(), "dev", nil, nil); err == nil {
		t.Fatal("expected first call to fail")
	}
	if c.unreachableErr == nil {
		t.Fatal("expected circuit breaker unreachableErr set when no console credentials exist")
	}
	start := time.Now()
	if _, err := c.ListPods(context.Background(), "dev", nil); err == nil {
		t.Fatal("expected second call short-circuited with error")
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatalf("expected immediate short-circuit, took %v", time.Since(start))
	}
}

func TestCoercePostgresArgOnEncodeErr(t *testing.T) {
	t.Run("int64_to_text_oid25", func(t *testing.T) {
		err := errors.New("failed to encode args[1]: unable to encode 1801501238157 into text format for text (OID 25): cannot find encode plan")
		next, ok := coercePostgresArgOnEncodeErr(err, []any{int64(1), int64(1801501238157)})
		if !ok || next[1] != "1801501238157" || next[0] != int64(1) {
			t.Fatalf("expected args[1] coerced to string, got ok=%v next=%#v", ok, next)
		}
	})
	t.Run("string_to_int8_oid20", func(t *testing.T) {
		err := errors.New("failed to encode args[0]: unable to encode \"42001\" into binary format for int8 (OID 20)")
		next, ok := coercePostgresArgOnEncodeErr(err, []any{"42001"})
		if !ok || next[0] != int64(42001) {
			t.Fatalf("expected args[0] coerced to int64, got ok=%v next=%#v", ok, next)
		}
	})
	t.Run("unrelated_error_returns_false", func(t *testing.T) {
		if _, ok := coercePostgresArgOnEncodeErr(errors.New("relation does not exist"), []any{int64(1)}); ok {
			t.Fatal("expected false for unrelated error")
		}
	})
}

func TestBroadLogSearchAutoFallbacksOnEmptyMatch(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	lokiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"success","data":{"result":[]}}`))
	}))
	defer lokiSrv.Close()

	esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"hits":{"hits":[{"_index":"app-staging-2026","_source":{"@timestamp":"2026-12-19T00:00:00Z","message":"ERROR trace-hit-123 failed"}}]}}`))
	}))
	defer esSrv.Close()

	t.Run("falls_back_when_first_provider_returns_zero", func(t *testing.T) {
		ch := NewChain(config.EnvProfile{
			Name:       "staging",
			LokiURL:    lokiSrv.URL,
			ElasticURL: esSrv.URL,
		})
		entries, prov, err := ch.BroadLogSearch(context.Background(), "staging", "trace-hit-123", nil, 60, 20)
		if err != nil {
			t.Fatalf("BroadLogSearch error: %v", err)
		}
		if prov != "elastic:logs" || len(entries) != 1 {
			t.Fatalf("expected fallback to elastic:logs with 1 entry, got prov=%q len=%d", prov, len(entries))
		}
	})

	t.Run("respects_explicit_log_provider_override", func(t *testing.T) {
		ch := NewChain(config.EnvProfile{
			Name:               "staging",
			LokiURL:            lokiSrv.URL,
			ElasticURL:         esSrv.URL,
			PreferredLogSource: "loki",
		})
		entries, prov, err := ch.BroadLogSearch(context.Background(), "staging", "trace-hit-123", nil, 60, 20)
		if err != nil {
			t.Fatalf("BroadLogSearch error: %v", err)
		}
		if prov != "loki:logs" || len(entries) != 0 {
			t.Fatalf("expected explicit loki:logs with 0 entries, got prov=%q len=%d", prov, len(entries))
		}
	})
}

func TestFormatPodAge(t *testing.T) {
	now := time.Now().UTC()
	if got := formatPodAge(now.Add(-35 * time.Second).Format(time.RFC3339)); !strings.HasSuffix(got, "s") {
		t.Fatalf("expected seconds suffix, got %q", got)
	}
	if got := formatPodAge(now.Add(-5 * time.Minute).Format(time.RFC3339)); got != "5m" {
		t.Fatalf("expected 5m, got %q", got)
	}
	if got := formatPodAge(now.Add(-72 * time.Hour).Format(time.RFC3339)); got != "3d" {
		t.Fatalf("expected 3d, got %q", got)
	}
	if got := formatPodAge("not-a-timestamp"); got != "" {
		t.Fatalf("expected empty string on invalid timestamp, got %q", got)
	}
}

func TestK8sFetchPodLogsAppliesUniformSafetyCeiling(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	midBody := `{"msg":"inquiryNPWP","payload":"` + strings.Repeat("x", 1500) + `","inquiryId":"INQ-777"}`
	hugeBody := strings.Repeat("z", maxProviderLogChars+500)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("2026-12-19T07:00:00Z " + midBody + "\n2026-12-19T07:00:01Z " + hugeBody + "\n"))
	}))
	defer srv.Close()

	c := NewK8sClient(config.EnvProfile{Name: "staging", K8SServer: srv.URL, K8SToken: "tok", K8SNamespace: "staging"})
	entries, err := c.FetchPodLogs(context.Background(), "staging", "app-1", "", 600, 100, "", false)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 entries, got len=%d err=%v", len(entries), err)
	}
	if !strings.Contains(entries[0].Message, "INQ-777") {
		t.Fatalf("expected provider to preserve full JSON payload below safety ceiling, got len=%d", len(entries[0].Message))
	}
	if len(entries[1].Message) != maxProviderLogChars+3 {
		t.Fatalf("expected oversized line capped at safety ceiling %d+3, got %d", maxProviderLogChars, len(entries[1].Message))
	}
}

func TestDetectLogLevelAndExtractTraceIDAcrossStyles(t *testing.T) {
	levelCases := []struct {
		name string
		line string
		want string
	}{
		{"slog_logfmt_error", `time=2026-12-19T07:00:00Z level=error msg="db down"`, "ERROR"},
		{"logrus_lvl_err", `lvl=err msg="timeout"`, "ERROR"},
		{"pino_numeric_50", `{"level":50,"time":1700000,"msg":"crash"}`, "ERROR"},
		{"pino_numeric_40", `{"level":40,"time":1700000,"msg":"slow"}`, "WARN"},
		{"pino_numeric_30_info", `{"level":30,"msg":"checking ERROR threshold"}`, "INFO"},
		{"gcp_otel_severity", `{"severityText":"ERROR","body":"failed"}`, "ERROR"},
		{"java_bracket_error", `2026-12-19 10:00:00 [ERROR] OrderController - NPE`, "ERROR"},
		{"python_colon_warning", `WARNING:urllib3.connectionpool:Retrying`, "WARN"},
		{"ansi_colored_error", "\x1b[31mERROR\x1b[0m failed to connect", "ERROR"},
		{"go_panic_prefix", `panic: runtime error: nil pointer dereference`, "ERROR"},
		{"false_positive_no_error", `2026-12-19 10:00:00 INFO completed with no error in 4ms`, "INFO"},
		{"false_positive_json_info", `{"level":"info","error":null,"msg":"ok"}`, "INFO"},
	}
	for _, tc := range levelCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := detectLogLevel(tc.line); got != tc.want {
				t.Fatalf("detectLogLevel(%q) = %q, want %q", tc.line, got, tc.want)
			}
		})
	}

	traceCases := []struct {
		name string
		line string
		want string
	}{
		{"json_snake_case", `{"trace_id":"trc-snake-1"}`, "trc-snake-1"},
		{"json_camel_case", `{"correlationId":"corr-camel-2"}`, "corr-camel-2"},
		{"json_nested_otel", `{"trace":{"id":"4bf92f3577b34da6"}}`, "4bf92f3577b34da6"},
		{"logfmt_x_request_id", `level=info x-request-id=req-logfmt-9 msg=ok`, "req-logfmt-9"},
		{"null_skipped_to_next_id", `{"trace_id":"null","requestId":"req-real-7"}`, "req-real-7"},
	}
	for _, tc := range traceCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractTraceID(tc.line); got != tc.want {
				t.Fatalf("extractTraceID(%q) = %q, want %q", tc.line, got, tc.want)
			}
		})
	}
}

func TestK8sFetchPodLogsPreservesMultilineStackTraceAndStripsANSI(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	body := strings.Join([]string{
		"2026-12-19T07:00:00Z INFO startup complete",
		"2026-12-19T07:00:00Z INFO listening on :8080",
		"2026-12-19T07:00:00Z INFO ready",
		"2026-12-19T07:00:01Z \x1b[31m[ERROR]\x1b[0m order-999 NullPointerException",
		"2026-12-19T07:00:01Z \tat com.example.OrderService.charge(OrderService.java:42)",
		"2026-12-19T07:00:01Z Caused by: java.io.IOException: connection reset",
		"2026-12-19T07:00:02Z INFO next unrelated request",
	}, "\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	c := NewK8sClient(config.EnvProfile{Name: "staging", K8SServer: srv.URL, K8SToken: "tok", K8SNamespace: "staging"})
	entries, err := c.FetchPodLogs(context.Background(), "staging", "app-1", "", 600, 100, "order-999", false)
	if err != nil {
		t.Fatalf("FetchPodLogs failed: %v", err)
	}
	var joined []string
	var errEntry probe.LogEntry
	for _, e := range entries {
		if e.Timestamp == "" || strings.HasPrefix(e.Message, "2026-12-21T") {
			t.Fatalf("expected bare-timestamp blank line skipped, got ghost entry: %+v", e)
		}
		joined = append(joined, e.Message)
		if strings.Contains(e.Message, "order-999") {
			errEntry = e
		}
	}
	allText := strings.Join(joined, "\n")
	if strings.Contains(errEntry.Message, "\x1b[") || errEntry.Level != "ERROR" {
		t.Fatalf("expected ANSI stripped and ERROR level, got %+v", errEntry)
	}
	if !strings.Contains(allText, "OrderService.java:42") || !strings.Contains(allText, "Caused by:") {
		t.Fatalf("expected multiline stack trace lines preserved, got:\n%s", allText)
	}
	if strings.Contains(allText, "next unrelated request") {
		t.Fatalf("expected post-stacktrace unrelated line excluded, got:\n%s", allText)
	}
}

func TestK8sCrashReasonEventsAndEmptyEndpoints(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	now := time.Now().UTC().Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/pods"):
			_, _ = w.Write([]byte(`{"items":[
				{"metadata":{"name":"pay-api-1"},"spec":{"containers":[{"name":"app"}]},"status":{
					"phase":"Running","startTime":"` + now + `",
					"containerStatuses":[{"name":"app","ready":false,"restartCount":3,
						"state":{"waiting":{"reason":"CrashLoopBackOff","message":"back-off 5m0s restarting failed container"}},
						"lastState":{"terminated":{"reason":"OOMKilled","exitCode":137}}
					}]
				}},
				{"metadata":{"name":"pay-init-1"},"spec":{"containers":[{"name":"app"}]},"status":{
					"phase":"Pending","startTime":"` + now + `",
					"initContainerStatuses":[{"name":"migrate","ready":false,"restartCount":1,
						"state":{"waiting":{"reason":"ImagePullBackOff","message":"pull access denied"}}
					}]
				}}
			]}`))
		case strings.Contains(r.URL.Path, "/events"):
			_, _ = w.Write([]byte(`{"items":[
				{"involvedObject":{"kind":"Pod","name":"pay-api-1"},"reason":"BackOff","message":"Back-off restarting","count":4,"lastTimestamp":"` + now + `"},
				{"involvedObject":{"kind":"Pod","name":"unrelated-9"},"reason":"Unhealthy","message":"probe failed","count":2,"lastTimestamp":"` + now + `"}
			]}`))
		case strings.HasSuffix(r.URL.Path, "/endpoints"):
			_, _ = w.Write([]byte(`{"items":[
				{"metadata":{"name":"pay-api"},"subsets":[]},
				{"metadata":{"name":"pay-healthy"},"subsets":[{"addresses":[{"ip":"10.0.0.5"}]}]}
			]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := NewK8sClient(config.EnvProfile{Name: "staging", K8SServer: srv.URL, K8SToken: "tok", K8SNamespace: "staging"})
	pods, err := c.ListPods(context.Background(), "staging", []string{"pay"})
	if err != nil || len(pods) != 2 {
		t.Fatalf("ListPods got len=%d err=%v", len(pods), err)
	}
	if pods[0].Reason != "CrashLoopBackOff" || pods[0].LastTerminated != "OOMKilled (exit 137)" {
		t.Fatalf("unexpected crash reason/lastTerminated: %+v", pods[0])
	}
	if pods[1].Reason != "Init:ImagePullBackOff" {
		t.Fatalf("expected Init:ImagePullBackOff, got %+v", pods[1])
	}

	evs, err := c.ListWarningEvents(context.Background(), "staging", []string{"pay"})
	if err != nil || len(evs) != 1 || evs[0].Object != "Pod/pay-api-1" || evs[0].Reason != "BackOff" {
		t.Fatalf("unexpected warning events: %+v err=%v", evs, err)
	}

	empty, err := c.ListEmptyEndpoints(context.Background(), "staging", []string{"pay"})
	if err != nil || !slices.Equal(empty, []string{"pay-api"}) {
		t.Fatalf("expected empty endpoint [pay-api], got %v err=%v", empty, err)
	}
}

func TestK8sFetchPodLogsCorrelatesForwardAndRejectsStalePriorRequest(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	body := strings.Join([]string{
		// Previous request 10 seconds earlier — must NOT be pulled in.
		`2026-12-21T07:51:21.581Z {"level":"info","message":"resBody: inquiryId=OLD-3036"}`,
		`2026-12-21T07:51:21.582Z {"level":"error","message":"Request failed with response code:89 OLD-3036"}`,
		`2026-12-21T07:51:21.583Z time="2026-12-21T07:51:21Z" level=info msg="finished RPC" duration=125ms`,
		// Matched request starts 10s later (index 3); real error happens 7 lines later (index 10).
		`2026-12-21T07:51:31.706Z time="2026-12-21T07:51:31Z" level=info msg="ctx.WithValue(process_id, a96e24c7-1e35-49e4-ad74-a8025b0c2ce5)"`,
		`2026-12-21T07:51:31.707Z level=info msg="step 2"`,
		`2026-12-21T07:51:31.708Z level=info msg="step 3"`,
		`2026-12-21T07:51:31.709Z level=info msg="step 4"`,
		`2026-12-21T07:51:31.714Z {"level":"info","message":"payload externalId=NEW-0007"}`,
		`2026-12-21T07:51:31.802Z {"level":"info","message":"resBody: inquiryId=NEW-3037 Downstream Adapter Disabled"}`,
		`2026-12-21T07:51:31.802Z `,
		`2026-12-21T07:51:31.802Z {"level":"info","message":"respUpstream: inquiry_id=NEW-3037"}`,
		`2026-12-21T07:51:31.802Z {"level":"error","message":"Request failed with response code:89 NEW-3037"}`,
		`2026-12-21T07:51:31.803Z time="2026-12-21T07:51:31Z" level=info msg="finished RPC" duration=96ms`,
		// Next request with a different process_id 4s later — must NOT be pulled in.
		`2026-12-21T07:51:35.900Z time="2026-12-21T07:51:35Z" level=info msg="ctx.WithValue(process_id, 11111111-2222-3333-4444-555555555555)"`,
		`2026-12-21T07:51:35.950Z {"level":"error","message":"Request failed NEXT-3038"}`,
	}, "\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	c := NewK8sClient(config.EnvProfile{Name: "staging", K8SServer: srv.URL, K8SToken: "tok", K8SNamespace: "staging"})
	entries, err := c.FetchPodLogs(context.Background(), "staging", "billing-api-1", "", 600, 100, "a96e24c7-1e35-49e4-ad74-a8025b0c2ce5", false)
	if err != nil {
		t.Fatalf("FetchPodLogs failed: %v", err)
	}
	var joined []string
	var matchedTrace string
	for _, e := range entries {
		if e.Timestamp == "" || strings.HasPrefix(e.Message, "2026-12-21T") {
			t.Fatalf("expected bare-timestamp blank line skipped, got ghost entry: %+v", e)
		}
		joined = append(joined, e.Message)
		if e.TraceID != "" {
			matchedTrace = e.TraceID
		}
	}
	all := strings.Join(joined, "\n")
	if matchedTrace != "a96e24c7-1e35-49e4-ad74-a8025b0c2ce5" {
		t.Fatalf("expected WithValue process_id extracted, got %q", matchedTrace)
	}
	if !strings.Contains(all, "NEW-3037") || !strings.Contains(all, "duration=96ms") {
		t.Fatalf("expected forward request error NEW-3037 and finished RPC included, got:\n%s", all)
	}
	if strings.Contains(all, "OLD-3036") || strings.Contains(all, "NEXT-3038") {
		t.Fatalf("expected stale prior (OLD-3036) and subsequent (NEXT-3038) requests excluded, got:\n%s", all)
	}
}

func TestHyperDXDoctorReportsZeroRecentLogs(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/sources":
			_, _ = w.Write([]byte(`{"data":[{"id":"src-1","name":"cluster-dev-logs","kind":"log"}]}`))
		case "/api/v2/search":
			_, _ = w.Write([]byte(`{"data":[],"rows":0}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ch := NewChain(config.EnvProfile{
		Name:          "staging",
		K8SNamespace:  "app-staging",
		HyperDXURL:    srv.URL,
		HyperDXAPIKey: "pat-key",
	})
	checks := ch.Doctor(context.Background())
	for _, ck := range checks {
		if ck.Name == "hyperdx:logs" {
			if !ck.Reachable || !strings.Contains(ck.Detail, `0 logs in last 60m for ns app-staging, source="cluster-dev-logs"`) {
				t.Fatalf("unexpected hyperdx doctor check: %+v", ck)
			}
			return
		}
	}
	t.Fatal("hyperdx:logs check not found")
}

func TestChainDiscoverFiltersDeploymentsAndQueues(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"items":[
			{"metadata":{"name":"auth-api"},"spec":{"replicas":1},"status":{"readyReplicas":1}},
			{"metadata":{"name":"billing-gateway"},"spec":{"replicas":1},"status":{"readyReplicas":1}},
			{"metadata":{"name":"payments-worker"},"spec":{"replicas":1},"status":{"readyReplicas":1}}
		]}`))
	}))
	defer k8sSrv.Close()

	rmqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[
			{"name":"auth.events","consumers":1,"messages_ready":0},
			{"name":"billing.retry","consumers":1,"messages_ready":0},
			{"name":"payments.dlq","consumers":0,"messages_ready":2}
		]`))
	}))
	defer rmqSrv.Close()

	ch := NewChain(config.EnvProfile{
		Name:          "staging",
		K8SServer:     k8sSrv.URL,
		K8SToken:      "tok",
		K8SNamespace:  "staging",
		RabbitMgmtURL: rmqSrv.URL,
		RabbitUser:    "u",
		RabbitPass:    "p",
	})
	res := ch.Discover(context.Background(), "staging", "billing|payments")
	if !slices.Equal(res.K8sDeployments, []string{"billing-gateway", "payments-worker"}) {
		t.Fatalf("unexpected filtered deployments: %v", res.K8sDeployments)
	}
	if !slices.Equal(res.RabbitQueues, []string{"billing.retry", "payments.dlq"}) {
		t.Fatalf("unexpected filtered queues: %v", res.RabbitQueues)
	}
}

func TestK8sFetchPodLogsInfersAppFromPodName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("2026-12-22T02:51:28.003Z {\"level\":\"error\",\"message\":\"upstream failed\"}\n"))
	}))
	defer srv.Close()

	c := NewK8sClient(config.EnvProfile{K8SServer: srv.URL, K8SToken: "tok", K8SNamespace: "staging"})
	cases := []struct {
		name    string
		pod     string
		wantApp string
	}{
		{name: "deployment_pod", pod: "billing-worker-74d5cb75dd-rb8cj", wantApp: "billing-worker"},
		{name: "statefulset_pod", pod: "redis-0", wantApp: "redis-0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := c.FetchPodLogs(context.Background(), "staging", tc.pod, "", 60, 100, "", false)
			if err != nil || len(entries) != 1 {
				t.Fatalf("FetchPodLogs(%s) got len=%d err=%v", tc.pod, len(entries), err)
			}
			if entries[0].App != tc.wantApp || entries[0].Pod != tc.pod {
				t.Fatalf("got App=%q Pod=%q, want App=%q Pod=%q", entries[0].App, entries[0].Pod, tc.wantApp, tc.pod)
			}
		})
	}
}

func TestK8sActiveSessionTimeoutDoesNotPoisonClientAndSurfacesPodFailure(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	var slowCalls int32
	k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/pods"):
			_, _ = w.Write([]byte(`{"items":[
				{"metadata":{"name":"fast-api-1"},"spec":{"containers":[{"name":"app"}]},"status":{"phase":"Running","containerStatuses":[{"ready":true}]}},
				{"metadata":{"name":"slow-api-1"},"spec":{"containers":[{"name":"app"}]},"status":{"phase":"Running","containerStatuses":[{"ready":true}]}}
			]}`))
		case strings.Contains(r.URL.Path, "/pods/fast-api-1/log"):
			_, _ = w.Write([]byte("2026-12-23T02:29:00Z unrelated log\n"))
		case strings.Contains(r.URL.Path, "/pods/slow-api-1/log"):
			atomic.AddInt32(&slowCalls, 1)
			time.Sleep(250 * time.Millisecond)
			_, _ = w.Write([]byte("2026-12-23T02:29:00Z too late\n"))
		case strings.HasSuffix(r.URL.Path, "/deployments"):
			_, _ = w.Write([]byte(`{"items":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer k8sSrv.Close()

	hdxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/sources" {
			_, _ = w.Write([]byte(`{"data":[{"id":"s1","name":"empty-src","kind":"log"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[],"rows":0}`))
	}))
	defer hdxSrv.Close()

	ch := NewChain(config.EnvProfile{
		Name:          "staging",
		K8SServer:     k8sSrv.URL,
		K8SToken:      "tok",
		K8SNamespace:  "staging",
		HyperDXURL:    hdxSrv.URL,
		HyperDXAPIKey: "pat",
	})
	ch.K8s.http.Timeout = 100 * time.Millisecond
	ch.K8s.logTimeout = 100 * time.Millisecond

	targets := []probe.K8sTarget{{Deployment: "fast-api", Container: "app"}, {Deployment: "slow-api", Container: "app"}}
	_, _, err := ch.FetchTargetedLogs(context.Background(), "staging", targets, "trace-xyz", 60, 2000, false)
	if err == nil || !strings.Contains(err.Error(), "slow-api-1") {
		t.Fatalf("expected error naming slow-api-1 (not masked by fast-api-1 or empty HyperDX), got %v", err)
	}
	if got := atomic.LoadInt32(&slowCalls); got != 1 {
		t.Fatalf("expected timeout on slow-api-1 not to retry without container, got %d calls", got)
	}
	if _, depErr := ch.K8s.ListDeployments(context.Background(), "staging", nil, nil); depErr != nil {
		t.Fatalf("expected active K8s session to remain usable after single pod log timeout, got %v", depErr)
	}
}

func TestK8sLogReadTimeoutSeparateFromMetadataAndResponseHeaders(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/pods/stream-pod/log"):
			// Send headers immediately, then stream body slower than metadata timeout but within log timeout.
			w.WriteHeader(http.StatusOK)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			time.Sleep(140 * time.Millisecond)
			_, _ = w.Write([]byte("2026-12-23T02:29:00Z streamed payload ok\n"))
		case strings.HasSuffix(r.URL.Path, "/pods/hang-hdr-pod/log"):
			// Hang before sending headers -> must fail fast at ResponseHeaderTimeout.
			time.Sleep(250 * time.Millisecond)
			_, _ = w.Write([]byte("too late\n"))
		case strings.HasSuffix(r.URL.Path, "/deployments"):
			time.Sleep(140 * time.Millisecond)
			_, _ = w.Write([]byte(`{"items":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := NewK8sClient(config.EnvProfile{K8SServer: srv.URL, K8SToken: "tok", K8SNamespace: "staging"})
	if c.http.Timeout != 6*time.Second || c.logTimeout != 12*time.Second {
		t.Fatalf("unexpected default timeouts: metadata=%v log=%v", c.http.Timeout, c.logTimeout)
	}
	tr := c.http.Transport.(*http.Transport)
	if tr.ResponseHeaderTimeout != 5*time.Second || c.consoleTransport.ResponseHeaderTimeout != 5*time.Second {
		t.Fatalf("unexpected ResponseHeaderTimeout: native=%v console=%v", tr.ResponseHeaderTimeout, c.consoleTransport.ResponseHeaderTimeout)
	}

	c.http.Timeout = 80 * time.Millisecond
	c.logTimeout = 400 * time.Millisecond
	tr.ResponseHeaderTimeout = 100 * time.Millisecond

	t.Run("log_streaming_uses_longer_log_timeout", func(t *testing.T) {
		entries, err := c.FetchPodLogs(context.Background(), "staging", "stream-pod", "", 60, 100, "", false)
		if err != nil || len(entries) != 1 || !strings.Contains(entries[0].Message, "streamed payload ok") {
			t.Fatalf("expected streamed log to succeed under logTimeout, got len=%d err=%v", len(entries), err)
		}
	})

	t.Run("missing_headers_fail_fast_at_response_header_timeout", func(t *testing.T) {
		if _, err := c.FetchPodLogs(context.Background(), "staging", "hang-hdr-pod", "", 60, 100, "", false); err == nil {
			t.Fatal("expected hang before headers to fail fast at ResponseHeaderTimeout")
		}
	})

	t.Run("metadata_still_uses_shorter_metadata_timeout", func(t *testing.T) {
		if _, err := c.ListDeployments(context.Background(), "staging", nil, nil); err == nil {
			t.Fatal("expected slow metadata call to time out at shorter metadata timeout")
		}
	})

	t.Run("log_path_detection_ignores_deployment_named_log", func(t *testing.T) {
		if !isK8sLogPath("/api/v1/namespaces/ns/pods/p1/log?tailLines=100") {
			t.Fatal("expected /log endpoint detected")
		}
		if isK8sLogPath("/apis/apps/v1/namespaces/ns/deployments/log-processor") {
			t.Fatal("expected deployment named log-processor not treated as /log")
		}
	})
}

func TestHyperDXErrorsOnlyAndClickHouseErrorPropagation(t *testing.T) {
	t.Run("text_query_omits_json_message_filter", func(t *testing.T) {
		where := buildHyperDXWhere("staging", "4f8fe084", []string{"pay-api"}, false)
		if strings.Contains(where, "JSONExtractString(log, 'message')") {
			t.Fatalf("expected non-JSON logs allowed during text search, got: %s", where)
		}
		if !strings.Contains(where, "log ILIKE '%4f8fe084%'") {
			t.Fatalf("expected ILIKE filter, got: %s", where)
		}
	})

	t.Run("clickhouse_failure_not_masked_as_not_configured", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream clickhouse down"))
		}))
		defer srv.Close()
		c := NewHyperDXClient(config.EnvProfile{ClickHouseURL: srv.URL})
		_, _, err := c.Query(context.Background(), "staging", "trace-123", nil, 30, 50)
		if err == nil || strings.Contains(err.Error(), "not configured") || !strings.Contains(err.Error(), "502") {
			t.Fatalf("expected original clickhouse HTTP 502 error, got: %v", err)
		}
	})
}

func TestK8sWorkspaceLogsRoundRobinSortPreviousAndPartialFailures(t *testing.T) {
	t.Run("round_robin_excludes_succeeded_and_prevents_long_name_starvation", func(t *testing.T) {
		var pods []probe.K8sPodInfo
		pods = append(pods, probe.K8sPodInfo{Name: "svc-a-cron-done", Phase: "Succeeded", Ready: false})
		for i := range 8 {
			pods = append(pods, probe.K8sPodInfo{Name: "svc-a-" + string(rune('1'+i)), Phase: "Running", Ready: true})
		}
		pods = append(pods, probe.K8sPodInfo{Name: "svc-very-long-payment-worker-1", Phase: "Running", Ready: true})
		targets := []probe.K8sTarget{{Deployment: "svc-a"}, {Deployment: "svc-very-long-payment-worker"}}
		selected := selectPodsRoundRobin(pods, targets, 8)
		if len(selected) != 8 {
			t.Fatalf("expected 8 selected pods, got %d", len(selected))
		}
		hasLong, hasSucceeded := false, false
		for _, p := range selected {
			if p.Name == "svc-very-long-payment-worker-1" {
				hasLong = true
			}
			if p.Phase == "Succeeded" {
				hasSucceeded = true
			}
		}
		if !hasLong || hasSucceeded {
			t.Fatalf("expected long-named target included and Succeeded excluded, got %+v", selected)
		}
	})

	t.Run("sorts_multipod_asc_ignores_optional_previous_400_and_reports_partial_timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/api/v1/namespaces/staging/pods":
				_, _ = w.Write([]byte(`{"items":[
					{"metadata":{"name":"svc-fast-1"},"status":{"phase":"Running","containerStatuses":[{"name":"app","ready":true,"restartCount":2}]}},
					{"metadata":{"name":"svc-older-2"},"status":{"phase":"Running","containerStatuses":[{"name":"app","ready":true,"restartCount":0}]}},
					{"metadata":{"name":"svc-timeout-3"},"status":{"phase":"Running","containerStatuses":[{"name":"app","ready":true,"restartCount":0}]}}
				]}`))
			case strings.Contains(r.URL.Path, "svc-fast-1/log"):
				if r.URL.Query().Get("previous") == "true" {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte("previous terminated container not found"))
					return
				}
				_, _ = w.Write([]byte("2026-12-23T01:02:00Z newer line from fast pod\n"))
			case strings.Contains(r.URL.Path, "svc-older-2/log"):
				time.Sleep(40 * time.Millisecond)
				_, _ = w.Write([]byte("2026-12-23T01:01:00Z older line from slower pod\n"))
			case strings.Contains(r.URL.Path, "svc-timeout-3/log"):
				w.WriteHeader(http.StatusGatewayTimeout)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		c := NewK8sClient(config.EnvProfile{K8SServer: srv.URL, K8SToken: "tok", K8SNamespace: "staging"})
		entries, err := c.FetchWorkspaceLogs(context.Background(), "staging", []probe.K8sTarget{{Deployment: "svc-"}}, 60, 100, "", false)
		var partial *probe.PartialLogError
		if !errors.As(err, &partial) {
			t.Fatalf("expected PartialLogError when 1 pod fails and 2 succeed, got err=%v", err)
		}
		if len(partial.FailedPods) != 1 || partial.FailedPods[0] != "svc-timeout-3" {
			t.Fatalf("expected only svc-timeout-3 in FailedPods (ignoring optional previous 400), got %+v", partial.FailedPods)
		}
		if len(entries) != 2 || entries[0].Pod != "svc-older-2" || entries[1].Pod != "svc-fast-1" {
			t.Fatalf("expected multi-pod logs sorted chronologically ASC, got %+v", entries)
		}
	})

	t.Run("cold_cached_session_not_cleared_on_log_timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(150 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cfgDir := t.TempDir()
		c := NewK8sClient(config.EnvProfile{ConfigDir: cfgDir, Name: "staging", K8SServer: srv.URL, K8SToken: "cached-tok", K8SNamespace: "staging"})
		c.logTimeout = 40 * time.Millisecond
		c.saveCachedSession(k8sSessionEntry{Mode: "native", Account: "default", Token: "cached-tok", SavedAt: time.Now()})
		_, handled, err := c.tryCachedSession(context.Background(), "/api/v1/namespaces/staging/pods/p1/log", c.loadCachedSession())
		if !handled || err == nil {
			t.Fatalf("expected log timeout handled directly with error, handled=%v err=%v", handled, err)
		}
		if c.loadCachedSession() == nil {
			t.Fatal("expected cached session preserved on non-auth /log timeout")
		}
		if c.failedTokens["cached-tok"] {
			t.Fatal("expected token not poisoned on non-auth /log timeout")
		}
	})

	t.Run("targeted_logs_zero_match_falls_back_to_aggregator", func(t *testing.T) {
		k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/namespaces/staging/pods" {
				_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"pay-api-1"},"status":{"phase":"Running","containerStatuses":[{"name":"app","ready":true}]}}]}`))
				return
			}
			_, _ = w.Write([]byte("2026-12-23T01:00:00Z routine health check\n"))
		}))
		defer k8sSrv.Close()

		lokiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"status":"success","data":{"result":[{"stream":{"app":"pay-api","level":"error"},"values":[["1700000002000000000","second newer error"],["1700000001000000000","first older error"]]}]}}`))
		}))
		defer lokiSrv.Close()

		chain := NewChain(config.EnvProfile{
			Name:         "staging",
			K8SServer:    k8sSrv.URL,
			K8SToken:     "tok",
			K8SNamespace: "staging",
			LokiURL:      lokiSrv.URL,
		})
		entries, prov, err := chain.FetchTargetedLogs(context.Background(), "staging", []probe.K8sTarget{{Deployment: "pay-api"}}, "4f8fe084", 60, 100, false)
		if err != nil || prov != "loki:logs" {
			t.Fatalf("expected fallback to loki:logs on K8s 0-match, got prov=%q err=%v", prov, err)
		}
		if len(entries) != 2 || !strings.Contains(entries[0].Message, "first older") || !strings.Contains(entries[1].Message, "second newer") {
			t.Fatalf("expected Loki entries normalized ASC, got %+v", entries)
		}
	})
}
