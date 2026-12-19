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
	got := convertMySQLPlaceholders("SELECT * FROM orders WHERE id = $1 AND user_id = $2 LIMIT 5")
	want := "SELECT * FROM orders WHERE id = ? AND user_id = ? LIMIT 5"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	native := "SELECT * FROM orders WHERE id = ?"
	if convertMySQLPlaceholders(native) != native {
		t.Fatalf("expected native ? query unchanged")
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

func TestK8sFetchPodLogsExtendedLengthOnGrepMatch(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	longBody := `{"msg":"inquiryNPWP","payload":"` + strings.Repeat("x", 1200) + `","inquiryId":"INQ-777"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("2026-12-19T07:00:00Z " + longBody + "\n"))
	}))
	defer srv.Close()

	c := NewK8sClient(config.EnvProfile{Name: "staging", K8SServer: srv.URL, K8SToken: "tok", K8SNamespace: "staging"})
	matched, err := c.FetchPodLogs(context.Background(), "staging", "app-1", "", 600, 100, "inquiryNPWP", false)
	if err != nil || len(matched) != 1 {
		t.Fatalf("expected 1 grep match, got len=%d err=%v", len(matched), err)
	}
	if !strings.Contains(matched[0].Message, "INQ-777") {
		t.Fatalf("expected full grep-matched JSON up to 2000 chars containing INQ-777, got len=%d", len(matched[0].Message))
	}

	unmatched, err := c.FetchPodLogs(context.Background(), "staging", "app-1", "", 600, 100, "", false)
	if err != nil || len(unmatched) != 1 {
		t.Fatalf("expected 1 non-grep line, got len=%d err=%v", len(unmatched), err)
	}
	if len(unmatched[0].Message) > 510 {
		t.Fatalf("expected non-grep INFO line truncated near 500 chars, got len=%d", len(unmatched[0].Message))
	}
}
