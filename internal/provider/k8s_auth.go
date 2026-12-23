package provider

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/redact"
	"gopkg.in/yaml.v3"
)

const (
	k8sMetadataTimeout       = 6 * time.Second
	k8sLogReadTimeout        = 12 * time.Second
	k8sResponseHeaderTimeout = 5 * time.Second
)

type k8sAccount struct {
	label    string
	user     string
	password string
	idp      string
	token    string
}

type kubeConfigCreds struct {
	server    string
	namespace string
	token     string
	cert      *tls.Certificate
}

// K8sClient communicates with standard Kubernetes APIs (/api/v1, /apis/apps/v1) and
// optionally supports OpenShift OAuth / Web Console 443 failover when user/password are configured.
type K8sClient struct {
	server           string
	consoleURL       string
	namespace        string
	contextName      string
	configDir        string
	allowKube        bool
	hasClientCert    bool
	accounts         []k8sAccount
	http             *http.Client
	logTimeout       time.Duration
	consoleTransport *http.Transport

	mu             sync.Mutex
	authMu         sync.Mutex
	activeMode     string // "native" | "console"
	activeAccount  string // "primary" | "fallback" | "cert"
	token          string
	consoleJar     *cookiejar.Jar
	failedTokens   map[string]bool
	nativeDead     bool
	consoleDead    bool
	unreachableErr error
}

func newK8sTransport(dialTimeout time.Duration, cert *tls.Certificate) *http.Transport {
	tlsCfg := &tls.Config{InsecureSkipVerify: true}
	if cert != nil {
		tlsCfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Transport{
		DialContext:           (&net.Dialer{Timeout: dialTimeout}).DialContext,
		ResponseHeaderTimeout: k8sResponseHeaderTimeout,
		TLSClientConfig:       tlsCfg,
	}
}

func NewK8sClient(p config.EnvProfile) *K8sClient {
	server, token, ns := p.K8SServer, p.K8SToken, p.K8SNamespace
	allowKube := !p.Isolated || p.K8SContext != ""
	var clientCert *tls.Certificate
	if allowKube && (server == "" || token == "" || ns == "") {
		kc := loadKubeConfigCreds(p.K8SContext)
		server = cmp.Or(server, kc.server)
		token = cmp.Or(token, kc.token)
		ns = cmp.Or(ns, kc.namespace)
		clientCert = kc.cert
	}
	server = strings.TrimRight(strings.TrimSpace(server), "/")
	ns = cmp.Or(strings.TrimSpace(ns), "default")
	consoleURL := strings.TrimRight(cmp.Or(strings.TrimSpace(p.K8SConsoleURL), deriveK8sConsoleURL(server)), "/")

	accounts := make([]k8sAccount, 0, 2)
	if token != "" || (p.K8SUser != "" && p.K8SPassword != "") {
		accounts = append(accounts, k8sAccount{
			label:    "primary",
			user:     p.K8SUser,
			password: p.K8SPassword,
			idp:      p.K8SIDP,
			token:    token,
		})
	}
	if p.K8SFallbackUser != "" && p.K8SFallbackPassword != "" {
		accounts = append(accounts, k8sAccount{
			label:    "fallback",
			user:     p.K8SFallbackUser,
			password: p.K8SFallbackPassword,
			idp:      p.K8SFallbackIDP,
		})
	}

	return &K8sClient{
		server:           server,
		consoleURL:       consoleURL,
		namespace:        ns,
		contextName:      p.K8SContext,
		configDir:        p.ConfigDir,
		allowKube:        allowKube,
		hasClientCert:    clientCert != nil,
		accounts:         accounts,
		http:             &http.Client{Timeout: k8sMetadataTimeout, Transport: newK8sTransport(2*time.Second, clientCert)},
		logTimeout:       k8sLogReadTimeout,
		consoleTransport: newK8sTransport(5*time.Second, nil),
		token:            token,
		failedTokens:     make(map[string]bool),
	}
}

func (c *K8sClient) newConsoleHTTPClient(jar http.CookieJar, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: c.consoleTransport,
		Jar:       jar,
	}
}

func (c *K8sClient) Namespace() string { return c.namespace }

func (c *K8sClient) hasConsoleCreds() bool {
	return slices.ContainsFunc(c.accounts, func(a k8sAccount) bool { return a.user != "" && a.password != "" })
}

func (c *K8sClient) Configured() bool {
	return (c.server != "" && (len(c.accounts) > 0 || c.hasClientCert)) || (c.consoleURL != "" && len(c.accounts) > 0)
}

// ActiveRoute returns the active transport and account label (e.g. "native:primary", "native:cert", "console:fallback").
func (c *K8sClient) ActiveRoute() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activeMode == "" {
		return ""
	}
	return c.activeMode + ":" + c.activeAccount
}

func (c *K8sClient) getToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token
}

func (c *K8sClient) activateNative(acctLabel, tok string) {
	c.mu.Lock()
	c.activeMode = "native"
	c.activeAccount = acctLabel
	c.token = tok
	c.consoleJar = nil
	c.mu.Unlock()
	if tok != "" {
		c.saveCachedSession(k8sSessionEntry{Mode: "native", Account: acctLabel, Token: tok})
	}
}

func (c *K8sClient) activateConsole(acctLabel string, jar *cookiejar.Jar) {
	c.mu.Lock()
	c.activeMode = "console"
	c.activeAccount = acctLabel
	c.consoleJar = jar
	c.mu.Unlock()
	if cookies := c.snapshotConsoleCookies(jar); len(cookies) > 0 {
		c.saveCachedSession(k8sSessionEntry{Mode: "console", Account: acctLabel, Cookies: cookies})
	}
}

func ocWhoamiToken(ctx context.Context, timeout time.Duration) string {
	if _, err := exec.LookPath("oc"); err != nil {
		return ""
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "oc", "whoami", "-t").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// oauthLogin performs pure-Go OpenShift OAuth challenging-client login against c.server.
// Returns (token, transportUnreachable, err).
func (c *K8sClient) oauthLogin(ctx context.Context, user, password string) (string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.server+"/.well-known/oauth-authorization-server", nil)
	if err != nil {
		return "", false, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", ctx.Err() == nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", false, fmt.Errorf("oauth discovery HTTP %d", resp.StatusCode)
	}
	var meta struct {
		AuthorizationEndpoint string `json:"authorization_endpoint"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil || meta.AuthorizationEndpoint == "" {
		return "", false, fmt.Errorf("missing authorization_endpoint")
	}

	authReq, err := http.NewRequestWithContext(ctx, http.MethodGet, meta.AuthorizationEndpoint+"?client_id=openshift-challenging-client&response_type=token", nil)
	if err != nil {
		return "", false, err
	}
	authReq.SetBasicAuth(user, password)
	authReq.Header.Set("X-CSRF-Token", "1")

	noRedirect := &http.Client{
		Timeout:       6 * time.Second,
		Transport:     c.http.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	authResp, err := noRedirect.Do(authReq)
	if err != nil {
		return "", false, err
	}
	defer authResp.Body.Close()

	loc := authResp.Header.Get("Location")
	if loc == "" {
		return "", false, fmt.Errorf("oauth login returned HTTP %d without Location redirect", authResp.StatusCode)
	}
	parsed, err := url.Parse(loc)
	if err != nil {
		return "", false, err
	}
	frag, err := url.ParseQuery(parsed.Fragment)
	if err != nil {
		return "", false, err
	}
	if tok := frag.Get("access_token"); tok != "" {
		return tok, false, nil
	}
	return "", false, fmt.Errorf("oauth redirect missing access_token")
}

func isAuthStatus(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

func (c *K8sClient) doActiveOnce(ctx context.Context, path, mode, tok string, jar http.CookieJar) ([]byte, bool, error) {
	var (
		raw    []byte
		status int
		err    error
	)
	switch mode {
	case "native":
		raw, status, err = c.doNativeOnce(ctx, path, tok)
	case "console":
		if jar == nil {
			return nil, false, nil
		}
		raw, status, err = c.doConsoleOnce(ctx, path, jar)
	default:
		return nil, false, nil
	}
	if err == nil || !isAuthStatus(status) {
		return raw, true, err
	}
	return nil, false, err
}

func (c *K8sClient) doGet(ctx context.Context, path string) ([]byte, error) {
	if !c.Configured() {
		return nil, fmt.Errorf("kubernetes server/credentials not configured")
	}

	c.mu.Lock()
	cachedErr, mode, tok, jar := c.unreachableErr, c.activeMode, c.token, c.consoleJar
	c.mu.Unlock()
	if cachedErr != nil {
		return nil, cachedErr
	}

	if mode != "" {
		if raw, handled, err := c.doActiveOnce(ctx, path, mode, tok, jar); handled {
			return raw, err
		}
		if mode != "native" {
			tok = ""
		}
		return c.resolveAndGet(ctx, path, mode, tok)
	}
	return c.resolveAndGet(ctx, path, "", "")
}

// k8sSessionLocks serializes cold authentication per cluster session key across K8sClient instances
// in the same process (e.g. parallel `qxray doctor --all` checks sharing one OpenShift cluster).
var k8sSessionLocks sync.Map

func k8sSessionMutex(key string) *sync.Mutex {
	v, _ := k8sSessionLocks.LoadOrStore(key, &sync.Mutex{})
	return v.(*sync.Mutex)
}

// resolveAndGet establishes (or recovers) a working Kubernetes/OpenShift session:
//  0. Local cached session (k8s_session.json, TTL 20m) when warm, or kubeconfig client-cert auth
//  1. Primary account — Native API
//  2. Primary account — OpenShift Console proxy (:443, if console URL configured/derived)
//  3. Fallback account — Native API
//  4. Fallback account — OpenShift Console proxy (:443)
func (c *K8sClient) resolveAndGet(ctx context.Context, path, failedMode, failedTok string) ([]byte, error) {
	if key := c.sessionCacheKey(); key != "" {
		sm := k8sSessionMutex(key)
		sm.Lock()
		defer sm.Unlock()
	}
	c.authMu.Lock()
	defer c.authMu.Unlock()

	c.mu.Lock()
	if c.unreachableErr != nil {
		err := c.unreachableErr
		c.mu.Unlock()
		return nil, err
	}
	curMode, curTok, curJar := c.activeMode, c.token, c.consoleJar
	c.mu.Unlock()

	if curMode != "" && (failedMode == "" || curMode != failedMode || (curMode == "native" && curTok != failedTok)) {
		if raw, handled, err := c.doActiveOnce(ctx, path, curMode, curTok, curJar); handled {
			return raw, err
		}
	}

	if failedMode != "" {
		c.mu.Lock()
		c.activeMode = ""
		c.activeAccount = ""
		c.consoleJar = nil
		if failedTok != "" {
			c.failedTokens[failedTok] = true
		}
		c.mu.Unlock()
		c.clearCachedSession()
	}

	// Step 0a: try kubeconfig TLS client-certificate auth directly when no token/user accounts exist.
	if c.hasClientCert && len(c.accounts) == 0 && c.server != "" && !c.nativeDead {
		raw, status, err := c.doNativeOnce(ctx, path, "")
		if err == nil || (status >= 400 && !isAuthStatus(status)) {
			c.activateNative("cert", "")
			return raw, err
		}
		if status == 0 && ctx.Err() == nil {
			c.nativeDead = true
		}
		return nil, err
	}

	// Step 0b: try local cached session (fast warm path) before full probing.
	if failedMode == "" {
		if cached := c.loadCachedSession(); cached != nil {
			if raw, handled, err := c.tryCachedSession(ctx, path, cached); handled {
				return raw, err
			}
		}
	}

	var lastErr error
	for _, acct := range c.accounts {
		if c.server != "" && !c.nativeDead {
			raw, terminal, err := c.tryNativeAccount(ctx, path, acct)
			if err == nil || terminal {
				return raw, err
			}
			lastErr = err
		}
		if c.consoleURL != "" && !c.consoleDead && acct.user != "" && acct.password != "" {
			raw, terminal, err := c.tryConsoleAccount(ctx, path, acct)
			if err == nil || terminal {
				return raw, err
			}
			lastErr = err
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("kubernetes authentication failed for %s", cmp.Or(c.server, c.consoleURL))
	}
	consoleUnavailable := c.consoleURL == "" || c.consoleDead || !c.hasConsoleCreds()
	if ctx.Err() == nil && (c.server == "" || c.nativeDead) && consoleUnavailable {
		c.mu.Lock()
		c.unreachableErr = lastErr
		c.mu.Unlock()
	}
	return nil, lastErr
}

func (c *K8sClient) tryCachedSession(ctx context.Context, path string, entry *k8sSessionEntry) ([]byte, bool, error) {
	switch entry.Mode {
	case "native":
		if c.server == "" || c.nativeDead {
			return nil, false, nil
		}
		raw, status, err := c.doNativeOnce(ctx, path, entry.Token)
		if err == nil || (status >= 400 && !isAuthStatus(status)) {
			c.activateNative(entry.Account, entry.Token)
			return raw, true, err
		}
		if !isAuthStatus(status) && (ctx.Err() != nil || isK8sLogPath(path)) {
			c.activateNative(entry.Account, entry.Token)
			return nil, true, err
		}
		if isAuthStatus(status) {
			c.failedTokens[entry.Token] = true
		} else if status == 0 && ctx.Err() == nil {
			c.nativeDead = true
		}
		c.clearCachedSession()
	case "console":
		if c.consoleURL == "" || c.consoleDead {
			return nil, false, nil
		}
		jar, err := c.restoreConsoleJar(entry.Cookies)
		if err != nil {
			c.clearCachedSession()
			return nil, false, nil
		}
		raw, status, err := c.doConsoleOnce(ctx, path, jar)
		if err == nil || (status >= 400 && !isAuthStatus(status)) {
			c.activateConsole(entry.Account, jar)
			return raw, true, err
		}
		if !isAuthStatus(status) && (ctx.Err() != nil || isK8sLogPath(path)) {
			c.activateConsole(entry.Account, jar)
			return nil, true, err
		}
		c.clearCachedSession()
	}
	return nil, false, nil
}

func (c *K8sClient) tryNativeAccount(ctx context.Context, path string, acct k8sAccount) ([]byte, bool, error) {
	var lastErr error
	tryTok := func(tok string) ([]byte, bool, bool, error) {
		if tok == "" || c.failedTokens[tok] {
			return nil, false, false, nil
		}
		raw, status, err := c.doNativeOnce(ctx, path, tok)
		if err == nil {
			c.activateNative(acct.label, tok)
			return raw, true, false, nil
		}
		if status == 0 && ctx.Err() == nil {
			c.nativeDead = true
			return nil, false, true, err
		}
		if status >= 400 && !isAuthStatus(status) {
			c.activateNative(acct.label, tok)
			return nil, true, false, err
		}
		c.failedTokens[tok] = true
		return nil, false, false, err
	}

	if acct.label == "primary" {
		sources := []func() string{func() string { return acct.token }}
		if c.allowKube {
			sources = append(sources,
				func() string { return loadKubeConfigCreds(c.contextName).token },
				func() string { return ocWhoamiToken(ctx, 2*time.Second) },
			)
		}
		for _, nextTok := range sources {
			if raw, done, dead, err := tryTok(nextTok()); done || dead {
				return raw, done && err != nil, err
			} else if err != nil {
				lastErr = err
			}
		}
	}

	if acct.user == "" || acct.password == "" {
		return nil, false, cmp.Or(lastErr, fmt.Errorf("kubernetes native credentials missing for %s", acct.label))
	}

	tok, netErr, err := c.oauthLogin(ctx, acct.user, acct.password)
	if netErr {
		c.nativeDead = true
		return nil, false, err
	}
	if err == nil && tok != "" {
		if raw, done, dead, err := tryTok(tok); done || dead {
			return raw, done && err != nil, err
		} else if err != nil {
			lastErr = err
		}
	} else if err != nil {
		lastErr = err
	}

	if acct.label == "primary" && !c.nativeDead {
		if _, err := exec.LookPath("oc"); err == nil {
			cmdCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			out, err := exec.CommandContext(cmdCtx, "oc", "login", c.server, "-u", acct.user, "-p", acct.password, "--insecure-skip-tls-verify=true").CombinedOutput()
			if err == nil {
				kt := loadKubeConfigCreds(c.contextName).token
				if fresh := cmp.Or(kt, ocWhoamiToken(cmdCtx, 2*time.Second)); fresh != "" {
					if raw, done, _, err := tryTok(fresh); done {
						return raw, err != nil, err
					} else if err != nil {
						lastErr = err
					}
				}
			} else {
				lastErr = fmt.Errorf("oc login failed: %s", truncateStr(redact.Text(string(out)), 140))
			}
		}
	}
	return nil, false, cmp.Or(lastErr, fmt.Errorf("kubernetes native login failed for %s", acct.label))
}

func (c *K8sClient) tryConsoleAccount(ctx context.Context, path string, acct k8sAccount) ([]byte, bool, error) {
	jar, unreachable, err := c.consoleLogin(ctx, acct)
	if unreachable {
		c.consoleDead = true
		return nil, false, err
	}
	if err != nil {
		return nil, false, err
	}
	raw, status, err := c.doConsoleOnce(ctx, path, jar)
	if err == nil {
		c.activateConsole(acct.label, jar)
		return raw, false, nil
	}
	if status == 0 && ctx.Err() == nil {
		c.consoleDead = true
		return nil, false, err
	}
	if status >= 400 && !isAuthStatus(status) {
		c.activateConsole(acct.label, jar)
		return nil, true, err
	}
	return nil, false, err
}

func isK8sLogPath(path string) bool {
	p, _, _ := strings.Cut(path, "?")
	return strings.HasSuffix(p, "/log")
}

func (c *K8sClient) requestTimeout(path string) time.Duration {
	if isK8sLogPath(path) && c.logTimeout > 0 {
		return c.logTimeout
	}
	if c.http != nil && c.http.Timeout > 0 {
		return c.http.Timeout
	}
	return k8sMetadataTimeout
}

func (c *K8sClient) doNativeOnce(ctx context.Context, path, tok string) ([]byte, int, error) {
	client := c.http
	if isK8sLogPath(path) {
		client = &http.Client{Timeout: c.requestTimeout(path), Transport: c.http.Transport}
	}
	headers := map[string]string{"Accept": "application/json"}
	if tok != "" {
		headers["Authorization"] = "Bearer " + tok
	}
	raw, status, err := doHTTP(ctx, client, http.MethodGet, c.server+path, nil, headers, 8<<20)
	if err != nil {
		return nil, 0, err
	}
	if status >= 400 {
		return nil, status, fmt.Errorf("k8s HTTP %d on %s", status, path)
	}
	return raw, status, nil
}

func (c *K8sClient) doConsoleOnce(ctx context.Context, path string, jar http.CookieJar) ([]byte, int, error) {
	client := c.newConsoleHTTPClient(jar, c.requestTimeout(path))
	headers := map[string]string{"Accept": "application/json"}
	raw, status, err := doHTTP(ctx, client, http.MethodGet, c.consoleURL+"/api/kubernetes"+path, nil, headers, 8<<20)
	if err != nil {
		return nil, 0, err
	}
	if status >= 400 {
		return nil, status, fmt.Errorf("k8s console HTTP %d on %s", status, path)
	}
	return raw, status, nil
}

// DetectKubeInfo returns the active Kubernetes API server URL and namespace from kubeconfig, if present.
func DetectKubeInfo() (server, namespace string) {
	kc := loadKubeConfigCreds("")
	return kc.server, kc.namespace
}

func loadKubeConfigCreds(overrideContext string) kubeConfigCreds {
	kubePath := os.Getenv("KUBECONFIG")
	if kubePath == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return kubeConfigCreds{}
		}
		kubePath = filepath.Join(home, ".kube", "config")
	}
	// Handle multi-path KUBECONFIG by taking the first existing file.
	for _, p := range filepath.SplitList(kubePath) {
		if _, err := os.Stat(p); err == nil {
			kubePath = p
			break
		}
	}
	raw, err := os.ReadFile(kubePath)
	if err != nil {
		return kubeConfigCreds{}
	}
	var kc struct {
		CurrentContext string `yaml:"current-context"`
		Contexts       []struct {
			Name    string `yaml:"name"`
			Context struct {
				Cluster   string `yaml:"cluster"`
				User      string `yaml:"user"`
				Namespace string `yaml:"namespace"`
			} `yaml:"context"`
		} `yaml:"contexts"`
		Clusters []struct {
			Name    string `yaml:"name"`
			Cluster struct {
				Server string `yaml:"server"`
			} `yaml:"cluster"`
		} `yaml:"clusters"`
		Users []struct {
			Name string `yaml:"name"`
			User struct {
				Token                 string `yaml:"token"`
				ClientCertificateData string `yaml:"client-certificate-data"`
				ClientKeyData         string `yaml:"client-key-data"`
				ClientCertificate     string `yaml:"client-certificate"`
				ClientKey             string `yaml:"client-key"`
			} `yaml:"user"`
		} `yaml:"users"`
	}
	if yaml.Unmarshal(raw, &kc) != nil {
		return kubeConfigCreds{}
	}
	targetCtx := cmp.Or(strings.TrimSpace(overrideContext), kc.CurrentContext)
	var clusterName, userName string
	var out kubeConfigCreds
	for _, ctx := range kc.Contexts {
		if ctx.Name == targetCtx {
			clusterName, userName, out.namespace = ctx.Context.Cluster, ctx.Context.User, ctx.Context.Namespace
			break
		}
	}
	for _, cl := range kc.Clusters {
		if cl.Name == clusterName {
			out.server = cl.Cluster.Server
			break
		}
	}
	kubeDir := filepath.Dir(kubePath)
	for _, u := range kc.Users {
		if u.Name == userName {
			out.token = u.User.Token
			var certPEM, keyPEM []byte
			if u.User.ClientCertificateData != "" && u.User.ClientKeyData != "" {
				certPEM, _ = base64.StdEncoding.DecodeString(u.User.ClientCertificateData)
				keyPEM, _ = base64.StdEncoding.DecodeString(u.User.ClientKeyData)
			} else if u.User.ClientCertificate != "" && u.User.ClientKey != "" {
				cp := u.User.ClientCertificate
				kp := u.User.ClientKey
				if !filepath.IsAbs(cp) {
					cp = filepath.Join(kubeDir, cp)
				}
				if !filepath.IsAbs(kp) {
					kp = filepath.Join(kubeDir, kp)
				}
				certPEM, _ = os.ReadFile(cp)
				keyPEM, _ = os.ReadFile(kp)
			}
			if len(certPEM) > 0 && len(keyPEM) > 0 {
				if pair, err := tls.X509KeyPair(certPEM, keyPEM); err == nil {
					out.cert = &pair
				}
			}
			break
		}
	}
	return out
}
