package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	k8sSessionCacheFile = "k8s_session.json"
	k8sSessionCacheTTL  = 20 * time.Minute
	k8sConsoleIDPBudget = 3500 * time.Millisecond
)

var (
	anchorTagRe  = regexp.MustCompile(`(?is)<a\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>`)
	formActionRe = regexp.MustCompile(`(?is)<form\b[^>]*\baction\s*=\s*["']([^"']+)["']`)
	inputTagRe   = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	attrNameRe   = regexp.MustCompile(`(?is)\bname\s*=\s*["']([^"']+)["']`)
	attrValueRe  = regexp.MustCompile(`(?is)\bvalue\s*=\s*["']([^"']*)["']`)
	htmlTagRe    = regexp.MustCompile(`<[^>]+>`)
)

type k8sCachedCookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type k8sSessionEntry struct {
	Mode    string            `json:"mode"`
	Account string            `json:"account"`
	Token   string            `json:"token,omitempty"`
	Cookies []k8sCachedCookie `json:"cookies,omitempty"`
	SavedAt time.Time         `json:"saved_at"`
}

// deriveK8sConsoleURL maps OpenShift https://api.<domain>:6443 -> https://console-openshift-console.apps.<domain>.
func deriveK8sConsoleURL(server string) string {
	u, err := url.Parse(strings.TrimSpace(server))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	host := u.Hostname()
	if !strings.HasPrefix(strings.ToLower(host), "api.") {
		return ""
	}
	domain := host[4:]
	if domain == "" {
		return ""
	}
	return "https://console-openshift-console.apps." + domain
}

func (c *K8sClient) sessionCacheKey() string {
	parts := append(make([]string, 0, 2+len(c.accounts)), c.server, c.consoleURL)
	for _, a := range c.accounts {
		parts = append(parts, a.label+":"+a.user+":"+a.idp)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:12])
}

func (c *K8sClient) readSessionStore() (string, map[string]k8sSessionEntry) {
	if c.configDir == "" {
		return "", nil
	}
	cachePath := filepath.Join(c.configDir, k8sSessionCacheFile)
	store := make(map[string]k8sSessionEntry)
	if raw, err := os.ReadFile(cachePath); err == nil {
		_ = json.Unmarshal(raw, &store)
	}
	return cachePath, store
}

func (c *K8sClient) loadCachedSession() *k8sSessionEntry {
	_, store := c.readSessionStore()
	entry, ok := store[c.sessionCacheKey()]
	if !ok || time.Since(entry.SavedAt) > k8sSessionCacheTTL {
		return nil
	}
	if entry.Mode == "native" && entry.Token == "" {
		return nil
	}
	if entry.Mode == "console" && len(entry.Cookies) == 0 {
		return nil
	}
	return &entry
}

func (c *K8sClient) saveCachedSession(entry k8sSessionEntry) {
	cachePath, store := c.readSessionStore()
	if cachePath == "" {
		return
	}
	entry.SavedAt = time.Now().UTC()
	for k, v := range store {
		if time.Since(v.SavedAt) > k8sSessionCacheTTL {
			delete(store, k)
		}
	}
	store[c.sessionCacheKey()] = entry
	data, err := json.Marshal(store)
	if err != nil {
		return
	}
	if err := os.MkdirAll(c.configDir, 0o700); err != nil {
		return
	}
	_ = os.WriteFile(cachePath, data, 0o600)
}

func (c *K8sClient) clearCachedSession() {
	cachePath, store := c.readSessionStore()
	if cachePath == "" {
		return
	}
	key := c.sessionCacheKey()
	if _, ok := store[key]; !ok {
		return
	}
	delete(store, key)
	if data, err := json.Marshal(store); err == nil {
		_ = os.WriteFile(cachePath, data, 0o600)
	}
}

func (c *K8sClient) restoreConsoleJar(cookies []k8sCachedCookie) (*cookiejar.Jar, error) {
	u, err := url.Parse(c.consoleURL + "/")
	if err != nil {
		return nil, err
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	httpCookies := make([]*http.Cookie, 0, len(cookies))
	for _, ck := range cookies {
		if ck.Name != "" {
			httpCookies = append(httpCookies, &http.Cookie{Name: ck.Name, Value: ck.Value, Path: "/"})
		}
	}
	jar.SetCookies(u, httpCookies)
	return jar, nil
}

func (c *K8sClient) snapshotConsoleCookies(jar http.CookieJar) []k8sCachedCookie {
	if jar == nil || c.consoleURL == "" {
		return nil
	}
	u, err := url.Parse(c.consoleURL + "/api/kubernetes")
	if err != nil {
		return nil
	}
	raw := jar.Cookies(u)
	out := make([]k8sCachedCookie, 0, len(raw))
	for _, ck := range raw {
		out = append(out, k8sCachedCookie{Name: ck.Name, Value: ck.Value})
	}
	return out
}

type idpLink struct {
	name string
	href string
}

func parseIDPLinks(pageHTML string) []idpLink {
	matches := anchorTagRe.FindAllStringSubmatch(pageHTML, -1)
	var out []idpLink
	for _, m := range matches {
		href := html.UnescapeString(strings.TrimSpace(m[1]))
		if !strings.Contains(strings.ToLower(href), "idp=") {
			continue
		}
		label := strings.TrimSpace(html.UnescapeString(htmlTagRe.ReplaceAllString(m[2], "")))
		out = append(out, idpLink{name: label, href: href})
	}
	return out
}

func selectIDPCandidates(links []idpLink, preferredIDP, username string) []idpLink {
	if pref := strings.ToLower(strings.TrimSpace(preferredIDP)); pref != "" {
		var matched []idpLink
		for _, l := range links {
			if strings.Contains(strings.ToLower(l.name), pref) || strings.Contains(strings.ToLower(l.href), url.QueryEscape(pref)) {
				matched = append(matched, l)
			}
		}
		if len(matched) > 0 {
			return matched
		}
	}
	preferLDAP := username != "" && strings.Trim(username, "0123456789") == ""
	ordered := make([]idpLink, 0, len(links))
	var rest []idpLink
	for _, l := range links {
		lower := strings.ToLower(l.name)
		isMatch := (preferLDAP && strings.Contains(lower, "ldap")) || (!preferLDAP && strings.Contains(lower, "local"))
		if isMatch {
			ordered = append(ordered, l)
		} else {
			rest = append(rest, l)
		}
	}
	return append(ordered, rest...)
}

func parseLoginForm(pageHTML string) (string, url.Values) {
	am := formActionRe.FindStringSubmatch(pageHTML)
	if len(am) < 2 {
		return "", nil
	}
	action := html.UnescapeString(strings.TrimSpace(am[1]))
	vals := make(url.Values)
	for _, tag := range inputTagRe.FindAllString(pageHTML, -1) {
		nm := attrNameRe.FindStringSubmatch(tag)
		if len(nm) < 2 {
			continue
		}
		name := html.UnescapeString(nm[1])
		val := ""
		if vm := attrValueRe.FindStringSubmatch(tag); len(vm) >= 2 {
			val = html.UnescapeString(vm[1])
		}
		vals.Set(name, val)
	}
	return action, vals
}

func resolveRelURL(base *url.URL, ref string) (string, error) {
	u, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	if base != nil {
		return base.ResolveReference(u).String(), nil
	}
	return u.String(), nil
}

// consoleLogin authenticates against an OpenShift Web Console (/auth/login -> OAuth IdP -> /auth/callback).
// Returns (jar, consoleUnreachable, err).
func (c *K8sClient) consoleLogin(ctx context.Context, acct k8sAccount) (*cookiejar.Jar, bool, error) {
	if c.consoleURL == "" || acct.user == "" || acct.password == "" {
		return nil, false, fmt.Errorf("console url or credentials not configured")
	}

	probeJar, _ := cookiejar.New(nil)
	probeClient := c.newConsoleHTTPClient(probeJar, k8sConsoleIDPBudget)
	loginHTML, loginURL, err := fetchHTML(ctx, probeClient, c.consoleURL+"/auth/login")
	if err != nil {
		return nil, ctx.Err() == nil, fmt.Errorf("console login page unreachable: %w", err)
	}

	if action, vals := parseLoginForm(loginHTML); action != "" && (vals.Has("username") || vals.Has("csrf")) {
		jar, err := c.submitConsoleForm(ctx, probeClient, probeJar, loginURL, action, vals, acct)
		if err != nil {
			return nil, false, err
		}
		return jar, false, nil
	}

	candidates := selectIDPCandidates(parseIDPLinks(loginHTML), acct.idp, acct.user)
	if len(candidates) == 0 {
		return nil, false, fmt.Errorf("console login page has no supported login form or IdP links")
	}

	var lastErr error
	for idx, cand := range candidates {
		jar := probeJar
		client := probeClient
		baseURL := loginURL
		href := cand.href
		if idx > 0 {
			jar, _ = cookiejar.New(nil)
			client = c.newConsoleHTTPClient(jar, k8sConsoleIDPBudget)
			freshHTML, freshURL, fErr := fetchHTML(ctx, client, c.consoleURL+"/auth/login")
			if fErr != nil {
				lastErr = fErr
				continue
			}
			baseURL = freshURL
			if relinks := selectIDPCandidates(parseIDPLinks(freshHTML), cand.name, acct.user); len(relinks) > 0 {
				href = relinks[0].href
			}
		}

		idpURL, rErr := resolveRelURL(baseURL, href)
		if rErr != nil {
			lastErr = rErr
			continue
		}
		formHTML, formURL, fErr := fetchHTML(ctx, client, idpURL)
		if fErr != nil {
			lastErr = fmt.Errorf("console IdP %q: %w", cand.name, fErr)
			continue
		}
		action, vals := parseLoginForm(formHTML)
		if action == "" {
			lastErr = fmt.Errorf("console IdP %q returned no login form", cand.name)
			continue
		}
		okJar, sErr := c.submitConsoleForm(ctx, client, jar, formURL, action, vals, acct)
		if sErr == nil {
			return okJar, false, nil
		}
		lastErr = fmt.Errorf("console IdP %q: %w", cand.name, sErr)
	}
	if lastErr == nil {
		lastErr = errors.New("console login failed")
	}
	return nil, false, lastErr
}

func (c *K8sClient) submitConsoleForm(ctx context.Context, client *http.Client, jar *cookiejar.Jar, formURL *url.URL, action string, vals url.Values, acct k8sAccount) (*cookiejar.Jar, error) {
	postURL, err := resolveRelURL(formURL, action)
	if err != nil {
		return nil, err
	}
	vals.Set("username", acct.user)
	vals.Set("password", acct.password)

	tctx, cancel := context.WithTimeout(ctx, k8sConsoleIDPBudget)
	defer cancel()

	req, err := http.NewRequestWithContext(tctx, http.MethodPost, postURL, strings.NewReader(vals.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 256<<10))

	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	if resp.StatusCode >= 400 || !strings.HasPrefix(finalURL, c.consoleURL) || strings.Contains(finalURL, "/auth/error") {
		return nil, fmt.Errorf("invalid credentials or login rejected (status=%d)", resp.StatusCode)
	}
	if len(c.snapshotConsoleCookies(jar)) == 0 {
		return nil, fmt.Errorf("console login succeeded without session cookies")
	}
	return jar, nil
}

func fetchHTML(ctx context.Context, client *http.Client, targetURL string) (string, *url.URL, error) {
	tctx, cancel := context.WithTimeout(ctx, k8sConsoleIDPBudget)
	defer cancel()
	req, err := http.NewRequestWithContext(tctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil {
		return "", resp.Request.URL, err
	}
	if resp.StatusCode >= 400 {
		return "", resp.Request.URL, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return string(raw), resp.Request.URL, nil
}
