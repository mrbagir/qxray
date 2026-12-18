package redact

import "regexp"

var (
	jwtRe          = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.(?:[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{8,})`)
	bearerRe       = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9\-._~+/=]{12,}`)
	dsnCredsRe     = regexp.MustCompile(`((?:postgres|postgresql|mysql|redis|amqp|mongodb|https?)://[^:/@\s]+:)([^@\s]+)(@)`)
	mysqlTCPCredRe = regexp.MustCompile(`(\b[A-Za-z0-9_.-]+:)([^@\s]+)(@tcp\()`)
	kvSecretRe     = regexp.MustCompile(`(?i)(\b(?:[a-z0-9_-]*(?:password|passwd|secret|api[-_]?key|private[-_]?key|access[-_]?token|auth[-_]?token|refresh[-_]?token|session[-_]?token|k8s[-_]?token|auth_p|auth_pass|basic_auth)|token|pass)["']?\s*[:=]\s*["']?)([^\s"',;}{]{4,})`)
	authHeaderRe   = regexp.MustCompile(`(?i)(Authorization["']?\s*[:=]\s*["']?)(Basic\s+[A-Za-z0-9+/=]+)`)
	cookieHeaderRe = regexp.MustCompile(`(?i)((?:Set-)?Cookie["']?\s*[:=]\s*["']?)([^\r\n"}{]+)`)
	curlBasicRe    = regexp.MustCompile(`(\s(?:-u|--user)\s+['"]?[^:\s'"]+:)(?:[^'"\s]+)`)
)

// Text masks JWTs, Bearer/Basic auth headers, cookies, curl credentials, DSN/URL passwords, and secret key-values.
func Text(s string) string {
	if s == "" {
		return s
	}
	out := jwtRe.ReplaceAllString(s, "<JWT_REDACTED>")
	out = bearerRe.ReplaceAllString(out, "${1}<TOKEN_REDACTED>")
	out = authHeaderRe.ReplaceAllString(out, "${1}<AUTH_REDACTED>")
	out = cookieHeaderRe.ReplaceAllString(out, "${1}<COOKIE_REDACTED>")
	out = curlBasicRe.ReplaceAllString(out, "${1}<REDACTED>")
	out = dsnCredsRe.ReplaceAllString(out, "${1}<REDACTED>${3}")
	out = mysqlTCPCredRe.ReplaceAllString(out, "${1}<REDACTED>${3}")
	return kvSecretRe.ReplaceAllString(out, "${1}<REDACTED>")
}

// Any recursively redacts string values inside maps and slices.
func Any(v any) any {
	switch x := v.(type) {
	case string:
		return Text(x)
	case map[string]any:
		cp := make(map[string]any, len(x))
		for k, val := range x {
			cp[k] = Any(val)
		}
		return cp
	case []any:
		cp := make([]any, len(x))
		for i, val := range x {
			cp[i] = Any(val)
		}
		return cp
	case []string:
		cp := make([]string, len(x))
		for i, val := range x {
			cp[i] = Text(val)
		}
		return cp
	default:
		return v
	}
}
