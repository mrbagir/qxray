package redact

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

var (
	jwtRe          = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.(?:[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{8,})`)
	bearerRe       = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9\-._~+/=]{12,}`)
	dsnCredsRe     = regexp.MustCompile(`((?:postgres|postgresql|mysql|redis|amqp|mongodb|https?)://[^:/@\s]+:)([^@\s]+)(@)`)
	mysqlTCPCredRe = regexp.MustCompile(`(\b[A-Za-z0-9_.-]+:)([^@\s]+)(@tcp\()`)
	kvSecretRe     = regexp.MustCompile(`(?i)(\b(?:[a-z0-9_-]*(?:password|passwd|secret|api[-_]?key|private[-_]?key|access[-_]?token|auth[-_]?token|refresh[-_]?token|session[-_]?token|k8s[-_]?token|auth_p|auth_pass|basic_auth)|token|pass)\\?["']?\s*[:=]\s*\[?\\?["']?)([^\s"',;}{\]\\]{4,})`)
	authHeaderRe   = regexp.MustCompile(`(?i)((?:Proxy-)?Authorization\\?["']?\s*[:=]\s*\[?\\?["']?)(Basic\s+[A-Za-z0-9+/=_-]+|Bearer\s+[A-Za-z0-9\-._~+/=]+)`)
	cookieHeaderRe = regexp.MustCompile(`(?i)((?:Set-)?Cookie\\?["']?\s*[:=]\s*\[?\\?["']?)([^\r\n"}{\]\\]+)`)
	curlBasicRe    = regexp.MustCompile(`(\s(?:-u|--user)\s+['"]?[^:\s'"]+:)(?:[^'"\s]+)`)
	sensitiveKeyRe = regexp.MustCompile(`(?i)^(?:[a-z0-9_-]*(?:password|passwd|secret|api[-_]?key|private[-_]?key|access[-_]?token|auth[-_]?token|refresh[-_]?token|session[-_]?token|k8s[-_]?token|auth_p|auth_pass|basic_auth)|token|pass|authorization|cookie|set-cookie)$`)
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

// JSON redacts string values inside valid serialized JSON while preserving key order and valid JSON escaping.
func JSON(raw []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(raw))
	lastKeySensitive := false
	sensitiveArrayDepth := 0

	for i := 0; i < len(raw); {
		ch := raw[i]
		if ch != '"' {
			out.WriteByte(ch)
			switch ch {
			case '[':
				if sensitiveArrayDepth > 0 {
					sensitiveArrayDepth++
				} else if lastKeySensitive {
					sensitiveArrayDepth = 1
					lastKeySensitive = false
				}
			case ']':
				if sensitiveArrayDepth > 0 {
					sensitiveArrayDepth--
				}
				lastKeySensitive = false
			case ',', '{', '}':
				lastKeySensitive = false
			}
			i++
			continue
		}

		// Locate matching unescaped closing quote.
		j := i + 1
		for ; j < len(raw); j++ {
			if raw[j] == '\\' {
				j++
				continue
			}
			if raw[j] == '"' {
				break
			}
		}
		if j >= len(raw) {
			out.Write(raw[i:])
			break
		}
		tok := raw[i : j+1]
		i = j + 1

		// Peek past whitespace to see if this string is an object key.
		k := i
		for k < len(raw) && (raw[k] == ' ' || raw[k] == '\t' || raw[k] == '\n' || raw[k] == '\r') {
			k++
		}
		isKey := k < len(raw) && raw[k] == ':'

		var val string
		if json.Unmarshal(tok, &val) != nil {
			out.Write(tok)
			lastKeySensitive = false
			continue
		}
		if isKey {
			out.Write(tok)
			lastKeySensitive = sensitiveKeyRe.MatchString(val)
			continue
		}

		if (lastKeySensitive || sensitiveArrayDepth > 0) && strings.TrimSpace(val) != "" {
			val = "<REDACTED>"
		} else {
			val = Text(val)
		}
		lastKeySensitive = false
		writeJSONString(&out, val)
	}
	return out.Bytes()
}

func writeJSONString(dst *bytes.Buffer, s string) {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	if enc.Encode(s) == nil {
		dst.Write(bytes.TrimSuffix(tmp.Bytes(), []byte{'\n'}))
		return
	}
	b, _ := json.Marshal(s)
	dst.Write(b)
}

// Any recursively redacts string values inside maps and slices.
func Any(v any) any {
	switch x := v.(type) {
	case string:
		return Text(x)
	case map[string]any:
		cp := make(map[string]any, len(x))
		for k, val := range x {
			if sensitiveKeyRe.MatchString(k) {
				cp[k] = redactSensitiveValue(val)
				continue
			}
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

func redactSensitiveValue(v any) any {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) != "" {
			return "<REDACTED>"
		}
		return x
	case []string:
		cp := make([]string, len(x))
		for i, s := range x {
			if strings.TrimSpace(s) != "" {
				cp[i] = "<REDACTED>"
			} else {
				cp[i] = s
			}
		}
		return cp
	case []any:
		cp := make([]any, len(x))
		for i, el := range x {
			cp[i] = redactSensitiveValue(el)
		}
		return cp
	default:
		return Any(v)
	}
}
