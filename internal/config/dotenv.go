package config

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// FormatDotEnvValue wraps val in POSIX-safe single quotes so '!', '$', and '\' survive bash/zsh sourcing.
func FormatDotEnvValue(val string) string {
	return "'" + strings.ReplaceAll(val, "'", `'\''`) + "'"
}

// UpsertDotEnv updates matching KEY=... (or commented # KEY=...) lines in path, preserving existing
// comments and untouched keys, bootstrapping from template when path does not exist, and writing with mode 0600.
func UpsertDotEnv(path string, template []byte, updates map[string]string, orderedKeys []string) error {
	var raw string
	if b, err := os.ReadFile(path); err == nil {
		raw = string(b)
	} else if len(template) > 0 {
		raw = string(template)
	}

	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(raw, "\n")
	if len(lines) == 1 && lines[0] == "" {
		lines = nil
	}

	written := make(map[string]bool, len(updates))
	for i, line := range lines {
		key, isCommented := extractDotEnvLineKey(line)
		if key == "" {
			continue
		}
		val, ok := updates[key]
		if !ok || written[key] {
			continue
		}
		// Only overwrite active KEY=... lines immediately, or uncomment # KEY=... if no active line exists later.
		if isCommented && hasActiveKeyLater(lines[i+1:], key) {
			continue
		}
		lines[i] = key + "=" + FormatDotEnvValue(val)
		written[key] = true
	}

	var appended []string
	for _, k := range orderedKeys {
		if val, ok := updates[k]; ok && !written[k] {
			appended = append(appended, k+"="+FormatDotEnvValue(val))
			written[k] = true
		}
	}
	for _, k := range slices.Sorted(maps.Keys(updates)) {
		if !written[k] {
			appended = append(appended, k+"="+FormatDotEnvValue(updates[k]))
			written[k] = true
		}
	}

	if len(appended) > 0 {
		if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
			lines = append(lines, "")
		}
		lines = append(lines, appended...)
	}

	out := strings.Join(lines, "\n")
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(out), 0o600)
}

func extractDotEnvLineKey(line string) (string, bool) {
	s := strings.TrimSpace(strings.TrimPrefix(line, "\uFEFF"))
	if s == "" {
		return "", false
	}
	commented := false
	if strings.HasPrefix(s, "#") {
		commented = true
		s = strings.TrimSpace(strings.TrimLeft(s, "#"))
	}
	if strings.HasPrefix(s, "export ") || strings.HasPrefix(s, "export\t") {
		s = strings.TrimSpace(s[len("export"):])
	}
	key, _, ok := strings.Cut(s, "=")
	if !ok {
		return "", false
	}
	key = strings.TrimSpace(key)
	if !isEnvKeyName(key) {
		return "", false
	}
	return key, commented
}

func hasActiveKeyLater(rest []string, target string) bool {
	for _, line := range rest {
		if k, commented := extractDotEnvLineKey(line); !commented && k == target {
			return true
		}
	}
	return false
}

func isEnvKeyName(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}
