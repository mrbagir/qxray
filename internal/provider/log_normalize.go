package provider

import (
	"cmp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mrbagir/qxray/internal/probe"
	"github.com/mrbagir/qxray/internal/redact"
)

// normalizeLogEntries enforces the uniform cross-provider log contract across K8s, Loki, Kibana, and HyperDX:
// strip ANSI escapes, redact secrets, cap message/raw length safely on UTF-8 rune boundaries,
// normalize Level/TraceID/App, and sort entries chronologically ascending (oldest -> newest).
func normalizeLogEntries(entries []probe.LogEntry) []probe.LogEntry {
	for i := range entries {
		e := &entries[i]
		e.Message = truncateUTF8(redact.Text(stripANSI(e.Message)), maxProviderLogChars)
		if e.Raw != "" {
			e.Raw = truncateUTF8(redact.Text(stripANSI(e.Raw)), maxProviderLogChars)
		}
		src := e.Message
		if e.Raw != "" {
			src = e.Raw
		}
		if strings.TrimSpace(e.Level) == "" {
			e.Level = detectLogLevel(src)
		} else {
			e.Level = strings.ToUpper(strings.TrimSpace(e.Level))
		}
		if strings.TrimSpace(e.TraceID) == "" {
			e.TraceID = probe.ExtractTraceID(src)
		}
		if strings.TrimSpace(e.App) == "" && strings.TrimSpace(e.Pod) != "" {
			e.App = k8sDeploymentPodSuffixRe.ReplaceAllString(strings.TrimSuffix(strings.TrimSpace(e.Pod), ":previous"), "")
		}
	}
	sortLogEntriesAsc(entries)
	return entries
}

func sortLogEntriesAsc(entries []probe.LogEntry) {
	if len(entries) < 2 {
		return
	}
	slices.SortStableFunc(entries, func(a, b probe.LogEntry) int {
		ta, okA := parseLogTimestamp(a.Timestamp)
		tb, okB := parseLogTimestamp(b.Timestamp)
		if okA && okB {
			if ta.Before(tb) {
				return -1
			}
			if ta.After(tb) {
				return 1
			}
			return 0
		}
		return cmp.Compare(a.Timestamp, b.Timestamp)
	})
}

func parseLogTimestamp(ts string) (time.Time, bool) {
	s := strings.TrimSpace(ts)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func truncateUTF8(s string, maxChars int) string {
	if maxChars <= 0 || len(s) <= maxChars {
		return s
	}
	if utf8.RuneCountInString(s) <= maxChars {
		return s
	}
	n := 0
	for i := range s {
		if n == maxChars {
			return s[:i] + "..."
		}
		n++
	}
	return s
}
