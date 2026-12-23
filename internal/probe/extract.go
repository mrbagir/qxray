package probe

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mrbagir/qxray/internal/redact"
)

// HighSignalLogKeywords defines the shared high-signal log tokens used by log selection and AI formatting.
var HighSignalLogKeywords = []string{"http://", "https://", "payload", "responsecode", "errorcode", "timeout", "panic", "exception"}

var (
	entityIDExtractRe   = regexp.MustCompile(`(?i)(?:order_?id|task_?id|entity_?id|payment_?id|job_?id)["':\s=]+([A-Za-z0-9_-]{4,32})`)
	traceIDKVRe         = regexp.MustCompile(`(?i)(?:trace_?id|correlation_?id|request_?id|x-request-id|process_?id)["']?\s*[:=]\s*["']?([A-Za-z0-9_.-]{4,64})`)
	nestedTraceIDRe     = regexp.MustCompile(`(?i)"trace"\s*:\s*\{\s*"id"\s*:\s*"([A-Za-z0-9_.-]{4,64})"`)
	ctxValueTraceRe     = regexp.MustCompile(`(?i)WithValue\((?:trace_?id|correlation_?id|request_?id|process_?id)\s*,\s*([A-Za-z0-9_.-]{4,64})\)`)
	wildcardAndSplitRe  = regexp.MustCompile(`\.\*|\.\+`)
	uuidPatternRe       = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	pureDigitsRe        = regexp.MustCompile(`^\d+$`)
	pureHexHashRe       = regexp.MustCompile(`^[0-9a-f]{7,}$`)
	prefixedNumericIDRe = regexp.MustCompile(`^[A-Za-z][A-Za-z_-]*(\d{3,})(?:-\d+)?$`)
	clusterTSRe         = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)
	clusterUUIDRe       = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	clusterHexRe        = regexp.MustCompile(`(?i)\b[0-9a-f]{16,}\b`)
	clusterLongNumRe    = regexp.MustCompile(`\b\d{5,}\b`)
)

// ExtractTraceID extracts a trace/correlation/request/process ID from JSON (snake_case, camelCase, nested),
// logfmt, or plain-text log lines, rejecting placeholder literals such as null/none/true/false.
func ExtractTraceID(raw string) string {
	for _, m := range traceIDKVRe.FindAllStringSubmatch(raw, -1) {
		if len(m) > 1 {
			if val := cleanExtractedTraceID(m[1]); val != "" {
				return val
			}
		}
	}
	if m := nestedTraceIDRe.FindStringSubmatch(raw); len(m) > 1 {
		if val := cleanExtractedTraceID(m[1]); val != "" {
			return val
		}
	}
	if m := ctxValueTraceRe.FindStringSubmatch(raw); len(m) > 1 {
		if val := cleanExtractedTraceID(m[1]); val != "" {
			return val
		}
	}
	return ""
}

func cleanExtractedTraceID(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "null", "none", "undefined", "false", "true":
		return ""
	default:
		return strings.TrimSpace(s)
	}
}

// EscapeSQLStr safely escapes string literals for ClickHouse/SQL WHERE clauses.
func EscapeSQLStr(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, "'", "''")
}

// SplitGrepTerms normalizes BRE alternation (\|) and splits non-empty OR terms.
func SplitGrepTerms(raw string) []string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	normalized := strings.ReplaceAll(s, `\|`, "|")
	var terms []string
	for _, part := range strings.Split(normalized, "|") {
		if t := strings.TrimSpace(part); t != "" {
			terms = append(terms, t)
		}
	}
	if len(terms) == 0 {
		return []string{s}
	}
	return terms
}

// CompileGrepMatcher compiles a case-insensitive regex/OR matcher for --grep
// (supporting both | and \| alternation), falling back to substring match if invalid regex.
func CompileGrepMatcher(raw string) func(string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	normalized := strings.ReplaceAll(s, `\|`, "|")
	if re, err := regexp.Compile("(?i)" + normalized); err == nil {
		return re.MatchString
	}
	lower := strings.ToLower(s)
	return func(line string) bool {
		return strings.Contains(strings.ToLower(line), lower)
	}
}

// LogFilter represents a parsed --grep or trace filter normalized into OR branches of AND terms.
// Example: "Inquiry.*PLN|Timeout" -> Branches: [["Inquiry", "PLN"], ["Timeout"]].
type LogFilter struct {
	Raw      string
	Branches [][]string
}

// ParseLogFilter parses a grep/trace query into canonical OR-of-AND branches shared by all log providers.
func ParseLogFilter(raw string) LogFilter {
	s := strings.TrimSpace(raw)
	if s == "" {
		return LogFilter{}
	}
	orTerms := SplitGrepTerms(s)
	branches := make([][]string, 0, len(orTerms))
	for _, t := range orTerms {
		var andParts []string
		for _, p := range wildcardAndSplitRe.Split(t, -1) {
			if p = strings.TrimSpace(p); p != "" {
				andParts = append(andParts, p)
			}
		}
		if len(andParts) == 0 {
			andParts = []string{t}
		}
		branches = append(branches, andParts)
	}
	return LogFilter{Raw: s, Branches: branches}
}

// BuildSQLGrepClause builds a ClickHouse/SQL ILIKE predicate supporting |, \|, .*, and .+ operators.
func BuildSQLGrepClause(raw string) string {
	f := ParseLogFilter(raw)
	if len(f.Branches) == 0 {
		return ""
	}
	branchClauses := make([]string, 0, len(f.Branches))
	for _, andParts := range f.Branches {
		if len(andParts) == 1 {
			branchClauses = append(branchClauses, fmt.Sprintf("log ILIKE '%%%s%%'", EscapeSQLStr(andParts[0])))
			continue
		}
		ands := make([]string, len(andParts))
		for i, p := range andParts {
			ands[i] = fmt.Sprintf("log ILIKE '%%%s%%'", EscapeSQLStr(p))
		}
		branchClauses = append(branchClauses, "("+strings.Join(ands, " AND ")+")")
	}
	if len(branchClauses) == 1 {
		return branchClauses[0]
	}
	return "(" + strings.Join(branchClauses, " OR ") + ")"
}

func normalizeEntityInput(raw string) string {
	s := strings.TrimSpace(raw)
	if uuidPatternRe.MatchString(s) || pureDigitsRe.MatchString(s) || pureHexHashRe.MatchString(s) {
		return s
	}
	if m := prefixedNumericIDRe.FindStringSubmatch(s); len(m) == 2 {
		return m[1]
	}
	return s
}

func matchesQueryWhen(when string, rctx ResolvedContext) bool {
	w := strings.ToLower(strings.TrimSpace(when))
	switch w {
	case "", "always":
		return true
	case "numeric":
		_, err := strconv.ParseInt(strings.TrimSpace(rctx.ID), 10, 64)
		return err == nil
	case "uuid":
		return uuidPatternRe.MatchString(strings.TrimSpace(rctx.RawInput)) || uuidPatternRe.MatchString(strings.TrimSpace(rctx.TraceID))
	case "id":
		return strings.TrimSpace(rctx.ID) != ""
	case "raw_input", "input":
		return strings.TrimSpace(rctx.RawInput) != ""
	case "trace_id":
		return strings.TrimSpace(rctx.TraceID) != ""
	case "entity_type":
		return strings.TrimSpace(rctx.EntityType) != ""
	default:
		if rctx.Vars != nil {
			return strings.TrimSpace(rctx.Vars[w]) != ""
		}
		return false
	}
}

func resolveQueryParams(paramNames []string, rctx ResolvedContext) []any {
	args := make([]any, 0, len(paramNames))
	for _, p := range paramNames {
		key := strings.ToLower(strings.TrimSpace(p))
		forceText := false
		if base, ok := strings.CutSuffix(key, "_text"); ok && base != "" {
			key, forceText = base, true
		} else if base, ok := strings.CutSuffix(key, "_str"); ok && base != "" {
			key, forceText = base, true
		}

		var raw string
		switch key {
		case "id":
			raw = rctx.ID
		case "raw_input", "input":
			args = append(args, cmp.Or(strings.TrimSpace(rctx.RawInput), rctx.ID))
			continue
		case "trace_id":
			args = append(args, rctx.TraceID)
			continue
		case "entity_type":
			args = append(args, rctx.EntityType)
			continue
		case "last_minutes":
			args = append(args, rctx.LastWindowMinute)
			continue
		default:
			if rctx.Vars != nil {
				if v, ok := rctx.Vars[key]; ok {
					raw = v
				}
			}
			if raw == "" {
				raw = rctx.ID
			}
		}
		if forceText {
			args = append(args, raw)
		} else {
			args = append(args, parseInt64OrStr(raw))
		}
	}
	return args
}

func applyQueryExtracts(extract map[string]string, row map[string]any, rctx *ResolvedContext) {
	if len(extract) == 0 || len(row) == 0 {
		return
	}
	for varName, colName := range extract {
		vKey := strings.ToLower(strings.TrimSpace(varName))
		cKey := strings.TrimSpace(colName)
		if vKey == "" || cKey == "" {
			continue
		}
		val := nonNilStr(row[cKey])
		if val == "" {
			continue
		}
		switch vKey {
		case "id":
			rctx.ID = val
		case "entity_type":
			rctx.EntityType = val
		case "trace_id":
			rctx.TraceID = val
		default:
			if rctx.Vars == nil {
				rctx.Vars = make(map[string]string)
			}
			rctx.Vars[vKey] = val
		}
	}
}

func buildCorrelationGrep(rctx ResolvedContext) string {
	var terms []string
	rawTrim := strings.TrimSpace(rctx.RawInput)
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || (len(v) < 4 && v != rawTrim) || slices.Contains(terms, v) {
			return
		}
		terms = append(terms, v)
	}
	add(rctx.RawInput)
	add(rctx.ID)
	add(rctx.TraceID)
	for _, k := range []string{"correlation_id", "external_id", "request_id", "process_id"} {
		if rctx.Vars != nil {
			add(rctx.Vars[k])
		}
	}
	return strings.Join(terms, "|")
}

func parseInt64OrStr(s string) any {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) > 1 && trimmed[0] == '0' {
		return trimmed
	}
	if n, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		return n
	}
	return trimmed
}

// evaluateQueryRowFailure applies opt-out (detect_errors: false), declarative fail_when rules
// (bypassing heuristics when defined), or the built-in heuristic extractRowError fallback.
func evaluateQueryRowFailure(q YAMLQuery, row map[string]any) (Severity, string) {
	if q.DetectErrors != nil && !*q.DetectErrors {
		return "", ""
	}
	if len(q.FailWhen) > 0 {
		for _, r := range q.FailWhen {
			val := nonNilStr(row[r.Column])
			if val == "" {
				continue
			}
			matched := false
			if len(r.In) > 0 && slices.ContainsFunc(r.In, func(v string) bool { return strings.EqualFold(val, strings.TrimSpace(v)) }) {
				matched = true
			}
			if !matched && len(r.NotIn) > 0 && !slices.ContainsFunc(r.NotIn, func(v string) bool { return strings.EqualFold(val, strings.TrimSpace(v)) }) {
				matched = true
			}
			if !matched && strings.TrimSpace(r.Regex) != "" {
				re := r.compiledRe
				if re == nil {
					re, _ = regexp.Compile(r.Regex)
				}
				if re != nil && re.MatchString(val) {
					matched = true
				}
			}
			if matched {
				sev := Severity(strings.ToUpper(strings.TrimSpace(string(r.Severity))))
				if sev != SeverityWarn {
					sev = SeverityCrit
				}
				msg := fmt.Sprintf("%s=%s", r.Column, val)
				if r.MessageColumn != "" {
					if desc := nonNilStr(row[r.MessageColumn]); desc != "" {
						msg += " (" + desc + ")"
					}
				}
				return sev, msg
			}
		}
		return "", ""
	}
	if errMsg := extractRowError(row); errMsg != "" {
		return SeverityCrit, errMsg
	}
	return "", ""
}

func extractRowError(row map[string]any) string {
	// Tier 1: flat error columns
	for _, k := range []string{"error_message", "err_msg", "status_message", "error"} {
		if s := nonNilStr(row[k]); s != "" {
			return fmt.Sprintf("%s=%s", k, s)
		}
	}

	// Tier 2: JSON response columns
	respCols := make([]string, 0)
	for k := range row {
		if strings.Contains(strings.ToLower(k), "response") {
			respCols = append(respCols, k)
		}
	}
	slices.Sort(respCols)
	for _, k := range respCols {
		var obj map[string]any
		switch x := row[k].(type) {
		case map[string]any:
			obj = x
		case string:
			if trimmed := strings.TrimSpace(x); strings.HasPrefix(trimmed, "{") {
				_ = json.Unmarshal([]byte(trimmed), &obj)
			}
		}
		if obj != nil {
			if detail := extractJSONResponseError(obj, 0, false); detail != "" {
				return fmt.Sprintf("%s: %s", k, detail)
			}
		}
	}

	// Tier 3: failure status description columns
	failureTokens := []string{"fail", "error", "timeout", "timed out", "declined", "aborted", "reversal", "reversed"}
	for _, k := range []string{"status_desc", "status_description", "state_desc", "step_desc"} {
		s := nonNilStr(row[k])
		if s == "" || len(s) > 80 {
			continue
		}
		lower := strings.ToLower(s)
		if !slices.ContainsFunc(failureTokens, func(tok string) bool { return strings.Contains(lower, tok) }) {
			continue
		}
		if sc := nonNilStr(row["status_code"]); sc != "" {
			return fmt.Sprintf("%s=%s (status_code=%s)", k, s, sc)
		}
		return fmt.Sprintf("%s=%s", k, s)
	}
	return ""
}

func extractJSONResponseError(obj map[string]any, depth int, inErrorObj bool) string {
	lowerMap := make(map[string]any, len(obj))
	for k, v := range obj {
		lowerMap[strings.ToLower(k)] = v
	}

	firstField := func(candidates ...string) string {
		for _, c := range candidates {
			if s := jsonScalarStr(lowerMap[c]); s != "" {
				return s
			}
		}
		return ""
	}

	errCodeKeys := []string{"errorcode", "error_code", "err_code", "errcode"}
	if inErrorObj {
		errCodeKeys = append(errCodeKeys, "code")
	}
	errCode := firstField(errCodeKeys...)
	respCode := firstField("responsecode", "response_code", "rc")
	msg := firstField("responsemessage", "response_message", "errormessage", "error_message", "err_msg", "message", "msg", "description")

	var errVal string
	var errBoolTrue bool
	if rawErr := lowerMap["error"]; rawErr != nil {
		if b, ok := rawErr.(bool); ok {
			errBoolTrue = b
		} else if s := jsonScalarStr(rawErr); s != "" {
			switch strings.ToLower(s) {
			case "false", "null", "none", "ok", "<nil>":
			default:
				errVal = s
			}
		}
	}

	if !isSuccessCode(errCode) || !isSuccessCode(respCode) || errVal != "" || errBoolTrue {
		var parts []string
		if !isSuccessCode(errCode) {
			parts = append(parts, "errorCode="+errCode)
		}
		if !isSuccessCode(respCode) {
			parts = append(parts, "responseCode="+respCode)
		}
		if errVal != "" && errVal != msg {
			parts = append(parts, "error="+errVal)
		}
		if msg != "" {
			if len(msg) > 160 {
				msg = msg[:160] + "..."
			}
			parts = append(parts, "message="+msg)
		}
		if len(parts) > 0 {
			return strings.Join(parts, " ")
		}
		if errBoolTrue {
			return "error=true"
		}
	}

	if depth < 3 {
		for _, k := range slices.Sorted(maps.Keys(obj)) {
			if child, ok := obj[k].(map[string]any); ok {
				if detail := extractJSONResponseError(child, depth+1, strings.ToLower(k) == "error"); detail != "" {
					return detail
				}
			}
		}
	}
	return ""
}

func nonNilStr(v any) string {
	if v == nil {
		return ""
	}
	if s := strings.TrimSpace(fmt.Sprint(v)); s != "<nil>" {
		return s
	}
	return ""
}

func jsonScalarStr(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	default:
		return ""
	}
}

func isSuccessCode(code string) bool {
	c := strings.ToLower(strings.TrimSpace(code))
	switch c {
	case "", "200", "201", "202", "ok", "success", "none", "null":
		return true
	}
	if strings.Trim(c, "0") == "" {
		return true
	}
	if i := strings.LastIndexByte(c, '-'); i > 0 {
		suffix := c[i+1:]
		return suffix != "" && strings.Trim(suffix, "0") == ""
	}
	return false
}

func clusterLogs(logs []LogEntry) ([]map[string]any, []string, []string) {
	counts := make(map[string]int)
	samples := make(map[string]LogEntry)
	idSet := make(map[string]struct{})
	traceSet := make(map[string]struct{})

	for _, l := range logs {
		sig := normalizeClusterSignature(redact.Text(cmp.Or(strings.TrimSpace(l.App), strings.TrimSpace(l.Pod), "unknown") + ": " + l.Message))
		if len(sig) > 110 {
			sig = sig[:110]
		}
		counts[sig]++
		if _, ok := samples[sig]; !ok {
			samples[sig] = l
		}
		if l.TraceID != "" {
			traceSet[l.TraceID] = struct{}{}
		}
		combined := l.Message + " " + l.Raw
		if m := entityIDExtractRe.FindStringSubmatch(combined); len(m) > 1 {
			idSet[m[1]] = struct{}{}
		}
		if tid := ExtractTraceID(combined); tid != "" {
			traceSet[tid] = struct{}{}
		}
	}

	sigs := slices.SortedFunc(maps.Keys(counts), func(a, b string) int {
		if c := cmp.Compare(counts[b], counts[a]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	limit := min(len(sigs), 10)
	clusters := make([]map[string]any, 0, limit)
	for _, sig := range sigs[:limit] {
		clusters = append(clusters, map[string]any{
			"count":     counts[sig],
			"signature": sig,
			"app":       samples[sig].App,
			"pod":       samples[sig].Pod,
		})
	}
	return clusters, slices.Sorted(maps.Keys(idSet)), slices.Sorted(maps.Keys(traceSet))
}

// normalizeClusterSignature masks variable timestamps, UUIDs, long hex tokens, and long numbers
// so identical errors with different request IDs or leading timestamps group into a single cluster.
func normalizeClusterSignature(s string) string {
	s = clusterTSRe.ReplaceAllString(s, "<ts>")
	s = clusterUUIDRe.ReplaceAllString(s, "<uuid>")
	s = clusterHexRe.ReplaceAllString(s, "<hex>")
	return clusterLongNumRe.ReplaceAllString(s, "<num>")
}

// splitCSVApps splits a comma-separated --app filter into deduplicated non-empty names.
func splitCSVApps(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// selectRelevantLogs prioritizes the most recent incident-rule matches, ERROR/WARN, and API error/URL lines
// over routine INFO lines while preserving original chronological order.
func selectRelevantLogs(logs []LogEntry, maxCount int, isRuleMatch func(LogEntry) bool) []LogEntry {
	if len(logs) <= maxCount {
		return logs
	}
	pick := make([]bool, len(logs))
	picked := 0

	// Pass 1: prioritize logs matching incident rules so rule-triggered findings always appear in timeline.
	if isRuleMatch != nil {
		for i := len(logs) - 1; i >= 0 && picked < maxCount; i-- {
			if isRuleMatch(logs[i]) {
				pick[i] = true
				picked++
			}
		}
	}
	for i := len(logs) - 1; i >= 0 && picked < maxCount; i-- {
		if pick[i] {
			continue
		}
		l := logs[i]
		lvl := strings.ToUpper(l.Level)
		lower := strings.ToLower(l.Message)
		hot := lvl == "ERROR" || lvl == "WARN" || slices.ContainsFunc(HighSignalLogKeywords, func(w string) bool { return strings.Contains(lower, w) })
		if hot {
			pick[i] = true
			picked++
			if i > 0 && !pick[i-1] && picked < maxCount {
				pick[i-1] = true
				picked++
			}
		}
	}
	for i := len(logs) - 1; i >= 0 && picked < maxCount; i-- {
		if !pick[i] {
			pick[i] = true
			picked++
		}
	}
	out := make([]LogEntry, 0, picked)
	for i, l := range logs {
		if pick[i] {
			out = append(out, l)
		}
	}
	return out
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	out := cmp.Or(b.String(), "run")
	return out[:min(len(out), 24)]
}
