package probe

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	allowedFirstWord = map[string]bool{
		"SELECT":  true,
		"WITH":    true,
		"SHOW":    true,
		"EXPLAIN": true,
		"VALUES":  true,
		"TABLE":   true,
	}

	forbiddenKeywordRe = regexp.MustCompile(`(?i)\b(INSERT\s+(?:LOW_PRIORITY\s+|DELAYED\s+|HIGH_PRIORITY\s+|IGNORE\s+|OR\s+\w+\s+)?INTO|REPLACE\s+(?:LOW_PRIORITY\s+|DELAYED\s+)?INTO|UPDATE\b[\s\S]*?\bSET\b|DELETE\s+(?:LOW_PRIORITY\s+|QUICK\s+|IGNORE\s+|ONLY\s+)?(?:\S+\s+)?FROM\b|DROP\s+(?:TABLE|INDEX|VIEW|SCHEMA|DATABASE|FUNCTION|TRIGGER|PROCEDURE|EVENT)|ALTER\s+(?:TABLE|SYSTEM|ROLE|USER|DATABASE|SCHEMA|INDEX|VIEW|EVENT)|RENAME\s+TABLE|TRUNCATE\s+|CREATE\s+(?:TABLE|INDEX|VIEW|SCHEMA|DATABASE|FUNCTION|TRIGGER|ROLE|USER|PROCEDURE|EVENT|OR\s+REPLACE)|GRANT\s+|REVOKE\s+|COPY\s+.*\s+(?:TO|FROM)\b|LOAD\s+(?:DATA|XML)\b|CALL\s+|DO\s+\$|EXECUTE\s+|MERGE\s+INTO|LOCK\s+(?:TABLE|TABLES)\b|VACUUM\b|REINDEX\b|REFRESH\s+MATERIALIZED|COMMENT\s+ON|SECURITY\s+LABEL|DISCARD\s+|LISTEN\s+|NOTIFY\s+|UNLISTEN\s+|PREPARE\s+|DEALLOCATE\s+|HANDLER\s+|FLUSH\s+|RESET\s+|PURGE\s+|KILL\s+|INTO\s+(?:OUTFILE|DUMPFILE)|EXPLAIN\s+(?:\([^)]*\bANALYZE\b[^)]*\)|ANALYZE\b)|INTO\s+(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+|TABLE\s+)?[a-z_"` + "`" + `]|FOR\s+(?:NO\s+KEY\s+)?(?:UPDATE|SHARE)\b|(?:pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_rotate_logfile|pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|pg_sleep|lo_import|lo_export|lo_unlink|lo_create|lo_from_bytea|lo_put|setval|nextval|dblink_exec|dblink_connect|dblink_send_query|dblink|load_file|benchmark|sleep)\s*\()`)
)

// ValidateReadOnlySQL enforces that a SQL query is strictly single-statement and read-only.
// It validates under both standard SQL and MySQL backslash-escape quoting rules to prevent parser-differential bypasses.
func ValidateReadOnlySQL(sql string) error {
	for _, mysqlBackslash := range []bool{false, true} {
		cleaned, err := stripCommentsAndStrings(sql, mysqlBackslash)
		if err != nil {
			return err
		}
		if err := validateCleanedSQL(cleaned); err != nil {
			return err
		}
	}
	return nil
}

func validateCleanedSQL(cleaned string) error {
	trimmed := strings.TrimSpace(cleaned)
	trimmed = strings.TrimRight(trimmed, "; \t\n\r")
	if trimmed == "" {
		return errors.New("empty SQL statement")
	}
	if strings.Contains(trimmed, ";") {
		return errors.New("multi-statement SQL is not allowed")
	}

	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return errors.New("empty SQL statement")
	}
	first := strings.ToUpper(strings.TrimLeft(fields[0], "("))
	if !allowedFirstWord[first] {
		return fmt.Errorf("SQL statement starting with %q is not read-only", first)
	}

	if m := forbiddenKeywordRe.FindString(trimmed); m != "" {
		return fmt.Errorf("forbidden write/DDL keyword %q detected in SQL", strings.ToUpper(m))
	}
	return nil
}

// stripCommentsAndStrings removes SQL comments (-- and /* */) and replaces string literals with ”
// so keyword checks do not false-positive on string constants or get bypassed by comments.
func stripCommentsAndStrings(s string, mysqlBackslash bool) (string, error) {
	var b strings.Builder
	b.Grow(len(s))
	n := len(s)
	for i := 0; i < n; {
		// Line comment
		if i+1 < n && s[i] == '-' && s[i+1] == '-' {
			i += 2
			for i < n && s[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
			continue
		}
		// Block comment (reject MySQL executable comments /*! ... */)
		if i+1 < n && s[i] == '/' && s[i+1] == '*' {
			if i+2 < n && s[i+2] == '!' {
				return "", errors.New("executable SQL comments (/*! ... */) are not allowed")
			}
			i += 2
			closed := false
			for i+1 < n {
				if s[i] == '*' && s[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", errors.New("unterminated SQL block comment")
			}
			b.WriteByte(' ')
			continue
		}
		// Single-quoted string literal
		if s[i] == '\'' {
			i++
			closed := false
			for i < n {
				if mysqlBackslash && s[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if s[i] == '\'' {
					if i+1 < n && s[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", errors.New("unterminated SQL string literal")
			}
			b.WriteString("''")
			continue
		}
		// Dollar-quoted string literal ($$...$$ or $tag$...$tag$)
		if s[i] == '$' {
			if tag, endTagIdx, ok := matchDollarTag(s, i); ok {
				if closeIdx := strings.Index(s[endTagIdx:], tag); closeIdx >= 0 {
					i = endTagIdx + closeIdx + len(tag)
					b.WriteString("''")
					continue
				}
				return "", errors.New("unterminated SQL dollar-quoted string literal")
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String(), nil
}

func matchDollarTag(s string, start int) (string, int, bool) {
	if start+1 >= len(s) || s[start] != '$' {
		return "", 0, false
	}
	for j := start + 1; j < len(s); j++ {
		ch := s[j]
		if ch == '$' {
			return s[start : j+1], j + 1, true
		}
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_') {
			return "", 0, false
		}
	}
	return "", 0, false
}
