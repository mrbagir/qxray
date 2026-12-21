package provider

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
	"github.com/mrbagir/qxray/internal/redact"
)

const (
	defaultQueryTimeout = 5 * time.Second
	maxRowsReturned     = 50
)

var (
	pgPlaceholderRe = regexp.MustCompile(`\$\d+`)
	pgxEncodeArgRe  = regexp.MustCompile(`failed to encode args\[(\d+)\]:`)
)

// SQLClient executes strictly read-only queries against PostgreSQL (pgx) or MySQL/MariaDB (go-sql-driver/mysql).
type SQLClient struct {
	profile config.EnvProfile
}

func NewSQLClient(p config.EnvProfile) *SQLClient { return &SQLClient{profile: p} }

func (c *SQLClient) Configured() bool { return c.profile.DBConfigured() }

func (c *SQLClient) DefaultLabel() string {
	drv, _, name := c.profile.ResolveDB("default")
	return fmt.Sprintf("direct:%s (%s)", drv, name)
}

func (c *SQLClient) Ping(ctx context.Context, dbAlias string) error {
	driver, dsn, _ := c.profile.ResolveDB(dbAlias)
	if dsn == "" {
		return fmt.Errorf("sql database not configured for env %s (set DATABASE_URL or DB_%s_URL / DB_%s_HOST)", c.profile.Name, strings.ToUpper(strings.ReplaceAll(c.profile.Name, "-", "_")), strings.ToUpper(strings.ReplaceAll(c.profile.Name, "-", "_")))
	}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	if driver == "mysql" {
		db, err := sql.Open("mysql", dsn)
		if err != nil {
			return err
		}
		defer db.Close()
		return db.PingContext(tctx)
	}

	conn, err := pgx.Connect(tctx, dsn)
	if err != nil {
		return err
	}
	defer conn.Close(tctx)
	return conn.Ping(tctx)
}

func (c *SQLClient) Query(ctx context.Context, dbAlias, sqlText string, args ...any) (*probe.QueryResult, error) {
	tctx, cancel := context.WithTimeout(ctx, defaultQueryTimeout)
	defer cancel()
	return c.QueryWithLimit(tctx, dbAlias, sqlText, maxRowsReturned, args...)
}

// QueryWithLimit runs a strictly read-only SQL query and caps returned rows to maxRows.
func (c *SQLClient) QueryWithLimit(ctx context.Context, dbAlias, sqlText string, maxRows int, args ...any) (*probe.QueryResult, error) {
	if err := probe.ValidateReadOnlySQL(sqlText); err != nil {
		return nil, fmt.Errorf("sqlguard rejected query: %w", err)
	}
	driver, dsn, displayName := c.profile.ResolveDB(dbAlias)
	if dsn == "" {
		return nil, fmt.Errorf("sql database not configured for env %s (db=%s)", c.profile.Name, cmp.Or(strings.TrimSpace(dbAlias), "default"))
	}
	if maxRows <= 0 {
		maxRows = maxRowsReturned
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultQueryTimeout)
		defer cancel()
	}

	if driver == "mysql" {
		return queryMySQL(ctx, dsn, displayName, sqlText, maxRows, args...)
	}
	return queryPostgres(ctx, dsn, displayName, sqlText, maxRows, args...)
}

// ListTables returns up to limit non-system table names for read-only discovery (`qxray discover`).
func (c *SQLClient) ListTables(ctx context.Context, dbAlias string, limit int) ([]string, error) {
	if !c.Configured() {
		return nil, fmt.Errorf("sql database not configured")
	}
	if limit <= 0 {
		limit = 80
	}
	driver, _, _ := c.profile.ResolveDB(dbAlias)
	query := `SELECT table_schema || '.' || table_name AS tbl FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY table_schema, table_name LIMIT $1`
	if driver == "mysql" {
		query = `SELECT CONCAT(table_schema, '.', table_name) AS tbl FROM information_schema.tables WHERE table_schema = DATABASE() ORDER BY table_name LIMIT ?`
	}
	res, err := c.QueryWithLimit(ctx, dbAlias, query, limit, limit)
	if err != nil {
		return nil, err
	}
	tables := make([]string, 0, res.RowCount)
	for _, r := range res.Rows {
		if s := firstNonEmpty(fmt.Sprint(r["tbl"])); s != "" {
			tables = append(tables, s)
		}
	}
	return tables, nil
}

// ListDatabases returns up to limit non-template/non-system database names on the configured server.
func (c *SQLClient) ListDatabases(ctx context.Context, limit int) ([]string, error) {
	if !c.Configured() {
		return nil, fmt.Errorf("sql database not configured")
	}
	if limit <= 0 {
		limit = 200
	}
	driver, _, _ := c.profile.ResolveDB("default")
	query := `SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname LIMIT $1`
	if driver == "mysql" {
		query = `SELECT schema_name AS datname FROM information_schema.schemata WHERE schema_name NOT IN ('mysql','information_schema','performance_schema','sys') ORDER BY schema_name LIMIT ?`
	}
	res, err := c.QueryWithLimit(ctx, "default", query, limit, limit)
	if err != nil {
		return nil, err
	}
	dbs := make([]string, 0, res.RowCount)
	for _, r := range res.Rows {
		if s := firstNonEmpty(fmt.Sprint(r["datname"])); s != "" {
			dbs = append(dbs, s)
		}
	}
	return dbs, nil
}

func queryPostgres(ctx context.Context, dsn, displayName, sqlText string, maxRows int, args ...any) (*probe.QueryResult, error) {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)

	execArgs := slices.Clone(args)
	var (
		rows pgx.Rows
		qErr error
	)
	for attempt := 0; attempt <= len(execArgs); attempt++ {
		rows, qErr = conn.Query(ctx, sqlText, execArgs...)
		if qErr == nil {
			break
		}
		if nextArgs, ok := coercePostgresArgOnEncodeErr(qErr, execArgs); ok {
			execArgs = nextArgs
			continue
		}
		return nil, qErr
	}
	if qErr != nil {
		return nil, qErr
	}
	defer rows.Close()

	descs := rows.FieldDescriptions()
	cols := make([]string, len(descs))
	for i, d := range descs {
		cols[i] = string(d.Name)
	}

	outRows := make([]map[string]any, 0)
	truncated := false
	for rows.Next() {
		if len(outRows) >= maxRows {
			truncated = true
			break
		}
		vals, err := rows.Values()
		if err != nil {
			return nil, err
		}
		rowMap := make(map[string]any, len(cols))
		for i, col := range cols {
			rowMap[col] = normalizeDBValue(vals[i])
		}
		outRows = append(outRows, rowMap)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &probe.QueryResult{
		Columns:   cols,
		Rows:      outRows,
		RowCount:  len(outRows),
		Truncated: truncated,
		Provider:  "direct:postgres:" + displayName,
	}, nil
}

func queryMySQL(ctx context.Context, dsn, displayName, sqlText string, maxRows int, args ...any) (*probe.QueryResult, error) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	normalizedSQL := convertMySQLPlaceholders(sqlText)
	rows, err := db.QueryContext(ctx, normalizedSQL, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	outRows := make([]map[string]any, 0)
	truncated := false
	for rows.Next() {
		if len(outRows) >= maxRows {
			truncated = true
			break
		}
		rawVals := make([]any, len(cols))
		scanPtrs := make([]any, len(cols))
		for i := range rawVals {
			scanPtrs[i] = &rawVals[i]
		}
		if err := rows.Scan(scanPtrs...); err != nil {
			return nil, err
		}
		rowMap := make(map[string]any, len(cols))
		for i, col := range cols {
			rowMap[col] = normalizeDBValue(rawVals[i])
		}
		outRows = append(outRows, rowMap)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &probe.QueryResult{
		Columns:   cols,
		Rows:      outRows,
		RowCount:  len(outRows),
		Truncated: truncated,
		Provider:  "direct:mysql:" + displayName,
	}, nil
}

// coercePostgresArgOnEncodeErr adapts int64 <-> string argument type when pgx rejects
// a parameter encoding against a TEXT/VARCHAR (OID 25/1043) or INT (OID 20/23) column.
func coercePostgresArgOnEncodeErr(err error, args []any) ([]any, bool) {
	if err == nil || len(args) == 0 {
		return nil, false
	}
	msg := err.Error()
	m := pgxEncodeArgRe.FindStringSubmatch(msg)
	if len(m) < 2 {
		return nil, false
	}
	idx, convErr := strconv.Atoi(m[1])
	if convErr != nil || idx < 0 || idx >= len(args) {
		return nil, false
	}
	next := slices.Clone(args)
	switch v := next[idx].(type) {
	case int64:
		if strings.Contains(msg, "OID 25") || strings.Contains(msg, "OID 1043") || strings.Contains(msg, "for text") || strings.Contains(msg, "for varchar") {
			next[idx] = strconv.FormatInt(v, 10)
			return next, true
		}
	case string:
		if strings.Contains(msg, "OID 20") || strings.Contains(msg, "OID 23") || strings.Contains(msg, "for int") {
			if n, pErr := strconv.ParseInt(strings.TrimSpace(v), 10, 64); pErr == nil {
				next[idx] = n
				return next, true
			}
		}
	}
	return nil, false
}

// convertMySQLPlaceholders converts Postgres-style $1/$2 positional parameters to ? when no ? is present.
func convertMySQLPlaceholders(q string) string {
	if strings.Contains(q, "?") || !strings.Contains(q, "$") {
		return q
	}
	return pgPlaceholderRe.ReplaceAllString(q, "?")
}

func normalizeDBValue(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case time.Time:
		return x.Format(time.RFC3339)
	case []byte:
		s := strings.TrimSpace(string(x))
		if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
			var parsed any
			if err := json.Unmarshal(x, &parsed); err == nil {
				return redact.Any(parsed)
			}
		}
		return redact.Text(s)
	case string:
		return redact.Text(x)
	default:
		return redact.Any(x)
	}
}
