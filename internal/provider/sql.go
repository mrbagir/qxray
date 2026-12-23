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
	"sync"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
	"github.com/mrbagir/qxray/internal/redact"
)

const (
	defaultQueryTimeout = 5 * time.Second
	maxRowsReturned     = 50
)

var (
	pgxEncodeArgRe = regexp.MustCompile(`failed to encode args\[(\d+)\]:`)
)

// SQLClient executes strictly read-only queries against PostgreSQL (pgxpool) or MySQL/MariaDB (go-sql-driver/mysql),
// reusing concurrent-safe per-DSN connection pools across queries within a single CLI run.
type SQLClient struct {
	profile  config.EnvProfile
	mu       sync.Mutex
	pgPools  map[string]*pgxpool.Pool
	mysqlDBs map[string]*sql.DB
}

func NewSQLClient(p config.EnvProfile) *SQLClient {
	return &SQLClient{
		profile:  p,
		pgPools:  make(map[string]*pgxpool.Pool),
		mysqlDBs: make(map[string]*sql.DB),
	}
}

// Close releases all cached PostgreSQL and MySQL pools opened during this run.
func (c *SQLClient) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	pg := c.pgPools
	my := c.mysqlDBs
	c.pgPools = make(map[string]*pgxpool.Pool)
	c.mysqlDBs = make(map[string]*sql.DB)
	c.mu.Unlock()
	for _, p := range pg {
		p.Close()
	}
	for _, d := range my {
		_ = d.Close()
	}
}

func (c *SQLClient) getPostgresPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	c.mu.Lock()
	if p, ok := c.pgPools[dsn]; ok {
		c.mu.Unlock()
		return p, nil
	}
	c.mu.Unlock()

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 2
	cfg.MinConns = 0
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", probe.ErrUnreachable, err)
	}

	c.mu.Lock()
	if existing, ok := c.pgPools[dsn]; ok {
		c.mu.Unlock()
		pool.Close()
		return existing, nil
	}
	if c.pgPools == nil {
		c.pgPools = make(map[string]*pgxpool.Pool)
	}
	c.pgPools[dsn] = pool
	c.mu.Unlock()
	return pool, nil
}

func (c *SQLClient) getMySQLDB(dsn string) (*sql.DB, error) {
	c.mu.Lock()
	if db, ok := c.mysqlDBs[dsn]; ok {
		c.mu.Unlock()
		return db, nil
	}
	c.mu.Unlock()

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(2)

	c.mu.Lock()
	if existing, ok := c.mysqlDBs[dsn]; ok {
		c.mu.Unlock()
		_ = db.Close()
		return existing, nil
	}
	if c.mysqlDBs == nil {
		c.mysqlDBs = make(map[string]*sql.DB)
	}
	c.mysqlDBs[dsn] = db
	c.mu.Unlock()
	return db, nil
}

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
		return c.queryMySQL(ctx, dsn, displayName, sqlText, maxRows, args...)
	}
	return c.queryPostgres(ctx, dsn, displayName, sqlText, maxRows, args...)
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

func (c *SQLClient) queryPostgres(ctx context.Context, dsn, displayName, sqlText string, maxRows int, args ...any) (*probe.QueryResult, error) {
	pool, err := c.getPostgresPool(ctx, dsn)
	if err != nil {
		return nil, err
	}

	execArgs := slices.Clone(args)
	var (
		tx   pgx.Tx
		rows pgx.Rows
		qErr error
	)
	for attempt := 0; attempt <= len(execArgs); attempt++ {
		tx, qErr = pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if qErr != nil {
			return nil, fmt.Errorf("%w: %w", probe.ErrUnreachable, qErr)
		}
		rows, qErr = tx.Query(ctx, sqlText, execArgs...)
		if qErr == nil {
			break
		}
		rollbackPgTx(tx)
		if nextArgs, ok := coercePostgresArgOnEncodeErr(qErr, execArgs); ok {
			execArgs = nextArgs
			continue
		}
		return nil, qErr
	}
	if qErr != nil {
		return nil, qErr
	}
	defer rollbackPgTx(tx)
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

func rollbackPgTx(tx pgx.Tx) {
	rbCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = tx.Rollback(rbCtx)
}

func (c *SQLClient) queryMySQL(ctx context.Context, dsn, displayName, sqlText string, maxRows int, args ...any) (*probe.QueryResult, error) {
	db, err := c.getMySQLDB(dsn)
	if err != nil {
		return nil, err
	}

	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", probe.ErrUnreachable, err)
	}
	defer tx.Rollback()

	normalizedSQL, boundArgs, err := convertMySQLPlaceholders(sqlText, args)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, normalizedSQL, boundArgs...)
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

// convertMySQLPlaceholders converts Postgres-style $1/$2 positional parameters to ? when no ? is present,
// expanding and reordering bound arguments to match repeated or out-of-order references (e.g. WHERE id = $1 OR ref = $1).
func convertMySQLPlaceholders(q string, args []any) (string, []any, error) {
	if strings.Contains(q, "?") || !strings.Contains(q, "$") {
		return q, args, nil
	}
	var (
		b       strings.Builder
		outArgs []any
		changed bool
	)
	b.Grow(len(q))
	for i := 0; i < len(q); {
		if q[i] == '\'' {
			start := i
			i++
			for i < len(q) {
				if q[i] == '\\' && i+1 < len(q) {
					i += 2
					continue
				}
				if q[i] == '\'' {
					if i+1 < len(q) && q[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			b.WriteString(q[start:i])
			continue
		}
		if q[i] == '$' && i+1 < len(q) && q[i+1] >= '0' && q[i+1] <= '9' {
			j := i + 1
			for j < len(q) && q[j] >= '0' && q[j] <= '9' {
				j++
			}
			idx, err := strconv.Atoi(q[i+1 : j])
			if err != nil || idx < 1 || idx > len(args) {
				return "", nil, fmt.Errorf("placeholder %s out of range (have %d args)", q[i:j], len(args))
			}
			outArgs = append(outArgs, args[idx-1])
			b.WriteByte('?')
			changed = true
			i = j
			continue
		}
		b.WriteByte(q[i])
		i++
	}
	if !changed {
		return q, args, nil
	}
	return b.String(), outArgs, nil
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
		s := strings.TrimSpace(x)
		if (strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[")) && json.Valid([]byte(s)) {
			return string(redact.JSON([]byte(x)))
		}
		return redact.Text(x)
	default:
		return redact.Any(x)
	}
}
