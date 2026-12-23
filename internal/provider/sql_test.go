package provider

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
)

type fakeReadOnlyDriver struct {
	mu         sync.Mutex
	txReadOnly []bool
	rolledBack int
	lastQuery  string
	lastArgs   []driver.NamedValue
	rowsData   [][]driver.Value
	columns    []string
}

func (d *fakeReadOnlyDriver) Open(string) (driver.Conn, error) { return &fakeROConn{drv: d}, nil }

type fakeROConn struct{ drv *fakeReadOnlyDriver }

func (c *fakeROConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *fakeROConn) Close() error                        { return nil }
func (c *fakeROConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *fakeROConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.drv.mu.Lock()
	c.drv.txReadOnly = append(c.drv.txReadOnly, opts.ReadOnly)
	c.drv.mu.Unlock()
	return &fakeROTx{drv: c.drv}, nil
}
func (c *fakeROConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.drv.mu.Lock()
	c.drv.lastQuery = query
	c.drv.lastArgs = append([]driver.NamedValue(nil), args...)
	cols := append([]string(nil), c.drv.columns...)
	data := c.drv.rowsData
	c.drv.mu.Unlock()
	return &fakeRORows{cols: cols, data: data}, nil
}

type fakeROTx struct{ drv *fakeReadOnlyDriver }

func (tx *fakeROTx) Commit() error { return errors.New("read-only tx must rollback, never commit") }
func (tx *fakeROTx) Rollback() error {
	tx.drv.mu.Lock()
	tx.drv.rolledBack++
	tx.drv.mu.Unlock()
	return nil
}

type fakeRORows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *fakeRORows) Columns() []string { return r.cols }
func (r *fakeRORows) Close() error      { return nil }
func (r *fakeRORows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

var (
	registerFakeSQLOnce sync.Once
	fakeSQLDriver       = &fakeReadOnlyDriver{}
)

func TestSQLClientGuardsPoolingAndReadOnlyTx(t *testing.T) {
	t.Run("unconfigured_and_sqlguard_rejection", func(t *testing.T) {
		c := NewSQLClient(config.EnvProfile{Name: "staging"})
		defer c.Close()
		if c.Configured() {
			t.Fatal("expected unconfigured SQLClient")
		}
		if _, err := c.QueryWithLimit(context.Background(), "default", "DELETE FROM orders", 10); err == nil || !strings.Contains(err.Error(), "sqlguard") {
			t.Fatalf("expected sqlguard error, got %v", err)
		}
		if _, err := c.QueryWithLimit(context.Background(), "default", "SELECT 1", 10); err == nil || !strings.Contains(err.Error(), "not configured") {
			t.Fatalf("expected not configured error, got %v", err)
		}
		if err := c.Ping(context.Background(), "default"); err == nil {
			t.Fatal("expected Ping error on unconfigured DB")
		}
		if _, err := c.ListTables(context.Background(), "default", 10); err == nil {
			t.Fatal("expected ListTables error on unconfigured DB")
		}
		if _, err := c.ListDatabases(context.Background(), 10); err == nil {
			t.Fatal("expected ListDatabases error on unconfigured DB")
		}
	})

	t.Run("postgres_arg_coercion_and_default_label", func(t *testing.T) {
		c := NewSQLClient(config.EnvProfile{
			Name:      "staging",
			DefaultDB: config.DBConfig{Driver: "postgres", DSN: "postgres://u:p@127.0.0.1:5432/appdb", Database: "appdb"},
		})
		defer c.Close()
		if got := c.DefaultLabel(); got != "direct:postgres (appdb)" {
			t.Fatalf("unexpected DefaultLabel: %q", got)
		}
		next, ok := coercePostgresArgOnEncodeErr(errors.New("failed to encode args[0]: unable to encode 123 into text format for OID 25"), []any{int64(123)})
		if !ok || next[0] != "123" {
			t.Fatalf("expected int64 -> string coercion, got ok=%v next=%v", ok, next)
		}
		next2, ok := coercePostgresArgOnEncodeErr(errors.New("failed to encode args[0]: unable to encode for OID 23"), []any{"456"})
		if !ok || next2[0] != int64(456) {
			t.Fatalf("expected string -> int64 coercion, got ok=%v next=%v", ok, next2)
		}
		if _, ok := coercePostgresArgOnEncodeErr(errors.New("unrelated error"), []any{"abc"}); ok {
			t.Fatal("expected no coercion on unrelated error")
		}
	})

	t.Run("normalize_db_value_covers_all_types", func(t *testing.T) {
		if normalizeDBValue(nil) != nil {
			t.Fatal("expected nil preserved")
		}
		now := time.Date(2026, 12, 23, 1, 2, 3, 0, time.UTC)
		if got := normalizeDBValue(now); got != "2026-12-23T01:02:03Z" {
			t.Fatalf("unexpected time format: %v", got)
		}
		if got := normalizeDBValue([]byte(`{"password":"secret","ok":true}`)); got == nil {
			t.Fatal("expected parsed JSON map")
		} else if m, ok := got.(map[string]any); !ok || m["password"] != "<REDACTED>" {
			t.Fatalf("expected redacted JSON map from []byte, got %#v", got)
		}
		if got := normalizeDBValue([]byte("Bearer supersecretvalue123456")); strings.Contains(got.(string), "supersecretvalue123456") {
			t.Fatalf("expected text []byte redacted, got %v", got)
		}
		if got := normalizeDBValue(42); got != 42 {
			t.Fatalf("expected int passthrough, got %v", got)
		}
	})

	t.Run("mysql_uses_readonly_tx_rollback_and_pool_reuse", func(t *testing.T) {
		registerFakeSQLOnce.Do(func() {
			sql.Register("qxray_fake_ro", fakeSQLDriver)
		})
		fakeSQLDriver.mu.Lock()
		fakeSQLDriver.txReadOnly = nil
		fakeSQLDriver.rolledBack = 0
		fakeSQLDriver.columns = []string{"id", "payload"}
		fakeSQLDriver.rowsData = [][]driver.Value{
			{int64(1), `{"Authorization":["Basic SECRET_MYSQL_1"]}`},
			{int64(2), `{"status":"ok"}`},
		}
		fakeSQLDriver.mu.Unlock()

		db, err := sql.Open("qxray_fake_ro", "fake-dsn")
		if err != nil {
			t.Fatal(err)
		}
		c := NewSQLClient(config.EnvProfile{Name: "staging"})
		c.mysqlDBs["fake-dsn"] = db
		defer c.Close()

		res, err := c.queryMySQL(context.Background(), "fake-dsn", "orders", "SELECT id, payload FROM orders WHERE id = $1 OR ref = $1", 1, "abc")
		if err != nil {
			t.Fatalf("queryMySQL failed: %v", err)
		}
		if res.RowCount != 1 || !res.Truncated || res.Provider != "direct:mysql:orders" {
			t.Fatalf("unexpected queryMySQL result: %+v", res)
		}
		if strings.Contains(res.Rows[0]["payload"].(string), "SECRET_MYSQL_1") {
			t.Fatalf("secret leaked in MySQL text JSON column: %v", res.Rows[0]["payload"])
		}
		fakeSQLDriver.mu.Lock()
		defer fakeSQLDriver.mu.Unlock()
		if len(fakeSQLDriver.txReadOnly) != 1 || !fakeSQLDriver.txReadOnly[0] || fakeSQLDriver.rolledBack != 1 {
			t.Fatalf("expected 1 ReadOnly tx rolled back, got txReadOnly=%v rolledBack=%d", fakeSQLDriver.txReadOnly, fakeSQLDriver.rolledBack)
		}
		if fakeSQLDriver.lastQuery != "SELECT id, payload FROM orders WHERE id = ? OR ref = ?" || len(fakeSQLDriver.lastArgs) != 2 {
			t.Fatalf("expected expanded MySQL placeholders, got sql=%q args=%v", fakeSQLDriver.lastQuery, fakeSQLDriver.lastArgs)
		}
	})

	t.Run("unreachable_postgres_wraps_err_unreachable", func(t *testing.T) {
		c := NewSQLClient(config.EnvProfile{
			Name:      "staging",
			DefaultDB: config.DBConfig{Driver: "postgres", DSN: "postgres://u:p@127.0.0.1:1/db?connect_timeout=1", Database: "db"},
		})
		defer c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		_, err := c.QueryWithLimit(ctx, "default", "SELECT 1", 5)
		if !errors.Is(err, probe.ErrUnreachable) {
			t.Fatalf("expected ErrUnreachable on dead postgres port, got %v", err)
		}
	})
}
