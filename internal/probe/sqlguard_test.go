package probe

import "testing"

func TestValidateReadOnlySQL(t *testing.T) {
	allowed := []string{
		"SELECT * FROM orders WHERE id = $1 LIMIT 1",
		"SELECT id FROM orders WHERE order_no = ? LIMIT 1",
		"WITH cte AS (SELECT id FROM items) SELECT * FROM cte LIMIT 10",
		"EXPLAIN SELECT * FROM orders WHERE id = 1",
		"SHOW TABLES",
		"SELECT 'DELETE FROM foo' AS safe_literal, created_at FROM logs",
		"/* update comment */ SELECT id FROM orders -- drop table orders",
		"SELECT $$INSERT INTO x VALUES (1)$$ AS dollar_literal",
	}
	for _, sql := range allowed {
		if err := ValidateReadOnlySQL(sql); err != nil {
			t.Fatalf("expected read-only SQL allowed, got error for %q: %v", sql, err)
		}
	}

	blocked := []string{
		"",
		"INSERT INTO orders VALUES (1)",
		"REPLACE INTO orders VALUES (1)",
		"UPDATE orders SET status = 'X'",
		"DELETE FROM orders WHERE id = 1",
		"DROP TABLE orders",
		"ALTER TABLE orders ADD COLUMN x INT",
		"TRUNCATE TABLE orders",
		"SELECT 1; DROP TABLE orders",
		"WITH del AS (DELETE FROM orders RETURNING *) SELECT * FROM del",
		"EXPLAIN ANALYZE SELECT * FROM orders",
		"SELECT * FROM orders FOR UPDATE",
		"SELECT pg_terminate_backend(123)",
		"SELECT pg_sleep(10)",
		"SELECT SLEEP(10)",
		"SELECT LOAD_FILE('/etc/passwd')",
		"SELECT * INTO OUTFILE '/tmp/x' FROM orders",
		"SELECT * INTO TEMP tmp_orders FROM orders",
	}
	for _, sql := range blocked {
		if err := ValidateReadOnlySQL(sql); err == nil {
			t.Fatalf("expected SQL rejected as non-read-only: %q", sql)
		}
	}
}
