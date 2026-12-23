package probe

import (
	"fmt"
	"strings"
	"testing"
)

func FuzzValidateReadOnlySQL(f *testing.F) {
	f.Add("SELECT id FROM orders WHERE id = $1")
	f.Add("WITH x AS (UPDATE ONLY orders SET a = 1 RETURNING *) SELECT * FROM x")
	f.Add("SELECT 'x\\' , ' ; DROP TABLE orders -- '")
	f.Add("SELECT 1 /*!50000 INTO OUTFILE '/tmp/x' */")
	f.Add("SELECT $$hello$$; DELETE FROM orders")

	f.Fuzz(func(t *testing.T, s string) {
		// Must never panic on arbitrary input.
		_ = ValidateReadOnlySQL(s)

		// Any query with an appended executable write statement outside quotes must be rejected.
		if err := ValidateReadOnlySQL("SELECT 1; DROP TABLE t -- " + s); err == nil {
			t.Fatalf("multi-statement DROP unexpectedly passed for suffix %q", s)
		}
		if err := ValidateReadOnlySQL("SELECT 1 /*!50000 DROP TABLE t */"); err == nil {
			t.Fatal("MySQL executable comment unexpectedly passed")
		}
		if err := ValidateReadOnlySQL("WITH m AS (UPDATE ONLY t SET x = 1 RETURNING *) SELECT * FROM m"); err == nil {
			t.Fatal("CTE UPDATE ONLY unexpectedly passed")
		}
	})
}

func FuzzParseLogFilter(f *testing.F) {
	f.Add("timeout|refused")
	f.Add(`Inquiry.*Payment\|Timeout.+504`)
	f.Add("  |||  ")
	f.Add("[invalid(regex")

	f.Fuzz(func(t *testing.T, s string) {
		flt := ParseLogFilter(s)
		if strings.TrimSpace(s) != "" && len(flt.Branches) == 0 {
			t.Fatalf("non-empty input %q produced 0 branches", s)
		}
		// CompileGrepMatcher and BuildSQLGrepClause must never panic.
		if m := CompileGrepMatcher(s); m != nil {
			_ = m("sample log line")
		}
		_ = BuildSQLGrepClause(s)
	})
}

func FuzzNormalizeEntityInput(f *testing.F) {
	f.Add(uint32(0x4f8fe084))
	f.Add(uint32(0xa96e24c7))
	f.Add(uint32(0xf4a943ab))
	f.Add(uint32(0xa1234567))

	f.Fuzz(func(t *testing.T, v uint32) {
		hexID := fmt.Sprintf("%08x", v)
		got := normalizeEntityInput(hexID)
		if got != hexID {
			t.Fatalf("8-char hex ID %q was corrupted to %q", hexID, got)
		}
	})
}
