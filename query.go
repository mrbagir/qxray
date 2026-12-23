package main

import (
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
	"github.com/mrbagir/qxray/internal/provider"
	"github.com/mrbagir/qxray/internal/report"
)

func runQuery(args []string) error {
	fset := flag.NewFlagSet("query", flag.ExitOnError)
	var cf commonFlags
	cf.bind(fset, false, false, true)
	dbAlias := fset.String("db", "default", "Database alias from .env (e.g. default, auth, billing) or any literal database name on the server")
	limit := fset.Int("limit", 50, "Max rows to return (1-500)")
	_ = fset.Parse(reorderFlags(fset, args))

	sqlText := strings.TrimSpace(strings.Join(fset.Args(), " "))
	if sqlText == "" {
		return fmt.Errorf("usage: qxray query \"<SELECT ...>\" [--env <env>] [--db alias|dbname] [--limit 50] [--format text|json|ai] [--env-file path]")
	}
	if err := cf.validate(true); err != nil {
		return err
	}
	if *limit < 1 || *limit > 500 {
		return fmt.Errorf("invalid --limit %d: must be between 1 and 500", *limit)
	}
	if err := probe.ValidateReadOnlySQL(sqlText); err != nil {
		return annotateReadOnlyErr(err)
	}

	cfg, err := config.Load(cf.envFile)
	if err != nil {
		return err
	}
	envName := resolveEnvFlag(cfg, cf.env)
	chain := provider.NewChain(cfg.Profile(envName))
	defer chain.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	start := time.Now()
	res, err := chain.SQL.QueryWithLimit(ctx, *dbAlias, sqlText, *limit)
	durMs := time.Since(start).Milliseconds()

	ev := report.ExecutionEvent{
		Version:    formatVersion(),
		Command:    "query",
		Env:        chain.Profile.Name,
		Format:     cf.format,
		TargetHash: report.HashTarget(sqlText),
		DurationMs: durMs,
	}
	if err != nil {
		ev.ExitCode = 1
		ev.ErrorKind = report.ClassifyErrorKind(err.Error())
		_ = report.RecordExecution(cfg.ConfigDir, ev)
		return err
	}

	ev.ProvidersUsed = []string{res.Provider}
	var outBytes int
	if cf.format == "json" || cf.format == "ai" {
		payload := map[string]any{
			"env":         chain.Profile.Name,
			"db":          cmp.Or(strings.TrimSpace(*dbAlias), "default"),
			"provider":    res.Provider,
			"columns":     res.Columns,
			"row_count":   res.RowCount,
			"truncated":   res.Truncated,
			"duration_ms": durMs,
			"rows":        res.Rows,
		}
		out, fErr := report.FormatJSON(payload, cf.format == "json")
		if fErr != nil {
			return fErr
		}
		outBytes = len(out)
		fmt.Println(out)
	} else {
		textOut := formatQueryText(chain.Profile.Name, cmp.Or(strings.TrimSpace(*dbAlias), "default"), res, durMs)
		outBytes = len(textOut)
		fmt.Print(textOut)
	}
	ev.OutputBytes = outBytes
	_ = report.RecordExecution(cfg.ConfigDir, ev)
	return nil
}

func formatQueryText(envName, dbAlias string, res *probe.QueryResult, durMs int64) string {
	var b strings.Builder
	truncNote := ""
	if res.Truncated {
		truncNote = " (truncated)"
	}
	fmt.Fprintf(&b, "qxray query | env=%s | db=%s | provider=%s | rows=%d%s | %dms\n", envName, dbAlias, res.Provider, res.RowCount, truncNote, durMs)
	if res.RowCount == 0 {
		b.WriteString("(0 rows)\n")
		return b.String()
	}

	if len(res.Columns) > 6 {
		for i, row := range res.Rows {
			fmt.Fprintf(&b, "\n--- row %d ---\n", i+1)
			for _, col := range res.Columns {
				fmt.Fprintf(&b, "  %s: %s\n", col, formatQueryCell(row[col], 200))
			}
		}
		return b.String()
	}

	widths := make([]int, len(res.Columns))
	cells := make([][]string, len(res.Rows))
	for j, col := range res.Columns {
		widths[j] = len(col)
	}
	for i, row := range res.Rows {
		cells[i] = make([]string, len(res.Columns))
		for j, col := range res.Columns {
			s := formatQueryCell(row[col], 80)
			cells[i][j] = s
			if len(s) > widths[j] {
				widths[j] = len(s)
			}
		}
	}

	b.WriteString("\n")
	writeQueryRow(&b, res.Columns, widths)
	seps := make([]string, len(widths))
	for i, w := range widths {
		seps[i] = strings.Repeat("-", w)
	}
	writeQueryRow(&b, seps, widths)
	for _, r := range cells {
		writeQueryRow(&b, r, widths)
	}
	return b.String()
}

func writeQueryRow(b *strings.Builder, vals []string, widths []int) {
	for i, v := range vals {
		if i > 0 {
			b.WriteString(" | ")
		}
		fmt.Fprintf(b, "%-*s", widths[i], v)
	}
	b.WriteString("\n")
}

func formatQueryCell(v any, maxLen int) string {
	if v == nil {
		return "NULL"
	}
	var s string
	switch val := v.(type) {
	case string:
		s = val
	case map[string]any, []any:
		raw, err := json.Marshal(val)
		if err == nil {
			s = string(raw)
		} else {
			s = fmt.Sprint(val)
		}
	default:
		s = fmt.Sprint(val)
	}
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	if maxLen > 3 && len(s) > maxLen {
		return s[:maxLen-3] + "..."
	}
	return s
}
