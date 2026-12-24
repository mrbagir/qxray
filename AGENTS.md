# AI Agent Instructions for `qxray`

When the user asks to investigate an incident, entity ID, trace ID, or service error using `qxray`:

## Workflow

1. **Run `qxray` first with `--format ai`** (never bypass it with ad-hoc `psql` / `mysql` / `kubectl` commands unless filling a specific gap):
   - Entity / ID / reference: `qxray check <id|ref> --env <env> [-w <workspace>] [--only stages] --format ai`
   - Trace / correlation / UUID / short hex hash: `qxray trace <trace_id> --env <env> [-w <workspace>|--app <svc1,svc2>] --last 3h --format ai` (widen to `24h` / `7d` if empty; pass `-w` or `--app` for live K8s pod logs with automatic aggregator fallback)
   - Recent errors or log search: `qxray recent --last 30m --env <env> [-w <workspace>|--app <svc1,svc2>] [--grep <pattern>] --format ai`
   - Ad-hoc read-only SQL comparison: `qxray query "<SELECT ...>" --env <env> [--db <alias>] [--limit 50] --format ai`
   - Pass `-p` (`--previous`) to inspect previous terminated container logs on crashloops.

2. **Handle unconfigured environments first**:
   - If `providers_used` is empty, run `qxray doctor --env <env>` (or `qxray doctor --all`) first.
   - Do **not** create or edit workspace YAML files until at least one provider is reachable.
   - Guide the user to configure `.env` (or run `qxray setup` in an interactive terminal) with mode `0600` and single-quoted values. Never print raw secrets or passwords.
   - If `gaps` reports `default_env_fallback`, re-run against the discovered environment(s) listed in the gap hint (or suggest setting `QXRAY_DEFAULT_ENV` in `.env`).

3. **Auto-Fix & Extend Workspaces Cleanly (Hybrid Turbo)**:
   - When `gaps` reports `unreachable`, `log_fetch_error`, or `partial_log_fetch` (`ai_guidance.action == "check_connectivity_or_env"`), **do not edit workspace YAML files** — diagnose network/VPN/credentials with `qxray doctor --env <env>`.
   - When `gaps` reports `yaml_validation_errors` (e.g., unknown/outdated fields) or `query_errors` on personal files under `~/.config/qxray/workspaces/` or `~/.config/qxray/presets/`, **automatically fix them**: run `qxray schema` (and `qxray discover --env <env> --format json` if needed), update the YAML directly, verify with `qxray validate <file>`, re-run the original `qxray` command, and summarize what you fixed at the end.
   - When no workspace matched or a table/deployment is missing, run `qxray workspace list --format json` (instead of shell `ls`/`rg` over `~/.config/qxray/`), `qxray discover --env <env> --format json`, and `qxray schema` (or `qxray workspace new <name>`), create or update `~/.config/qxray/workspaces/<name>.yaml`, validate with `qxray validate <file>`, and summarize the YAML change.
   - If a provider fails or is skipped in `qxray doctor` while credentials may exist under outdated/different key names in `.env`, inspect `.env` key names (never print secret values) against `~/.config/qxray/.env.example`, ask confirmation before modifying `.env` (mode `0600`, single-quoted), then re-run.
   - Always ask explicit user confirmation before creating or modifying `./.qxray.yaml` inside a Git repository or global `~/.config/qxray/rules/*.yaml`.
   - For non-standard DB failure statuses in workspace queries, declare `fail_when` (`in`/`not_in`/`regex`, `CRIT`/`WARN`, `message_column`) or `detect_errors: false` (for audit/history tables) instead of expecting hardcoded Go heuristics.

4. **Strict Read-Only Contract**:
   - `qxray` is strictly read-only (`SELECT`, CTE `WITH ... SELECT`, `SHOW`, non-ANALYZE `EXPLAIN`; max 50 rows/query), enforced by both `sqlguard` and native database `READ ONLY` transactions.
   - Never attempt state-changing SQL or write operations through `qxray`, and never read or reuse raw cookies/tokens from `~/.config/qxray/k8s_session.json`.
   - For HyperDX, always expect a **Personal API access key** (`HYPERDX_API_KEY`), never an Ingestion key.

## Architecture & Triage Governance (Ponytail Gate)

Before proposing or writing Go changes to `qxray` itself:

1. **Keep the Collector vs. Semantic Judge boundary crisp**:
   - Go core is a deterministic, safe evidence collector — do **not** add domain-specific column names, status strings, or business heuristics to `extractRowError` or `embed/rules/core_rules.yaml`.
   - For non-standard DB failure statuses, declare `fail_when` (or `detect_errors: false` for history/audit tables) on the workspace `YAMLQuery`, or express complex rules with SQL `CASE WHEN ... AS error_message`.
2. **Classify every issue before coding**:
   - *Contract or safety bug* → fix in Go and add a regression case to the conformance, fuzz, or replay test suite.
   - *Bad workspace YAML or `.env`* → fix in the user's config, not in Go.
   - *AI workflow mistake* → clarify `AGENTS.md`, not Go.
   - *New CLI flag or hint* → require recurrence across at least 2 independent sessions in telemetry before adding.
   - When auditing usage transcripts or `~/.config/qxray/history/events.jsonl`, separate findings into **Must-Fix (Go Core)**, **Config / Workspace / `.env`**, and **Nice-to-Have** before proposing code edits.
3. **One root cause per commit & single source of truth**:
   - Never duplicate problem predicates (`IsProblem`), gap reasons (`GapReason`), stage kinds (`StageKind`), log keywords, or trace ID parsers.
   - Freeze 0%-utilization legacy surface area (`presets/` inheritance, `recent_queries`, custom rule DSL expansion): preserve backward compatibility without adding new complexity.
4. **Product & Verification Invariants**:
   - Keep the repo 100% English, pure Go (zero CGO), cross-platform (`linux/amd64`, `darwin/arm64`, `windows/amd64`), and free of any private/company references; keep the CLI/README tagline free of the phrase `"read-only"`.
   - Never change provider ping/auth/metadata timeouts without explicit user approval; preserve `CLI outer >= Stage cap >= Provider read timeout`.
   - Always verify changes with `gofmt -l .`, `go vet ./...`, `go test -race -cover ./...`, the 4-provider log conformance matrix, and fuzz smoke tests (`internal/redact` & `internal/probe`) when touching safety/parser/filter paths.
   - Prefix dev/smoke CLI runs with `QXRAY_TELEMETRY_OFF=1` to keep `~/.config/qxray/history/events.jsonl` clean, and run `go install .` **after** `git commit` so `qxray version` carries no `+dirty` suffix.
