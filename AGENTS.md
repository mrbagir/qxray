# AI Agent Instructions for `qxray`

When the user asks to investigate an incident, entity ID, trace ID, or service error using `qxray`:

## Workflow

1. **Run `qxray` first with `--format ai`** (never bypass it with ad-hoc `psql` / `mysql` / `kubectl` commands unless filling a specific gap):
   - Entity / ID / reference: `qxray check <id|ref> --env <env> [-w <workspace>] [--only stages] --format ai`
   - Trace / correlation / UUID: `qxray trace <trace_id> --env <env> [--app <svc1,svc2>] --last 3h --format ai` (widen to `24h` / `7d` if empty; pass `--app` for live K8s pod logs)
   - Recent errors or log search: `qxray recent --last 30m --env <env> [-w <workspace>|--app <svc1,svc2>] [--grep <pattern>] --format ai`
   - Ad-hoc read-only SQL comparison: `qxray query "<SELECT ...>" --env <env> [--db <alias>] [--limit 50] --format ai`
   - Pass `-p` (`--previous`) to inspect previous terminated container logs on crashloops.

2. **Handle unconfigured environments first**:
   - If `providers_used` is empty, run `qxray doctor --env <env>` (or `qxray doctor --all`) first.
   - Do **not** create or edit workspace YAML files until at least one provider is reachable.
   - Guide the user to configure `.env` (or run `qxray setup` in an interactive terminal) with mode `0600` and single-quoted values. Never print raw secrets or passwords.

3. **Auto-Fix & Extend Workspaces Cleanly (Hybrid Turbo)**:
   - When `gaps` reports `yaml_validation_errors` (e.g., unknown/outdated fields) or `query_errors` on personal files under `~/.config/qxray/workspaces/` or `~/.config/qxray/presets/`, **automatically fix them**: run `qxray schema` (and `qxray discover --env <env> --format json` if needed), update the YAML directly, verify with `qxray validate <file>`, re-run the original `qxray` command, and summarize what you fixed at the end.
   - When no workspace matched or a table/deployment is missing, run `qxray workspace list --format json` (instead of shell `ls`/`rg` over `~/.config/qxray/`), `qxray discover --env <env> --format json`, and `qxray schema` (or `qxray workspace new <name>`), create or update `~/.config/qxray/workspaces/<name>.yaml`, validate with `qxray validate <file>`, and summarize the YAML change.
   - If a provider fails or is skipped in `qxray doctor` while credentials may exist under outdated/different key names in `.env`, inspect `.env` key names (never print secret values) against `~/.config/qxray/.env.example`, ask confirmation before modifying `.env` (mode `0600`, single-quoted), then re-run.
   - Always ask explicit user confirmation before creating or modifying `./.qxray.yaml` inside a Git repository or global `~/.config/qxray/rules/*.yaml`.
   - Use `extends: <preset>` (or a base preset with `default: true`) when multiple services share base `lookup` queries or cluster config from `~/.config/qxray/presets/`.

4. **Strict Read-Only Contract**:
   - `qxray` is strictly read-only (`SELECT`, CTE `WITH ... SELECT`, `SHOW`, non-ANALYZE `EXPLAIN`; max 50 rows/query).
   - Never attempt state-changing SQL or write operations through `qxray`.
   - For HyperDX, always expect a **Personal API access key** (`HYPERDX_API_KEY`), never an Ingestion key.
