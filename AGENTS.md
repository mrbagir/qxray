# AI Agent Instructions for `qxray`

When the user asks to investigate an incident, entity ID, trace ID, or service error using `qxray`:

## Workflow

1. **Run `qxray` first with `--format ai`** (never bypass it with ad-hoc `psql` / `mysql` / `kubectl` commands unless filling a specific gap):
   - Entity / ID / reference: `qxray check <id|ref> --env <env> [-w <workspace>] [--only stages] --format ai`
   - Trace / correlation / UUID: `qxray trace <trace_id> --env <env> --last 3h --format ai` (widen to `24h` / `7d` if empty)
   - Recent errors or log search: `qxray recent --last 30m --env <env> [-w <workspace>|--app <svc>] [--grep <pattern>] --format ai`
   - Pass `-p` (`--previous`) to inspect previous terminated container logs on crashloops.

2. **Handle unconfigured environments first**:
   - If `providers_used` is empty, run `qxray doctor --env <env>` first.
   - Do **not** create or edit workspace YAML files until at least one provider is reachable.
   - Guide the user to configure `.env` (or run `qxray setup` in an interactive terminal) with mode `0600` and single-quoted values. Never print raw secrets or passwords.

3. **Bootstrap & extend workspaces cleanly (Hybrid Turbo)**:
   - When no workspace matched or a table/deployment is missing, run `qxray discover --env <env> --format json` (and/or inspect project models/migrations/manifests) plus `qxray schema`.
   - You may create or update personal `~/.config/qxray/workspaces/<name>.yaml` directly, validate it with `qxray validate <file>`, and summarize the YAML change at the end of your reply.
   - Always ask explicit user confirmation before creating or modifying `./.qxray.yaml` inside a Git repository or global `~/.config/qxray/rules/*.yaml`.
   - Use `extends: <preset>` when multiple services share base `lookup` queries or cluster config from `~/.config/qxray/presets/`.

4. **Strict Read-Only Contract**:
   - `qxray` is strictly read-only (`SELECT`, CTE `WITH ... SELECT`, `SHOW`, non-ANALYZE `EXPLAIN`; max 50 rows/query).
   - Never attempt state-changing SQL or write operations through `qxray`.
   - For HyperDX, always expect a **Personal API access key** (`HYPERDX_API_KEY`), never an Ingestion key.
