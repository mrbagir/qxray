# qxray

**AI-first, strictly read-only backend diagnostic CLI.**

`qxray` inspects your SQL databases (**PostgreSQL** & **MySQL/MariaDB**), **Redis**, **RabbitMQ**, **Kubernetes / OpenShift** pods & logs, **Grafana Loki**, **Kibana / Elasticsearch**, **HyperDX / ClickHouse**, and optional **Rundeck** schedulers in parallel — redacting secrets automatically and producing a compact JSON Evidence Bundle (`--format ai`) built for AI coding agents (Claude Code, Cursor, Gemini CLI, Codex, Antigravity) and backend engineers.

* **Zero CGO, single binary** (macOS, Linux, Windows).
* **Strictly read-only by construction**: SQL guard blocks all writes, DDL, `EXPLAIN ANALYZE`, multi-statement queries, and dangerous DB functions.
* **Zero-noise auto-activation**: only probes providers you actually configure; automatically picks up `DATABASE_URL`, `REDIS_URL`, and `~/.kube/config` (including active namespace & client certs).
* **Declarative YAML workspaces & `extends:` presets**: zero hardcoded tables or environment names — works with any tech stack and schema.
* **Prod safety isolation**: environments named `prod*` / `production` (or listed in `QXRAY_ISOLATED_ENVS`) never inherit shared credentials or default kubeconfig.

---

## Install

Requires **Go 1.24+** (pure Go, zero CGO):

```bash
go install github.com/mrbagir/qxray@latest
```

Verify installation:

```bash
qxray version
```

---

## Quick Start

| Command | Description |
|---|---|
| qxray doctor | Verify connectivity across auto-detected and configured providers |
| qxray doctor --env \<env> | Verify connectivity for a specific environment (e.g. dev, staging, prod) |
| qxray setup --env \<env> | Interactive .env setup wizard (auto-detects kubeconfig, masked secrets, mode 0600) |
| qxray init | Initialize ~/.config/qxray/ (presets/, workspaces/, rules/, history/, .env.example) |
| qxray init --local | Create a starter ./.qxray.yaml workspace in the current Git repository |
| qxray discover --env \<env> --format json | Read-only discovery of DB tables, K8s deployments, and RabbitMQ queues |
| qxray check \<id> --env \<env> | Run multi-stage diagnostics for an entity ID or reference |
| qxray check \<id> --env \<env> -w \<workspace> --format ai | Run diagnostics with an explicit workspace and AI Evidence Bundle output |
| qxray check \<id> --env \<env> -w \<workspace> --only db,redis | Run only selected stages (lookup, db, rabbit, redis, rundeck, k8s) |
| qxray check \<id> --env \<env> -p | Include previous terminated container logs (kubectl logs -p) |
| qxray trace \<trace_id> --env \<env> --last 24h | Trace a request/correlation/process ID across log aggregators |
| qxray recent --last 30m --env \<env> | Scan recent errors/warnings across the active environment |
| qxray recent --last 1h -w \<workspace> --env \<env> | Scan live Kubernetes pod logs and curated recent_queries for a workspace |
| qxray recent --last 1h --app \<deployment> --grep \<pattern> --env \<env> | Fast log-only search with case-insensitive regex or OR alternation (a\|b) |
| qxray schema | Print workspace, preset, and incident rule YAML templates |
| qxray validate | Validate ./.qxray.yaml, presets, workspaces, and rules (enforces read-only SQL) |
| qxray validate \<file> | Validate a specific YAML file |
| qxray stats --last 7d | Show local-only execution telemetry summary (no remote upload) |
| qxray update --check | Check whether a newer commit is available on GitHub |
| qxray update | Pull latest commit and reinstall the qxray binary |

---

## Configuration (`.env`)

`qxray` resolves `.env` in order: `--env-file` → `QXRAY_ENV_FILE` → walk up from cwd for `./.env` → `~/.config/qxray/.env`.

Any environment name is supported via `--env <name>` (e.g. `local`, `dev`, `staging`, `uat`, `prod`). Each key resolves `<KEY>_<ENV>` first, falling back to unscoped keys (`DATABASE_URL`, `REDIS_URL`, `~/.kube/config`, etc.) for non-isolated environments:

* **SQL Database (PostgreSQL & MySQL/MariaDB)**: `DB_<ENV>_URL` / `DB_<ENV>_DSN` / `DATABASE_URL` / `MYSQL_DSN`, or host fields (`DB_<ENV>_HOST`, `PORT`, `USER`, `PASSWORD`, `NAME`, `DRIVER`). Define extra DB aliases with `DB_<ENV>_<ALIAS>_NAME` or `DB_<ENV>_<ALIAS>_URL`.
* **Kubernetes / OpenShift**: auto-uses `~/.kube/config` (server, token/client-cert, active namespace), or override with `K8S_SERVER`, `K8S_TOKEN`, `K8S_NS_<ENV>`, `K8S_CONTEXT_<ENV>`. Optional OpenShift OAuth & Web Console 443 failover via `K8S_USER`, `K8S_PASSWORD`, `K8S_CONSOLE_URL`, `K8S_IDP`, `K8S_FALLBACK_*`.
* **Log Aggregators**: configure any combination of **Grafana Loki** (`LOKI_URL`), **Kibana** (`KIBANA_URL`), **Elasticsearch** (`ELASTIC_URL`, `ELASTIC_API_KEY`), or **HyperDX / ClickHouse** (`HYPERDX_URL` + `HYPERDX_API_KEY`, `CLICKHOUSE_URL`). Override default routing order with `QXRAY_LOG_PROVIDER`.
* **Cache / Queue / Scheduler** *(all optional)*: `REDIS_URL` / `REDIS_ADDR`, `RABBITMQ_MGMT_URL`, `RUNDECK_URL` + `RUNDECK_TOKEN`.
* **Production Isolation**: environments starting with `prod` (or listed in `QXRAY_ISOLATED_ENVS`) never inherit unscoped credentials or `~/.kube/config` unless `K8S_CONTEXT_<ENV>` is set explicitly.

---

## Declarative Workspaces & Presets

Store per-project configs in `./.qxray.yaml`, personal workspaces in `~/.config/qxray/workspaces/<name>.yaml`, and reusable base presets in `~/.config/qxray/presets/<name>.yaml`:

```yaml
name: orders
extends: company-base   # Optional: inherit lookup, queries, k8s, and queues from presets/company-base.yaml

match:
  entity_types: ["ORDER_PAY"]
  prefixes: ["ORD-"]
  apps: ["order-api"]

lookup:
  - id: order_header
    db: default
    when: always        # always | numeric | uuid | <var_name>
    sql: "SELECT id, order_type, customer_id, trace_id, status FROM orders WHERE order_no = $1 LIMIT 1"
    params: ["raw_input"]
    extract:
      entity_type: order_type
      customer_id: customer_id
      trace_id: trace_id

queries:
  - id: payment_attempts
    db: billing         # resolves DB_<ENV>_BILLING_URL / DB_<ENV>_BILLING_NAME
    when: "id"
    sql: "SELECT id, status, error_code, response_payload FROM payments WHERE order_id = $1 LIMIT 10"
    params: ["id"]

k8s:
  deployments: ["order-api", "payment-worker"]
```

* **`lookup` + `extract` chaining**: Stage 1 runs first, extracts dynamic variables (`entity_type`, `trace_id`, `customer_id`, etc.) for downstream `queries` and **automatically correlates extracted `trace_id` / `external_id` into log searches**.
* **Preset inheritance (`extends:`)**: Teams can share a single private base preset (with `default: true` if desired) so all services inherit standard lookups without forking `qxray`.
* **Read-only limits**: Single-statement `SELECT` / CTE (`WITH ... SELECT`) / `SHOW` / `EXPLAIN` (no `ANALYZE`) only; max 50 rows returned per query; Postgres `$1` placeholders auto-adapt to `?` on MySQL.

---

## Safety & Privacy

* **Redaction**: Automatically masks JWTs, Bearer/Basic auth headers, cookies, PostgreSQL/MySQL/Redis/AMQP DSN passwords, curl credentials, and secret key-value fields before printing or saving history.
* **Local-Only Telemetry**: Execution metadata (zero PII/secrets; target IDs are SHA-256 hashed) is stored locally at `~/.config/qxray/history/events.jsonl` for `qxray stats`. Never uploaded remotely. Disable with `QXRAY_TELEMETRY_OFF=1`.
* **Permissions**: `qxray setup` and `qxray init` write `.env` and session caches with mode `0600` and POSIX single-quoted values.

---

## License

[MIT](LICENSE)
