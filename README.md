# Claix Core

> Self-hosted SQL firewall for AI agents. **Retrieve** scoped reads, **Guard** every write, **Rollback** the writes you allow. 0.4.3 adds one-click schema rollback, mixed DDL+DML task undo, and runtime vs admin API keys.

```sh
npx @claix-dev/core demo
```

Node 22.13+. No Docker and no model key. The sandbox runs Retrieve, Guard, `execute_on_allow` and Rollback on SQLite.

## Architecture in 15 seconds

The agent talks to Claix. Claix talks to your database.

1. **Retrieve** — `POST /retrieve/{agent}` runs scoped reads. Column `masks` (`email`, `last4`, `phone`, `prefix`, `redact`) rewrite PII in the derived-table SQL, so an outer `WHERE` / `LIKE` cannot probe the raw value.
2. **Guard** — `POST /check-sql` parses the statement with the database AST, rebuilds the rows it would touch, and allows only YAML permissions in Git. Default is Read-Only Advisory (`execute_on_allow: false`). Managed CAS Execution (`execute_on_allow: true` on DML) rechecks in `READ COMMITTED` and pins the write to `(primary key + scoped witness)`. Managed DDL (`execute_on_allow: true` on `create` / `alter` / `drop` / `truncate` / `rls_policy` / `routine` / `grant_revoke`) runs on `resolveDdlTarget()` after a READ ONLY catalog preflight and seals a `CatalogWitness`. Allow and `needs_approval` return `state_witness` and a redacted `changes_preview`. `dry_run: true` and MCP `claix_preview_write` run that preflight with no write; a later execute can send `preview_id` or `expected_witness`.
3. **Rollback** — opt-in reverse SQL captured from the same write transaction that runs `execute_on_allow`, keyed by the same `decision_id` / `log_id` as `traces.jsonl`. The `.sql.gz` is persisted before the CAS DML. Managed DDL stores `scope: "schema"`, a `CatalogWitness`, and `rollback_fidelity` (`full` or `schema_only`). Schema verify/apply run on `resolveDdlTarget()` (`CLAIX_DDL_DSN` when set). A shared `task_id` records each executed write so `claix rollback task <task_id>` can verify or revert a DML, DDL, or mixed chain `N → 1`. `allow_lossy` is required to discard rows written after the DDL. `max_age` expires the artifact. `max_capture_bytes` caps each statement. Cross-table `invariants` re-check inside the apply `BEGIN`. Inbound `CASCADE` and matching triggers stay blocked per operation unless the guard sets `rollback_scope: rows_only`.

`claix doctor` audits the database role against those policies. Latency on PostgreSQL 17 is in [Performance](#performance).

## 0.4.3

0.4.3 is the release that restores managed schema changes and mixed DDL+DML tasks, and that splits agent runtime keys from admin authoring keys.

- **Schema rollback.** Managed DDL captures a `CatalogWitness` and inverse SQL. Apply restores structure, and rows when they were captured (`rollback_fidelity: full` or `schema_only`). SQLite `DROP COLUMN` rebuilds the table so child `CASCADE` rows, indexes and triggers survive.
- **Mixed task undo.** A `task_id` that mixes DDL and DML verifies and applies `N → 1`. PostgreSQL injects FORCE RLS GUCs without `SET LOCAL ROLE`. `allow_partial` refuses to undo an earlier schema step when a later gap is on the same object.
- **Runtime vs admin keys.** `CLAIX_API_KEY` is always runtime. `CLAIX_ADMIN_API_KEY` authors routes and guards, manages approvals, and may also operate runtime. `claix mcp` starts as runtime; `claix mcp --admin` lists authoring tools. A runtime key cannot self-approve or rewrite a guard after a `deny`.

## 0.4.2

0.4.2 is the release that binds each agent call to a human principal, reuses existing PostgreSQL / Supabase RLS, and can export traces without adding OpenTelemetry packages.

- **Identity and RLS bridge.** A request may carry `principal_id`, `agent_id` and `claims`, optionally signed (`x-claix-identity-token`). On PostgreSQL, `claix/rls_bridge.yaml` sets transaction-local GUCs (`preset: supabase` for `auth.uid()`, or `set_local` such as `app.user_id: principal_id`). A call without `principal_id` is `missing_principal_id` before the database opens. Rollback artifacts store that identity; another principal cannot apply them. Details: [docs/configuration.md](docs/configuration.md#identity-claixidentityyaml).
- **Zero-config Supabase audit.** `claix doctor --audit --dsn "$DATABASE_URL" --out-sql ./claix_agent.sql --out-config ./claix` detects `auth.uid()` / `authenticated` and `current_setting('app.*')` policies, writes `rls_bridge.yaml`, and grants `authenticated` to `claix_agent`. SQL Server `--emit-sql` grants column `SELECT` only. Details: [docs/cli.md](docs/cli.md#claix-doctor---audit).
- **Optional OTLP traces.** Set `OTEL_EXPORTER_OTLP_ENDPOINT` or `claix/telemetry.yaml`. Inbound W3C `traceparent` becomes the parent of `claix.retrieve`, `claix.guard.check`, `claix.guard.execute`, `claix.rollback.apply` and `claix.rollback.task_apply`. SQL text, parameters, DSNs and row payloads stay out by default. Details: [docs/configuration.md](docs/configuration.md#opentelemetry-otlphttp-json).
- **Local SQLite and traces.** Core stores approvals and the rollback index in SQLite, and writes verdict metadata to the local file `traces.jsonl`. See [Local SQLite and traces](#local-sqlite-and-traces).

0.4.1 remains the release that pins managed writes to the rows Guard checked (`execute_on_allow`, `state_witness`) and that can undo every executed write of one agent task. Details: [docs/guards.md](docs/guards.md#write-modes-and-anti-toctou) and [docs/rollbacks.md](docs/rollbacks.md#task-undo).

Product pages: [Guard](https://www.claix.dev/guard) · [Rollback](https://www.claix.dev/rollback) · [Home / Retrieve](https://www.claix.dev/)

<p>
  <a href="https://github.com/claix-dev/claix-core/actions/workflows/ci.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/claix-dev/claix-core/ci.yml?branch=main&style=for-the-badge&label=Tests&logo=github"></a>
  <a href="https://github.com/claix-dev/claix-core/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://img.shields.io/github/actions/workflow/status/claix-dev/claix-core/codeql.yml?branch=main&style=for-the-badge&label=CodeQL&logo=github"></a>
  <a href="LICENSE"><img alt="Apache-2.0" src="https://img.shields.io/badge/License-Apache_2.0-16a34a?style=for-the-badge&logo=apache&logoColor=white"></a>
  <a href="https://www.npmjs.com/package/@claix-dev/core"><img alt="npm provenance" src="https://img.shields.io/badge/npm-provenance-16a34a?style=for-the-badge&logo=npm&logoColor=white"></a>
  <a href="https://www.npmjs.com/package/@claix-dev/core"><img alt="npm" src="https://img.shields.io/npm/v/@claix-dev/core?style=for-the-badge&logo=npm&logoColor=white&label=npm&color=CB3837"></a>
  <a href="https://github.com/claix-dev/claix-core/pkgs/container/claix-core"><img alt="ghcr.io" src="https://img.shields.io/badge/ghcr.io-claix--dev%2Fclaix--core-2496ED?style=for-the-badge&logo=docker&logoColor=white"></a>
</p>

![Claix system flow](docs/assets/claix-system-flow.gif)

## Why this exists

- A raw SQL MCP hands the agent the database. One injected instruction is a `DROP`, a `GRANT`, or a `DELETE` without a `WHERE`.
- A second model in front of the SQL is not a control. It can be talked out of the rule, and it cannot prove which rows the statement touches.
- **Guard** parses the statement with the database’s own AST, reads the rows it would change, and evaluates rules you committed to Git — with no model call. Managed writes recheck those rows in `READ COMMITTED` and apply a CAS on the primary key plus the scoped witness, so a concurrent change fails closed (`state_changed`).
- **Rollback** (opt-in per guard) builds the inverse SQL before the write runs: local `.sql.gz` archive, optional HTTPS webhook, or both — keyed by the same `decision_id` / `log_id` as `traces.jsonl`. A shared `task_id` groups the writes of one agent task and can restore them together, isolated by tenant.
- **Retrieve** keeps reads in a scoped agent file so a portal cannot see another customer’s rows. Masks sit in the derived table, so a `LIKE` on `customer_email` cannot recover the address.

## 60 seconds

```sh
npx @claix-dev/core demo
```

`claix demo` builds a temporary SQLite project and runs Retrieve, Guard, `execute_on_allow` and Rollback against the real engines. `--keep <dir>` leaves the project so you can run `claix validate`, `claix doctor` and `claix test`. `--serve` and `--mcp` keep that workspace on HTTP or MCP stdio.

Or start the Docker quickstart:

```sh
git clone https://github.com/claix-dev/claix-core && cd claix-core
docker compose up -d --build --wait
```

The compose file starts Core and a sample shop. The API key defaults to `quickstart-key-change-me` (or whatever is in your `.env`).

**Guard** — a mass delete does not match the delete permission (`one non-paid order at a time`), so it is denied:

```sh
curl -s localhost:8787/check-sql \
  -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
  -d '{"sql":"delete from orders"}'
```

```json
{ "allowed": false, "verdict": "deny", "code": "not_permitted" }
```

**Rollback** — an allowed single-row delete with `rollback: true` returns reverse SQL metadata and writes a `.sql.gz`:

```sh
curl -s localhost:8787/check-sql \
  -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
  -d '{"sql":"delete from orders where id = 2"}'
```

```json
{
  "allowed": true,
  "decision_id": "…",
  "rollback": {
    "status": "ready",
    "id": "a1b2c3d4",
    "path": "2026-12-12/…_delete_public_orders_….sql.gz",
    "rows": 1,
    "stored": true
  }
}
```

```sh
npx @claix-dev/core rollback list
npx @claix-dev/core rollback show a1b2c3d4
npx @claix-dev/core rollback prune --older-than 7d
```

**Retrieve** — `acme-portal` is scoped to customer 1; order 3 belongs to someone else, so the route returns no rows:

```sh
curl -s localhost:8787/retrieve/acme-portal \
  -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
  -d '{"route":"order-status","variables":{"order_id":3}}'
```

```json
{ "rows": [] }
```

Without Docker: `npx -y @claix-dev/core@0.4.3` gives the CLI (`demo`, `init`, `serve`, `mcp`, `validate`, `doctor`, `test`, `rollback`, `approvals`). Image: `ghcr.io/claix-dev/claix-core:0.4.3`. Engines: PostgreSQL, MySQL, MariaDB, SQL Server, SQLite. Default is a read-only DB role: Guard reads the rows a write would touch. Set `execute_on_allow: true` on a DML guard only when `claix_agent` may run that write. Set it on a schema guard only when `resolveDdlTarget()` may run that DDL.

## Operator commands

Four CLI commands sit on top of Guard, Rollback and Retrieve. They call no model. Full flags, YAML and exit codes: [docs/cli.md](docs/cli.md).

**`claix demo`** builds a temporary SQLite shop and runs the real engines. Scene 1 keeps tenant-10 rows and denies hidden columns. Scene 2 denies a four-row pending cancel (`matched=4`) in READ ONLY, then denies a paid-order write and a cross-tenant `UPDATE`. Scene 3 cancels orders `101` and `102` with `execute_on_allow` and prints the short rollback ids. Scene 4 shows human drift blocking apply on `101`, then reverts `102`. `--keep <dir>` leaves the project for `validate`, `doctor` and `test`. `--serve` and `--mcp` keep that workspace on HTTP or MCP stdio.

**`claix init --introspect`** scans the live catalog in a READ ONLY session and drafts fail-closed YAML: Retrieve routes that omit secret and PII columns, conservative insert/update/delete guards with `execute_on_allow: false`, and `rollback.yaml` with `allow_apply: false`. Existing files stay unless `--force`. `--dry-run` and `--json` print the plan. Review the draft, then run `claix validate` and `claix doctor`.

**`claix doctor [--json] [--strict]`** connects as the configured role and compares its real privileges with the routes, guards and rollback settings. Errors are missing grants that would break at runtime; warnings are excess privilege. The report ends with the exact `GRANT` SQL that clears the errors. `--json` stays parseable when the config or the connection fails, and never prints the database password. `--strict` exits `2` when the only findings are warnings.

**`claix doctor --audit --dsn <url>`** is a zero-config forensic scan of SQL exposure for AI agents. It needs no prior `claix.yaml`. The session is READ ONLY with a 5 s timeout, and no model is called. `--dsn` (or `CLAIX_AUDIT_DSN`) accepts `postgres://`, `postgresql://`, `mysql://`, `mariadb://`, `mssql://`, `sqlserver://`, `sqlite://` or a `.db` / `.sqlite` path. `--engine` overrides the scheme. Findings use `critical`, `high`, `medium` and `info`: excess role privilege, table ownership, PostgreSQL RLS gaps, `SECURITY DEFINER` functions open to `PUBLIC`, secret and PII columns, missing primary keys, unindexed inbound foreign keys, and `CASCADE` / trigger side effects. `--json` is stable for CI. `--fail-on critical|high|medium` exits `1` when a finding meets that level; without it the command exits `0` unless the connection fails. `--emit-sql` without a path prints only SQL; `--out-sql` writes the file. `--emit-config` / `--out-config` writes a `claix/` tree that `claix validate` accepts and refuses to overwrite existing YAML unless `--force` is set. Secret findings follow real column `SELECT` privilege, so a re-audit after applying the grant script can clear them. On PostgreSQL, `--audit` also detects Supabase (`auth.uid()` / `authenticated`) and `current_setting('app.*')` policies: `--emit-config` writes `rls_bridge.yaml`, and `--emit-sql` grants `authenticated` to `claix_agent` when that role exists. SQL Server `--emit-sql` grants column `SELECT` only; it never emits `GRANT SELECT ON SCHEMA`.

**`claix test`** runs Retrieve and Guard cases from `claix/tests/*.test.yaml`. Default runs use ephemeral SQLite fixtures, so Postgres/MySQL YAML can be tested without rewriting table names. Guard cases call the real preflight and never write. `--database-url` opens a READ ONLY session on a live database and skips suites that carry fixtures. `--json`, `--filter` and `--bail` are for CI.

**`claix test --red-team`** builds a deterministic adversarial matrix from the loaded `claix/` policies (no model, no live writes) and runs it through Retrieve and Guard. Categories: multi-statement and comments, destructive SQL, CTE smuggling, volatile write predicates, tenant escape, PII mask oracles, secret-column exfiltration, blast radius / empty `expected_witness`, and identity / RLS (missing `principal_id`, forged, expired or tampered HMAC, header mismatch, `alg: none`). Exit `0` only when every vector that must be blocked or masked holds. A hole in the policy exits `1` and names the failed vector. `--json` prints the same report.

```sh
npx @claix-dev/core demo --keep ./claix-demo-shop
npx @claix-dev/core init --introspect
npx @claix-dev/core doctor
npx @claix-dev/core test
```

## Performance

Measured with `npm run bench` on Windows x64, 12th Gen Intel Core i7-1255U, Node v24.18.1: PostgreSQL 17.12 in Docker, **10,000** indexed `orders` rows, **50** tenants, 1,000 iterations after warmup. Claix Retrieve, Guard and Rollback reuse the same live pool as `claix serve` / `claix mcp`. Direct SELECT and Direct UPDATE reuse one client.

| Operation | Iterations | p50 (ms) | p95 (ms) | p99 (ms) | Net Overhead (p50 / p95) |
| --- | ---: | ---: | ---: | ---: | --- |
| Direct SELECT | 1000 | 2.63 | 4.06 | 5.00 | — |
| Claix Retrieve | 1000 | 2.84 | 6.73 | 8.67 | 0.21 / 2.68 |
| Direct UPDATE (txn) | 1000 | 2.45 | 4.09 | 6.04 | — |
| Claix Guard allow (cold cache) | 1000 | 21.88 | 27.45 | 33.60 | 19.44 / 23.35 |
| Claix Guard allow (warm cache) | 1000 | 11.55 | 15.05 | 19.17 | 9.11 / 10.96 |
| Claix Guard deny (blast radius) | 1000 | 5.10 | 7.43 | 9.43 | 2.66 / 3.34 |
| Claix Guard execute + rollback capture | 1000 | 19.92 | 26.96 | 32.73 | 17.47 / 22.87 |
| Claix Rollback verify + apply | 1000 | 11.63 | 15.05 | 20.34 | — |
| Claix Guard execute + concurrent UI `updated_at` | 1000 | 20.33 | 26.17 | 31.61 | 17.89 / 22.08 |
| UI `updated_at` writer during Claix execute | 2266 | 1.57 | 2.69 | 3.91 | — |

On that run, execute + rollback capture was 19.92 ms p50 and rollback verify + apply was 11.63 ms p50. The concurrent UI `updated_at` writer stayed at 1.57 ms p50. The default scoped witness leaves `updated_at` out, so that writer did not stall for seconds. Full table: [bench/README.md](bench/README.md).

```sh
npm run bench
```

PostgreSQL clients use `prepare: false`. Read sessions only `SET LOCAL` inside `BEGIN … COMMIT/ROLLBACK`, batched in one round trip. Write sessions also `BEGIN` then `SET LOCAL`, then `ROLLBACK` and a cleanliness check when the pooled connection returns. Details: [bench/README.md](bench/README.md).

## Architecture

```mermaid
flowchart LR
  Agent[Agent] --> Check["POST /check-sql"]
  Check --> Ast[SQL AST]
  Ast --> Rows[Affected-row preflight]
  Rows --> Rules[YAML permissions]
  Rules --> Verdict[allow / deny / needs_approval]
  Verdict -->|allowed + rollback true| Capture[Reverse SQL]
  Capture --> Disk[".claix/rollbacks/*.sql.gz"]
  Capture --> Hook[Optional webhook]
  Agent --> Retrieve["POST /retrieve/agent"]
  Retrieve --> Scope[scope rewrite]
  Scope --> SqlGuard[sql-guard]
  SqlGuard --> Db[(Your database)]
  Retrieve -.->|open question or reasoned answer| Llm[Your model key]
```

**Guard.** The AST names the operation and the actions inside it. For a row write, Claix rebuilds the affected rows as a read and evaluates `allow_when`. No matching permission is a deny. `needs_approval_when` stops at a person. Inbound `CASCADE` and user triggers stay denied unless a rule sets `allow_cascade` or `allow_triggers`. `recent_actions` can cap `scope` (`global`, `tenant`, `actor`, `task`), `max_rows`, and `max_sum`. `scope: task` needs `task_id` (JSON body, `x-claix-task-id`, CLI `--task-id`, or MCP `task_id`); a missing id is `missing_task_id`. `plan_guard` can deny a full table scan, a high estimated row count or plan cost, and an unindexed foreign key. UPDATE/DELETE whose `WHERE` calls a volatile function (`random`, `gen_random_uuid`, `clock_timestamp`, …) is `volatile_predicate_denied`. On allow or `needs_approval`, the response includes `changes_preview`: up to 10 redacted rows, `before` → `after`, only columns whose value changes.

Guard has three write modes:

| Mode | Flag | What Core does |
| --- | --- | --- |
| Read-Only Advisory | `execute_on_allow: false` (default) | READ ONLY preflight. Returns the verdict, `expected_row_count` and `state_witness`. The caller runs the write, or does not. |
| Managed CAS Execution | `execute_on_allow: true` on `insert` / `update` / `delete` | Rechecks in a READ COMMITTED write transaction, persists rollback from that read, then runs UPDATE/DELETE as a CAS on `(primary key + scoped witness)`. The response has `executed: true`. The table needs a primary key (`execute_on_allow_requires_pk` otherwise). |
| Managed DDL | `execute_on_allow: true` on `create` / `alter` / `drop` / `truncate` / `rls_policy` / `routine` / `grant_revoke` | READ ONLY catalog preflight, then execute on `resolveDdlTarget()` with `lock_timeout_ms`. Seals `CatalogWitness` and stores `rollback_fidelity` `full` or `schema_only`. `merge_replace` cannot set this flag. |

**A `needs_approval` verdict waits for a person, not for the agent.** The check opens a *pending* approval bound to the tenant, actor, guard revision, `task_id` and the rules that asked for it, stores the SHA-256 `state_witness`, and stores the same redacted preview for `GET /approvals/:id`. Only the operator can approve it (`POST /approvals/:id/approve` with `CLAIX_ADMIN_API_KEY`, or `claix approvals approve <id>` on the host); then the agent re-checks the same SQL with the `decision_id`. A pending or rejected id is denied (`approval_pending`, `approval_rejected`), an approval redeems once, and if the affected rows changed the verdict is `approval_state_drift`. If that `task_id` was already rolled back, redeem is `approval_task_reverted`. Approvals persist in `<data dir>/approvals.sqlite` and last one hour. A client must not run the write again when `executed` is already true. Allow, check-only and `needs_approval` responses include `state_witness` (`sha256:…`) over the scoped columns the write depends on. Chain a preview with `preview_id` or `expected_witness`; a mismatch is `preview_state_drift`. `updated_at` / `last_synced_at` stay out of the default scoped witness.

`dry_run: true` (HTTP, `claix check --dry-run`, MCP `claix_guard_check` or `claix_preview_write`) runs the same READ ONLY preflight and returns the verdict plus `changes_preview`, `state_witness` and `preview_id`. It never writes, never stores a rollback, never consumes `recent_actions`, and never opens an approval. Combining it with `decision_id` is `400`. To execute later, send the same SQL with `preview_id` or `expected_witness`.

**Two keys.** `CLAIX_API_KEY` is the runtime key: Retrieve, Guard check/preview, rollback verify/apply and task rollback. A legacy `CLAIX_API_KEY` without an explicit role is always runtime, never admin. `CLAIX_ADMIN_API_KEY` (legacy alias `CLAIX_ADMIN_KEY`) is the admin key: route/guard authoring, approvals and config audit, and it may also operate runtime. Optional named keys live in `CLAIX_API_KEYS` or `claix/api-keys.yaml` as `{ id, key, role }`. A runtime key on an admin route or authoring tool is `403 admin_key_required`. Without an admin key those routes stay off (`403 admin_disabled`). `claix mcp` starts in runtime mode; `claix mcp --admin` enables authoring tools. `claix keygen --role runtime|admin` prints `claix_rt_…` or `claix_adm_…`.

**Rollback.** Opt in per guard with `rollback: true`. On an allow, Core captures inverse SQL (DML and managed DDL on all five engines), then:

Rollback reverts SQL state and verifies sibling tables through `invariants` (for example `refunds` or `outbox`). External HTTP side effects such as sent emails or direct third-party API calls that never land in SQL stay outside any database layer.

**Session-level undo.** Checks that share a `task_id` record each executed write as `task_seq` in `index.sqlite`, keyed by `(task_id, tenant_key, task_seq)`. The id may arrive as JSON `task_id`, header `x-claix-task-id`, CLI `--task-id`, or MCP `task_id`. `GET /rollback/task/:taskId?sql=1` returns the manifest and the combined `N → 1` script. `POST /rollback/task/:taskId/verify` folds that chain backwards in `READ ONLY`. `POST /rollback/task/:taskId/apply` claims every executed artifact and undoes `N → 1` in one transaction. CLI: `claix rollback task job-42`, `--sql`, `--apply`, `--allow-partial`. MCP: `claix_verify_task_rollback` and `claix_apply_task_rollback`. A tenant caller sees only its own `tenant_key`. An operator call without tenant headers fails closed with `task_rollback_ambiguous_tenant` when the same `task_id` exists for two tenants. `max_task_steps` (default 100) returns `task_rollback_too_many_steps` before any `.sql.gz` is read. `max_capture_bytes` still caps each statement. Details: [docs/rollbacks.md](docs/rollbacks.md).

| `webhook.mode` | Local archive | Webhook POST |
| --- | --- | --- |
| `local` (default) | Yes | No |
| `local_and_push` | Yes | Yes (failure is logged; check still allows) |
| `push_only` | No | Yes (non-2xx → check **denies**) |

```yaml
# claix/guards/orders-delete.yaml
operation: delete
rollback: true
rollback_max_rows: 50
rules:
  - title: One non-paid order at a time
    applies_to: orders
    effect: allow
    allow_when:
      op: lte
      left: { op: row_count }
      right: { op: lit, type: number, value: "1" }
```

```yaml
# claix/rollback.yaml
rollback:
  enabled: true
  dir: .claix/rollbacks
  max_rows: 500
  max_capture_bytes: 33554432
  max_task_steps: 100
  retention_days: 7
  max_storage_mb: 100
  allow_apply: false
  webhook:
    mode: local_and_push
    url: https://hooks.example.com/claix-rollback
    secret_env: CLAIX_ROLLBACK_WEBHOOK_SECRET
```

Webhook JSON includes `event: "guard.rollback.created"`, **`decision_id` and `log_id`** (same UUID), `rollback_sql`, `operation`, `table`, `sha256`, `statement_hash`, `expected_row_count`, `pks_hash`, `tenant` and `actor`. Sign with HMAC-SHA256 over `{timestamp}.{body}`; header `X-Claix-Signature: sha256=…`.

CLI: `claix rollback list|show|verify|apply|task|rm|prune|clear`. `verify` re-reads the captured rows in a READ ONLY session and prints `ready_to_revert`, `write_not_applied` or `drifted`. Schema verify recomputes `CatalogWitness` on `resolveDdlTarget()`. `apply` runs only after `ready_to_revert`, and only when `allow_apply: true` (HTTP/MCP, runtime or admin key) or the CLI is given `--yes`. MCP: `claix_apply_rollback` and `claix_apply_task_rollback`. Apply claims the `decision_id` as `applying` so two restores cannot run together; a crash leaves that claim recoverable after 60 seconds. A failed apply does not set `applied_at`. MySQL and MariaDB DML apply execute the stored CAS DML; they do not create the procedure kept in the `.sql.gz` for manual review, and they do not need `CREATE ROUTINE` or `ALTER ROUTINE`. Schema apply runs the sealed inverse on `resolveDdlTarget()`. `claix init` writes `claix/rollback.yaml` and gitignores `.claix/rollbacks/`.

`rollback: true` restores only the parent table rows. Combining it with `allow_cascade` or `allow_triggers` is rejected unless the guard sets `rollback_scope: rows_only`. `max_age` (`30s`, `15m`, `2h`, `1d`) expires verify and apply with `rollback_expired`. Each invariant is a READ ONLY `SELECT` with `:pk`, `:pk_<col>` or `:tenant_id`; a sibling row that no longer matches yields `rollback_invariant_drifted` and apply stays all-or-nothing.

**Retrieve.** Fixed routes bind `:name` as literals. Open routes may only emit one `SELECT`, checked by `sql-guard`. `scope` is AND-ed onto every table the agent can see. Column `masks` rewrite PII in the derived-table projection, so an outer `WHERE` / `LIKE` sees the masked value. MCP `claix_retrieve_ask` prefixes the result with `UNTRUSTED_DATA` and sets `untrusted_data: true`, so stored cell text is treated as data. Details: [docs/retrieve.md](docs/retrieve.md) and [docs/agents.md](docs/agents.md).

## MCP Server Setup

Copy this into Claude Desktop, Claude Code, or Cursor. The `env` block is required so `npx` sees your config and database:

```json
{
  "mcpServers": {
    "claix": {
      "command": "npx",
      "args": ["-y", "@claix-dev/core@0.4.3", "mcp"],
      "env": {
        "CLAIX_API_KEY": "replace-with-runtime-key",
        "CLAIX_CONFIG_DIR": "/absolute/path/to/claix",
        "CLAIX_DB_ENGINE": "postgres",
        "CLAIX_DB_HOST": "localhost",
        "CLAIX_DB_PORT": "5432",
        "CLAIX_DB_NAME": "app",
        "CLAIX_DB_USER": "claix_agent",
        "CLAIX_DB_PASSWORD": "…",
        "CLAIX_DB_SSL": "disable"
      }
    }
  }
}
```

Call `claix_preview_write`, or `claix_guard_check` with `dry_run: true`, to preview a write. Call `claix_guard_check` before any statement that is not a plain `SELECT`. If `executed` is true, Core already ran the write. Otherwise run the SQL only when `allowed` is true. On `needs_approval`, a person approves the `decision_id` (`claix approvals approve <id>`); the agent cannot. `claix_retrieve_ask` returns row values as untrusted stored data (`UNTRUSTED_DATA`). Task undo: `claix_verify_task_rollback` and `claix_apply_task_rollback`. For tenants, stdio reads `CLAIX_TENANT_CONF` / `CLAIX_TENANT_VARS`, `CLAIX_ACTOR_ID` and `CLAIX_TASK_ID`; over HTTP send `x-claix-tenant-vars`, `x-claix-actor-id` and `x-claix-task-id`. Human → agent lineage uses `principal_id`, `agent_id` and optional signed `x-claix-identity-token`. PostgreSQL / Supabase RLS uses `claix/rls_bridge.yaml` (`preset: supabase` or `set_local` such as `app.user_id: principal_id`). Zero-config: `claix doctor --audit --dsn "$DATABASE_URL" --emit-sql --emit-config`. Optional traces export with `OTEL_EXPORTER_OTLP_ENDPOINT` and inbound W3C `traceparent`. Details: [docs/configuration.md](docs/configuration.md#identity-claixidentityyaml). Remote Cloud: `"url": "https://www.claix.dev/mcp"` with `x-api-key`.

## Configuration is a file

One permission. Full language: [docs/guards.md](docs/guards.md).

```yaml
operation: delete
rollback: true
rules:
  - title: One non-paid order at a time
    applies_to: orders
    allow_when:
      op: lte
      left: { op: row_count }
      right: { op: lit, type: number, value: "1" }
```

A `DROP`, `ALTER`, `GRANT`, or `TRUNCATE` is denied unless a guard of that type permits it. Same rule as Claix Cloud. Env, HTTP, rollback webhook: [docs/configuration.md](docs/configuration.md).

## What leaves your network

| Path | Leaves the network? |
| --- | --- |
| `POST /check-sql` | No, unless you set a rollback webhook. Parse and row preflight stay on your host. |
| Rollback webhook | Yes — only the rollback SQL + decision/log id you configured. Redirects are not followed. |
| `POST /guards/author`, `POST /data-map` | Yes. The table and column names, comments and any data map go to the provider of `USER_LLM_KEY`, with your prompt. No row data. |
| Version check | One anonymous GET at `serve`/`mcp` start: version, command, OS, whether it looks like CI, and a random install id. Opt out with `CLAIX_NO_TELEMETRY=1` or `DO_NOT_TRACK=1`. |
| Retrieve, route mode (`raw`) | No. SQL runs on your database. |
| Retrieve, open `question` or reasoned answer | Yes. The question and the rows needed to answer it go to the provider of `USER_LLM_KEY`. |
| `traces.jsonl` | No. Verdict metadata only — no SQL text or row payloads. The file stays under `CLAIX_DATA_DIR`. |
| OTLP traces | Only when you set `OTEL_EXPORTER_OTLP_ENDPOINT` or `telemetry.otlp_endpoint`. Spans carry verdict metadata, never SQL parameters, DSNs or row payloads by default. |

## What a check can say

| Field | Use it for |
| --- | --- |
| `allowed` | Run the statement only when this is true and `executed` is not already true. |
| `executed` | True when `execute_on_allow` ran the approved DML or managed DDL. |
| `affected_row_count` | Rows Core changed when `executed` is true. |
| `needs_approval` | Stop and ask a person. `allowed` is false. `approval.status` is `pending`. |
| `decision_id` | Line in `traces.jsonl` and webhook `log_id`. After a person approves it, re-check with the same SQL and id. Before that: `approval_pending`. A dry-run `needs_approval` returns `null`. |
| `rollback` | `ready` / `plan_disabled`; path, rows, `pushed` / `stored`. |
| `changes_preview` | Redacted `before` → `after` sample of the rows the write would touch. |
| `dry_run` | True when the call asked for a preview with no side effects. |
| `code` / `reason` | Machine and human explanation. |

`POST /check-sql` takes `{ "sql", "params", "decision_id", "dry_run", "expected_witness", "preview_id", "task_id" }`. The same task id may arrive as `x-claix-task-id`.

Operations the checker classifies on **PostgreSQL, MySQL, MariaDB, SQL Server, and SQLite**:

| Kind | Examples |
| --- | --- |
| Rows | `INSERT`, `UPDATE`, `DELETE` |
| Schema | `TRUNCATE`, `ALTER`, `DROP`, `CREATE`, `SELECT INTO` |
| Access | RLS policies, `GRANT`, `REVOKE`, roles, users |
| Writes that hide | `MERGE`, `REPLACE`, `ON CONFLICT DO UPDATE` |
| Code | `CALL`, functions, procedures, triggers, `DO` |
| Locked | `SET ROLE`, `search_path` tricks, `row_security = off`, `COPY` to a file, `ATTACH`, `CREATE EXTENSION`, … |

A plain `SELECT` is a read on every engine. `BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`, and `START TRANSACTION` are session statements (allowed). Dangerous session/server changes stay locked (denied while any guard is configured). A write is allowed only when a permission covers that table and operation. DML rollback and managed DDL rollback capture work on all five engines.

## Local SQLite and traces

Claix Core keeps its own operational state on the host. That store is separate from your application database (PostgreSQL, MySQL, MariaDB, SQL Server, or a SQLite file at `CLAIX_DB_PATH`).

| Store | Path | What it holds |
| --- | --- | --- |
| SQLite | `CLAIX_DATA_DIR/approvals.sqlite` | Pending and decided `needs_approval` records. Default data dir is `./data` (`/data` in the image). |
| SQLite | `<rollback.dir>/index.sqlite` | Rollback index, task undo (`task_id`, `task_seq`), `principal_id`, `agent_id` and `claims`. Default `rollback.dir` is `.claix/rollbacks` under `CLAIX_DATA_DIR`. |
| Local file | `CLAIX_DATA_DIR/traces.jsonl` | Append-only verdict metadata keyed by `decision_id` / `log_id`. Counts and column names only: no SQL text and no row payloads. `CLAIX_TRACES=false` turns writing off. |
| Gzip files | `<rollback.dir>/**/*.sql.gz` | Inverse SQL captured before a managed write. |

Mount a writable volume for `CLAIX_DATA_DIR` in Docker so approvals, the rollback index and traces survive a restart. Optional OTLP export copies the same safe span attributes to your collector; the local `traces.jsonl` file remains the on-host audit log. Details: [docs/configuration.md](docs/configuration.md#local-sqlite-and-traces).

## Docs, and Core versus Cloud

- [Guard rules](docs/guards.md) — Read-Only Advisory, Managed CAS Execution, Managed DDL, `state_witness`, `expected_witness`, `volatile_predicate_denied`
- [Rollbacks](docs/rollbacks.md) — SQL restore scope, schema `CatalogWitness`, `max_capture_bytes`, session-level task undo
- [Retrieve](docs/retrieve.md) — scoped reads, PII masks, MCP `UNTRUSTED_DATA`
- [Agents and scope](docs/agents.md) — agent files, tenant scope, routes
- [Configuration](docs/configuration.md) — env, HTTP, CLI, local SQLite and traces, identity, RLS bridge, OTLP, rollback + webhook
- [Operator CLI](docs/cli.md) — `demo`, `init --introspect`, `doctor`, `test`, `check`, `rollback task`
- [Bench](bench/README.md) — PostgreSQL 17 latency, 1,000 iterations

| | Claix Core | [Claix Cloud](https://www.claix.dev) |
| --- | --- | --- |
| Where it runs | Your host. YAML in Git. | claix.dev |
| Guard decisions | Same checker: allow only what a permission covers | Same checker |
| Rollback SQL | Local `.sql.gz` + `claix rollback` CLI + optional webhook | Encrypted storage + webhook |
| Approvals | `needs_approval` → admin key (`/approvals`) or `claix approvals` | Slack approvals |
| Authoring | Files, or `POST /guards/author` | Visual policy UI |
| Audit | Local `traces.jsonl` (and optional OTLP export) | Central audit log |
| Operational store | Local SQLite (`approvals.sqlite`, rollback `index.sqlite`) | Hosted |
| Model keys | Yours, optional, never used by `/check-sql` | Hosted |

## SQL Server and SQLite

Same Guard as PostgreSQL/MySQL for DML and managed DDL checks, execute and rollback. Unqualified names resolve to `dbo` / `main` (override with `CLAIX_DB_SCHEMA`). SQL Server needs TLS and verifies the certificate by default (`verify-full`). Accept a local self-signed certificate only with `CLAIX_DB_SSL=require` or a URL flag `trustServerCertificate=true` / `sslmode=no-verify`. SQLite is `CLAIX_DB_PATH`. Preflight opens the file read-only; `execute_on_allow` and rollback apply use a separate write handle.

```text
CLAIX_DB_ENGINE=sqlserver
CLAIX_DB_HOST=sql.internal
CLAIX_DB_PORT=1433
CLAIX_DB_NAME=app
CLAIX_DB_USER=claix_agent
CLAIX_DB_PASSWORD=
CLAIX_DB_SSL=verify-full
```

```text
CLAIX_DB_ENGINE=sqlite
CLAIX_DB_PATH=/var/claix/shop.sqlite
```

## Your database

Keep policy YAML read-only. Mount a **writable** volume for rollback artifacts (and traces). Relative `rollback.dir` resolves under `CLAIX_DATA_DIR` (image default `/data`, so quickstart `dir: rollbacks` → `/data/rollbacks`).

```yaml
services:
  claix:
    image: ghcr.io/claix-dev/claix-core:0.4.3
    command: ["serve"]
    environment:
      CLAIX_API_KEY: ${CLAIX_API_KEY}
      CLAIX_ADMIN_API_KEY: ${CLAIX_ADMIN_API_KEY}
      CLAIX_DB_ENGINE: postgres
      CLAIX_DB_HOST: db.internal
      CLAIX_DB_NAME: app
      CLAIX_DB_USER: claix_agent
      CLAIX_DB_PASSWORD: ${CLAIX_DB_PASSWORD}
      CLAIX_DB_SSL: require
      CLAIX_DATA_DIR: /data
      CLAIX_ROLLBACK_WEBHOOK_SECRET: ${CLAIX_ROLLBACK_WEBHOOK_SECRET:-}
    volumes:
      - ./claix:/claix:ro
      - claix-data:/data
```

For a host-visible rollback tree instead of a named volume:

```yaml
    volumes:
      - ./claix:/claix:ro
      - ./.claix/rollbacks:/data/rollbacks
      - claix-data:/data
```

`claix validate` checks every guard and route against the live catalog before an agent arrives. The four operator commands above (`demo`, `init --introspect`, `doctor`, `test`) are documented in [docs/cli.md](docs/cli.md).

Apache-2.0.

On `claix serve` / `claix mcp`, Core may send an anonymous version check (install id, version, OS, command; no IPs, SQL, or env secrets). Set `DO_NOT_TRACK=1` or `CLAIX_NO_TELEMETRY=1` to disable.

![Claix Core](docs/assets/banner.jpg)
