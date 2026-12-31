# Claix Core

**The self-hosted SQL firewall for AI agents — with 1-click Row, Schema & Task Undo.**

Connect Cursor, Claude Code, Codex, or production agents to **PostgreSQL, MySQL, MariaDB, SQL Server, and SQLite** with typed multi-tenant reads (**Retrieve**), live blast-radius preflights (**Guard**), and Compare-And-Swap recovery (**Rollback**). Zero LLMs in the critical path.

<p>
  <a href="https://github.com/claix-dev/claix-core/actions/workflows/ci.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/claix-dev/claix-core/ci.yml?branch=main&style=for-the-badge&label=Tests&logo=github"></a>
  <a href="https://github.com/claix-dev/claix-core/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://img.shields.io/github/actions/workflow/status/claix-dev/claix-core/codeql.yml?branch=main&style=for-the-badge&label=CodeQL&logo=github"></a>
  <a href="LICENSE"><img alt="Apache-2.0" src="https://img.shields.io/badge/License-Apache_2.0-16a34a?style=for-the-badge&logo=apache&logoColor=white"></a>
  <a href="https://www.npmjs.com/package/@claix-dev/core"><img alt="npm provenance" src="https://img.shields.io/badge/npm-provenance-16a34a?style=for-the-badge&logo=npm&logoColor=white"></a>
  <a href="https://www.npmjs.com/package/@claix-dev/core"><img alt="npm" src="https://img.shields.io/npm/v/@claix-dev/core?style=for-the-badge&logo=npm&logoColor=white&label=npm&color=CB3837"></a>
  <a href="https://github.com/claix-dev/claix-core/pkgs/container/claix-core"><img alt="ghcr.io" src="https://img.shields.io/badge/ghcr.io-claix--dev%2Fclaix--core-2496ED?style=for-the-badge&logo=docker&logoColor=white"></a>
</p>

[Website](https://www.claix.dev/) · [Guard](https://www.claix.dev/guard) · [Rollback](https://www.claix.dev/rollback) · [TypeScript SDK](https://github.com/claix-dev/claix-typescript) · [Python SDK](https://github.com/claix-dev/claix-python) · [CLI Docs](docs/cli.md) · [Why not DIY](docs/why-not-diy.md) · [Benchmarks](#performance)

Application backends can call the same Core over HTTP with the official SDKs. The [TypeScript SDK](https://github.com/claix-dev/claix-typescript) (`npm install claix-ai`, import `{ Claix }` or `{ ClaixClient }`, Node 18+) and the [Python SDK](https://github.com/claix-dev/claix-python) (`pip install claix-ai`, import from `claix`, Python 3.10+, with `ClaixClient` and `AsyncClaixClient`) both cover Retrieve, Guard check/preview/execute, approvals, and CAS rollback `get` / `verify` / `apply` against self-hosted Claix Core or Claix Cloud.

```sh
# Try Retrieve, Guard, Managed Writes, and 1-Click Undo locally in 20 seconds (Node 22.13+, no Docker, no LLM key)
npx @claix-dev/core demo

# Or run a zero-config READ ONLY security audit on your own database right now
npx @claix-dev/core doctor --audit --dsn "$DATABASE_URL"
```

![Claix system flow](docs/assets/claix-system-flow.gif)

---

## Why Claix Exists

Teams connecting AI agents to live SQL databases usually get stuck between two painful extremes:

* **Raw Database / Direct SQL MCPs:** Fast to wire up, dangerous in production. Standard SQL `GRANT UPDATE` authorizes *verbs*, not blast radius—it cannot tell a routine 1-row update from a 14,000-row `WHERE` bug. `SELECT *` ships raw PII into third-party LLM prompts, generic DB logs lose per-agent attribution, and a bad write or `ALTER TABLE` has no `Ctrl+Z` short of a disruptive Point-in-Time Recovery (PITR) restore.
* **Maintaining 50+ Custom Wrapper Tools:** Easy to scaffold with AI coding assistants, painful to maintain and audit. Every schema change drifts across dozens of hardcoded handlers, one forgotten tenant filter or DTO field check leaks data, 50 JSON schemas bloat prompt context, and failed multi-step agent runs have no unified rollback.
* **"Judge LLMs" in front of SQL:** A second model can be prompt-injected out of its instructions and cannot deterministically prove which live rows, triggers, or `ON DELETE CASCADE` relations a query touches.

**Claix puts one deterministic SQL firewall between your agents and your database**—governed by Git-tracked YAML (in self-hosted Core) or a visual control plane (in [Claix Cloud](https://www.claix.dev)).

Thinking "Why not just use a READ-ONLY role, Postgres RLS, Neon branches, or 50 custom backend tools?" → Read the full engineering breakdown: [10 Common AI-Database Patterns & Where They Break in Production](docs/why-not-diy.md)

---

## What Claix Does (in 30 Seconds)

Your agent talks to **Claix** over **MCP, HTTP, or CLI**. Claix enforces your rules against live database metadata and rows before anything executes.

### 1. Retrieve — Typed, Multi-Tenant Reads With SQL-Level PII Masking
Give agents live customer context without exposing `SELECT *` or your full database schema.
* **Out-of-band multi-tenant isolation:** MCP keeps tenant filters out of tool arguments. HTTP Retrieve may also send `tenant_vars` / `tenant_conf` in the JSON body. Those values are baked into derived-table subqueries on every visible table, so `WHERE 1=1` stays locked to that tenant.
* **Predictable, structured outputs & column allowlists:** Fixed routes bind `:name` parameters safely as literals; open routes allow only a single `sql-guard`-validated `SELECT` over explicit projections—returning structured rows tagged with `UNTRUSTED_DATA` over MCP so stored text is treated strictly as data, not prompt instructions.
* **Probe-proof PII masking:** Built-in column masks (`email`, `last4`, `phone`, `prefix`, `redact`) rewrite sensitive fields *inside* the derived subquery projection, so outer `WHERE` / `LIKE` filters cannot probe raw values via side-channels.

### 2. Guard — Live Blast-Radius, Query-Plan & Lock Preflights
Inspect what a write or migration actually touches *before* it commits—with zero LLM calls.
* **AST + live-row simulation (`POST /check-sql` / `claix_preview_write`):** Parses the dialect AST, simulates affected rows in a `READ ONLY` preflight, checks query plans (`plan_guard` blocks full-table scans, excessive plan cost, unindexed FKs, and volatile functions like `random()` in `WHERE`), and returns a redacted `before → after` `changes_preview` (up to 10 rows) plus a SHA-256 `state_witness`.
* **Sliding-window loop & budget caps (`recent_actions`):** Cap cumulative rows mutated or numeric column sums (`max_rows`, `max_sum`) across a `task`, `actor`, `tenant`, `principal`, `agent`, or `global` window so a stuck retry loop cannot drain 500 rows one by one. `scope: task` needs `task_id`; `scope: principal` needs `principal_id`; `scope: agent` needs `agent_id`.
* **Three execution modes:**
  1. **Read-Only Advisory (`execute_on_allow: false`, default):** Claix connects in `READ ONLY` mode and returns the verdict, `expected_row_count`, and `state_witness`; your app executes the write.
  2. **Managed CAS Execution (`execute_on_allow: true` on DML):** Claix re-verifies inside a `READ COMMITTED` transaction, persists the rollback preimage, and pins `UPDATE`/`DELETE` to `(primary key + scoped witness)` so concurrent row swaps fail closed (`state_changed`).
  3. **Managed DDL (`execute_on_allow: true` on schema guards):** Governs `CREATE`, `ALTER`, `DROP`, `TRUNCATE`, `RLS policies`, `routines`, and `GRANT/REVOKE` after a `READ ONLY` catalog preflight—enforcing `lock_timeout_ms` to prevent production lock queues and optionally isolating schema privileges onto a separate `CLAIX_DDL_DSN`.
* **Human-in-the-loop approvals & runtime key isolation:** `needs_approval` pauses risky SQL without holding DB locks until a human operator approves it with `CLAIX_ADMIN_API_KEY` (or Slack in Cloud). Runtime keys (`claix_rt_…`) strip authoring/approval tools out of MCP (`403 admin_key_required`), blocking prompt-injection privilege escalation.

### 3. Rollback — 1-Click `Ctrl+Z` for Rows, Schema Migrations & Multi-Step Tasks
Undo the 5 rows or schema migration an agent broke without rewinding newer customer orders.
* **Compare-And-Swap Row Undo:** Check-only allow captures compressed `.sql.gz` reverse SQL from the `READ ONLY` preflight. Managed `execute_on_allow` captures inside the write transaction and persists the artifact before `COMMIT`. Capture can stay local, POST an HMAC-signed HTTPS webhook, or do both. Before reverting, `verify` re-reads live rows in `READ ONLY` mode—if a human edited a row ten minutes later, Claix flags `drifted` and refuses to overwrite newer work.
* **Deterministic Schema Undo (all 5 engines):** Seals a live `CatalogWitness` before Managed DDL runs—even on MySQL and MariaDB where DDL triggers an implicit commit. Tracks `full` vs. `schema_only` fidelity and requires explicit `allow_lossy` if rows were inserted after the migration.
* **Session-Level Task Undo (`task_id`):** Bind multi-step agent runs (DML, DDL, or mixed) under one `task_id` and verify or unwind the whole chain backwards (`N → 1`) in one command (`claix rollback task <task_id>`) or MCP tool call. DML-only tasks stay on the primary DSN in one transaction. A task with any schema step runs on `resolveDdlTarget()`. PostgreSQL, SQL Server and SQLite keep one `BEGIN` / `COMMIT`. MySQL and MariaDB mixed tasks use `execution_model: compensating_saga`.
* **Cascade, trigger & invariant safety:** Blocks rollback-enabled writes on tables with inbound `CASCADE` FKs or user triggers unless explicitly configured (`rollback_scope: rows_only`), enforces `max_age` and `max_capture_bytes`, and re-verifies cross-table `invariants` (such as `refunds` or `outbox`) inside the rollback transaction.

---

## Quickstart (60 Seconds)

### Option A: Zero-Setup Local Sandbox
```sh
npx @claix-dev/core demo
```
Builds a temporary SQLite shop and runs four real scenes:
1. **Retrieve:** Enforces tenant-10 isolation and hides restricted columns.
2. **Guard (Deny):** Blocks a 4-row bulk cancel in `READ ONLY`, a paid-order edit, and a cross-tenant `UPDATE`.
3. **Managed Write + Capture:** Cancels orders `101` and `102` with `execute_on_allow` and prints short rollback IDs.
4. **CAS Rollback:** Detects human drift on order `101` (refusing to clobber it) and cleanly reverts order `102`.

*(Pass `--keep ./claix-demo-shop` to inspect the generated YAML and run `validate`, `doctor`, and `test`, or add `--serve` / `--mcp` to keep it running over HTTP or MCP stdio).*

### Option B: Docker Compose Sample Stack
```sh
git clone https://github.com/claix-dev/claix-core && cd claix-core
docker compose up -d --build --wait
```

1. **Guard blocks an unbounded delete (`one non-paid order at a time`):**
   ```sh
   curl -s localhost:8787/check-sql \
     -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
     -d '{"sql":"delete from orders"}'
   # -> { "allowed": false, "verdict": "deny", "code": "not_permitted" }
   ```

2. **Guard allows a 1-row delete and seals a `.sql.gz` rollback artifact:**
   ```sh
   curl -s localhost:8787/check-sql \
     -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
     -d '{"sql":"delete from orders where id = 2"}'
   # -> { "allowed": true, "decision_id": "…", "rollback": { "status": "ready", "id": "a1b2c3d4", "rows": 1, "stored": true } }

   npx @claix-dev/core rollback list
   npx @claix-dev/core rollback show a1b2c3d4
   ```

3. **Retrieve blocks cross-tenant access (`acme-portal` is scoped to customer 1; order 3 belongs to another customer):**
   ```sh
   curl -s localhost:8787/retrieve/acme-portal \
     -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
     -d '{"route":"order-status","variables":{"order_id":3}}'
   # -> { "rows": [] }
   ```

---

## Audit & Red-Team Your Existing Database (No Prior Config Needed)

Claix includes deterministic CLI tooling to audit database exposure, bootstrap fail-closed policies, and red-team rules in CI—calling zero LLMs and performing zero live writes. Full reference: [docs/cli.md](docs/cli.md).

```sh
# 1. Forensic AI-exposure scan on any live Postgres, MySQL, MariaDB, SQL Server, or SQLite DSN (READ ONLY, 5s timeout)
npx @claix-dev/core doctor --audit --dsn "$DATABASE_URL"

# 2. Emit least-privilege SQL GRANT fixes + a ready-to-validate claix/ YAML policy tree (including Supabase/Postgres RLS bridges)
npx @claix-dev/core doctor --audit --dsn "$DATABASE_URL" --emit-sql --out-sql grants.sql --emit-config

# 3. Or draft fail-closed Retrieve routes, conservative Guards, and rollback.yaml from an existing workspace connection
npx @claix-dev/core init --introspect

# 4. Verify live DB role privileges match your YAML (warns on excess grants, errors on missing grants)
npx @claix-dev/core doctor --strict

# 5. Run YAML policy unit tests + deterministic adversarial Red-Team matrix in CI
npx @claix-dev/core test
npx @claix-dev/core test --red-team
```

* **`doctor --audit`** flags `critical` / `high` / `medium` / `info` risks: excess role privileges, table ownership, PostgreSQL RLS gaps (auto-detecting Supabase `auth.uid()` / `authenticated` and `current_setting('app.*')` to generate `rls_bridge.yaml`), `SECURITY DEFINER` functions open to `PUBLIC`, exposed secret/PII columns, missing primary keys, unindexed inbound FKs, and `CASCADE` / trigger traps. Use `--json` and `--fail-on critical|high|medium` in CI.
* **`test --red-team`** attacks your loaded `claix/` rules across multi-statement/comment smuggling, destructive SQL, CTE smuggling, volatile write predicates, tenant escape, PII mask side-channel oracles, secret-column exfiltration, blast-radius / empty `expected_witness`, and forged/expired/tampered HMAC identity headers (`alg: none`, missing `principal_id`). Exits `1` if any vector slips through.

---

## MCP Server Setup (Cursor, Claude Code, Claude Desktop, Codex)

### Self-Hosted Local MCP (`stdio`)
Generate separated keys first with `npx @claix-dev/core keygen --role runtime` (`claix_rt_…`) and `--role admin` (`claix_adm_…`). Always give agents the **runtime** key (`claix mcp` runs in runtime-only mode by default; authoring tools require `claix mcp --admin`):

```json
{
  "mcpServers": {
    "claix": {
      "command": "npx",
      "args": ["-y", "@claix-dev/core@0.4.3", "mcp"],
      "env": {
        "CLAIX_API_KEY": "claix_rt_replace_with_runtime_key",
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

*(Using hosted **[Claix Cloud](https://www.claix.dev)** instead? Point MCP to `"url": "https://www.claix.dev/mcp"` with header `"x-api-key": "claix_rt_..."`—no local env vars or DB passwords on developer machines).*

### MCP Runtime Workflow & Context Propagation
* **Reads:** `claix_retrieve_ask` executes scoped routes and wraps results with `UNTRUSTED_DATA` (`untrusted_data: true`).
* **Previews & Writes:** `claix_preview_write` (or `claix_guard_check` with `dry_run: true`) simulates mutations with zero side effects. Call `claix_guard_check` before any non-`SELECT` statement; if `executed: true`, Core already ran the write. On `needs_approval`, a human approves via `claix approvals approve <id>` (agents cannot self-approve).
* **Undo:** `claix_verify_rollback` and `claix_apply_rollback` verify or revert one artifact. `claix_verify_task_rollback` and `claix_apply_task_rollback` verify and unwind an entire `task_id` chain. HTTP and MCP apply require `rollback.allow_apply: true`.
* **Admin tools:** `claix_routes_list/upsert/delete` and `claix_guards_list/upsert/delete` appear only on an admin HTTP session or `claix mcp --admin`. A runtime `tools/call` of those tools is `403 admin_key_required`.
* **Tenants, Lineage & RLS Bridge:** Pass tenant/session context via `CLAIX_TENANT_CONF` / `CLAIX_TENANT_VARS`, `CLAIX_ACTOR_ID`, and `CLAIX_TASK_ID` on stdio (or `x-claix-tenant-vars`, `x-claix-actor-id`, `x-claix-task-id` over HTTP). Human-to-agent lineage supports `principal_id`, `agent_id`, and signed `x-claix-identity-token`. On stdio, `CLAIX_PRINCIPAL_ID` / `CLAIX_AGENT_ID` override tool fields. PostgreSQL / Supabase RLS uses `claix/rls_bridge.yaml` (`preset: supabase` or `set_local`). When `require_principal` is on (the default), a missing `principal_id` is `missing_principal_id`. Supports `OTEL_EXPORTER_OTLP_ENDPOINT` and W3C `traceparent`. Full tool list: [docs/mcp.md](docs/mcp.md). Identity: [docs/configuration.md](docs/configuration.md#identity-claixidentityyaml).

---

## Performance

Measured via `npm run bench` on Windows x64 (12th Gen Intel Core i7-1255U, Node v24.18.1): PostgreSQL 17.12 in Docker, **10,000** indexed `orders` rows across **50** tenants, 1,000 iterations after warmup. Claix reuses the live pool (`prepare: false`; batched `SET LOCAL` inside clean transactions). Full methodology: [bench/README.md](bench/README.md).

| Operation | Iterations | p50 (ms) | p95 (ms) | p99 (ms) | Net Overhead (p50 / p95) |
| --- | ---: | ---: | ---: | ---: | --- |
| Direct SELECT | 1000 | 2.63 | 4.06 | 5.00 | — |
| **Claix Retrieve** | 1000 | **2.84** | 6.73 | 8.67 | **+0.21 / +2.68 ms** |
| Direct UPDATE (txn) | 1000 | 2.45 | 4.09 | 6.04 | — |
| **Claix Guard allow (warm cache)** | 1000 | **11.55** | 15.05 | 19.17 | **+9.11 / +10.96 ms** |
| Claix Guard allow (cold cache) | 1000 | 21.88 | 27.45 | 33.60 | +19.44 / +23.35 ms |
| **Claix Guard deny (blast radius)** | 1000 | **5.10** | 7.43 | 9.43 | **+2.66 / +3.34 ms** |
| **Claix Guard execute + rollback capture** | 1000 | **19.92** | 26.96 | 32.73 | **+17.47 / +22.87 ms** |
| **Claix Rollback verify + apply** | 1000 | **11.63** | 15.05 | 20.34 | — |
| Claix Guard execute + concurrent UI `updated_at` | 1000 | 20.33 | 26.17 | 31.61 | +17.89 / +22.08 ms |
| Concurrent UI `updated_at` writer during Claix execute | 2266 | **1.57** | 2.69 | 3.91 | — |

Because default scoped witnesses omit noisy timestamp columns (`updated_at`, `last_synced_at`), concurrent UI writers stay at **1.57 ms p50** without stalling behind Guard checks.

---

## Architecture & Security Reference

```mermaid
flowchart LR
  Agent[Agent] --> Check["POST /check-sql"]
  Check --> Ast[SQL AST]
  Ast --> Rows[Affected-row / Catalog preflight]
  Rows --> Rules[Git YAML Policies]
  Rules --> Verdict[allow / deny / needs_approval]
  Verdict -->|allowed + rollback true| Capture[Reverse SQL + Witness]
  Capture --> Disk[".claix/rollbacks/*.sql.gz"]
  Capture --> Hook[Optional HMAC Webhook]
  Agent --> Retrieve["POST /retrieve/agent"]
  Retrieve --> Scope[Derived-table scope + PII masks]
  Scope --> SqlGuard[sql-guard]
  SqlGuard --> Db[(Your Database)]
  Retrieve -.->|optional open question| Llm[Your Model Key]
```

### Guard Modes & SQL Classification (All 5 Engines)
Every `DROP`, `ALTER`, `GRANT`, `TRUNCATE`, or DML write is denied unless an explicit guard permits that table and operation. Plain `SELECT` and standard transaction control (`BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`, `START TRANSACTION`) are allowed; dangerous session/server escapes stay locked whenever any guard is active.

| Guard Write Mode | Config Flag | Runtime Behavior |
| --- | --- | --- |
| **Read-Only Advisory** | `execute_on_allow: false` *(default)* | `READ ONLY` preflight only. Returns verdict, `expected_row_count`, `changes_preview`, and `state_witness`. Your application executes (or skips) the write. |
| **Managed CAS Execution** | `execute_on_allow: true` on `insert` / `update` / `delete` | Re-checks in a `READ COMMITTED` write transaction, persists rollback preimage first, then executes `UPDATE`/`DELETE` pinned to `(primary key + scoped witness)` (requires table PK: `execute_on_allow_requires_pk`). Returns `executed: true`. |
| **Managed DDL** | `execute_on_allow: true` on `create` / `alter` / `drop` / `truncate` / `rls_policy` / `routine` / `grant_revoke` | Runs `READ ONLY` catalog preflight, executes against the DDL target (`CLAIX_DDL_DSN` when set, otherwise primary DB) with `lock_timeout_ms`, seals `CatalogWitness`, and records `rollback_fidelity` (`full` or `schema_only`). (`merge_replace` remains check-only). |

| Classified SQL Category | Statements Covered Across PostgreSQL, MySQL, MariaDB, SQL Server & SQLite |
| --- | --- |
| **Rows (DML)** | `INSERT`, `UPDATE`, `DELETE` |
| **Schema (DDL)** | `CREATE`, `ALTER`, `DROP`, `TRUNCATE`, `SELECT INTO` |
| **Access & Policies** | RLS policies, `GRANT`, `REVOKE`, roles, users |
| **Hidden Writes** | `MERGE`, `REPLACE`, `ON CONFLICT DO UPDATE` |
| **Routines & Code** | `CALL`, functions, procedures, triggers, `DO` |
| **Locked (Hard-Denied)** | `SET ROLE`, `search_path` tricks, `row_security = off`, `COPY` to file, `ATTACH`, `CREATE EXTENSION`, … |

### Guard Request, Response & Approval Lifecycle
`POST /check-sql` accepts `{ "sql", "params?", "decision_id?", "dry_run?", "expected_witness?", "preview_id?", "task_id?" }`. Identity may arrive as body `principal_id` / `agent_id` / `identity` / `identity_assertion`, or headers `x-claix-principal-id`, `x-claix-agent-id`, `x-claix-identity-token`. `task_id` can also be sent via `x-claix-task-id`. Tenant and actor use `x-claix-tenant-vars` / `x-claix-tenant-conf` and `x-claix-actor-id`.

| Response Field | Purpose |
| --- | --- |
| `verdict` | `allow`, `deny`, or `needs_approval`. |
| `allowed` / `executed` | Execute the SQL yourself only when `allowed: true` and `executed` is not already `true`. |
| `expected_row_count` | On `allow`, the row count the write must affect. |
| `affected_row_count` | Exact rows mutated by Core when `executed: true`. |
| `needs_approval` / `decision_id` | Pauses execution (stored in `approvals.sqlite` for 1 hour, bound to tenant, actor, guard revision, `task_id`, and `state_witness`). Only an admin (`POST /approvals/:id/approve` with `CLAIX_ADMIN_API_KEY` or `claix approvals approve <id>`) can approve. Re-submitting before approval returns `approval_pending`; single-use redemption detects row drift (`approval_state_drift`) or already-reverted tasks (`approval_task_reverted`). A dry-run `needs_approval` returns `decision_id: null`. |
| `changes_preview` & `state_witness` | Up to 10 redacted `before → after` sample rows (changed columns only) + `sha256:…` witness. Chain `dry_run: true` previews via `preview_id` or `expected_witness` (mismatch returns `preview_state_drift`; combining `dry_run` with `decision_id` returns `400`). |
| `rollback` | `ready` or `plan_disabled`, archive path, captured row count, and `stored` / `pushed` flags. Schema artifacts also carry `scope` and `rollback_fidelity` (`full` or `schema_only`). |
| `code` / `reason` | Deterministic machine code and human-readable explanation. |

### Runtime vs. Admin Keys
* **`CLAIX_API_KEY` (Runtime):** Strictly scoped to Retrieve, Guard check/preview, and single/task rollback verify & apply. Legacy `CLAIX_API_KEY` values without an explicit role always default to `runtime`, never `admin`. Any attempt to call admin/authoring routes returns `403 admin_key_required` (or `403 admin_disabled` if no admin key is configured).
* **`CLAIX_ADMIN_API_KEY` (Admin, alias `CLAIX_ADMIN_KEY`):** Unlocks route/guard authoring, approval decisions, and config audit in addition to runtime operations. Named multi-key configs are supported via `CLAIX_API_KEYS` or `claix/api-keys.yaml` (`{ id, key, role }`).

### Configuration & Rollback Mechanics
Policies live in declarative YAML files (full syntax in [docs/guards.md](docs/guards.md) and [docs/rollbacks.md](docs/rollbacks.md)):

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
    mode: local_and_push # local (default) | local_and_push | push_only (non-2xx denies check)
    url: https://hooks.example.com/claix-rollback
    secret_env: CLAIX_ROLLBACK_WEBHOOK_SECRET
```

* **CLI & Atomic Claims:** `claix rollback list|show|verify|apply|task|rm|prune|clear`. `verify` checks captured tuples or recomputes `CatalogWitness` on the DDL target, returning `ready_to_revert`, `write_not_applied`, or `drifted` (`max_age` like `30s`, `15m`, `2h`, `1d` expires old artifacts with `rollback_expired`). HTTP and MCP `apply` require `ready_to_revert` plus `allow_apply: true`. Host CLI apply needs `--yes` for a single artifact and does not require `allow_apply: true`. Apply locks `decision_id` as `applying` to prevent double-restores (auto-recoverable after 60s on crash), and executes pure CAS DML on MySQL/MariaDB without needing `CREATE/ALTER ROUTINE`. Advisory DDL that Core did not execute stays `rollback_preimage_unverified`.
* **Session Task Undo (`task_id`):** Indexed in `index.sqlite` by `(task_id, tenant_key, task_seq)` up to `max_task_steps` (default 100; `task_rollback_too_many_steps`). Inspect or unwind via `GET /rollback/task/:taskId?sql=1`, `POST .../verify`, `POST .../apply`, or `claix rollback task <id> [--sql] [--apply] [--allow-partial] [--allow-lossy]`. Strict tenant isolation fails closed (`task_rollback_ambiguous_tenant`) if an operator omits tenant headers when two tenants share an ID.
* **Signed Webhooks & Scope Boundaries:** `guard.rollback.created` webhooks carry `decision_id` / `log_id`, `retention`, `decision_committed`, `captured_at`, `expires_at`, `dialect`, `rollback_sql`, `operation`, `table`, `rollback_scope`, `row_count`, `sha256`, `statement_hash`, `expected_row_count`, `pks_hash`, `tenant`, and `actor`, signed via `X-Claix-Signature: sha256=…` (`HMAC-SHA256` over `{timestamp}.{body}`). Rollback covers SQL state and verifies sibling tables via `READ ONLY` `invariants` (`:pk`, `:pk_<col>`, `:tenant_id` → `rollback_invariant_drifted`); external non-SQL HTTP side effects (sent emails, Stripe payouts) remain outside the database layer.

---

## Privacy: What Leaves Your Network & Local Storage

Claix Core stores operational metadata on your host—completely separate from your application database:
* **`CLAIX_DATA_DIR/approvals.sqlite`:** Pending and decided `needs_approval` records (default `./data`, or `/data` in Docker).
* **`<rollback.dir>/index.sqlite`, `index.key` & `**/*.sql.gz`:** Rollback index, task sequences, lineage claims, HMAC signatures, and compressed inverse SQL (`.claix/rollbacks` by default, gitignored by `claix init`). Unsigned records are never auto-applied.
* **`CLAIX_DATA_DIR/traces.jsonl`:** Append-only verdict metadata (`decision_id`, counts, column names, `api_key_id`, `api_key_role`—**no SQL text, no row payloads, and no API key secret**; disable with `CLAIX_TRACES=false`).

| Code Path | Leaves Your Network? |
| --- | --- |
| `POST /check-sql` (Guard & Preflight) | **No** (unless you configure an external rollback webhook; redirects are never followed). |
| `POST /retrieve/{agent}` (`raw` route mode) | **No.** SQL runs strictly against your database. |
| `POST /retrieve/{agent}` (open `question` / reasoned mode) | **Yes** — sends question + matched rows to your configured `USER_LLM_KEY` provider. |
| `POST /guards/author`, `POST /data-map` | **Yes** — sends schema/column names & comments (no row data) to your `USER_LLM_KEY` provider. |
| `traces.jsonl` / OTLP spans | **No** by default. Optional `OTEL_EXPORTER_OTLP_ENDPOINT` exports verdict metadata only (never DSNs, SQL params, or rows). |
| Startup version check (`serve` / `mcp`) | One anonymous GET (version, command, OS, CI flag, random install ID; no IPs, SQL, or secrets). Disable with `DO_NOT_TRACK=1` or `CLAIX_NO_TELEMETRY=1`. |

---

## Production Deployment (Docker, SQL Server & SQLite)

Mount your YAML policies read-only (`:ro`) and mount a writable volume on `/data` so approvals, rollback indexes, and audit traces persist across restarts. Run `claix validate` in CI to verify every guard and route against your live catalog before deploying.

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
      CLAIX_DDL_DSN: ${CLAIX_DDL_DSN:-}
      CLAIX_ROLLBACK_WEBHOOK_SECRET: ${CLAIX_ROLLBACK_WEBHOOK_SECRET:-}
    volumes:
      - ./claix:/claix:ro
      - claix-data:/data
      # Optional: expose rollback archives directly on the host filesystem
      # - ./.claix/rollbacks:/data/rollbacks
```

**SQL Server & SQLite Notes:** Both support the full DML + Managed DDL Guard and Rollback pipeline. Unqualified tables default to `dbo` / `main` (override via `CLAIX_DB_SCHEMA`). SQL Server enforces `CLAIX_DB_SSL=verify-full` TLS verification by default (use `CLAIX_DB_SSL=require` or `trustServerCertificate=true` only for self-signed local certs). SQLite connects via `CLAIX_DB_PATH`, using a read-only file handle for preflights and a dedicated write handle for `execute_on_allow` and rollback apply.

---

## Documentation & Claix Core vs. Claix Cloud

* [Guard Rules](docs/guards.md) — Advisory vs. Managed CAS vs. Managed DDL, `state_witness`, `plan_guard`, `volatile_predicate_denied`
* [Rollbacks](docs/rollbacks.md) — Row & Schema `CatalogWitness`, `max_capture_bytes`, invariants, session-level Task Undo
* [Retrieve](docs/retrieve.md) — Derived-table scoping, PII masks, typed routes, MCP `UNTRUSTED_DATA`
* [Agents & Scope](docs/agents.md) — Per-agent files, multi-tenant scope binding, route definitions
* [Configuration](docs/configuration.md) — Env vars, HTTP headers, identity lineage, Supabase/Postgres RLS bridge, OTLP, webhooks
* [Operator CLI](docs/cli.md) — `demo`, `init --introspect`, `doctor --audit`, `test --red-team`, `mcp`, `keygen`, `rollback`, `approvals`
* [MCP tools](docs/mcp.md) — runtime tools, admin authoring tools, stdio vs HTTP
* [Why not DIY](docs/why-not-diy.md) — 10 common AI-database patterns and where they break in production
* [TypeScript SDK](https://github.com/claix-dev/claix-typescript) — official `claix-ai` client for Core and Cloud
* [Python SDK](https://github.com/claix-dev/claix-python) — official `claix-ai` client for Core and Cloud
* [Benchmarks](bench/README.md) — PostgreSQL 17 latency breakdown across 1,000 iterations

| Capability | Claix Core (`Apache-2.0`) | [Claix Cloud](https://www.claix.dev) |
| --- | --- | --- |
| **Deployment** | Self-hosted CLI / Docker. YAML in Git. | Managed control plane & remote MCP (`claix.dev/mcp`) |
| **Engine & Verdicts** | Deterministic AST + live preflight checker | Exact same engine |
| **Rollback Storage** | Local `.sql.gz` + `claix rollback` CLI + webhook | Encrypted cloud archive + 1-click UI Undo + webhook |
| **Human Approvals** | Admin API (`/approvals`) or `claix approvals` CLI | Native Slack, Discord & Microsoft Teams cards + Web UI |
| **Policy Authoring** | Git YAML files, `init --introspect`, or `/guards/author` | Visual Guard & Retrieve UI builder |
| **Audit & Observability** | Local `traces.jsonl` + optional OTLP export | Centralized team audit dashboard & key denial logs |

Licensed under [Apache-2.0](LICENSE).

![Claix Core](docs/assets/banner.jpg)
