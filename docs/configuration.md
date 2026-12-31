# Configuration

Copy `.env.example` or run `claix init`. `NAME_FILE` wins over `NAME`, so a Docker secret overrides a plain value.

| Variable | Purpose |
| --- | --- |
| `CLAIX_API_KEY` / `_FILE` | The **runtime** key, at least 16 characters. `x-api-key` or `Authorization: Bearer`. Opens Retrieve, Guard check/preview, `/mcp`, and rollback/task verify and apply. A legacy key without an explicit role is always runtime, never admin. |
| `CLAIX_ADMIN_API_KEY` / `_FILE` | The **admin** key, at least 16 characters and different from `CLAIX_API_KEY`. Opens authoring (`/routes`, `/guards`, `/guards/author`), `/approvals` and `/data-map`, and may also call runtime routes. `CLAIX_ADMIN_KEY` is a legacy alias. Without an admin key those routes answer `403 admin_disabled`. A runtime key on an admin route is `403 admin_key_required`. Never give it to an agent. |
| `CLAIX_API_KEYS` | Optional JSON array of `{ id, key, role }` with `role` `runtime` or `admin`. Same shape in `claix/api-keys.yaml`. Traces record `api_key_id` and `api_key_role`, never the secret. |
| `CLAIX_ALLOW_QUICKSTART_KEY` | Default `false`. Placeholder keys (`quickstart-key-change-me`, anything containing `change-me`, a single repeated character) are refused when `CLAIX_BIND` is not loopback. Set `true` only for a local demo. The quickstart compose file sets it. |
| `CLAIX_REQUIRE_TENANT` | Default `false`. Deny every Guard check that arrives without a tenant. A `claix/tenant.yaml` already makes the tenant mandatory (`missing_tenant`) and refuses a caller-written `x-claix-tenant-conf` (`tenant_conf_not_allowed`). |
| `CLAIX_BIND`, `CLAIX_PORT` | Listen address. `127.0.0.1` by default, `0.0.0.0` in the image. |
| `CLAIX_CONFIG_DIR` | YAML root. Default `./claix`. |
| `CLAIX_DATA_DIR` | Local Core state: `traces.jsonl`, `approvals.sqlite` and relative `rollback.dir`. Default `./data`. Keep it on a volume: pending approvals live there. |
| `CLAIX_TRACES`, `CLAIX_LOG_LEVEL` | `CLAIX_TRACES` writes the local `traces.jsonl` file (`true` by default). `CLAIX_LOG_LEVEL` is `debug` / `info` / `warn`. |
| `CLAIX_DB_ENGINE` | `postgres`, `mysql`, `mariadb`, `sqlserver`, or `sqlite`. |
| `CLAIX_DB_HOST`, `PORT`, `NAME`, `USER` | The database agents read. Not used for SQLite. |
| `CLAIX_DB_PASSWORD` / `_FILE` | Not used for SQLite. |
| `CLAIX_DB_PATH` | SQLite file. Preflight, Retrieve, and rollback verify open it read-only. `execute_on_allow` and rollback apply use a separate write handle. |
| `CLAIX_DB_SCHEMA` | Schema for unqualified table names. Default `public`, `CLAIX_DB_NAME`, `dbo`, or `main`. |
| `CLAIX_DB_SSL` | `require`, `verify-full`, or `disable` (localhost and compose service names only). SQL Server cannot use `disable`. SQL Server defaults to `verify-full` and checks the certificate. `require` encrypts and accepts a self-signed certificate; use it only with an explicit local opt-in such as `trustServerCertificate=true` or `sslmode=no-verify`. |
| `CLAIX_DB_SSL_CA` | CA bundle for `verify-full`. |
| `CLAIX_DDL_DSN` | Optional. Same dialect as the primary database. `${NAME}` expands an environment variable. Retrieve and DML stay on the primary DSN. Managed DDL execute, schema rollback verify/apply, and mixed task undo use this DSN when set. Doctor opens it READ ONLY when set. The password is redacted like the primary DSN. When unset, `claix/database.yaml` may supply `ddl_dsn`. CLI `--ddl-dsn <url>` sets the same variable for that process. |
| `CLAIX_CATALOG_CACHE_TTL_MS` | Catalog metadata cache TTL in milliseconds. Default `15000`. `0` disables the cache. Must be an integer `>= 0`. |
| `CLAIX_ALLOW_PRIVATE_DB` | Default `true`. |
| `CLAIX_ALLOW_DB_METADATA_IP` | Default `false`. Blocks cloud metadata addresses: `169.254.0.0/16` (also as `::169.254...` and NAT64), Alibaba `100.100.100.200`, Azure `168.63.129.16`, `192.0.0.192`. |
| `USER_LLM_KEY` / `_FILE` | Optional. Required only for questions, reasoned answers, `/guards/author`, and `/data-map`. |
| `USER_LLM_MODEL`, `USER_LLM_BASE_URL`, `USER_LLM_PROVIDER` | Override the detected provider. `sk-ant-` is Anthropic, `AIza` is Gemini, `sk-` is OpenAI. |
| `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_HEADERS` | Optional OTLP/HTTP JSON traces. Headers (API keys) are redacted in logs and `claix doctor`. YAML `telemetry.otlp_endpoint` is the file equivalent. |
| `CLAIX_PRINCIPAL_ID`, `CLAIX_AGENT_ID` | Stdio MCP only. Override tool `principal_id` / `agent_id`. HTTP uses headers or the JSON body. |
| `CLAIX_IDENTITY_TOKEN` | CLI `claix check` signed identity token, same role as HTTP `x-claix-identity-token`. |
| `CLAIX_IDENTITY_SECRET` | Default HMAC secret for `identity.yaml` `hmac_secret_env`. The YAML may name another env var. |
| `CLAIX_ACTOR_ID`, `CLAIX_TASK_ID` | Stdio MCP actor and task ids. HTTP uses `x-claix-actor-id` and `x-claix-task-id`. |
| `CLAIX_TENANT_CONF`, `CLAIX_TENANT_VARS` | Stdio MCP tenant JSON. HTTP uses `x-claix-tenant-conf` and `x-claix-tenant-vars`. |
| `CLAIX_AUDIT_DSN` | Fallback DSN for `claix doctor --audit` when `--dsn` is omitted. |
| `CLAIX_ROLLBACK_WEBHOOK_SECRET` | Default HMAC secret for the rollback webhook. `rollback.yaml` may name another env var. |
| `CLAIX_NO_TELEMETRY`, `DO_NOT_TRACK` | Set `1` to skip the anonymous version check on `serve` / `mcp` start. |

`CLAIX_GUARD_UNMATCHED` is accepted so older env files still boot. It does not change a decision. A statement is allowed only when a permission covers it, which is the same rule Claix Cloud uses.

Use a read-only database role unless a guard sets `execute_on_allow: true` or `rollback.yaml` sets `allow_apply: true`. In those cases `claix_agent` needs the matching `INSERT` / `UPDATE` / `DELETE` privileges, plus the inverse privileges for apply (for example `DELETE` to undo an `INSERT`). MySQL and MariaDB apply runs the stored CAS `INSERT` / `UPDATE` / `DELETE` in one transaction and does not need `CREATE ROUTINE` or `ALTER ROUTINE`. Capture on those engines still needs `PROCESS` and `TRIGGER` so rollback can read InnoDB metadata. Preflight stays READ ONLY. SQL Server and SQLite go through the same row checker as PostgreSQL and MySQL. SQL Server needs TLS. SQLite is `CLAIX_DB_PATH` to a file on this machine. `CLAIX_DB_SCHEMA` chooses the schema name in guards and routes.

```text
claix demo [--keep <dir>] [--force] [--serve] [--port <n>] [--mcp] [--json]
                          zero-config SQLite sandbox: Retrieve, Guard, execute_on_allow, Rollback
claix init              .env and a claix/ skeleton
claix init --introspect  draft routes, guards and rollback.yaml from the live catalog
claix serve             HTTP server (the CLI default; the image default is mcp)
claix mcp [--admin]     MCP on stdin/stdout (runtime by default; --admin for authoring)
claix keygen --role runtime|admin
                          Print a new API key (claix_rt_… or claix_adm_…)
claix validate          config plus the live schema
claix check --sql <statement> [--params <json>] [--dry-run] [--expected-witness <sha256:...>] [--preview-id <id>] [--task-id <id>] [--principal-id <id>] [--agent-id <id>] [--json]
                          Guard preflight; --dry-run returns changes_preview with no write
claix doctor [--json] [--strict]   audit the database role's real privileges against routes, guards and rollback
claix test [target_path] [--database-url <url>] [--filter <substring>] [--bail] [--pass-with-no-tests] [--json]
                          run declarative Retrieve and Guard policy tests
claix test --red-team [--json]
                          deterministic adversarial harness against the loaded claix/ policies
claix rollback list [--table <name>] [--last <n>]
claix rollback show <id>
claix rollback verify <id> [--json] [--allow-lossy]
claix rollback apply <id> --yes [--json] [--allow-lossy] [--principal-id <id>] [--agent-id <id>]
claix rollback task <task_id> [--sql] [--apply] [--allow-partial] [--allow-lossy] [--json] [--principal-id <id>] [--agent-id <id>]
claix rollback rm|prune|clear
claix approvals list [--status pending|approved|rejected|redeemed]
claix approvals show|approve|reject <decision_id> [--note <text>]
claix version
```

`claix` with no command starts `serve`. `--ddl-dsn <url>` may follow the command and sets `CLAIX_DDL_DSN` for that process. Every command is explained in [cli.md](cli.md). MCP tools: [mcp.md](mcp.md).

Default Guard mode is Read-Only Advisory (`execute_on_allow: false`): Core returns the verdict and does not write. Managed CAS Execution (`execute_on_allow: true` on DML) runs at READ COMMITTED (SQLite `BEGIN IMMEDIATE`) and re-runs the check inside the transaction. UPDATE/DELETE then execute as a PK-and-witness CAS pinned to the rows Guard just rechecked (`state_changed` if the scoped witness, verdict or row set moved). The table needs a primary key (`execute_on_allow_requires_pk` otherwise). Managed DDL (`execute_on_allow: true` on `create`, `alter`, `drop`, `truncate`, `rls_policy`, `routine`, `grant_revoke`) preflights the catalog READ ONLY, then executes on `resolveDdlTarget()` with `lock_timeout_ms` (default 3000). A lock wait that expires is `ddl_lock_timeout`. `merge_replace` cannot set the flag. Timeouts: PostgreSQL statement 5 s, lock 2 s, idle in transaction 5 s (rollback apply 12 s per statement). `write_timeout` means nothing was committed; `outcome_unknown` means COMMIT may have happened, so verify before retrying. The SQLite preflight runs in a child process limited to 5 s. SQL Server statements that Claix executes cannot contain comments or `;`. Database error text goes to the server log only.

`state_witness: scoped` (default) hashes PK ∪ WHERE ∪ policy ∪ SET ∪ tenant columns. `full_row` hashes every stored column. The default scoped witness leaves `updated_at` and `last_synced_at` out. Optional `expected_witness` / `preview_id` bind a later execute to that hash (`preview_state_drift` on mismatch). Approvals persist `state_witness` and refuse redeem with `approval_state_drift` when those columns change.

## Config files

Policy lives under `CLAIX_CONFIG_DIR`. Route, agent and guard file names are 3–40 lowercase letters, digits and dashes, and they cannot start or end with a dash. Each file is at most 1 MB.

| File | Loaded as | Notes |
| --- | --- | --- |
| `routes/<name>.yaml` | Retrieve route | `tables`, optional `masks`, `fixed_sql` / `fixed_variables`, or open `SELECT`. |
| `agents/<name>.yaml` | Retrieve agent | `routes`, `response_mode`, optional `scope` / `scope_mode`, `call_limit`. |
| `guards/<name>.yaml` | Guard policy | `operation` plus `rules`. Full language: [guards.md](guards.md). |
| `rollback.yaml` | Capture defaults | Optional. Missing file keeps built-in defaults. |
| `tenant.yaml` | Guard tenant template | Object with a `scope` document, or the scope document itself. Makes tenant mandatory. |
| `identity.yaml` | Signed identity | `require_signature`, `hmac_secret_env`. May also nest `rls_bridge`. |
| `rls_bridge.yaml` | PostgreSQL RLS | Wins over a nested `identity.yaml` `rls_bridge`. |
| `telemetry.yaml` | OTLP | `otlp_endpoint`, optional `include_sql`. |
| `api-keys.yaml` | Named keys | Also `.yml` or `.json`. Array of `{ id, key, role }` or `{ keys: [...] }`. |
| `database.yaml` | Optional DDL DSN | `{ ddl_dsn: "…" }` when `CLAIX_DDL_DSN` is unset. |
| `data-map.yaml` | Authoring hints | Written by `POST /data-map`. Descriptions only; they never grant access. |
| `tests/*.test.yaml` | Policy tests | Used by `claix test`. |

Root files and folder documents accept `.yaml`, `.yml` or `.json`. Unknown keys fail closed.

## Local SQLite and traces

Core does not send its operational store to Claix Cloud. Approvals live in SQLite at `CLAIX_DATA_DIR/approvals.sqlite`. The rollback archive keeps gzip SQL plus a SQLite index at `<rollback.dir>/index.sqlite` (task undo, `principal_id`, `agent_id`, `claims`) and an HMAC key at `<rollback.dir>/index.key`. Verdict metadata is appended to the local file `CLAIX_DATA_DIR/traces.jsonl`: same `decision_id` / `log_id` as the rollback artifact, counts, column names, `api_key_id` and `api_key_role`, never SQL text, row payloads or the API key secret. `CLAIX_TRACES=false` disables that file.

These SQLite files are Core's own indexes. They are not your application database. When `CLAIX_DB_ENGINE=sqlite`, the customer database is a separate file at `CLAIX_DB_PATH`. In Docker, mount a writable volume on `CLAIX_DATA_DIR` (image default `/data`). Optional OTLP export is documented below; the local `traces.jsonl` file stays the on-host audit log.

## Identity (`claix/identity.yaml`)

`actor_id` stays as it is. A request may also carry a human `principal_id`, an NHI `agent_id`, and a flat `claims` object (`string | number | boolean`). Sources: JSON `identity.principal_id` / `principal_id`, headers `x-claix-principal-id` and `x-claix-agent-id`, CLI `--principal-id` / `--agent-id`, MCP tool fields when the matching `CLAIX_PRINCIPAL_ID` / `CLAIX_AGENT_ID` is unset. Ids are at most 200 characters. `claims` accepts at most 32 keys and must stay under 4 KB. Control characters, nested objects and empty keys are `400 invalid_identity_context`.

```yaml
# claix/identity.yaml
require_signature: true
hmac_secret_env: CLAIX_IDENTITY_SECRET
```

When `require_signature` is true, `principal_id`, `tenant` and `claims` come only from a signed token: compact HS256 JWT or `clx1.<payload>.<sig>` in `x-claix-identity-token` or body `identity_assertion`. CLI `claix check` reads `CLAIX_IDENTITY_TOKEN`. `exp` is required. Clock skew is 30 seconds. A missing, expired, tampered, `alg: none`, or body/header mismatch is `401 invalid_identity_token` or `expired_identity_token`. Without `require_signature`, the structured body and headers are accepted as before.

Body fields may sit at the top level (`principal_id`, `agent_id`, `claims`) or inside `identity: { principal_id, agent_id, claims }`. A nested `identity` value wins over the top-level field.

## PostgreSQL RLS bridge (`claix/rls_bridge.yaml`)

PostgreSQL only. Other engines fail `claix validate`. Claims are applied with `set_config(..., true)` after `BEGIN`, so `COMMIT` / `ROLLBACK` drop them on pooled connections, including PgBouncer / Supavisor transaction mode.

Supabase `auth.uid()`:

```yaml
# claix/rls_bridge.yaml
preset: supabase
require_principal: true
```

That sets `request.jwt.claims`, `request.jwt.claim.sub` and `request.jwt.claim.role` from `principal_id` (role defaults to `authenticated`). A Retrieve or Guard call without `principal_id` is `missing_principal_id` before the database is opened.

Plain PostgreSQL `current_setting('app.user_id')`:

```yaml
# claix/rls_bridge.yaml
set_local:
  app.tenant_id: tenant
  app.user_id: principal_id
  app.agent_id: agent_id
  app.claim_plan: claims.plan
local_role: authenticated
```

| Field | Default | Purpose |
| --- | --- | --- |
| `preset` | — | `supabase` sets `request.jwt.claims`, `request.jwt.claim.sub` and `request.jwt.claim.role`. |
| `set_local` | — | Map of GUC name to `tenant`, `principal_id`, `agent_id` or `claims.<key>`. |
| `local_role` | — | `SET LOCAL ROLE` after the GUCs. Simple identifier. |
| `rls_role` | `authenticated` | Role written into the Supabase JWT claims. |
| `require_principal` | `true` | Missing `principal_id` is `missing_principal_id` before the database opens. |

The bridge needs `preset`, `set_local` or `local_role`. GUC names must match `^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)+$`. `search_path`, `role`, `statement_timeout` and other server GUCs are `forbidden_guc_name`. `claix doctor` reports `rls_bridge_bypassed_by_role` when the connection role is `SUPERUSER` or `BYPASSRLS`.

Zero-config Supabase: `claix doctor --audit --dsn "$DATABASE_URL" --out-sql ./claix_agent.sql --out-config ./claix`. The scan notes tables already protected by `auth.uid()` and public tables that still have RLS off. `--emit-config` writes `rls_bridge.yaml` (`preset: supabase`, `local_role: authenticated` when that role exists). `--emit-sql` adds `GRANT "authenticated" TO "claix_agent"` so `SET LOCAL ROLE` succeeds. A standard Postgres policy that reads `current_setting('app.user_id')` emits the matching `set_local` map instead.

Rollback artifacts store `principal_id`, `agent_id` and `claims`. `User B` cannot apply `User A`'s artifact or task (`rollback_principal_mismatch`). The local operator may run `claix rollback apply <id> --yes` or `claix rollback task <task_id> --apply` with no `--principal-id`: Core restores the identity recorded on the artifact. Passing a different `--principal-id` is refused. `state_witness` includes `principal_id` when it is present, so another principal cannot reuse `expected_witness`. Approvals already refuse a redeem whose `principal_id` changed.

## OpenTelemetry (`OTLP/HTTP JSON`)

Optional. No `@opentelemetry/*` packages. Set `telemetry.otlp_endpoint` in `claix/telemetry.yaml`, or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` / `OTEL_EXPORTER_OTLP_ENDPOINT`. Env endpoints win over the YAML. `OTEL_EXPORTER_OTLP_HEADERS` is a comma-separated `key=value` list and is redacted in logs.

```yaml
# claix/telemetry.yaml
otlp_endpoint: https://otel.example.com/v1/traces
include_sql: false
```

The file may also nest those fields under `telemetry:`. Spans: `claix.retrieve`, `claix.guard.check`, `claix.guard.execute`, `claix.rollback.apply`, `claix.rollback.task_apply`. An inbound W3C `traceparent` (`00-<traceId>-<spanId>-<flags>`) becomes the parent. Attributes include `db.system`, `claix.operation`, `claix.verdict`, `claix.code`, `claix.task_id`, `claix.tenant`, `claix.principal_id`, `claix.agent_id`, `claix.expected_rows`, `claix.executed`, `claix.rollback_id`. SQL text, parameters, DSNs and row payloads stay out unless `include_sql: true`. Export is fire-and-forget with a bounded queue; a collector `500` or timeout never fails the request.

## Tenant template (`claix/tenant.yaml`)

Optional. When the file exists, every Guard check must carry `x-claix-tenant-vars` (or stdio `CLAIX_TENANT_VARS`). A missing tenant is `missing_tenant`. A caller-written `x-claix-tenant-conf` is `tenant_conf_not_allowed`. The document is a Retrieve-style `scope` with `$placeholders`, or `{ scope: … }`.

```yaml
scope:
  rules:
    - tables: [orders]
      any_of:
        - tenant_id: $tenant_id
```

## Named API keys (`claix/api-keys.yaml`)

```yaml
keys:
  - id: cursor
    key: replace-with-at-least-16-chars
    role: runtime
  - id: ops
    key: replace-with-a-different-admin-key
    role: admin
```

`id` is 1–63 letters, digits, dots, underscores or dashes. `key` is at least 16 characters. `role` is `runtime` or `admin`. Duplicate ids fail closed. The same list may be a JSON array in `CLAIX_API_KEYS`.

## Rollback archive (`claix/rollback.yaml`)

When a DML guard has `rollback: true` and `execute_on_allow: true`, Core re-reads the rows inside the write transaction, persists the `.sql.gz` and `index.sqlite` row, then runs the CAS DML. A disk failure rolls the SQL transaction back. A CAS mismatch or failed COMMIT marks the artifact `not_applied`. Managed DDL with the same flags synthesizes the inverse, seals `CatalogWitness`, persists the artifact, then runs the statement on `resolveDdlTarget()`. Check-only allow still captures from the READ ONLY preflight. Optional `rollback.ignore_columns` drops noise columns from INSERT-undo CAS.

The file may be a top-level `rollback:` object or the fields themselves.

| Field | Default | Purpose |
| --- | --- | --- |
| `enabled` | `true` | Global kill switch for capture. |
| `dir` | `.claix/rollbacks` | Gzip SQL + `index.sqlite` + `index.key`. Relative paths resolve under `CLAIX_DATA_DIR`; absolute paths are kept. |
| `max_rows` | `500` | Hard cap per statement. Range 1–25000. A guard may lower this with `rollback_max_rows`. |
| `max_capture_bytes` | `33554432` | Hard cap on captured row/SQL bytes (32 MiB). A larger capture is denied with `rollback_payload_too_large`. |
| `retention_days` | `7` | Auto-prune age. Range 1–365. |
| `max_storage_mb` | `100` | Auto-prune size (FIFO). |
| `webhook.mode` | `local` | `local`, `local_and_push`, or `push_only`. |
| `webhook.url` | — | HTTPS endpoint (or `http://localhost…`). |
| `webhook.secret` | — | Inline HMAC secret, 8–200 characters. Prefer `secret_env` so the secret stays out of Git. |
| `webhook.secret_env` | `CLAIX_ROLLBACK_WEBHOOK_SECRET` | HMAC signing secret from the environment. |
| `allow_apply` | `false` | Enables HTTP and MCP apply (`POST /rollback/:id/apply`, `POST /rollback/task/:taskId/apply`, `claix_apply_rollback`, `claix_apply_task_rollback`). Runtime or admin key. Host CLI apply does not require this flag: single apply needs `--yes`, task apply uses `--apply`. Schema apply accepts `allow_lossy`. |
| `ignore_columns` | `[]` | Up to 50 column names dropped from INSERT-undo CAS. |
| `max_task_steps` | `100` | Hard cap on writes of one `task_id`. Range 1–1000. Above the cap, task show/verify/apply answer `409 task_rollback_too_many_steps` before reading `.sql.gz` files. |

`push_only` does not keep a local copy: if the webhook does not return 2xx, Guard denies the write and does not open the write transaction. `local_and_push` stores locally and still POSTs; a webhook failure is logged and the check stays allowed.

HTTP and MCP apply require `allow_apply: true`. Host CLI apply does not. Apply first verifies in a READ ONLY session. It runs only when verify reports `ready_to_revert`. `write_not_applied` and `drifted` refuse the restore. Two concurrent applies on the same `decision_id` cannot both run: the index claims `execution_status = applying`. A crash leaves that claim recoverable after 60 seconds. A failed apply does not set `applied_at`, so the restore can be retried after the missing privilege is granted. A successful apply sets `applied_at`; a second apply returns `rollback_already_applied`.

Apply needs a verified pre-image: it answers 409 `rollback_preimage_unverified` unless Core itself ran the write (`execute_on_allow`) and stored the proof. Other answers: `rollback_expired` (past `max_age` or `retention_days`), `rollback_invariant_drifted` (a sibling-table invariant no longer holds), `rollback_integrity_failed` (the index row or the file was tampered with), `rollback_target_changed` (triggers, foreign keys or columns changed since capture), `rollback_restore_mismatch`, `rollback_apply_busy` (503, the table is locked), `rollback_apply_outcome_unknown` (the result could not be confirmed; the claim is kept) and `invalid_rollback_id` (REST and MCP take exact ids; the CLI also takes a unique prefix). A rollback that captured zero rows applies as a no-op. Each index row is signed with a key in `index.key` under the rollback directory; records written without a signature are never auto-applied. Opening an older `index.sqlite` adds missing columns in place. MySQL and MariaDB capture needs the session time zone `+00:00` and `ON UPDATE CURRENT_TIMESTAMP` columns assigned in the statement.

If `execute_on_allow` captured a rollback and the write then failed, the `.sql.gz` stays and `index.sqlite` marks `execution_status = not_applied`. Verify then reports `write_not_applied`.

Rollback reverts SQL state and verifies sibling tables through `invariants` (for example `refunds` or `outbox`). External HTTP side effects such as sent emails or direct third-party API calls that never land in SQL stay outside any database layer.

The POST body includes `event: "guard.rollback.created"`, `decision_id` / `log_id` (same UUID as `traces.jsonl`), `retention`, `decision_committed`, `captured_at`, `expires_at`, `dialect`, `operation`, `table`, `rollback_scope`, `row_count`, `sha256`, `rollback_sql`, `statement_hash`, `expected_row_count`, `pks_hash`, `tenant` and `actor`. Headers: `X-Claix-Event`, `X-Claix-Timestamp`, `X-Claix-Signature: sha256=…`. Redirects are not followed. The webhook secret must be present; a missing secret fails the push.

A guard with `rollback: true` uses `rollback_scope: strict` by default: combining it with `allow_cascade` or `allow_triggers` is a config error (`rollback_incompatible_with_side_effects`). Set `rollback_scope: rows_only` to capture only the parent rows and mark that scope in the SQL header, `index.sqlite` and the webhook.

Redeeming a `needs_approval` `decision_id` captures Rollback again on the re-preflight. If capture fails, the redeem is denied.

## Approvals

A `needs_approval` verdict opens a pending approval (at most 500 pending; then `approval_queue_full`). The operator decides, the agent cannot:

| Action | HTTP (admin key) | CLI on the host |
| --- | --- | --- |
| List | `GET /approvals?status=pending` (at most 100; `status` may be `pending`, `approved`, `rejected` or `redeemed`) | `claix approvals list [--status …]` |
| Review the SQL, rows, `changes_preview` and rules | `GET /approvals/:id` | `claix approvals show <id>` |
| Approve | `POST /approvals/:id/approve` `{ "note"? }`, optional header `x-claix-approver` | `claix approvals approve <id>` |
| Reject | `POST /approvals/:id/reject` | `claix approvals reject <id>` |

After approval the agent repeats the same SQL, params and `decision_id` on `/check-sql`. The decision is denied with `approval_pending`, `approval_rejected`, `approval_unknown` (expired after 1 h, or already redeemed), `approval_tenant_mismatch`, `approval_actor_mismatch`, `approval_revision_changed` (a guard was edited), `approval_state_drift` (the statement, rows or asking rules changed), `approval_task_reverted` (that `task_id` was already rolled back) or `approval_unverifiable` (an UPDATE/DELETE whose rows cannot be pinned by primary key). It redeems once. Records live in `CLAIX_DATA_DIR/approvals.sqlite` and are kept 7 days for audit. Approvals store the SHA-256 `state_witness` of the reviewed rows.

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/health` | No key |
| `GET` | `/status` | Either key. What is configured. No secrets. |
| `POST` | `/check-sql` | Runtime or admin key. `{ sql, params?, decision_id?, dry_run?, expected_witness?, preview_id?, task_id? }`. Identity: body `principal_id` / `agent_id` / `identity` / `identity_assertion`, or headers `x-claix-principal-id`, `x-claix-agent-id`, `x-claix-identity-token`. Returns `executed`, `state_witness`, and on DML allow / `needs_approval` a redacted `changes_preview`. `dry_run: true` never writes. Headers `x-claix-tenant-vars`, `x-claix-tenant-conf`, `x-claix-actor-id`, `x-claix-task-id`. SQL at most 200000 characters; at most 5000 params. |
| `POST` | `/retrieve/<agent>` | Runtime or admin key. `{ route, variables }`, `{ question, format? }`, or `{ questions }`. Optional `explain`, `tenant_vars` / `tenant_conf`, and the same identity fields as `/check-sql`. |
| `POST` | `/mcp` | Runtime or admin key. JSON-RPC, at most 20 messages per batch. Headers as `/check-sql`. Runtime sessions do not list `claix_routes_*` / `claix_guards_*`. `GET` and `DELETE` answer `405`. Tools: [mcp.md](mcp.md). |
| `GET` `POST` | `/approvals`, `/approvals/:id[/approve\|/reject]` | Admin key. Approvals are audited with `api_key_role: admin`. Approve/reject body `{ "note"? }`. Optional header `x-claix-approver`. |
| `GET` | `/rollback/:id` | Runtime or admin key. Safe metadata and inverse SQL when the archive is intact. No connection secrets. |
| `POST` | `/rollback/:id/verify` | Runtime or admin key. Live READ ONLY verify: `ready_to_revert`, `drifted`, `write_not_applied`, `not_applied`, `applied`. Optional `{ "allow_lossy": true }`. |
| `POST` | `/rollback/:id/apply` | Runtime or admin key. Requires `allow_apply: true`. Verifies, then applies. Optional `{ "allow_lossy": true }`. Tenant/actor headers may narrow the artifact. |
| `GET` | `/rollback/task/:taskId` | Runtime or admin key. Task manifest. `?sql=1` adds the combined reverse script. |
| `POST` | `/rollback/task/:taskId/verify` | Runtime or admin key. READ ONLY chained verify. Optional `{ "allow_partial": true, "allow_lossy": true }`. |
| `POST` | `/rollback/task/:taskId/apply` | Runtime or admin key. Requires `allow_apply: true`. Optional `{ "allow_partial": true, "allow_lossy": true }`. |
| `GET` | `/routes`, `/routes/:name`, `/guards`, `/guards/:name` | Admin key. List or show the YAML. |
| `POST` `PUT` | `/routes/:name`, `/guards/:name` | Admin key. Body `{ "yaml": "…" }`, `{ "document": … }`, or the document fields. Validated like `claix validate`, written atomically, then reloaded. A live-schema failure restores the previous file. |
| `DELETE` | `/routes/:name`, `/guards/:name` | Admin key. Deletes the file and reloads. |
| `POST` | `/guards/author` | Admin key. Needs a model key. `{ prompt, operation }` for a new guard, or `{ guard, prompt }` to edit. Optional `name`, `needs_approval`, `language`, `save`. Editing a guard keeps `enabled`, `rollback*`, `execute_on_allow`, `tables` and the file it came from. |
| `POST` | `/data-map` | Admin key. Needs a model key. Optional `{ tables, language, save }`. Default `save` is true. Writes `data-map.yaml`. At most 40 tables. |

A runtime key on an admin route gets `403 admin_key_required`. Without an admin key those routes answer `403 admin_disabled`. Request bodies are read as a stream and cut at the route limit (413 `body_too_large`). `claix mcp` is runtime unless started with `--admin`. HTTP keys arrive as `x-api-key` or `Authorization: Bearer`. `GET /health` needs no key. `GET /status` accepts either key and never prints secrets.

Tag `vX.Y.Z` to publish `ghcr.io/claix-dev/claix-core` and `@claix-dev/core`. Current release: `0.4.4` (`npx @claix-dev/core@0.4.4`, `ghcr.io/claix-dev/claix-core:0.4.4`).

## `claix init --introspect`

`claix init --introspect` scans the live catalog in a READ ONLY session and drafts fail-closed Retrieve routes, Guard policies and `rollback.yaml`. It skips system tables, credential tables and secret/PII columns, and it never writes a password or a DSN. Generated guards keep `execute_on_allow: false`; generated `rollback.yaml` keeps `allow_apply: false`. Existing files stay unless `--force`. `--dry-run` writes nothing. `--json` prints one report. Full draft rules: [cli.md](cli.md#claix-init---introspect).

## `claix doctor`

`claix doctor` is a deterministic, read-only audit: no model is called, and every query runs in a READ ONLY session with a 5 s statement timeout. It connects as the configured role and compares its real privileges with the routes, guards and `rollback.yaml`:

- **Errors** break at runtime: a missing table or column, missing `SELECT` for a route or a guard preflight, missing `INSERT` / `UPDATE` / `DELETE` for DML `execute_on_allow`, missing DDL privilege on `resolveDdlTarget()` when a schema guard sets `execute_on_allow`, a missing sequence `USAGE` on PostgreSQL, a rollback table without a primary key, missing inverse privileges for `allow_apply` (undoing an `INSERT` needs `DELETE`; undoing a `DELETE` needs table-level `INSERT`, including on tables with generated columns), `ALTER` for SQL Server `IDENTITY_INSERT`, a read-only server while writes are enabled, and an unwritable SQLite file or directory.
- An `UPDATE` guard with `execute_on_allow: true` accepts table-level `UPDATE` or column-level `UPDATE` on the write columns the rules name (`written` and `new.col`). Columns that only appear in predicates (`old.col`, `changed`, filters) need `SELECT` only. If those write columns already have `UPDATE`, doctor reports `0` errors and an info `column_scoped_update_privilege`. It errors only when the role has `UPDATE` on no column, or lacks `UPDATE` on a named write column; remediation then suggests `GRANT UPDATE (col, ...)`.
- **Warnings** are excess privilege: superuser or admin roles, RLS bypass, DDL rights on the agent role when `CLAIX_DDL_DSN` is unset, write grants no policy needs, `SELECT` on sensitive-looking tables outside every route and guard, and `api_key_role_collision` when the runtime and admin secrets are the same value.
- **Info**: row-level security on a target table, a read-only server in check-only mode, column-level `UPDATE` (`column_scoped_update_privilege`), and a broad table-level `UPDATE` grant when the rules only name a few write columns.

The report ends with the exact `GRANT` statements that clear the errors. `REVOKE` suggestions are printed only as `-- Optional hardening:` comments. Passwords never appear in the output. `--json` always prints one JSON document on stdout, including when the config is invalid or the database cannot be reached (`ok: false` and a structured `error`). Connection and config messages are masked: no password and no secret DSN query string. Exit code: `0` no errors, `1` errors or no connection, `2` only warnings with `--strict`. The engine in `src/doctor` (`engine.ts`, `dialects/`) takes a query function and the loaded policies, so Claix Cloud can run it unchanged. Worked examples: [cli.md](cli.md#claix-doctor).

## `claix test`

`claix test` runs declarative Retrieve and Guard suites. No model is called. Suites live in `claix/tests/*.test.yaml` (or `*.test.yml`) unless `target_path` names a file or folder.

By default each suite opens its own SQLite `:memory:` database, attaches any policy schema other than `main`/`temp` (`public`, `shop`, `dbo`, …) with `ATTACH DATABASE ':memory:' AS "<schema>"`, applies optional `fixtures.sql`, mirrors those tables into `main` so Guard rollback capture can run, then sets `PRAGMA query_only = ON`. Postgres-style `$N` placeholders in Guard SQL are rewritten to `?` outside strings and comments, and `params` is remapped by the index of each appearance (`$2` before `$1`, or a repeated `$1`). An out-of-range `$N` fails the case with `placeholder_out_of_range`. Guard cases call the real preflight: `execute_on_allow` is never written, `would_execute` reports whether it would have run, and rollback capture stays in memory. Each Guard case gets a fresh `recent_actions` window seeded only from that case's `prior_actions`.

`--database-url` opens a READ ONLY session on PostgreSQL, MySQL, MariaDB, SQL Server or SQLite. A suite cannot set both `live: true` and `fixtures`. Suites that contain `fixtures.sql` are skipped with `ephemeral_fixture_suite_skipped_on_live_db`. Fixture SQL is never executed against the live database.

Open Retrieve cases send `sql` (tables qualified as `schema.table`, `database.table` or `main.table`). Fixed routes send `variables`. Dynamic agents send `tenant` as `tenant_vars`. On a live database, Guard placeholders follow the dialect: `$1` on PostgreSQL, `?` on MySQL and SQLite, `@name` on SQL Server.

`--json` prints one `PolicyTestReport`. Exit code `0` means `ok: true`. Missing tests fail with `no_test_files_found` unless `--pass-with-no-tests` is set. The portable engine in `src/policy-test/` takes loaded policies, parsed suites and a session host, so Claix Cloud can run Saved Policy Tests unchanged. Suite YAML and flags: [cli.md](cli.md#claix-test).

## `claix demo`

`claix demo` needs no `.env`, no Docker and no model key. It creates `os.tmpdir()/claix-demo-<random>` (or `--keep <dir>`), seeds `demo.sqlite` in WAL mode, and writes a complete `claix/` project: a tenant-scoped `orders` route that omits `customer_email`, Guard rules that allow one pending update and deny paid or mass writes, `rollback.yaml` with `allow_apply: true`, and `claix/tests/orders.test.yaml`.

The command then runs four live scenes against the real engines: Retrieve isolation, Guard deny in READ ONLY (including the tenant-scoped blast-radius brake, `matched=4`), `execute_on_allow` with rollback capture, and Rollback verify/apply including human drift. Scene 4 prints the same short rollback ids that `claix rollback list` shows after `--keep`. `--keep <dir>` refuses a non-empty directory unless `--force` is set. Without `--keep`, Core closes every SQLite handle and removes the temporary directory when the command ends. `--serve` starts the same HTTP server as `claix serve` (`--port 0` picks a free port) and prints `curl` examples against the leftover state, including pending order `104`. `--mcp` starts the same stdio MCP server as `claix mcp` and writes no banners to stdout. `--json` prints one `DemoReport` and cannot be combined with `--serve` or `--mcp`. Scene-by-scene notes: [cli.md](cli.md#claix-demo).
