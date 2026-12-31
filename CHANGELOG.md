# Changelog

## 0.4.4

- Publish the current GitHub README and `why-claix.md` on npm. Runtime, Guard, Rollback and Retrieve are unchanged from 0.4.3.

## 0.4.3

- Managed DDL execution. Schema guards (`create`, `alter`, `drop`, `truncate`, `rls_policy`, `routine`, `grant_revoke`) may set `execute_on_allow: true`. Core preflights READ ONLY, then runs the statement on `resolveDdlTarget()` (`CLAIX_DDL_DSN` when set) with `lock_timeout_ms`. `merge_replace` still rejects the flag (`execute_on_allow_unsupported_operation`). Default remains check-only.
- One-click schema rollback for managed DDL: `CatalogWitness`, inverse SQL, `rollback_fidelity` `full` or `schema_only`. SQLite `DROP COLUMN` rebuilds the table and keeps child `CASCADE` rows, indexes and triggers.
- Mixed DDL+DML task undo `N → 1`. PostgreSQL FORCE RLS GUCs are injected without `SET LOCAL ROLE`. `allow_partial` blocks an earlier schema undo when a later coverage gap is on the same object. Combined `?sql=1` scripts carry `schema_only` / `compensating_saga` headers.
- Runtime vs admin API keys. Legacy `CLAIX_API_KEY` is runtime only. `CLAIX_ADMIN_API_KEY` (alias `CLAIX_ADMIN_KEY`) authors routes and guards, manages approvals, and may operate runtime. Runtime sessions never list MCP authoring tools; a direct `claix_guards_upsert` is `admin_key_required`. `claix mcp` defaults to runtime; `claix mcp --admin` enables authoring. `claix keygen --role runtime|admin` prints `claix_rt_…` / `claix_adm_…`. `claix doctor` warns when the runtime and admin secrets are the same value.
- SQL Server CAS casts decimal driver text to the live column type before the binary compare, so `execute_on_allow` updates on `decimal` columns match the captured row.

## 0.4.2

- Zero-config `claix doctor --audit --dsn` scans SQL exposure with no prior `claix.yaml`. `--emit-sql` writes a least-privilege `claix_agent` script. SQL Server grants column `SELECT` only and never `GRANT SELECT ON SCHEMA`. `--emit-config` writes a `claix/` tree that `claix validate` accepts.
- `claix test --red-team` builds a deterministic adversarial matrix from the loaded policies, including identity / RLS vectors (missing `principal_id`, forged, expired or tampered HMAC, header mismatch, `alg: none`).
- Human → agent lineage: `principal_id`, `agent_id`, `claims`, optional HS256 / `clx1` token. PostgreSQL `claix/rls_bridge.yaml` applies transaction-local GUCs (`preset: supabase` or `set_local`). Rollback artifacts store that identity; User B cannot apply User A's artifact or task. The local operator may omit `--principal-id` and Core restores the identity recorded on the artifact.
- Supabase / Postgres RLS auto-map: `--audit` detects `auth.uid()` / `authenticated` and `current_setting('app.*')` policies, notes protected tables versus public tables without RLS, writes `rls_bridge.yaml`, and emits `GRANT "authenticated" TO "claix_agent"` when that role exists.
- Optional OpenTelemetry export over OTLP/HTTP JSON (`telemetry.otlp_endpoint` or `OTEL_EXPORTER_OTLP_ENDPOINT`). Inbound W3C `traceparent` becomes the parent span. SQL text, parameters, DSNs and row payloads stay out unless `include_sql: true`. A collector failure never fails the request. No `@opentelemetry/*` packages.
- Core keeps its own operational state on the host: SQLite files `approvals.sqlite` and rollback `index.sqlite`, plus the local append-only file `traces.jsonl`. Customer databases stay on PostgreSQL, MySQL, MariaDB, SQL Server or SQLite as configured.

## 0.4.1

- Anti-TOCTOU writes: Read-Only Advisory (`execute_on_allow: false`) stays the default. Managed CAS Execution (`execute_on_allow: true`) rechecks in READ COMMITTED, persists rollback from that read, and pins UPDATE/DELETE to `(primary key + scoped witness)`. The table needs a primary key (`execute_on_allow_requires_pk` otherwise).
- `state_witness` (`sha256:…`) is returned on allow, check-only and `needs_approval`. Approvals store that hash. A later execute can send `preview_id` or `expected_witness` from `dry_run` / MCP `claix_preview_write`. A moved scoped witness is `preview_state_drift` or `approval_state_drift`. `updated_at` and `last_synced_at` stay out of the default scoped witness.
- UPDATE/DELETE whose `WHERE` calls a volatile function is `volatile_predicate_denied`. Empty or invalid `expected_witness` is `400`.
- Session-level undo: a shared `task_id` records `task_seq` per tenant under `(task_id, tenant_key, task_seq)`. `recent_actions` accepts `scope: task`. `GET /rollback/task/:taskId`, `POST /rollback/task/:taskId/verify`, `POST /rollback/task/:taskId/apply`, `claix rollback task <task_id> [--sql] [--apply] [--allow-partial]` and MCP `claix_verify_task_rollback` / `claix_apply_task_rollback` fold and revert `N → 1` in one transaction. Isolation, `max_task_steps`, LIFO holes and primary-key mutation fail closed. Redeem after a reverted task is `approval_task_reverted`.
- Rollback `max_capture_bytes` (default 32 MiB) caps each statement. Combined task `--sql` emits one outer transaction and no inner `START TRANSACTION` markers.
- MCP `claix_retrieve_ask` marks row values as `UNTRUSTED_DATA`. Retrieve PII masks stay in the derived-table SQL.
- Persistent PostgreSQL write pools warm each slot once at create. Later writes reuse those connections. Live-pool bench numbers are in the README Performance table.

## 0.4.0

- Retrieve column `masks` (`email`, `last4`, `phone`, `prefix`, `redact`) rewrite PII in the derived-table SQL projection, so an outer `WHERE` / `LIKE` cannot probe the raw value. `email` fails closed to `[REDACTED]` on a second `@`, a space or a line break. Raw responses list `masked_columns` when a mask was used.
- Guard `plan_guard` (opt-in, DML) explains a `SELECT` with the same `WHERE` in READ ONLY (`EXPLAIN`, never `EXPLAIN ANALYZE`). It can deny a full table scan, a high estimated row count or plan cost, and an unindexed child FK on `DELETE` / parent-key `UPDATE`. Size checks use a bounded stop-key probe. Deny codes: `full_table_scan_blocked`, `estimated_rows_exceeded`, `plan_cost_exceeded`, `unindexed_foreign_key_blocked`.
- On DML allow or `needs_approval`, Guard returns `changes_preview`: up to 10 redacted rows, `before` → `after`, only columns whose value changes. Retrieve masks apply; credential-like names (`password`, `api_key`, `ssn`, …) become `[REDACTED]`. `/approvals` stores that already-redacted preview. `traces.jsonl` keeps counts and column names, never row values.
- `dry_run: true` on `POST /check-sql`, `claix check --dry-run`, MCP `claix_guard_check` and MCP `claix_preview_write` runs the same READ ONLY preflight and returns the verdict plus `changes_preview`. It never writes, captures rollback, consumes `recent_actions` or opens an approval. Combining it with `decision_id` is `400 dry_run_decision_conflict`.
- Rollback `max_age` (`30s`, `15m`, `2h`, `1d`) expires verify and apply with `rollback_expired`. Each invariant is a READ ONLY `SELECT` with `:pk`, `:pk_<col>` or `:tenant_id`; a sibling mismatch yields `rollback_invariant_drifted` and apply stays all-or-nothing. With rollback on, `DELETE` is `rollback_unsafe_cascade` when an inbound FK is `ON DELETE CASCADE` / `SET NULL` / `SET DEFAULT`, and `rollback_unsafe_trigger` when an active trigger matches the operation. An `UPDATE` of a non-referenced column stays allowed under `ON DELETE CASCADE`.
- `GET /rollback/:id` and `POST /rollback/:id/verify` accept the agent or operator key. SQLite drifted primary keys print as readable values.
- Persistent processes (`claix serve`, `claix mcp`) reuse a live database pool. Catalog cache (15 s) stores table metadata plus inbound FK, trigger and rewrite-rule side effects. The write-transaction recheck skips rebuilding `changes_preview`.
- Guard fail-closed hardening: TDS `DATE` drift, Unicode comment bypasses, concurrent `recent_actions` rechecks, `FOR KEY SHARE` / `HOLDLOCK` / `TABLOCKX`, and `:pk` inside Postgres dollar quotes. `claix doctor` fails closed when MySQL lists a table but hides its columns.
- Honest live-pool latency bench: `npm run bench` (PostgreSQL 17, 10,000 rows, 1,000 iterations). See the Performance table in the README.

## 0.3.0

- `claix demo [--keep <dir>] [--force] [--serve] [--port <number>] [--mcp] [--json]`: zero-config SQLite sandbox with no model calls and no Docker. It writes a real project, runs Retrieve, Guard, `execute_on_allow` and Rollback against the live engines, and can keep the workspace or serve it over HTTP or MCP stdio. Scene 2 shows the blast-radius deny (`matched=4`) on tenant-scoped pending rows. Scene 4 prints the real short rollback ids. `--json` prints one `DemoReport`. `--mcp` keeps stdout for JSON-RPC only.
- `claix test` remaps Postgres `$N` placeholders by appearance index when it rewrites them to SQLite `?`, including `$2` before `$1` and a repeated `$1`. An out-of-range `$N` fails the case with `placeholder_out_of_range`.
- `claix test [target_path] [--database-url <url>] [--filter <substring>] [--bail] [--pass-with-no-tests] [--json]`: deterministic Retrieve and Guard policy tests with no model calls. Default runs use ephemeral SQLite `:memory:` fixtures and attach policy schemas such as `public` so Postgres/MySQL YAML can run without rewriting table names. `--database-url` opens a READ ONLY session and skips suites that carry `fixtures.sql`. A suite cannot combine `fixtures` with `live: true`. `--json` stays parseable on schema, connection and empty-suite failures, and never prints the database password.
- `claix init --introspect`: deterministic, read-only catalog scan that drafts Retrieve routes, Guard policies and `rollback.yaml` without writing secrets. `--dry-run` and `--json` are supported; existing files are kept unless `--force`.
- `claix doctor [--json] [--strict]`: read-only audit of the database role's real privileges, least-privilege hygiene and catalog/policy consistency on PostgreSQL, MySQL, MariaDB, SQL Server and SQLite, with exact `GRANT` remediation. Column-level `UPDATE` on the write columns a rule names is accepted. `--json` stays parseable when the config or the connection fails, and never prints the database password.
- Operator docs for those four commands: [docs/cli.md](docs/cli.md).

## 0.2.1

- Rollback archive file names carry the full decision id, so two captures in the same second that share a short id no longer share a file.
- `POST /rollback/:id/apply` accepts the optional headers `x-claix-tenant-vars` / `x-claix-tenant-conf` and `x-claix-actor-id`; with them, a rollback captured for another tenant or actor is refused (`rollback_tenant_mismatch`, `rollback_actor_mismatch`).
- The quickstart `docker-compose.yml` always builds the image from the checkout (`pull_policy: build`).

## 0.2.0

- Guard denies inbound `CASCADE` / `SET NULL` / `SET DEFAULT` and user triggers unless a rule sets `allow_cascade` or `allow_triggers`.
- `recent_actions` accepts `scope` (`global`, `tenant`, `actor`), `max_rows`, and `max_sum`.
- Approvals snapshot the statement hash, row count, and primary-key set. Redeeming `decision_id` is single-use. A changed affected set returns `approval_state_drift`.
- MySQL, MariaDB, SQLite, and SQL Server use a dialect lexer so string escapes and quoted identifiers cannot smuggle a second statement.
- PostgreSQL WASM and database drivers load only for the configured engine. Requires Node.js 22.13 or newer.
- Redeeming a `needs_approval` `decision_id` captures Rollback on the fresh re-preflight and binds it to the new allow `decision_id`. Capture failure denies the write.
- `rollback: true` cannot be combined with `allow_cascade` or `allow_triggers` unless the guard sets `rollback_scope: rows_only`.
- Rollback archives write atomically, key `index.sqlite` by the full `decision_id`, and record `statement_hash`, `expected_row_count`, `pks_hash`, `tenant` and `actor`.
- `claix rollback verify <id>` re-reads the affected rows in a READ ONLY session and reports `ready_to_revert`, `write_not_applied` or `drifted`.
- Optional `execute_on_allow: true` on DML guards runs the approved statement after a READ ONLY preflight and returns `executed` / `affected_row_count`. Default remains preflight only. A row-count mismatch rolls the write back. A failed execute marks the stored rollback `not_applied`.
- Optional `allow_apply: true` in `rollback.yaml` enables `POST /rollback/:id/apply` (operator key only). CLI `claix rollback apply <id> --yes` verifies first and refuses drifted, unapplied, or already applied scripts.
- Rollback apply claims `decision_id` atomically, retries after a recoverable permission error, and recovers a stale `applying` claim after 60 seconds. MySQL and MariaDB apply run the stored CAS DML in one transaction and do not need `CREATE ROUTINE` or `ALTER ROUTINE`.

### Security hardening (audit 2026-12-21)

Breaking for anyone who ran the unreleased 0.2.0 preview:

- Two credentials. `CLAIX_API_KEY` is the agent key (`/check-sql`, `/retrieve`, `/mcp`). `CLAIX_ADMIN_KEY` is the operator key (`/approvals`, `/rollback/:id/apply`, `/guards/author`, `/data-map`). Without it those routes answer `403 admin_disabled`. The MCP tool `claix_rollback_apply` is removed.
- A `needs_approval` write is approved by a person, not by repeating the `decision_id`. `POST /approvals/:id/approve` or `claix approvals approve <id>`. Approvals persist in `approvals.sqlite`, bind to tenant, actor and guard revision, expire after 1 h and redeem once. New codes: `approval_pending`, `approval_rejected`, `approval_unknown`, `approval_tenant_mismatch`, `approval_actor_mismatch`, `approval_revision_changed`, `approval_unverifiable`, `approval_queue_full`.
- Placeholder keys are refused on a non-loopback bind unless `CLAIX_ALLOW_QUICKSTART_KEY=true`. `claix init` generates both keys.
- MySQL / MariaDB: `"..."` is a string, any backslash inside a string is denied, adjacent strings are denied. Parameter counts must match exactly (`missing_param`, `parameter_count_mismatch`).
- A tenant is mandatory when `claix/tenant.yaml` exists or `CLAIX_REQUIRE_TENANT=true`; callers cannot send their own `x-claix-tenant-conf` then. Tenant text matches byte for byte.
- Only a short `SET` allowlist stays a session statement; any other `SET` is locked (`session_system`).
- `LIMIT` without an `ORDER BY` that covers the primary key is allowed only if every row matching the `WHERE` is allowed.
- Upserts and `REPLACE` are checked against every unique key and, for `REPLACE`, as delete + insert including cascades. `ON DUPLICATE KEY UPDATE` parameters bound in the wrong order; fixed.
- Approval conditions that cannot be evaluated (NULL) ask for approval in allowlist mode too.
- PostgreSQL rewrite rules count as triggers (`allow_triggers`). SQLite case-sensitive `LIKE` becomes `GLOB`; SQL Server compares text exactly.
- `recent_actions` reserves its slot at check time (no race between concurrent checks) and counts the UPDATE side of upserts.

Execution and Rollback:

- `execute_on_allow` runs at SERIALIZABLE isolation and re-runs the check inside the write transaction (`state_changed` if rows, verdict or pre-image moved). New codes: `state_changed`, `outcome_unknown`, `write_timeout`, `bad_params`. Write sessions have statement, lock and idle timeouts.
- SQL Server parameters go through `sp_executesql` as typed parameters; the textual inliner is gone. SQLite preflight runs in a child process with a 5 s limit. NaN, Infinity and integers beyond 2^53 are rejected as parameters. Database error text is no longer returned to callers.
- Rollback: MySQL/MariaDB values restore exactly (DATETIME fractions, DECIMAL, time zone pinned to UTC). Apply rebuilds its steps from HMAC-protected metadata, never from the stored script. `ON UPDATE CURRENT_TIMESTAMP` columns must be assigned. Apply needs a verified pre-image (`rollback_preimage_unverified`), expires with the record (`rollback_expired`), and is bounded by lock and statement timeouts (`rollback_apply_busy`, `rollback_apply_outcome_unknown`). Index rows carry an HMAC (`index.key`; `rollback_integrity_failed`). Archives write atomically. REST and MCP use exact ids (`invalid_rollback_id`).
- A structural inverse that cannot restore data (for example `TRUNCATE` without a primary key, `DROP TABLE`) is denied unless the guard sets `allow_lossy: true`.
- Webhooks do not follow redirects and can be verified with a 300 s timestamp tolerance and a replay guard.

Other:

- `/guards/author` keeps `enabled`, `rollback*`, `execute_on_allow` and the original file when it edits a guard. Request bodies are size-limited while streaming. The MCP schema accepts `params` of any type, `explain`, and a batch of at most 20 messages. Over MCP, `x-claix-actor-id` reaches Guard.
- SSRF: more cloud metadata addresses and IPv4-compatible / NAT64 forms are blocked. The version check ignores redirects and sanitises what it prints.
- `claix start` shuts down cleanly (closes the server, database sessions and the approvals store).
- The image pins `node:22-alpine` by digest. `server.json` lists every variable, including MariaDB, `CLAIX_DB_PORT`, `*_FILE` and `USER_LLM_*`.
- CI runs the write e2e (`execute_on_allow`, approval, rollback apply) on PostgreSQL, MySQL and MariaDB.
## 0.1.0

- First public Core: Guard, Rollback, and Retrieve over REST and MCP.
