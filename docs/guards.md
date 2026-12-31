# Guard rules

Guards are YAML files under `claix/guards/<name>.yaml`. You write them by hand (or have a coding agent write them from this page), draft them with `claix init --introspect`, or draft them with `POST /guards/author`. All three produce the same files. Enforcement reads the files. The checker never calls a model. Introspect writes conservative insert/update/delete guards with `execute_on_allow: false` (Read-Only Advisory); review them before an agent arrives. See [cli.md](cli.md#claix-init---introspect). Managed CAS Execution, `state_witness` and `expected_witness` are in [Write modes and anti-TOCTOU](#write-modes-and-anti-toctou).

A statement passes only when an active permission covers it. Anything else is denied, in Claix Core and in Claix Cloud. One `delete` guard does not let a `DROP` through: there is no `drop` permission, so the verdict is deny. The same holds for an `INSERT` or an `UPDATE` on a table that guard does not permit. With zero guards, writes and schema changes are denied too.

`effect: deny` is a prohibition and it wins over a permission. It does not open the rest of the database.

## Row writes

`operation` is `insert`, `update`, or `delete`. **`allow_when`** (alias **`when`**) is true when the row may proceed. **`deny_when`** is the older prohibition form: true means forbidden. Use one of the three, not two. `needs_approval_when` plus `needs_approval_message` returns `needs_approval` instead of allow.

```yaml
operation: insert
rules:
  - title: Orders up to 10000
    applies_to: orders
    allow_when:
      op: lte
      left: { op: col, row: new, column: amount }
      right: { op: lit, type: number, value: "10000" }
    deny_message: Orders above 10000 need a person.
```

```yaml
operation: update
plan_guard:
  block_full_table_scan: true
  full_scan_min_rows: 1000
  max_estimated_rows: 50000
  max_plan_cost: 1000
  require_fk_indexes: true
rules:
  - title: Open order amounts may change
    applies_to: orders
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: This update is not permitted.
```

| Construct | Role |
| --- | --- |
| `col` (`new` / `old`) | Incoming or current row |
| `lit` | `number`, `text`, `boolean`, `timestamp` |
| Comparisons | `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `like`, `is_null` |
| Logic | `and`, `or`, `not` |
| `changed`, `written` | Update: column modified or set |
| `exists`, `count`, `agg` | Related rows |
| `identity` | `identity.principal_id`, `identity.agent_id`, or `identity.claims.<key>`. Example: `old.user_id == identity.principal_id`. A missing value is unknown and fails closed. |
| `row_count`, `batch`, `recent_actions` | Batch size and rate. `recent_actions` accepts optional `scope` (`global`, `tenant`, `actor`, `task`, `principal`, `agent`), `max_rows`, and `max_sum`. `scope: task` needs `task_id`; `scope: principal` needs `principal_id` (`missing_principal_id`); `scope: agent` needs `agent_id` (`missing_agent_id`). |
| `allow_cascade`, `allow_triggers` | Opt in to inbound `CASCADE` / `SET NULL` / `SET DEFAULT` and user triggers. Default is deny. |
| `rollback`, `rollback_scope` | Guard-level. `rollback: true` (alias `rollback_enabled`) captures reverse SQL on allow, including after a `needs_approval` redeem. `rollback` may also be `{ enabled, max_age, invariants, allow_triggers, allow_cascade }`. Flat aliases: `rollback_max_age`, `rollback_invariants`, `rollback_allow_triggers`, `rollback_allow_cascade`. `max_age` is seconds or `30s` / `15m` / `2h` / `1d`. Each invariant is `{ name, sql, expect }` with `expect` `empty` (default) or `exists`; `sql` is one `SELECT` using `:pk`, `:pk_<col>` or `:tenant_id`. `rollback_scope` is `strict` (default) or `rows_only`. `strict` rejects `allow_cascade` / `allow_triggers` on the same guard. With rollback on, `DELETE` is denied as `rollback_unsafe_cascade` when an inbound FK is `ON DELETE CASCADE` / `SET NULL` / `SET DEFAULT`, and as `rollback_unsafe_trigger` when an active trigger matches the operation. An `UPDATE` of a non-referenced column is allowed even if a child has `ON DELETE CASCADE`. |
| `plan_guard` | Guard-level, DML only, opt-in. `block_full_table_scan`, `full_scan_min_rows` (default 1000), `max_estimated_rows`, `max_plan_cost`, `require_fk_indexes`. Preflight stays `READ ONLY` and explains a `SELECT` with the same `WHERE`, never `EXPLAIN ANALYZE`. Size checks use a bounded stopkey probe (`TOP` / `LIMIT` of the threshold + 1). An `OR` is covered only when every branch has a SARGable indexed predicate; `LOWER(col)` and `LIKE '%…'` count as scans. `require_fk_indexes` blocks `DELETE` and `UPDATE` of a referenced parent column when the child FK has no supporting index. Deny codes: `full_table_scan_blocked`, `estimated_rows_exceeded`, `plan_cost_exceeded`, `unindexed_foreign_key_blocked`. |
| `allow_lossy` | Accept a structural inverse that cannot restore rows (`TRUNCATE` without a captured preimage, `DROP TABLE`). Default `false`. On managed schema guards this also accepts `rollback_fidelity: schema_only`. |
| `allow_lossy_rollback` | Managed schema guards only (`create`, `alter`, `drop`, `truncate`, `rls_policy`, `routine`, `grant_revoke`). Default `false`. Rejected on DML. If both `allow_lossy` and `allow_lossy_rollback` are set, they must match. |
| `allow_security_policy_mutation` | `alter`, `drop`, `rls_policy`, `grant_revoke` or `routine` only. Default `false`. When false, a schema change that would weaken an active Retrieve, Guard or RLS policy is `ddl_breaks_active_security_policy`. |
| `lock_timeout_ms` | Managed schema guards only. Integer 100–60000. Default 3000. Applied on `resolveDdlTarget()` as `SET LOCAL lock_timeout`, `SET SESSION lock_wait_timeout`, `SET LOCK_TIMEOUT`, or `PRAGMA busy_timeout`. Expiry is `ddl_lock_timeout`. |
| `rollback_max_rows` | Optional per-guard cap, 1–25000. Overrides `rollback.yaml` `max_rows` for this guard. |
| `description`, `tables`, `enabled` | Optional metadata. `tables` is informational; each rule's `applies_to` decides what it watches. `enabled: false` turns the file off. |
| `prompt`, `needs_approval_prompt` | Optional text kept for authoring. Enforcement does not read them. |
| `execute_on_allow` | Guard-level. Default `false` is **Read-Only Advisory**: Core returns the verdict and does not write. Schema `create`, `alter`, `drop`, `truncate`, `rls_policy`, `routine` and `grant_revoke` may set `true` for **Managed DDL**: Core executes on `resolveDdlTarget()`, seals a `CatalogWitness`, and stores `rollback_fidelity` `full` or `schema_only`. `merge_replace` rejects the flag (`execute_on_allow_unsupported_operation`). On DML, `true` is **Managed CAS Execution**: an `allow` verdict rechecks the rows in a READ COMMITTED write transaction, persists rollback from that read, then runs a CAS on `(primary key + scoped witness)`. The write-transaction recheck uses the original open `WHERE`, so a phantom `INSERT` that lands before that read is counted and can trip `max_rows`. The CAS itself is pinned to the snapshot primary keys and witness cells: a phantom row that appears after that read is never mutated. Sub-batches do not re-evaluate the original `WHERE` or its subqueries. The table must have a primary key (`execute_on_allow_requires_pk` otherwise). The response then includes `executed: true` and `affected_row_count`. If the live row count or scoped witness differs, Core rolls back and returns `execution_row_count_mismatch` or `state_changed`. A missing write privilege returns `db_permission_denied`. The stored rollback stays on disk and is marked `not_applied`. `needs_approval` still pauses: the write runs only after the operator approves the `decision_id` and the agent redeems it. `dry_run: true` never executes, even when this flag is set. |
| `state_witness` | Guard-level. `scoped` (default) or `full_row`. Scoped hashes PK, WHERE, policy, SET and tenant columns so `updated_at` / `last_synced_at` and similar telemetry do not false-reject. The value is `sha256:…`. Approvals store the same hash; redeem fails with `approval_state_drift` when those columns moved. |
| `preview` | Guard-level, DML only. `{ enabled, max_rows, redact_columns, masks }`. Default is on, `max_rows: 10` (0–50). `0` or `enabled: false` turns `changes_preview` off. The preflight reads at most `max_rows` affected rows in `READ ONLY` and returns `before` → `after` for columns whose value actually changes. Retrieve `masks` for the same table apply, plus default redaction of credential-like names (`password`, `api_key`, `ssn`, …). Strings longer than 256 characters are truncated. `traces.jsonl` stores counts and column names, never row values. |

## Write modes and anti-TOCTOU

| Mode | Flag | What Core does |
| --- | --- | --- |
| Read-Only Advisory | `execute_on_allow: false` (default) | READ ONLY preflight. Returns the verdict, `expected_row_count` and `state_witness`. Core does not write. |
| Managed CAS Execution | `execute_on_allow: true` on DML | Rechecks in a READ COMMITTED write transaction, persists rollback from that read, then runs UPDATE/DELETE as a CAS on `(primary key + scoped witness)`. The table needs a primary key (`execute_on_allow_requires_pk` otherwise). |
| Managed DDL | `execute_on_allow: true` on schema guards | READ ONLY catalog preflight, then execute on `resolveDdlTarget()` with `lock_timeout_ms`. Seals `CatalogWitness`. `merge_replace` rejects the flag. |

Allow, check-only and `needs_approval` return `state_witness` (`sha256:…`). Approvals store that hash. A later execute can send `preview_id` or `expected_witness` from `dry_run` / MCP `claix_preview_write`; a moved scoped witness is `preview_state_drift` or `approval_state_drift`. The default scoped witness leaves `updated_at` and `last_synced_at` out, so a concurrent telemetry write on those columns does not by itself fail the CAS. UPDATE and DELETE whose `WHERE` calls a volatile function are `volatile_predicate_denied`.

Unqualified tables resolve to `public` (Postgres), `dbo` (SQL Server), `main` (SQLite), or `CLAIX_DB_NAME` (MySQL/MariaDB). Set `CLAIX_DB_SCHEMA` to use another schema, such as `sales` or `app`. `on_unknown: deny` is the safe default when a value is NULL. `claix validate` checks every rule against the live catalog.

`POST /check-sql` accepts `{ sql, params?, decision_id?, dry_run?, expected_witness?, preview_id?, task_id? }` plus identity fields `principal_id`, `agent_id`, `identity` and `identity_assertion`. The same task id may arrive as header `x-claix-task-id`, CLI `--task-id`, or MCP `task_id`. When present, Core records each executed write of that id as `task_seq` for session-level undo ([rollbacks.md](rollbacks.md#task-undo)). Allow, check-only and `needs_approval` return `state_witness`. `dry_run: true` also returns `preview_id`. `dry_run: true` runs the full READ ONLY preflight, including `plan_guard`, rollback safety, `recent_actions` and `changes_preview`, then returns `executed: false` and `dry_run: true`. It does not write, capture rollback, consume `recent_actions`, or open an approval. A `needs_approval` dry run returns `decision_id: null`. Combining `dry_run` with `decision_id` is `400 dry_run_decision_conflict` and leaves the approval intact. A later execute can send `preview_id` or `expected_witness`; a changed scoped witness, a different statement, or an empty / malformed `expected_witness` fails closed (`preview_state_drift` or `400 invalid_expected_witness`). MCP: call `claix_preview_write`, then `claix_guard_check` with the same SQL and that `preview_id` or `expected_witness`.

UPDATE and DELETE whose `WHERE` (or a feeding `USING` / `FROM` / `WITH`) calls a volatile function are denied with `volatile_predicate_denied`. The closed list includes `random`, `rand`, `newid`, `gen_random_uuid`, `uuid`, `clock_timestamp` and `randomblob`. Bound parameters and deterministic functions stay allowed.

SQL Server and SQLite use the same checker as PostgreSQL and MySQL. A permission for `delete` or `update` opens a read-only session, builds the rows the statement would change, and evaluates the rules. The write itself runs only when a covering guard sets `execute_on_allow: true`. On SQLite, `CLAIX_DB_SCHEMA` is the name in your YAML; the file is always queried as `main`. Preflight and verify stay read-only; execution uses a separate write handle.

## Structural statements

Coding agents run migrations. Point them at `POST /check-sql` or the `claix_guard_check` MCP tool before any statement that is not a plain `SELECT`.

| `operation` | Covers |
| --- | --- |
| `truncate` | `TRUNCATE` |
| `alter` | `ALTER TABLE` / `ALTER VIEW`, renames, RLS on or off |
| `drop` | `DROP` of a table, view, index, schema, database, or type |
| `create` | `CREATE` of those objects, and `SELECT INTO` |
| `rls_policy` | `CREATE` / `ALTER` / `DROP POLICY` |
| `grant_revoke` | `GRANT`, `REVOKE`, roles, users |
| `merge_replace` | `MERGE`, MySQL `REPLACE`, upserts |
| `routine` | `CALL`, `DO`, functions, procedures, triggers |

A structural rule has no row condition. The permission is `applies_to` plus `actions`. Omit `actions` to cover every **standard** action and none of the **explicit** ones. Explicit actions stay denied until a rule names them: `CASCADE`, turning RLS off, `GRANT ALL`, grants to `PUBLIC` / `anon` / `authenticated`, `SUPERUSER`, `BYPASSRLS`, `DO`, `SECURITY DEFINER`.

```yaml
operation: alter
rules:
  - title: Add columns to orders
    applies_to: orders
    actions: [add_column, add_constraint]
  - title: Renames wait for a person
    applies_to: orders
    actions: [rename]
    needs_approval_message: A person must approve renaming orders.
```

| `operation` | Standard | Explicit (must be named) |
| --- | --- | --- |
| `truncate` | `truncate` | `cascade` |
| `alter` | `add_column`, `add_constraint`, `set_default`, `drop_column`, `alter_column_type`, `drop_constraint`, `drop_default`, `rename`, `enable_rls`, `force_rls` | `disable_rls`, `no_force_rls`, `cascade`, `other` |
| `drop` | `table`, `schema`, `database`, `view`, `index`, `type` | `cascade`, `other` |
| `create` | `table`, `index`, `view`, `schema`, `type`, `sequence` | `database`, `other` |
| `rls_policy` | `create`, `alter`, `drop` | — |
| `grant_revoke` | `grant`, `revoke`, `create_role`, `alter_role`, `drop_role`, `create_user`, `alter_user`, `drop_user` | `grant_all`, `grant_public`, `superuser`, `bypassrls` |
| `merge_replace` | `merge`, `replace`, `upsert_update` | — |
| `routine` | `call`, `create_function`, `alter_function`, `drop_function`, `create_procedure`, `alter_procedure`, `drop_procedure`, `create_trigger`, `alter_trigger`, `drop_trigger` | `do`, `security_definer`, `cascade`, `other` |

Every action on every target must be covered. `TRUNCATE` on a table that has a `delete` guard is denied unless a `truncate` permission covers it. `SET ROLE`, `SET search_path`, `SET row_security = off`, `COPY` to a file or program, `LOCK`, `CREATE EXTENSION`, and MySQL `LOAD DATA` / `INTO OUTFILE` are always denied once any guard exists. No rule can allow them.

`POST /guards/author` (admin key `CLAIX_ADMIN_API_KEY`, not the runtime key) with `"save": true` writes the YAML and the server reloads it. `"save": false` (the default) only returns the draft. Editing an existing guard rewrites only `description`, `prompt`, `needs_approval_prompt` and `rules`: `enabled`, `rollback*`, `execute_on_allow` and `tables` are kept, and the same file (`.yaml`, `.yml` or `.json`) is updated.

## What the checker returns

| `verdict` | Meaning |
| --- | --- |
| `allow` | A permission covers the statement. If `execute_on_allow` is off, your code may run it. If it is on, Core already ran it and `executed` is true. |
| `deny` | It does not. `code` is `not_permitted`, `no_guards`, `rule_denied`, or a parse/shape code. After a failed `execute_on_allow`, `code` is `execution_row_count_mismatch`, `db_permission_denied`, or `execution_failed`. |
| `needs_approval` | A permission covers it and asks for a person. `allowed` is false until that person acts. The agent cannot approve it: the operator approves the `decision_id` (`POST /approvals/:id/approve` with `CLAIX_ADMIN_API_KEY`, or `claix approvals approve <id>`), then the agent re-checks the same SQL and `decision_id` once. Before approval the answer is `approval_pending`. If the affected rows changed, the verdict is `approval_state_drift`; if a guard was edited, `approval_revision_changed`. See [configuration.md](configuration.md#approvals). |
| `expected_row_count` | On `allow`, the row count the write must affect. Core enforces it when `execute_on_allow` is on. Otherwise your executor can `ROLLBACK` when the live count differs. |
| `executed` | True only when Core ran the approved DML or managed DDL. A client must not run that statement again. |

Default remains Read-Only Advisory: Core does not execute the statement. The caller does, unless a covering DML guard sets `execute_on_allow: true` (Managed CAS Execution) or a covering schema guard sets it (Managed DDL). A person, not the agent, approves a `needs_approval` verdict. HTTP and MCP rollback apply require `rollback.yaml` `allow_apply: true`. Host CLI apply does not. Details: [configuration.md](configuration.md) and [rollbacks.md](rollbacks.md). Tenant headers `x-claix-tenant-conf` / `x-claix-tenant-vars` (and optional `claix/tenant.yaml`) bind Guard DML to the same out-of-band tenant as Retrieve. `x-claix-actor-id` scopes `recent_actions` when a rule asks for `scope: actor`. `principal_id` / `x-claix-principal-id` and `agent_id` / `x-claix-agent-id` bind the human and the NHI; approvals refuse a redeem whose `principal_id` changed. `state_witness` binds `principal_id` when it is present, so another principal cannot reuse `expected_witness`. With `claix/rls_bridge.yaml`, Retrieve, Guard and Rollback set transaction-local PostgreSQL GUCs so native RLS (`auth.uid()` or `current_setting('app.user_id')`) sees the same identity. See [configuration.md](configuration.md#identity-claixidentityyaml). `task_id` / `x-claix-task-id` scopes `recent_actions` when a rule asks for `scope: task`, and records the write for task undo. When `claix/tenant.yaml` exists (or `CLAIX_REQUIRE_TENANT=true`) every check must carry `x-claix-tenant-vars`; a check without a tenant is denied with `missing_tenant`, and a caller-written `x-claix-tenant-conf` is refused (`tenant_conf_not_allowed`). The tenant is stored and traced as an opaque hash, never as the raw values. Over MCP the headers (HTTP) or `CLAIX_TENANT_*` / `CLAIX_ACTOR_ID` / `CLAIX_TASK_ID` (stdio) apply to `claix_guard_check` too.

## Strictness notes

- MySQL / MariaDB: "..." is a string, a backslash inside a string is denied (`ambiguous_sql`), and adjacent strings are denied.
- The number of parameters must equal the number of placeholders (missing_param, parameter_count_mismatch). NaN, Infinity and integers beyond 2^53 are rejected.
- A LIMIT is trusted only when ORDER BY covers the primary key. Otherwise every row matching the WHERE must be allowed.
- Upserts and `REPLACE` are checked against every unique key. Expression or prefix unique keys, and two `VALUES` rows with the same key, are denied. `REPLACE` is a delete plus an insert, cascades included.
- Only a short list of `SET` statements stays a session statement (timeouts, isolation level, `application_name`, `row_security = on`, MySQL `autocommit`, SQL Server `NOCOUNT` / `XACT_ABORT` / `LOCK_TIMEOUT`). Any other `SET` is locked.
- An approval condition that cannot be evaluated (a NULL it needs) asks for approval instead of passing.
- `recent_actions` reserves its window slot while the check runs, so concurrent checks cannot all pass a `max_rows` limit. The UPDATE side of an upsert is counted.
- PostgreSQL `CREATE RULE` rewrite rules count as triggers and need `allow_triggers`.
- A guard with `rollback: true` denies a structural change whose inverse cannot restore the data (`TRUNCATE` without a primary key, `DROP TABLE`) unless it sets `allow_lossy: true`.
- Managed schema guards deny a change that would weaken an active Retrieve, Guard or RLS policy (`ddl_breaks_active_security_policy`) unless `allow_security_policy_mutation: true`. A catalog that cannot be verified is `ddl_policy_unverified`. Cluster administration (`ALTER SYSTEM`, `CREATE DATABASE`, `COPY … PROGRAM`, `xp_cmdshell`, …) is `ddl_forbidden_statement`.

## Guard file fields

One file is one `operation`. At most 20 rules. A rule needs `title` and `applies_to`. Optional rule fields: `id`, `explanation`, `actions`, `effect` (`allow` / `deny`), `on_unknown` (`deny` default), `deny_message`, `needs_approval_when`, `needs_approval_message`, `examples`, `source_text`, `enabled`, `allow_cascade`, `allow_triggers`. Use exactly one of `allow_when`, `when` or `deny_when`.
