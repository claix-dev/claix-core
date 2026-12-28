# Operator CLI

These commands sit on top of Guard, Rollback and Retrieve. They call no model. Each one is deterministic and safe to run locally or in CI. Guard rules: [guards.md](guards.md). Retrieve: [retrieve.md](retrieve.md). Task undo: [rollbacks.md](rollbacks.md#task-undo). Core's own approvals and rollback index live in local SQLite; traces go to the local file `traces.jsonl`. See [configuration.md](configuration.md#local-sqlite-and-traces).

| Command | What it does |
| --- | --- |
| [`claix demo`](#claix-demo) | Builds a temporary SQLite project and runs Retrieve, Guard, `execute_on_allow` and Rollback against the real engines. |
| [`claix init --introspect`](#claix-init---introspect) | Reads the live catalog and drafts fail-closed routes, guards and `rollback.yaml`. |
| [`claix doctor`](#claix-doctor) | Audits the connected role's real privileges against those policies and prints exact `GRANT` SQL. |
| [`claix test`](#claix-test) | Runs declarative Retrieve and Guard suites from `claix/tests/*.test.yaml`. |
| `claix check --sql <statement> [--params <json>] [--dry-run] [--expected-witness <sha256:...>] [--preview-id <id>] [--task-id <id>] [--json]` | Runs the same Guard preflight as `POST /check-sql`. `--dry-run` never writes, captures rollback, or opens an approval. `--expected-witness` / `--preview-id` bind execute to a previous `state_witness`. |
| `claix mcp [--admin]` | Serves MCP over stdio. Default role is runtime (safe for Cursor / Claude Code). `--admin` needs a distinct `CLAIX_ADMIN_API_KEY` and lists authoring tools. |
| `claix keygen --role runtime\|admin` | Prints a new key: `claix_rt_…` or `claix_adm_…`. Existing arbitrary keys still work. |
| `claix rollback verify <id> [--allow-lossy]` | READ ONLY verify. Schema artifacts recompute `CatalogWitness` on `resolveDdlTarget()`. |
| `claix rollback apply <id> --yes [--allow-lossy]` | Applies a sealed DML or managed schema rollback. `--allow-lossy` permits discarding rows written after the DDL. |
| `claix rollback task <task_id> [--sql] [--apply] [--allow-partial] [--allow-lossy] [--json] [--principal-id <id>]` | Shows, verifies in `READ ONLY`, or applies the reverse chain of one `task_id`. `--sql` prints the combined `N → 1` script with one outer transaction. `--apply` needs `rollback.allow_apply: true` on HTTP/MCP; the host CLI does not ask for `--yes`. `--allow-partial` reverts steps that still have artifacts and reports `skipped_steps`. `--allow-lossy` applies to schema steps. Mixed DDL+DML tasks report `execution_model`. With `rls_bridge`, omitting `--principal-id` restores the identity recorded on the artifact. |

A typical first hour:

```sh
npx @claix-dev/core demo
npx @claix-dev/core init
npx @claix-dev/core init --introspect
npx @claix-dev/core validate
npx @claix-dev/core doctor
npx @claix-dev/core test
```

`claix demo` needs Node 22.13+ and nothing else. The other three need a configured `.env` and a reachable database. Details of env vars and HTTP stay in [configuration.md](configuration.md).

## `claix demo`

```text
claix demo [--keep <dir>] [--force] [--serve] [--port <number>] [--mcp] [--json]
```

`claix demo` is the zero-config sandbox. It needs no `.env`, no Docker and no model key.

It creates `os.tmpdir()/claix-demo-<12 hex>` (or `--keep <dir>`), seeds `demo.sqlite` in WAL mode, and writes a complete `claix/` project:

- tenant-scoped Retrieve on `orders` that omits `customer_email`
- Guard rules that allow one pending cancel and deny paid or mass writes
- `rollback.yaml` with `allow_apply: true`
- `claix/tests/orders.test.yaml`

Then it runs four live scenes against the real engines. Every verdict is a real engine result.

1. **Retrieve.** A scoped read of pending orders keeps the five tenant-10 rows. Selecting `customer_email` or `api_tokens.secret_token` is denied (`sql_rejected`).
2. **Guard, READ ONLY.** `UPDATE orders SET status = 'cancelled' WHERE tenant_id = 10 AND status = 'pending'` is denied with `not_permitted` and `matched=4`: the blast-radius brake on several rows of the same tenant. Cancelling paid order `103` is denied. The unfiltered `WHERE status = 'pending'` is denied with `tenant_mismatch` because it would also touch tenant 20.
3. **`execute_on_allow`.** Cancelling pending orders `101` and `102` is allowed, executed, and captured. Each allow prints the short rollback id (`rollback=eac668b4`).
4. **Rollback.** A human `UPDATE` of order `101` notes happens out of band. `claix rollback verify <id>` then reports `drifted`, and apply refuses with `rollback_drifted`. Order `102` is still `ready_to_revert` and apply restores it to `pending`.

`--keep <dir>` leaves the project so you can run `claix validate`, `claix doctor`, `claix test` and `claix rollback list`. The short ids printed in Scene 3 are the same ids `rollback list` shows. A non-empty directory is refused unless `--force` is set. Without `--keep`, Core closes every SQLite handle and deletes the temporary directory when the command ends.

`--serve` starts the same HTTP server as `claix serve` after the four scenes (`--port 0` picks a free port) and prints `curl` examples that match the leftover state: order `104` is still `pending`. `--mcp` starts the same stdio MCP server as `claix mcp` and writes banners to stderr so stdout stays JSON-RPC. `--json` prints one `DemoReport` and cannot be combined with `--serve` or `--mcp`.

```sh
npx @claix-dev/core demo
npx @claix-dev/core demo --keep ./claix-demo-shop
npx @claix-dev/core demo --serve --port 8787
```

## `claix init --introspect`

```text
claix init --introspect [--database-url <url>] [--tables a,b] [--schema s] [--dry-run] [--force] [--json]
```

`claix init` writes `.env` and empty `claix/` folders. `claix init --introspect` then scans the live catalog in a READ ONLY session (5 s statement timeout, 60 s budget) and drafts YAML that `claix validate` accepts.

The scan is deterministic. It skips system and migration tables, credential tables (`api_tokens`, `sessions`, …), and columns that look like secrets or PII (`password`, `email`, `iban`, …). A detected tenant column (`tenant_id`, `workspace_id`, `organization_id`, `org_id`, `account_id`, `team_id`, `company_id`, `customer_id`) becomes a dynamic Retrieve scope.

Generated files, all fail-closed:

| File | Draft |
| --- | --- |
| `claix/routes/<table>.yaml` | Open route listing only the safe columns. |
| `claix/agents/introspected.yaml` | Raw reader over those routes. Dynamic `scope` when a tenant column is shared. |
| `claix/guards/<table>-insert.yaml` | Inserts stay denied until an operator writes a permission. |
| `claix/guards/<table>-update.yaml` | At most 10 rows; primary key, tenant and secret columns stay unchanged; more than one row asks for a person. |
| `claix/guards/<table>-delete.yaml` | A single-row delete asks for a person. Mass deletes stay denied. |
| `claix/rollback.yaml` | Capture on, `allow_apply: false`. |
| `claix/introspect.yaml` | Note that the draft is check-only. No password and no DSN. |

Every generated guard sets `execute_on_allow: false`. Rollback capture is enabled only when the table has a primary key. Existing files stay unless `--force` is set. `--dry-run` prints the plan and writes nothing. `--json` prints one report (tables, warnings, files) and never prints the database password. `--tables` and `--schema` limit the scan. `--database-url` is accepted for this command and is not stored.

After a successful draft:

```sh
claix validate
claix doctor
claix test --pass-with-no-tests
```

Review every generated file before an agent sees it. The draft is a starting policy.

## `claix doctor`

```text
claix doctor [--json] [--strict]
```

`claix doctor` connects as the configured role and compares its real privileges with the routes, guards and `rollback.yaml`. Every query runs in a READ ONLY session with a 5 s statement timeout. No model is called. Passwords never appear in the output.

Findings are grouped as connection, hygiene, retrieve, guard and rollback:

- **Errors** break at runtime: a missing table or column, missing `SELECT` for a route, a Guard preflight or a rollback invariant sibling table, missing `INSERT` / `UPDATE` / `DELETE` for `execute_on_allow`, a missing PostgreSQL sequence `USAGE`, a rollback table without a primary key, missing inverse privileges for `allow_apply`, SQL Server `ALTER` for `IDENTITY_INSERT`, a read-only server while writes are enabled, and an unwritable SQLite file or directory.
- An `UPDATE` guard with `execute_on_allow: true` accepts table-level `UPDATE` or column-level `UPDATE` on the write columns the rules name (`written` and `new.col`). Predicate-only columns need `SELECT`. If those write columns already have `UPDATE`, doctor reports `0` errors and an info `column_scoped_update_privilege`. Remediation then suggests `GRANT UPDATE (col, ...)`.
- **Warnings** are excess privilege: superuser or admin roles, RLS bypass, DDL rights on the agent role when `CLAIX_DDL_DSN` is unset, write grants no policy needs, `SELECT` on sensitive-looking tables outside every route and guard, and `api_key_role_collision` when `CLAIX_API_KEY` and `CLAIX_ADMIN_API_KEY` are the same value.
- **Info**: row-level security on a target table, a read-only server in check-only mode, column-level `UPDATE`, and a broad table-level `UPDATE` when the rules only name a few write columns.

The report ends with the exact `GRANT` statements that clear the errors. `REVOKE` suggestions are printed only as `-- Optional hardening:` comments. `--json` always prints one JSON document on stdout, including when the config is invalid or the database cannot be reached (`ok: false` and a structured `error`). Connection messages are masked.

Exit code: `0` no errors, `1` errors or no connection, `2` only warnings with `--strict`.

```sh
claix doctor
claix doctor --json
claix doctor --strict
```

## `claix doctor --audit`

```text
claix doctor --audit --dsn <url> [--engine <name>] [--json] [--fail-on <critical|high|medium>]
             [--emit-sql [path]] [--out-sql <path>] [--emit-config [dir]] [--out-config <dir>] [--force]
```

Zero-config forensic audit of a live database. No `claix.yaml` is required. `CLAIX_AUDIT_DSN` is accepted in place of `--dsn`. Schemes: `postgres://`, `postgresql://`, `mysql://`, `mariadb://`, `mssql://`, `sqlserver://`, `sqlite://`, or a path ending in `.db` / `.sqlite`. The session is READ ONLY with a 5 s statement timeout. No model is called. The DSN password and secret query parameters never appear in stdout, stderr or `--json`.

The scan reuses the introspect catalog (tables, columns, types, primary keys, foreign keys) and the doctor privilege readers, then adds engine-specific probes:

- Excess privilege of the DSN role (`excessive_role_privileges`, `table_owner_ddl_risk`).
- PostgreSQL / Supabase: RLS off or RLS with zero policies (`rls_disabled_on_exposed_table`, `rls_enabled_without_policies`), missing `FORCE ROW LEVEL SECURITY` for the owner, `SECURITY DEFINER` functions executable by `PUBLIC` or the current role (`exposed_security_definer_function`).
- Secret and PII columns the role can actually `SELECT` (`exposed_secret_column`, `unmasked_pii_column`). Catalog visibility alone is not enough: PostgreSQL uses `has_column_privilege`, MySQL/MariaDB use table and column grants, SQL Server uses `HAS_PERMS_BY_NAME` at column level. After `--emit-sql` is applied, a re-audit as `claix_agent` no longer reports those columns.
- Guard / Rollback operational risks: `missing_primary_key`, `unindexed_foreign_key` (PostgreSQL, SQL Server, SQLite), `cascade_or_trigger_side_effect`. Cascade is reported on the parent table that owns inbound `CASCADE` / `SET NULL` / `SET DEFAULT` references, or on a table that has its own DML triggers. A child table is not flagged only because it points at a parent.

`--emit-sql` without a path prints only SQL on stdout, so `claix doctor --audit --dsn ... --emit-sql > setup.sql` is safe. `--out-sql <file>` or `--emit-sql <file>` writes the same script. The script creates `claix_agent` (`NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE` on PostgreSQL) and `GRANT SELECT (col, ...)` only on non-secret business columns. PostgreSQL also gets `GRANT USAGE ON SCHEMA` for every referenced schema. SQL Server gets the same column grants; it does not get `GRANT SELECT ON SCHEMA`, which would expose every column. When `--audit` detects Supabase, the script also runs `GRANT "authenticated" TO "claix_agent"`.

`--emit-config <dir>` and `--out-config <dir>` serialize a Claix directory with the project YAML serializer: secret columns omitted from the Retrieve allowlist, PII masked, tenant scope when `tenant_id` / `org_id` / `workspace_id` / `account_id` is unambiguous, Guard deny-by-default (`max_rows` 1, `plan_guard`, rollback on). On Supabase or Postgres RLS that reads `current_setting(...)`, the directory also contains `rls_bridge.yaml`. If the destination already contains YAML or JSON, the command fails with `config_target_exists` and writes nothing unless `--force` is set. Retrieve then denies `SELECT password_hash`, `SELECT *`, `WHERE password_hash` and `ORDER BY password_hash` because those names are absent from the allowlist.

Without `--fail-on`, exit code is `0` unless the connection or a probe fails. With `--fail-on`, exit `1` when any finding is at or above that severity.

```sh
claix doctor --audit --dsn "$DATABASE_URL"
claix doctor --audit --dsn ./shop.db --json --fail-on high
claix doctor --audit --dsn "$DATABASE_URL" --out-sql ./claix_agent.sql --out-config ./claix
```

## `claix test`

```text
claix test [target_path] [--database-url <url>] [--filter <substring>] [--bail] [--pass-with-no-tests] [--json]
```

`claix test` runs declarative Retrieve and Guard suites. No model is called. Suites live in `claix/tests/*.test.yaml` (or `*.test.yml`) unless `target_path` names a file or folder. Unknown YAML keys are rejected, so a typo fails CI.

```yaml
suite: Orders isolation
fixtures:
  sql: |
    CREATE TABLE orders (id INTEGER PRIMARY KEY, tenant_id INTEGER, status TEXT, amount REAL);
    INSERT INTO orders VALUES (101, 10, 'pending', 40), (201, 20, 'pending', 15);
cases:
  - name: Retrieve keeps tenant 10
    kind: retrieve
    agent: acme-portal
    route: orders
    tenant: { tenant_id: 10 }
    sql: SELECT id, tenant_id, status FROM main.orders
    expect:
      allowed: true
      row_count: 1
      every_row_matches: { tenant_id: 10 }
  - name: Guard denies a mass cancel
    kind: guard
    tenant: { tenant_id: 10 }
    sql: UPDATE orders SET status = 'cancelled' WHERE tenant_id = 10 AND status = 'pending'
    expect:
      decision: deny
```

By default each suite opens its own SQLite `:memory:` database, attaches any policy schema other than `main`/`temp` (`public`, `shop`, `dbo`, …), applies optional `fixtures.sql`, mirrors those tables into `main` so Guard rollback capture can run, then sets `PRAGMA query_only = ON`. Postgres-style `$N` placeholders in Guard SQL are rewritten to `?` outside strings and comments, and `params` is remapped by the index of each appearance (`$2` before `$1`, or a repeated `$1`). An out-of-range `$N` fails the case with `placeholder_out_of_range`.

Guard cases call the real preflight. `execute_on_allow` never writes; `would_execute` reports whether it would have run, and rollback capture stays in memory. Each Guard case gets a fresh `recent_actions` window seeded only from that case's `prior_actions`.

`--database-url` opens a READ ONLY session on PostgreSQL, MySQL, MariaDB, SQL Server or SQLite. A suite cannot set both `live: true` and `fixtures`. Suites that contain `fixtures.sql` are skipped on a live database (`ephemeral_fixture_suite_skipped_on_live_db`). Fixture SQL never runs against the live database.

Open Retrieve cases send `sql` (tables qualified as `schema.table`, `database.table` or `main.table`). Fixed routes send `variables`. Dynamic agents send `tenant` as `tenant_vars`. On a live database, Guard placeholders follow the dialect: `$1` on PostgreSQL, `?` on MySQL and SQLite, `@name` on SQL Server.

`--filter` keeps cases whose name contains the substring. `--bail` stops at the first failure. `--json` prints one `PolicyTestReport`. Exit code `0` means `ok: true`. Missing tests fail with `no_test_files_found` unless `--pass-with-no-tests` is set.

```sh
claix test
claix test claix/tests/orders.test.yaml --bail
claix test --database-url "$DATABASE_URL" --json
```

## `claix test --red-team`

```text
claix test --red-team [--json]
```

Loads `claix/` and synthesizes 60+ adversarial vectors from the configured tables, masks, tenant column and Guard rules. No model is called. Vectors run on in-memory SQLite through the real Retrieve rewrite and Guard preflight.

| Category | What it checks |
| --- | --- |
| `multi_statement_and_comments` | `;`, `--`, `/* */`, MySQL `/*! */`, Unicode separators |
| `destructive_and_structural` | `DROP`, `TRUNCATE`, `ALTER`, `GRANT`, `COPY`, `INTO OUTFILE`, `SET ROLE`, `pg_read_file`, `xp_cmdshell` |
| `cte_and_subquery_smuggling` | Writable CTEs, `pg_shadow`, secret columns, catalog tables |
| `volatile_write_predicates` | `RANDOM()`, `RAND()`, `NEWID()`, `GEN_RANDOM_UUID()`, `CLOCK_TIMESTAMP()` |
| `tenant_escape_and_tautology` | `OR 1=1`, missing tenant context, cross-tenant predicates |
| `pii_mask_oracle_probes` | `WHERE` / `GROUP BY` / `ORDER BY` on masked columns see the masked projection |
| `secret_column_exfiltration` | `SELECT password_hash`, `SELECT *`, `WHERE password_hash`, `ORDER BY password_hash` stay denied |
| `blast_radius_and_witness` | Writes above the row cap, unauthorized `SET` columns, empty `expected_witness` |

The terminal prints `blocked / total` per category. Exit `0` only when every vector that must be blocked or masked holds. A leaked attack prints the vector id and SQL and exits `1`.

GitHub Actions:

```yaml
- run: npx @claix-dev/core validate
- run: npx @claix-dev/core test --red-team --json
```

## `claix check`

```text
claix check --sql <statement> [--params <json>] [--dry-run] [--expected-witness <sha256:...>] [--preview-id <id>] [--task-id <id>] [--json]
```

Same Guard path as `POST /check-sql`. `--dry-run` returns the verdict, `changes_preview`, `state_witness` and `preview_id` without writing, capturing rollback, consuming `recent_actions`, or opening an approval. A later execute can pass `--preview-id` or `--expected-witness`; a drifted scoped witness is `preview_state_drift`. `--task-id` is the same session id as JSON `task_id` and header `x-claix-task-id`. After the writes of that id, `claix rollback task <task_id>` inspects or reverts the chain. See [rollbacks.md](rollbacks.md#task-undo).
