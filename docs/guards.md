# Guard rules

Guards are YAML files under `claix/guards/<name>.yaml`. You write them by hand (or have a coding agent write them from this page), or you draft them with `POST /guards/author`. Both produce the same files. Enforcement reads the files. The checker never calls a model.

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

| Construct | Role |
| --- | --- |
| `col` (`new` / `old`) | Incoming or current row |
| `lit` | `number`, `text`, `boolean`, `timestamp` |
| Comparisons | `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `like`, `is_null` |
| Logic | `and`, `or`, `not` |
| `changed`, `written` | Update: column modified or set |
| `exists`, `count`, `agg` | Related rows |
| `row_count`, `batch`, `recent_actions` | Batch size and rate. `recent_actions` accepts optional `scope` (`global`, `tenant`, `actor`), `max_rows`, and `max_sum`. |
| `allow_cascade`, `allow_triggers` | Opt in to inbound `CASCADE` / `SET NULL` / `SET DEFAULT` and user triggers. Default is deny. |
| `rollback`, `rollback_scope` | Guard-level. `rollback: true` captures reverse SQL on allow, including after a `needs_approval` redeem. `rollback_scope` is `strict` (default) or `rows_only`. `strict` rejects `allow_cascade` / `allow_triggers` on the same guard. |

Unqualified tables resolve to `public` (Postgres), `dbo` (SQL Server), `main` (SQLite), or `CLAIX_DB_NAME` (MySQL/MariaDB). Set `CLAIX_DB_SCHEMA` to use another schema, such as `sales` or `app`. `on_unknown: deny` is the safe default when a value is NULL. `claix validate` checks every rule against the live catalog.

SQL Server and SQLite use the same checker as PostgreSQL and MySQL. A permission for `delete` or `update` opens a read-only session, builds the rows the statement would change, and evaluates the rules. The write itself is never executed. On SQLite, `CLAIX_DB_SCHEMA` is the name in your YAML; the file is always queried as `main`.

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

`POST /guards/author` with `"save": true` writes the YAML and the server reloads it. `"save": false` (the default) only returns the draft.

## What the checker returns

| `verdict` | Meaning |
| --- | --- |
| `allow` | A permission covers the statement. Your code may run it. |
| `deny` | It does not. `code` is `not_permitted`, `no_guards`, `rule_denied`, or a parse/shape code. |
| `needs_approval` | A permission covers it and asks for a person. `allowed` is false until that person acts. Re-check with the same `decision_id` before running it. If the affected rows changed, the verdict is `approval_state_drift`. |
| `expected_row_count` | On `allow`, the row count the write must affect. Your executor can `ROLLBACK` when the live count differs. |

Claix does not execute the statement and does not approve it for you. The caller does. Tenant headers `x-claix-tenant-conf` / `x-claix-tenant-vars` (and optional `claix/tenant.yaml`) bind Guard DML to the same out-of-band tenant as Retrieve. `x-claix-actor-id` scopes `recent_actions` when a rule asks for `scope: actor`.
