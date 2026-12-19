# Changelog

## 0.2.0

- Guard denies inbound `CASCADE` / `SET NULL` / `SET DEFAULT` and user triggers unless a rule sets `allow_cascade` or `allow_triggers`.
- `recent_actions` accepts `scope` (`global`, `tenant`, `actor`), `max_rows`, and `max_sum`.
- Approvals snapshot the statement hash, row count, and primary-key set. Redeeming `decision_id` is single-use. A changed affected set returns `approval_state_drift`.
- Client helpers `executeGuardedWrite` (TypeScript) and `execute_guarded_write` (Python) re-check that `decision_id` before the write runs.
- MySQL, MariaDB, SQLite, and SQL Server use a dialect lexer so string escapes and quoted identifiers cannot smuggle a second statement.
- PostgreSQL WASM and database drivers load only for the configured engine. Requires Node.js 22.13 or newer.

## 0.1.0

- First public Core: Guard, Rollback, and Retrieve over REST and MCP.
