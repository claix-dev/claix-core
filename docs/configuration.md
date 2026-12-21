# Configuration

Copy `.env.example` or run `claix init`. `NAME_FILE` wins over `NAME`, so a Docker secret overrides a plain value.

| Variable | Purpose |
| --- | --- |
| `CLAIX_API_KEY` / `_FILE` | API auth, at least 16 characters. `x-api-key` or `Authorization: Bearer`. |
| `CLAIX_BIND`, `CLAIX_PORT` | Listen address. `127.0.0.1` by default, `0.0.0.0` in the image. |
| `CLAIX_CONFIG_DIR` | YAML root. Default `./claix`. |
| `CLAIX_DATA_DIR` | `traces.jsonl` and relative `rollback.dir`. Default `./data`. |
| `CLAIX_TRACES`, `CLAIX_LOG_LEVEL` | Tracing, and `debug` / `info` / `warn`. |
| `CLAIX_DB_ENGINE` | `postgres`, `mysql`, `mariadb`, `sqlserver`, or `sqlite`. |
| `CLAIX_DB_HOST`, `PORT`, `NAME`, `USER` | The database agents read. Not used for SQLite. |
| `CLAIX_DB_PASSWORD` / `_FILE` | Not used for SQLite. |
| `CLAIX_DB_PATH` | SQLite file. Preflight, Retrieve, and rollback verify open it read-only. `execute_on_allow` and rollback apply use a separate write handle. |
| `CLAIX_DB_SCHEMA` | Schema for unqualified table names. Default `public`, `CLAIX_DB_NAME`, `dbo`, or `main`. |
| `CLAIX_DB_SSL` | `require`, `verify-full`, or `disable` (localhost and compose service names only). SQL Server cannot use `disable`. |
| `CLAIX_DB_SSL_CA` | CA bundle for `verify-full`. |
| `CLAIX_ALLOW_PRIVATE_DB` | Default `true`. |
| `CLAIX_ALLOW_DB_METADATA_IP` | Default `false`. Blocks link-local metadata addresses. |
| `USER_LLM_KEY` / `_FILE` | Optional. Required only for questions, reasoned answers, `/guards/author`, and `/data-map`. |
| `USER_LLM_MODEL`, `USER_LLM_BASE_URL`, `USER_LLM_PROVIDER` | Override the detected provider. `sk-ant-` is Anthropic, `AIza` is Gemini, `sk-` is OpenAI. |

`CLAIX_GUARD_UNMATCHED` is accepted so older env files still boot. It does not change a decision. A statement is allowed only when a permission covers it, which is the same rule Claix Cloud uses.

Use a read-only database role unless a guard sets `execute_on_allow: true` or `rollback.yaml` sets `allow_apply: true`. In those cases `claix_agent` needs the matching `INSERT` / `UPDATE` / `DELETE` privileges, plus the inverse privileges for apply (for example `DELETE` to undo an `INSERT`). MySQL and MariaDB apply runs the stored CAS `INSERT` / `UPDATE` / `DELETE` in one transaction and does not need `CREATE ROUTINE` or `ALTER ROUTINE`. Capture on those engines still needs `PROCESS` and `TRIGGER` so rollback can read InnoDB metadata. Preflight stays READ ONLY. SQL Server and SQLite go through the same row checker as PostgreSQL and MySQL. SQL Server needs TLS. SQLite is `CLAIX_DB_PATH` to a file on this machine. `CLAIX_DB_SCHEMA` chooses the schema name in guards and routes.

```text
claix init              .env and a claix/ skeleton
claix serve             HTTP server (the CLI default; the image default is mcp)
claix mcp               MCP on stdin/stdout
claix validate          config plus the live schema
claix rollback list     saved rollback scripts
claix rollback show <id>
claix rollback verify <id>
claix rollback apply <id> --yes
claix rollback rm|prune|clear
claix version
```

## Rollback archive (`claix/rollback.yaml`)

When a guard has `rollback: true`, an allowed check captures reverse SQL before the write runs. With `execute_on_allow: true`, Core runs that write after capture.

| Field | Default | Purpose |
| --- | --- | --- |
| `enabled` | `true` | Global kill switch for capture. |
| `dir` | `.claix/rollbacks` | Gzip SQL + `index.sqlite`. Relative paths resolve under `CLAIX_DATA_DIR`; absolute paths are kept. |
| `max_rows` | `500` | Hard cap per statement. |
| `retention_days` | `7` | Auto-prune age. |
| `max_storage_mb` | `100` | Auto-prune size (FIFO). |
| `webhook.mode` | `local` | `local`, `local_and_push`, or `push_only`. |
| `webhook.url` | — | HTTPS endpoint (or `http://localhost…`). |
| `webhook.secret_env` | `CLAIX_ROLLBACK_WEBHOOK_SECRET` | HMAC signing secret from the environment. |
| `allow_apply` | `false` | Enables `POST /rollback/:id/apply` and MCP `claix_rollback_apply`. CLI still requires `--yes`. |

`push_only` does not keep a local copy: if the webhook does not return 2xx, Guard denies the write and does not open the write transaction. `local_and_push` stores locally and still POSTs; a webhook failure is logged and the check stays allowed.

Apply first verifies in a READ ONLY session. It runs only when verify reports `ready_to_revert`. `write_not_applied` and `drifted` refuse the restore. Two concurrent applies on the same `decision_id` cannot both run: the index claims `execution_status = applying`. A crash leaves that claim recoverable after 60 seconds. A failed apply does not set `applied_at`, so the restore can be retried after the missing privilege is granted. A successful apply sets `applied_at`; a second apply returns `rollback_already_applied`.

If `execute_on_allow` captured a rollback and the write then failed, the `.sql.gz` stays and `index.sqlite` marks `execution_status = not_applied`. Verify then reports `write_not_applied`.

The POST body includes `decision_id` / `log_id` (same UUID as `traces.jsonl`), `rollback_sql`, `operation`, `table`, `sha256`, `statement_hash`, `expected_row_count`, `pks_hash`, `tenant` and `actor`. Headers: `X-Claix-Event`, `X-Claix-Timestamp`, `X-Claix-Signature: sha256=…`.

A guard with `rollback: true` uses `rollback_scope: strict` by default: combining it with `allow_cascade` or `allow_triggers` is a config error (`rollback_incompatible_with_side_effects`). Set `rollback_scope: rows_only` to capture only the parent rows and mark that scope in the SQL header, `index.sqlite` and the webhook.

Redeeming a `needs_approval` `decision_id` captures Rollback again on the re-preflight. If capture fails, the redeem is denied.

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/health` | No API key |
| `GET` | `/status` | What is configured. No secrets. |
| `POST` | `/check-sql` | `{ sql, params?, decision_id? }`. Returns `executed`. |
| `POST` | `/rollback/:id/apply` | Requires `allow_apply: true`. Verifies, then applies. |
| `POST` | `/retrieve/<agent>` | A route, questions, or both |
| `POST` | `/guards/author` | Needs a model key |
| `POST` | `/data-map` | Needs a model key |
| `POST` | `/mcp` | JSON-RPC |

Tag `vX.Y.Z` to publish `ghcr.io/claix-dev/claix-core` and `@claix-dev/core`.
