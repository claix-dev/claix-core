# Configuration

Copy `.env.example` or run `claix init`. `NAME_FILE` wins over `NAME`, so a Docker secret overrides a plain value.

| Variable | Purpose |
| --- | --- |
| `CLAIX_API_KEY` / `_FILE` | API auth, at least 16 characters. `x-api-key` or `Authorization: Bearer`. |
| `CLAIX_BIND`, `CLAIX_PORT` | Listen address. `127.0.0.1` by default, `0.0.0.0` in the image. |
| `CLAIX_CONFIG_DIR` | YAML root. Default `./claix`. |
| `CLAIX_DATA_DIR` | `traces.jsonl`. Default `./data`. |
| `CLAIX_TRACES`, `CLAIX_LOG_LEVEL` | Tracing, and `debug` / `info` / `warn`. |
| `CLAIX_DB_ENGINE` | `postgres`, `mysql`, `mariadb`, `sqlserver`, or `sqlite`. |
| `CLAIX_DB_HOST`, `PORT`, `NAME`, `USER` | The database agents read. Not used for SQLite. |
| `CLAIX_DB_PASSWORD` / `_FILE` | Not used for SQLite. |
| `CLAIX_DB_PATH` | SQLite file. Claix opens it read-only. |
| `CLAIX_DB_SCHEMA` | Schema for unqualified table names. Default `public`, `CLAIX_DB_NAME`, `dbo`, or `main`. |
| `CLAIX_DB_SSL` | `require`, `verify-full`, or `disable` (localhost and compose service names only). SQL Server cannot use `disable`. |
| `CLAIX_DB_SSL_CA` | CA bundle for `verify-full`. |
| `CLAIX_ALLOW_PRIVATE_DB` | Default `true`. |
| `CLAIX_ALLOW_DB_METADATA_IP` | Default `false`. Blocks link-local metadata addresses. |
| `USER_LLM_KEY` / `_FILE` | Optional. Required only for questions, razonada, `/guards/author`, and `/data-map`. |
| `USER_LLM_MODEL`, `USER_LLM_BASE_URL`, `USER_LLM_PROVIDER` | Override the detected provider. `sk-ant-` is Anthropic, `AIza` is Gemini, `sk-` is OpenAI. |

`CLAIX_GUARD_UNMATCHED` is accepted so older env files still boot. It does not change a decision. A statement is allowed only when a permission covers it, which is the same rule Claix Cloud uses.

Use a read-only database role. Claix reads rows to evaluate a write. It never runs the write. SQL Server and SQLite go through the same row checker as PostgreSQL and MySQL. SQL Server needs TLS. SQLite is `CLAIX_DB_PATH` to a file on this machine. `CLAIX_DB_SCHEMA` chooses the schema name in guards and routes.

```text
claix init       .env and a claix/ skeleton
claix serve      HTTP server (the CLI default; the image default is mcp)
claix mcp        MCP on stdin/stdout
claix validate   config plus the live schema
claix version
```

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/health` | No API key |
| `GET` | `/status` | What is configured. No secrets. |
| `POST` | `/check-sql` | `{ sql, params? }` |
| `POST` | `/retrieve/<agent>` | A route, questions, or both |
| `POST` | `/guards/author` | Needs a model key |
| `POST` | `/data-map` | Needs a model key |
| `POST` | `/mcp` | JSON-RPC |

Tag `vX.Y.Z` to publish `ghcr.io/claix-dev/claix-core` and `@claix-dev/core`.
