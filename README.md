# Claix Core

Controlled database access for AI agents, self-hosted in one container.

- **Guard** decides whether a write an agent proposes (`INSERT`, `UPDATE`, `DELETE`) is allowed, denied, or needs a person, against rules you keep in YAML. The check is deterministic: no model is called, and Claix never runs the write. It reads the rows the statement would touch, as a read-only role, and evaluates your rules on them.
- **Retrieve** (next release) answers agent questions through routes and scopes you define.

No metadata database, no account. Configuration is a folder of YAML files you keep in Git; decisions are appended to a local `traces.jsonl`.

## Quickstart

```sh
git clone https://github.com/claix-dev/claix-core && cd claix-core
docker compose up -d --build --wait
```

This starts Claix next to a sample PostgreSQL shop (`customers`, `orders`) and loads the guards in [`examples/quickstart/claix/guards`](examples/quickstart/claix/guards). Ask whether an agent may run a write:

```sh
curl -s localhost:8787/check-sql \
  -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
  -d '{"sql": "delete from orders"}'
```

```json
{
  "allowed": false,
  "verdict": "deny",
  "code": "rule_denied",
  "reason": "Delete orders one at a time.",
  "operation": "delete",
  "table": "public.orders",
  "affected_rows": 4,
  "violations": [{ "rule_id": "orders-delete#one-at-a-time", "message": "Delete orders one at a time.", "...": "..." }]
}
```

Try `delete from orders where id = 2` (allowed), `update orders set amount = 1 where id = 1` (denied: paid orders keep their amount) or `update orders set status = 'cancelled' where id = 2` (`needs_approval`).

## Use it with your database

1. Create a read-only role. Claix needs `SELECT` on the tables your rules mention, nothing else.

   ```sql
   -- PostgreSQL
   create role claix_agent login password '...';
   grant usage on schema public to claix_agent;
   grant select on all tables in schema public to claix_agent;
   ```

2. Generate a config folder and an API key:

   ```sh
   npx claix-core init      # or: docker run --rm -v "$PWD:/work" -w /work ghcr.io/claix-dev/claix-core init
   ```

   This writes `.env` with a random `CLAIX_API_KEY` and creates `claix/routes`, `claix/agents` and `claix/guards`.

3. Fill in `CLAIX_DB_*` in `.env`, write guards (below), and check them against the live schema:

   ```sh
   claix validate
   ```

4. Run it:

   ```sh
   docker run -d --name claix -p 127.0.0.1:8787:8787 --env-file .env \
     -e CLAIX_BIND=0.0.0.0 -v "$PWD/claix:/claix:ro" -v claix-data:/data \
     ghcr.io/claix-dev/claix-core
   ```

Your agent calls `POST /check-sql` before every write and only runs it when `allowed` is `true`. With `needs_approval: true`, route it to a person.

## Guards

One file per guard in `claix/guards/<name>.yaml`. The file name is the guard id. A guard watches one operation; its rules apply to the tables in `applies_to`. Unqualified table names resolve to `public` on PostgreSQL and to `CLAIX_DB_NAME` on MySQL/MariaDB.

```yaml
description: New orders stay within what an agent may place on its own.
operation: insert            # insert | update | delete
rules:
  - id: max-amount           # optional, defaults to the position (1, 2, ...)
    title: Orders above 10000 are placed by a person
    applies_to: orders       # a table, a list of tables, or "*"
    deny_when:
      op: gt
      left: { op: col, row: new, column: amount }
      right: { op: lit, type: number, value: "10000" }   # numbers are strings, so they stay exact
    deny_message: Orders above 10000 must be placed by a person.
```

The rule language is the same JSON shape Claix Cloud stores, so rules move between the two unchanged. The main nodes:

| Node | Meaning |
| --- | --- |
| `col` (`row: new` / `old`) | A column of the row being written (`new`) or as it is now (`old`) |
| `lit` (`number`, `text`, `boolean`, `timestamp`) | A constant |
| `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `like`, `is_null` | Comparisons |
| `and`, `or`, `not` | Logic |
| `changed`, `written` | `UPDATE` only: the statement changes or sets a column |
| `exists`, `count`, `agg` over `from: { table, alias, where }` | Look up related rows, e.g. "the customer is blocked" |
| `row_count`, `batch` | How many rows the statement touches, sums over the batch |
| `recent_actions` | How many writes Guard allowed recently, for rate limits |

Other rule fields:

- `effect: allow` turns a rule into an allowlist. Then anything it does not cover is denied (`not_permitted`).
- `on_unknown: deny | allow` (default `deny`) decides what happens when a value cannot be known before the write runs, for example a column the statement leaves to a default.
- `needs_approval_when` together with `needs_approval_message` asks for a person instead of denying.
- `enabled: false` turns off a rule or a whole guard.

A table no guard watches is allowed (`no_matching_guard`). Statements Guard cannot reason about (DDL, `DO`, `COPY`, writable CTEs, several statements at once) are denied as soon as any guard exists.

## HTTP API

Every route except `/health` needs the API key as `x-api-key: <key>` or `Authorization: Bearer <key>`.

| Route | Purpose |
| --- | --- |
| `GET /health` | Liveness, no key needed |
| `GET /status` | What is configured: database, guards, traces. Never secrets |
| `POST /check-sql` | `{ "sql": "...", "params": [...] }`. Returns `allowed`, `needs_approval`, `verdict`, `code`, `reason`, `violations`, `decision_id` |

`params` binds `$1`, `$2`, ... on PostgreSQL and `?` on MySQL/MariaDB, exactly as your driver would.

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `CLAIX_API_KEY` / `CLAIX_API_KEY_FILE` | required | At least 16 characters |
| `CLAIX_BIND` | `127.0.0.1` (`0.0.0.0` in the image) | |
| `CLAIX_PORT` | `8787` | |
| `CLAIX_CONFIG_DIR` | `./claix` (`/claix` in the image) | |
| `CLAIX_DATA_DIR` | `./data` (`/data` in the image) | Holds `traces.jsonl` |
| `CLAIX_TRACES` | `true` | |
| `CLAIX_LOG_LEVEL` | `info` | `debug`, `info`, `warn` |
| `CLAIX_DB_ENGINE` | | `postgres`, `mysql`, `mariadb` |
| `CLAIX_DB_HOST`, `CLAIX_DB_PORT`, `CLAIX_DB_NAME`, `CLAIX_DB_USER` | | Port defaults to 5432 or 3306 |
| `CLAIX_DB_PASSWORD` / `CLAIX_DB_PASSWORD_FILE` | | |
| `CLAIX_DB_SSL` | `require` | `require` encrypts; `verify-full` also checks the certificate; `disable` only for localhost and compose service names |
| `CLAIX_DB_SSL_CA` | system store | CA file for `verify-full` |
| `CLAIX_ALLOW_PRIVATE_DB` | `true` | Allow private and loopback database addresses |
| `CLAIX_ALLOW_DB_METADATA_IP` | `false` | Cloud metadata addresses stay blocked unless set |
| `USER_LLM_KEY` / `USER_LLM_KEY_FILE` | | Optional, see below |
| `USER_LLM_BASE_URL`, `USER_LLM_MODEL` | | Optional, for Ollama, LiteLLM or another OpenAI-compatible endpoint |

The server starts without a database (Guard then denies any guarded write and says why) and without a model key. A key is only needed for features that call a model: open questions and reasoned answers in Retrieve, guard authoring from plain language, and data-map generation. The provider is detected from the key prefix: `sk-ant-` Anthropic, `AIza` Gemini, `sk-` OpenAI.

## Traces

Each decision is one line in `CLAIX_DATA_DIR/traces.jsonl` with its `decision_id`, verdict, code, operation, table, affected row count and latency. Traces never contain SQL text, parameters, row values or keys.

## CLI

```
claix init       Create .env (with a fresh CLAIX_API_KEY) and the claix/ config folders
claix serve      Start the HTTP server (default)
claix validate   Check config files, and every guard rule against the live database
claix version
```

## Development

```sh
npm ci
npm run check        # typecheck + tests (PGlite, no database needed)
npm run dev          # tsx src/cli.ts serve
```

End-to-end tests run against a real database when `CLAIX_E2E=1` and `CLAIX_DB_*` are set; CI runs them on PostgreSQL 17, MySQL 8.4 and MariaDB 11.

## License

Apache-2.0
