# Claix Core

**Let AI agents read and write your database only when your rules say so.**

Claix Core is a self-hosted HTTP server (one container or `npx @claix-dev/core`). You keep routes, agents, and guard rules as YAML in Git. Agents call **Guard** before any `INSERT`, `UPDATE`, or `DELETE`, and **Retrieve** for reads through fixed SQL or vetted `SELECT`s. Optional helpers draft rules and a schema data map using **your** model key (`USER_LLM_KEY`).

No Claix account, no metadata database, no hosted keys. Configuration is files; decisions go to `traces.jsonl` on disk.

| Install | Command |
| --- | --- |
| Docker | `docker pull ghcr.io/claix-dev/claix-core:latest` |
| npm | `npx -y @claix-dev/core@latest` → CLI `claix` |

**Engines:** PostgreSQL, MySQL, MariaDB (read-only role). **Protocols:** REST + MCP (`claix_retrieve_ask`, `claix_guard_check`).

---

## Quickstart (Docker)

```sh
git clone https://github.com/claix-dev/claix-core && cd claix-core
docker compose up -d --build --wait
```

A sample shop (`customers`, `orders`) and example guards load from [`examples/quickstart/claix`](examples/quickstart/claix/guards). API key in compose: `quickstart-key-change-me`.

**Guard** — deterministic, no model:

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
  "violations": [{ "rule_id": "orders-delete#one-at-a-time", "message": "Delete orders one at a time." }]
}
```

Also try: `delete from orders where id = 2` (allowed), `update orders set amount = 1 where id = 1` (denied on paid rows), `update orders set status = 'cancelled' where id = 2` (`needs_approval`).

**Retrieve** — fixed route, no model key:

```sh
curl -s localhost:8787/retrieve/shop \
  -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
  -d '{"route": "order-status", "variables": {"order_id": 3}}'
```

The scoped agent `acme-portal` returns no rows for order 3 (another tenant). With `CLAIX_GUARD_UNMATCHED=deny`, `DELETE` on `customers` (no guard file) is **denied**, not allowed.

Plain-language questions need `USER_LLM_KEY=sk-ant-... docker compose up -d` and `{"question": "How many open orders?"}`. Example agent `shop-summary` (`response_mode: razonada`) ships **paused** in the quickstart; remove `status: paused` and set a model key to try typed answers. **Razonada** sends row data to your model provider — only use when that is acceptable.

---

## Production setup

1. **Database role** — read-only `SELECT` on tables your guards and routes use:

   ```sql
   create role claix_agent login password '...';
   grant usage on schema public to claix_agent;
   grant select on all tables in schema public to claix_agent;
   ```

2. **Config + API key**

   ```sh
   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work ghcr.io/claix-dev/claix-core init
   ```

   Or Node 22+: `npx -y @claix-dev/core init`, then `claix validate` and `claix serve`.

   Creates `.env` (`CLAIX_API_KEY`) and `claix/{routes,agents,guards}/`.

3. Set `CLAIX_DB_*` in `.env`, add YAML, validate:

   ```sh
   docker run --rm --env-file .env -v "$PWD/claix:/claix:ro" ghcr.io/claix-dev/claix-core validate
   ```

4. Run:

   ```sh
   docker run -d --name claix -p 127.0.0.1:8787:8787 --env-file .env \
     -e CLAIX_BIND=0.0.0.0 -v "$PWD/claix:/claix:ro" -v claix-data:/data \
     ghcr.io/claix-dev/claix-core
   ```

   Read-only config mount: authoring endpoints return YAML with `saved: false`. For in-container saves, mount `claix` read-write and use `--user "$(id -u):$(id -g)"`.

Agents must call `POST /check-sql` before writes and run SQL only when `allowed` is true; when `needs_approval` is true, involve a person.

---

## Guards

Guards are **plain YAML files** you edit, version in Git, add, and remove yourself. `POST /guards/author` is an optional helper that drafts YAML; enforcement always comes from the files under `claix/guards/`, not from the model.

One file per guard: `claix/guards/<name>.yaml` (the file name is the id). Each guard handles one operation (`insert` | `update` | `delete`). Rules use a portable JSON predicate language (same document shape as hosted Claix products, so rules can move between deployments).

**How a write is decided**

1. Reads and session statements always pass.
2. If any rule uses `effect: allow` (permission mode), the write must match at least one active permission on that table or it gets `not_permitted` — same as hosted Claix.
3. Otherwise Claix evaluates deny rules on guards that watch the table and operation.
4. **Unwatched tables:** controlled by `CLAIX_GUARD_UNMATCHED`:
   - `deny` (recommended, quickstart default): no guard file for that table/operation → **denied** (`no_matching_guard`).
   - `allow`: unwatched tables pass (hosted default when a table has no guard file).
5. Unsupported SQL (DDL, multi-statement, writable CTEs, …) is **denied** whenever at least one guard exists.

Run `claix validate` after editing guards; changes load on the next request (no restart).

```yaml
description: New orders agents may place without a person.
operation: insert
rules:
  - title: Orders above 10000 need a person
    applies_to: orders
    deny_when:
      op: gt
      left: { op: col, row: new, column: amount }
      right: { op: lit, type: number, value: "10000" }
    deny_message: Orders above 10000 must be placed by a person.
```

| Construct | Role |
| --- | --- |
| `col` (`new` / `old`) | Column on the incoming or current row |
| `lit` | Constant (`number`, `text`, `boolean`, `timestamp`) |
| Comparisons | `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `like`, `is_null` |
| Logic | `and`, `or`, `not` |
| `changed`, `written` | Update: column is modified or set |
| `exists`, `count`, `agg` | Subqueries on related rows |
| `row_count`, `batch`, `recent_actions` | Batch size and rate limits |

Notable fields: `effect: allow` (permission / allowlist), `on_unknown`, `needs_approval_when`, `enabled: false`. Unqualified tables resolve to `public` (Postgres) or `CLAIX_DB_NAME` (MySQL/MariaDB).

---

## Retrieve

**Routes** (`claix/routes/<name>.yaml`) define what may be read.

*Fixed* — template with `:name` placeholders (bound as literals, not inside strings):

```yaml
description: One order's status, amount and customer name.
fixed_sql: |
  select o.id, o.status, o.amount, c.name as customer
  from orders o join customers c on c.id = o.customer_id
  where o.id = :order_id
fixed_variables:
  - name: order_id
    description: Order id.
trigger_questions:
  - What is the status of order 42?
```

*Open* — allowed tables/columns; the model proposes a single `SELECT`, validated before run (max 100 rows, 5s timeout, read-only transaction).

```yaml
kind: open
description: Orders and customers.
tables:
  - name: orders
    columns: [id, customer_id, amount, status, created_at]
  - name: customers
    columns: [id, name, country]
```

**Agents** (`claix/agents/<name>.yaml`) bind routes, `response_mode` (`bruto` | `razonada`), optional `call_limit`, and optional **scope** (row filters on every table in every query):

```yaml
description: Support desk read access.
business_prompt: Small hardware shop support.
routes: [order-status, orders]
response_mode: bruto
call_limit: { period: day, limit: 500 }
scope:
  rules:
    - tables: [orders]
      any_of: [{ customer_id: 1 }]
```

| Request | `USER_LLM_KEY` | Response |
| --- | --- | --- |
| `{ "route", "variables" }` (bruto) | Not used | `{ route, rows, truncated, trace_id }` |
| `{ "question" }` or open / razonada | Required | `{ user_ask, … answers …, trace_id }` (one entry per question) |
| Up to 5 `questions` | Required | Answered in order |

Fixed routes are matched first. Open SQL gets up to 3 attempts with rejection feedback. `"explain": true` adds route, SQL, and row counts.

---

## Authoring & data map

With `USER_LLM_KEY` set:

- **`POST /guards/author`** — plain-language draft or edit; rules validated against schema; `"save": true` writes YAML and hot-reloads config (default `save: false`).
- **`POST /data-map`** — builds `claix/data-map.yaml` (`format_version: 1`) from the live catalog (no row data). Approved/user descriptions are kept on regenerate. Used by authoring and open Retrieve.

---

## MCP

HTTP: `POST /mcp` with `Authorization: Bearer <CLAIX_API_KEY>`.

```json
{
  "mcpServers": {
    "claix": {
      "type": "http",
      "url": "http://localhost:8787/mcp",
      "headers": { "Authorization": "Bearer <CLAIX_API_KEY>" }
    }
  }
}
```

Stdio: `claix mcp` (or `docker run ... ghcr.io/claix-dev/claix-core mcp`).

Tools: `claix_retrieve_ask`, `claix_guard_check`.

---

## HTTP API

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/health` | No API key |
| `GET` | `/status` | Config summary, never secrets |
| `POST` | `/check-sql` | `{ sql, params? }` |
| `POST` | `/retrieve/<agent>` | Route, questions, or both |
| `POST` | `/guards/author` | Needs model key |
| `POST` | `/data-map` | Needs model key |
| `POST` | `/mcp` | JSON-RPC |

Errors: `{ "error": "<code>", "message": "..." }` — e.g. `user_llm_key_required`, `database_not_configured`, `call_limit_reached`.

---

## Environment

| Variable | Purpose |
| --- | --- |
| `CLAIX_API_KEY` / `_FILE` | API auth (≥16 chars) |
| `CLAIX_BIND`, `CLAIX_PORT` | Listen address (`127.0.0.1` default; `0.0.0.0` in image) |
| `CLAIX_CONFIG_DIR`, `CLAIX_DATA_DIR` | YAML config; `traces.jsonl` |
| `CLAIX_TRACES`, `CLAIX_LOG_LEVEL` | Tracing and logs |
| `CLAIX_GUARD_UNMATCHED` | `allow` (hosted parity) or `deny` (fail-closed; quickstart uses `deny`) |
| `CLAIX_DB_ENGINE` | `postgres`, `mysql`, `mariadb` |
| `CLAIX_DB_HOST`, `PORT`, `NAME`, `USER` | Customer database |
| `CLAIX_DB_PASSWORD` / `_FILE` | |
| `CLAIX_DB_SSL` | `require` \| `verify-full` \| `disable` (disable only for localhost/compose) |
| `CLAIX_DB_SSL_CA` | CA for `verify-full` |
| `CLAIX_ALLOW_PRIVATE_DB` | Default `true` |
| `CLAIX_ALLOW_DB_METADATA_IP` | Default `false` (blocks link-local metadata endpoints) |
| `USER_LLM_KEY` / `_FILE` | Optional; required only for model-backed endpoints |
| `USER_LLM_MODEL` | Overrides provider default |
| `USER_LLM_BASE_URL` | OpenAI-compatible proxy (Ollama, LiteLLM, …); requires `USER_LLM_MODEL` |
| `USER_LLM_PROVIDER` | `anthropic` \| `gemini` \| `openai` if prefix is ambiguous |

Provider detection: `sk-ant-` → Anthropic, `AIza` → Gemini, `sk-` → OpenAI. Server boots without DB or model key; guarded checks need a configured database.

---

## CLI

```text
claix init        .env + claix/ skeleton
claix serve       HTTP server (default)
claix mcp         MCP on stdin/stdout
claix validate    Config + live schema checks
claix version
```

---

## Traces

Append-only `traces.jsonl`: verdict, operation, table, row counts, latency — no SQL text, parameters, questions, or row payloads at `info`.

---

## Releases

Tag `vX.Y.Z` matching `package.json` and `src/version.ts` publishes:

- `ghcr.io/claix-dev/claix-core` (linux/amd64, arm64)
- npm `@claix-dev/core`

---

## Development

```sh
npm ci && npm run check    # typecheck + tests (PGlite)
npm run dev                # tsx src/cli.ts serve
```

Set `CLAIX_E2E=1` and `CLAIX_DB_*` for `test/e2e.test.ts` (CI: Postgres 17, MySQL 8.4, MariaDB 11).

---

## License

Apache-2.0