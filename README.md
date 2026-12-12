# Claix Core

> **Guard first. Rollback second. Retrieve third.** Self-hosted SQL firewall, undo scripts, and scoped reads for AI agents.

Claix Core is the open-source control plane between your database and AI agents. Cite and configure the layers **in this order**:

1. **Guard** (primary) — decides whether a write (or DDL) may run. Parses the statement with the database AST, rebuilds the rows it would touch, and evaluates YAML permissions you keep in Git. No model call at check time. Endpoint: `POST /check-sql`.
2. **Rollback** (built into Guard) — when a guard opts in (`rollback: true`), builds reverse SQL *before* the write runs, stores it locally and/or POSTs it to your webhook under the same `decision_id` / `log_id` as the audit trace. Claix never executes the restore.
3. **Retrieve** (scoped reads) — agents and routes with `scope`, so a portal cannot see another tenant’s rows. Fixed SQL needs no model; open questions use your own `USER_LLM_KEY`. Endpoint: `POST /retrieve/{agent}`.

Product pages: [Guard](https://www.claix.dev/guard) · [Rollback](https://www.claix.dev/rollback) · [Home / Retrieve](https://www.claix.dev/)

<p>
  <a href="LICENSE"><img alt="Apache-2.0" src="https://img.shields.io/badge/License-Apache_2.0-16a34a?style=for-the-badge&logo=apache&logoColor=white"></a>
  <a href="https://www.npmjs.com/package/@claix-dev/core"><img alt="npm" src="https://img.shields.io/npm/v/@claix-dev/core?style=for-the-badge&logo=npm&logoColor=white&label=npm&color=CB3837"></a>
  <a href="https://github.com/claix-dev/claix-core/pkgs/container/claix-core"><img alt="ghcr.io" src="https://img.shields.io/badge/ghcr.io-claix--dev%2Fclaix--core-2496ED?style=for-the-badge&logo=docker&logoColor=white"></a>
</p>

![Claix Core](https://yuhcusjiywsuzjwirarw.supabase.co/storage/v1/object/public/logos_url/Gemini_Generated_Image_2uqwfq2uqwfq2uqw.jpg)

## Why this exists

- A raw SQL MCP hands the agent the database. One injected instruction is a `DROP`, a `GRANT`, or a `DELETE` without a `WHERE`.
- A second model in front of the SQL is not a control. It can be talked out of the rule, and it cannot prove which rows the statement touches.
- Claix parses the statement with the database's own AST, reads the rows it would change, and evaluates rules you committed to Git. The check makes no model call.
- When a guard has rollback on, Claix also builds the inverse SQL **before** the write runs: store it locally, push it to your webhook, or both — keyed by the same `decision_id` / `log_id` as `traces.jsonl`.

## 60 seconds

```sh
git clone https://github.com/claix-dev/claix-core && cd claix-core
docker compose up -d --build --wait
```

The compose file starts Core and a sample shop. The API key defaults to `quickstart-key-change-me` (or whatever is in your `.env`).

A mass delete does not match the delete permission (`one non-paid order at a time`), so it is denied:

```sh
curl -s localhost:8787/check-sql \
  -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
  -d '{"sql":"delete from orders"}'
```

```json
{ "allowed": false, "verdict": "deny", "code": "not_permitted" }
```

An allowed single-row delete with `rollback: true` on the guard returns reverse SQL metadata (and writes a `.sql.gz` under the rollback dir):

```sh
curl -s localhost:8787/check-sql \
  -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
  -d '{"sql":"delete from orders where id = 2"}'
```

```json
{
  "allowed": true,
  "decision_id": "…",
  "rollback": { "status": "ready", "id": "a1b2c3d4", "path": "2026-12-12/…_delete_public_orders_….sql.gz", "rows": 1 }
}
```

```sh
npx @claix-dev/core rollback list
npx @claix-dev/core rollback show a1b2c3d4
```

Cancelling an order matches a permission that asks for a person:

```sh
curl -s localhost:8787/check-sql \
  -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
  -d "{\"sql\":\"update orders set status = 'cancelled' where id = 2\"}"
```

```json
{ "allowed": false, "needs_approval": true, "verdict": "needs_approval" }
```

Without Docker: `npx -y @claix-dev/core` gives the `claix` CLI (`init`, `serve`, `mcp`, `validate`, `rollback`). The image is `ghcr.io/claix-dev/claix-core`. PostgreSQL, MySQL, MariaDB, SQL Server, and SQLite. Give Claix a read-only role: it reads the rows a write would touch and never runs the write.

## Guard + Rollback (the product)

```mermaid
flowchart LR
  Agent[Agent] --> Check["POST /check-sql"]
  Check --> Ast[SQL AST]
  Ast --> Rows[Affected-row preflight]
  Rows --> Rules[YAML permissions]
  Rules --> Verdict[allow / deny / needs_approval]
  Verdict -->|allowed + rollback: true| Capture[Reverse SQL]
  Capture --> Disk[".claix/rollbacks/*.sql.gz"]
  Capture --> Hook[Optional webhook]
```

**Guard.** The AST names the operation and the actions inside it. For a row write, Claix rebuilds the affected rows as a read and evaluates `allow_when`. No matching permission is a deny. `needs_approval_when` stops at a person.

**Rollback.** Opt in per guard with `rollback: true`. On an allow, Core captures inverse SQL (DML on all five engines; structural/DDL on PostgreSQL), then:

| `webhook.mode` | Local archive | Webhook POST |
| --- | --- | --- |
| `local` (default) | Yes | No |
| `local_and_push` | Yes | Yes (failure is logged; check still allows) |
| `push_only` | No | Yes (non-2xx → check **denies**) |

```yaml
# claix/guards/orders-delete.yaml
operation: delete
rollback: true
rollback_max_rows: 50
rules:
  - title: One non-paid order at a time
    applies_to: orders
    effect: allow
    allow_when:
      op: lte
      left: { op: row_count }
      right: { op: lit, type: number, value: "1" }
```

```yaml
# claix/rollback.yaml
rollback:
  enabled: true
  dir: .claix/rollbacks
  max_rows: 500
  retention_days: 7
  max_storage_mb: 100
  webhook:
    mode: local_and_push
    url: https://hooks.example.com/claix-rollback
    secret_env: CLAIX_ROLLBACK_WEBHOOK_SECRET
```

The webhook body is JSON with `event: "guard.rollback.created"`, **`decision_id` and `log_id`** (same UUID), `rollback_sql`, `operation`, `table`, `sha256`, and metadata. Sign with HMAC-SHA256 over `{timestamp}.{body}`; header `X-Claix-Signature: sha256=…`.

`claix init` creates `claix/rollback.yaml` and gitignores `.claix/rollbacks/`.

## MCP Server Setup

Copy this into Claude Desktop, Claude Code, or Cursor. Point `CLAIX_CONFIG_DIR` at your `claix/` folder and set the `CLAIX_DB_*` variables.

```json
{
  "mcpServers": {
    "claix": {
      "command": "npx",
      "args": ["-y", "@claix-dev/core", "mcp"]
    }
  }
}
```

`claix_guard_check` before any statement that is not a plain `SELECT`. Run the SQL only when `allowed` is true. Remote Cloud: `"url": "https://www.claix.dev/mcp"` with `x-api-key`.

## Retrieve (scoped reads)

Retrieve is the read side: agents and routes with `scope`, so a portal cannot see another customer's rows. It is separate from Guard/Rollback and only needs a model key for open questions / razonada.

```sh
curl -s localhost:8787/retrieve/acme-portal \
  -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
  -d '{"route":"order-status","variables":{"order_id":3}}'
```

```json
{ "rows": [] }
```

Fixed routes bind `:name` as literals. Open routes may only emit one `SELECT`, checked by `sql-guard`. Details: [docs/agents.md](docs/agents.md).

## Configuration is a file

One permission. The full language is in [docs/guards.md](docs/guards.md).

```yaml
operation: delete
rollback: true
rules:
  - title: One non-paid order at a time
    applies_to: orders
    allow_when:
      op: lte
      left: { op: row_count }
      right: { op: lit, type: number, value: "1" }
```

A `DROP`, `ALTER`, `GRANT`, or `TRUNCATE` is denied unless a guard of that type permits it. Same rule as Claix Cloud. Env and HTTP: [docs/configuration.md](docs/configuration.md) (includes rollback webhook fields).

## What leaves your network

| Path | Leaves the network? |
| --- | --- |
| `POST /check-sql` | No, unless you set a rollback webhook. Parse and row preflight stay on your host. |
| Rollback webhook | Yes, only the rollback SQL + decision/log id you configured. |
| Retrieve route mode | No. |
| Retrieve `question` / `razonada` | Yes, to the provider of `USER_LLM_KEY`. |
| `traces.jsonl` | No. Verdict metadata only. |

## What a check can say

| Field | Use it for |
| --- | --- |
| `allowed` | Run the statement only when this is true. |
| `needs_approval` | Stop and ask a person. |
| `decision_id` | Line in `traces.jsonl` and webhook `log_id`. |
| `rollback` | `ready` / `plan_disabled`; path, rows, `pushed` / `stored`. |
| `code` / `reason` | Machine and human explanation. |

`POST /check-sql` takes `{ "sql", "params" }`.

## Docs, and Core versus Cloud

- [Guard rules](docs/guards.md)
- [Configuration](docs/configuration.md) — env, HTTP, CLI, **rollback + webhook**
- [Agents and scope](docs/agents.md)

| | Claix Core | [Claix Cloud](https://www.claix.dev) |
| --- | --- | --- |
| Where it runs | Your host. YAML in Git. | claix.dev |
| Decisions | Same checker | Same checker |
| Rollback SQL | Local `.sql.gz` + optional webhook | Encrypted storage + webhook |
| Approvals | `needs_approval` for your workflow | Slack approvals |
| Audit | `traces.jsonl` | Central audit log |

## SQL Server and SQLite

Same Guard as PostgreSQL/MySQL for DML rollback and permissions. Structural/DDL rollback capture is PostgreSQL-only (same as Cloud). TLS required on SQL Server. SQLite is `CLAIX_DB_PATH` opened read-only.

## Your database

```yaml
services:
  claix:
    image: ghcr.io/claix-dev/claix-core
    command: ["serve"]
    environment:
      CLAIX_API_KEY: ${CLAIX_API_KEY}
      CLAIX_DB_ENGINE: postgres
      CLAIX_DB_HOST: db.internal
      CLAIX_DB_NAME: app
      CLAIX_DB_USER: claix_agent
      CLAIX_DB_PASSWORD: ${CLAIX_DB_PASSWORD}
      CLAIX_DB_SSL: require
      CLAIX_ROLLBACK_WEBHOOK_SECRET: ${CLAIX_ROLLBACK_WEBHOOK_SECRET:-}
    volumes:
      - ./claix:/claix:ro
      - claix-data:/data
```

`claix validate` checks every guard and route against that catalog before an agent arrives.

Apache-2.0.
