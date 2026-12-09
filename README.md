# Claix Core

Deterministic SQL firewall and scoped database access layer for AI agents — real Postgres/MySQL AST parsing, affected-row preflight checks, zero LLM calls at check time.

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
- Reads go through an agent file. `scope` is applied to every query, so a portal agent cannot see another customer's rows.

## 60 seconds

```sh
git clone https://github.com/claix-dev/claix-core && cd claix-core
docker compose up -d --build --wait
```

The compose file starts Core and a sample shop. The API key is `quickstart-key-change-me`.

A mass delete does not match the delete permission (`one non-paid order at a time`), so it is denied:

```sh
curl -s localhost:8787/check-sql \
  -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
  -d '{"sql":"delete from orders"}'
```

```json
{ "allowed": false, "verdict": "deny", "code": "not_permitted" }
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

`acme-portal` is scoped to customer 1. Order 3 belongs to someone else, so the route returns no rows:

```sh
curl -s localhost:8787/retrieve/acme-portal \
  -H "x-api-key: quickstart-key-change-me" -H "content-type: application/json" \
  -d '{"route":"order-status","variables":{"order_id":3}}'
```

```json
{ "rows": [] }
```

The same order against the unscoped `shop` agent returns the row (`Initech Labs`). The block is the scope, not the route.

Without Docker: `npx -y @claix-dev/core` gives the `claix` CLI (`init`, `serve`, `mcp`, `validate`). The image is `ghcr.io/claix-dev/claix-core` and starts `mcp` on stdio. Pass `serve` for the HTTP API, as the compose file does. PostgreSQL, MySQL, MariaDB, SQL Server, and SQLite. Give Claix a read-only role: it reads the rows a write would touch and never runs the write. Every engine uses the same Guard: insert, update, delete, and the structural permissions.

## MCP Server Setup

Copy this into Claude Desktop, Claude Code, or Cursor. It starts Core on your machine. Point `CLAIX_CONFIG_DIR` at your `claix/` folder and set the `CLAIX_DB_*` variables for PostgreSQL, MySQL, MariaDB, SQL Server, or SQLite.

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

`claix_guard_check` before any statement that is not a plain `SELECT` (insert, update, delete, truncate, alter, drop, create, grant, merge, routines). `claix_retrieve_ask` for reads. Run the SQL only when `allowed` is true.

Remote, Claix Cloud, if you do not want a local process: `"url": "https://www.claix.dev/mcp"` with your Cloud API key in the `x-api-key` header.

```json
{
  "mcpServers": {
    "claix": {
      "url": "https://www.claix.dev/mcp",
      "headers": { "x-api-key": "<YOUR_API_KEY>" }
    }
  }
}
```

## Architecture

Guard never calls a model. It parses, rebuilds the affected rows, and evaluates the YAML. Retrieve applies `scope`, then `sql-guard`, and only calls your model when the agent is asked a question.

```mermaid
flowchart LR
  Agent[Agent] --> Check["POST /check-sql"]
  Check --> Ast[SQL AST]
  Ast --> Rows[Affected-row preflight]
  Rows --> Rules[YAML permissions]
  Rules --> Verdict[allow, deny, or needs_approval]
  Agent --> Retrieve["POST /retrieve/agent"]
  Retrieve --> Scope[scope rewrite]
  Scope --> SqlGuard[sql-guard]
  SqlGuard --> Db[(Your database)]
  Retrieve -.->|question or razonada only| Llm[Your model key]
```

**Guard.** The AST names the operation (`insert`, `delete`, `drop`, `alter`, `grant_revoke`, …) and the actions inside it. For a row write, Claix rebuilds the affected rows as a read and evaluates `allow_when` against them. A permission that does not match is a deny. `needs_approval_when` stops at a person. `SET ROLE`, `COPY` to a file, and `CREATE EXTENSION` cannot be permitted at all.

**Retrieve.** A fixed route binds `:name` as a literal. An open route may only emit one `SELECT`, checked by `sql-guard` before it runs. `scope` is AND-ed onto both, on every table the agent can see.

## Configuration is a file

One permission and one scoped agent. The full language is in [docs/guards.md](docs/guards.md).

```yaml
operation: delete
rules:
  - title: One non-paid order at a time
    applies_to: orders
    allow_when:
      op: lte
      left: { op: row_count }
      right: { op: lit, type: number, value: "1" }
# claix/agents/acme-portal.yaml
routes: [order-status]
scope:
  rules:
    - tables: [orders]
      any_of: [{ customer_id: 1 }]
```

A `DROP`, `ALTER`, `GRANT`, or `TRUNCATE` is denied unless a guard of that type permits it. A `delete` guard does not permit a `drop`. Same rule as Claix Cloud. Write the files yourself, or `POST /guards/author` with your own `USER_LLM_KEY`. Both go through the same loader. [The rule language](docs/guards.md) lists every action, including the ones that stay denied until you name them (`CASCADE`, `disable_rls`, `grant_all`, `security_definer`).

Point the compose file at your database by dropping `sample-db` and setting `CLAIX_DB_*` ([configuration](docs/configuration.md)). Mount `./claix` read-only. Reload is the next request: edit the YAML, call `/check-sql` again.

```sh
curl -s localhost:8787/check-sql \
  -H "x-api-key: $CLAIX_API_KEY" -H "content-type: application/json" \
  -d '{"sql":"drop table orders"}'
```

With the quickstart guards loaded, that `DROP` is `not_permitted`. Add `claix/guards/orders-drop.yaml` with `operation: drop` and `actions: [table]` on `orders` if that migration is one you intend to allow.

## What leaves your network

| Path | Leaves the network? |
| --- | --- |
| `POST /check-sql` | No. Parse and row preflight stay on your host. No model call. |
| Retrieve, route mode (`bruto`) | No. SQL runs on your database. Rows stay there. |
| Retrieve, `question` or `razonada` | Yes. The question and the rows needed to answer it go to the provider of `USER_LLM_KEY`. |
| `traces.jsonl` | No. Verdict, operation, table, row count, latency. No SQL, parameters, questions, or row payloads. |
| `/guards/author`, `/data-map` | Yes, if you call them. The prompt and the catalog (no row data) go to your model. The checker does not. |

## What a check can say

| Field | Use it for |
| --- | --- |
| `allowed` | Run the statement only when this is true. |
| `needs_approval` | Stop and ask a person. `allowed` is false. |
| `verdict` | `allow`, `deny`, or `needs_approval`. |
| `code` | `not_permitted` (no permission covers it), `no_guards` (none configured), `rule_denied`, `session_system`. |
| `reason` | The sentence you show the agent. |
| `decision_id` | The line in `traces.jsonl`. |

`POST /check-sql` takes `{ "sql", "params" }`. Parameters are checked as values, not concatenated.

Operations the checker classifies, on Postgres and on MySQL:

| Kind | Examples |
| --- | --- |
| Rows | `INSERT`, `UPDATE`, `DELETE` |
| Schema | `TRUNCATE`, `ALTER`, `DROP`, `CREATE`, `SELECT INTO` |
| Access | RLS policies, `GRANT`, `REVOKE`, roles, users |
| Writes that hide | `MERGE`, `REPLACE`, `ON CONFLICT DO UPDATE` |
| Code | `CALL`, functions, procedures, triggers, `DO` |
| Locked | `SET ROLE`, `search_path`, `row_security = off`, `COPY` to a file, `LOCK`, `CREATE EXTENSION` |

A read (`SELECT`) and a transaction statement (`BEGIN`, `COMMIT`) pass on PostgreSQL, MySQL, and MariaDB. Everything else needs a permission. On SQL Server and SQLite only a plain `SELECT` passes. `BEGIN`, writes, and session changes are denied.

## Docs, and Core versus Cloud

- [Guard rules](docs/guards.md) — write permissions by hand, including `TRUNCATE`, `ALTER`, `DROP`, `CREATE`, RLS, grants, and routines.
- [Agents and scope](docs/agents.md) — routes, portals, and what scope does and does not do.
- [Configuration](docs/configuration.md) — environment, HTTP, CLI.

| | Claix Core | [Claix Cloud](https://www.claix.dev) |
| --- | --- | --- |
| Where it runs | Your host. YAML in Git. | claix.dev, per workspace |
| Decisions | Same checker: allow only what a permission covers | Same checker |
| Approvals | `needs_approval` for your own workflow | Slack approvals |
| Authoring | Files, or `POST /guards/author` | Visual policy UI |
| Tenancy | One deployment, one agent file per portal or role | Multi-workspace |
| Audit | Local `traces.jsonl` | Central audit log |
| Model keys | Yours, optional, never used by `/check-sql` | Hosted |

## A coding agent, end to end

Cursor, Claude Code, and Windsurf should call `claix_guard_check` before they apply a migration, and `claix_retrieve_ask` when they need to look at data.

1. The agent proposes `ALTER TABLE orders ADD COLUMN note text`.
2. Guard classifies it as `alter` / `add_column` on `orders`.
3. With only the quickstart delete permission loaded, nothing permits that action, so the verdict is deny.
4. You add a guard (by hand, or with `/guards/author`) that lists `add_column` on `orders`. The next check allows it.
5. `ALTER TABLE orders DISABLE ROW LEVEL SECURITY` stays denied until a rule names `disable_rls`. Omitting `actions` does not grant it.

That is the whole product: a perimeter you can read in Git, the same one Claix Cloud enforces.

## SQL Server and SQLite

Guard checks them the same way it checks PostgreSQL and MySQL: a plain `SELECT` is a read, and a write is allowed only when a permission covers that table and operation. The check runs a `SELECT` over the rows the write would touch. It never runs the write. Truncate, alter, drop, create, grant, merge, and routines use the same structural permissions.

Unqualified names resolve to `dbo` on SQL Server and `main` on SQLite. Set `CLAIX_DB_SCHEMA` when the tables live somewhere else (`sales`, `app`, `tenant`). On SQLite the file is still the `main` database; the setting is the name your guards and routes use.

SQL Server 2017 or newer, including Azure SQL when the product version is 12 or newer. Authentication is a SQL login. TLS is required (`require`, or `verify-full` with `CLAIX_DB_SSL_CA`). The usual port is 1433.

```text
CLAIX_DB_ENGINE=sqlserver
CLAIX_DB_HOST=sql.internal
CLAIX_DB_PORT=1433
CLAIX_DB_NAME=app
CLAIX_DB_USER=claix_agent
CLAIX_DB_PASSWORD=
CLAIX_DB_SSL=require
# CLAIX_DB_SCHEMA=sales
```

SQLite is a file on the machine that runs Core. There is no host, no port, and no `GRANT`. Claix opens it read-only.

```text
CLAIX_DB_ENGINE=sqlite
CLAIX_DB_PATH=/var/claix/shop.sqlite
# CLAIX_DB_SCHEMA=shop
```

## Your database

Replace the sample service. Keep the YAML mount. `disable` is only valid for localhost and compose hostnames.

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
    volumes:
      - ./claix:/claix:ro
```

`claix validate` checks every guard and every route against that catalog before an agent arrives.

Apache-2.0.
