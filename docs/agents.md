# Agents, routes, and scope

Retrieve answers reads. An agent is one file, `claix/agents/<name>.yaml`, and callers use `POST /retrieve/<name>`.

Scope is deterministic isolation for a portal, a customer slice, or a role (a VIP portal, support versus finance). It is not a signed `tenant_id` per request, and it is not one YAML file per end user of a large SaaS. That request-scoped tenant is a hosted Claix / later Core concern.

`scope` is injected into every query, fixed routes and model SQL alike. The quickstart agent `acme-portal` only sees `customer_id = 1`, so another customer's order comes back as zero rows.

```yaml
display_name: Acme customer portal
routes: [order-status, orders]
response_mode: raw
scope:
  rules:
    - tables: [orders]
      any_of:
        - customer_id: 1
    - tables: [customers]
      any_of:
        - id: 1
```

`response_mode` is `raw` (return rows) or `reasoned` (type the answer with your model). Legacy YAML values `bruto` / `razonada` still load as aliases.

## Routes

Fixed routes bind `:name` placeholders as literals.

```yaml
description: One order's status, amount, and customer name.
fixed_sql: |
  select o.id, o.status, o.amount, c.name as customer
  from orders o join customers c on c.id = o.customer_id
  where o.id = :order_id
fixed_variables:
  - name: order_id
    description: Order id.
```

Open routes list the tables and columns the model may use. The proposed statement must be one `SELECT`. It is checked, limited to 100 rows, and run read-only. Fixed routes are tried first.

## Calling an agent

| Body | Model key | What comes back |
| --- | --- | --- |
| `{ "route", "variables" }` on a raw agent | Not used | `{ route, rows, truncated, trace_id }` |
| `{ "question" }`, an open route, or reasoned | `USER_LLM_KEY` required | One answer per question, up to 5 |

`"explain": true` adds the SQL. `call_limit` caps calls per period. `status: paused` takes the agent out of service. Guard stays one policy for the whole deployment: every `claix/guards/*.yaml` applies to every `POST /check-sql`.
