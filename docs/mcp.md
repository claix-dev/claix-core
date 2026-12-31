# MCP tools

Claix speaks MCP JSON-RPC over stdio (`claix mcp`) and over HTTP (`POST /mcp`). HTTP is stateless: one JSON response per request, no SSE. `GET` and `DELETE` on `/mcp` answer `405`. A batch holds at most 20 messages. Protocols: `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`.

Stdio is the process the client launches. There is no HTTP key on that pipe; the client owns the process. Default stdio role is **runtime**: Core deletes `CLAIX_ADMIN_API_KEY` / `CLAIX_ADMIN_KEY` from the process so a local agent cannot read them. `claix mcp --admin` keeps those variables and lists authoring tools. `--admin` needs a distinct admin secret; otherwise the process exits `1`.

HTTP role comes from the API key. A runtime key can call runtime tools. Authoring tools stay hidden from `tools/list` on a runtime session. A direct `tools/call` of an authoring tool with a runtime key is `403 admin_key_required`.

Setup examples: [README](../README.md#mcp-server-setup). Env and headers: [configuration.md](configuration.md).

## Out-of-band context

Do not put tenant filters in tool arguments. The model must not choose the filter.

| Context | HTTP MCP | Stdio MCP |
| --- | --- | --- |
| Tenant vars | `x-claix-tenant-vars` | `CLAIX_TENANT_VARS` |
| Tenant conf | `x-claix-tenant-conf` | `CLAIX_TENANT_CONF` |
| Actor | `x-claix-actor-id` | `CLAIX_ACTOR_ID` |
| Task | `x-claix-task-id` (tool `task_id` wins when the header is absent) | `CLAIX_TASK_ID` |
| Principal | `x-claix-principal-id` or tool / body fields | `CLAIX_PRINCIPAL_ID` overrides tool fields |
| Agent | `x-claix-agent-id` or tool / body fields | `CLAIX_AGENT_ID` overrides tool fields |
| Signed identity | `x-claix-identity-token` or tool `identity_assertion` | same tool field |

## Runtime tools

These tools are listed for every runtime or admin session.

### `claix_retrieve_ask`

Scoped read through a Retrieve agent. Required: `agent`. Then either `route` + `variables`, or `question` / `questions` (at most 5). Optional: `format`, `explain`, `principal_id`, `agent_id`, `identity`, `identity_assertion`.

Raw agents return rows. Reasoned agents need a `format` per question: `string`, `int`, `boolean`, `date`, `timestamp`, `timestamptz`, `json`, `array:string`, `array:int`. The tool text starts with `UNTRUSTED_DATA: …`. The structured payload sets `untrusted_data: true`. Details: [retrieve.md](retrieve.md).

### `claix_guard_check`

Same path as `POST /check-sql`. Required: `sql`. Optional: `params`, `decision_id`, `dry_run`, `expected_witness`, `preview_id`, `task_id`, `principal_id`, `agent_id`, `identity`, `identity_assertion`.

When a covering guard sets `execute_on_allow`, an allow verdict also runs the approved DML or managed DDL and returns `executed: true`. Otherwise run the statement only when `allowed` is true. On `needs_approval`, a person approves the `decision_id`; the agent cannot. Combining `dry_run` with `decision_id` is `400`. Details: [guards.md](guards.md).

### `claix_preview_write`

READ ONLY preview of an `INSERT`, `UPDATE` or `DELETE`. Same preflight as `claix_guard_check` with `dry_run: true`. Returns the verdict, `expected_row_count`, `plan_summary`, a redacted `changes_preview`, `state_witness` and `preview_id`. Never writes, never captures rollback, never consumes `recent_actions`, and never opens an approval. To execute later, call `claix_guard_check` with the same `sql` / `params` and that `preview_id` or `expected_witness`.

### `claix_verify_rollback`

READ ONLY verify of one stored rollback. Required: `id` (decision id or 8-character short id). Optional: `allow_lossy`. Schema artifacts recompute `CatalogWitness` on `resolveDdlTarget()`.

### `claix_apply_rollback`

Apply one stored rollback after READ ONLY verify. Required: `id`. Optional: `allow_lossy`. Requires `rollback.allow_apply: true`. Schema apply runs on `resolveDdlTarget()`. Advisory DDL that Core did not execute stays `rollback_preimage_unverified`. Host CLI apply is separate and does not require that flag.

### `claix_verify_task_rollback`

READ ONLY chained verify of every executed write of one `task_id`, in reverse order. Required: `task_id`. Optional: `allow_lossy`, `allow_partial`. Does not apply SQL.

### `claix_apply_task_rollback`

Undo every executed write of one `task_id` in reverse order. Required: `task_id`. Optional: `allow_partial`, `allow_lossy`. Requires `rollback.allow_apply: true`. DML-only tasks stay on the primary DSN in one transaction. A task with any schema step runs on `resolveDdlTarget()`. Host CLI `claix rollback task --apply` does not require that flag. Details: [rollbacks.md](rollbacks.md#task-undo).

## Admin tools

Listed only for an admin HTTP key or `claix mcp --admin`.

| Tool | Arguments | What it does |
| --- | --- | --- |
| `claix_routes_list` | none | List Retrieve routes. |
| `claix_routes_upsert` | `name`, `yaml` | Validate and atomically write `routes/<name>.yaml`, then reload. Invalid YAML leaves the previous file. |
| `claix_routes_delete` | `name` | Delete the route and reload. |
| `claix_guards_list` | none | List Guard policies. |
| `claix_guards_upsert` | `name`, `yaml` | Validate and atomically write `guards/<name>.yaml`, then reload. |
| `claix_guards_delete` | `name` | Delete the guard and reload. |

`name` is 3–40 lowercase letters, digits and dashes. The YAML is checked with the same loader as `claix validate`. A live-schema failure restores the previous file.

Approvals stay on HTTP `/approvals` or `claix approvals`. MCP does not expose an approve tool, so an agent cannot approve its own write.
