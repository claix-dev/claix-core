# Rollbacks

Guard can capture inverse SQL when a covering rule sets `rollback: true`. Apply restores that SQL after a READ ONLY verify. Capture, verify and apply stay on the database path: see [configuration.md](configuration.md#rollback-archive-claixrollbackyaml). Session-level undo for one agent task is [Task undo](#task-undo): a shared `task_id` records each executed write, and Core can fold or revert that chain `N → 1`.

Rollback reverts SQL state and verifies sibling tables through `invariants` (for example `refunds` or `outbox`). External HTTP side effects such as sent emails or direct third-party API calls that never land in SQL stay outside any database layer.

## Capture

A covering guard with `rollback: true` captures inverse SQL on allow, including after a `needs_approval` redeem. Check-only allow reads the rows in the READ ONLY preflight. Managed `execute_on_allow` re-reads inside the write transaction, persists the `.sql.gz` and `index.sqlite` row, then runs the CAS DML. A disk failure rolls the SQL transaction back. Managed DDL synthesizes the inverse, seals `CatalogWitness`, persists the artifact, then runs on `resolveDdlTarget()`. MySQL and MariaDB DDL use a write-ahead pending artifact because those engines implicit-commit DDL. A failed MySQL/MariaDB DDL marks that artifact `not_applied`.

The check response `rollback` object is `ready` or `plan_disabled`, with `id`, `path`, `rows`, `stored` and `pushed`. Schema artifacts also store `scope: "schema"` and `rollback_fidelity`. Defaults, webhook modes and `allow_apply` live in [configuration.md](configuration.md#rollback-archive-claixrollbackyaml).

## DML verify and apply

```http
GET /rollback/<id>
POST /rollback/<id>/verify
POST /rollback/<id>/apply
```

```bash
claix rollback list
claix rollback show <id>
claix rollback verify <id>
claix rollback apply <id> --yes
```

`GET /rollback/:id` returns safe metadata and the inverse SQL when the archive is intact. `verify` re-reads the captured rows in a READ ONLY session and reports `ready_to_revert`, `write_not_applied` or `drifted`. HTTP and MCP `apply` require `rollback.allow_apply: true`. Host CLI apply needs `--yes` and does not require that flag. Apply claims the `decision_id` as `applying`, verifies again, then restores. A crash leaves that claim recoverable after 60 seconds. A failed apply does not set `applied_at`. A second apply is `rollback_already_applied`.

Apply needs a verified pre-image: `rollback_preimage_unverified` unless Core itself ran the write (`execute_on_allow`) and stored the proof. MySQL and MariaDB DML apply execute the stored CAS DML; they do not create the procedure kept in the `.sql.gz` for manual review, and they do not need `CREATE ROUTINE` or `ALTER ROUTINE`.

MCP: `claix_verify_rollback` `{ "id": "<id>" }` and `claix_apply_rollback` `{ "id": "<id>" }`. HTTP and MCP accept a runtime or admin key.

## Task undo

Session-level undo groups the writes of one agent task and restores them together.

1. The check carries `task_id` in the JSON body, header `x-claix-task-id`, CLI `--task-id`, or MCP `task_id`. A `recent_actions` rule with `scope: task` requires that id (`missing_task_id` otherwise).
2. After an executed write, Core records `task_seq` in `index.sqlite` under `(task_id, tenant_key, task_seq)`. A deny, a `dry_run`, or a pending unredeemed `needs_approval` does not add a step. A write that ran without a rollback artifact is stored as a coverage gap.
3. `GET /rollback/task/:taskId` returns the manifest. `?sql=1` adds the combined reverse script. `POST /rollback/task/:taskId/verify` folds the chain backwards in `READ ONLY`, so a later write on the same primary key is not treated as drift. `claix rollback task <task_id>` prints the manifest and then runs that same READ ONLY verify.
4. `POST /rollback/task/:taskId/apply`, `claix rollback task <task_id> --apply`, or MCP `claix_apply_task_rollback` claims every pending executed artifact (`execution_status = applying`) and undoes `N → 1`. DML-only tasks stay on the primary DSN in one transaction. A task with any `scope: "schema"` step runs on one dedicated `resolveDdlTarget()` connection. PostgreSQL, SQL Server and SQLite keep one `BEGIN` / `COMMIT`. MySQL and MariaDB mixed tasks use `execution_model: "compensating_saga"` and resume from the failed step. Combined `--sql` emits one outer `BEGIN` / `COMMIT` and no inner transaction markers.

Tenant isolation: a caller with tenant headers sees only that `tenant_key`. An operator call without tenant headers fails closed with `task_rollback_ambiguous_tenant` when the same `task_id` string exists for two tenants. Guessing another tenant's `task_id` returns `404 task_rollback_not_found` when the caller is scoped.

Fail-closed answers:

| Code | When |
| --- | --- |
| `task_rollback_incomplete_coverage` | A recorded write has no applicable rollback artifact. |
| `task_rollback_multiple_targets` | The task wrote to more than one database target. |
| `task_rollback_too_many_steps` | The task has more writes than `max_task_steps` (default 100). Core answers before reading `.sql.gz` files. |
| `task_rollback_out_of_order_applied` | An earlier step was applied while a later step is still executed. |
| `task_rollback_pk_changed` | A step changed a primary key. |
| `task_rollback_already_applied` | Every executed step was already applied. |
| `rollback_apply_in_progress` | A task apply or a single-step apply already claimed a step. |

If a later step of the same task still explains a sibling invariant, READ ONLY verify reports that invariant as `deferred_to_apply`. Apply re-checks it inside the real transaction after undoing the later step.

`allow_partial: true` (HTTP body, CLI `--allow-partial`, MCP `allow_partial`) skips the coverage-gap refusal, reverts the steps that still have artifacts in `N → 1` order, and returns `partial: true` plus `skipped_steps`. A CAS failure still rolls the whole transaction back.

A pending approval stores the `task_id`. After that task has an applied rollback, redeeming the old `decision_id` is `approval_task_reverted`.

`max_capture_bytes` (default 32 MiB) still caps each statement's captured rows and SQL.

```http
GET /rollback/task/job-42?sql=1
POST /rollback/task/job-42/verify
POST /rollback/task/job-42/apply
{ "allow_partial": true }
```

```bash
claix check --sql "update orders set status = 'cancelled' where id = 101" --task-id job-42
claix rollback task job-42
claix rollback task job-42 --sql
claix rollback task job-42 --apply --allow-partial
```

When `rls_bridge` is on, verify and apply restore the `principal_id` and `claims` stored on the artifact if the operator omits `--principal-id`. A different `--principal-id` is `rollback_principal_mismatch`. User B cannot apply User A's artifact or task.

MCP: `claix_verify_task_rollback` `{ "task_id": "job-42" }` and `claix_apply_task_rollback` `{ "task_id": "job-42", "allow_partial": true, "allow_lossy": false }`. HTTP and MCP task apply accept a runtime or admin key and require `rollback.allow_apply: true`.

## Managed schema rollback

A managed DDL write stores `scope: "schema"`, `rollback_fidelity` (`full` restores captured rows, `schema_only` restores structure), `pre_catalog_witness` and `post_catalog_witness`. `POST /rollback/:id/verify` recomputes the live `CatalogWitness` on `resolveDdlTarget()` in `READ ONLY`. Drift is `rollback_schema_drifted`. New rows on a table the inverse would drop, or new values on a column the inverse would drop, are `rollback_schema_data_present` unless `allow_lossy` is true. Apply runs `statements[]` with `lock_timeout_ms` and checks the catalog against `pre_catalog_witness`. Advisory DDL that Core did not execute stays `rollback_preimage_unverified`.

```http
POST /rollback/<id>/verify
POST /rollback/<id>/apply
{ "allow_lossy": true }
```

```bash
claix rollback verify <id>
claix rollback apply <id> --yes --allow-lossy
```

MCP: `claix_verify_rollback` `{ "id": "<id>" }` and `claix_apply_rollback` `{ "id": "<id>", "allow_lossy": true }`.
