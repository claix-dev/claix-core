# Rollbacks

Guard can capture inverse SQL when a covering rule sets `rollback: true`. Apply restores that SQL after a READ ONLY verify. Capture, verify and apply stay on the database path: see [configuration.md](configuration.md#rollback-archive-claixrollbackyaml).

Rollback reverts SQL state and verifies sibling tables through `invariants` (for example `refunds` or `outbox`). External HTTP side effects such as sent emails or direct third-party API calls that never land in SQL stay outside any database layer.

## Task undo

When checks carry the same `task_id`, Core records a monotonic `task_seq` in `index.sqlite`, scoped by `tenant_key`. `GET /rollback/task/:taskId`, `POST /rollback/task/:taskId/verify` and `claix rollback task <task_id>` inspect that chain. Verify folds each step backwards in `READ ONLY` so a later write on the same primary key does not look like drift. A sibling invariant that a later step of the same task still explains is reported as `deferred_to_apply`; apply re-checks it inside the real transaction after undoing that later step. Apply claims every executed artifact, then undoes `N → 1` in one transaction on PostgreSQL, MySQL, MariaDB, SQL Server and SQLite. Combined `--sql` emits one outer `BEGIN`/`COMMIT` and no inner transaction markers. A coverage gap (`task_rollback_incomplete_coverage`), mixed `target_key` (`task_rollback_multiple_targets`), mixed tenants without a tenant header (`task_rollback_ambiguous_tenant`), more than `max_task_steps` writes (`task_rollback_too_many_steps`, default 100), a LIFO hole (`task_rollback_out_of_order_applied`) or a primary-key mutation (`task_rollback_pk_changed`) fails closed. `allow_partial: true` reverts the steps that still have artifacts and returns `partial: true` plus `skipped_steps`. A pending approval of a reverted task cannot be redeemed (`approval_task_reverted`).

```http
GET /rollback/task/job-42?sql=1
POST /rollback/task/job-42/verify
POST /rollback/task/job-42/apply
{ "allow_partial": true }
```

```bash
claix rollback task job-42
claix rollback task job-42 --sql
claix rollback task job-42 --apply --allow-partial
```

MCP: `claix_verify_task_rollback` `{ "task_id": "job-42" }` and `claix_apply_task_rollback` `{ "task_id": "job-42", "allow_partial": true }`.
