# Rollbacks

Guard can capture inverse SQL when a covering rule sets `rollback: true`. Apply restores that SQL after a READ ONLY verify. Capture, verify and apply stay on the database path: see [configuration.md](configuration.md#rollback-archive-claixrollbackyaml).

Rollback reverts SQL state and verifies sibling tables through `invariants` (for example `refunds` or `outbox`). External HTTP side effects such as sent emails or direct third-party API calls that never land in SQL stay outside any database layer.

## Task undo

When checks carry the same `task_id`, Core records a monotonic `task_seq` in `index.sqlite`. `GET /rollback/task/:taskId`, `POST /rollback/task/:taskId/verify` and `claix rollback task <task_id>` inspect that chain. Verify folds each step backwards in `READ ONLY` so a later write on the same primary key does not look like drift. Apply claims every executed artifact, then undoes `N → 1` in one transaction on PostgreSQL, MySQL, MariaDB, SQL Server and SQLite. A coverage gap (`task_rollback_incomplete_coverage`) or mixed `target_key` (`task_rollback_multiple_targets`) fails closed unless the operator passes `allow_partial: true`.
