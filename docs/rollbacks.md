# Rollbacks

Guard can capture inverse SQL when a covering rule sets `rollback: true`. Apply restores that SQL after a READ ONLY verify. Capture, verify and apply stay on the database path: see [configuration.md](configuration.md#rollback-archive-claixrollbackyaml).

Rollback reverts SQL state and verifies sibling tables through `invariants` (for example `refunds` or `outbox`). External HTTP side effects such as sent emails or direct third-party API calls that never land in SQL stay outside any database layer.
