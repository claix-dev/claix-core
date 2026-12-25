# Claix bench

Reproducible latency comparison between Direct SQL and Claix on the same machine.

## What it measures

The suite seeds **10,000** `orders` rows across **50** tenants (200 orders each), with `PRIMARY KEY (id)` and a composite index on `(tenant_id, status)`.

After a warmup it times each operation with `process.hrtime.bigint()` and reports **p50 / p95 / p99 / mean** in milliseconds, plus net overhead (`Claix − Direct`) at p50 and p95.

| Operation | What runs |
| --- | --- |
| Direct SELECT | Tenant-scoped `SELECT … WHERE tenant_id = $1 LIMIT 100` |
| Claix Retrieve | Allowlisted SELECT with `OR 1=1`, tenant subquery rewrite, column projection, then the same READ ONLY read |
| Direct UPDATE | Single-row `UPDATE` inside a transaction |
| Claix Guard allow (cold / warm cache) | Check-only `READ ONLY` preflight (`execute_on_allow: false`). Cold clears the catalog metadata cache before each call |
| Claix Guard deny | Same preflight; the statement would touch every pending row of the tenant and is denied by `row_count` |
| Claix Guard execute + rollback | `execute_on_allow` write (artifact persisted before `BEGIN`) plus `rollback apply` (`READ ONLY` drift probe and CAS revert) |

Catalog cache stores table metadata plus inbound FK, trigger and rewrite-rule side effects. Live row reads still hit the database on every call.

Measured on Windows x64, 12th Gen Intel Core i7-1255U, Node v24.18.1, PostgreSQL 17.12, 10,000 rows, 1,000 iterations (commit `42e6885`):

| Operation | Iterations | p50 (ms) | p95 (ms) | p99 (ms) | Net Overhead (p50 / p95) |
| --- | ---: | ---: | ---: | ---: | --- |
| Direct SELECT | 1000 | 1.02 | 2.74 | 3.27 | — |
| Claix Retrieve | 1000 | 4.47 | 7.30 | 10.54 | 3.45 / 4.56 |
| Direct UPDATE (txn) | 1000 | 2.21 | 4.39 | 5.41 | — |
| Claix Guard allow (cold cache) | 1000 | 32.08 | 38.07 | 52.63 | 29.87 / 33.67 |
| Claix Guard allow (warm cache) | 1000 | 22.54 | 36.79 | 50.46 | 20.34 / 32.39 |
| Claix Guard deny (blast radius) | 1000 | 10.68 | 13.40 | 19.75 | 8.48 / 9.01 |
| Claix Guard execute + rollback capture | 1000 | 41.87 | 51.84 | 72.38 | 39.66 / 47.44 |
| Claix Rollback verify + apply | 1000 | 21.61 | 25.18 | 36.76 | — |

Claix Retrieve, Guard and Rollback are timed with a live connection pool, the same condition as `claix serve` / `claix mcp`. Direct SELECT and Direct UPDATE reuse one client. One-shot CLI commands still open and close a connection per call.

## Run

PostgreSQL (Docker E2E defaults: `shop_owner` / `claix_agent` on `127.0.0.1:5432`):

```bash
npm run bench
npm run bench -- --database-url postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop
npm run bench -- --json
```

If Postgres is not reachable, the bench falls back to a local SQLite file. Force that mode with `--sqlite`.

Useful flags: `--iterations 1000`, `--warmup 50`, `--admin-url` when the seed role differs from `--database-url`.

The isolated schema `claix_bench` (Postgres) or the temporary SQLite file is always dropped in `finally`.

## Package

`bench/` is outside the published npm `files` list (`dist/cli.js`, `LICENSE`, `README.md`). Confirm with `npm pack --dry-run`.
