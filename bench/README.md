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
| Claix Guard execute + rollback capture | `execute_on_allow` write: READ COMMITTED recheck, `.sql.gz` persisted, then PK CAS |
| Claix Rollback verify + apply | `READ ONLY` drift probe, then CAS revert of the captured write |
| Claix Guard execute + concurrent UI `updated_at` | Same execute path while a second connection updates `updated_at` every 5–10 ms |
| UI `updated_at` writer during Claix execute | Latency of that second connection's `UPDATE … SET updated_at` |

Catalog cache stores table metadata plus inbound FK, trigger and rewrite-rule side effects. Live row reads still hit the database on every call.

Measured on Windows x64, 12th Gen Intel Core i7-1255U, Node v24.18.1, PostgreSQL 17.12, 10,000 rows, 1,000 iterations:

| Operation | Iterations | p50 (ms) | p95 (ms) | p99 (ms) | Net Overhead (p50 / p95) |
| --- | ---: | ---: | ---: | ---: | --- |
| Direct SELECT | 1000 | 3.19 | 4.95 | 6.24 | — |
| Claix Retrieve | 1000 | 6.83 | 9.49 | 13.17 | 3.64 / 4.55 |
| Direct UPDATE (txn) | 1000 | 5.67 | 9.94 | 12.52 | — |
| Claix Guard allow (cold cache) | 1000 | 38.73 | 64.58 | 83.34 | 33.06 / 54.64 |
| Claix Guard allow (warm cache) | 1000 | 16.31 | 20.93 | 25.08 | 10.64 / 11.00 |
| Claix Guard deny (blast radius) | 1000 | 7.51 | 9.74 | 11.19 | 1.84 / -0.19 |
| Claix Guard execute + rollback capture | 1000 | 27.57 | 33.03 | 38.20 | 21.90 / 23.09 |
| Claix Rollback verify + apply | 1000 | 15.65 | 19.49 | 23.13 | — |
| Claix Guard execute + concurrent UI `updated_at` | 1000 | 28.13 | 35.53 | 40.81 | 22.46 / 25.59 |
| UI `updated_at` writer during Claix execute | 2921 | 2.00 | 3.23 | 4.41 | — |

On that run, `execute + rollback capture` was 27.57 ms p50 and `rollback verify + apply` was 15.65 ms p50. The concurrent UI `updated_at` writer stayed at 2.00 ms p50; the scoped witness ignores `updated_at`, so that writer did not stall for seconds.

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
