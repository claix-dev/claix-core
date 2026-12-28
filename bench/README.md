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
| Direct SELECT | 1000 | 2.63 | 4.06 | 5.00 | — |
| Claix Retrieve | 1000 | 2.84 | 6.73 | 8.67 | 0.21 / 2.68 |
| Direct UPDATE (txn) | 1000 | 2.45 | 4.09 | 6.04 | — |
| Claix Guard allow (cold cache) | 1000 | 21.88 | 27.45 | 33.60 | 19.44 / 23.35 |
| Claix Guard allow (warm cache) | 1000 | 11.55 | 15.05 | 19.17 | 9.11 / 10.96 |
| Claix Guard deny (blast radius) | 1000 | 5.10 | 7.43 | 9.43 | 2.66 / 3.34 |
| Claix Guard execute + rollback capture | 1000 | 19.92 | 26.96 | 32.73 | 17.47 / 22.87 |
| Claix Rollback verify + apply | 1000 | 11.63 | 15.05 | 20.34 | — |
| Claix Guard execute + concurrent UI `updated_at` | 1000 | 20.33 | 26.17 | 31.61 | 17.89 / 22.08 |
| UI `updated_at` writer during Claix execute | 2266 | 1.57 | 2.69 | 3.91 | — |

On that run, `execute + rollback capture` was 19.92 ms p50 and `rollback verify + apply` was 11.63 ms p50. The concurrent UI `updated_at` writer stayed at 1.57 ms p50; the scoped witness ignores `updated_at`, so that writer did not stall for seconds.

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
