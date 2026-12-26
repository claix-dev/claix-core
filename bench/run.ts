// Honest, reproducible latency bench: Direct SQL vs Claix Retrieve / Guard / Rollback.
// Measures the same machine, the same 10_000-row orders table, and reports p50/p95/p99.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { cpus, tmpdir } from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { parseArgs } from "node:util";
import postgres from "postgres";
import { defaultSchemaFor, loadConfig } from "../src/config/index.ts";
import { createContext, createLogger } from "../src/context.ts";
import { readEnv } from "../src/env.ts";
import { clearCatalogCache } from "../src/catalog/cache.ts";
import { closeAllTargets, enablePersistentPools } from "../src/db/target.ts";
import { closeRollbackStores } from "../src/guard/rollback/store.ts";
import { enforceScope } from "../src/retrieve/answer.ts";
import { runSelect } from "../src/retrieve/run.ts";
import { parseTenantConfValue, parseTenantVarsValue, resolveRuntimeScope } from "../src/retrieve/scope-resolve.ts";
import { validateSqliteRetrieveSql } from "../src/retrieve/sql-guard-sqlite.ts";
import { validateRetrieveSql } from "../src/retrieve/sql-guard.ts";
import { createApp } from "../src/server.ts";
import { Tracer } from "../src/trace.ts";
import type { AgentConfig } from "../src/config/agents.ts";
import type { RouteConfig } from "../src/config/routes.ts";

const API_KEY = "bench-key-0123456789abcdef";
const ADMIN_KEY = "bench-admin-key-0123456789abcdef";
const SCHEMA = "claix_bench";
const TENANTS = 50;
const PER_TENANT = 200;
const ROWS = TENANTS * PER_TENANT;
const DEFAULT_PG = "postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop";
const AGENT_PG = "postgres://claix_agent:claix_agent_dev@127.0.0.1:5432/shop";

type Sample = {
  operation: string;
  iterations: number;
  p50: number;
  p95: number;
  p99: number;
  mean: number;
  overheadP50: number | null;
  overheadP95: number | null;
};

type Engine = "postgres" | "sqlite";

type PgUrl = { host: string; port: number; database: string; user: string; password: string };

function parsePgUrl(raw: string): PgUrl {
  const url = new URL(raw);
  return {
    host: url.hostname,
    port: url.port ? Number(url.port) : 5432,
    database: decodeURIComponent(url.pathname.replace(/^\//, "") || "shop"),
    user: decodeURIComponent(url.username),
    password: decodeURIComponent(url.password),
  };
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const rank = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[rank];
}

function summarize(operation: string, samples: number[], baseline?: Sample): Sample {
  const sorted = samples.slice().sort((a, b) => a - b);
  const mean = samples.reduce((sum, value) => sum + value, 0) / samples.length;
  const p50 = percentile(sorted, 50);
  const p95 = percentile(sorted, 95);
  return {
    operation,
    iterations: samples.length,
    p50,
    p95,
    p99: percentile(sorted, 99),
    mean,
    overheadP50: baseline ? p50 - baseline.p50 : null,
    overheadP95: baseline ? p95 - baseline.p95 : null,
  };
}

function ms(ns: bigint): number {
  return Number(ns) / 1e6;
}

function fmt(value: number | null): string {
  return value === null ? "—" : value.toFixed(2);
}

async function timeMany(iterations: number, work: (i: number) => Promise<void>): Promise<number[]> {
  const samples: number[] = [];
  for (let i = 0; i < iterations; i += 1) {
    const start = process.hrtime.bigint();
    await work(i);
    samples.push(ms(process.hrtime.bigint() - start));
  }
  return samples;
}

function writeConfig(dir: string, executeOnAllow: boolean, table: string) {
  mkdirSync(path.join(dir, "routes"), { recursive: true });
  mkdirSync(path.join(dir, "agents"), { recursive: true });
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "tenant.yaml"), `
scope:
  rules:
    - tables: [${table}]
      any_of:
        - tenant_id: $tenant_id
`);
  writeFileSync(path.join(dir, "routes", "orders.yaml"), `
kind: open
description: Tenant orders.
tables:
  - name: ${table}
    columns: [id, tenant_id, status, amount, notes]
`);
  writeFileSync(path.join(dir, "agents", "portal.yaml"), `
display_name: Portal
routes: [orders]
response_mode: raw
scope_mode: dynamic
scope:
  rules:
    - tables: [${table}]
      any_of:
        - tenant_id: $tenant_id
`);
  writeFileSync(path.join(dir, "guards", "orders-update.yaml"), `
operation: update
rollback: true
execute_on_allow: ${executeOnAllow ? "true" : "false"}
rules:
  - id: pending-one
    title: One pending order at a time
    applies_to: ${table}
    effect: allow
    on_unknown: deny
    allow_when:
      op: and
      args:
        - { op: eq, left: { op: col, row: old, column: status }, right: { op: lit, type: text, value: pending } }
        - { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: Only a single pending order may be updated.
`);
  writeFileSync(path.join(dir, "rollback.yaml"), `
rollback:
  enabled: true
  dir: rollbacks
  max_rows: 50
  allow_apply: true
`);
}

function seedSql(engine: Engine): string {
  if (engine === "sqlite") {
    return `
      create table orders (
        id integer primary key,
        tenant_id integer not null,
        status text not null,
        amount numeric not null,
        notes text,
        updated_at text not null default 't0'
      );
      create index orders_tenant_status on orders (tenant_id, status);
    `;
  }
  return `
    drop schema if exists ${SCHEMA} cascade;
    create schema ${SCHEMA};
    create table ${SCHEMA}.orders (
      id integer primary key,
      tenant_id integer not null,
      status text not null,
      amount numeric(12,2) not null,
      notes text,
      updated_at text not null default 't0'
    );
    create index orders_tenant_status on ${SCHEMA}.orders (tenant_id, status);
  `;
}

function insertSql(engine: Engine): string {
  const table = engine === "sqlite" ? "orders" : `${SCHEMA}.orders`;
  return `insert into ${table} (id, tenant_id, status, amount, notes) values (?, ?, ?, ?, ?)`;
}

async function canConnect(url: string): Promise<boolean> {
  const sql = postgres(url, { max: 1, connect_timeout: 2, idle_timeout: 1, onnotice: () => {} });
  try {
    await sql`select 1`;
    return true;
  } catch {
    return false;
  } finally {
    await sql.end({ timeout: 1 }).catch(() => {});
  }
}

async function postgresVersion(url: string): Promise<string> {
  const sql = postgres(url, { max: 1, onnotice: () => {} });
  try {
    const rows = await sql`select version() as version`;
    return String(rows[0]?.version ?? "unknown");
  } finally {
    await sql.end({ timeout: 1 }).catch(() => {});
  }
}

function retrieveTable(engine: Engine): string {
  return engine === "sqlite" ? "main.orders" : `${SCHEMA}.orders`;
}

function retrieveSql(engine: Engine, orderId: number): string {
  return `select id, tenant_id, status, amount from ${retrieveTable(engine)} where id = ${orderId} or 1=1`;
}

function baselineReadSql(engine: Engine): string {
  const table = engine === "sqlite" ? "orders" : `${SCHEMA}.orders`;
  return engine === "sqlite"
    ? `select id, tenant_id, status, amount from ${table} where tenant_id = ? limit 100`
    : `select id, tenant_id, status, amount from ${table} where tenant_id = $1 limit 100`;
}

function baselineWriteSql(engine: Engine): string {
  const table = engine === "sqlite" ? "orders" : `${SCHEMA}.orders`;
  return engine === "sqlite"
    ? `update ${table} set notes = ? where id = ?`
    : `update ${table} set notes = $1 where id = $2`;
}

async function main() {
  const args = parseArgs({
    options: {
      "database-url": { type: "string" },
      "admin-url": { type: "string" },
      iterations: { type: "string" },
      warmup: { type: "string" },
      json: { type: "boolean" },
      sqlite: { type: "boolean" },
    },
    allowPositionals: false,
  });
  const iterations = Number(args.values.iterations ?? 1000);
  const warmup = Number(args.values.warmup ?? 50);
  if (!Number.isInteger(iterations) || iterations < 1) throw new Error("--iterations must be a positive integer");
  if (!Number.isInteger(warmup) || warmup < 0) throw new Error("--warmup must be an integer >= 0");

  const requested = args.values["database-url"] ?? process.env.CLAIX_BENCH_DATABASE_URL ?? DEFAULT_PG;
  const forceSqlite = args.values.sqlite === true;
  const postgresUp = !forceSqlite && await canConnect(requested);
  const engine: Engine = postgresUp ? "postgres" : "sqlite";
  const adminUrl = args.values["admin-url"] ?? requested;
  const agentUrl = postgresUp && await canConnect(AGENT_PG) ? AGENT_PG : adminUrl;

  const work = mkdtempSync(path.join(tmpdir(), "claix-bench-"));
  const checkConfigDir = path.join(work, "claix-check");
  const writeConfigDir = path.join(work, "claix-write");
  const dataDir = path.join(work, "data");
  mkdirSync(checkConfigDir, { recursive: true });
  mkdirSync(writeConfigDir, { recursive: true });
  mkdirSync(dataDir, { recursive: true });
  writeConfig(checkConfigDir, false, retrieveTable(engine));
  writeConfig(writeConfigDir, true, retrieveTable(engine));

  let pgAdmin: ReturnType<typeof postgres> | null = null;
  let pgDirect: ReturnType<typeof postgres> | null = null;
  let sqlite: DatabaseSync | null = null;
  const sqliteFile = path.join(work, "bench.sqlite");

  const cleanup = async () => {
    await closeAllTargets();
    closeRollbackStores();
    try {
      if (pgAdmin) await pgAdmin.unsafe(`drop schema if exists ${SCHEMA} cascade`);
    } catch {
      // Schema cleanup is best-effort after a failed seed.
    }
    await pgAdmin?.end({ timeout: 1 }).catch(() => {});
    await pgDirect?.end({ timeout: 1 }).catch(() => {});
    try {
      sqlite?.close();
    } catch {
      // Already closed.
    }
    try {
      rmSync(work, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    } catch {
      // Windows can keep WAL handles briefly after close.
    }
  };

  try {
    if (engine === "postgres") {
      pgAdmin = postgres(adminUrl, { max: 1, onnotice: () => {} });
      await pgAdmin.unsafe(seedSql("postgres"));
      await pgAdmin.unsafe(`
        insert into ${SCHEMA}.orders (id, tenant_id, status, amount, notes)
        select g.id,
          ((g.id - 1) / ${PER_TENANT}) + 1,
          case when ((g.id - 1) % ${PER_TENANT}) % 5 = 0 then 'paid' else 'pending' end,
          10 + (((g.id - 1) % ${PER_TENANT}) % 90),
          'note-' || g.id
        from generate_series(1, ${ROWS}) as g(id)
      `);
      try {
        await pgAdmin.unsafe(`grant usage on schema ${SCHEMA} to claix_agent`);
        await pgAdmin.unsafe(`grant select, insert, update, delete on all tables in schema ${SCHEMA} to claix_agent`);
      } catch {
        // Bench still runs when the URL is already the table owner.
      }
      pgDirect = postgres(agentUrl, { max: 1, onnotice: () => {} });
    } else {
      sqlite = new DatabaseSync(sqliteFile);
      sqlite.exec(seedSql("sqlite"));
      const stmt = sqlite.prepare(insertSql("sqlite"));
      sqlite.exec("begin");
      for (let tenant = 1; tenant <= TENANTS; tenant += 1) {
        for (let n = 0; n < PER_TENANT; n += 1) {
          const id = (tenant - 1) * PER_TENANT + n + 1;
          stmt.run(id, tenant, n % 5 === 0 ? "paid" : "pending", 10 + (n % 90), `note-${id}`);
        }
      }
      sqlite.exec("commit");
    }

    const dbVars = engine === "postgres"
      ? (() => {
        const parsed = parsePgUrl(agentUrl);
        return {
          CLAIX_DB_ENGINE: "postgres",
          CLAIX_DB_HOST: parsed.host,
          CLAIX_DB_PORT: String(parsed.port),
          CLAIX_DB_NAME: parsed.database,
          CLAIX_DB_USER: parsed.user,
          CLAIX_DB_PASSWORD: parsed.password,
          CLAIX_DB_SCHEMA: SCHEMA,
          CLAIX_DB_SSL: "disable",
        };
      })()
      : { CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: sqliteFile, CLAIX_DB_SCHEMA: "main" };

    const boot = (dir: string, tracesDir: string) => {
      const env = readEnv({
        CLAIX_API_KEY: API_KEY,
        CLAIX_ADMIN_KEY: ADMIN_KEY,
        CLAIX_CONFIG_DIR: dir,
        CLAIX_DATA_DIR: tracesDir,
        CLAIX_ALLOW_PRIVATE_DB: "true",
        ...dbVars,
      });
      const config = loadConfig(env.configDir, defaultSchemaFor(env.db));
      const log = createLogger("warn", () => {});
      const ctx = createContext(env, config, new Tracer(tracesDir, false, () => {}), log);
      const app = createApp(ctx);
      const tenant = { "x-claix-tenant-vars": JSON.stringify({ tenant_id: 1 }) };
      const call = async (route: string, body: unknown, key = API_KEY) => {
        const res = await app.request(route, {
          method: "POST",
          headers: { "content-type": "application/json", "x-api-key": key, ...tenant },
          body: JSON.stringify(body),
        });
        return { status: res.status, body: await res.json() as Record<string, unknown> };
      };
      return { env, config, ctx, app, call };
    };
    mkdirSync(path.join(dataDir, "check"), { recursive: true });
    mkdirSync(path.join(dataDir, "write"), { recursive: true });
    // Same live pool as `claix serve` / `claix mcp`: Direct SELECT already reuses one client.
    enablePersistentPools();
    const checkApp = boot(checkConfigDir, path.join(dataDir, "check"));
    const writeApp = boot(writeConfigDir, path.join(dataDir, "write"));
    const { config, ctx } = checkApp;
    const call = checkApp.call;

    const agent = config.agents.find((item) => item.name === "portal") as AgentConfig;
    const route = config.routes.find((item) => item.name === "orders") as RouteConfig;
    const scope = resolveRuntimeScope(agent, parseTenantConfValue(undefined, false), parseTenantVarsValue({ tenant_id: 1 }, true));
    if (scope === "tenant_not_allowed" || scope === "missing_tenant" || scope === "missing_var" || scope === "invalid" || !scope) {
      throw new Error(`tenant scope did not compile: ${String(scope)}`);
    }
    const scopedAgent: AgentConfig = { ...agent, scope };

    const retrieveOnce = async (orderId: number) => {
      const raw = retrieveSql(engine, orderId);
      const guardRoute = {
        label: route.name,
        tables: route.tables.map((table) => ({ name: table.name, columns: table.columns.map((column) => column.name) })),
      };
      const checked = engine === "sqlite" ? validateSqliteRetrieveSql(raw, guardRoute) : validateRetrieveSql(raw, guardRoute);
      if (!checked.ok) throw new Error(checked.reason);
      const scoped = enforceScope(checked.sql, scopedAgent, engine === "postgres" ? "postgres" : "sqlite", config.defaultSchema, route);
      if (!scoped.ok) throw new Error(scoped.reason);
      if (!ctx.target) throw new Error("database is not configured");
      const result = await runSelect(ctx.target, scoped.sql);
      if (result.rows.length === 0) throw new Error("Retrieve returned no rows");
      if (result.rows.some((row) => Number(row.tenant_id) !== 1)) {
        throw new Error("Retrieve leaked a row from another tenant");
      }
    };

    const pendingId = (i: number) => {
      // Tenant 1 ids 1..200. Seed marks n % 5 === 0 as paid, so those ids are 1, 6, 11, ...
      const pending = [2, 3, 4, 5, 7, 8, 9, 10];
      return pending[i % pending.length];
    };

    const directRead = async () => {
      if (engine === "postgres") await pgDirect!.unsafe(baselineReadSql("postgres"), [1]);
      else sqlite!.prepare(baselineReadSql("sqlite")).all(1);
    };
    const directWrite = async (i: number) => {
      const id = pendingId(i);
      if (engine === "postgres") {
        await pgDirect!.begin(async (tx) => {
          await tx.unsafe(baselineWriteSql("postgres"), [`bench-${i}`, id]);
        });
      } else {
        sqlite!.exec("begin");
        sqlite!.prepare(baselineWriteSql("sqlite")).run(`bench-${i}`, id);
        sqlite!.exec("commit");
      }
    };

    const ordersTable = engine === "sqlite" ? "orders" : `${SCHEMA}.orders`;
    const checkAllow = async (i: number) => {
      const res = await call("/check-sql", { sql: `update ${ordersTable} set notes = 'allow-${i}' where id = ${pendingId(i)}` });
      if (res.body.allowed !== true) throw new Error(`expected allow, got ${JSON.stringify(res.body)}`);
      if (res.body.executed === true) throw new Error("check-only Guard must not execute the write");
    };
    const checkDeny = async () => {
      const res = await call("/check-sql", { sql: `update ${ordersTable} set notes = 'blast' where tenant_id = 1 and status = 'pending'` });
      if (res.body.allowed !== false) throw new Error(`expected deny, got ${JSON.stringify(res.body)}`);
    };
    for (let i = 0; i < warmup; i += 1) {
      await directRead();
      await retrieveOnce(pendingId(i));
      await directWrite(i);
      await checkAllow(i);
      await checkDeny();
    }

    const readBase = summarize("Direct SELECT", await timeMany(iterations, directRead));
    const retrieve = summarize("Claix Retrieve", await timeMany(iterations, (i) => retrieveOnce(pendingId(i))), readBase);
    const writeBase = summarize("Direct UPDATE (txn)", await timeMany(iterations, directWrite));

    const cold = summarize("Claix Guard allow (cold cache)", await timeMany(iterations, async (i) => {
      clearCatalogCache();
      await checkAllow(i);
    }), writeBase);
    const warm = summarize("Claix Guard allow (warm cache)", await timeMany(iterations, checkAllow), writeBase);
    const deny = summarize("Claix Guard deny (blast radius)", await timeMany(iterations, checkDeny), writeBase);
    const cycle = summarize("Claix Guard execute + rollback capture", await timeMany(iterations, async (i) => {
      const written = await writeApp.call("/check-sql", { sql: `update ${ordersTable} set notes = 'cycle-${i}' where id = ${pendingId(i)}` });
      if (written.body.executed !== true) throw new Error(`expected execute, got ${JSON.stringify(written.body)}`);
    }), writeBase);
    const rollbackSamples: number[] = [];
    for (let i = 0; i < iterations; i += 1) {
      const written = await writeApp.call("/check-sql", { sql: `update ${ordersTable} set notes = 'rb-${i}' where id = ${pendingId(i)}` });
      if (written.body.executed !== true) throw new Error(`expected execute, got ${JSON.stringify(written.body)}`);
      const start = process.hrtime.bigint();
      const applied = await writeApp.call(`/rollback/${written.body.decision_id}/apply`, {}, ADMIN_KEY);
      rollbackSamples.push(ms(process.hrtime.bigint() - start));
      if (applied.body.status !== "applied") throw new Error(`expected rollback apply, got ${JSON.stringify(applied.body)}`);
    }
    const rollback = summarize("Claix Rollback verify + apply", rollbackSamples);

    let stopUi = false;
    const uiWaits: number[] = [];
    const uiWriter = (async () => {
      const ui = engine === "postgres"
        ? postgres(adminUrl, { max: 1, onnotice: () => {} })
        : null;
      try {
        while (!stopUi) {
          const id = pendingId(uiWaits.length);
          const start = process.hrtime.bigint();
          if (engine === "postgres") await ui!.unsafe(`update ${SCHEMA}.orders set updated_at = 'ui' where id = ${id}`);
          else sqlite!.prepare("update orders set updated_at = 'ui' where id = ?").run(id);
          uiWaits.push(ms(process.hrtime.bigint() - start));
          await new Promise((resolve) => setTimeout(resolve, 5 + (uiWaits.length % 6)));
        }
      } finally {
        await ui?.end({ timeout: 1 }).catch(() => {});
      }
    })();
    const contended = summarize("Claix Guard execute + concurrent UI updated_at", await timeMany(iterations, async (i) => {
      const written = await writeApp.call("/check-sql", { sql: `update ${ordersTable} set notes = 'ui-${i}' where id = ${pendingId(i)}` });
      if (written.body.executed !== true) throw new Error(`expected execute under UI writer, got ${JSON.stringify(written.body)}`);
    }), writeBase);
    stopUi = true;
    await uiWriter;
    const uiLatency = summarize("UI updated_at writer during Claix execute", uiWaits.length ? uiWaits : [0]);

    const rows = [readBase, retrieve, writeBase, cold, warm, deny, cycle, rollback, contended, uiLatency];
    const envInfo = {
      os: `${process.platform} ${process.arch}`,
      cpu: cpus()[0]?.model ?? "unknown",
      node: process.version,
      engine,
      postgres: engine === "postgres" ? await postgresVersion(adminUrl) : null,
      rows: ROWS,
      tenants: TENANTS,
      warmup,
      iterations,
    };

    if (args.values.json) {
      process.stdout.write(JSON.stringify({ env: envInfo, results: rows }, null, 2) + "\n");
    } else {
      process.stdout.write(`Claix bench\n`);
      process.stdout.write(`OS: ${envInfo.os}\nCPU: ${envInfo.cpu}\nNode: ${envInfo.node}\n`);
      process.stdout.write(`Engine: ${engine}${envInfo.postgres ? `\nPostgreSQL: ${envInfo.postgres}` : ""}\n`);
      process.stdout.write(`Rows: ${ROWS} (${TENANTS} tenants × ${PER_TENANT})\nWarmup: ${warmup}\nIterations: ${iterations}\n\n`);
      process.stdout.write("| Operation | Iterations | p50 (ms) | p95 (ms) | p99 (ms) | Net Overhead (p50 / p95) |\n");
      process.stdout.write("| --- | ---: | ---: | ---: | ---: | --- |\n");
      for (const row of rows) {
        const overhead = row.overheadP50 === null ? "—" : `${fmt(row.overheadP50)} / ${fmt(row.overheadP95)}`;
        process.stdout.write(`| ${row.operation} | ${row.iterations} | ${fmt(row.p50)} | ${fmt(row.p95)} | ${fmt(row.p99)} | ${overhead} |\n`);
      }
    }
    checkApp.ctx.approvals.close();
    writeApp.ctx.approvals.close();
  } finally {
    await cleanup();
  }
}

await main();
