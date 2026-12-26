// Live MT1-MT6 for the current CLAIX_DB_ENGINE. Needs CLAIX_E2E=1 and CLAIX_E2E_WRITE=1.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { after } from "node:test";
import { clearCatalogCache } from "../../src/catalog/cache.ts";
import { e2eSchema, e2eSqlServer } from "../e2e-engine.ts";
import { testApp } from "../helpers.ts";
import { mssqlAdmin, mssqlHealthy } from "../mssql-admin.ts";

const enabled = process.env.CLAIX_E2E === "1" && process.env.CLAIX_E2E_WRITE === "1";
const db = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith("CLAIX_DB_")));
const engine = (process.env.CLAIX_DB_ENGINE ?? "postgres").toLowerCase();
const schema = e2eSchema();
const skipLive = !enabled || (e2eSqlServer && !mssqlHealthy());

function adminSql(sql: string) {
  const host = process.env.CLAIX_DB_HOST ?? "127.0.0.1";
  const port = process.env.CLAIX_DB_PORT ?? (engine === "postgres" ? "5432" : engine === "sqlserver" ? "1433" : engine === "mariadb" ? "3307" : "3306");
  if (engine === "postgres") {
    const attempts = [
      { cmd: "psql", args: ["-h", host, "-p", port, "-U", "shop_owner", "-d", "shop", "-v", "ON_ERROR_STOP=1", "-q", "-c", sql], env: { ...process.env, PGPASSWORD: "shop_owner_dev" } },
      { cmd: "docker", args: ["exec", "-e", "PGPASSWORD=shop_owner_dev", "claix-e2e-pg", "psql", "-U", "shop_owner", "-d", "shop", "-v", "ON_ERROR_STOP=1", "-q", "-c", sql] },
    ];
    for (const attempt of attempts) {
      try {
        execFileSync(attempt.cmd, attempt.args, { env: attempt.env, stdio: ["ignore", "pipe", "pipe"] });
        return;
      } catch { /* try the next client */ }
    }
    throw new Error(`postgres admin SQL failed: ${sql}`);
  }
  if (engine === "sqlserver") {
    mssqlAdmin(sql, "shop");
    return;
  }
  const client = engine === "mariadb" ? "mariadb" : "mysql";
  const container = engine === "mariadb" ? "claix-e2e-maria" : "claix-e2e-mysql";
  const attempts = [
    { cmd: client, args: ["-h", host, "-P", port, "-uroot", "-proot_dev", "shop", "-e", sql] },
    { cmd: "docker", args: ["exec", container, client, "-uroot", "-proot_dev", "shop", "-e", sql] },
  ];
  for (const attempt of attempts) {
    try {
      execFileSync(attempt.cmd, attempt.args, { stdio: ["ignore", "pipe", "pipe"] });
      return;
    } catch { /* try the next client */ }
  }
  throw new Error(`${engine} admin SQL failed: ${sql}`);
}

function q(name: string) {
  if (engine === "sqlserver") return `[${schema}].[${name}]`;
  if (engine === "postgres") return `${schema}.${name}`;
  return name;
}

function lit(value: string) {
  return engine === "sqlserver" ? `N'${value}'` : `'${value}'`;
}

function dropScratch() {
  if (engine === "sqlserver") {
    adminSql(`
      IF OBJECT_ID(N'dbo.task_items', N'U') IS NOT NULL DROP TABLE dbo.task_items;
      IF OBJECT_ID(N'dbo.task_refunds', N'U') IS NOT NULL DROP TABLE dbo.task_refunds;
      IF OBJECT_ID(N'dbo.task_notes', N'U') IS NOT NULL DROP TABLE dbo.task_notes;
      IF OBJECT_ID(N'dbo.task_orders', N'U') IS NOT NULL DROP TABLE dbo.task_orders;
    `);
    return;
  }
  adminSql(`drop table if exists ${q("task_items")}`);
  adminSql(`drop table if exists ${q("task_refunds")}`);
  adminSql(`drop table if exists ${q("task_notes")}`);
  adminSql(`drop table if exists ${q("task_orders")}`);
}

function seedScratch() {
  clearCatalogCache();
  dropScratch();
  if (engine === "sqlserver") {
    adminSql(`CREATE TABLE dbo.task_orders (id int NOT NULL PRIMARY KEY, status nvarchar(20) NOT NULL, amount int NOT NULL)`);
    adminSql(`CREATE TABLE dbo.task_items (id int NOT NULL PRIMARY KEY, order_id int NOT NULL REFERENCES dbo.task_orders(id), sku nvarchar(20) NOT NULL)`);
    adminSql(`CREATE TABLE dbo.task_refunds (id int NOT NULL PRIMARY KEY, order_id int NOT NULL)`);
    adminSql(`CREATE TABLE dbo.task_notes (id int NOT NULL PRIMARY KEY, body nvarchar(20) NOT NULL)`);
    adminSql(`INSERT INTO dbo.task_orders VALUES (101, N'pending', 10), (102, N'pending', 20), (103, N'pending', 30)`);
    adminSql(`INSERT INTO dbo.task_notes VALUES (1, N'n')`);
    for (const table of ["task_orders", "task_items", "task_refunds", "task_notes"]) {
      adminSql(`GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.${table} TO claix_agent`);
    }
    return;
  }
  const text = engine === "postgres" ? "text" : "varchar(20)";
  adminSql(`create table ${q("task_orders")} (id int primary key, status ${text} not null, amount int not null)`);
  adminSql(`create table ${q("task_items")} (id int primary key, order_id int not null references ${q("task_orders")}(id), sku ${text} not null)`);
  adminSql(`create table ${q("task_refunds")} (id int primary key, order_id int not null)`);
  adminSql(`create table ${q("task_notes")} (id int primary key, body ${text} not null)`);
  adminSql(`insert into ${q("task_orders")} values (101, 'pending', 10), (102, 'pending', 20), (103, 'pending', 30)`);
  adminSql(`insert into ${q("task_notes")} values (1, 'n')`);
  const grant = engine === "postgres"
    ? (table: string) => adminSql(`grant select, insert, update, delete on ${q(table)} to claix_agent`)
    : (table: string) => adminSql(`grant select, insert, update, delete on shop.${table} to 'claix_agent'@'%'`);
  for (const table of ["task_orders", "task_items", "task_refunds", "task_notes"]) grant(table);
}

function configDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-task-e2e-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\n");
  const guards: Array<[string, string, string, string]> = [
    ["orders-insert.yaml", "insert", "task_orders", "rollback: true\nrollback_scope: rows_only"],
    ["orders-update.yaml", "update", "task_orders", `rollback:
  enabled: true
  invariants:
    - { name: no_refund, sql: "select 1 from task_refunds where order_id = :pk", expect: empty }`],
    ["items-insert.yaml", "insert", "task_items", "rollback: true\nrollback_scope: rows_only"],
    ["refunds-insert.yaml", "insert", "task_refunds", "rollback: true\nrollback_scope: rows_only"],
    ["notes-update.yaml", "update", "task_notes", ""],
  ];
  for (const [file, operation, table, rollback] of guards) {
    writeFileSync(path.join(dir, "guards", file), `
operation: ${operation}
${rollback}
execute_on_allow: true
rules:
  - title: Task ${operation} ${table}
    applies_to: ${table}
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: One row.
`);
  }
  return dir;
}

function statusOf(id: number): string {
  if (engine === "sqlserver") {
    const out = execFileSync("docker", ["exec", "claix-e2e-mssql", "/opt/mssql-tools18/bin/sqlcmd", "-S", "localhost", "-U", "sa", "-P", "ClaixLocal_Mssql1!", "-C", "-d", "shop", "-h", "-1", "-W", "-Q", `SET NOCOUNT ON; SELECT status FROM dbo.task_orders WHERE id = ${id}`], { encoding: "utf8" });
    return out.trim();
  }
  if (engine === "postgres") {
    return execFileSync("docker", ["exec", "-e", "PGPASSWORD=shop_owner_dev", "claix-e2e-pg", "psql", "-U", "shop_owner", "-d", "shop", "-t", "-A", "-c", `select status from ${q("task_orders")} where id = ${id}`], { encoding: "utf8" }).trim();
  }
  const container = engine === "mariadb" ? "claix-e2e-maria" : "claix-e2e-mysql";
  const client = engine === "mariadb" ? "mariadb" : "mysql";
  return execFileSync("docker", ["exec", container, client, "-uroot", "-proot_dev", "shop", "-N", "-e", `select status from task_orders where id = ${id}`], { encoding: "utf8" }).trim();
}

function countOf(table: string, where = "1=1"): number {
  if (engine === "sqlserver") {
    const out = execFileSync("docker", ["exec", "claix-e2e-mssql", "/opt/mssql-tools18/bin/sqlcmd", "-S", "localhost", "-U", "sa", "-P", "ClaixLocal_Mssql1!", "-C", "-d", "shop", "-h", "-1", "-W", "-Q", `SET NOCOUNT ON; SELECT COUNT(*) FROM dbo.${table} WHERE ${where}`], { encoding: "utf8" });
    return Number(out.trim());
  }
  const container = engine === "postgres" ? "claix-e2e-pg" : engine === "mariadb" ? "claix-e2e-maria" : "claix-e2e-mysql";
  const cmd = engine === "postgres"
    ? ["exec", "-e", "PGPASSWORD=shop_owner_dev", container, "psql", "-U", "shop_owner", "-d", "shop", "-t", "-A", "-c", `select count(*) from ${q(table)} where ${where}`]
    : ["exec", container, engine === "mariadb" ? "mariadb" : "mysql", "-uroot", "-proot_dev", "shop", "-N", "-e", `select count(*) from ${table} where ${where}`];
  return Number(execFileSync("docker", cmd, { encoding: "utf8" }).trim());
}

after(() => {
  if (!skipLive) dropScratch();
});

test("live MT1: FK chain and double PK mutation", { skip: skipLive }, async () => {
  seedScratch();
  const app = testApp(db, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: `insert into task_orders (id, status, amount) values (201, ${lit("pending")}, 5)`, task_id: "mt1" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("confirmed")} where id = 201`, task_id: "mt1" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: `insert into task_items (id, order_id, sku) values (1, 201, ${lit("sku")})`, task_id: "mt1" })).body.executed, true);
    const verify = await app.callAdmin("POST", "/rollback/task/mt1/verify");
    assert.equal(verify.status, 200, JSON.stringify(verify.body));
    const apply = await app.callAdmin("POST", "/rollback/task/mt1/apply", {});
    assert.equal(apply.status, 200, JSON.stringify(apply.body));
    assert.equal(countOf("task_orders", "id = 201"), 0);
    assert.equal(countOf("task_items"), 0);
  } finally {
    await app.close();
  }
});

test("live MT2: all-or-nothing when step 1 drifted", { skip: skipLive }, async () => {
  seedScratch();
  const app = testApp(db, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("a")} where id = 101`, task_id: "t_atomic" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("b")} where id = 102`, task_id: "t_atomic" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("c")} where id = 103`, task_id: "t_atomic" })).body.executed, true);
    adminSql(`update ${q("task_orders")} set status = ${lit("ui")} where id = 101`);
    const apply = await app.callAdmin("POST", "/rollback/task/t_atomic/apply", {});
    assert.equal(apply.status, 409, JSON.stringify(apply.body));
    assert.equal(statusOf(102), "b");
    assert.equal(statusOf(103), "c");
  } finally {
    await app.close();
  }
});

test("live MT3: intra-task refund undoes; external refund aborts", { skip: skipLive }, async () => {
  seedScratch();
  const app = testApp(db, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("cancelled")} where id = 101`, task_id: "mt3" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: `insert into task_refunds (id, order_id) values (1, 101)`, task_id: "mt3" })).body.executed, true);
    const verified = await app.callAdmin("POST", "/rollback/task/mt3/verify");
    assert.equal(verified.status, 200, JSON.stringify(verified.body));
    assert.equal(verified.body.deferred_invariants?.[0]?.status, "deferred_to_apply");
    const ok = await app.callAdmin("POST", "/rollback/task/mt3/apply", {});
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal(statusOf(101), "pending");
    assert.equal(countOf("task_refunds"), 0);

    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("cancelled")} where id = 101`, task_id: "mt3b" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: `insert into task_refunds (id, order_id) values (2, 101)`, task_id: "mt3b" })).body.executed, true);
    adminSql(`insert into ${q("task_refunds")} (id, order_id) values (9, 101)`);
    const blocked = await app.callAdmin("POST", "/rollback/task/mt3b/apply", {});
    assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
    assert.equal(statusOf(101), "cancelled");
    assert.equal(countOf("task_refunds", "order_id = 101"), 2);
  } finally {
    await app.close();
  }
});

test("live MT4: human drift between task steps fails closed", { skip: skipLive }, async () => {
  seedScratch();
  const app = testApp(db, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("processing")} where id = 101`, task_id: "mt4" })).body.executed, true);
    adminSql(`update ${q("task_orders")} set status = ${lit("manual_hold")} where id = 101`);
    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("cancelled")} where id = 101`, task_id: "mt4" })).body.executed, true);
    const verify = await app.callAdmin("POST", "/rollback/task/mt4/verify");
    assert.equal(verify.status, 409, JSON.stringify(verify.body));
    const apply = await app.callAdmin("POST", "/rollback/task/mt4/apply", {});
    assert.equal(apply.status, 409, JSON.stringify(apply.body));
    assert.equal(statusOf(101), "cancelled");
  } finally {
    await app.close();
  }
});

test("live MT5: coverage gap blocks; deny and dry_run do not", { skip: skipLive }, async () => {
  seedScratch();
  const app = testApp(db, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("one")} where id = 101`, task_id: "mt5" })).body.executed, true);
    const gap = await app.call("POST", "/check-sql", { sql: `update task_notes set body = ${lit("gap")} where id = 1`, task_id: "mt5" });
    assert.equal(gap.body.executed, true, JSON.stringify(gap.body));
    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("three")} where id = 103`, task_id: "mt5" })).body.executed, true);
    const blocked = await app.callAdmin("POST", "/rollback/task/mt5/verify");
    assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
    assert.equal(blocked.body.error, "task_rollback_incomplete_coverage");

    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("one")} where id = 101`, task_id: "mt5ok" })).body.executed, true);
    const denied = await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("nope")} where id in (101, 102)`, task_id: "mt5ok" });
    assert.equal(denied.body.allowed, false);
    const preview = await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("x")} where id = 103`, task_id: "mt5ok", dry_run: true });
    assert.equal(preview.body.dry_run, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("three")} where id = 103`, task_id: "mt5ok" })).body.executed, true);
    const ok = await app.callAdmin("POST", "/rollback/task/mt5ok/apply", {});
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
  } finally {
    await app.close();
  }
});

test("live MT6: concurrent task apply lets one winner through", { skip: skipLive }, async () => {
  seedScratch();
  const app = testApp(db, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("z")} where id = 101`, task_id: "mt6" })).body.executed, true);
    const [left, right] = await Promise.all([
      app.callAdmin("POST", "/rollback/task/mt6/apply", {}),
      app.callAdmin("POST", "/rollback/task/mt6/apply", {}),
    ]);
    const statuses = [left.status, right.status].sort();
    assert.deepEqual(statuses, [200, 409], JSON.stringify({ left: left.body, right: right.body }));
  } finally {
    await app.close();
  }
});

test("live task --sql has one BEGIN and one COMMIT", { skip: skipLive }, async () => {
  seedScratch();
  const app = testApp(db, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("sql1")} where id = 101`, task_id: "sql-task" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: `update task_orders set status = ${lit("sql2")} where id = 102`, task_id: "sql-task" })).body.executed, true);
    const shown = await app.callAdmin("GET", "/rollback/task/sql-task?sql=1");
    assert.equal(shown.status, 200, JSON.stringify(shown.body));
    const sql = String(shown.body.sql ?? "");
    const text = sql.replace(/--.*$/gm, "");
    const dialect = engine === "sqlserver" ? "sqlserver" : engine === "postgres" ? "postgres" : "mysql";
    const begin = dialect === "sqlserver"
      ? (text.match(/\bBEGIN TRANSACTION\b/gi) ?? []).length
      : dialect === "mysql"
        ? (text.match(/\bSTART TRANSACTION\b/gi) ?? []).length
        : (text.match(/\bBEGIN\b/gi) ?? []).length;
    const commit = dialect === "sqlserver"
      ? (text.match(/\bCOMMIT TRANSACTION\b/gi) ?? []).length
      : (text.match(/\bCOMMIT\b/gi) ?? []).length;
    assert.equal(begin, 1, sql);
    assert.equal(commit, 1, sql);
    if (dialect === "mysql") assert.doesNotMatch(sql, /CREATE PROCEDURE/i);
  } finally {
    await app.close();
  }
});
