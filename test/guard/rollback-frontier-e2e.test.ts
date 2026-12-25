// Live rollback frontier matrix: CASCADE / trigger precision, sibling invariants,
// and doctor SELECT on invariant tables. Runs only with CLAIX_E2E=1.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { after } from "node:test";
import { clearCatalogCache } from "../../src/catalog/cache.ts";
import { runDoctorOnTarget } from "../../src/doctor/adapter.ts";
import { doctorPolicies } from "../../src/doctor/policies.ts";
import { loadConfig } from "../../src/config/index.ts";
import { e2eSchema, e2eSqlServer } from "../e2e-engine.ts";
import { testApp } from "../helpers.ts";
import { mssqlAdmin, mssqlHealthy } from "../mssql-admin.ts";

const enabled = process.env.CLAIX_E2E === "1";
const writeEnabled = process.env.CLAIX_E2E_WRITE === "1";
const db = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith("CLAIX_DB_")));
const engine = (process.env.CLAIX_DB_ENGINE ?? "postgres").toLowerCase();
const schema = e2eSchema();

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

function dropScratch() {
  if (engine === "sqlserver") {
    adminSql(`
      IF OBJECT_ID(N'dbo.frontier_items', N'U') IS NOT NULL DROP TABLE dbo.frontier_items;
      IF OBJECT_ID(N'dbo.frontier_refunds', N'U') IS NOT NULL DROP TABLE dbo.frontier_refunds;
      IF OBJECT_ID(N'dbo.frontier_audit', N'U') IS NOT NULL DROP TABLE dbo.frontier_audit;
      IF OBJECT_ID(N'dbo.frontier_orders', N'U') IS NOT NULL DROP TABLE dbo.frontier_orders;
    `);
    return;
  }
  adminSql(`drop table if exists ${q("frontier_items")}`);
  adminSql(`drop table if exists ${q("frontier_refunds")}`);
  adminSql(`drop table if exists ${q("frontier_audit")}`);
  adminSql(`drop table if exists ${q("frontier_orders")}`);
}

function seedScratch(options: { cascade?: boolean; trigger?: boolean; disableTrigger?: boolean; refunds?: boolean }) {
  clearCatalogCache();
  dropScratch();
  if (engine === "postgres") {
    adminSql(`create table ${q("frontier_orders")} (id int primary key, status text not null)`);
    adminSql(`insert into ${q("frontier_orders")} values (1, 'open'), (101, 'open'), (102, 'open')`);
    if (options.cascade) {
      adminSql(`create table ${q("frontier_items")} (id int primary key, order_id int not null references ${q("frontier_orders")}(id) on delete cascade)`);
      adminSql(`insert into ${q("frontier_items")} values (10, 1)`);
    }
    if (options.refunds) adminSql(`create table ${q("frontier_refunds")} (id int primary key, order_id int not null)`);
    if (options.trigger) {
      adminSql(`create table ${q("frontier_audit")} (note text)`);
      adminSql(`drop function if exists frontier_au() cascade`);
      adminSql(`create function frontier_au() returns trigger language plpgsql as $$ begin insert into ${q("frontier_audit")}(note) values ('hit'); return new; end; $$`);
      adminSql(`create trigger frontier_au after update on ${q("frontier_orders")} for each row execute function frontier_au()`);
      if (options.disableTrigger) adminSql(`alter table ${q("frontier_orders")} disable trigger frontier_au`);
    }
    adminSql(`grant select on ${q("frontier_orders")} to claix_agent`);
    if (options.cascade) adminSql(`grant select on ${q("frontier_items")} to claix_agent`);
    if (options.refunds) adminSql(`grant select on ${q("frontier_refunds")} to claix_agent`);
    if (writeEnabled) adminSql(`grant insert, update, delete on ${q("frontier_orders")} to claix_agent`);
    return;
  }
  if (engine === "sqlserver") {
    adminSql(`CREATE TABLE dbo.frontier_orders (id int NOT NULL PRIMARY KEY, status nvarchar(20) NOT NULL)`);
    adminSql(`INSERT INTO dbo.frontier_orders (id, status) VALUES (1, N'open'), (101, N'open'), (102, N'open')`);
    if (options.cascade) {
      adminSql(`CREATE TABLE dbo.frontier_items (id int NOT NULL PRIMARY KEY, order_id int NOT NULL REFERENCES dbo.frontier_orders(id) ON DELETE CASCADE)`);
      adminSql(`INSERT INTO dbo.frontier_items (id, order_id) VALUES (10, 1)`);
    }
    if (options.refunds) adminSql(`CREATE TABLE dbo.frontier_refunds (id int NOT NULL PRIMARY KEY, order_id int NOT NULL)`);
    if (options.trigger) {
      adminSql(`CREATE TABLE dbo.frontier_audit (note nvarchar(20) NOT NULL)`);
      adminSql(`CREATE TRIGGER dbo.frontier_au ON dbo.frontier_orders AFTER UPDATE AS INSERT INTO dbo.frontier_audit(note) VALUES (N'hit')`);
      if (options.disableTrigger) adminSql(`DISABLE TRIGGER dbo.frontier_au ON dbo.frontier_orders`);
    }
    adminSql(`GRANT SELECT ON dbo.frontier_orders TO claix_agent`);
    if (options.cascade) adminSql(`GRANT SELECT ON dbo.frontier_items TO claix_agent`);
    if (options.refunds) adminSql(`GRANT SELECT ON dbo.frontier_refunds TO claix_agent`);
    if (writeEnabled) adminSql(`GRANT INSERT, UPDATE, DELETE ON dbo.frontier_orders TO claix_agent`);
    return;
  }
  adminSql(`create table frontier_orders (id int primary key, status varchar(20) not null)`);
  adminSql(`insert into frontier_orders values (1, 'open'), (101, 'open'), (102, 'open')`);
  if (options.cascade) {
    adminSql(`create table frontier_items (id int primary key, order_id int not null, foreign key (order_id) references frontier_orders(id) on delete cascade)`);
    adminSql(`insert into frontier_items values (10, 1)`);
  }
  if (options.refunds) adminSql(`create table frontier_refunds (id int primary key, order_id int not null)`);
  if (options.trigger) {
    adminSql(`create table frontier_audit (note varchar(20) not null)`);
    adminSql(`create trigger frontier_au after update on frontier_orders for each row insert into frontier_audit(note) values ('hit')`);
  }
  adminSql(`grant select on shop.frontier_orders to 'claix_agent'@'%'`);
  if (options.cascade) adminSql(`grant select on shop.frontier_items to 'claix_agent'@'%'`);
  if (options.refunds) adminSql(`grant select on shop.frontier_refunds to 'claix_agent'@'%'`);
  if (writeEnabled) adminSql(`grant insert, update, delete on shop.frontier_orders to 'claix_agent'@'%'`);
}

function guardDir(kind: "update" | "delete", extra = ""): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-frontier-e2e-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", `frontier-${kind}.yaml`), `
operation: ${kind}
rollback: true
${extra}
rules:
  - title: Frontier ${kind}
    applies_to: frontier_orders
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\n");
  return dir;
}

const skipLive = !enabled || (e2eSqlServer && !mssqlHealthy());

test("e2e frontier: UPDATE of status is allowed under ON DELETE CASCADE", { skip: skipLive }, async () => {
  seedScratch({ cascade: true });
  const { call, close } = testApp(db, guardDir("update"));
  try {
    const res = await call("POST", "/check-sql", { sql: "update frontier_orders set status = 'cancelled' where id = 1" });
    assert.equal(res.body.allowed, true, JSON.stringify(res.body));
  } finally {
    await close();
  }
});

test("e2e frontier: DELETE is denied as rollback_unsafe_cascade", { skip: skipLive }, async () => {
  seedScratch({ cascade: true });
  const { call, close } = testApp(db, guardDir("delete"));
  try {
    const res = await call("POST", "/check-sql", { sql: "delete from frontier_orders where id = 1" });
    assert.equal(res.body.allowed, false, JSON.stringify(res.body));
    assert.equal(res.body.code, "rollback_unsafe_cascade");
  } finally {
    await close();
  }
});

test("e2e frontier: UPDATE trigger denies rollback_unsafe_trigger", { skip: skipLive }, async () => {
  seedScratch({ trigger: true });
  const { call, close } = testApp(db, guardDir("update"));
  try {
    const res = await call("POST", "/check-sql", { sql: "update frontier_orders set status = 'cancelled' where id = 1" });
    assert.equal(res.body.allowed, false, JSON.stringify(res.body));
    assert.equal(res.body.code, "rollback_unsafe_trigger");
  } finally {
    await close();
  }
});

test("e2e frontier: a disabled UPDATE trigger does not deny rollback", { skip: skipLive || engine === "mysql" || engine === "mariadb" }, async () => {
  seedScratch({ trigger: true, disableTrigger: true });
  const { call, close } = testApp(db, guardDir("update"));
  try {
    const res = await call("POST", "/check-sql", { sql: "update frontier_orders set status = 'cancelled' where id = 1" });
    assert.equal(res.body.allowed, true, JSON.stringify(res.body));
  } finally {
    await close();
  }
});

test("e2e frontier: sibling refund invariant drifts one order and restores the other", { skip: skipLive || !writeEnabled }, async () => {
  seedScratch({ refunds: true });
  const dir = mkdtempSync(path.join(tmpdir(), "claix-frontier-inv-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", "frontier-update.yaml"), `
operation: update
execute_on_allow: true
rollback:
  enabled: true
  invariants:
    - name: no_refund_issued
      sql: SELECT 1 FROM frontier_refunds WHERE order_id = :pk
      expect: empty
rules:
  - title: Cancel
    applies_to: frontier_orders
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\n");
  const { call, callAdmin, close } = testApp(db, dir);
  try {
    const first = await call("POST", "/check-sql", { sql: "update frontier_orders set status = 'cancelled' where id = 101" });
    assert.equal(first.body.executed, true, JSON.stringify(first.body));
    const second = await call("POST", "/check-sql", { sql: "update frontier_orders set status = 'cancelled' where id = 102" });
    assert.equal(second.body.executed, true, JSON.stringify(second.body));
    adminSql(engine === "sqlserver"
      ? "INSERT INTO dbo.frontier_refunds (id, order_id) VALUES (1, 101)"
      : `insert into ${q("frontier_refunds")} values (1, 101)`);
    const drifted = await call("POST", `/rollback/${first.body.decision_id}/verify`);
    assert.equal(drifted.body.status, "invariant_drifted", JSON.stringify(drifted.body));
    assert.equal(drifted.body.failed_invariants?.[0]?.name, "no_refund_issued");
    assert.match(String(drifted.body.failed_invariants?.[0]?.pk ?? ""), /101/);
    assert.ok((drifted.body.drifted as string[]).some((pk) => String(pk).includes("101")));
    const blocked = await callAdmin("POST", `/rollback/${first.body.decision_id}/apply`);
    assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
    assert.equal(blocked.body.error, "rollback_invariant_drifted");
    const ready = await call("POST", `/rollback/${second.body.decision_id}/verify`);
    assert.equal(ready.body.status, "ready_to_revert", JSON.stringify(ready.body));
    const applied = await callAdmin("POST", `/rollback/${second.body.decision_id}/apply`);
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
  } finally {
    await close();
  }
});

test("e2e frontier: doctor reports missing SELECT on an invariant table and clears after GRANT", { skip: skipLive }, async () => {
  seedScratch({ refunds: true });
  if (engine === "postgres") adminSql(`revoke select on ${q("frontier_refunds")} from claix_agent`);
  else if (engine === "sqlserver") adminSql(`REVOKE SELECT ON dbo.frontier_refunds FROM claix_agent`);
  else {
    adminSql(`revoke select on shop.* from 'claix_agent'@'%'`);
    adminSql(`revoke select on shop.frontier_refunds from 'claix_agent'@'%'`);
    adminSql(`grant select on shop.frontier_orders to 'claix_agent'@'%'`);
  }
  const dir = mkdtempSync(path.join(tmpdir(), "claix-frontier-doc-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", "frontier-update.yaml"), `
operation: update
rollback:
  enabled: true
  invariants:
    - name: no_refund_issued
      sql: SELECT 1 FROM frontier_refunds WHERE order_id = :pk
rules:
  - title: Cancel
    applies_to: frontier_orders
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  const config = loadConfig(dir, schema);
  const target = {
    settings: {
      engine: engine === "mariadb" ? "mariadb" : engine,
      host: process.env.CLAIX_DB_HOST ?? "127.0.0.1",
      port: Number(process.env.CLAIX_DB_PORT ?? (engine === "postgres" ? 5432 : engine === "sqlserver" ? 1433 : engine === "mariadb" ? 3307 : 3306)),
      database: process.env.CLAIX_DB_NAME ?? "shop",
      user: process.env.CLAIX_DB_USER ?? "claix_agent",
      password: process.env.CLAIX_DB_PASSWORD ?? "claix_agent_dev",
      ssl: engine === "sqlserver" ? "require" : "disable",
      ca: null,
      schema,
    } as never,
    policy: { allowPrivate: true, allowMetadata: false },
  };
  try {
    const missing = await runDoctorOnTarget(target, doctorPolicies(config));
    const hit = missing.findings.find((finding) => finding.code === "missing_rollback_invariant_select");
    assert.ok(hit, JSON.stringify(missing.findings));
    assert.ok(hit?.remediation_sql?.some((line) => /grant\s+select/i.test(line)), JSON.stringify(hit));
    if (engine === "postgres") adminSql(`grant select on ${q("frontier_refunds")} to claix_agent`);
    else if (engine === "sqlserver") adminSql(`GRANT SELECT ON dbo.frontier_refunds TO claix_agent`);
    else adminSql(`grant select on shop.frontier_refunds to 'claix_agent'@'%'`);
    const clean = await runDoctorOnTarget(target, doctorPolicies(config));
    assert.equal(clean.summary.errors, 0, JSON.stringify(clean.findings.filter((finding) => finding.severity === "error")));
  } finally {
    if (engine === "mysql" || engine === "mariadb") adminSql(`grant select, insert, update, delete on shop.* to 'claix_agent'@'%'`);
  }
});

after(() => {
  if (enabled && !(e2eSqlServer && !mssqlHealthy())) {
    try { dropScratch(); } catch { /* leftover scratch tables are dropped on the next seed */ }
  }
});
