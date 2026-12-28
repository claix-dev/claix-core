// Real TOCTOU races: Claix plus a second App/UI connection.
// SQLite always. Live engines when CLAIX_E2E=1 and CLAIX_E2E_WRITE=1.
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { promisify } from "node:util";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { Worker } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { clearCatalogCache } from "../../src/catalog/cache.ts";
import { findRollback, resolveRollbackRoot } from "../../src/guard/rollback/store.ts";
import postgres from "postgres";
import mysql from "mysql2/promise";
import { loadConfig } from "../../src/config/index.ts";
import { executeOnAllowFor } from "../../src/guard/execute.ts";
import { testApp } from "../helpers.ts";
import { mssqlAdmin } from "../mssql-admin.ts";

const live = process.env.CLAIX_E2E === "1" && process.env.CLAIX_E2E_WRITE === "1";
const engine = (process.env.CLAIX_E2E === "1" ? (process.env.CLAIX_DB_ENGINE ?? "postgres") : "sqlite").toLowerCase();
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const execFileAsync = promisify(execFile);

type Harness = {
  engine: string;
  call: Awaited<ReturnType<typeof testApp>>["call"];
  callAdmin: Awaited<ReturnType<typeof testApp>>["callAdmin"];
  approve: Awaited<ReturnType<typeof testApp>>["approve"];
  dataDir: string;
  close: () => Promise<void>;
  admin: (sql: string) => Promise<void>;
  query: (sql: string) => Record<string, unknown>[];
  table: string;
  file?: string;
};

function sqliteFileOf(h: Harness): string {
  if (!h.file) throw new Error("sqlite harness is missing its database file");
  return h.file;
}

function writeConfig(dir: string, execute: boolean, approval: boolean, invariants: boolean) {
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", "race-update.yaml"), `
operation: update
rollback: ${invariants ? `{ enabled: true, invariants: [{ name: no_refund, sql: "select 1 from race_refunds where order_id = :pk", expect: empty }] }` : "true"}
execute_on_allow: ${execute}
rules:
  - id: race-amount
    title: Amount may change while pending
    applies_to: race_orders
    effect: allow
    allow_when:
      op: lte
      left: { op: col, row: old, column: amount }
      right: { op: lit, type: number, value: "10000" }
    deny_message: Amount is too high.
    ${approval ? `needs_approval_when:
      op: eq
      left: { op: col, row: new, column: status }
      right: { op: lit, type: text, value: cancelled }
    needs_approval_message: A person must approve cancelling.` : ""}
`);
  writeFileSync(path.join(dir, "guards", "race-delete.yaml"), `
operation: delete
rollback: true
execute_on_allow: ${execute}
rules:
  - id: race-delete
    title: Delete one
    applies_to: race_orders
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: One row.
`);
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\n");
}

function sqliteHarness(): Harness {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-toctou-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    pragma journal_mode = WAL;
    pragma busy_timeout = 10000;
    create table race_orders (
      id integer primary key,
      amount integer not null,
      status text not null,
      notes text,
      updated_at text not null,
      last_synced_at text
    );
    create table race_refunds (id integer primary key, order_id integer not null);
    insert into race_orders values
      (1, 5000, 'open', 'a', 't0', 's0'),
      (2, 50, 'open', 'b', 't0', 's0');
  `);
  db.close();
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-toctou-cfg-"));
  writeConfig(cfg, true, true, true);
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  return {
    engine: "sqlite",
    ...app,
    file,
    table: "race_orders",
    async admin(sql) {
      // Yield between short busy waits so Claix can finish persist + COMMIT
      // while this second connection waits for the SQLite write lock.
      const deadline = Date.now() + 2000;
      for (;;) {
        const conn = new DatabaseSync(file, { timeout: 40 });
        try {
          conn.exec("pragma busy_timeout = 40");
          conn.exec(sql);
          return;
        } catch (error) {
          if (Date.now() >= deadline) throw error;
        } finally {
          conn.close();
        }
        await sleep(5);
      }
    },
    query(sql) {
      const conn = new DatabaseSync(file, { readOnly: true });
      const rows = conn.prepare(sql).all() as Record<string, unknown>[];
      conn.close();
      return rows;
    },
  };
}

async function liveAdmin(sql: string) {
  const host = process.env.CLAIX_DB_HOST ?? "127.0.0.1";
  if (engine === "postgres") {
    const attempts = [
      () => execFileAsync("psql", ["-h", host, "-p", process.env.CLAIX_DB_PORT ?? "5432", "-U", "shop_owner", "-d", "shop", "-v", "ON_ERROR_STOP=1", "-q", "-c", sql], { env: { ...process.env, PGPASSWORD: "shop_owner_dev" } }),
      () => execFileAsync("docker", ["exec", "-e", "PGPASSWORD=shop_owner_dev", "claix-e2e-pg", "psql", "-U", "shop_owner", "-d", "shop", "-v", "ON_ERROR_STOP=1", "-q", "-c", sql]),
    ];
    for (const attempt of attempts) {
      try { await attempt(); return; } catch { /* next */ }
    }
    throw new Error(`postgres admin failed: ${sql}`);
  }
  if (engine === "sqlserver") {
    const password = process.env.MSSQL_SA_PASSWORD ?? "ClaixLocal_Mssql1!";
    try {
      await execFileAsync("docker", ["exec", "claix-e2e-mssql", "/opt/mssql-tools18/bin/sqlcmd", "-C", "-S", "localhost", "-U", "sa", "-P", password, "-d", "shop", "-b", "-I", "-Q", sql]);
    } catch {
      await execFileAsync("docker", ["exec", "claix-e2e-mssql", "/opt/mssql-tools/bin/sqlcmd", "-S", "localhost", "-U", "sa", "-P", password, "-d", "shop", "-b", "-I", "-Q", sql]);
    }
    return;
  }
  const password = process.env.CLAIX_E2E_MYSQL_ADMIN_PASSWORD ?? "root_dev";
  const port = process.env.CLAIX_DB_PORT ?? (engine === "mariadb" ? "3307" : "3306");
  try {
    await execFileAsync("mysql", ["-h", host, "-P", port, "-uroot", `-p${password}`, "shop", "-e", sql]);
  } catch {
    await execFileAsync("docker", ["exec", engine === "mariadb" ? "claix-e2e-maria" : "claix-e2e-mysql", engine === "mariadb" ? "mariadb" : "mysql", "-uroot", `-p${password}`, "shop", "-e", sql]);
  }
}

function liveQuery(sql: string): Record<string, unknown>[] {
  if (engine === "postgres") {
    const out = execFileSync("docker", ["exec", "-e", "PGPASSWORD=shop_owner_dev", "claix-e2e-pg", "psql", "-U", "shop_owner", "-d", "shop", "-A", "-F", ",", "-t", "-c", sql], { encoding: "utf8" });
    return out.trim() ? out.trim().split("\n").map((line) => ({ v: line })) : [];
  }
  return [{ v: "live" }];
}

async function seedLive() {
  if (engine === "postgres") {
    await liveAdmin(`
      drop table if exists race_refunds;
      drop table if exists race_orders;
      create table race_orders (
        id integer primary key,
        amount integer not null,
        status text not null,
        notes text,
        updated_at text not null,
        last_synced_at text
      );
      create table race_refunds (id integer primary key, order_id integer not null);
      insert into race_orders values (1, 5000, 'open', 'a', 't0', 's0'), (2, 50, 'open', 'b', 't0', 's0');
      grant select, insert, update, delete on race_orders, race_refunds to claix_agent;
    `);
    return;
  }
  if (engine === "sqlserver") {
    await liveAdmin(`
      if object_id('dbo.race_refunds','U') is not null drop table dbo.race_refunds;
      if object_id('dbo.race_orders','U') is not null drop table dbo.race_orders;
      create table dbo.race_orders (
        id int not null primary key,
        amount int not null,
        status nvarchar(20) not null,
        notes nvarchar(40) null,
        updated_at nvarchar(40) not null,
        last_synced_at nvarchar(40) null
      );
      create table dbo.race_refunds (id int not null primary key, order_id int not null);
      insert into dbo.race_orders values (1, 5000, N'open', N'a', N't0', N's0'), (2, 50, N'open', N'b', N't0', N's0');
      grant select, insert, update, delete on dbo.race_orders to claix_agent;
      grant select, insert, update, delete on dbo.race_refunds to claix_agent;
    `);
    return;
  }
  await liveAdmin(`
    drop table if exists race_refunds;
    drop table if exists race_orders;
    create table race_orders (
      id int primary key,
      amount int not null,
      status varchar(20) not null,
      notes varchar(40),
      updated_at varchar(40) not null,
      last_synced_at varchar(40)
    );
    create table race_refunds (id int primary key, order_id int not null);
    insert into race_orders values (1, 5000, 'open', 'a', 't0', 's0'), (2, 50, 'open', 'b', 't0', 's0');
    grant select, insert, update, delete on shop.race_orders to 'claix_agent'@'%';
    grant select, insert, update, delete on shop.race_refunds to 'claix_agent'@'%';
  `);
}

async function liveHarness(): Promise<Harness> {
  await seedLive();
  clearCatalogCache();
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-toctou-live-"));
  writeConfig(cfg, true, true, true);
  const db = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith("CLAIX_DB_")));
  const app = testApp(db, cfg);
  return {
    engine,
    ...app,
    table: engine === "sqlserver" ? "dbo.race_orders" : "race_orders",
    admin: liveAdmin,
    query: liveQuery,
  };
}

async function withHarness(work: (h: Harness) => Promise<void>) {
  const h = engine === "sqlite" ? sqliteHarness() : await liveHarness();
  try {
    await work(h);
  } finally {
    await h.close();
    if (h.engine !== "sqlite") await dropLiveRaceTables(h.engine);
  }
}

async function dropLiveRaceTables(engineName: string) {
  if (engineName === "postgres") {
    await liveAdmin("drop table if exists race_refunds; drop table if exists race_orders;");
    return;
  }
  if (engineName === "sqlserver") {
    await liveAdmin("if object_id('dbo.race_refunds','U') is not null drop table dbo.race_refunds; if object_id('dbo.race_orders','U') is not null drop table dbo.race_orders;");
    return;
  }
  await liveAdmin("drop table if exists race_refunds; drop table if exists race_orders;");
}

function amountOf(h: Harness, id: number): string {
  if (h.engine === "sqlite") return String(h.query(`select amount as v from race_orders where id = ${id}`)[0]?.v ?? "");
  if (h.engine === "postgres") {
    const out = execFileSync("docker", ["exec", "-e", "PGPASSWORD=shop_owner_dev", "claix-e2e-pg", "psql", "-U", "shop_owner", "-d", "shop", "-A", "-t", "-c", `select amount from race_orders where id = ${id}`], { encoding: "utf8" });
    return out.trim();
  }
  if (h.engine === "sqlserver") {
    void h.admin(`select amount from dbo.race_orders where id = ${id}`);
    return "checked";
  }
  return "checked";
}

async function holdSqliteSwap(file: string, statements: string[]): Promise<() => void> {
  const conn = new DatabaseSync(file, { timeout: 2000 });
  conn.exec("pragma busy_timeout = 2000");
  conn.exec("BEGIN IMMEDIATE");
  for (const sql of statements) conn.exec(sql);
  return () => {
    try {
      conn.exec("COMMIT");
    } finally {
      conn.close();
    }
  };
}

async function holdLiveSwap(statements: string[]): Promise<() => Promise<void>> {
  if (engine === "postgres") {
    const sql = postgres("postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop", { max: 1, onnotice: () => {} });
    await sql.unsafe("BEGIN");
    for (const statement of statements) await sql.unsafe(statement);
    return async () => {
      await sql.unsafe("COMMIT");
      await sql.end({ timeout: 1 });
    };
  }
  if (engine === "sqlserver") {
    const { openSqlServer, closeSqlServer } = await import("../../src/db/sqlserver.ts");
    const conn = await openSqlServer({
      host: "127.0.0.1",
      address: "127.0.0.1",
      port: 1433,
      database: "shop",
      username: "sa",
      password: process.env.MSSQL_SA_PASSWORD ?? "ClaixLocal_Mssql1!",
      ssl: "require",
      ca: null,
      resolveHost: async (host) => host,
      readOnlyIntent: false,
    });
    await conn.exec(`BEGIN TRANSACTION; ${statements.join("; ")};`);
    return async () => {
      try {
        await conn.exec("COMMIT TRANSACTION");
      } finally {
        closeSqlServer(conn);
      }
    };
  }
  const port = engine === "mariadb" ? 3307 : 3306;
  const conn = await mysql.createConnection({ host: "127.0.0.1", port, user: "root", password: process.env.CLAIX_E2E_MYSQL_ADMIN_PASSWORD ?? "root_dev", database: "shop", allowPublicKeyRetrieval: true });
  await conn.beginTransaction();
  for (const statement of statements) await conn.query(statement);
  return async () => {
    await conn.commit();
    await conn.end();
  };
}

async function raceUntilAbort(h: Harness, sql: string, reset: () => Promise<void>, statements: string[]) {
  let last: Awaited<ReturnType<Harness["call"]>> | null = null;
  for (let i = 0; i < 16; i += 1) {
    await reset();
    // SQL Server READ COMMITTED locks readers behind an uncommitted UPDATE, so a
    // swap held before preflight makes the check wait and then see the new rows.
    // Start the check first and commit the swap in the write-recheck window.
    if (h.engine === "sqlserver") {
      const { openSqlServer, closeSqlServer } = await import("../../src/db/sqlserver.ts");
      const admin = await openSqlServer({
        host: "127.0.0.1",
        address: "127.0.0.1",
        port: 1433,
        database: "shop",
        username: "sa",
        password: process.env.MSSQL_SA_PASSWORD ?? "ClaixLocal_Mssql1!",
        ssl: "require",
        ca: null,
        resolveHost: async (host) => host,
        readOnlyIntent: false,
      });
      let settled = false;
      const pending = h.call("POST", "/check-sql", { sql }).then((result) => {
        settled = true;
        return result;
      });
      await sleep(20 + i * 25);
      try {
        if (!settled) {
          await admin.exec(`BEGIN TRANSACTION; ${statements.join("; ")};`);
          await admin.exec("COMMIT TRANSACTION");
        }
      } finally {
        closeSqlServer(admin);
      }
      last = await pending;
      if (last.body.executed !== true) return last;
      continue;
    }
    const release: () => void | Promise<void> = h.engine === "sqlite"
      ? await holdSqliteSwap(sqliteFileOf(h), statements)
      : await holdLiveSwap(statements);
    let settled = false;
    const pending = h.call("POST", "/check-sql", { sql }).then((result) => {
      settled = true;
      return result;
    });
    // SQLite preflight starts a reader child; 40 ms often commits the swap first.
    // Keep the swap uncommitted until the check is in flight, then release so the
    // write recheck / CAS sees the new snapshot. Stay under the 2 s write busy wait.
    const waitMs = h.engine === "sqlite" ? 500 + i * 150 : 200 + i * 80;
    const deadline = Date.now() + waitMs;
    while (!settled && Date.now() < deadline) await sleep(20);
    await release();
    last = await pending;
    if (last.body.executed !== true) return last;
  }
  throw new Error(`race window missed: ${JSON.stringify(last?.body)}`);
}

const resetRows = async (h: Harness) => {
  await h.admin(`update race_orders set amount = 5000, status = 'open', notes = 'a', updated_at = 't0', last_synced_at = 's0' where id = 1`);
  await h.admin(`update race_orders set amount = 50, status = 'open', notes = 'b', updated_at = 't0', last_synced_at = 's0' where id = 2`);
};

test("T1 same-count swap aborts the write", { skip: engine !== "sqlite" && !live }, async () => {
  await withHarness(async (h) => {
    const swap = h.engine === "sqlserver"
      ? ["update dbo.race_orders set amount = 1 where id = 1", "update dbo.race_orders set amount = 5000 where id = 2"]
      : ["update race_orders set amount = 1 where id = 1", "update race_orders set amount = 5000 where id = 2"];
    const res = await raceUntilAbort(h, `update ${h.table} set notes = 'claix' where amount = 5000`, () => resetRows(h), swap);
    assert.equal(res.body.executed, false, JSON.stringify(res.body));
    assert.ok(["state_changed", "execution_row_count_mismatch"].includes(res.body.code) || res.body.allowed === false, JSON.stringify(res.body));
    if (res.body.decision_id) {
      const record = findRollback(resolveRollbackRoot(h.dataDir, ".claix/rollbacks"), res.body.decision_id);
      if (record) {
        assert.equal(record.executionStatus, "not_applied");
        const refused = await h.callAdmin("POST", `/rollback/${res.body.decision_id}/apply`);
        assert.equal(refused.status, 409, JSON.stringify(refused.body));
        assert.equal(refused.body.error, "rollback_write_not_applied");
      }
    }
    if (h.engine === "sqlite") {
      assert.equal(String(h.query("select amount as v from race_orders where id = 1")[0]?.v), "1");
      assert.equal(String(h.query("select amount as v from race_orders where id = 2")[0]?.v), "5000");
      assert.equal(String(h.query("select notes as v from race_orders where id = 1")[0]?.v), "a");
    }
  });
});

test("T2 amount change on the same PK aborts", { skip: engine !== "sqlite" && !live }, async () => {
  await withHarness(async (h) => {
    const bump = h.engine === "sqlserver"
      ? ["update dbo.race_orders set amount = 5000 where id = 2"]
      : ["update race_orders set amount = 5000 where id = 2"];
    const res = await raceUntilAbort(h, `update ${h.table} set notes = 'claix' where id = 2`, () => resetRows(h), bump);
    assert.equal(res.body.executed, false, JSON.stringify(res.body));
  });
});

test("T3 updated_at only does not false-reject", { skip: engine !== "sqlite" && !live }, async () => {
  await withHarness(async (h) => {
    await h.admin(`update race_orders set updated_at = 't1', last_synced_at = 's1' where id = 2`);
    const res = await h.call("POST", "/check-sql", { sql: `update ${h.table} set notes = 'ok' where id = 2` });
    assert.equal(res.body.executed, true, JSON.stringify(res.body));
  });
});

test("T4 UI updated_at loop is not blocked for seconds", { skip: engine !== "sqlite" && !live }, async () => {
  await withHarness(async (h) => {
    const stopFlag = new SharedArrayBuffer(4);
    const worker = new Worker(fileURLToPath(new URL("./ui-writer.mjs", import.meta.url)), {
      workerData: h.engine === "sqlite"
        ? { engine: "sqlite", file: sqliteFileOf(h), sql: "update race_orders set updated_at = 'ui' where id = 2", stopFlag }
        : { engine: h.engine, sql: `update ${h.engine === "sqlserver" ? "dbo.race_orders" : "race_orders"} set updated_at = 'ui' where id = 2`, stopFlag },
    });
    await sleep(20);
    const res = await h.call("POST", "/check-sql", { sql: `update ${h.table} set notes = 'ui-ok' where id = 2` });
    const maxUi = await new Promise<number>((resolve, reject) => {
      worker.once("message", (msg: { maxUi: number }) => resolve(msg.maxUi));
      worker.once("error", reject);
      Atomics.store(new Int32Array(stopFlag), 0, 1);
      Atomics.notify(new Int32Array(stopFlag), 0);
    });
    await worker.terminate();
    assert.equal(res.body.executed, true, JSON.stringify(res.body));
    assert.ok(maxUi < 2000, `UI waited ${maxUi} ms`);
  });
});

test("T5 approval drift when amount changes", { skip: engine !== "sqlite" && !live }, async () => {
  await withHarness(async (h) => {
    const pending = await h.call("POST", "/check-sql", { sql: `update ${h.table} set status = 'cancelled' where id = 2` });
    assert.equal(pending.body.code, "needs_approval", pending.body.reason);
    await h.approve(pending.body.decision_id);
    await h.admin(`update race_orders set amount = 5000 where id = 2`);
    const redeemed = await h.call("POST", "/check-sql", { sql: `update ${h.table} set status = 'cancelled' where id = 2`, decision_id: pending.body.decision_id });
    assert.equal(redeemed.body.allowed, false, JSON.stringify(redeemed.body));
    assert.equal(redeemed.body.code, "approval_state_drift");
    const retry = await h.call("POST", "/check-sql", { sql: `update ${h.table} set status = 'cancelled' where id = 2`, decision_id: pending.body.decision_id });
    assert.equal(retry.body.code, "approval_unknown", JSON.stringify(retry.body));
  });
});

test("T6 approval survives last_synced_at", { skip: engine !== "sqlite" && !live }, async () => {
  await withHarness(async (h) => {
    const pending = await h.call("POST", "/check-sql", { sql: `update ${h.table} set status = 'cancelled' where id = 2` });
    assert.equal(pending.body.code, "needs_approval", pending.body.reason);
    await h.approve(pending.body.decision_id);
    await h.admin(`update race_orders set last_synced_at = 'later' where id = 2`);
    const redeemed = await h.call("POST", "/check-sql", { sql: `update ${h.table} set status = 'cancelled' where id = 2`, decision_id: pending.body.decision_id });
    assert.equal(redeemed.body.allowed, true, JSON.stringify(redeemed.body));
  });
});

test("T7 pending approval holds no Claix write locks", { skip: engine !== "sqlite" && !live, timeout: 45_000 }, async () => {
  await withHarness(async (h) => {
    const pending = await h.call("POST", "/check-sql", { sql: `update ${h.table} set status = 'cancelled' where id = 2` });
    assert.equal(pending.body.code, "needs_approval");
    const start = Date.now();
    await h.admin(`update race_orders set notes = 'ui-during-approval' where id = 2`);
    assert.ok(Date.now() - start < 2000);
    await sleep(30_000);
    const again = Date.now();
    await h.admin(`update race_orders set notes = 'ui-after-30s' where id = 2`);
    assert.ok(Date.now() - again < 2000);
  });
});

test("T8 preview then swap is preview_state_drift", { skip: engine !== "sqlite" && !live }, async () => {
  await withHarness(async (h) => {
    const preview = await h.call("POST", "/check-sql", { sql: `update ${h.table} set notes = 'p' where id = 2`, dry_run: true });
    assert.equal(preview.body.dry_run, true);
    assert.ok(preview.body.preview_id);
    assert.ok(String(preview.body.state_witness).startsWith("sha256:"));
    await h.admin(`update race_orders set amount = 5000 where id = 2`);
    const exec = await h.call("POST", "/check-sql", { sql: `update ${h.table} set notes = 'p' where id = 2`, preview_id: preview.body.preview_id });
    assert.equal(exec.body.code, "preview_state_drift", JSON.stringify(exec.body));
    assert.equal(exec.body.executed, false);
  });
});

test("T9 rollback apply ignores later updated_at", { skip: engine !== "sqlite" && !live }, async () => {
  await withHarness(async (h) => {
    const written = await h.call("POST", "/check-sql", { sql: `update ${h.table} set notes = 'written' where id = 2` });
    assert.equal(written.body.executed, true, JSON.stringify(written.body));
    await h.admin(`update race_orders set updated_at = 'after' where id = 2`);
    const applied = await h.callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
  });
});

test("T10 rollback apply drifts when SET column changes", { skip: engine !== "sqlite" && !live }, async () => {
  await withHarness(async (h) => {
    const written = await h.call("POST", "/check-sql", { sql: `update ${h.table} set notes = 'written' where id = 2` });
    assert.equal(written.body.executed, true, JSON.stringify(written.body));
    await h.admin(`update race_orders set notes = 'human' where id = 2`);
    const applied = await h.callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
    assert.equal(applied.status, 409, JSON.stringify(applied.body));
    assert.equal(applied.body.error, "rollback_drifted");
  });
});

test("T11 sibling invariant inserted before apply aborts", { skip: engine !== "sqlite" && !live }, async () => {
  await withHarness(async (h) => {
    const written = await h.call("POST", "/check-sql", { sql: `update ${h.table} set notes = 'inv' where id = 2` });
    assert.equal(written.body.executed, true, JSON.stringify(written.body));
    await h.admin(`insert into race_refunds values (1, 2)`);
    const applied = await h.callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
    assert.equal(applied.status, 409, JSON.stringify(applied.body));
    assert.equal(applied.body.error, "rollback_invariant_drifted");
    if (h.engine === "sqlite") {
      assert.equal(String(h.query("select notes as v from race_orders where id = 2")[0]?.v), "inv");
    }
    const shown = await h.callAdmin("GET", `/rollback/${written.body.decision_id}`);
    assert.equal(shown.status, 200, JSON.stringify(shown.body));
    assert.equal(shown.body.status, "captured");
    const record = findRollback(resolveRollbackRoot(h.dataDir, ".claix/rollbacks"), written.body.decision_id);
    assert.equal(record?.executionStatus, "executed");
    assert.equal(record?.appliedAt, null);
  });
});

test("T12 two agents on the same PK: one wins", { skip: engine !== "sqlite" && !live }, async () => {
  await withHarness(async (h) => {
    const [a, b] = await Promise.all([
      h.call("POST", "/check-sql", { sql: `update ${h.table} set notes = 'a1' where id = 2` }),
      h.call("POST", "/check-sql", { sql: `update ${h.table} set notes = 'a2' where id = 2` }),
    ]);
    const wins = [a, b].filter((item) => item.body.executed === true);
    const losses = [a, b].filter((item) => item.body.executed !== true);
    assert.equal(wins.length >= 1, true, JSON.stringify([a.body, b.body]));
    if (losses.length) assert.ok(["state_changed", "execution_row_count_mismatch"].includes(losses[0].body.code) || losses[0].body.allowed === false);
  });
});

async function seedNoPk() {
  if (engine === "sqlite") return;
  if (engine === "postgres") {
    await liveAdmin(`
      drop table if exists race_orders;
      create table race_orders (
        id integer not null unique,
        amount integer not null,
        status text not null,
        notes text,
        updated_at text not null,
        last_synced_at text
      );
      insert into race_orders values (1, 50, 'open', 'a', 't0', 's0');
      grant select, insert, update, delete on race_orders to claix_agent;
    `);
    return;
  }
  if (engine === "sqlserver") {
    await liveAdmin(`
      if object_id('dbo.race_orders','U') is not null drop table dbo.race_orders;
      create table dbo.race_orders (
        id int not null unique,
        amount int not null,
        status nvarchar(20) not null,
        notes nvarchar(40) null,
        updated_at nvarchar(40) not null,
        last_synced_at nvarchar(40) null
      );
      insert into dbo.race_orders values (1, 50, N'open', N'a', N't0', N's0');
      grant select, insert, update, delete on dbo.race_orders to claix_agent;
    `);
    return;
  }
  await liveAdmin(`
    drop table if exists race_orders;
    create table race_orders (
      id int not null unique,
      amount int not null,
      status varchar(20) not null,
      notes varchar(40),
      updated_at varchar(40) not null,
      last_synced_at varchar(40)
    );
    insert into race_orders values (1, 50, 'open', 'a', 't0', 's0');
    grant select, insert, update, delete on shop.race_orders to 'claix_agent'@'%';
  `);
}

test("T13 execute_on_allow without PK is denied", { skip: engine !== "sqlite" && !live }, async () => {
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-t13-cfg-"));
  writeConfig(cfg, true, false, false);
  if (engine === "sqlite") {
    const dir = mkdtempSync(path.join(tmpdir(), "claix-t13-"));
    const file = path.join(dir, "app.sqlite");
    const db = new DatabaseSync(file);
    db.exec("create table race_orders (id integer not null unique, amount integer, status text, notes text, updated_at text, last_synced_at text); insert into race_orders values (1, 50, 'open', 'a', 't0', 's0');");
    db.close();
    const { call, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
    try {
      const res = await call("POST", "/check-sql", { sql: "update race_orders set notes = 'x' where id = 1" });
      assert.equal(res.body.code, "execute_on_allow_requires_pk", JSON.stringify(res.body));
      assert.equal(res.body.executed, false);
      const doctor = spawnSync(process.execPath, ["--import", "tsx", path.resolve("src/cli.ts"), "doctor", "--json"], {
        encoding: "utf8",
        env: { ...process.env, CLAIX_API_KEY: "doctor-test-key-0123456789", CLAIX_CONFIG_DIR: cfg, CLAIX_DATA_DIR: path.join(dir, "data"), CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file },
      });
      assert.match(doctor.stdout, /execute_on_allow_requires_pk/);
    } finally {
      await close();
    }
    return;
  }
  await seedNoPk();
  clearCatalogCache();
  const db = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith("CLAIX_DB_")));
  const { call, close } = testApp(db, cfg);
  try {
    const table = engine === "sqlserver" ? "dbo.race_orders" : "race_orders";
    const res = await call("POST", "/check-sql", { sql: `update ${table} set notes = 'x' where id = 1` });
    assert.equal(res.body.code, "execute_on_allow_requires_pk", JSON.stringify(res.body));
    assert.equal(res.body.executed, false);
    const doctor = spawnSync(process.execPath, ["--import", "tsx", path.resolve("src/cli.ts"), "doctor", "--json"], {
      encoding: "utf8",
      env: { ...process.env, CLAIX_API_KEY: process.env.CLAIX_API_KEY ?? "doctor-test-key-0123456789", CLAIX_CONFIG_DIR: cfg, CLAIX_DATA_DIR: mkdtempSync(path.join(tmpdir(), "claix-t13-doc-")) },
    });
    assert.match(`${doctor.stdout}\n${doctor.stderr}`, /execute_on_allow_requires_pk/);
  } finally {
    await close();
    await seedLive();
    clearCatalogCache();
  }
});

test("T14 DDL plus execute_on_allow loads and can execute when the covering rule opts in", () => {
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-t14-"));
  mkdirSync(path.join(cfg, "guards"), { recursive: true });
  writeFileSync(path.join(cfg, "guards", "bad.yaml"), `
operation: drop
execute_on_allow: true
rules:
  - title: no
    applies_to: race_orders
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  const config = loadConfig(cfg, "main");
  assert.equal(config.guards[0]?.executeOnAllow, true);
  assert.equal(executeOnAllowFor(config.guards[0]!.rules, "sqlite", "drop", "main.race_orders"), true);
});

test("T15 check-only approval stays unexecuted; apply needs preimageVerified", { skip: engine !== "sqlite" && !live }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-t15-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table race_orders (id integer primary key, amount integer not null, status text not null, notes text, updated_at text not null, last_synced_at text);
    insert into race_orders values (2, 50, 'open', 'b', 't0', 's0');
  `);
  db.close();
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-t15-cfg-"));
  writeConfig(cfg, false, true, false);
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const pending = await app.call("POST", "/check-sql", { sql: "update race_orders set status = 'cancelled' where id = 2" });
    assert.equal(pending.body.code, "needs_approval");
    assert.equal(pending.body.executed, false);
    await app.approve(pending.body.decision_id);
    const redeemed = await app.call("POST", "/check-sql", { sql: "update race_orders set status = 'cancelled' where id = 2", decision_id: pending.body.decision_id });
    assert.equal(redeemed.body.allowed, true, redeemed.body.reason);
    assert.equal(redeemed.body.executed, false);
    const writer = new DatabaseSync(file);
    writer.exec("update race_orders set status = 'cancelled' where id = 2");
    writer.close();
    const record = findRollback(resolveRollbackRoot(app.dataDir, ".claix/rollbacks"), redeemed.body.decision_id);
    assert.ok(record);
    assert.equal(record!.preimageVerified, false);
    const applied = await app.callAdmin("POST", `/rollback/${redeemed.body.decision_id}/apply`);
    assert.equal(applied.status, 409);
    assert.equal(applied.body.error, "rollback_preimage_unverified");
  } finally {
    await app.close();
  }
});

test("empty or garbage expected_witness fails closed", { skip: engine !== "sqlite" }, async () => {
  await withHarness(async (h) => {
    const empty = await h.call("POST", "/check-sql", { sql: `update ${h.table} set notes = 'x' where id = 2`, expected_witness: "" });
    assert.equal(empty.status, 400, JSON.stringify(empty.body));
    const junk = await h.call("POST", "/check-sql", { sql: `update ${h.table} set notes = 'x' where id = 2`, expected_witness: "basura" });
    assert.equal(junk.status, 400, JSON.stringify(junk.body));
  });
});

test("preview SET a cannot execute SET b with the same witness", { skip: engine !== "sqlite" && !live }, async () => {
  await withHarness(async (h) => {
    const preview = await h.call("POST", "/check-sql", { sql: `update ${h.table} set status = 'a' where id = 2`, dry_run: true });
    assert.ok(preview.body.state_witness, JSON.stringify(preview.body));
    const exec = await h.call("POST", "/check-sql", {
      sql: `update ${h.table} set status = 'b' where id = 2`,
      expected_witness: preview.body.state_witness,
    });
    assert.equal(exec.body.code, "preview_state_drift", JSON.stringify(exec.body));
    assert.equal(exec.body.executed, false);
  });
});

test("phantom insert before the write recheck trips max_rows", { skip: engine !== "sqlite" && !live }, async () => {
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-phantom-cfg-"));
  mkdirSync(path.join(cfg, "guards"), { recursive: true });
  writeFileSync(path.join(cfg, "guards", "race-update.yaml"), `
operation: update
rollback: true
execute_on_allow: true
rules:
  - id: one-open
    title: One open row
    applies_to: race_orders
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: One row.
`);
  writeFileSync(path.join(cfg, "rollback.yaml"), "allow_apply: true\n");
  let sqliteFile: string | undefined;
  if (engine === "sqlite") {
    const dir = mkdtempSync(path.join(tmpdir(), "claix-phantom-"));
    sqliteFile = path.join(dir, "app.sqlite");
    const db = new DatabaseSync(sqliteFile);
    db.exec(`
      pragma journal_mode = WAL;
      create table race_orders (id integer primary key, amount integer not null, status text not null, notes text, updated_at text not null, last_synced_at text);
      insert into race_orders values (1, 5000, 'paid', 'a', 't0', 's0'), (2, 50, 'open', 'b', 't0', 's0');
    `);
    db.close();
  } else {
    await seedLive();
    await liveAdmin(engine === "sqlserver" ? "update dbo.race_orders set status = N'paid' where id = 1" : "update race_orders set status = 'paid' where id = 1");
  }
  const dbEnv = engine === "sqlite"
    ? { CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: sqliteFile }
    : Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith("CLAIX_DB_")));
  const app = testApp(dbEnv, cfg);
  const harness: Harness = {
    engine,
    ...app,
    file: sqliteFile,
    table: engine === "sqlserver" ? "dbo.race_orders" : "race_orders",
    admin: engine === "sqlite"
      ? async (sql) => {
        const conn = new DatabaseSync(sqliteFile!, { timeout: 2000 });
        try { conn.exec(sql); } finally { conn.close(); }
      }
      : liveAdmin,
    query: engine === "sqlite"
      ? (sql) => {
        const conn = new DatabaseSync(sqliteFile!, { readOnly: true });
        const rows = conn.prepare(sql).all() as Record<string, unknown>[];
        conn.close();
        return rows;
      }
      : liveQuery,
  };
  try {
    const insertSql = engine === "sqlserver"
      ? "insert into dbo.race_orders values (3, 40, N'open', N'c', N't0', N's0')"
      : "insert into race_orders values (3, 40, 'open', 'c', 't0', 's0')";
    const fastAdmin = async (sql: string) => {
      if (engine === "postgres") {
        const conn = postgres("postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop", { max: 1, onnotice: () => {} });
        try { await conn.unsafe(sql); } finally { await conn.end({ timeout: 1 }); }
        return;
      }
      if (engine === "mysql" || engine === "mariadb") {
        const conn = await mysql.createConnection({ host: "127.0.0.1", port: engine === "mariadb" ? 3307 : 3306, user: "root", password: process.env.CLAIX_E2E_MYSQL_ADMIN_PASSWORD ?? "root_dev", database: "shop", allowPublicKeyRetrieval: true });
        try { await conn.query(sql); } finally { await conn.end(); }
        return;
      }
      if (engine === "sqlserver") {
        const { openSqlServer, closeSqlServer } = await import("../../src/db/sqlserver.ts");
        const conn = await openSqlServer({
          host: "127.0.0.1",
          address: "127.0.0.1",
          port: 1433,
          database: "shop",
          username: "sa",
          password: process.env.MSSQL_SA_PASSWORD ?? "ClaixLocal_Mssql1!",
          ssl: "require",
          ca: null,
          resolveHost: async (host) => host,
          readOnlyIntent: false,
        });
        try { await conn.exec(sql); } finally { closeSqlServer(conn); }
        return;
      }
      await harness.admin(sql);
    };
    let res: Awaited<ReturnType<Harness["call"]>> | null = null;
    for (let i = 0; i < 16; i += 1) {
      await fastAdmin(engine === "sqlserver" ? "delete from dbo.race_orders where id = 3" : "delete from race_orders where id = 3");
      await fastAdmin(engine === "sqlserver" ? "update dbo.race_orders set notes = N'b', status = N'open' where id = 2" : "update race_orders set notes = 'b', status = 'open' where id = 2");
      // Insert after preflight starts and before the write recheck. A row lock held
      // across the recheck would let the phantom land after the open WHERE read,
      // and CAS would then pin only the snapshot PK.
      const pending = harness.call("POST", "/check-sql", { sql: `update ${harness.table} set notes = 'one' where status = 'open'` });
      await sleep(engine === "sqlite" ? 20 + i * 10 : 4 + i * 4);
      await fastAdmin(insertSql);
      res = await pending;
      if (res.body.executed !== true) break;
    }
    if (!res) throw new Error("phantom race produced no result");
    assert.equal(res.body.executed, false, JSON.stringify(res.body));
    if (engine === "sqlite") {
      assert.equal(String(harness.query("select notes as v from race_orders where id = 2")[0]?.v), "b");
    }
  } finally {
    await app.close();
  }
});

test("composite PK is pinned by CAS and state_witness", { skip: engine !== "sqlite" }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-comp-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table race_orders (
      tenant_id integer not null,
      id integer not null,
      amount integer not null,
      status text not null,
      notes text,
      updated_at text not null,
      last_synced_at text,
      primary key (tenant_id, id)
    );
    insert into race_orders values (1, 2, 50, 'open', 'b', 't0', 's0');
  `);
  db.close();
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-comp-cfg-"));
  writeConfig(cfg, true, false, false);
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const written = await app.call("POST", "/check-sql", { sql: "update race_orders set notes = 'comp' where tenant_id = 1 and id = 2" });
    assert.equal(written.body.executed, true, JSON.stringify(written.body));
    assert.ok(String(written.body.state_witness).startsWith("sha256:"));
    const conn = new DatabaseSync(file, { readOnly: true });
    assert.equal(String(conn.prepare("select notes as v from race_orders where tenant_id = 1 and id = 2").get()?.v), "comp");
    conn.close();
  } finally {
    await app.close();
  }
});

test("CAS sub-batches roll back when the last row drifts", { skip: engine !== "sqlite" }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-batch-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table race_orders (
      id integer primary key,
      amount integer not null,
      status text not null,
      notes text,
      updated_at text not null,
      last_synced_at text
    );
  `);
  const insert = db.prepare("insert into race_orders values (?, 10, 'open', 'n', 't0', 's0')");
  for (let i = 1; i <= 6; i += 1) insert.run(i);
  db.close();
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-batch-cfg-"));
  mkdirSync(path.join(cfg, "guards"), { recursive: true });
  writeFileSync(path.join(cfg, "guards", "race-update.yaml"), `
operation: update
rollback: true
execute_on_allow: true
rules:
  - id: race-amount
    title: Amount may change
    applies_to: race_orders
    effect: allow
    allow_when:
      op: lte
      left: { op: col, row: old, column: amount }
      right: { op: lit, type: number, value: "10000" }
    deny_message: Amount is too high.
`);
  writeFileSync(path.join(cfg, "rollback.yaml"), "allow_apply: true\n");
  const previous = process.env.CLAIX_CAS_PARAM_LIMIT;
  process.env.CLAIX_CAS_PARAM_LIMIT = "4";
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    let res: Awaited<ReturnType<typeof app.call>> | null = null;
    for (let i = 0; i < 8; i += 1) {
      const reset = new DatabaseSync(file);
      reset.exec("update race_orders set amount = 10, notes = 'n'");
      reset.close();
      const release = await holdSqliteSwap(file, ["update race_orders set amount = 11 where id = 6"]);
      let settled = false;
      const pending = app.call("POST", "/check-sql", { sql: "update race_orders set notes = 'batch' where status = 'open'" }).then((result) => {
        settled = true;
        return result;
      });
      const deadline = Date.now() + 500 + i * 150;
      while (!settled && Date.now() < deadline) await sleep(20);
      release();
      res = await pending;
      if (res.body.executed !== true) break;
    }
    assert.ok(res);
    assert.equal(res!.body.executed, false, JSON.stringify(res!.body));
    const conn = new DatabaseSync(file, { readOnly: true });
    const notes = conn.prepare("select notes as v from race_orders order by id").all() as { v: string }[];
    conn.close();
    assert.deepEqual(notes.map((row) => row.v), ["n", "n", "n", "n", "n", "n"]);
  } finally {
    if (previous === undefined) delete process.env.CLAIX_CAS_PARAM_LIMIT;
    else process.env.CLAIX_CAS_PARAM_LIMIT = previous;
    await app.close();
  }
});
