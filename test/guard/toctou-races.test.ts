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
import { findRollback, resolveRollbackRoot } from "../../src/guard/rollback/store.ts";
import postgres from "postgres";
import mysql from "mysql2/promise";
import { loadConfig } from "../../src/config/index.ts";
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
  }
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
    const password = process.env.MSSQL_SA_PASSWORD ?? "ClaixLocal_Mssql1!";
    const batch = `BEGIN TRANSACTION; ${statements.join("; ")}; WAITFOR DELAY '00:00:01'; COMMIT TRANSACTION;`;
    const pending = execFileAsync("docker", ["exec", "claix-e2e-mssql", "/opt/mssql-tools18/bin/sqlcmd", "-C", "-S", "localhost", "-U", "sa", "-P", password, "-d", "shop", "-b", "-I", "-Q", batch]);
    await sleep(50);
    return async () => { await pending; };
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
  for (let i = 0; i < 8; i += 1) {
    await reset();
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
      if (record) assert.equal(record.executionStatus, "not_applied");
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

test("T13 execute_on_allow without PK is denied", { skip: engine !== "sqlite" }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-t13-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec("create table race_orders (id integer, amount integer, status text, notes text, updated_at text, last_synced_at text); insert into race_orders values (1, 50, 'open', 'a', 't0', 's0');");
  db.close();
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-t13-cfg-"));
  writeConfig(cfg, true, false, false);
  const { call, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const res = await call("POST", "/check-sql", { sql: "update race_orders set notes = 'x' where id = 1" });
    assert.equal(res.body.code, "execute_on_allow_requires_pk", JSON.stringify(res.body));
    assert.equal(res.body.executed, false);
  } finally {
    await close();
  }
});

test("T14 DDL plus execute_on_allow stays invalid", () => {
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
  assert.throws(() => loadConfig(cfg, "main"));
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
