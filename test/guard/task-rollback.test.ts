// Session-level task undo: MT1-MT6 on SQLite, plus live engines when reachable.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { closeAllTargets, disablePersistentPools, enablePersistentPools } from "../../src/db/target.ts";
import { ADMIN_KEY, testApp } from "../helpers.ts";

function sqliteFile(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-task-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table orders (id integer primary key, status text not null, amount integer not null);
    create table order_items (id integer primary key, order_id integer not null references orders(id), sku text not null);
    create table refunds (id integer primary key, order_id integer not null);
    create table notes (id integer primary key, body text not null);
    insert into orders values (101, 'pending', 10), (102, 'pending', 20), (103, 'pending', 30);
    insert into notes values (1, 'n');
  `);
  db.close();
  return file;
}

function configDir(extra: Record<string, string> = {}): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-task-cfg-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\n");
  writeFileSync(path.join(dir, "guards", "orders-insert.yaml"), `
operation: insert
rollback: true
execute_on_allow: true
rules:
  - title: Insert one order
    applies_to: orders
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: One row.
`);
  writeFileSync(path.join(dir, "guards", "orders-update.yaml"), `
operation: update
rollback:
  enabled: true
  invariants:
    - { name: no_refund, sql: "select 1 from refunds where order_id = :pk", expect: empty }
execute_on_allow: true
rules:
  - title: Update one order
    applies_to: orders
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: One row.
`);
  writeFileSync(path.join(dir, "guards", "items-insert.yaml"), `
operation: insert
rollback: true
rollback_scope: rows_only
execute_on_allow: true
rules:
  - title: Insert one item
    applies_to: order_items
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: One row.
`);
  writeFileSync(path.join(dir, "guards", "refunds-insert.yaml"), `
operation: insert
rollback: true
rollback_scope: rows_only
execute_on_allow: true
rules:
  - title: Insert one refund
    applies_to: refunds
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: One row.
`);
  writeFileSync(path.join(dir, "guards", "notes-update-gap.yaml"), `
operation: update
execute_on_allow: true
rules:
  - id: gap-note
    title: Note gap write
    applies_to: notes
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: One row.
`);
  for (const [name, text] of Object.entries(extra)) writeFileSync(path.join(dir, name), text);
  return dir;
}

function q(file: string, sql: string): Record<string, unknown>[] {
  const db = new DatabaseSync(file, { readOnly: true });
  const rows = db.prepare(sql).all() as Record<string, unknown>[];
  db.close();
  return rows;
}

function exec(file: string, sql: string) {
  const db = new DatabaseSync(file);
  db.exec(sql);
  db.close();
}

test("MT1 sqlite: FK chain and double PK mutation fold and apply 3-2-1", async () => {
  const file = sqliteFile();
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir());
  try {
    const a = await app.call("POST", "/check-sql", { sql: "insert into orders (id, status, amount) values (201, 'pending', 5)", task_id: "mt1" });
    assert.equal(a.body.executed, true, JSON.stringify(a.body));
    const b = await app.call("POST", "/check-sql", { sql: "update orders set status = 'confirmed' where id = 201", task_id: "mt1" });
    assert.equal(b.body.executed, true, JSON.stringify(b.body));
    const c = await app.call("POST", "/check-sql", { sql: "insert into order_items (id, order_id, sku) values (1, 201, 'sku')", task_id: "mt1" });
    assert.equal(c.body.executed, true, JSON.stringify(c.body));
    const verify = await app.callAdmin("POST", "/rollback/task/mt1/verify");
    assert.equal(verify.status, 200, JSON.stringify(verify.body));
    const apply = await app.callAdmin("POST", "/rollback/task/mt1/apply", {});
    assert.equal(apply.status, 200, JSON.stringify(apply.body));
    assert.equal(q(file, "select count(*) as n from orders where id = 201")[0].n, 0);
    assert.equal(q(file, "select count(*) as n from order_items")[0].n, 0);
  } finally {
    await app.close();
  }
});

test("MT2 sqlite: apply is all-or-nothing when step 1 drifted", async () => {
  const file = sqliteFile();
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'a' where id = 101", task_id: "t_atomic" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'b' where id = 102", task_id: "t_atomic" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'c' where id = 103", task_id: "t_atomic" })).body.executed, true);
    exec(file, "update orders set status = 'ui' where id = 101");
    const apply = await app.callAdmin("POST", "/rollback/task/t_atomic/apply", {});
    assert.equal(apply.status, 409, JSON.stringify(apply.body));
    assert.equal(q(file, "select status from orders where id = 102")[0].status, "b");
    assert.equal(q(file, "select status from orders where id = 103")[0].status, "c");
    const shown = await app.callAdmin("GET", "/rollback/task/t_atomic");
    assert.equal(shown.body.steps.every((step: { status: string }) => step.status === "executed"), true, JSON.stringify(shown.body));
  } finally {
    await app.close();
  }
});

test("MT3 sqlite: intra-task refund undoes; external refund aborts", async () => {
  const file = sqliteFile();
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 101", task_id: "mt3" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "insert into refunds (id, order_id) values (1, 101)", task_id: "mt3" })).body.executed, true);
    const ok = await app.callAdmin("POST", "/rollback/task/mt3/apply", {});
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal(q(file, "select status from orders where id = 101")[0].status, "pending");
    assert.equal(q(file, "select count(*) as n from refunds")[0].n, 0);

    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 101", task_id: "mt3b" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "insert into refunds (id, order_id) values (2, 101)", task_id: "mt3b" })).body.executed, true);
    exec(file, "insert into refunds (id, order_id) values (9, 101)");
    const blocked = await app.callAdmin("POST", "/rollback/task/mt3b/apply", {});
    assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
    assert.equal(q(file, "select status from orders where id = 101")[0].status, "cancelled");
    assert.equal(q(file, "select count(*) as n from refunds where order_id = 101")[0].n, 2);
  } finally {
    await app.close();
  }
});

test("MT4 sqlite: human drift between task steps fails closed", async () => {
  const file = sqliteFile();
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'processing' where id = 101", task_id: "mt4" })).body.executed, true);
    exec(file, "update orders set status = 'manual_hold' where id = 101");
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 101", task_id: "mt4" })).body.executed, true);
    const verify = await app.callAdmin("POST", "/rollback/task/mt4/verify");
    assert.equal(verify.status, 409, JSON.stringify(verify.body));
    const apply = await app.callAdmin("POST", "/rollback/task/mt4/apply", {});
    assert.equal(apply.status, 409, JSON.stringify(apply.body));
    assert.equal(q(file, "select status from orders where id = 101")[0].status, "cancelled");
  } finally {
    await app.close();
  }
});

test("MT5 sqlite: coverage gap blocks; deny and dry_run do not", async () => {
  const file = sqliteFile();
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'one' where id = 101", task_id: "mt5" })).body.executed, true);
    const gap = await app.call("POST", "/check-sql", { sql: "update notes set body = 'gap' where id = 1", task_id: "mt5" });
    assert.equal(gap.body.executed, true, JSON.stringify(gap.body));
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'three' where id = 103", task_id: "mt5" })).body.executed, true);
    const blocked = await app.callAdmin("POST", "/rollback/task/mt5/verify");
    assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
    assert.equal(blocked.body.error, "task_rollback_incomplete_coverage");

    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'one' where id = 101", task_id: "mt5ok" })).body.executed, true);
    const denied = await app.call("POST", "/check-sql", { sql: "update orders set status = 'nope' where id in (101, 102)", task_id: "mt5ok" });
    assert.equal(denied.body.allowed, false);
    const preview = await app.call("POST", "/check-sql", { sql: "update orders set status = 'x' where id = 103", task_id: "mt5ok", dry_run: true });
    assert.equal(preview.body.dry_run, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'three' where id = 103", task_id: "mt5ok" })).body.executed, true);
    const ok = await app.callAdmin("POST", "/rollback/task/mt5ok/apply", {});
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
  } finally {
    await app.close();
  }
});

test("MT6 sqlite: concurrent task apply lets one winner through", async () => {
  const file = sqliteFile();
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'z' where id = 101", task_id: "mt6" })).body.executed, true);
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

test("MT0 postgres: cold write pool completes execute and task apply under 3s", { timeout: 8_000 }, async () => {
  const postgres = (await import("postgres")).default;
  const admin = postgres("postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop", { max: 1, prepare: false, onnotice: () => {} });
  try {
    await admin`select 1`;
  } catch {
    await admin.end({ timeout: 1 }).catch(() => {});
    return;
  }
  await admin`drop table if exists task_cold`;
  await admin`create table task_cold (id integer primary key, status text not null)`;
  await admin`insert into task_cold values (1, 'pending')`;
  await admin`grant select, insert, update, delete on task_cold to claix_agent`;
  await admin.end({ timeout: 1 });

  await closeAllTargets();
  disablePersistentPools();
  enablePersistentPools({ max: 1 });
  const dir = mkdtempSync(path.join(tmpdir(), "claix-task-cold-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\n");
  writeFileSync(path.join(dir, "guards", "cold-update.yaml"), `
operation: update
rollback: true
execute_on_allow: true
rules:
  - title: Update cold row
    applies_to: task_cold
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: One row.
`);
  const started = Date.now();
  const app = testApp({
    CLAIX_DB_ENGINE: "postgres",
    CLAIX_DB_HOST: "127.0.0.1",
    CLAIX_DB_PORT: "5432",
    CLAIX_DB_NAME: "shop",
    CLAIX_DB_USER: "claix_agent",
    CLAIX_DB_PASSWORD: "claix_agent_dev",
    CLAIX_DB_SSL: "disable",
  }, dir);
  try {
    const written = await app.call("POST", "/check-sql", { sql: "update task_cold set status = 'done' where id = 1", task_id: "mt0" });
    assert.equal(written.body.executed, true, JSON.stringify(written.body));
    const applied = await app.callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    assert.ok(Date.now() - started < 3_000, `cold pool took ${Date.now() - started} ms`);
    const again = await app.call("POST", "/check-sql", { sql: "update task_cold set status = 'done' where id = 1", task_id: "mt0b" });
    assert.equal(again.body.executed, true, JSON.stringify(again.body));
    const admin = (await import("postgres")).default("postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop", { max: 1, prepare: false, onnotice: () => {} });
    await admin`update task_cold set status = 'ui' where id = 1`;
    await admin.end({ timeout: 1 });
    const drifted = await app.callAdmin("POST", "/rollback/task/mt0b/apply", {});
    assert.equal(drifted.status, 409, JSON.stringify(drifted.body));
    const recovered = await app.call("POST", "/check-sql", { sql: "update task_cold set status = 'ok' where id = 1", task_id: "mt0c" });
    assert.equal(recovered.body.executed, true, JSON.stringify(recovered.body));
    const taskApplied = await app.callAdmin("POST", "/rollback/task/mt0c/apply", {});
    assert.equal(taskApplied.status, 200, JSON.stringify(taskApplied.body));
  } finally {
    await app.close();
    await closeAllTargets();
    disablePersistentPools();
  }
});
