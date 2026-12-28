// Session-level task undo: MT1-MT6 on SQLite, plus live engines when reachable.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, unlinkSync, writeFileSync } from "node:fs";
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
  writeFileSync(path.join(dir, "guards", "orders-delete.yaml"), `
operation: delete
rollback: true
execute_on_allow: true
rules:
  - title: Delete one order
    applies_to: orders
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
    const verified = await app.callAdmin("POST", "/rollback/task/mt3/verify");
    assert.equal(verified.status, 200, JSON.stringify(verified.body));
    assert.equal(verified.body.status, "ready_to_revert");
    assert.equal(verified.body.deferred_invariants?.[0]?.status, "deferred_to_apply");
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
    const cleanup = (await import("postgres")).default("postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop", { max: 1, prepare: false, onnotice: () => {} });
    try {
      await cleanup`drop table if exists task_cold`;
    } catch {
      // The live shop database is optional for this suite.
    } finally {
      await cleanup.end({ timeout: 1 }).catch(() => {});
    }
  }
});

function txnCount(sql: string, dialect: "sqlite" | "postgres" | "mysql" | "sqlserver") {
  const text = sql.replace(/--.*$/gm, "");
  if (dialect === "sqlite") {
    return {
      begin: (text.match(/\bBEGIN IMMEDIATE\b/gi) ?? []).length,
      commit: (text.match(/\bCOMMIT\b/gi) ?? []).length,
    };
  }
  if (dialect === "sqlserver") {
    return {
      begin: (text.match(/\bBEGIN TRANSACTION\b/gi) ?? []).length,
      commit: (text.match(/\bCOMMIT TRANSACTION\b/gi) ?? []).length,
    };
  }
  if (dialect === "mysql") {
    return {
      begin: (text.match(/\bSTART TRANSACTION\b/gi) ?? []).length,
      commit: (text.match(/\bCOMMIT\b/gi) ?? []).length,
    };
  }
  return {
    begin: (text.match(/\bBEGIN\b/gi) ?? []).length,
    commit: (text.match(/\bCOMMIT\b/gi) ?? []).length,
  };
}

test("HTTP task routes: encode, reject, and stay ahead of /rollback/:id", async () => {
  const file = sqliteFile();
  const cfg = configDir();
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const taskId = "job:1/a b";
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'enc' where id = 101", task_id: taskId })).body.executed, true);
    const shown = await app.call("GET", `/rollback/task/${encodeURIComponent(taskId)}?sql=1`);
    assert.equal(shown.status, 200, JSON.stringify(shown.body));
    assert.equal(shown.body.task_id, taskId);
    assert.equal(typeof shown.body.sql, "string");
    const counts = txnCount(shown.body.sql, "sqlite");
    assert.equal(counts.begin, 1, shown.body.sql);
    assert.equal(counts.commit, 1, shown.body.sql);
    const verified = await app.call("POST", `/rollback/task/${encodeURIComponent(taskId)}/verify`);
    assert.equal(verified.status, 200, JSON.stringify(verified.body));
    const empty = await app.call("GET", "/rollback/task/%20");
    assert.equal(empty.status, 400, JSON.stringify(empty.body));
    const control = await app.call("GET", "/rollback/task/job%0A1");
    assert.equal(control.status, 400, JSON.stringify(control.body));
    const overlong = await app.call("GET", `/rollback/task/${"a".repeat(201)}`);
    assert.equal(overlong.status, 400, JSON.stringify(overlong.body));
    const collide = await app.call("GET", "/rollback/task");
    assert.equal(collide.status, 400, JSON.stringify(collide.body));
    assert.equal(collide.body.error, "invalid_rollback_id");
  } finally {
    await app.close();
  }
});

test("CLI and MCP invoke task verify and apply", async () => {
  const file = sqliteFile();
  const cfg = configDir();
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'cli' where id = 101", task_id: "cli-task" })).body.executed, true);
    const { spawnSync } = await import("node:child_process");
    const cli = (args: string[]) => spawnSync(process.execPath, ["--import", "tsx", path.resolve("src/cli.ts"), ...args], {
      encoding: "utf8",
      env: {
        ...process.env,
        CLAIX_API_KEY: "test-key-0123456789abcdef",
        CLAIX_ADMIN_KEY: ADMIN_KEY,
        CLAIX_CONFIG_DIR: cfg,
        CLAIX_DATA_DIR: app.dataDir,
        CLAIX_DB_ENGINE: "sqlite",
        CLAIX_DB_PATH: file,
      },
    });
    const listed = cli(["rollback", "task", "cli-task", "--json"]);
    assert.equal(listed.status, 0, listed.stderr + listed.stdout);
    const sql = cli(["rollback", "task", "cli-task", "--sql"]);
    assert.equal(sql.status, 0, sql.stderr);
    assert.equal(txnCount(sql.stdout, "sqlite").begin, 1, sql.stdout);
    const applied = cli(["rollback", "task", "cli-task", "--apply"]);
    assert.equal(applied.status, 0, applied.stderr + applied.stdout);
    assert.equal(q(file, "select status from orders where id = 101")[0].status, "pending");

    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'mcp' where id = 102", task_id: "mcp-task" })).body.executed, true);
    const verify = await app.call("POST", "/mcp", { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "claix_verify_task_rollback", arguments: { task_id: "mcp-task" } } });
    assert.equal(verify.body.result.isError, false, JSON.stringify(verify.body));
    const apply = await app.call("POST", "/mcp", { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "claix_apply_task_rollback", arguments: { task_id: "mcp-task" } } });
    assert.equal(apply.body.result.isError, false, JSON.stringify(apply.body));
    assert.equal(q(file, "select status from orders where id = 102")[0].status, "pending");
  } finally {
    await app.close();
  }
});

test("tenant A cannot inspect or revert tenant B task_id 1", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-task-tenant-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table orders (id integer primary key, tenant_id integer not null, status text not null, amount integer not null);
    insert into orders values (101, 1, 'pending', 10), (102, 2, 'pending', 20);
  `);
  db.close();
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-task-tenant-cfg-"));
  mkdirSync(path.join(cfg, "guards"), { recursive: true });
  writeFileSync(path.join(cfg, "rollback.yaml"), "allow_apply: true\n");
  writeFileSync(path.join(cfg, "guards", "orders-update.yaml"), `
operation: update
rollback: true
execute_on_allow: true
rules:
  - title: Update one order
    applies_to: orders
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: One row.
`);
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  const tenant = (id: number) => ({ "x-claix-tenant-conf": JSON.stringify({ rules: [{ tables: ["orders"], any_of: [{ tenant_id: id }] }] }) });
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'a' where id = 101", task_id: "1" }, undefined, tenant(1))).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'b' where id = 102", task_id: "1" }, undefined, tenant(2))).body.executed, true);
    const mixed = await app.callAdmin("GET", "/rollback/task/1");
    assert.equal(mixed.status, 409, JSON.stringify(mixed.body));
    assert.equal(mixed.body.error, "task_rollback_ambiguous_tenant");
    const aShow = await app.call("GET", "/rollback/task/1", undefined, undefined, tenant(1));
    assert.equal(aShow.status, 200, JSON.stringify(aShow.body));
    assert.equal(aShow.body.steps.length, 1);
    const aSql = await app.call("GET", "/rollback/task/1?sql=1", undefined, undefined, tenant(1));
    assert.equal(aSql.status, 200, JSON.stringify(aSql.body));
    assert.doesNotMatch(String(aSql.body.sql), /102/);
    const bVerify = await app.call("POST", "/rollback/task/1/verify", undefined, undefined, tenant(2));
    assert.equal(bVerify.status, 200, JSON.stringify(bVerify.body));
    const stolen = await app.callAdmin("POST", "/rollback/task/1/apply", {}, tenant(1));
    assert.equal(stolen.status, 200, JSON.stringify(stolen.body));
    assert.equal(q(file, "select status from orders where id = 101")[0].status, "pending");
    assert.equal(q(file, "select status from orders where id = 102")[0].status, "b");
  } finally {
    await app.close();
  }
});

test("fold cycles: UPDATE x3, INSERT-UPDATE-DELETE, DELETE-INSERT, PK mutation", async () => {
  const file = sqliteFile();
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 's1' where id = 101", task_id: "fold-upd" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set amount = 11 where id = 101", task_id: "fold-upd" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 's3' where id = 101", task_id: "fold-upd" })).body.executed, true);
    assert.equal((await app.callAdmin("POST", "/rollback/task/fold-upd/verify")).status, 200);
    assert.equal((await app.callAdmin("POST", "/rollback/task/fold-upd/apply", {})).status, 200);
    assert.equal(q(file, "select status, amount from orders where id = 101")[0].status, "pending");
    assert.equal(q(file, "select amount from orders where id = 101")[0].amount, 10);

    assert.equal((await app.call("POST", "/check-sql", { sql: "insert into orders (id, status, amount) values (301, 'pending', 5)", task_id: "fold-iud" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'mid' where id = 301", task_id: "fold-iud" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "delete from orders where id = 301", task_id: "fold-iud" })).body.executed, true);
    const iud = await app.callAdmin("POST", "/rollback/task/fold-iud/verify");
    assert.equal(iud.status, 200, JSON.stringify(iud.body));
    assert.equal((await app.callAdmin("POST", "/rollback/task/fold-iud/apply", {})).status, 200);
    assert.equal(q(file, "select count(*) as n from orders where id = 301")[0].n, 0);

    assert.equal((await app.call("POST", "/check-sql", { sql: "delete from orders where id = 102", task_id: "fold-di" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "insert into orders (id, status, amount) values (102, 'replaced', 99)", task_id: "fold-di" })).body.executed, true);
    assert.equal((await app.callAdmin("POST", "/rollback/task/fold-di/verify")).status, 200);
    assert.equal((await app.callAdmin("POST", "/rollback/task/fold-di/apply", {})).status, 200);
    assert.equal(q(file, "select status, amount from orders where id = 102")[0].status, "pending");
    assert.equal(q(file, "select amount from orders where id = 102")[0].amount, 20);

    const pk = await app.call("POST", "/check-sql", { sql: "update orders set id = 909 where id = 103", task_id: "fold-pk" });
    if (pk.body.executed) {
      const verify = await app.callAdmin("POST", "/rollback/task/fold-pk/verify");
      assert.equal(verify.status, 409, JSON.stringify(verify.body));
      assert.equal(verify.body.error, "task_rollback_pk_changed");
    } else {
      assert.equal(pk.body.allowed, false, JSON.stringify(pk.body));
    }
  } finally {
    await app.close();
  }
});

test("individual apply vs task apply: suffix, hole, and cross claim", async () => {
  const file = sqliteFile();
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir());
  try {
    const one = await app.call("POST", "/check-sql", { sql: "update orders set status = 'a' where id = 101", task_id: "lifo" });
    const two = await app.call("POST", "/check-sql", { sql: "update orders set status = 'b' where id = 102", task_id: "lifo" });
    const three = await app.call("POST", "/check-sql", { sql: "update orders set status = 'c' where id = 103", task_id: "lifo" });
    assert.equal((await app.callAdmin("POST", `/rollback/${three.body.decision_id}/apply`)).status, 200);
    const rest = await app.callAdmin("POST", "/rollback/task/lifo/apply", {});
    assert.equal(rest.status, 200, JSON.stringify(rest.body));
    assert.equal(q(file, "select status from orders where id = 101")[0].status, "pending");
    assert.equal(q(file, "select status from orders where id = 102")[0].status, "pending");

    const a = await app.call("POST", "/check-sql", { sql: "update orders set status = 'a' where id = 101", task_id: "hole" });
    const b = await app.call("POST", "/check-sql", { sql: "update orders set status = 'b' where id = 102", task_id: "hole" });
    await app.call("POST", "/check-sql", { sql: "update orders set status = 'c' where id = 103", task_id: "hole" });
    assert.equal((await app.callAdmin("POST", `/rollback/${b.body.decision_id}/apply`)).status, 200);
    const broken = await app.callAdmin("POST", "/rollback/task/hole/apply", {});
    assert.equal(broken.status, 409, JSON.stringify(broken.body));
    assert.equal(broken.body.error, "task_rollback_out_of_order_applied");

    const c1 = await app.call("POST", "/check-sql", { sql: "update orders set status = 'z' where id = 101", task_id: "claim" });
    const c2 = await app.call("POST", "/check-sql", { sql: "update orders set status = 'z' where id = 102", task_id: "claim" });
    const { resolveRollbackRoot, listTaskRollbacks, claimTaskRollback, unclaimTaskRollback, claimRollbackApply, unclaimRollbackApply } = await import("../../src/guard/rollback/store.ts");
    const root = resolveRollbackRoot(app.dataDir, app.ctx.config.rollback.dir);
    const ids = listTaskRollbacks(root, "claim").map((record) => record.decisionId);
    assert.equal(claimTaskRollback(root, ids), true);
    const blocked = await app.callAdmin("POST", `/rollback/${c2.body.decision_id}/apply`);
    assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
    assert.equal(blocked.body.error, "rollback_apply_in_progress");
    unclaimTaskRollback(root, ids);
    assert.equal(claimRollbackApply(root, c1.body.decision_id), true);
    const blockedTask = await app.callAdmin("POST", "/rollback/task/claim/apply", {});
    assert.equal(blockedTask.status, 409, JSON.stringify(blockedTask.body));
    unclaimRollbackApply(root, c1.body.decision_id);
  } finally {
    await app.close();
  }
});

test("allow_partial lists skipped gaps; pending approval dies after task revert", async () => {
  const file = sqliteFile();
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir());
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'one' where id = 101", task_id: "partial" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "update notes set body = 'gap' where id = 1", task_id: "partial" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'three' where id = 103", task_id: "partial" })).body.executed, true);
    const applied = await app.callAdmin("POST", "/rollback/task/partial/apply", { allow_partial: true });
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    assert.equal(applied.body.partial, true);
    assert.equal(applied.body.skipped_steps.length, 1);
    assert.equal(q(file, "select status from orders where id = 101")[0].status, "pending");
    assert.equal(q(file, "select status from orders where id = 103")[0].status, "pending");
    assert.equal(q(file, "select body from notes where id = 1")[0].body, "gap");
  } finally {
    await app.close();
  }

  const cfg = configDir();
  unlinkSync(path.join(cfg, "guards", "notes-update-gap.yaml"));
  writeFileSync(path.join(cfg, "guards", "notes-approve.yaml"), `
operation: update
rollback: true
execute_on_allow: true
rules:
  - title: Note needs a person
    applies_to: notes
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    needs_approval_when: { op: lit, type: boolean, value: true }
    needs_approval_message: A person must approve this note.
    deny_message: One row.
`);
  const approveApp = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    assert.equal((await approveApp.call("POST", "/check-sql", { sql: "update orders set status = 'hold' where id = 102", task_id: "appr" })).body.executed, true);
    const pending = await approveApp.call("POST", "/check-sql", { sql: "update notes set body = 'later' where id = 1", task_id: "appr" });
    assert.equal(pending.body.needs_approval, true, JSON.stringify(pending.body));
    assert.equal((await approveApp.callAdmin("POST", "/rollback/task/appr/apply", {})).status, 200);
    await approveApp.approve(pending.body.decision_id);
    const redeem = await approveApp.call("POST", "/check-sql", { sql: "update notes set body = 'later' where id = 1", task_id: "appr", decision_id: pending.body.decision_id });
    assert.equal(redeem.body.allowed, false, JSON.stringify(redeem.body));
    assert.equal(redeem.body.code, "approval_task_reverted");
  } finally {
    await approveApp.close();
  }
});

test("max_task_steps fails closed before reading artifacts", async () => {
  const file = sqliteFile();
  const cfg = configDir();
  writeFileSync(path.join(cfg, "rollback.yaml"), "allow_apply: true\nmax_task_steps: 2\n");
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'a' where id = 101", task_id: "cap" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'b' where id = 102", task_id: "cap" })).body.executed, true);
    assert.equal((await app.call("POST", "/check-sql", { sql: "update orders set status = 'c' where id = 103", task_id: "cap" })).body.executed, true);
    const shown = await app.callAdmin("GET", "/rollback/task/cap");
    assert.equal(shown.status, 409, JSON.stringify(shown.body));
    assert.equal(shown.body.error, "task_rollback_too_many_steps");
  } finally {
    await app.close();
  }
});
