// Rollback frontier: max_age, sibling-table invariants, and operation-precise
// CASCADE / trigger denials. SQLite HTTP plus PGlite catalog checks.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { PGlite } from "@electric-sql/pglite";
import { loadConfig } from "../../src/config/index.ts";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { parseMaxAgeMs } from "../../src/guard/rollback/age.ts";
import { bindInvariantSql, invariantPlaceholderIssue, invariantSqlIssue } from "../../src/guard/rollback/invariants.ts";
import {
  closeRollbackStore,
  findRollback,
  markRollbackExecution,
  readRollbackSql,
  resolveRollbackRoot,
  saveRollback,
} from "../../src/guard/rollback/store.ts";
import type { RollbackScope } from "../../src/guard/rollback/types.ts";
import { pgSession } from "../../src/guard/session.ts";
import { clearSideEffectCache } from "../../src/guard/side-effects.ts";
import { parsePolicyTestYaml } from "../../src/policy-test/schema.ts";
import { runPolicyTests } from "../../src/policy-test/engine.ts";
import { createPolicyTestHost } from "../../src/policy-test-run.ts";
import type { Expr, GuardOperation } from "../../src/guard/policy.ts";
import { testApp } from "../helpers.ts";

test("max_age accepts seconds and strict durations and rejects the rest", () => {
  assert.deepEqual(parseMaxAgeMs(1800), { ok: true, ms: 1_800_000 });
  assert.deepEqual(parseMaxAgeMs("30s"), { ok: true, ms: 30_000 });
  assert.deepEqual(parseMaxAgeMs("15m"), { ok: true, ms: 900_000 });
  assert.deepEqual(parseMaxAgeMs("2h"), { ok: true, ms: 7_200_000 });
  assert.deepEqual(parseMaxAgeMs("1d"), { ok: true, ms: 86_400_000 });
  assert.equal(parseMaxAgeMs(0).ok, false);
  assert.equal(parseMaxAgeMs(-1).ok, false);
  assert.equal(parseMaxAgeMs("2w").ok, false);
  assert.equal(parseMaxAgeMs("1.5h").ok, false);
  assert.equal(parseMaxAgeMs("15 m").ok, false);
});

test("invariant SQL is a single SELECT with named PK placeholders", () => {
  assert.equal(invariantSqlIssue("SELECT 1 FROM refunds WHERE order_id = :pk"), null);
  assert.match(invariantSqlIssue("SELECT 1 FROM refunds; SELECT 2") ?? "", /single SELECT/);
  assert.match(invariantSqlIssue("SELECT 1 INTO tmp FROM refunds") ?? "", /read-only/);
  assert.match(invariantSqlIssue("SELECT pg_sleep(1)") ?? "", /read-only/);
  assert.match(invariantSqlIssue("SELECT 1 FROM refunds WHERE order_id = :pk FOR NO KEY UPDATE") ?? "", /lock/);
  assert.match(invariantSqlIssue("SELECT 1 FROM refunds WHERE order_id = :pk FOR KEY SHARE") ?? "", /lock/);
  assert.match(invariantSqlIssue("SELECT 1 FROM refunds WITH (UPDLOCK) WHERE order_id = :pk") ?? "", /lock/);
  assert.match(invariantSqlIssue("SELECT 1 FROM refunds WITH (HOLDLOCK) WHERE order_id = :pk") ?? "", /lock/);
  assert.match(invariantSqlIssue("SELECT 1 FROM refunds WITH (TABLOCKX) WHERE order_id = :pk") ?? "", /lock/);
  assert.equal(invariantSqlIssue("SELECT 1 FROM refunds WHERE note = $$:pk$$ AND order_id = :pk"), null);
  assert.equal(invariantSqlIssue("SELECT 1 FROM refunds WHERE note = $tag$:pk$tag$ AND order_id = :pk"), null);
  assert.equal(invariantPlaceholderIssue("SELECT 1 FROM refunds WHERE order_id = :pk_id AND note != ':pk'", ["id"]), null);
  assert.match(invariantSqlIssue("SELECT 1 FROM refunds WHERE order_id = $1") ?? "", /named placeholders/);
  assert.match(invariantSqlIssue("SELECT 1 FROM refunds WHERE order_id = :order") ?? "", /unknown placeholder/);
  assert.equal(invariantPlaceholderIssue("SELECT 1 FROM refunds WHERE order_id = :pk", ["id"]), null);
  assert.match(invariantPlaceholderIssue("SELECT 1 FROM refunds WHERE order_id = :pk", ["id", "tenant_id"]) ?? "", /single-column/);
  assert.equal(invariantPlaceholderIssue("SELECT 1 FROM refunds WHERE order_id = :pk_id", ["id", "tenant_id"]), null);
  const dollar = bindInvariantSql("postgres", "SELECT 1 FROM refunds WHERE note = $$:pk$$ AND tag = $tag$:pk$tag$ AND order_id = :pk", [102]);
  assert.equal(dollar.sql.includes("$$:pk$$"), true);
  assert.equal(dollar.sql.includes("$tag$:pk$tag$"), true);
  assert.equal(dollar.sql.includes("$1"), true);
  assert.deepEqual(dollar.params, [102]);
});

function qty(file: string, id: number): number | null {
  const db = new DatabaseSync(file, { readOnly: true });
  const row = db.prepare("select qty from items where id = ?").get(id) as { qty: number } | undefined;
  db.close();
  return row ? Number(row.qty) : null;
}

function statusOf(file: string, table: string, id: number): string | null {
  const db = new DatabaseSync(file, { readOnly: true });
  const row = db.prepare(`select status from ${table} where id = ?`).get(id) as { status: string } | undefined;
  db.close();
  return row ? String(row.status) : null;
}

test("max_age expires verify and apply and leaves the written row intact", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-age-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec("create table items (id integer primary key, name text not null, qty integer not null); insert into items values (2, 'b', 20);");
  db.close();
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-rb-age-cfg-"));
  mkdirSync(path.join(cfg, "guards"), { recursive: true });
  writeFileSync(path.join(cfg, "guards", "items-update.yaml"), `
operation: update
rollback:
  enabled: true
  max_age: 30s
execute_on_allow: true
rules:
  - title: Update qty
    applies_to: items
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  writeFileSync(path.join(cfg, "rollback.yaml"), "allow_apply: true\n");
  const { call, callAdmin, dataDir, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
    assert.equal(written.body.executed, true, written.body.reason);
    const id = written.body.decision_id as string;
    const shown = await call("GET", `/rollback/${id}`);
    assert.equal(shown.body.expired, false);
    assert.ok(typeof shown.body.expires_at === "string");
    const ready = await call("POST", `/rollback/${id}/verify`);
    assert.equal(ready.body.status, "ready_to_revert", JSON.stringify(ready.body));
    const root = resolveRollbackRoot(dataDir, ".claix/rollbacks");
    const record = findRollback(root, id)!;
    await saveRollback({
      root,
      decisionId: id,
      capturedAt: record.createdAt,
      operation: record.operation,
      table: record.tableName,
      dialect: record.dialect,
      artifact: { sql: await readRollbackSql(root, record), scope: record.scope as RollbackScope, rowCount: record.rowCount, probes: record.probes! },
      expiresAt: new Date(Date.now() - 1000).toISOString(),
    });
    markRollbackExecution(root, id, "executed");
    const expiredShow = await call("GET", `/rollback/${id}`);
    assert.equal(expiredShow.body.expired, true);
    const expired = await call("POST", `/rollback/${id}/verify`);
    assert.equal(expired.body.status, "expired");
    assert.equal(expired.body.code, "rollback_expired");
    assert.equal(expired.body.can_revert, false);
    const applied = await callAdmin("POST", `/rollback/${id}/apply`);
    assert.equal(applied.status, 409, JSON.stringify(applied.body));
    assert.equal(applied.body.error, "rollback_expired");
    assert.equal(qty(file, 2), 7);
    assert.equal(findRollback(root, id)?.appliedAt, null);
  } finally {
    await close();
  }
});

test("an older index.sqlite gains the new columns without losing rows", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "claix-rb-migrate-"));
  const file = path.join(root, "index.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table rollbacks (
      decision_id text primary key,
      id text not null,
      created_at text not null,
      operation text not null,
      table_name text not null,
      scope text not null,
      row_count integer not null,
      bytes integer not null,
      dialect text not null,
      sha256 text not null,
      relative_path text not null unique,
      statement_hash text,
      expected_row_count integer,
      pks_hash text,
      tenant text,
      actor text,
      probes_json text,
      applied_at text,
      execution_status text,
      applying_at text,
      expires_at text,
      preimage_verified text,
      mac text
    );
    insert into rollbacks (
      decision_id, id, created_at, operation, table_name, scope, row_count, bytes,
      dialect, sha256, relative_path
    ) values (
      'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', 'aaaaaaaa', '2026-01-01T00:00:00.000Z',
      'update', 'main.items', 'rows', 1, 10, 'sqlite', '00', '2026-01-01/old.sql.gz'
    );
  `);
  db.close();
  const found = findRollback(root, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
  assert.ok(found);
  assert.equal(found.tableName, "main.items");
  assert.equal(found.invariants, null);
  const again = new DatabaseSync(file, { readOnly: true });
  const cols = again.prepare("pragma table_info(rollbacks)").all() as { name: string }[];
  again.close();
  closeRollbackStore(root);
  assert.ok(cols.some((column) => column.name === "invariants_json"));
  assert.ok(cols.some((column) => column.name === "tenant_id"));
});

test("cross-table invariant blocks apply after a sibling refund and still restores the untouched order", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-inv-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table orders (id integer primary key, status text not null);
    create table refunds (id integer primary key, order_id integer not null);
    insert into orders values (101, 'open'), (102, 'open');
  `);
  db.close();
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-rb-inv-cfg-"));
  mkdirSync(path.join(cfg, "guards"), { recursive: true });
  writeFileSync(path.join(cfg, "guards", "orders-update.yaml"), `
operation: update
execute_on_allow: true
rollback:
  enabled: true
  invariants:
    - name: no_refund_issued
      sql: SELECT 1 FROM refunds WHERE order_id = :pk
      expect: empty
rules:
  - title: Cancel open orders
    applies_to: orders
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  writeFileSync(path.join(cfg, "rollback.yaml"), "allow_apply: true\n");
  const { call, callAdmin, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const first = await call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 101" });
    assert.equal(first.body.executed, true, first.body.reason);
    const second = await call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 102" });
    assert.equal(second.body.executed, true, second.body.reason);
    const refund = new DatabaseSync(file);
    refund.exec("insert into refunds values (1, 101)");
    refund.close();

    const drifted = await call("POST", `/rollback/${first.body.decision_id}/verify`);
    assert.equal(drifted.body.status, "invariant_drifted", JSON.stringify(drifted.body));
    assert.deepEqual(drifted.body.drifted, ["101"]);
    assert.deepEqual(drifted.body.failed_invariants, [{ name: "no_refund_issued", pk: "101" }]);
    const blocked = await callAdmin("POST", `/rollback/${first.body.decision_id}/apply`);
    assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
    assert.equal(blocked.body.error, "rollback_invariant_drifted");
    assert.equal(statusOf(file, "orders", 101), "cancelled");

    const ready = await call("POST", `/rollback/${second.body.decision_id}/verify`);
    assert.equal(ready.body.status, "ready_to_revert", JSON.stringify(ready.body));
    const applied = await callAdmin("POST", `/rollback/${second.body.decision_id}/apply`);
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    assert.equal(statusOf(file, "orders", 102), "open");
  } finally {
    await close();
  }
});

test("sqlite rollback allows UPDATE of a non-key column and denies DELETE under ON DELETE CASCADE", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-cas-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    pragma foreign_keys = on;
    create table orders (id integer primary key, status text not null);
    create table order_items (id integer primary key, order_id integer not null references orders(id) on delete cascade);
    insert into orders values (1, 'open');
    insert into order_items values (10, 1);
  `);
  db.close();
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-rb-cas-cfg-"));
  mkdirSync(path.join(cfg, "guards"), { recursive: true });
  writeFileSync(path.join(cfg, "guards", "orders-update.yaml"), `
operation: update
rollback: true
rules:
  - title: Cancel
    applies_to: orders
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  writeFileSync(path.join(cfg, "guards", "orders-delete.yaml"), `
operation: delete
rollback: true
rules:
  - title: Delete one
    applies_to: orders
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  const { call, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const updated = await call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 1" });
    assert.equal(updated.body.allowed, true, updated.body.reason);
    const deleted = await call("POST", "/check-sql", { sql: "delete from orders where id = 1" });
    assert.equal(deleted.body.allowed, false, deleted.body.reason);
    assert.equal(deleted.body.code, "rollback_unsafe_cascade");
  } finally {
    await close();
  }
});

test("sqlite rollback denies UPDATE when an UPDATE trigger is active", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-trg-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table orders (id integer primary key, status text not null);
    create table audit (note text);
    create trigger orders_au after update on orders begin insert into audit values ('hit'); end;
    insert into orders values (1, 'open');
  `);
  db.close();
  const cfg = mkdtempSync(path.join(tmpdir(), "claix-rb-trg-cfg-"));
  mkdirSync(path.join(cfg, "guards"), { recursive: true });
  writeFileSync(path.join(cfg, "guards", "orders-update.yaml"), `
operation: update
rollback: true
rules:
  - title: Cancel
    applies_to: orders
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  const { call, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const updated = await call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 1" });
    assert.equal(updated.body.allowed, false, updated.body.reason);
    assert.equal(updated.body.code, "rollback_unsafe_trigger");
  } finally {
    await close();
  }
});

const pg = new PGlite();
await pg.exec(`
  create table orders (id int primary key, status text not null);
  create table order_items (id int primary key, order_id int references orders(id) on delete cascade);
  create table audit (note text);
  insert into orders values (1, 'open');
  insert into order_items values (10, 1);
  create function orders_au() returns trigger language plpgsql as $$
  begin
    insert into audit(note) values ('hit');
    return new;
  end;
  $$;
  create trigger orders_au after update on orders for each row execute function orders_au();
`);

function permit(operation: GuardOperation, title: string): StoredRule {
  const deny_when: Expr = { op: "lit", type: "boolean", value: true };
  return {
    guardId: "g",
    guardName: "g",
    revision: 1,
    operation,
    id: title,
    rollbackMaxRows: 50,
    rule: {
      title,
      explanation: title,
      applies_to: ["public.orders"],
      deny_when,
      effect: "allow",
      on_unknown: "deny",
      deny_message: title,
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
    },
  };
}

async function runPg(sql: string, rules: StoredRule[]) {
  clearSideEffectCache();
  return await check({
    dialect: "postgres",
    sql,
    params: [],
    rules,
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-25T12:00:00.000Z",
    recent: () => Promise.resolve(0),
    open: (work) =>
      pg.transaction(async (tx) => {
        await tx.exec("set transaction read only");
        const result = await work(pgSession(async (q, p) => (await tx.query(q, p)).rows as Record<string, unknown>[]));
        await tx.rollback();
        return result;
      }) as never,
  });
}

test("postgres rollback precision: UPDATE of status is allowed, DELETE and UPDATE trigger are denied", async () => {
  await pg.exec("alter table orders disable trigger orders_au");
  const updated = await runPg("update orders set status = 'cancelled' where id = 1", [permit("update", "upd")]);
  assert.equal(updated.allowed, true, `${updated.code}: ${updated.reason}`);
  const deleted = await runPg("delete from orders where id = 1", [permit("delete", "del")]);
  assert.equal(deleted.code, "rollback_unsafe_cascade");
  await pg.exec("alter table orders enable trigger orders_au");
  const triggered = await runPg("update orders set status = 'cancelled' where id = 1", [permit("update", "upd")]);
  assert.equal(triggered.code, "rollback_unsafe_trigger");
});

test("claix test can assert rollback_unsafe_cascade and rollback_unsafe_trigger", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-ptest-"));
  mkdirSync(path.join(dir, "claix", "guards"), { recursive: true });
  mkdirSync(path.join(dir, "claix", "routes"), { recursive: true });
  mkdirSync(path.join(dir, "claix", "agents"), { recursive: true });
  writeFileSync(path.join(dir, "claix", "routes", "orders.yaml"), "kind: open\ntables:\n  - name: orders\n    columns: [id, status]\n");
  writeFileSync(path.join(dir, "claix", "agents", "shop.yaml"), "routes: [orders]\n");
  writeFileSync(path.join(dir, "claix", "guards", "orders-update.yaml"), `
operation: update
rollback: true
rules:
  - title: Cancel
    applies_to: orders
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  writeFileSync(path.join(dir, "claix", "guards", "orders-delete.yaml"), `
operation: delete
rollback: true
rules:
  - title: Delete one
    applies_to: orders
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  const config = loadConfig(path.join(dir, "claix"), "main");
  const suite = parsePolicyTestYaml(`
suite: rollback frontier
fixtures:
  sql: |
    CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT NOT NULL);
    CREATE TABLE order_items (id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE);
    CREATE TABLE audit (note TEXT);
    CREATE TRIGGER orders_au AFTER UPDATE ON orders BEGIN INSERT INTO audit VALUES ('hit'); END;
    INSERT INTO orders VALUES (1, 'open');
    INSERT INTO order_items VALUES (10, 1);
cases:
  - name: delete is unsafe under cascade
    kind: guard
    sql: DELETE FROM orders WHERE id = 1
    expect:
      decision: deny
      code: rollback_unsafe_cascade
  - name: update is unsafe under trigger
    kind: guard
    sql: UPDATE orders SET status = 'cancelled' WHERE id = 1
    expect:
      decision: deny
      code: rollback_unsafe_trigger
`, "claix/tests/frontier.test.yaml");
  const report = await runPolicyTests({
    suites: [suite],
    host: createPolicyTestHost({ config, mode: "ephemeral" }),
    mode: "ephemeral",
  });
    assert.equal(report.summary.failed, 0, JSON.stringify(report, null, 2));
    assert.equal(report.summary.passed, 2);
});
