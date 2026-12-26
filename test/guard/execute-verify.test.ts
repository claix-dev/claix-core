import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { check, type CheckInput, type StoredRule } from "../../src/guard/check.ts";
import { executeApprovedWrite, preimageOf, rowCountAccepted } from "../../src/guard/execute.ts";
import type { Expr } from "../../src/guard/policy.ts";
import { DEFAULT_ROLLBACK } from "../../src/guard/rollback/config.ts";
import { withGuardSession } from "../../src/guard/session.ts";
import type { Analysis } from "../../src/guard/types.ts";
import type { Target } from "../../src/db/target.ts";

const lit = (type: "number" | "text" | "boolean", value: string | boolean): Expr => ({ op: "lit", type, value });

function seed(): { file: string; target: Target } {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-exec-verify-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table items (id integer primary key, name text not null, qty integer not null);
    insert into items values (1, 'a', 10), (2, 'b', 20);
    create table codes (id integer primary key, code text not null);
    insert into codes values (1, '5'), (2, '5.0');
  `);
  db.close();
  return { file, target: { settings: { engine: "sqlite", path: file, database: "main", schema: "main" }, policy: { allowPrivate: true, allowMetadata: true } } };
}

function sql(file: string, text: string): Record<string, unknown>[] {
  const db = new DatabaseSync(file);
  try {
    if (/^\s*select/i.test(text)) return db.prepare(text).all() as Record<string, unknown>[];
    db.exec(text);
    return [];
  } finally {
    db.close();
  }
}

/** Allows updates unless the row being changed had qty over 100. */
const SMALL_ROWS_ONLY: StoredRule = {
  guardId: "items-update",
  guardName: "items-update",
  revision: 1,
  operation: "update",
  id: "items-update#1",
  rollbackMaxRows: 50,
  rule: {
    title: "Only small rows",
    explanation: "Only small rows",
    applies_to: ["main.items"],
    // For an allow rule the stored condition is the permission: true when the row may change.
    deny_when: { op: "lte", left: { op: "col", row: "old", column: "qty" }, right: lit("number", "100") },
    effect: "allow",
    on_unknown: "deny",
    deny_message: "Only rows with qty up to 100 may change.",
    needs_approval_when: null,
    needs_approval_message: null,
    examples: { denied: [], allowed: [] },
    source_text: null,
    actions: null,
  },
};

function inputFor(target: Target, statement: string, params: unknown[], rollback: boolean): CheckInput {
  return {
    dialect: "sqlite",
    sql: statement,
    params,
    rules: [SMALL_ROWS_ONLY],
    unmatched: "deny",
    sessionSchema: "main",
    now: "2026-12-21T12:00:00.000Z",
    recent: async () => 0,
    open: (work) => withGuardSession(target, work),
    ...(rollback ? { rollback: { decisionId: "exec-verify-0001", defaults: { ...DEFAULT_ROLLBACK, enabled: true, maxRows: 50 } } } : {}),
  };
}

test("H9: a row that changed between the check and the write is not written (verdict no longer holds)", async () => {
  const { file, target } = seed();
  const statement = "update items set name = 'z' where id = 2";
  const input = inputFor(target, statement, [], false);
  const decision = await check(input);
  assert.equal(decision.allowed, true, decision.reason);

  // Another session makes the row one the rule denies.
  sql(file, "update items set qty = 500 where id = 2");
  const outcome = await executeApprovedWrite(target, { sql: statement, params: [], expected: 1, dialect: "sqlite", verify: { input, decision } });
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.equal(outcome.code, "state_changed");
  assert.equal(outcome.applied, false);
  assert.match(outcome.detail ?? "", /verdict/);
  assert.equal(sql(file, "select name from items where id = 2")[0].name, "b", "the write did not run");
});

test("H9: a changed pre-image is state_changed even when the rule still allows the write", async () => {
  const { file, target } = seed();
  const statement = "update items set name = 'z' where id = 2";
  const input = inputFor(target, statement, [], true);
  const decision = await check(input);
  assert.equal(decision.allowed, true, decision.reason);
  assert.equal(decision.rollback?.status, "ready");

  sql(file, "update items set name = 'other' where id = 2");
  const outcome = await executeApprovedWrite(target, { sql: statement, params: [], expected: 1, dialect: "sqlite", verify: { input, decision } });
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.equal(outcome.code, "state_changed");
  assert.match(outcome.detail ?? "", /state witness|pre-image/);
  assert.doesNotMatch(outcome.reason, /21|qty/, "the reason carries no row values");
  assert.equal(sql(file, "select name from items where id = 2")[0].name, "other");
});

test("H9: unchanged rows pass the recheck and are written once", async () => {
  const { file, target } = seed();
  const statement = "update items set name = ? where id = ?";
  const input = inputFor(target, statement, ["z", 2], true);
  const decision = await check(input);
  assert.equal(decision.allowed, true, decision.reason);
  const outcome = await executeApprovedWrite(target, { sql: statement, params: ["z", 2], expected: 1, dialect: "sqlite", verify: { input, decision } });
  assert.deepEqual(outcome, { ok: true, affected: 1 });
  assert.equal(sql(file, "select name from items where id = 2")[0].name, "z");
});

test("H8: the SQLite write binds integers as INTEGER and :name parameters by occurrence", async () => {
  const { file, target } = seed();
  // A REAL 5.0 would only match '5.0'; Guard's preflight bound INTEGER 5, which matches '5'.
  const deleted = await executeApprovedWrite(target, { sql: "delete from codes where code = ?", params: [5], expected: 1, dialect: "sqlite" });
  assert.deepEqual(deleted, { ok: true, affected: 1 });
  assert.deepEqual(sql(file, "select id from codes").map((row) => Number(row.id)), [2]);

  const named = await executeApprovedWrite(target, { sql: "update items set name = :n where id = :id", params: ["named", 1], expected: 1, dialect: "sqlite" });
  assert.deepEqual(named, { ok: true, affected: 1 });
  assert.equal(sql(file, "select name from items where id = 1")[0].name, "named");
});

test("H8/C2: unbindable parameters and placeholder mismatches fail closed before BEGIN", async () => {
  const { file, target } = seed();
  const nan = await executeApprovedWrite(target, { sql: "update items set qty = ? where id = 1", params: [Number.NaN], expected: 1, dialect: "sqlite" });
  assert.equal(nan.ok, false);
  if (!nan.ok) {
    assert.equal(nan.code, "bad_params");
    assert.match(nan.reason, /NaN/);
  }
  const big = await executeApprovedWrite(target, { sql: "update items set qty = ? where id = 1", params: [2 ** 53 + 2], expected: 1, dialect: "sqlite" });
  assert.equal(!big.ok && big.code, "bad_params");
  const object = await executeApprovedWrite(target, { sql: "update items set name = ? where id = 1", params: [{ a: 1 }], expected: 1, dialect: "sqlite" });
  assert.equal(!object.ok && object.code, "bad_params");
  const extra = await executeApprovedWrite(target, { sql: "update items set qty = 1 where id = 1 -- ?", params: [7], expected: 1, dialect: "sqlite" });
  assert.equal(!extra.ok && extra.code, "bad_params");
  assert.equal(Number(sql(file, "select qty from items where id = 1")[0].qty), 10);
});

test("H12: an execution error returns a fixed reason; the database text is detail only", async () => {
  const { target } = seed();
  const outcome = await executeApprovedWrite(target, { sql: "insert into items (id, name, qty) values (1, 'dup', 1)", params: [], expected: 1, dialect: "sqlite" });
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.equal(outcome.code, "execution_failed");
  assert.equal(outcome.reason, "Guard allowed the write but the database could not execute it. The transaction was rolled back; the detail is in the server log.");
  assert.match(outcome.detail ?? "", /UNIQUE/);
});

test("M14: upsert affected-row counts are accepted per engine; anything else rolls back", () => {
  const upsert = { kind: "dml", operation: "insert", target: { schema: null, name: "t" }, conflictUpdate: true, replace: false, plan: null, refs: [] } as Analysis;
  const replace = { ...upsert, conflictUpdate: false, replace: true } as Analysis;
  const plain = { ...upsert, conflictUpdate: false } as Analysis;
  // MySQL with CLIENT_FOUND_ROWS: 1 per inserted/unchanged row, 2 per changed row.
  assert.equal(rowCountAccepted("mysql", upsert, 3, 3), true);
  assert.equal(rowCountAccepted("mysql", upsert, 3, 6), true);
  assert.equal(rowCountAccepted("mysql", upsert, 3, 7), false);
  assert.equal(rowCountAccepted("mysql", upsert, 3, 2), false);
  assert.equal(rowCountAccepted("mysql", replace, 2, 4), true);
  assert.equal(rowCountAccepted("mysql", plain, 2, 4), false);
  // PostgreSQL ON CONFLICT DO UPDATE and SQLite upserts count each row once.
  assert.equal(rowCountAccepted("postgres", upsert, 3, 3), true);
  assert.equal(rowCountAccepted("postgres", upsert, 3, 2), false);
  assert.equal(rowCountAccepted("sqlite", upsert, 3, 6), false);
  assert.equal(rowCountAccepted("sqlite", replace, 2, 2), true);
  assert.equal(rowCountAccepted("sqlserver", null, 1, 2), false);
});

test("M14: a SQLite upsert executes when its count matches and rolls back when it does not", async () => {
  const { file, target } = seed();
  const statement = "insert into items (id, name, qty) values (2, 'up', 1), (3, 'new', 1) on conflict (id) do update set name = excluded.name";
  const ok = await executeApprovedWrite(target, { sql: statement, params: [], expected: 2, dialect: "sqlite" });
  assert.deepEqual(ok, { ok: true, affected: 2 });
  const wrong = await executeApprovedWrite(target, {
    sql: "insert into items (id, name, qty) values (4, 'x', 1) on conflict (id) do update set name = excluded.name",
    params: [],
    expected: 2,
    dialect: "sqlite",
  });
  assert.equal(!wrong.ok && wrong.code, "execution_row_count_mismatch");
  assert.equal(sql(file, "select count(*) as n from items where id = 4")[0].n, 0);
});

test("pre-image comparison ignores comment headers and per-capture random names only", () => {
  const a = "-- Decision ID: 1\n-- Captured At: 2026-01-01\nCREATE TEMP TABLE __claix_rollback_0123456789abcdef0123456789abcdef(run INTEGER);\nINSERT INTO t VALUES (1, 'a');";
  const b = "-- Decision ID: 1\n-- Captured At: 2026-01-02\nCREATE TEMP TABLE __claix_rollback_fedcba9876543210fedcba9876543210(run INTEGER);\nINSERT INTO t VALUES (1, 'a');";
  assert.equal(preimageOf(a), preimageOf(b));
  assert.notEqual(preimageOf(a), preimageOf(b.replace("'a'", "'b'")));
  assert.equal(preimageOf("SET @x = 1;\nDROP TEMPORARY TABLE _claix_rb_0123456789abcdef0123456789abcdef;"), "SET @x = 1;\nDROP TEMPORARY TABLE _claix_rb_#;");
});
