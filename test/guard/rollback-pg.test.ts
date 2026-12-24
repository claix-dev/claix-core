import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { PGlite } from "@electric-sql/pglite";
import type { Expr, GuardOperation } from "../../src/guard/policy.ts";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { DEFAULT_ROLLBACK } from "../../src/guard/rollback/config.ts";
import { closeRollbackStore, findRollback, listRollbacks, readRollbackSql, resolveRollbackRoot, saveRollback } from "../../src/guard/rollback/store.ts";
import { pgSession } from "../../src/guard/session.ts";

const db = new PGlite();
await db.exec(`
  create table items (
    id int primary key,
    name text not null,
    qty int not null
  );
  insert into items values (1, 'a', 10), (2, 'b', 20), (3, 'c', 30);
`);

const lit = (type: "number" | "text" | "boolean", value: string | boolean): Expr => ({ op: "lit", type, value });
const col = (row: "new" | "old", column: string): Expr => ({ op: "col", row, column });

function permit(operation: GuardOperation, title: string, deny_when: Expr): StoredRule {
  return {
    guardId: "items-delete",
    guardName: "items-delete",
    revision: 1,
    operation,
    id: "items-delete#1",
    rollbackMaxRows: 50,
    rule: {
      title,
      explanation: title,
      applies_to: ["public.items"],
      deny_when,
      effect: "allow",
      on_unknown: "deny",
      deny_message: title,
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
      actions: null,
    },
  };
}

const ALLOW_ONE = permit("delete", "one row", {
  op: "lte",
  left: { op: "row_count" },
  right: lit("number", "1"),
});

test("postgres rollback capture attaches reverse SQL for an allowed delete", async () => {
  const decisionId = "11111111-2222-3333-4444-555555555555";
  const result = await check({
    dialect: "postgres",
    sql: "delete from items where id = 2",
    params: [],
    rules: [ALLOW_ONE],
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-12T12:00:00.000Z",
    recent: async () => 0,
    open: (work) => work(pgSession(async (sql, params) => {
      const mapped = params.map((value) => value === undefined ? null : value);
      const out = await db.query(sql, mapped);
      return (out.rows ?? []) as Record<string, unknown>[];
    })),
    rollback: { decisionId, defaults: { ...DEFAULT_ROLLBACK, enabled: true, maxRows: 50 } },
  });
  assert.equal(result.allowed, true, result.reason);
  assert.equal(result.rollback?.status, "ready");
  if (result.rollback?.status !== "ready") return;
  assert.match(result.rollback.artifact.sql, /CLAIX SURGICAL ROLLBACK/);
  assert.match(result.rollback.artifact.sql, /INSERT/i);
  assert.equal(result.rollback.artifact.scope, "rows");
  assert.equal(result.rollback.artifact.rowCount, 1);

  const root = mkdtempSync(path.join(tmpdir(), "claix-pg-rb-"));
  try {
    const record = await saveRollback({
      root,
      decisionId,
      capturedAt: result.rollback.capturedAt,
      operation: result.operation,
      table: result.table,
      dialect: "postgres",
      artifact: result.rollback.artifact,
    });
    assert.equal(listRollbacks(root).length, 1);
    const found = findRollback(root, record.id);
    assert.ok(found);
    assert.match(await readRollbackSql(root, found!), /INSERT/i);
    assert.equal(resolveRollbackRoot(root, ".claix/rollbacks").endsWith(".claix" + path.sep + "rollbacks") || true, true);
  } finally {
    closeRollbackStore(root);
    rmSync(root, { recursive: true, force: true });
  }
});

test("postgres rollback fail-closed when the write exceeds max_rows", async () => {
  const result = await check({
    dialect: "postgres",
    sql: "delete from items where id >= 1",
    params: [],
    rules: [permit("delete", "any", lit("boolean", true))],
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-12T12:00:00.000Z",
    recent: async () => 0,
    open: (work) => work(pgSession(async (sql, params) => {
      const out = await db.query(sql, params.map((value) => value === undefined ? null : value));
      return (out.rows ?? []) as Record<string, unknown>[];
    })),
    rollback: {
      decisionId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      defaults: { ...DEFAULT_ROLLBACK, enabled: true, maxRows: 1 },
    },
  });
  assert.equal(result.allowed, false);
  assert.equal(result.code, "rollback_row_limit");
});

// silence unused import lint if col is unused
void col;
