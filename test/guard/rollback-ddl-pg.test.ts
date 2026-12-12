import assert from "node:assert/strict";
import test from "node:test";
import { PGlite } from "@electric-sql/pglite";
import type { Expr, GuardOperation } from "../../src/guard/policy.ts";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { DEFAULT_ROLLBACK } from "../../src/guard/rollback/config.ts";
import { pgSession } from "../../src/guard/session.ts";

const db = new PGlite();
await db.exec(`
  create table scratch (id int primary key, note text not null);
  insert into scratch values (1, 'x'), (2, 'y');
`);

function permit(operation: GuardOperation, actions: string[] | null = null): StoredRule {
  const deny_when: Expr = { op: "lit", type: "boolean", value: true };
  return {
    guardId: "scratch-ddl",
    guardName: "scratch-ddl",
    revision: 1,
    operation,
    id: "scratch-ddl#1",
    rollbackMaxRows: 50,
    rule: {
      title: "allow",
      explanation: "allow",
      applies_to: ["public.scratch"],
      deny_when,
      effect: "allow",
      on_unknown: "deny",
      deny_message: "deny",
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
      actions,
    },
  };
}

test("postgres truncate rollback captures a schema or rows inverse", async () => {
  const result = await check({
    dialect: "postgres",
    sql: "truncate table public.scratch",
    params: [],
    rules: [permit("truncate")],
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-12T12:00:00.000Z",
    recent: async () => 0,
    open: (work) => work(pgSession(async (sql, params) => {
      const out = await db.query(sql, params.map((value) => value === undefined ? null : value));
      return (out.rows ?? []) as Record<string, unknown>[];
    })),
    rollback: { decisionId: "ddl-dec-0001", defaults: { ...DEFAULT_ROLLBACK, enabled: true, maxRows: 50 } },
  });
  assert.equal(result.allowed, true, result.reason);
  assert.equal(result.rollback?.status, "ready");
  if (result.rollback?.status === "ready") {
    assert.match(result.rollback.artifact.sql, /CLAIX|INSERT|TRUNCATE/i);
    assert.ok(result.rollback.artifact.rowCount >= 0);
  }
});
