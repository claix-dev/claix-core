import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import type { Expr, GuardOperation } from "../../src/guard/policy.ts";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { DEFAULT_ROLLBACK } from "../../src/guard/rollback/config.ts";
import { closeRollbackStore, saveRollback } from "../../src/guard/rollback/store.ts";
import { verifyRollbackPlan } from "../../src/guard/rollback/verify.ts";
import { withGuardSession } from "../../src/guard/session.ts";
import type { Target } from "../../src/db/target.ts";

function seedDb(file: string) {
  const db = new DatabaseSync(file);
  db.exec(`
    create table items (id integer primary key, name text not null, qty integer not null);
    insert into items values (1, 'a', 10), (2, 'b', 20), (3, 'c', 30);
  `);
  db.close();
}

const lit = (type: "number" | "text" | "boolean", value: string | boolean): Expr => ({ op: "lit", type, value });

function permit(operation: GuardOperation): StoredRule {
  return {
    guardId: "items-delete",
    guardName: "items-delete",
    revision: 1,
    operation,
    id: "items-delete#1",
    rollbackMaxRows: 50,
    rule: {
      title: "one",
      explanation: "one",
      applies_to: ["main.items"],
      deny_when: { op: "lte", left: { op: "row_count" }, right: lit("number", "1") },
      effect: "allow",
      on_unknown: "deny",
      deny_message: "one",
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
      actions: null,
    },
  };
}

test("rollback verify reports write_not_applied, ready_to_revert and drifted", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-verify-"));
  const file = path.join(dir, "app.sqlite");
  const root = path.join(dir, "rollbacks");
  try {
    seedDb(file);
    const target: Target = {
      settings: { engine: "sqlite", path: file, database: "main", schema: "main" },
      policy: { allowPrivate: true, allowMetadata: true },
    };
    const decisionId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const result = await check({
      dialect: "sqlite",
      sql: "delete from items where id = 2",
      params: [],
      rules: [permit("delete")],
      unmatched: "deny",
      sessionSchema: "main",
      now: "2026-12-12T12:00:00.000Z",
      recent: async () => 0,
      open: (work) => withGuardSession(target, work),
      rollback: { decisionId, defaults: { ...DEFAULT_ROLLBACK, enabled: true, maxRows: 50 } },
    });
    assert.equal(result.allowed, true, result.reason);
    assert.equal(result.rollback?.status, "ready");
    if (result.rollback?.status !== "ready") return;
    assert.ok(result.rollback.artifact.probes);
    const record = await saveRollback({
      root,
      decisionId,
      capturedAt: result.rollback.capturedAt,
      operation: result.operation,
      table: result.table,
      dialect: "sqlite",
      artifact: result.rollback.artifact,
    });
    assert.ok(record.probes);

    const beforeWrite = await withGuardSession(target, (session) => verifyRollbackPlan(session, record.probes!));
    assert.equal(beforeWrite.status, "write_not_applied");

    const db = new DatabaseSync(file);
    db.exec("delete from items where id = 2");
    db.close();
    const afterWrite = await withGuardSession(target, (session) => verifyRollbackPlan(session, record.probes!));
    assert.equal(afterWrite.status, "ready_to_revert");

    const drift = new DatabaseSync(file);
    drift.exec("insert into items values (2, 'other', 1)");
    drift.close();
    const drifted = await withGuardSession(target, (session) => verifyRollbackPlan(session, record.probes!));
    assert.equal(drifted.status, "drifted");
    assert.deepEqual(drifted.drifted, [["i:2"]]);
  } finally {
    closeRollbackStore(root);
    rmSync(dir, { recursive: true, force: true });
  }
});
