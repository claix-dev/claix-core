import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import type { Expr, GuardOperation } from "../../src/guard/policy.ts";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { DEFAULT_ROLLBACK } from "../../src/guard/rollback/config.ts";
import { openSqliteFile } from "../../src/db/sqlite.ts";
import { dialectOf, withGuardSession } from "../../src/guard/session.ts";
import { closeRollbackStores } from "../../src/guard/rollback/store.ts";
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
      applies_to: ["main.items"],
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

test("sqlite rollback capture for an allowed delete", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-sqlite-rb-"));
  const file = path.join(dir, "app.sqlite");
  try {
    seedDb(file);
    // Prove the helper opens the seeded file (and that node:sqlite bindings work).
    const probe = openSqliteFile(file);
    assert.equal(probe.query("select count(*) as n from items")[0][0].n, 3);
    probe.destroy();

    const target: Target = {
      settings: { engine: "sqlite", path: file, database: "main", schema: "main" },
      policy: { allowPrivate: true, allowMetadata: true },
    };
    assert.equal(dialectOf(target.settings.engine), "sqlite");

    const result = await check({
      dialect: "sqlite",
      sql: "delete from items where id = 2",
      params: [],
      rules: [permit("delete", "one", { op: "lte", left: { op: "row_count" }, right: lit("number", "1") })],
      unmatched: "deny",
      sessionSchema: "main",
      now: "2026-12-12T12:00:00.000Z",
      recent: async () => 0,
      open: (work) => withGuardSession(target, work),
      rollback: { decisionId: "sqlite-dec-0001", defaults: { ...DEFAULT_ROLLBACK, enabled: true, maxRows: 50 } },
    });
    assert.equal(result.allowed, true, result.reason);
    assert.equal(result.rollback?.status, "ready");
    if (result.rollback?.status === "ready") {
      assert.match(result.rollback.artifact.sql, /INSERT/i);
      assert.equal(result.rollback.artifact.rowCount, 1);
    }
  } finally {
    closeRollbackStores();
    rmSync(dir, { recursive: true, force: true });
  }
});
