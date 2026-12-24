import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import type { Expr, GuardOperation } from "../../src/guard/policy.ts";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { DEFAULT_ROLLBACK } from "../../src/guard/rollback/config.ts";
import { closeRollbackStores } from "../../src/guard/rollback/store.ts";
import { withGuardSession } from "../../src/guard/session.ts";
import type { Target } from "../../src/db/target.ts";

const lit = (value: boolean): Expr => ({ op: "lit", type: "boolean", value });

function permit(extra: Partial<StoredRule> & { allow_triggers?: boolean } = {}): StoredRule {
  return {
    guardId: "items-insert",
    guardName: "items-insert",
    revision: 1,
    operation: "insert" as GuardOperation,
    id: "items-insert#1",
    rollbackMaxRows: 50,
    rollbackScope: extra.rollbackScope,
    rule: {
      title: "insert",
      explanation: "insert",
      applies_to: ["main.items"],
      deny_when: lit(true),
      effect: "allow",
      on_unknown: "deny",
      deny_message: "insert",
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
      actions: null,
      allow_triggers: extra.rule?.allow_triggers === true || extra.allow_triggers === true,
    },
  };
}

test("rows_only rollback captures parent rows when the table has a trigger", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-scope-"));
  const file = path.join(dir, "app.sqlite");
  try {
    const db = new DatabaseSync(file);
    db.exec(`
      create table items (id integer primary key, name text not null);
      create table audit (id integer primary key, note text);
      create trigger items_ai after insert on items begin
        insert into audit(note) values (new.name);
      end;
    `);
    db.close();
    const target: Target = {
      settings: { engine: "sqlite", path: file, database: "main", schema: "main" },
      policy: { allowPrivate: true, allowMetadata: true },
    };
    const denied = await check({
      dialect: "sqlite",
      sql: "insert into items (id, name) values (1, 'a')",
      params: [],
      rules: [permit({ rollbackScope: "rows_only", allow_triggers: true })],
      unmatched: "deny",
      sessionSchema: "main",
      now: "2026-12-12T12:00:00.000Z",
      recent: async () => 0,
      open: (work) => withGuardSession(target, work),
      rollback: { decisionId: "scope-dec-0001", defaults: { ...DEFAULT_ROLLBACK, enabled: true, maxRows: 50 } },
    });
    assert.equal(denied.allowed, true, denied.reason);
    assert.equal(denied.rollback?.status, "ready");
    if (denied.rollback?.status === "ready") {
      assert.equal(denied.rollback.artifact.scope, "rows_only");
      assert.equal(denied.rollback.artifact.rowCount, 1);
    }
  } finally {
    closeRollbackStores();
    rmSync(dir, { recursive: true, force: true });
  }
});
