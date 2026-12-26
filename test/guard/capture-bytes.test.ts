import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { DEFAULT_ROLLBACK, loadRollbackDefaults } from "../../src/guard/rollback/config.ts";
import { closeRollbackStores } from "../../src/guard/rollback/store.ts";
import { withGuardSession } from "../../src/guard/session.ts";
import type { Target } from "../../src/db/target.ts";
import type { Expr } from "../../src/guard/policy.ts";

const lit = (type: "number" | "text" | "boolean", value: string | boolean): Expr => ({ op: "lit", type, value });

function permit(): StoredRule {
  return {
    guardId: "docs-delete",
    guardName: "docs-delete",
    revision: 1,
    operation: "delete",
    id: "docs-delete#1",
    rollbackMaxRows: 50,
    rule: {
      title: "one",
      explanation: "one",
      applies_to: ["main.docs"],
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

test("max_capture_bytes must be a positive integer", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-cap-"));
  try {
    mkdirSync(dir, { recursive: true });
    writeFileSync(path.join(dir, "rollback.yaml"), "rollback:\n  max_capture_bytes: 0\n");
    const issues: { file: string; message: string }[] = [];
    loadRollbackDefaults(dir, issues);
    assert.ok(issues.length > 0);
    writeFileSync(path.join(dir, "rollback.yaml"), "rollback:\n  max_capture_bytes: 2048\n");
    const ok: { file: string; message: string }[] = [];
    const cfg = loadRollbackDefaults(dir, ok);
    assert.deepEqual(ok, []);
    assert.equal(cfg.maxCaptureBytes, 2048);
    assert.equal(DEFAULT_ROLLBACK.maxCaptureBytes, 33_554_432);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a few large TEXT rows abort capture with rollback_payload_too_large", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-oom-"));
  const file = path.join(dir, "app.sqlite");
  try {
    const db = new DatabaseSync(file);
    db.exec("create table docs (id integer primary key, body text not null)");
    db.prepare("insert into docs values (1, ?)").run("x".repeat(4000));
    db.close();
    const target: Target = {
      settings: { engine: "sqlite", path: file, database: "main", schema: "main" },
      policy: { allowPrivate: true, allowMetadata: true },
    };
    const result = await check({
      dialect: "sqlite",
      sql: "delete from docs where id = 1",
      params: [],
      rules: [permit()],
      unmatched: "deny",
      sessionSchema: "main",
      now: "2026-12-26T12:00:00.000Z",
      recent: async () => 0,
      open: (work) => withGuardSession(target, work),
      rollback: { decisionId: "oom-dec-0001", defaults: { ...DEFAULT_ROLLBACK, enabled: true, maxRows: 50, maxCaptureBytes: 512 } },
    });
    assert.equal(result.allowed, false);
    assert.equal(result.code, "rollback_payload_too_large");
  } finally {
    closeRollbackStores();
    rmSync(dir, { recursive: true, force: true });
  }
});
