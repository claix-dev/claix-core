import assert from "node:assert/strict";
import test from "node:test";
import { PGlite } from "@electric-sql/pglite";
import { MemoryActionWindowStore } from "../../src/guard/action-window.ts";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { pgSession } from "../../src/guard/session.ts";
import type { Expr, GuardOperation } from "../../src/guard/policy.ts";
import { parseCheckRequest } from "../../src/guard/handler.ts";

const db = new PGlite();
await db.exec(`
  create table refunds (id int primary key, amount numeric(12,2) not null);
  insert into refunds values (1, 40), (2, 50), (3, 80);
`);

function permit(operation: GuardOperation, title: string, extra: Partial<StoredRule["rule"]> = {}): StoredRule {
  return {
    guardId: "g",
    guardName: "g",
    revision: 1,
    operation,
    id: title,
    rule: {
      title,
      explanation: title,
      applies_to: ["public.refunds"],
      deny_when: { op: "lit", type: "boolean", value: true },
      effect: "allow",
      on_unknown: "deny",
      deny_message: title,
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
      ...extra,
    },
  };
}

async function run(
  sql: string,
  rules: StoredRule[],
  store: MemoryActionWindowStore,
  session: { taskId?: string | null; decisionId?: string } = {},
) {
  return await check({
    decisionId: session.decisionId,
    dialect: "postgres",
    sql,
    params: [],
    rules,
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-26T12:00:00.000Z",
    recent: async () => 0,
    actions: store,
    taskId: session.taskId ?? null,
    open: (work) =>
      db.transaction(async (tx) => {
        await tx.exec("set transaction read only");
        const result = await work(pgSession(async (q, p) => (await tx.query(q, p)).rows as Record<string, unknown>[]));
        await tx.rollback();
        return result;
      }) as never,
  });
}

const taskCap: Expr = {
  op: "recent_actions",
  window_seconds: 3600,
  same_table: true,
  scope: "task",
  max_rows: 1,
};

const taskRule = permit("update", "upd", {
  deny_when: { op: "gte", left: taskCap, right: { op: "lit", type: "number", value: "0" } },
});

test("parseCheckRequest accepts optional task_id", () => {
  const parsed = parseCheckRequest({ sql: "update refunds set amount = 1 where id = 1", task_id: "task-9" });
  assert.equal(parsed.taskId, "task-9");
});

test("recent_actions scope task fails closed without task_id", async () => {
  const d = await run("update refunds set amount = 10 where id = 1", [taskRule], new MemoryActionWindowStore());
  assert.equal(d.code, "missing_task_id");
});

test("recent_actions scope task counts only that task_id", async () => {
  const store = new MemoryActionWindowStore();
  const first = await run("update refunds set amount = 10 where id = 1", [taskRule], store, { taskId: "task-a", decisionId: "dec-a" });
  assert.equal(first.allowed, true, first.reason);
  store.settle?.("dec-a", true);
  const same = await run("update refunds set amount = 11 where id = 2", [taskRule], store, { taskId: "task-a", decisionId: "dec-b" });
  assert.equal(same.code, "recent_rows_exceeded");
  const other = await run("update refunds set amount = 11 where id = 2", [taskRule], store, { taskId: "task-b", decisionId: "dec-c" });
  assert.equal(other.allowed, true, other.reason);
});
