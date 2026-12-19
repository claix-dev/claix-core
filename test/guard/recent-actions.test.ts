import assert from "node:assert/strict";
import test from "node:test";
import { PGlite } from "@electric-sql/pglite";
import { MemoryActionWindowStore } from "../../src/guard/action-window.ts";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { pgSession } from "../../src/guard/session.ts";
import type { Expr, GuardOperation } from "../../src/guard/policy.ts";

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

async function run(sql: string, rules: StoredRule[], store: MemoryActionWindowStore, session: { actorId?: string | null; tenantKey?: string | null } = {}) {
  return await check({
    dialect: "postgres",
    sql,
    params: [],
    rules,
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-19T12:00:00.000Z",
    recent: async () => 0,
    actions: store,
    actorId: session.actorId ?? null,
    tenantKey: session.tenantKey ?? null,
    open: (work) =>
      db.transaction(async (tx) => {
        await tx.exec("set transaction read only");
        const result = await work(pgSession(async (q, p) => (await tx.query(q, p)).rows as Record<string, unknown>[]));
        await tx.rollback();
        return result;
      }) as never,
  });
}

const actorCap: Expr = {
  op: "recent_actions",
  window_seconds: 3600,
  same_table: true,
  scope: "actor",
};

test("recent_actions scope actor fails closed without x-claix-actor-id", async () => {
  const d = await run("update refunds set amount = 10 where id = 1", [permit("update", "upd", { deny_when: { op: "lt", left: actorCap, right: { op: "lit", type: "number", value: "5" } } })], new MemoryActionWindowStore());
  assert.equal(d.code, "missing_actor");
});

test("recent_actions scope actor counts only that actor", async () => {
  const store = new MemoryActionWindowStore();
  store.record({ at: Date.now(), operation: "update", table: "public.refunds", rows: 1, sums: {}, tenant: null, actor: "alice" });
  store.record({ at: Date.now(), operation: "update", table: "public.refunds", rows: 1, sums: {}, tenant: null, actor: "bob" });
  const rule = permit("update", "upd", {
    deny_when: { op: "lt", left: actorCap, right: { op: "lit", type: "number", value: "2" } },
  });
  const alice = await run("update refunds set amount = 10 where id = 1", [rule], store, { actorId: "alice" });
  assert.equal(alice.allowed, true, `${alice.code}: ${alice.reason}`);
  store.record({ at: Date.now(), operation: "update", table: "public.refunds", rows: 1, sums: {}, tenant: null, actor: "alice" });
  const again = await run("update refunds set amount = 11 where id = 1", [rule], store, { actorId: "alice" });
  assert.equal(again.allowed, false);
});

test("max_rows caps accumulated rows in the window", async () => {
  const store = new MemoryActionWindowStore();
  store.record({ at: Date.now(), operation: "update", table: "public.refunds", rows: 2, sums: {}, tenant: null, actor: null });
  const rule = permit("update", "upd", {
    deny_when: {
      op: "and",
      args: [
        { op: "lit", type: "boolean", value: true },
        { op: "gte", left: { op: "recent_actions", window_seconds: 3600, same_table: true, max_rows: 2 }, right: { op: "lit", type: "number", value: "0" } },
      ],
    },
  });
  const d = await run("update refunds set amount = 10 where id = 1", [rule], store);
  assert.equal(d.code, "recent_rows_exceeded");
});

test("max_sum caps accumulated column totals in the window", async () => {
  const store = new MemoryActionWindowStore();
  store.record({ at: Date.now(), operation: "update", table: "public.refunds", rows: 1, sums: { amount: 150 }, tenant: null, actor: null });
  const rule = permit("update", "upd", {
    deny_when: {
      op: "gte",
      left: {
        op: "recent_actions",
        window_seconds: 3600,
        same_table: true,
        max_sum: { column: "amount", mode: "new", limit: 200 },
      },
      right: { op: "lit", type: "number", value: "0" },
    },
  });
  const d = await run("update refunds set amount = 80 where id = 1", [rule], store);
  assert.equal(d.code, "recent_sum_exceeded");
});

test("legacy recent_actions without scope still counts globally", async () => {
  const store = new MemoryActionWindowStore();
  const rule = permit("update", "upd", {
    deny_when: { op: "lt", left: { op: "recent_actions", window_seconds: 3600, same_table: true }, right: { op: "lit", type: "number", value: "1" } },
  });
  const first = await run("update refunds set amount = 10 where id = 1", [rule], store);
  assert.equal(first.allowed, true, `${first.code}: ${first.reason}`);
});
