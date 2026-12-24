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

async function run(
  sql: string,
  rules: StoredRule[],
  store: MemoryActionWindowStore,
  session: { actorId?: string | null; tenantKey?: string | null; decisionId?: string } = {},
) {
  return await check({
    decisionId: session.decisionId,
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

const maxRowsOne = permit("delete", "del", {
  deny_when: {
    op: "gte",
    left: { op: "recent_actions", window_seconds: 3600, same_table: true, max_rows: 1 },
    right: { op: "lit", type: "number", value: "0" },
  },
});

test("H10: concurrent checks cannot all pass a max_rows limit", async () => {
  const store = new MemoryActionWindowStore();
  const results = await Promise.all([1, 2, 3, 4].map((id) =>
    run(`delete from refunds where id = ${id === 4 ? 3 : id}`, [maxRowsOne], store, { decisionId: `d${id}` })
  ));
  assert.equal(results.filter((d) => d.allowed).length, 1, results.map((d) => d.code).join(","));
  assert.equal(results.filter((d) => d.code === "recent_rows_exceeded").length, 3);
});

test("H10: a reservation counts until settled, and a denied one is dropped", async () => {
  const store = new MemoryActionWindowStore();
  const first = await run("delete from refunds where id = 1", [maxRowsOne], store, { decisionId: "keep" });
  assert.equal(first.allowed, true, `${first.code}: ${first.reason}`);
  const query = { windowSeconds: 3600, sameTable: true, operation: "delete", table: "public.refunds", scope: "global" as const };
  assert.equal(store.sumRows(query), 1);
  const second = await run("delete from refunds where id = 2", [maxRowsOne], store, { decisionId: "drop" });
  assert.equal(second.code, "recent_rows_exceeded");
  assert.equal(store.settle("drop", false), false, "a hard denial releases its own slot");
  assert.equal(store.settle("keep", false), true);
  assert.equal(store.sumRows(query), 0);
  const third = await run("delete from refunds where id = 2", [maxRowsOne], store, { decisionId: "again" });
  assert.equal(third.allowed, true, `${third.code}: ${third.reason}`);
});

test("H10: without a decision id the slot is released and the caller records", async () => {
  const store = new MemoryActionWindowStore();
  const d = await run("delete from refunds where id = 1", [maxRowsOne], store);
  assert.equal(d.allowed, true);
  assert.equal(store.count({ windowSeconds: 3600, sameTable: true, operation: "delete", table: "public.refunds", scope: "global" }), 0);
});

test("H10: Tracer.write settles a reservation instead of counting twice", async () => {
  const { Tracer } = await import("../../src/trace.ts");
  const store = new MemoryActionWindowStore();
  const tracer = new Tracer("", false, () => {}, store);
  const id = crypto.randomUUID();
  const d = await run("delete from refunds where id = 1", [maxRowsOne], store, { decisionId: id });
  assert.equal(d.allowed, true);
  tracer.write({
    kind: "guard.check", allowed: true, needs_approval: false, code: "allowed", operation: "delete",
    table: "public.refunds", affected_rows: 1, rules_checked: 1, latency_ms: 1,
  }, id);
  assert.equal(store.sumRows({ windowSeconds: 3600, sameTable: true, operation: "delete", table: "public.refunds", scope: "global" }), 1);
});

test("H11: upserts apply max_sum of the UPDATE rules to the conflicting rows", async () => {
  const store = new MemoryActionWindowStore();
  const capped = permit("update", "upd", {
    deny_when: {
      op: "gte",
      left: { op: "recent_actions", window_seconds: 86400, same_table: true, max_sum: { column: "amount", mode: "abs_delta", limit: 100 } },
      right: { op: "lit", type: "number", value: "0" },
    },
  });
  const direct = await run("update refunds set amount = 1000000 where id = 1", [capped], store);
  assert.equal(direct.code, "recent_sum_exceeded");
  const upsert = await run(
    "insert into refunds (id, amount) values (1, 1000000) on conflict (id) do update set amount = excluded.amount",
    [permit("insert", "ins"), capped],
    store,
  );
  assert.equal(upsert.code, "recent_sum_exceeded");
  const small = await run(
    "insert into refunds (id, amount) values (1, 50) on conflict (id) do update set amount = excluded.amount",
    [permit("insert", "ins"), capped],
    store,
    { decisionId: "small" },
  );
  assert.equal(small.allowed, true, `${small.code}: ${small.reason}`);
  assert.equal(store.sumColumn({ windowSeconds: 86400, sameTable: true, operation: "update", table: "public.refunds", scope: "global" }, "amount"), 10);
});

test("L18: the memory store compacts old events instead of forgetting them", () => {
  const store = new MemoryActionWindowStore();
  const at = Date.now() - 3_600_000;
  for (let i = 0; i < 60_000; i += 1) {
    store.record({ at: at + (i % 1000), operation: "update", table: "public.refunds", rows: 2, sums: { amount: 1 }, tenant: null, actor: null });
  }
  const query = { windowSeconds: 7200, sameTable: true, operation: "update", table: "public.refunds", scope: "global" as const };
  assert.equal(store.count(query), 60_000);
  assert.equal(store.sumRows(query), 120_000);
  assert.equal(store.sumColumn(query, "amount"), 60_000);
});

test("L18: Tracer reloads every event of the 30-day window, past the old 8 MiB tail", async () => {
  const { mkdtempSync, rmSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const path = await import("node:path");
  const { Tracer } = await import("../../src/trace.ts");
  const dir = mkdtempSync(path.join(tmpdir(), "claix-trace-"));
  try {
    const old = new Date(Date.now() - 20 * 24 * 3_600_000).toISOString();
    const recent = new Date(Date.now() - 60_000).toISOString();
    const write = (at: string, i: number, pad: string) => JSON.stringify({
      id: `e${i}`, at, kind: "guard.check", allowed: true, needs_approval: false, code: "allowed",
      operation: "delete", table: "public.refunds", affected_rows: 1, rules_checked: 1, latency_ms: 1, note: pad,
    });
    const filler = "x".repeat(1000);
    const lines = [write(old, 0, "")];
    for (let i = 1; i <= 12_000; i += 1) lines.push(write(recent, i, filler));
    writeFileSync(path.join(dir, "traces.jsonl"), lines.join("\n") + "\n");
    const tracer = new Tracer(dir, true, () => {});
    const query = { windowSeconds: 30 * 86400, sameTable: true, operation: "delete", table: "public.refunds", scope: "global" as const };
    assert.equal(tracer.actions.count(query), 12_001);
    await tracer.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
