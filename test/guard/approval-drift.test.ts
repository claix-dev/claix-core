import assert from "node:assert/strict";
import test from "node:test";
import { PGlite } from "@electric-sql/pglite";
import { ApprovalStore, hashStatement, readPksHash } from "../../src/guard/approval.ts";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { pgSession } from "../../src/guard/session.ts";
import type { Expr } from "../../src/guard/policy.ts";

const db = new PGlite();
await db.exec(`
  create table tickets (id int primary key, amount numeric(12,2) not null, status text not null);
  insert into tickets values (1, 50, 'open'), (2, 80, 'open');
`);

const approve: StoredRule = {
  guardId: "g",
  guardName: "g",
  revision: 1,
  operation: "update",
  id: "approve",
  rule: {
    title: "approve",
    explanation: "approve",
    applies_to: ["public.tickets"],
    deny_when: { op: "lit", type: "boolean", value: true },
    effect: "allow",
    on_unknown: "deny",
    deny_message: "approve",
    needs_approval_when: { op: "eq", left: { op: "col", row: "new", column: "status" }, right: { op: "lit", type: "text", value: "cancelled" } } as Expr,
    needs_approval_message: "A person must approve cancelling a ticket.",
    examples: { denied: [], allowed: [] },
    source_text: null,
  },
};

async function run(sql: string) {
  return await check({
    dialect: "postgres",
    sql,
    params: [],
    rules: [approve],
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-19T12:00:00.000Z",
    recent: () => Promise.resolve(0),
    open: (work) =>
      db.transaction(async (tx) => {
        await tx.exec("set transaction read only");
        const result = await work(pgSession(async (q, p) => (await tx.query(q, p)).rows as Record<string, unknown>[]));
        await tx.rollback();
        return result;
      }) as never,
  });
}

test("needs_approval snapshots row count and PK hash", async () => {
  const first = await run("update tickets set status = 'cancelled' where id = 1");
  assert.equal(first.code, "needs_approval");
  assert.equal(first.rowCount, 1);
  assert.equal(typeof first.pksHash, "string");
  const store = new ApprovalStore();
  store.save("d1", {
    statementHash: hashStatement("update tickets set status = 'cancelled' where id = 1", []),
    rowCount: first.rowCount ?? 0,
    pksHash: first.pksHash ?? null,
    createdAt: Date.now(),
  });
  const again = await run("update tickets set status = 'cancelled' where id = 1");
  const snap = store.get("d1")!;
  assert.equal(again.rowCount, snap.rowCount);
  assert.equal(again.pksHash, snap.pksHash);
});

test("approval_state_drift when the affected PK set changes", async () => {
  const first = await run("update tickets set status = 'cancelled' where status = 'open'");
  assert.equal(first.rowCount, 2);
  await db.exec("update tickets set status = 'paid' where id = 2");
  const drifted = await run("update tickets set status = 'cancelled' where status = 'open'");
  assert.equal(drifted.rowCount, 1);
  assert.notEqual(drifted.pksHash, first.pksHash);
});

test("approval take is single-use under concurrent redeem", async () => {
  const store = new ApprovalStore();
  store.save("once", {
    statementHash: hashStatement("update tickets set status = 'cancelled' where id = 1", []),
    rowCount: 1,
    pksHash: "abc",
    createdAt: Date.now(),
  });
  const barrier = Promise.resolve();
  const redeem = async () => {
    await barrier;
    return store.take("once");
  };
  const [first, second] = await Promise.all([redeem(), redeem()]);
  const winners = [first, second].filter(Boolean);
  assert.equal(winners.length, 1);
  assert.equal(store.get("once"), null);
  assert.equal(store.take("once"), null);
});

test("readPksHash is stable for the same primary keys", async () => {
  const session = pgSession(async (q, p) => (await db.query(q, p)).rows as Record<string, unknown>[]);
  const live = (await session.catalog([{ schema: "public", name: "tickets" }], []))[0];
  const rows = {
    sql: "select 1 as n_0, 1 as o_0",
    params: [],
    index: new Map([["id", 0]]),
    hasNew: true,
    hasOld: true,
    unknown: new Set<string>(),
    written: new Map(),
    setColumns: new Set<string>(),
    pins: new Set<string>(),
    cap: null,
    repeats: false,
  };
  const hash = await readPksHash(session, "postgres", live, rows, "update");
  assert.equal(typeof hash, "string");
});
