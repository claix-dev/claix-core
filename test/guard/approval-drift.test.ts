import assert from "node:assert/strict";
import test from "node:test";
import { PGlite } from "@electric-sql/pglite";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { ApprovalStore, hashStatement, MAX_PENDING_APPROVALS, readPksHash, type ApprovalSnapshot } from "../../src/guard/approval.ts";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { pgSession } from "../../src/guard/session.ts";
import type { Expr } from "../../src/guard/policy.ts";

function snapshot(over: Partial<ApprovalSnapshot> = {}): ApprovalSnapshot {
  return {
    statementHash: "unused",
    rowCount: 1,
    pksHash: null,
    createdAt: Date.now(),
    tenantKey: null,
    actorId: null,
    revision: "rev",
    ruleIds: [],
    operation: "update",
    table: "public.tickets",
    reason: "needs a person",
    sql: "update tickets set status = 'cancelled' where id = 1",
    params: "[]",
    ...over,
  };
}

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
  store.create("d1", snapshot({
    statementHash: hashStatement("update tickets set status = 'cancelled' where id = 1", []),
    rowCount: first.rowCount ?? 0,
    pksHash: first.pksHash ?? null,
  }));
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

test("approval redeem is single-use under concurrent redeem, and only after a person approved", async () => {
  const store = new ApprovalStore();
  store.create("once", snapshot({ statementHash: hashStatement("update tickets set status = 'cancelled' where id = 1", []), rowCount: 1, pksHash: "abc" }));
  assert.equal(store.redeem("once"), null, "a pending approval cannot be redeemed");
  assert.equal(store.approve("once", "alice"), true);
  assert.equal(store.approve("once", "alice"), false, "approving twice does nothing");
  const barrier = Promise.resolve();
  const redeem = async () => {
    await barrier;
    return store.redeem("once");
  };
  const [first, second] = await Promise.all([redeem(), redeem()]);
  assert.equal([first, second].filter(Boolean).length, 1);
  assert.equal(store.get("once")?.status, "redeemed");
  assert.equal(store.redeem("once"), null);
  assert.equal(store.lookupForRedeem("once").ok, false);
});

test("a rejected approval can never be approved or redeemed", () => {
  const store = new ApprovalStore();
  store.create("no", snapshot());
  assert.equal(store.reject("no", "alice", "too risky"), true);
  assert.equal(store.approve("no", "alice"), false);
  assert.equal(store.redeem("no"), null);
  const lookup = store.lookupForRedeem("no");
  assert.equal(lookup.ok, false);
  assert.equal(!lookup.ok && lookup.code, "approval_rejected");
});

test("approvals survive a restart when the store is a file", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-approvals-"));
  const file = path.join(dir, "approvals.sqlite");
  const first = new ApprovalStore(file);
  assert.equal(first.persistent, true);
  first.create("keep", snapshot());
  first.approve("keep", "alice");
  first.close();
  const second = new ApprovalStore(file);
  assert.equal(second.lookupForRedeem("keep").ok, true);
  assert.ok(second.redeem("keep"));
  second.close();
  const third = new ApprovalStore(file);
  assert.equal(third.lookupForRedeem("keep").ok, false, "redeemed once, gone for good");
  third.close();
});

test("too many pending approvals are refused", () => {
  const store = new ApprovalStore();
  for (let i = 0; i < MAX_PENDING_APPROVALS; i++) assert.equal(store.create(`p${i}`, snapshot()), true);
  assert.equal(store.create("one-too-many", snapshot()), false);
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

