// Plan and index guard: full scans, FK prefixes, and zero EXPLAIN when the rule is off.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { PGlite } from "@electric-sql/pglite";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { pgSession, sqliteSession } from "../../src/guard/session.ts";
import { clearPlanCatalogCache } from "../../src/guard/plan/indexes.ts";
import { probeTableRows } from "../../src/guard/plan/indexes.ts";
import { predicateBranches, predicateColumns, predicateCovered } from "../../src/guard/plan/sql.ts";
import type { PlanGuardConfig } from "../../src/guard/plan/types.ts";

const PLAN: PlanGuardConfig = {
  block_full_table_scan: true,
  full_scan_min_rows: 1000,
  max_estimated_rows: null,
  max_plan_cost: null,
  require_fk_indexes: false,
};

function permit(operation: "update" | "delete", table: string, planGuard?: PlanGuardConfig): StoredRule {
  return {
    guardId: "plan",
    guardName: "plan",
    revision: 1,
    operation,
    id: `plan#${operation}`,
    planGuard,
    rule: {
      title: "permit",
      explanation: "permit",
      applies_to: [table],
      deny_when: { op: "lit", type: "boolean", value: true },
      effect: "allow",
      on_unknown: "deny",
      deny_message: "no",
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
    },
  };
}

async function seedPg(db: PGlite) {
  await db.exec(`
    create table plan_orders (
      id int primary key,
      tenant_id int not null,
      status text not null,
      external_ref text not null,
      amount int not null
    );
    create index plan_orders_tenant_status on plan_orders (tenant_id, status);
    insert into plan_orders (id, tenant_id, status, external_ref, amount)
      select g, 1, 'open', 'ref-' || g, 10 from generate_series(1, 2000) as g;
    analyze plan_orders;
    create table plan_notes (
      id int primary key,
      order_id int not null references plan_orders(id)
    );
  `);
}

test("predicateColumns reads simple WHERE identifiers", () => {
  assert.deepEqual(predicateColumns("update plan_orders set amount = 11 where id = 7"), ["id"]);
  assert.deepEqual(predicateColumns("update plan_orders set amount = 11 where external_ref = 'ref-7'"), ["external_ref"]);
  assert.deepEqual(predicateColumns("delete from plan_orders where id = 7"), ["id"]);
});

test("OR and non-SARGable predicates are not index-covered", () => {
  const indexes = [["id"], ["tenant_id", "status"]];
  const mixed = predicateBranches("update plan_orders set amount = 11 where id = 7 or external_ref = 'ext_7'");
  assert.ok(mixed);
  assert.equal(predicateCovered(indexes, mixed), false);
  const lowered = predicateBranches("update plan_orders set amount = 11 where lower(status) = 'pending'");
  assert.ok(lowered);
  assert.deepEqual(lowered[0]?.sargable, []);
  const leading = predicateBranches("update plan_orders set amount = 11 where external_ref like '%abc'");
  assert.ok(leading);
  assert.deepEqual(leading[0]?.sargable, []);
  const byId = predicateBranches("update plan_orders set amount = 11 where id = 7");
  assert.ok(byId);
  assert.equal(predicateCovered(indexes, byId), true);
});

test("postgres plan_guard allows indexed updates and blocks unindexed scans", async () => {
  clearPlanCatalogCache();
  const db = new PGlite();
  await seedPg(db);
  const run = (sql: string, rules: StoredRule[]) => check({
    dialect: "postgres",
    sql,
    params: [],
    rules,
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-11-04T12:00:00.000Z",
    recent: () => Promise.resolve(0),
    open: (work) => db.transaction(async (tx) => {
      await tx.exec("set transaction read only");
      const result = await work(pgSession(async (q, p) => (await tx.query(q, p)).rows as Record<string, unknown>[]));
      await tx.rollback();
      return result;
    }) as never,
  });

  const off = await run("update plan_orders set amount = 11 where external_ref = 'ref-7'", [permit("update", "public.plan_orders")]);
  assert.equal(off.allowed, true, off.reason);
  assert.equal(off.planSummary, undefined);

  const byId = await run("update plan_orders set amount = 11 where id = 7", [permit("update", "public.plan_orders", PLAN)]);
  assert.equal(byId.allowed, true, byId.reason);
  assert.ok(byId.planSummary);

  const scan = await run("update plan_orders set amount = 11 where external_ref = 'ref-7'", [permit("update", "public.plan_orders", PLAN)]);
  assert.equal(scan.allowed, false, scan.reason);
  assert.equal(scan.code, "full_table_scan_blocked");

  const mixedOr = await run("update plan_orders set amount = 11 where id = 7 or external_ref = 'ext_7'", [permit("update", "public.plan_orders", PLAN)]);
  assert.equal(mixedOr.allowed, false, mixedOr.reason);
  assert.equal(mixedOr.code, "full_table_scan_blocked");

  const lowered = await run("update plan_orders set amount = 11 where lower(status) = 'pending'", [permit("update", "public.plan_orders", PLAN)]);
  assert.equal(lowered.allowed, false, lowered.reason);
  assert.equal(lowered.code, "full_table_scan_blocked");

  const leading = await run("update plan_orders set amount = 11 where external_ref like '%abc'", [permit("update", "public.plan_orders", PLAN)]);
  assert.equal(leading.allowed, false, leading.reason);
  assert.equal(leading.code, "full_table_scan_blocked");

  await db.exec("create index plan_orders_external_ref on plan_orders (external_ref)");
  clearPlanCatalogCache();
  const indexed = await run("update plan_orders set amount = 11 where external_ref = 'ref-7'", [permit("update", "public.plan_orders", PLAN)]);
  assert.equal(indexed.allowed, true, indexed.reason);

  const fkPlan = { ...PLAN, require_fk_indexes: true };
  const del = await run("delete from plan_orders where id = 7", [permit("delete", "public.plan_orders", fkPlan)]);
  assert.equal(del.allowed, false, del.reason);
  assert.equal(del.code, "unindexed_foreign_key_blocked");
  assert.match(del.reason, /plan_notes\.order_id/);
  assert.ok(del.planSummary);

  const pkUpdate = await run("update plan_orders set id = 9999 where id = 7", [permit("update", "public.plan_orders", fkPlan)]);
  assert.equal(pkUpdate.allowed, false, pkUpdate.reason);
  assert.equal(pkUpdate.code, "unindexed_foreign_key_blocked");
  assert.match(pkUpdate.reason, /plan_notes\.order_id/);

  const amountOnly = await run("update plan_orders set amount = 50 where id = 7", [permit("update", "public.plan_orders", fkPlan)]);
  assert.equal(amountOnly.allowed, true, amountOnly.reason);

  await db.exec("create index plan_notes_order_id on plan_notes (order_id)");
  clearPlanCatalogCache();
  const delOk = await run("delete from plan_orders where id = 7", [permit("delete", "public.plan_orders", fkPlan)]);
  assert.equal(delOk.allowed, true, delOk.reason);
  await db.close();
});

test("sqlite plan_guard allows indexed updates and blocks unindexed scans", async () => {
  clearPlanCatalogCache();
  const dir = mkdtempSync(path.join(tmpdir(), "claix-plan-"));
  const file = path.join(dir, "plan.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table plan_orders (
      id integer primary key,
      tenant_id integer not null,
      status text not null,
      external_ref text not null,
      amount integer not null
    );
    create index plan_orders_tenant_status on plan_orders (tenant_id, status);
    create table plan_notes (
      id integer primary key,
      order_id integer not null references plan_orders(id)
    );
  `);
  const insert = db.prepare("insert into plan_orders (id, tenant_id, status, external_ref, amount) values (?, 1, 'open', ?, 10)");
  db.exec("begin");
  for (let i = 1; i <= 2000; i++) insert.run(i, `ref-${i}`);
  db.exec("commit");
  db.close();

  const session = sqliteSession({
    query(sql, paramsOrMode = [], mode = "select") {
      const params = Array.isArray(paramsOrMode) ? paramsOrMode : [];
      const handle = new DatabaseSync(file, { readOnly: true });
      try {
        return [handle.prepare(sql).all(...params as never[]) as Record<string, unknown>[]];
      } finally {
        handle.close();
      }
    },
  }, "main");

  const run = (sql: string, rules: StoredRule[]) => check({
    dialect: "sqlite",
    sql,
    params: [],
    rules,
    unmatched: "deny",
    sessionSchema: "main",
    now: "2026-11-04T12:00:00.000Z",
    recent: () => Promise.resolve(0),
    open: (work) => work(session),
  });

  const byId = await run("update plan_orders set amount = 11 where id = 7", [permit("update", "main.plan_orders", PLAN)]);
  assert.equal(byId.allowed, true, byId.reason);

  const scan = await run("update plan_orders set amount = 11 where external_ref = 'ref-7'", [permit("update", "main.plan_orders", PLAN)]);
  assert.equal(scan.allowed, false, `${scan.code} ${scan.reason}`);
  assert.equal(scan.code, "full_table_scan_blocked");

  const mixedOr = await run("update plan_orders set amount = 11 where id = 7 or external_ref = 'ext_7'", [permit("update", "main.plan_orders", PLAN)]);
  assert.equal(mixedOr.allowed, false, mixedOr.reason);
  assert.equal(mixedOr.code, "full_table_scan_blocked");

  const lowered = await run("update plan_orders set amount = 11 where lower(status) = 'pending'", [permit("update", "main.plan_orders", PLAN)]);
  assert.equal(lowered.allowed, false, lowered.reason);
  assert.equal(lowered.code, "full_table_scan_blocked");

  const leading = await run("update plan_orders set amount = 11 where external_ref like '%abc'", [permit("update", "main.plan_orders", PLAN)]);
  assert.equal(leading.allowed, false, leading.reason);
  assert.equal(leading.code, "full_table_scan_blocked");

  const probed = await probeTableRows(session, "sqlite", "main", "plan_orders", 1001);
  assert.equal(probed, 1001);

  const writer = new DatabaseSync(file);
  writer.exec("create index plan_orders_external_ref on plan_orders (external_ref)");
  writer.close();
  clearPlanCatalogCache();
  const indexed = await run("update plan_orders set amount = 11 where external_ref = 'ref-7'", [permit("update", "main.plan_orders", PLAN)]);
  assert.equal(indexed.allowed, true, indexed.reason);

  const fkPlan = { ...PLAN, require_fk_indexes: true };
  const del = await run("delete from plan_orders where id = 7", [permit("delete", "main.plan_orders", fkPlan)]);
  assert.equal(del.allowed, false, del.reason);
  assert.equal(del.code, "unindexed_foreign_key_blocked");

  const pkUpdate = await run("update plan_orders set id = 9999 where id = 7", [permit("update", "main.plan_orders", fkPlan)]);
  assert.equal(pkUpdate.allowed, false, pkUpdate.reason);
  assert.equal(pkUpdate.code, "unindexed_foreign_key_blocked");

  const amountOnly = await run("update plan_orders set amount = 50 where id = 7", [permit("update", "main.plan_orders", fkPlan)]);
  assert.equal(amountOnly.allowed, true, amountOnly.reason);

  const writer2 = new DatabaseSync(file);
  writer2.exec("create index plan_notes_order_id on plan_notes (order_id)");
  writer2.close();
  clearPlanCatalogCache();
  const delOk = await run("delete from plan_orders where id = 7", [permit("delete", "main.plan_orders", fkPlan)]);
  assert.equal(delOk.allowed, true, delOk.reason);
});
