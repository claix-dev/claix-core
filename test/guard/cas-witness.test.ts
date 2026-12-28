import assert from "node:assert/strict";
import test from "node:test";
import { appendCasPredicate, buildCasBatches, replaceWhereWithCas } from "../../src/guard/cas.ts";
import { canonicalCell, casColumnsFor, hashWitness, scopedWitnessColumns } from "../../src/guard/witness.ts";
import type { StoredRule } from "../../src/guard/check.ts";
import type { LiveTable } from "../../src/guard/types.ts";

const live: LiveTable = {
  schema: "public",
  name: "orders",
  kind: "table",
  columns: [
    { name: "id", type: "int", cast: null, generated: false, isPrimaryKey: true },
    { name: "amount", type: "numeric", cast: null, generated: false, isPrimaryKey: false },
    { name: "status", type: "string", cast: null, generated: false, isPrimaryKey: false },
    { name: "updated_at", type: "timestamp", cast: null, generated: false, isPrimaryKey: false },
    { name: "last_synced_at", type: "timestamp", cast: null, generated: false, isPrimaryKey: false },
  ],
};

const rule: StoredRule = {
  guardId: "orders-update",
  guardName: "orders-update",
  revision: 1,
  operation: "update",
  id: "orders-update#1",
  rule: {
    title: "amount",
    explanation: "amount",
    applies_to: ["orders"],
    deny_when: { op: "lte", left: { op: "col", row: "old", column: "amount" }, right: { op: "lit", type: "number", value: "10000" } },
    effect: "allow",
    on_unknown: "deny",
    deny_message: "no",
    needs_approval_when: null,
    needs_approval_message: null,
    examples: { denied: [], allowed: [] },
    source_text: null,
    actions: null,
  },
};

test("scoped witness keeps PK, policy and SET columns and drops noise timestamps", () => {
  const analysis = {
    kind: "dml" as const,
    operation: "update" as const,
    target: { schema: "public", name: "orders" },
    conflictUpdate: false,
    replace: false,
    plan: { kind: "update", sets: new Map([["amount", {}]]), where: { ColumnRef: { fields: [{ String: { sval: "id" } }] } }, alias: null, from: [] },
    refs: [],
  };
  const cols = scopedWitnessColumns([rule], live, analysis, "postgres");
  assert.ok(cols.includes("id"));
  assert.ok(cols.includes("amount"));
  assert.equal(cols.includes("updated_at"), false);
  assert.equal(cols.includes("last_synced_at"), false);
});

test("CAS columns follow the operation", () => {
  assert.deepEqual(casColumnsFor("update", live, ["id", "amount"], ["amount"]), ["id", "amount"]);
  assert.deepEqual(casColumnsFor("delete", live, ["id", "amount"], []), ["id", "amount"]);
});

test("CAS rewrite matches each row as a tuple and uses IS NULL", () => {
  const batches = buildCasBatches({
    dialect: "postgres",
    sql: "update orders set amount = 1 where status = 'open'",
    params: [],
    live,
    columns: ["id", "amount"],
    rows: [
      { pk: [1], values: { id: 1, amount: 50 } },
      { pk: [2], values: { id: 2, amount: null } },
    ],
  });
  assert.equal(batches.length, 1);
  assert.match(batches[0].sql, /\("public"\."orders"\."id" IS NOT DISTINCT FROM \$1 AND "public"\."orders"\."amount" IS NOT DISTINCT FROM \$2\) OR \("public"\."orders"\."id" IS NOT DISTINCT FROM \$3 AND "public"\."orders"\."amount" IS NULL\)/);
  assert.equal(batches[0].sql.includes(" IN ("), false);
  assert.equal(/status = 'open'/.test(batches[0].sql), false);
  assert.deepEqual(batches[0].params, [1, 50, 2]);
});

test("CAS batches stay under the dialect parameter budget", () => {
  const rows = Array.from({ length: 800 }, (_, i) => ({ pk: [i + 1], values: { id: i + 1, amount: 1 } }));
  const batches = buildCasBatches({
    dialect: "sqlserver",
    sql: "update orders set amount = @p1 where status = @p2",
    params: [1, "open"],
    live,
    columns: ["id", "amount"],
    rows,
  });
  assert.ok(batches.length > 1);
  for (const batch of batches) {
    assert.ok(batch.params.length <= 1500);
    assert.equal(/status = @p2/.test(batch.sql), false);
    assert.equal(batch.params[0], 1);
  }
  assert.equal(batches.reduce((n, batch) => n + batch.params.length - 1, 0), 1600);
});

test("CAS batches pin snapshot tuples and drop a self-referential WHERE", () => {
  const sql = replaceWhereWithCas(
    "update orders set amount = 1 where amount >= (select avg(amount) from orders)",
    "id = 1",
  );
  assert.match(sql, /where \(id = 1\)$/i);
  assert.equal(/avg\(amount\)/i.test(sql), false);
});

test("canonical witness cells do not collide and bind statement plus tenant", () => {
  assert.notEqual(
    JSON.stringify([canonicalCell("a"), canonicalCell("bc")]),
    JSON.stringify([canonicalCell("ab"), canonicalCell("c")]),
  );
  assert.notEqual(canonicalCell(null), canonicalCell("null"));
  assert.notEqual(canonicalCell(0), canonicalCell(false));
  assert.equal(canonicalCell("10.00", "numeric"), canonicalCell("10", "numeric"));
  assert.notEqual(canonicalCell("pending"), canonicalCell("PENDING"));
  const rows = [{ pk: [canonicalCell(1, "int")], cols: { id: canonicalCell(1, "int"), status: canonicalCell("pending") } }];
  const a = hashWitness("scoped", "public.orders", "update", ["id", "status"], rows, { statement: "aaa", tenant: "t1" });
  const b = hashWitness("scoped", "public.orders", "update", ["id", "status"], rows, { statement: "bbb", tenant: "t1" });
  const c = hashWitness("scoped", "public.orders", "update", ["id", "status"], rows, { statement: "aaa", tenant: "t2" });
  const d = hashWitness("scoped", "public.orders", "update", ["id", "status"], rows, { statement: "aaa", tenant: "t1", principal: "user_a" });
  const e = hashWitness("scoped", "public.orders", "update", ["id", "status"], rows, { statement: "aaa", tenant: "t1", principal: "user_b" });
  assert.notEqual(a, b);
  assert.notEqual(a, c);
  assert.notEqual(d, e);
});

test("appendCasPredicate keeps RETURNING after the tuple predicate", () => {
  const sql = appendCasPredicate("update orders set amount = 1 where id = 1 returning id", "id = 1");
  assert.match(sql, /where id = 1 AND \(id = 1\) returning id/i);
});
