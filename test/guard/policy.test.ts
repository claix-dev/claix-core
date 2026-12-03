import assert from "node:assert/strict";
import test from "node:test";
import { checkPolicyRule, formatExpr, referencedTables, type Expr, type PolicySchema, type SchemaColumn } from "../../src/guard/policy.ts";

const assertEquals = (actual: unknown, expected: unknown) => assert.deepStrictEqual(actual, expected);

const col = (name: string, type: SchemaColumn["type"], isPrimaryKey = false): [string, SchemaColumn] =>
  [name, { name, type, nullable: !isPrimaryKey, isPrimaryKey }];

const schema: PolicySchema = new Map([
  ["shop.customers", new Map([col("id", "int", true), col("status", "string"), col("credit_limit", "numeric")])],
  ["shop.orders", new Map([
    col("id", "int", true),
    col("customer_id", "int"),
    col("status", "string"),
    col("total", "numeric"),
    col("discount", "numeric"),
    col("attrs", "json"),
    col("placed_at", "timestamp"),
  ])],
  ["shop.order_items", new Map([col("id", "int", true), col("order_id", "int"), col("qty", "int")])],
]);

const lit = (type: "number" | "text" | "boolean" | "timestamp", value: string | boolean) => ({ op: "lit", type, value });
const base = (deny_when: unknown, extra: Record<string, unknown> = {}) => ({
  title: "t",
  explanation: "e",
  applies_to: ["shop.orders"],
  deny_when,
  on_unknown: "deny",
  deny_message: "no",
  examples: { denied: ["INSERT INTO shop.orders (customer_id) VALUES (1)"], allowed: [] },
  ...extra,
});

const blockedCustomer = {
  op: "exists",
  from: {
    table: "shop.customers",
    alias: "c",
    where: {
      op: "and",
      args: [
        { op: "eq", left: { op: "ref", alias: "c", column: "id" }, right: { op: "col", row: "new", column: "customer_id" } },
        { op: "eq", left: { op: "ref", alias: "c", column: "status" }, right: lit("text", "blocked") },
      ],
    },
  },
};

test("cross-table exists rule is valid for insert", () => {
  const { rule, issues } = checkPolicyRule(base(blockedCustomer), "insert", schema);
  assertEquals(issues, []);
  assert(rule);
  assertEquals(referencedTables(rule.deny_when), ["shop.customers"]);
  assertEquals(
    formatExpr(rule.deny_when),
    "EXISTS(shop.customers c WHERE c.id = new.customer_id AND c.status = 'blocked')",
  );
});

test("aggregate over related rows compared with a lookup", () => {
  const overCredit = {
    op: "gt",
    left: {
      op: "add",
      left: {
        op: "fn",
        name: "coalesce",
        args: [{
          op: "agg",
          fn: "sum",
          arg: { op: "ref", alias: "o", column: "total" },
          from: {
            table: "shop.orders",
            alias: "o",
            where: {
              op: "and",
              args: [
                { op: "eq", left: { op: "ref", alias: "o", column: "customer_id" }, right: { op: "col", row: "new", column: "customer_id" } },
                { op: "eq", left: { op: "ref", alias: "o", column: "status" }, right: lit("text", "open") },
              ],
            },
          },
        }, lit("number", "0")],
      },
      right: { op: "col", row: "new", column: "total" },
    },
    right: {
      op: "agg",
      fn: "max",
      arg: { op: "ref", alias: "c", column: "credit_limit" },
      from: { table: "shop.customers", alias: "c", where: { op: "eq", left: { op: "ref", alias: "c", column: "id" }, right: { op: "col", row: "new", column: "customer_id" } } },
    },
  };
  assertEquals(checkPolicyRule(base(overCredit), "insert", schema).issues, []);
});

test("old is not available on insert and new not on delete", () => {
  const onOld = { op: "eq", left: { op: "col", row: "old", column: "status" }, right: lit("text", "x") };
  assertEquals(checkPolicyRule(base(onOld), "insert", schema).issues[0].code, "row_old_not_available_for_insert");
  const onNew = { op: "eq", left: { op: "col", row: "new", column: "status" }, right: lit("text", "x") };
  const del = base(onNew, { examples: { denied: ["DELETE FROM shop.orders WHERE id = 1"] } });
  assertEquals(checkPolicyRule(del, "delete", schema).issues[0].code, "row_new_not_available_for_delete");
});

test("unknown tables, columns and aliases are rejected", () => {
  assert(checkPolicyRule(base(blockedCustomer, { applies_to: ["shop.nope"] }), "insert", schema).issues[0].code.startsWith("unknown_table"));
  const badCol = { op: "gt", left: { op: "col", row: "new", column: "nope" }, right: lit("number", "1") };
  assert(checkPolicyRule(base(badCol), "insert", schema).issues[0].code.startsWith("unknown_column"));
  const badAlias = { op: "is_null", arg: { op: "ref", alias: "z", column: "id" } };
  assertEquals(checkPolicyRule(base(badAlias), "insert", schema).issues[0].code, "alias_not_in_scope");
});

test("types are enforced", () => {
  const textVsNumber = { op: "eq", left: { op: "col", row: "new", column: "status" }, right: lit("number", "1") };
  assertEquals(checkPolicyRule(base(textVsNumber), "insert", schema).issues[0].code, "cannot_compare_text_with_number");
  const orderedText = { op: "gt", left: { op: "col", row: "new", column: "status" }, right: lit("text", "a") };
  assertEquals(checkPolicyRule(base(orderedText), "insert", schema).issues[0].code, "ordering_needs_number_or_timestamp");
  const notBoolean = { op: "col", row: "new", column: "total" };
  assertEquals(checkPolicyRule(base(notBoolean), "insert", schema).issues[0].code, "boolean_expected");
  const jsonNumber = { op: "gt", left: { op: "json_get", arg: { op: "col", row: "new", column: "attrs" }, path: ["risk"], as: "number" }, right: lit("number", "0.8") };
  assertEquals(checkPolicyRule(base(jsonNumber), "insert", schema).issues, []);
});

test("literals are exact", () => {
  const float = { op: "gt", left: { op: "col", row: "new", column: "total" }, right: { op: "lit", type: "number", value: 30 } };
  assertEquals(checkPolicyRule(base(float), "insert", schema).issues[0].code, "invalid_literal");
  const badDate = { op: "gt", left: { op: "col", row: "new", column: "placed_at" }, right: lit("timestamp", "2026-02-30T00:00:00Z") };
  assertEquals(checkPolicyRule(base(badDate), "insert", schema).issues[0].code, "invalid_literal");
});

test("star rules only use statement-level nodes", () => {
  const tooMany = { op: "gt", left: { op: "row_count" }, right: lit("number", "50") };
  assertEquals(checkPolicyRule(base(tooMany, { applies_to: ["*"] }), "insert", schema).issues, []);
  const rowRef = { op: "gt", left: { op: "col", row: "new", column: "total" }, right: lit("number", "1") };
  assertEquals(checkPolicyRule(base(rowRef, { applies_to: ["*"] }), "insert", schema).issues[0].code, "row_column_needs_specific_tables");
});

test("update-only nodes and where pins", () => {
  const upd = { examples: { denied: ["UPDATE shop.orders SET status = 'x' WHERE id = 1"] } };
  const statusChange = {
    op: "and",
    args: [
      { op: "changed", column: "status" },
      { op: "eq", left: { op: "col", row: "old", column: "status" }, right: lit("text", "shipped") },
    ],
  };
  assertEquals(checkPolicyRule(base(statusChange, upd), "update", schema).issues, []);
  assertEquals(checkPolicyRule(base({ op: "changed", column: "status" }), "insert", schema).issues[0].code, "changed_only_for_update");
  const pins = { op: "not", arg: { op: "where_pins", columns: ["id"], mode: "all" } };
  assertEquals(checkPolicyRule(base(pins, upd), "update", schema).issues, []);
});

test("batch, nested subqueries and limits", () => {
  const batch = { op: "gt", left: { op: "batch", fn: "sum", arg: { op: "col", row: "new", column: "total" } }, right: lit("number", "10000") };
  assertEquals(checkPolicyRule(base(batch), "insert", schema).issues, []);
  const nestedBatch = { op: "gt", left: { op: "batch", fn: "sum", arg: { op: "batch", fn: "count", arg: null } }, right: lit("number", "1") };
  assertEquals(checkPolicyRule(base(nestedBatch), "insert", schema).issues[0].code, "nested_batch");
  const nest = (depth: number): unknown =>
    depth === 0
      ? lit("boolean", true)
      : { op: "exists", from: { table: "shop.orders", alias: `a${depth}`, where: nest(depth - 1) } };
  assertEquals(checkPolicyRule(base(nest(3)), "insert", schema).issues, []);
  assertEquals(checkPolicyRule(base(nest(4)), "insert", schema).issues[0].code, "subqueries_too_deep");
  const reused = { op: "and", args: [blockedCustomer, blockedCustomer] };
  assertEquals(checkPolicyRule(base(reused), "insert", schema).issues[0].code, "alias_already_used");
});

test("examples must match the operation and be one statement", () => {
  const bad = base(blockedCustomer, { examples: { denied: ["DELETE FROM shop.orders WHERE id = 1"], allowed: ["INSERT INTO a VALUES (1); DROP TABLE a"] } });
  const codes = checkPolicyRule(bad, "insert", schema).issues.map((item) => item.code);
  assert(codes.includes("example_must_be_insert"));
  assert(codes.includes("example_single_statement"));
});

test("unknown keys and ops are rejected", () => {
  assert(checkPolicyRule(base({ op: "raw_sql", sql: "1=1" }), "insert", schema).issues[0].code.startsWith("unknown_op"));
  const extra = { op: "is_null", arg: { op: "col", row: "new", column: "total", sql: "x" } };
  assert(checkPolicyRule(base(extra), "insert", schema).issues[0].code.startsWith("unknown_keys"));
  assert(checkPolicyRule({ ...base(blockedCustomer), extra: 1 }, "insert", schema).issues.length > 0);
});

test("format renders nested logic readably", () => {
  const expr: Expr = {
    op: "or",
    args: [
      { op: "and", args: [{ op: "changed", column: "total" }, { op: "gt", left: { op: "col", row: "new", column: "total" }, right: { op: "lit", type: "number", value: "100" } }] },
      { op: "in", arg: { op: "col", row: "old", column: "status" }, values: [{ op: "lit", type: "text", value: "shipped" }] },
    ],
  };
  assertEquals(formatExpr(expr), "(changed(total) AND new.total > 100) OR old.status IN ('shipped')");
});
