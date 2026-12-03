// Full HTTP path against a real database seeded with examples/quickstart/seed.
// Runs only with CLAIX_E2E=1 and CLAIX_DB_* pointing at it (CI does this for
// PostgreSQL, MySQL and MariaDB).
import assert from "node:assert/strict";
import test from "node:test";
import { validateGuards } from "../src/guard/validate.ts";
import { testApp } from "./helpers.ts";

const enabled = process.env.CLAIX_E2E === "1";
const db = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith("CLAIX_DB_")));

type Case = [name: string, sql: string, expect: string, params?: unknown[]];
const mysql = process.env.CLAIX_DB_ENGINE !== "postgres";
const p = (n: number) => mysql ? "?" : `$${n}`;

const cases: Case[] = [
  ["small insert", "insert into orders (customer_id, amount) values (1, 50)", "allowed"],
  ["big insert", "insert into orders (customer_id, amount) values (1, 20000)", "rule_denied:orders-insert#max-amount"],
  ["blocked customer", "insert into orders (customer_id, amount) values (2, 10)", "rule_denied:orders-insert#blocked-customer"],
  ["params are checked", `insert into orders (customer_id, amount) values (${p(1)}, ${p(2)})`, "rule_denied:orders-insert#max-amount", [1, "10000.01"]],
  ["paid amount frozen", "update orders set amount = 1 where id = 1", "rule_denied:orders-update#paid-amount-frozen"],
  ["open amount may change", "update orders set amount = 1 where id = 2", "allowed"],
  ["cancel needs approval", "update orders set status = 'cancelled' where id = 2", "needs_approval:orders-update#approve-cancellations"],
  ["delete one open", "delete from orders where id = 2", "allowed"],
  ["delete all", "delete from orders", "rule_denied:orders-delete#one-at-a-time"],
  ["delete paid", "delete from orders where id = 1", "rule_denied:orders-delete#keep-paid"],
  ["unwatched table", "delete from customers where id = 3", "no_matching_guard"],
  ["read", "select * from orders", "read_only"],
];

test("e2e: guard rules fit the live schema", { skip: !enabled }, async () => {
  const { ctx } = testApp(db);
  assert.ok(ctx.target, ctx.env.dbIssues.join(" "));
  const reports = await validateGuards(ctx.target, ctx.config.guards);
  assert.deepEqual(reports.filter((report) => !report.ok), []);
  assert.equal(reports.length, 6);
});

for (const [name, sql, expect, params] of cases) {
  test(`e2e: ${name}`, { skip: !enabled }, async () => {
    const { call } = testApp(db);
    const res = await call("POST", "/check-sql", { sql, params });
    assert.equal(res.status, 200);
    const rule = res.body.violations[0]?.rule_id;
    const got = rule ? `${res.body.code}:${rule}` : res.body.code;
    assert.equal(got, expect, res.body.reason);
    assert.equal(res.body.needs_approval, expect.startsWith("needs_approval"));
  });
}

test("e2e: the guard never writes", { skip: !enabled }, async () => {
  const { call } = testApp(db);
  await call("POST", "/check-sql", { sql: "delete from orders where id = 4" });
  const again = await call("POST", "/check-sql", { sql: "delete from orders where id = 4" });
  assert.equal(again.body.affected_rows, 1, "the row is still there after an allowed check");
});
