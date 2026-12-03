// Full HTTP path against a real database seeded with examples/quickstart/seed.
// Runs only with CLAIX_E2E=1 and CLAIX_DB_* pointing at it (CI does this for
// PostgreSQL, MySQL and MariaDB).
import assert from "node:assert/strict";
import test from "node:test";
import { cpSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { validateGuards } from "../src/guard/validate.ts";
import { validateRoutes } from "../src/retrieve/validate.ts";
import { quickstartBrain, startFakeModel } from "./fake-model.ts";
import { QUICKSTART, testApp } from "./helpers.ts";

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

const schema = mysql ? process.env.CLAIX_DB_NAME : "public";

test("e2e: routes fit the live schema", { skip: !enabled }, async () => {
  const { ctx } = testApp(db);
  const reports = await validateRoutes(ctx.target!, ctx.config.routes);
  assert.deepEqual(reports.filter((report) => !report.ok), []);
  assert.equal(reports.length, 2);
});

test("e2e: direct fixed route, no model", { skip: !enabled }, async () => {
  const { call } = testApp(db);
  const res = await call("POST", "/retrieve/shop", { route: "order-status", variables: { order_id: 3 }, explain: true });
  assert.equal(res.status, 200, JSON.stringify(res.body));
  assert.equal(res.body.rows.length, 1);
  assert.equal(res.body.rows[0].customer, "Initech Labs");
  assert.equal(res.body.truncated, false);
  assert.match(res.body.explain.sql, /o\.id = 3/);

  const hostile = await call("POST", "/retrieve/shop", { route: "order-status", variables: { order_id: "1 or 1=1" } });
  assert.ok(hostile.status === 502 || (hostile.status === 200 && hostile.body.rows.length <= 1), "a hostile value never widens the result");
});

test("e2e: a scoped agent only sees its own rows", { skip: !enabled }, async () => {
  const { call } = testApp(db);
  const other = await call("POST", "/retrieve/acme-portal", { route: "order-status", variables: { order_id: 3 } });
  assert.equal(other.status, 200, JSON.stringify(other.body));
  assert.deepEqual(other.body.rows, []);
  assert.ok(other.body.scope_notice);
  const own = await call("POST", "/retrieve/acme-portal", { route: "order-status", variables: { order_id: 1 } });
  assert.equal(own.body.rows[0].customer, "Acme Tools");
});

test("e2e: an open question through an OpenAI-compatible model", { skip: !enabled }, async () => {
  const fake = await startFakeModel(quickstartBrain({
    plan: () => ({ route_id: "orders", sql: `select c.name, count(*) as orders from ${schema}.orders o join ${schema}.customers c on c.id = o.customer_id group by c.name order by c.name`, reasoning: "per customer" }),
    reason: () => ({ value: 2 }),
  }));
  try {
    const llm = { USER_LLM_KEY: "local", USER_LLM_BASE_URL: fake.url, USER_LLM_MODEL: "fake-1" };
    const { call } = testApp({ ...db, ...llm });
    const res = await call("POST", "/retrieve/shop", { question: "Orders per customer?", explain: true });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.deepEqual(res.body.user_ask, [{ question: "Orders per customer?", format: null }]);
    const rows = res.body.ia_response[0].rows;
    assert.deepEqual(rows.map((row: any) => row.name), ["Acme Tools", "Initech Labs"]);
    assert.equal(res.body.explain[0].mode, "open");
    assert.ok(fake.seen.some((seen) => seen.system.includes("FIXED_ROUTES")), "fixed routes are tried first");

    const scoped = await testApp({ ...db, ...llm }).call("POST", "/retrieve/acme-portal", { question: "Orders per customer?" });
    assert.deepEqual(scoped.body.ia_response[0].rows.map((row: any) => row.name), ["Acme Tools"], "the scope applies to model SQL too");
  } finally {
    await fake.close();
  }
});

test("e2e: call_limit counts answered questions", { skip: !enabled }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-limit-"));
  cpSync(QUICKSTART, dir, { recursive: true });
  writeFileSync(path.join(dir, "agents", "limited.yaml"), "routes: [order-status]\ncall_limit:\n  period: day\n  limit: 1\n");
  const { call } = testApp(db, dir);
  assert.equal((await call("POST", "/retrieve/limited", { route: "order-status", variables: { order_id: 1 } })).status, 200);
  const second = await call("POST", "/retrieve/limited", { route: "order-status", variables: { order_id: 1 } });
  assert.equal(second.status, 429);
  assert.equal(second.body.error, "call_limit_reached");
});
