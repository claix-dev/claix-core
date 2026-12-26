// Full HTTP path against a real database seeded with examples/quickstart/seed.
// Runs only with CLAIX_E2E=1 and CLAIX_DB_* pointing at it (CI does this for
// PostgreSQL, MySQL and MariaDB).
import assert from "node:assert/strict";
import test from "node:test";
import { cpSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { readCatalog } from "../src/db/catalog.ts";
import { validateGuards } from "../src/guard/validate.ts";
import { validateRoutes } from "../src/retrieve/validate.ts";
import { quickstartBrain, startFakeModel } from "./fake-model.ts";
import { e2eParam, e2eSchema } from "./e2e-engine.ts";
import { API_KEY, QUICKSTART, testApp } from "./helpers.ts";

const enabled = process.env.CLAIX_E2E === "1";
const db = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith("CLAIX_DB_")));

type Case = [name: string, sql: string, expect: string, params?: unknown[]];
const p = e2eParam;

const cases: Case[] = [
  ["small insert", "insert into orders (customer_id, amount) values (1, 50)", "allowed"],
  ["big insert", "insert into orders (customer_id, amount) values (1, 20000)", "not_permitted"],
  ["blocked customer", "insert into orders (customer_id, amount) values (2, 10)", "not_permitted"],
  ["params are checked", `insert into orders (customer_id, amount) values (${p(1)}, ${p(2)})`, "not_permitted", [1, "10000.01"]],
  ["paid amount frozen", "update orders set amount = 1 where id = 1", "not_permitted"],
  ["open amount may change", "update orders set amount = 1 where id = 2", "allowed"],
  ["cancel needs approval", "update orders set status = 'cancelled' where id = 2", "needs_approval:orders-update#order-updates"],
  ["delete one open", "delete from orders where id = 2", "allowed"],
  ["delete all", "delete from orders", "not_permitted"],
  ["delete paid", "delete from orders where id = 1", "not_permitted"],
  ["unwatched table", "delete from customers where id = 3", "not_permitted"],
  ["read", "select * from orders", "read_only"],
];

test("e2e: guard rules fit the live schema", { skip: !enabled }, async () => {
  const { ctx } = testApp(db);
  assert.ok(ctx.target, ctx.env.dbIssues.join(" "));
  const reports = await validateGuards(ctx.target, ctx.config.guards);
  assert.deepEqual(reports.filter((report) => !report.ok), []);
  assert.equal(reports.length, 3);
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
    assert.equal(res.body.executed, false);
  });
}

test("e2e: the guard never writes", { skip: !enabled }, async () => {
  const { call } = testApp(db);
  await call("POST", "/check-sql", { sql: "delete from orders where id = 4" });
  const again = await call("POST", "/check-sql", { sql: "delete from orders where id = 4" });
  assert.equal(again.body.affected_rows, 1, "the row is still there after an allowed check");
});

const schema = e2eSchema();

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

test("e2e: the catalog reader sees tables, keys and columns on every engine", { skip: !enabled }, async () => {
  const { ctx } = testApp(db);
  const catalog = await readCatalog(ctx.target!);
  const orders = catalog.tables.find((table) => table.name === `${schema}.orders`);
  assert.ok(orders, JSON.stringify(catalog.tables.map((table) => table.name)));
  assert.deepEqual(orders.primary_key, ["id"]);
  assert.deepEqual(orders.columns.map((column) => column.name), ["id", "customer_id", "amount", "status", "created_at"]);
  assert.equal(orders.columns.find((column) => column.name === "amount")!.kind, "numeric");
  assert.ok(catalog.foreignKeys.some((fk) => fk.from === `${schema}.orders` && fk.from_columns[0] === "customer_id" && fk.to === `${schema}.customers`));
  const narrow = await readCatalog(ctx.target!, [`${schema}.customers`]);
  assert.deepEqual(narrow.tables.map((table) => table.name), [`${schema}.customers`]);
});

test("e2e: an authored guard is saved and enforced by the next check", { skip: !enabled }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-author-e2e-"));
  cpSync(QUICKSTART, dir, { recursive: true });
  const fake = await startFakeModel(() => JSON.stringify({
    name: "Credit limits",
    summary: "Credit limits stay at or below 10000.",
    rules: [{
      title: "Credit limit up to 10000",
      explanation: "Agents may set a credit limit up to 10000.",
      applies_to: [`${schema}.customers`],
      deny_when: { op: "lte", left: { op: "col", row: "new", column: "credit_limit" }, right: { op: "lit", type: "number", value: "10000" } },
      on_unknown: "deny",
      deny_message: "Credit limits above 10000 need finance.",
      examples: { denied: ["update customers set credit_limit = 50000 where id = 1"], allowed: ["update customers set credit_limit = 2000 where id = 1"] },
      source_text: "up to 10000",
      effect: "allow",
    }],
    unsupported: [],
    questions: [],
  }));
  try {
    const { call, callAdmin } = testApp({ ...db, USER_LLM_KEY: "local", USER_LLM_BASE_URL: fake.url, USER_LLM_MODEL: "fake-1" }, dir);
    assert.equal((await call("POST", "/check-sql", { sql: "update customers set credit_limit = 50000 where id = 1" })).body.code, "not_permitted");
    const preview = await callAdmin("POST", "/guards/author", { operation: "update", prompt: "Credit limits may go up to 10000.", name: "customers-credit" });
    assert.equal(preview.status, 200, JSON.stringify(preview.body));
    assert.equal(preview.body.saved, false, "a draft is only returned until save is true");
    assert.equal((await call("POST", "/check-sql", { sql: "update customers set credit_limit = 50000 where id = 1" })).body.code, "not_permitted");
    const authored = await callAdmin("POST", "/guards/author", { operation: "update", prompt: "Credit limits may go up to 10000.", name: "customers-credit", save: true });
    assert.equal(authored.body.status, "ok");
    assert.equal(authored.body.saved, true, authored.body.save_error);
    const big = await call("POST", "/check-sql", { sql: "update customers set credit_limit = 50000 where id = 1" });
    assert.equal(big.body.allowed, false, JSON.stringify(big.body));
    const small = await call("POST", "/check-sql", { sql: "update customers set credit_limit = 2000 where id = 1" });
    assert.equal(small.body.allowed, true, JSON.stringify(small.body));
  } finally {
    await fake.close();
  }
});

test("e2e: a data map from the live catalog", { skip: !enabled }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-map-e2e-"));
  cpSync(QUICKSTART, dir, { recursive: true });
  const fake = await startFakeModel(() => JSON.stringify({
    tables: [{ name: `${schema}.orders`, description: "Orders.", columns: [{ name: "amount", description: "Total.", sensitivity_hint: "none" }] }],
    relations: [],
    glossary: [],
  }));
  try {
    const { call, callAdmin } = testApp({ ...db, USER_LLM_KEY: "local", USER_LLM_BASE_URL: fake.url, USER_LLM_MODEL: "fake-1" }, dir);
    const res = await callAdmin("POST", "/data-map", {});
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.tables, 2);
    assert.ok(res.body.relations >= 1, "the foreign key becomes a relation");
    assert.equal(res.body.saved, true);
  } finally {
    await fake.close();
  }
});

test("e2e: MCP tools reach the database", { skip: !enabled }, async () => {
  const { app } = testApp(db);
  const rpc = async (name: string, args: unknown) => {
    const res = await app.request("/mcp", { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${API_KEY}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) });
    return (await res.json() as any).result;
  };
  const read = await rpc("claix_retrieve_ask", { agent: "shop", route: "order-status", variables: { order_id: 3 } });
  assert.equal(read.isError, false, JSON.stringify(read));
  assert.equal(read.structuredContent.rows[0].customer, "Initech Labs");
  assert.equal(read.structuredContent.untrusted_data, true);
  assert.match(String(read.structuredContent.data_boundary), /UNTRUSTED_DATA/);
  assert.match(String(read.content?.[0]?.text ?? ""), /UNTRUSTED_DATA/);
  const check = await rpc("claix_guard_check", { sql: "delete from orders" });
  assert.equal(check.structuredContent.allowed, false);
  assert.equal(check.structuredContent.code, "not_permitted");
});

test("e2e: open questions read column meanings from the data map", { skip: !enabled }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-map-retrieve-"));
  cpSync(QUICKSTART, dir, { recursive: true });
  const brain = quickstartBrain({
    plan: () => ({ route_id: "orders", sql: `select count(*) as n from ${schema}.orders o where o.status = 'open'`, reasoning: "count" }),
  });
  const fake = await startFakeModel((prompt) => prompt.system.includes("never write SQL")
    ? JSON.stringify({ tables: [{ name: `${schema}.orders`, description: "Orders.", columns: [{ name: "status", description: "Lifecycle marker: open, paid or cancelled." }] }], relations: [], glossary: [] })
    : brain(prompt));
  try {
    const { call, callAdmin } = testApp({ ...db, USER_LLM_KEY: "local", USER_LLM_BASE_URL: fake.url, USER_LLM_MODEL: "fake-1" }, dir);
    assert.equal((await callAdmin("POST", "/data-map", { tables: ["orders"] })).body.saved, true);
    assert.equal((await callAdmin("GET", "/status")).body.config.data_map.valid, true);
    const res = await call("POST", "/retrieve/shop", { question: "How many open orders?" });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.ok(fake.seen.some((seen) => seen.system.includes("ROUTES:") && seen.system.includes("Lifecycle marker")), "the data map description reaches the planner");
  } finally {
    await fake.close();
  }
});
