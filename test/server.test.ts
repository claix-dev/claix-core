import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { apiKeyOf } from "../src/server.ts";
import { API_KEY, QUICKSTART, testApp } from "./helpers.ts";

test("health needs no key and leaks nothing", async () => {
  const { call } = testApp();
  const res = await call("GET", "/health", undefined, null);
  assert.equal(res.status, 200);
  assert.deepEqual(Object.keys(res.body).sort(), ["ok", "version"]);
});

test("every other route needs the API key", async () => {
  const { call } = testApp();
  assert.equal((await call("GET", "/status", undefined, null)).body.error, "missing_api_key");
  assert.equal((await call("GET", "/status", undefined, "wrong-key-wrong-key")).body.error, "invalid_api_key");
  assert.equal((await call("POST", "/check-sql", { sql: "delete from orders" }, null)).status, 401);
  assert.equal((await call("GET", "/status")).status, 200);
});

test("bearer and x-api-key are both accepted", () => {
  const headers = (values: Record<string, string>) => (name: string) => values[name];
  assert.equal(apiKeyOf(headers({ authorization: `Bearer ${API_KEY}` })), API_KEY);
  assert.equal(apiKeyOf(headers({ "x-api-key": API_KEY, authorization: "Bearer other" })), API_KEY);
  assert.equal(apiKeyOf(headers({ authorization: "Basic abc" })), null);
});

test("status reports what is configured without secrets", async () => {
  const { call } = testApp({ CLAIX_DB_ENGINE: "postgres", CLAIX_DB_HOST: "db", CLAIX_DB_NAME: "shop", CLAIX_DB_USER: "claix_agent", CLAIX_DB_PASSWORD: "secret-pw", CLAIX_DB_SSL: "disable" });
  const res = await call("GET", "/status");
  assert.equal(res.body.database.engine, "postgres");
  assert.equal(res.body.config.guards.length, 3);
  assert.deepEqual(res.body.config.agents.map((agent: any) => [agent.name, agent.scoped, agent.active]).sort(), [
    ["acme-portal", true, true],
    ["shop", false, true],
    ["shop-summary", false, false],
  ]);
  assert.deepEqual(res.body.config.routes.find((route: any) => route.name === "order-status").variables, ["order_id"]);
  assert.equal(res.body.llm.configured, false);
  assert.equal(res.body.llm.code, "user_llm_key_required");
  assert.ok(!JSON.stringify(res.body).includes("secret-pw"));

  const withModel = await testApp({ USER_LLM_KEY: "sk-ant-secret-llm-key" }).call("GET", "/status");
  assert.deepEqual(withModel.body.llm, { configured: true, provider: "anthropic", model: "claude-haiku-4-5", host: "api.anthropic.com" });
  assert.ok(!JSON.stringify(withModel.body).includes("secret-llm-key"));
});

test("bad bodies get clear errors", async () => {
  const { call, app } = testApp();
  assert.equal((await call("POST", "/check-sql", {})).body.error, "missing_sql");
  assert.equal((await call("POST", "/check-sql", { sql: "delete from orders", params: "x" })).body.error, "invalid_params");
  const raw = await app.request("/check-sql", { method: "POST", headers: { "x-api-key": API_KEY, "content-type": "application/json" }, body: "{" });
  assert.equal(raw.status, 400);
  assert.equal((await call("GET", "/nope")).status, 404);
});

test("without guards every write is denied by default and no database is needed", async () => {
  const { call } = testApp({}, path.join(import.meta.dirname, "no-config-here"));
  const res = await call("POST", "/check-sql", { sql: "delete from orders" });
  assert.equal(res.status, 200);
  assert.equal(res.body.allowed, false);
  assert.equal(res.body.code, "no_guards");
  assert.equal((await call("POST", "/check-sql", { sql: "drop table orders" })).body.code, "no_guards");
  assert.match(res.body.decision_id, /^[0-9a-f-]{36}$/);
});

test("concurrent decision_id redeem is single-use", async () => {
  const { ctx, call } = testApp();
  ctx.approvals.save("redeem-once", {
    statementHash: "unused",
    rowCount: 1,
    pksHash: null,
    createdAt: Date.now(),
  });
  const body = { sql: "delete from orders where id = 1", decision_id: "redeem-once" };
  const [first, second] = await Promise.all([
    call("POST", "/check-sql", body),
    call("POST", "/check-sql", body),
  ]);
  const codes = [first.body.code, second.body.code];
  assert.equal(codes.filter((code) => code === "approval_unknown").length, 1);
  assert.equal(first.body.allowed, false);
  assert.equal(second.body.allowed, false);
  assert.equal(ctx.approvals.get("redeem-once"), null);
});

test("a guarded write without a database is denied, never allowed", async () => {
  const { call, dataDir } = testApp();
  const res = await call("POST", "/check-sql", { sql: "delete from orders where id = 1" });
  assert.equal(res.body.allowed, false);
  assert.equal(res.body.verdict, "deny");
  assert.equal(res.body.code, "check_failed");
  assert.match(res.body.reason, /No database is configured/);

  const trace = readFileSync(path.join(dataDir, "traces.jsonl"), "utf8").trim().split("\n").map((line) => JSON.parse(line));
  assert.equal(trace.at(-1).id, res.body.decision_id);
  assert.ok(!JSON.stringify(trace).includes("delete from"), "traces never contain SQL");
});

test("coding-agent statements are denied unless a structural guard permits them", async () => {
  const { call } = testApp();
  for (const sql of ["drop table orders", "alter table orders disable row level security", "grant all on orders to public", "create function f() returns int language sql as $$ select 1 $$"]) {
    const res = await call("POST", "/check-sql", { sql });
    assert.equal(res.body.allowed, false, sql);
    assert.equal(res.body.code, "not_permitted", `${sql}: ${res.body.reason}`);
  }
  assert.equal((await call("POST", "/check-sql", { sql: "truncate orders" })).body.code, "truncate_guarded", "orders has a DELETE guard");
  const lock = await call("POST", "/check-sql", { sql: "set role postgres" });
  assert.equal(lock.body.code, "session_system");
  assert.equal(lock.body.operation, "session_system");
});

test("a hand-written structural guard opens exactly what it names", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-structural-"));
  cpSync(QUICKSTART, dir, { recursive: true });
  writeFileSync(path.join(dir, "guards", "orders-schema.yaml"), [
    "operation: alter",
    "rules:",
    "  - title: Add columns to orders",
    "    applies_to: orders",
    "    actions: [add_column]",
    "",
  ].join("\n"));
  const { call } = testApp({}, dir);
  return (async () => {
    assert.equal((await call("POST", "/check-sql", { sql: "alter table orders add column note text" })).body.allowed, true);
    assert.equal((await call("POST", "/check-sql", { sql: "alter table orders drop column status" })).body.code, "not_permitted");
    assert.equal((await call("POST", "/check-sql", { sql: "alter table customers add column note text" })).body.code, "not_permitted");
  })();
});

test("reads and session statements are allowed without touching the database", async () => {
  const { call } = testApp();
  assert.equal((await call("POST", "/check-sql", { sql: "select * from orders" })).body.code, "read_only");
  assert.equal((await call("POST", "/check-sql", { sql: "BEGIN" })).body.code, "session_statement");
});

test("retrieve: agent lookup, body checks, and the model is only required when used", async () => {
  const { call } = testApp();
  const missing = await call("POST", "/retrieve/nobody", { question: "hi" });
  assert.equal(missing.status, 404);
  assert.match(missing.body.message, /shop/);
  assert.match(missing.body.message, /acme-portal/);

  assert.equal((await call("POST", "/retrieve/shop", {})).body.error, "missing_question");
  assert.equal((await call("POST", "/retrieve/shop", { questions: [] })).body.error, "invalid_questions");
  assert.equal((await call("POST", "/retrieve/shop", { questions: ["a", "b", "c", "d", "e", "f"] })).body.error, "too_many_questions");
  assert.equal((await call("POST", "/retrieve/shop", { question: "x", format: "float" })).body.error, "invalid_format");
  assert.equal((await call("POST", "/retrieve/shop", { route: "order-status", variables: [1] })).body.error, "invalid_variables");
  assert.equal((await call("POST", "/retrieve/shop", { question: "x" }, null)).status, 401);

  const question = await call("POST", "/retrieve/shop", { question: "How many open orders?" });
  assert.equal(question.status, 400);
  assert.equal(question.body.error, "user_llm_key_required", "a question without a key says what to set, before anything else");

  const direct = await call("POST", "/retrieve/shop", { route: "order-status", variables: { order_id: 1 } });
  assert.equal(direct.status, 503, "a direct fixed route needs no key, only the database");
  assert.equal(direct.body.error, "database_not_configured");
});
