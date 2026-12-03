import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { apiKeyOf } from "../src/server.ts";
import { API_KEY, testApp } from "./helpers.ts";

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
  assert.ok(!JSON.stringify(res.body).includes("secret-pw"));
});

test("bad bodies get clear errors", async () => {
  const { call, app } = testApp();
  assert.equal((await call("POST", "/check-sql", {})).body.error, "missing_sql");
  assert.equal((await call("POST", "/check-sql", { sql: "delete from orders", params: "x" })).body.error, "invalid_params");
  const raw = await app.request("/check-sql", { method: "POST", headers: { "x-api-key": API_KEY, "content-type": "application/json" }, body: "{" });
  assert.equal(raw.status, 400);
  assert.equal((await call("GET", "/nope")).status, 404);
});

test("without guards every write is allowed and no database is needed", async () => {
  const { call } = testApp({}, path.join(import.meta.dirname, "no-config-here"));
  const res = await call("POST", "/check-sql", { sql: "delete from orders" });
  assert.equal(res.status, 200);
  assert.equal(res.body.allowed, true);
  assert.equal(res.body.code, "no_matching_guard");
  assert.equal((await call("POST", "/check-sql", { sql: "drop table orders" })).body.code, "no_guards");
  assert.match(res.body.decision_id, /^[0-9a-f-]{36}$/);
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

test("reads and session statements are allowed without touching the database", async () => {
  const { call } = testApp();
  assert.equal((await call("POST", "/check-sql", { sql: "select * from orders" })).body.code, "read_only");
  assert.equal((await call("POST", "/check-sql", { sql: "BEGIN" })).body.code, "session_statement");
});
