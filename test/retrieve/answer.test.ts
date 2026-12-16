// Retriever over the quickstart config and a real PostgreSQL (PGlite), with a scripted model.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { PGlite } from "@electric-sql/pglite";
import type { AgentConfig } from "../../src/config/agents.ts";
import { loadConfig } from "../../src/config/index.ts";
import { HttpError } from "../../src/http.ts";
import type { Completion } from "../../src/llm.ts";
import { coerce, type Model, Retriever, type RetrieveDeps } from "../../src/retrieve/answer.ts";
import { MAX_ROWS, RetrieveDbError } from "../../src/retrieve/run.ts";
import { QUICKSTART } from "../helpers.ts";

const seed = readFileSync(path.join(QUICKSTART, "../seed/postgres.sql"), "utf8").replace(/^(create role|grant).*$/gim, "");
const db = new PGlite();
const ready = db.exec(seed);
const config = loadConfig(QUICKSTART, "public");
const agent = (name: string, over: Partial<AgentConfig> = {}): AgentConfig => ({ ...config.agents.find((item) => item.name === name)!, ...over });

type Script = (call: Completion, calls: Completion[]) => unknown;

function deps(script: Script | null): RetrieveDeps & { calls: Completion[]; ran: string[] } {
  const calls: Completion[] = [];
  const ran: string[] = [];
  return {
    calls,
    ran,
    engine: "postgres",
    defaultSchema: "public",
    run: async (sql) => {
      await ready;
      ran.push(sql);
      try {
        const result = await db.query<Record<string, unknown>>(`select * from (${sql}) as claix_q limit ${MAX_ROWS + 1}`);
        return { rows: JSON.parse(JSON.stringify(result.rows.slice(0, MAX_ROWS))), truncated: result.rows.length > MAX_ROWS };
      } catch (error) {
        throw new RetrieveDbError(`The database rejected the query. ${(error as Error).message}`, true);
      }
    },
    model: () => {
      if (!script) throw new HttpError(400, "user_llm_key_required", "no key");
      const model: Model = async (call) => {
        calls.push(call);
        return JSON.stringify(script(call, calls));
      };
      return model;
    },
    catalog: async (route) => route.tables.map((table) => ({
      name: table.name,
      description: table.description,
      columns: table.columns.map((column) => ({ name: column.name, type: column.type ?? "text", description: column.description, nullable: true })),
    })),
  };
}

const isFixed = (call: Completion) => call.system.includes("FIXED_ROUTES");
const noFixed = { route_id: null, variables: {}, reasoning: "not a single order" };

test("the quickstart loads two routes and three agents (one paused reasoned example)", () => {
  assert.deepEqual(config.routes.map((route) => [route.name, route.kind]).sort(), [["order-status", "fixed"], ["orders", "open"]]);
  assert.deepEqual(config.agents.map((item) => item.name).sort(), ["acme-portal", "shop", "shop-summary"]);
  assert.equal(config.agents.find((item) => item.name === "shop-summary")!.active, false);
});

test("direct fixed route: no model, variables bound as literals", async () => {
  const d = deps(null);
  const trace = await new Retriever(agent("shop"), d).direct("order-status", { order_id: 3 }, { question: "x", format: null });
  assert.equal(trace.error, null);
  assert.deepEqual((trace.value as any).rows, [{ id: 3, status: "paid", amount: "15400.00", customer: "Initech Labs" }]);
  assert.match(d.ran[0], /o\.id = 3$/);

  const hostile = deps(null);
  const injected = await new Retriever(agent("shop"), hostile).direct("order-status", { order_id: "1 or 1=1" }, { question: "x", format: null });
  assert.match(hostile.ran[0], /o\.id = '1 or 1=1'$/, "a hostile value stays one quoted literal");
  assert.match(injected.error ?? "", /rejected/, "and Postgres refuses it as an integer");
});

test("direct call errors are specific", async () => {
  const shop = new Retriever(agent("shop"), deps(null));
  await assert.rejects(shop.direct("orders", {}, { question: "x", format: null }), (e: any) => e.code === "route_not_fixed");
  await assert.rejects(shop.direct("nope", {}, { question: "x", format: null }), (e: any) => e.code === "route_not_assigned");
  await assert.rejects(shop.direct("order-status", {}, { question: "x", format: null }), (e: any) => e.code === "invalid_variables" && /order_id/.test(e.message));
  await assert.rejects(shop.direct("order-status", { order_id: { a: 1 } }, { question: "x", format: null }), (e: any) => e.code === "invalid_variables");
});

test("a question needs the model; without one it is user_llm_key_required", async () => {
  await assert.rejects(new Retriever(agent("shop"), deps(null)).ask({ question: "How many open orders?", format: null }), (e: any) => e.code === "user_llm_key_required");
});

test("a question that matches the fixed route only fills variables", async () => {
  const d = deps((call) => isFixed(call) ? { route_id: "order-status", variables: { order_id: 2 }, reasoning: "one order" } : assert.fail("no planner call"));
  const trace = await new Retriever(agent("shop"), d).ask({ question: "Status of order 2?", format: null });
  assert.equal(trace.mode, "fixed");
  assert.deepEqual((trace.value as any).rows.map((row: any) => row.status), ["open"]);
  assert.equal(d.calls.length, 1);
});

test("open route: sql-guard rejections go back to the model, then the query runs", async () => {
  const d = deps((call, calls) => {
    if (isFixed(call)) return noFixed;
    if (calls.filter((item) => !isFixed(item)).length === 1) {
      return { route_id: "orders", sql: "select c.name, c.credit_limit from public.customers c", reasoning: "first try" };
    }
    assert.match(call.user, /PREVIOUS_REJECTION/);
    return { route_id: "orders", sql: "select count(*) as open_orders from public.orders o where o.status = 'open'", reasoning: "count" };
  });
  const trace = await new Retriever(agent("shop"), d).ask({ question: "How many open orders?", format: null });
  assert.equal(trace.error, null);
  assert.equal(trace.mode, "open");
  assert.deepEqual((trace.value as any).rows, [{ open_orders: 2 }]);
  assert.ok(!d.ran.some((sql) => sql.includes("credit_limit")), "the rejected SQL never ran");
});

test("open route: three bad attempts end with the last reason", async () => {
  const d = deps((call) => isFixed(call) ? noFixed : { route_id: "orders", sql: "delete from public.orders", reasoning: "x" });
  const trace = await new Retriever(agent("shop"), d).ask({ question: "Delete everything", format: null });
  assert.match(trace.error ?? "", /after 3 attempts/);
  assert.equal(d.ran.length, 0);
});

test("scoped agent: every table is filtered, even bare names in fixed SQL", async () => {
  const portal = agent("acme-portal");
  const other = await new Retriever(portal, deps(null)).direct("order-status", { order_id: 3 }, { question: "x", format: null });
  assert.deepEqual((other.value as any).rows, [], "order 3 belongs to Initech");
  assert.ok((other.value as any).scope_notice);

  const own = deps(null);
  const mine = await new Retriever(portal, own).direct("order-status", { order_id: 1 }, { question: "x", format: null });
  assert.deepEqual((mine.value as any).rows.map((row: any) => row.customer), ["Acme Tools"]);
  assert.match(own.ran[0], /\(SELECT "id", "customer_id", "amount", "status", "created_at" FROM orders WHERE "customer_id" = 1\) AS o/);
  assert.match(own.ran[0], /\(SELECT "id", "name", "country" FROM customers WHERE "id" = 1\) AS c/);

  const open = deps((call) => {
    if (isFixed(call)) return noFixed;
    assert.match(call.system, /ROW_SCOPE/);
    return { route_id: "orders", sql: "select o.id, o.amount from public.orders o where 1 = 1 or o.amount > 0", reasoning: "all" };
  });
  const all = await new Retriever(portal, open).ask({ question: "All orders", format: null });
  assert.deepEqual((all.value as any).rows.map((row: any) => row.id).sort(), [1, 2], "an OR cannot escape the scope");
});

test("a scope that leaves a table out removes the routes that read it", async () => {
  const portal = agent("acme-portal");
  const narrow = { ...portal.scope!, tables: new Map([...portal.scope!.tables].filter(([name]) => name === "public.orders")) };
  assert.throws(() => new Retriever({ ...portal, scope: narrow }, deps(null)), (e: any) => e.code === "no_route_in_scope", "both quickstart routes read customers");

  const ordersRoute = config.routes.find((route) => route.name === "orders")!;
  const ordersOnly = { ...ordersRoute, name: "orders-only", tables: ordersRoute.tables.filter((table) => table.name === "public.orders") };
  const retriever = new Retriever({ ...portal, scope: narrow, routes: [...portal.routes, ordersOnly] }, deps(null));
  await assert.rejects(retriever.direct("order-status", { order_id: 1 }, { question: "x", format: null }), (e: any) => e.code === "route_out_of_scope");
});

test("reasoned mode types the answer and retries a value of the wrong type", async () => {
  const d = deps((call, calls) => {
    if (isFixed(call)) return noFixed;
    if (call.system.includes("into one typed value")) {
      assert.match(call.user, /FORMAT:int/);
      return calls.filter((item) => item.system.includes("into one typed value")).length === 1 ? { value: "two" } : { value: 2 };
    }
    return { route_id: "orders", sql: "select count(*) as n from public.orders o where o.status = 'open'", reasoning: "count" };
  });
  const trace = await new Retriever(agent("shop", { responseMode: "reasoned" }), d).ask({ question: "How many open orders?", format: "int" });
  assert.equal(trace.value, 2);
});

test("reasoned direct call needs a format and a model", async () => {
  const reasoned = agent("shop", { responseMode: "reasoned" });
  await assert.rejects(new Retriever(reasoned, deps(null)).direct("order-status", { order_id: 1 }, { question: "x", format: null }), (e: any) => e.code === "missing_format");
  await assert.rejects(new Retriever(reasoned, deps(null)).direct("order-status", { order_id: 1 }, { question: "x", format: "string" }), (e: any) => e.code === "user_llm_key_required");
});

test("coerce keeps the declared type or refuses", () => {
  assert.equal(coerce("42", "int"), 42);
  assert.equal(coerce("forty", "int"), undefined);
  assert.equal(coerce("2026-01-31T10:00:00Z", "timestamptz"), "2026-01-31T10:00:00.000Z");
  assert.deepEqual(coerce("{\"a\":1}", "json"), { a: 1 });
  assert.equal(coerce(["a", 1], "array:int"), undefined);
  assert.equal(coerce(1, "boolean"), true);
});
