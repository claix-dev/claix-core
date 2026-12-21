import assert from "node:assert/strict";
import test from "node:test";
import { applyRowScope, compileScopeDocument, listBaseTables, type ScopeRewrite } from "../../src/retrieve/scope-rewrite.ts";

const scope: ScopeRewrite = {
  tables: new Map([
    ["public.orders", [[{ column: "tenant_id", values: ["acme", "northwind"] }]]],
    ["public.customers", [[{ column: "tenant_id", values: ["acme", "northwind"] }]]],
  ]),
};

const columns = new Map<string, readonly string[]>([
  ["public.orders", ["id", "status", "tenant_id", "total", "created_at", "customer_id", "amount"]],
  ["public.customers", ["id", "name", "tenant_id"]],
  ["shop.orders", ["id", "tenant_id", "customer_id"]],
  ["shop.invoices", ["id", "customer_id", "team_id"]],
]);

function rewritten(sql: string, engine: "postgresql" | "mysql" = "postgresql", input: ScopeRewrite = scope) {
  const result = applyRowScope(sql, engine, input, undefined, columns);
  assert.equal(result.ok, true, result.ok ? "" : result.reason);
  return result.ok ? result.sql : "";
}

function blocked(sql: string, engine: "postgresql" | "mysql" = "postgresql", input: ScopeRewrite = scope) {
  const result = applyRowScope(sql, engine, input, undefined, columns);
  assert.equal(result.ok, false, sql);
  return result.ok ? "" : result.reason;
}

test("wraps a single table and keeps the outer filter", () => {
  const sql = rewritten("select id, status from public.orders where status = 'C' or 1 = 1");
  assert.match(sql, /\(SELECT "id", "status", "tenant_id", "total", "created_at", "customer_id", "amount" FROM public\.orders WHERE "tenant_id" IN \('acme', 'northwind'\)\) AS orders/);
  assert.match(sql, /where status = 'C' or 1 = 1/);
  assert.equal(sql.split(" IN (").length - 1, 1);
});

test("preserves join aliases", () => {
  const sql = rewritten(`
    select c.name, sum(o.total) as revenue
    from public.orders o
    join public.customers c on c.id = o.customer_id
    where o.created_at >= date '2026-01-01'
    group by c.name
  `);
  assert.match(sql, /\(SELECT "id", "status", "tenant_id", "total", "created_at", "customer_id", "amount" FROM public\.orders WHERE "tenant_id" IN \('acme', 'northwind'\)\) AS o/);
  assert.match(sql, /\(SELECT "id", "name", "tenant_id" FROM public\.customers WHERE "tenant_id" IN \('acme', 'northwind'\)\) AS c/);
  assert.match(sql, /on c\.id = o\.customer_id/);
  assert.equal(sql.split(" IN (").length - 1, 2);
});

test("wraps the base table of a CTE and leaves the CTE name alone", () => {
  const sql = rewritten(`
    with recent as (select id from public.orders)
    select id from recent
  `);
  assert.match(sql, /\(SELECT "id", "status", "tenant_id", "total", "created_at", "customer_id", "amount" FROM public\.orders WHERE "tenant_id" IN \('acme', 'northwind'\)\) AS orders/);
  assert.match(sql, /select id from recent/);
  assert.equal(sql.split(" IN (").length - 1, 1);
});

test("wraps a subquery in the select list and the outer table", () => {
  const sql = rewritten("select (select count(*) from public.orders) as n from public.customers");
  assert.match(sql, /from \(SELECT "id", "status", "tenant_id", "total", "created_at", "customer_id", "amount" FROM public\.orders WHERE "tenant_id" IN \('acme', 'northwind'\)\) AS orders/);
  assert.match(sql, /from \(SELECT "id", "name", "tenant_id" FROM public\.customers WHERE "tenant_id" IN \('acme', 'northwind'\)\) AS customers/);
  assert.equal(sql.split(" IN (").length - 1, 2);
});

test("wraps both sides of a union and a comma from-list", () => {
  const union = rewritten("select id from public.orders union all select id from public.customers");
  assert.equal(union.split(" IN (").length - 1, 2);
  const comma = rewritten("select o.id from public.orders o, public.customers c where o.customer_id = c.id");
  assert.match(comma, /AS o/);
  assert.match(comma, /AS c/);
  assert.equal(comma.split(" IN (").length - 1, 2);
});

test("does not treat EXTRACT or TRIM as a table", () => {
  const extracted = rewritten("select extract(year from created_at) from public.orders");
  assert.match(extracted, /extract\(year from created_at\)/);
  assert.equal(extracted.split(" IN (").length - 1, 1);
  const trimmed = rewritten("select trim(both ' ' from name) from public.customers");
  assert.match(trimmed, /trim\(both ' ' from name\)/);
  assert.equal(trimmed.split(" IN (").length - 1, 1);
});

test("rewrites schema.table.column to the alias", () => {
  const sql = rewritten("select public.orders.id from public.orders");
  assert.match(sql, /select orders\.id from \(SELECT "id", "status", "tenant_id", "total", "created_at", "customer_id", "amount" FROM public\.orders WHERE "tenant_id" IN \('acme', 'northwind'\)\) AS orders/);
  const qualified = rewritten("select extract(year from public.orders.created_at) from public.orders");
  assert.match(qualified, /extract\(year from orders\.created_at\)/);
  assert.equal(qualified.split(" IN (").length - 1, 1);
});

test("fails closed when the same table is referenced with schema.table.column twice", () => {
  const reason = blocked("select public.orders.id from public.orders a join public.orders b on a.id = b.id");
  assert.match(reason, /ambiguous/);
});

test("wraps two copies when each one has its own alias", () => {
  const sql = rewritten("select a.id, b.id from public.orders a join public.orders b on a.id = b.id");
  assert.match(sql, /AS a/);
  assert.match(sql, /AS b/);
  assert.equal(sql.split(" IN (").length - 1, 2);
});

test("escapes quotes and uses equality for a single value", () => {
  const sql = rewritten("select id from public.orders", "postgresql", {
    tables: new Map([
      ["public.orders", [[{ column: "tenant_id", values: ["O'Brien"] }]]],
    ]),
  });
  assert.match(sql, /"tenant_id" = 'O''Brien'/);
});

test("ignores tables that appear only inside strings, comments or dollar quotes", () => {
  const sql = rewritten(`
    select id from public.orders
    where note = 'from public.secrets'
      and extra = $$ from public.hidden $$
    -- from public.commented
  `);
  assert.equal(sql.split(" IN (").length - 1, 1);
  assert.doesNotMatch(sql, /FROM public\.secrets|FROM public\.hidden|FROM public\.commented/);
  assert.match(sql, /FROM public\.orders/);
});

test("uses backticks on mysql and mariadb", () => {
  const sql = rewritten("select id from `shop`.`orders`", "mysql", {
    tables: new Map([
      ["shop.orders", [[{ column: "tenant_id", values: ["acme"] }]]],
    ]),
  });
  assert.match(sql, /\(SELECT `id`, `tenant_id`, `customer_id` FROM `shop`\.`orders` WHERE `tenant_id` = 'acme'\) AS `orders`/);
});

test("fails closed without a base table, outside the rules, or with FROM ONLY", () => {
  assert.match(blocked("select 1"), /reads no table/);
  assert.match(blocked("select id from public.secrets"), /is not allowed/);
  assert.match(blocked("select id from only public.orders"), /ONLY/);
  assert.match(blocked("select id from catalog.public.orders"), /more than two parts/);
});

test("ORs conditions and ANDs keys in the same any_of object", () => {
  const compiled = compileScopeDocument({
    rules: [
      { tables: ["shop.orders"], any_of: [{ customer_id: ["2", "3", "4", "5"] }] },
      {
        tables: ["shop.invoices", "Shop.Invoices"],
        any_of: [{ customer_id: 42 }, { team_id: [7, 8] }],
      },
    ],
  });
  assert.notEqual(compiled, "invalid");
  assert.notEqual(compiled, null);
  if (!compiled || compiled === "invalid") return;
  const orders = rewritten("select id from shop.orders where status = 'C' or 1 = 1", "postgresql", compiled);
  assert.match(orders, /WHERE "customer_id" IN \('2', '3', '4', '5'\)/);
  assert.match(orders, /or 1 = 1/);
  const invoices = rewritten("select id from shop.invoices", "postgresql", compiled);
  assert.match(invoices, /WHERE \("customer_id" = 42 OR "team_id" IN \(7, 8\)\)/);
  assert.match(blocked("select id from shop.customers", "postgresql", compiled), /is not allowed/);

  const andCompiled = compileScopeDocument({
    rules: [
      { tables: ["shop.orders"], any_of: [{ org_id: 42, region: "eu" }] },
    ],
  });
  if (andCompiled === null || andCompiled === "invalid") {
    assert.fail("expected AND scope");
    return;
  }
  const andSql = rewritten("select id from shop.orders", "postgresql", andCompiled);
  assert.match(andSql, /WHERE \("org_id" = 42 AND "region" = 'eu'\)/);
});

test("keeps DNF conjunctions when merging the same table across rules", () => {
  const merged = compileScopeDocument({
    rules: [
      { tables: ["shop.orders"], any_of: [{ customer_id: 2 }] },
      { tables: ["shop.orders"], any_of: [{ customer_id: [3, 2] }, { team_id: 7 }] },
    ],
  });
  if (!merged || merged === "invalid") return assert.fail("expected a compiled scope");
  const conjunctions = merged.tables.get("shop.orders");
  assert.deepEqual(conjunctions, [
    [{ column: "customer_id", values: [2] }],
    [{ column: "customer_id", values: [3, 2] }],
    [{ column: "team_id", values: [7] }],
  ]);
  assert.equal(compileScopeDocument(null), null);
  assert.equal(compileScopeDocument({ rules: [] }), null);
  assert.equal(compileScopeDocument({ rules: [{ tables: ["shop.orders"], any_of: [{}] }] }), "invalid");
  assert.equal(compileScopeDocument({ rules: "no" }), "invalid");
});

test("lists base tables and skips CTE names", () => {
  const listed = listBaseTables(
    "with recent as (select id from public.orders o) select id from recent join public.customers c on true",
    "postgresql",
  );
  assert.equal(listed.ok, true);
  assert.deepEqual(listed.ok ? listed.tables : [], ["public.orders", "public.customers"]);
});

test("with a default schema, bare tables are scoped and CTE names are not", () => {
  const bare = applyRowScope(
    "with recent as (select id, customer_id from orders) select r.id, c.name from recent r join customers c on c.id = r.customer_id",
    "postgresql", scope, "public", columns,
  );
  assert.ok(bare.ok, bare.ok ? "" : bare.reason);
  if (!bare.ok) return;
  assert.match(bare.sql, /\(SELECT "id", "status", "tenant_id", "total", "created_at", "customer_id", "amount" FROM orders WHERE "tenant_id" IN \('acme', 'northwind'\)\) AS orders\)/);
  assert.match(bare.sql, /\(SELECT "id", "name", "tenant_id" FROM customers WHERE "tenant_id" IN \('acme', 'northwind'\)\) AS c/);
  assert.match(bare.sql, /from recent r join/, "the CTE reference stays as written");

  const secrets = applyRowScope("select id from secrets", "postgresql", scope, "public", columns);
  assert.ok(!secrets.ok && /public\.secrets is not allowed/.test(secrets.reason), "a bare table outside the scope is refused");
  assert.deepEqual(listBaseTables("select 1 from orders o join shop.items i on true", "mysql", "shop"), { ok: true, tables: ["shop.orders", "shop.items"] });
  assert.ok(applyRowScope("select id from secrets", "postgresql", scope, undefined, columns).ok === false, "without a default schema a bare table still never runs unscoped");
});

test("H13: mysql row scope refuses a backslash inside a string instead of guessing where it ends", () => {
  const input: ScopeRewrite = { tables: new Map([["shop.orders", [[{ column: "tenant_id", values: ["acme"] }]]]]) };
  assert.match(blocked("select id from `shop`.`orders` where status = '\\' union select id from `shop`.`orders` -- '", "mysql", input), /backslash/);
  assert.ok(rewritten("select id from `shop`.`orders` where status = 'it''s'", "mysql", input).includes("tenant_id"));
  assert.ok(rewritten("select id from public.orders where status = E'a\\'b'"));
});
