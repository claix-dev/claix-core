import assert from "node:assert/strict";
import test from "node:test";
import { validateRetrieveSql, type GuardRoute } from "../../src/retrieve/sql-guard.ts";

const route: GuardRoute = {
  label: "Agenda",
  tables: [
    {
      name: "public.orders",
      columns: ["id", "customer_id", "status", "total", "created_at"],
    },
    {
      name: "public.customers",
      columns: ["id", "name", "email"],
    },
  ],
};

function ok(sql: string) {
  const result = validateRetrieveSql(sql, route);
  assert.equal(result.ok, true, result.ok ? "" : result.reason);
}

function blocked(sql: string) {
  const result = validateRetrieveSql(sql, route);
  assert.equal(result.ok, false, sql);
  return result.ok ? "" : result.reason;
}

test("accepts a qualified select of allowed columns", () => {
  ok("select id, status from public.orders where status = 'C'");
});

test("accepts a join and an aggregate", () => {
  ok(`
    select c.name, sum(o.total) as revenue
    from public.orders o
    join public.customers c on c.id = o.customer_id
    where o.created_at >= date '2026-01-01'
    group by c.name
    order by revenue desc
  `);
});

test("accepts a cte that only reads the route", () => {
  ok(`
    with recent as (
      select id, total from public.orders where status = 'C'
    )
    select id, total from recent
  `);
});

test("accepts count star and rejects a hidden write in a string only as text", () => {
  ok("select count(*) from public.orders where status <> 'drop table orders'");
});

test("rejects insert, select star, other tables and forbidden columns", () => {
  assert.match(blocked("insert into public.orders (id) values (1)"), /INSERT/i);
  assert.match(blocked("select * from public.orders"), /SELECT \*/);
  assert.match(blocked("select id from public.secrets"), /is not in route/);
  assert.match(blocked("select password from public.customers"), /is not allowed/);
});

test("rejects a second statement and select into", () => {
  assert.match(blocked("select id from public.orders; delete from public.orders"), /un SELECT|DELETE/i);
  assert.match(blocked("select id into public.orders from public.customers"), /INTO/i);
});

test("rejects file functions, for update and comment bypasses", () => {
  assert.match(blocked("select pg_read_file('/etc/passwd') from public.orders"), /function/i);
  assert.match(blocked("select id from public.orders for update"), /FOR UPDATE/i);
  assert.match(blocked("sel/**/ect id from public.orders; /**/delete from public.orders"), /DELETE|un SELECT/i);
  assert.match(blocked("select id from public.orders # where id = 1"), /character that is not allowed/);
});

test("rejects an ambiguous column and a column outside the route inside a join", () => {
  assert.match(
    blocked("select id from public.orders o join public.customers c on c.id = o.customer_id"),
    /ambiguous/,
  );
  assert.match(
    blocked("select o.id, c.phone from public.orders o join public.customers c on c.id = o.customer_id"),
    /phone/,
  );
});
