// End to end on a real PostgreSQL (PGlite): parse, build rows, compile rules, evaluate.
import test from "node:test";
import { PGlite } from "@electric-sql/pglite";
import type { Expr, GuardOperation } from "../../src/guard/policy.ts";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { pgSession } from "../../src/guard/session.ts";

const db = new PGlite();
await db.exec(`
  create table customers (id int primary key, country text not null, blocked boolean not null, credit numeric(12,2));
  create table orders (
    id serial primary key,
    customer_id int references customers,
    amount numeric(12,2),
    status text,
    created_at timestamptz default now(),
    meta jsonb,
    tags text[]
  );
  insert into customers values (1, 'ES', false, 100), (2, 'US', true, 50);
  insert into orders (customer_id, amount, status, meta, tags) values
    (1, 10, 'paid', '{"vip": true}', '{a,b}'),
    (1, 500, 'open', '{}', '{}'),
    (2, 20, 'open', null, null);
  create view open_orders as select * from orders where status = 'open';
  create schema sales;
  create table sales.leads (id int);
  create table archive (id int);
  create table sales.archive (id int);
`);

const lit = (type: "number" | "text" | "boolean", value: string | boolean): Expr => ({ op: "lit", type, value });
const col = (row: "new" | "old", column: string): Expr => ({ op: "col", row, column });

function rule(operation: GuardOperation, title: string, deny_when: Expr, extra: {
  on_unknown?: "deny" | "allow";
  applies_to?: string[];
  needs_approval_when?: Expr;
  needs_approval_message?: string;
} = {}): StoredRule {
  return {
    guardId: "00000000-0000-0000-0000-000000000001",
    guardName: "test",
    revision: 1,
    operation,
    id: crypto.randomUUID(),
    rule: {
      title,
      explanation: title,
      applies_to: extra.applies_to ?? ["public.orders"],
      deny_when,
      on_unknown: extra.on_unknown ?? "deny",
      deny_message: title,
      needs_approval_when: extra.needs_approval_when ?? null,
      needs_approval_message: extra.needs_approval_message ?? null,
      examples: { denied: [`${operation.toUpperCase()} ${operation === "insert" ? "INTO" : operation === "delete" ? "FROM" : ""} orders`], allowed: [] },
      source_text: null,
    },
  };
}

function permit(operation: GuardOperation, title: string, deny_when: Expr, actions: string[] | null = null, applies_to?: string[]): StoredRule {
  const stored = rule(operation, title, deny_when, { on_unknown: "deny", applies_to });
  stored.rule.effect = "allow";
  stored.rule.actions = actions;
  return stored;
}

const BIG = rule("insert", "big_amount", { op: "gt", left: col("new", "amount"), right: lit("number", "1000") });
const BLOCKED = rule("insert", "blocked_customer", {
  op: "exists",
  from: {
    table: "public.customers",
    alias: "c",
    where: {
      op: "and",
      args: [
        { op: "eq", left: { op: "ref", alias: "c", column: "id" }, right: col("new", "customer_id") },
        { op: "eq", left: { op: "ref", alias: "c", column: "blocked" }, right: lit("boolean", true) },
      ],
    },
  },
});
const VIP = rule("insert", "vip_json", {
  op: "and",
  args: [
    { op: "eq", left: { op: "json_get", arg: col("new", "meta"), path: ["vip"], as: "boolean" }, right: lit("boolean", true) },
    { op: "gt", left: col("new", "amount"), right: lit("number", "100") },
  ],
});
const VOID = rule("insert", "void_status", { op: "eq", left: { op: "fn", name: "lower", args: [col("new", "status")] }, right: lit("text", "void") });
const PAID_AMOUNT = rule("update", "paid_amount_changes", {
  op: "and",
  args: [{ op: "eq", left: col("old", "status"), right: lit("text", "paid") }, { op: "changed", column: "amount" }],
});
const MASS_DELETE = rule("delete", "mass_delete", { op: "gt", left: { op: "row_count" }, right: lit("number", "1") });
const PAID_DELETE = rule("delete", "paid_delete", { op: "eq", left: col("old", "status"), right: lit("text", "paid") });
const BATCH_SUM = rule("insert", "batch_sum", { op: "gt", left: { op: "batch", fn: "sum", arg: col("new", "amount") }, right: lit("number", "100") });
const OVER_CREDIT = rule("update", "over_credit", {
  op: "gt",
  left: col("new", "amount"),
  right: {
    op: "agg",
    fn: "max",
    from: { table: "public.customers", alias: "c", where: { op: "eq", left: { op: "ref", alias: "c", column: "id" }, right: col("new", "customer_id") } },
    arg: { op: "ref", alias: "c", column: "credit" },
  },
});
const ANY_TABLE_DELETE = rule("delete", "no_delete_anywhere", lit("boolean", true), { applies_to: ["*"] });
const APPROVE_BIG = rule("insert", "approve_big", lit("boolean", false), {
  on_unknown: "allow",
  needs_approval_when: { op: "gt", left: col("new", "amount"), right: lit("number", "1000") },
  needs_approval_message: "A person must approve amounts over 1000",
});

const INSERTS = [BIG, BLOCKED, VIP];
const ALL = [BIG, BLOCKED, VIP, PAID_AMOUNT, MASS_DELETE, PAID_DELETE];

async function run(sql: string, rules: StoredRule[], params: unknown[] = [], unmatched: "allow" | "deny" = "allow") {
  return await check({
    dialect: "postgres",
    sql,
    params,
    rules,
    unmatched,
    sessionSchema: "public",
    now: "2026-11-04T12:00:00.000Z",
    recent: () => Promise.resolve(0),
    open: (work) =>
      db.transaction(async (tx) => {
        await tx.exec("set transaction read only");
        const result = await work(pgSession(async (q, p) => (await tx.query(q, p)).rows as Record<string, unknown>[]));
        await tx.rollback();
        return result;
      }) as never,
  });
}

type Case = [name: string, sql: string, rules: StoredRule[], expect: string, params?: unknown[], unmatched?: "allow" | "deny"];
const cases: Case[] = [
  ["insert ok", "insert into orders (customer_id, amount, status) values (1, 50, 'open')", INSERTS, "allowed"],
  ["insert big", "insert into orders (customer_id, amount, status) values (1, 5000, 'open')", INSERTS, "rule_denied:big_amount"],
  ["approval under the line", "insert into orders (customer_id, amount, status) values (1, 50, 'open')", [APPROVE_BIG], "allowed"],
  ["approval over the line", "insert into orders (customer_id, amount, status) values (1, 2000, 'open')", [APPROVE_BIG], "needs_approval:approve_big"],
  ["deny wins over approval", "insert into orders (customer_id, amount, status) values (1, 2000, 'open')", [BIG, APPROVE_BIG], "rule_denied:big_amount"],
  ["approval unknown does not allow", "insert into orders (customer_id, status) values (1, 'open')", [APPROVE_BIG], "needs_approval:approve_big"],
  ["insert blocked customer (cross table)", "INSERT INTO public.orders (customer_id, amount) VALUES (2, 10)", INSERTS, "rule_denied:blocked_customer"],
  ["insert param big", "insert into orders (customer_id, amount) values ($1, $2)", INSERTS, "rule_denied:big_amount", [1, "5000.50"]],
  ["insert param numeric string ok", "insert into orders (customer_id, amount) values ($1, $2)", [BIG, BLOCKED], "allowed", ["1", 999.99]],
  ["omitted column only matters when it decides", "insert into orders (customer_id, amount) values (1, 999.99)", INSERTS, "omitted_column:vip_json"],
  ["boundary is exact (1000.00 is not > 1000)", "insert into orders (customer_id, amount) values (1, 1000.00)", [BIG], "allowed"],
  ["boundary is exact (1000.01)", "insert into orders (customer_id, amount) values (1, 1000.01)", [BIG], "rule_denied:big_amount"],
  ["numeric cast rounds like the column", "insert into orders (customer_id, amount) values (1, 1000.004)", [BIG], "allowed"],
  ["text to numeric literal", "insert into orders (customer_id, amount) values (1, '1e4')", [BIG], "rule_denied:big_amount"],
  ["quoted identifiers", `insert into "public"."orders" ("customer_id", "amount") values (1, 2000)`, [BIG], "rule_denied:big_amount"],
  ["comments do not hide values", "insert into orders (customer_id, amount) values (1, /* 5 */ 5000) -- , (1, 1)", [BIG], "rule_denied:big_amount"],
  ["dollar quoting", "insert into orders (customer_id, amount, status) values (1, 5, $$VOID$$)", [VOID], "rule_denied:void_status"],
  ["on conflict do nothing still checked", "insert into orders (customer_id, amount) values (1, 5000) on conflict do nothing", [BIG], "rule_denied:big_amount"],
  ["upsert with update rules", "insert into orders (id, customer_id, amount) values (1, 1, 1) on conflict (id) do update set amount = excluded.amount", [BIG, PAID_AMOUNT], "rule_denied:paid_amount_changes"],
  ["upsert without update permission", "insert into orders (id, customer_id, amount) values (1, 1, 1) on conflict (id) do update set amount = excluded.amount", [BIG], "on_conflict_update_denied"],
  ["upsert insert branch still checked", "insert into orders (id, customer_id, amount) values (9, 1, 5000) on conflict (id) do update set amount = excluded.amount", [BIG, PAID_AMOUNT], "rule_denied:big_amount"],
  ["upsert allowed when insert and update pass", "insert into orders (id, customer_id, amount, status) values (2, 1, 5, 'open') on conflict (id) do update set amount = excluded.amount", [permit("insert", "ins", lit("boolean", true)), permit("update", "upd", lit("boolean", true))], "allowed"],
  ["upsert select cannot be verified", "insert into orders (id, customer_id, amount) select 2, 1, 5 on conflict (id) do update set amount = excluded.amount", [permit("insert", "ins", lit("boolean", true)), permit("update", "upd", lit("boolean", true))], "on_conflict_update_unverified"],
  ["insert omits amount", "insert into orders (customer_id, status) values (1, 'open')", [BIG], "omitted_column:big_amount"],
  ["insert DEFAULT amount", "insert into orders (customer_id, amount) values (1, default)", [BIG], "omitted_column:big_amount"],
  ["multi-row, one bad", "insert into orders (customer_id, amount) values (1, 1), (1, 2), (1, 1001)", INSERTS, "rule_denied:big_amount"],
  ["expression value", "insert into orders (customer_id, amount) values (1, 600 * 2)", INSERTS, "rule_denied:big_amount"],
  ["insert select", "insert into orders (customer_id, amount) select customer_id, amount * 3 from orders where id = 2", INSERTS, "rule_denied:big_amount"],
  ["insert select blocked", "insert into orders (customer_id, amount) select 2, 1 from customers where id = 1", INSERTS, "rule_denied:blocked_customer"],
  ["json vip", `insert into orders (customer_id, amount, meta) values (1, 200, '{"vip": true}')`, INSERTS, "rule_denied:vip_json"],
  ["json not vip", `insert into orders (customer_id, amount, meta) values (1, 200, '{"vip": false}')`, INSERTS, "allowed"],
  ["json missing key -> unknown allowed by and(false)", `insert into orders (customer_id, amount, meta) values (1, 50, '{}')`, INSERTS, "allowed"],
  ["null status unknown deny", "insert into orders (customer_id, amount, status) values (1, 5, null)", [VOID], "rule_unknown:void_status"],
  ["void status", "insert into orders (customer_id, amount, status) values (1, 5, 'VOID')", [VOID], "rule_denied:void_status"],
  ["text is exact (case)", "insert into orders (customer_id, amount, status) values (1, 5, 'PAID')", [rule("insert", "paid", { op: "eq", left: col("new", "status"), right: lit("text", "paid") })], "allowed"],
  ["text is exact (trailing space)", "insert into orders (customer_id, amount, status) values (1, 5, 'paid ')", [rule("insert", "paid", { op: "in", arg: col("new", "status"), values: [{ op: "lit", type: "text", value: "paid" }] })], "allowed"],
  ["text exact match", "insert into orders (customer_id, amount, status) values (1, 5, 'paid')", [rule("insert", "paid", { op: "in", arg: col("new", "status"), values: [{ op: "lit", type: "text", value: "paid" }] })], "rule_denied:paid"],
  ["batch sum", "insert into orders (customer_id, amount) values (1, 60), (1, 60)", [BATCH_SUM], "rule_denied:batch_sum"],
  ["batch sum ok", "insert into orders (customer_id, amount) values (1, 60), (1, 30)", [BATCH_SUM], "allowed"],
  ["nextval id", "insert into orders (id, customer_id, amount) values (nextval('orders_id_seq'), 1, 5)", INSERTS, "allowed"],
  ["cte insert", "with x as (select 2 as c) insert into orders (customer_id, amount) select c, 1 from x", INSERTS, "rule_denied:blocked_customer"],

  ["update paid amount", "update orders set amount = amount + 1 where id = 1", ALL, "rule_denied:paid_amount_changes"],
  ["update paid status only", "update orders set status = 'refund' where id = 1", ALL, "allowed"],
  ["update paid same amount", "update orders set amount = 10 where id = 1", ALL, "allowed"],
  ["changing only the case is a change", "update orders set status = 'PAID' where id = 1", [rule("update", "status_changed", { op: "changed", column: "status" })], "rule_denied:status_changed"],
  ["update open amount", "update orders set amount = 5 where id = 2", ALL, "allowed"],
  ["update via param", "update orders set amount = $1 where id = $2", ALL, "rule_denied:paid_amount_changes", ["3", 1]],
  ["update OR true", "update orders set amount = 1 where id = 99 or true", ALL, "rule_denied:paid_amount_changes"],
  ["update subquery where", "update orders set amount = 2 where id in (select min(id) from orders)", ALL, "rule_denied:paid_amount_changes"],
  ["update no rows", "update orders set amount = 2 where id = 999", ALL, "allowed"],
  ["update from join", "update orders o set amount = c.credit from customers c where c.id = o.customer_id and o.id = 1", ALL, "rule_denied:paid_amount_changes"],
  ["subquery table only in another schema", "update orders set amount = 1 where customer_id in (select id from leads)", ALL, "unqualified_table"],
  ["subquery table in two schemas", "update orders set amount = 1 where customer_id in (select id from archive)", ALL, "ambiguous_table"],
  ["subquery table qualified", "update orders set amount = 1 where id = 2 and customer_id not in (select id from sales.archive)", ALL, "allowed"],
  ["update over credit", "update orders set amount = 101 where id = 2", [OVER_CREDIT], "rule_denied:over_credit"],
  ["update within credit", "update orders set amount = 99 where id = 2", [OVER_CREDIT], "allowed"],
  ["update multi-assign", "update orders set (amount, status) = (11, 'paid') where id = 1", ALL, "rule_denied:paid_amount_changes"],

  ["delete one open", "delete from orders where id = 3", ALL, "allowed"],
  ["delete paid", "delete from orders where id = 1", ALL, "rule_denied:paid_delete"],
  ["delete many", "delete from orders where status = 'open'", ALL, "rule_denied:mass_delete"],
  ["delete all", "DELETE FROM orders", ALL, "rule_denied:mass_delete"],
  ["delete using", "delete from orders o using customers c where c.id = o.customer_id and c.blocked", ALL, "allowed"],
  ["delete star rule other table", "delete from customers where id = 2", [ANY_TABLE_DELETE], "rule_denied:no_delete_anywhere"],

  ["select", "select * from orders", ALL, "read_only"],
  ["begin", "BEGIN", ALL, "session_statement"],
  ["drop table", "drop table orders", ALL, "not_permitted"],
  ["truncate", "truncate orders", ALL, "truncate_guarded:mass_delete"],
  ["case-insensitive keywords", "DeLeTe FrOm ORDERS wHeRe ID = 1", ALL, "rule_denied:paid_delete"],
  ["update case pins", "update orders set amount = case when id = 1 then 99 else amount end", ALL, "rule_denied:paid_amount_changes"],
  ["update returning", "update orders set amount = 7 where id = 1 returning *", ALL, "rule_denied:paid_amount_changes"],
  ["explain analyze hides a delete", "explain analyze delete from orders", ALL, "unsupported_statement"],
  ["do block", "do $$ begin delete from orders; end $$", ALL, "not_permitted"],
  ["call procedure", "call something()", ALL, "not_permitted"],
  ["copy", "copy orders from stdin", ALL, "session_system"],
  ["select into", "select * into orders_copy from orders", ALL, "not_permitted"],
  ["prepare/execute", "execute p(1)", ALL, "unsupported_statement"],
  ["merge", "merge into orders o using customers c on o.customer_id = c.id when matched then delete", ALL, "not_permitted"],
  ["set timeout stays a session statement", "set statement_timeout = '5s'", ALL, "session_statement"],
  ["set row security off is locked", "set row_security = off", ALL, "session_system"],
  ["set role is locked", "set role app", ALL, "session_system"],
  ["set search_path is locked", "set search_path to public", ALL, "session_system"],
  ["C6: standard_conforming_strings off is locked", "set standard_conforming_strings = off", ALL, "session_system"],
  ["C6: backslash_quote is locked", "set backslash_quote = on", ALL, "session_system"],
  ["C6: client_encoding is locked", "set client_encoding = 'SJIS'", ALL, "session_system"],
  ["C6: timezone is locked", "set timezone = 'America/New_York'", ALL, "session_system"],
  ["C6: datestyle is locked", "set datestyle = 'SQL, DMY'", ALL, "session_system"],
  ["C6: transaction_read_only is locked", "set transaction read only", ALL, "session_system"],
  ["C6: reset all is locked", "reset all", ALL, "session_system"],
  ["C6: set local lock_timeout stays a session statement", "set local lock_timeout = '1s'", ALL, "session_statement"],
  ["C6: isolation level stays a session statement", "set transaction isolation level serializable", ALL, "session_statement"],
  ["C6: row_security on stays a session statement", "set row_security = on", ALL, "session_statement"],
  ["reserved prefix", "update orders set amount = 1 where '__claix_r' = 'x'", ALL, "reserved_name"],
  ["writable cte hidden delete", "with d as (delete from orders returning *) select * from d", ALL, "unsupported_statement"],
  ["select with side-effect fn", "select set_config('a.b', 'c', false)", ALL, "unsupported_statement"],
  ["two statements", "insert into orders (customer_id, amount) values (1, 1); delete from orders", ALL, "multiple_statements"],
  ["view target", "update open_orders set amount = 1", [rule("update", "view", lit("boolean", true), { applies_to: ["*"] })], "not_a_table"],
  ["unknown table guarded by star", "delete from nope where id = 1", [ANY_TABLE_DELETE], "table_not_found"],
  ["no rules", "drop table orders", [], "no_guards"],
  ["delete guard does not open another table", "delete from customers where id = 2", ALL, "not_permitted"],
  ["allow small insert", "insert into orders (customer_id, amount) values (1, 10)", [permit("insert", "amount_upto_1000", { op: "lte", left: col("new", "amount"), right: lit("number", "1000") })], "allowed"],
  ["allow rejects a larger insert", "insert into orders (customer_id, amount) values (1, 1001)", [permit("insert", "amount_upto_1000", { op: "lte", left: col("new", "amount"), right: lit("number", "1000") })], "not_permitted"],
  ["allow insert does not open deletes", "delete from customers where id = 2", [permit("insert", "amount_upto_1000", { op: "lte", left: col("new", "amount"), right: lit("number", "1000") })], "not_permitted"],
  ["garbage sql", "updte orders set", ALL, "parse_error"],
  ["alter add column allowed", "alter table orders add column note text", [permit("alter", "add_note", lit("boolean", true), ["add_column"], ["public.orders"])], "allowed"],
  ["alter drop column outside add permission", "alter table orders drop column status", [permit("alter", "add_note", lit("boolean", true), ["add_column"], ["public.orders"])], "not_permitted"],
  ["alter disable rls is not in a broad allow", "alter table orders disable row level security", [permit("alter", "broad_alter", lit("boolean", true), null, ["*"])], "not_permitted"],
  ["alter disable rls when named", "alter table orders disable row level security", [permit("alter", "rls_off", lit("boolean", true), ["disable_rls"], ["public.orders"])], "allowed"],
  ["drop table allowed on that table", "drop table orders", [permit("drop", "drop_orders", lit("boolean", true), ["table"], ["public.orders"])], "allowed"],
  ["drop table permission does not open another table", "drop table customers", [permit("drop", "drop_orders", lit("boolean", true), ["table"], ["public.orders"])], "not_permitted"],
  ["drop cascade needs its own action", "drop table orders cascade", [permit("drop", "drop_orders", lit("boolean", true), ["table"], ["public.orders"])], "not_permitted"],
  ["truncate allowed despite a delete guard", "truncate orders", [MASS_DELETE, permit("truncate", "trunc", lit("boolean", true), ["truncate"], ["public.orders"])], "allowed"],
  ["truncate cascade is separate", "truncate orders cascade", [permit("truncate", "trunc", lit("boolean", true), ["truncate"], ["*"])], "not_permitted"],
  ["do block allowed only when named", "do $$ begin end $$", [permit("routine", "do_block", lit("boolean", true), ["do"], ["*"])], "allowed"],
  ["security definer breaks an active security policy", "create function f() returns void language sql security definer as $$ select 1 $$", [permit("routine", "funcs", lit("boolean", true), null, ["*"])], "ddl_breaks_active_security_policy"],
  ["grant select allowed", "grant select on orders to app", [permit("grant_revoke", "grant_select", lit("boolean", true), ["grant"], ["public.orders"])], "allowed"],
  ["grant all to public is not a plain grant", "grant all on orders to public", [permit("grant_revoke", "grant_select", lit("boolean", true), ["grant"], ["public.orders"])], "not_permitted"],
  ["create table allowed", "create table notes (id int)", [permit("create", "new_tables", lit("boolean", true), ["table"], ["*"])], "allowed"],
  ["create policy allowed on its table", "create policy p on orders using (true)", [permit("rls_policy", "policies", lit("boolean", true), ["create"], ["public.orders"])], "allowed"],
  ["drop policy outside a create-only permission", "drop policy p on orders", [permit("rls_policy", "policies", lit("boolean", true), ["create"], ["public.orders"])], "not_permitted"],
  ["create role with superuser is explicit", "create role boss superuser", [permit("grant_revoke", "roles", lit("boolean", true), ["create_role"], ["*"])], "not_permitted"],
  ["upsert needs a merge_replace permission once one exists", "insert into orders (customer_id, amount) values (1, 5) on conflict (id) do update set amount = 5", [permit("merge_replace", "merge_only_customers", lit("boolean", true), ["upsert_update"], ["public.customers"])], "not_permitted"],
  ["no guards denies a drop", "drop table orders", [], "no_guards"],
  ["no guards denies a session lock (Core default)", "set role app", [], "no_guards", [], "deny"],
];

for (const row of cases) {
  const name = row[0] as string;
  const sql = row[1] as string;
  const rules = row[2] as StoredRule[];
  const expect = row[3] as string;
  const params = (row[4] as unknown[] | undefined) ?? [];
  const unmatched = (row[5] as "allow" | "deny" | undefined) ?? "allow";
  test(name, async () => {
    const d = await run(sql, rules, params, unmatched);
    const ruleTitle = d.violations[0]?.rule_title;
    const got = ruleTitle && d.code !== "unsupported_statement" ? `${d.code}:${ruleTitle}` : d.code;
    if (got !== expect) {
      throw new Error(`expected ${expect}, got ${got} (${d.allowed ? "allowed" : "denied"}): ${d.reason}\n${JSON.stringify(d.violations)}`);
    }
    const allowed = ["allowed", "read_only", "session_statement"].includes(expect);
    if (d.allowed !== allowed) throw new Error(`allowed=${d.allowed} for ${expect}`);
    const pending = expect.startsWith("needs_approval");
    if (d.needsApproval !== pending) throw new Error(`needsApproval=${d.needsApproval} for ${expect}`);
  });
}

test("L17: a structural deny rule applies to an unqualified target in any schema", async () => {
  const denyDrop: StoredRule = {
    ...permit("drop", "no_drop_sales_orders", lit("boolean", true), undefined, ["sales.orders"]),
  };
  denyDrop.rule = { ...denyDrop.rule, effect: "deny" };
  const allowAll = permit("drop", "drop_anything", lit("boolean", true), undefined, ["*"]);
  const d = await check({
    dialect: "postgres",
    sql: "drop table orders",
    params: [],
    rules: [allowAll, denyDrop],
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-21T12:00:00.000Z",
    recent: async () => 0,
    open: async () => {
      throw new Error("structural checks do not open a session");
    },
  });
  if (d.code !== "rule_denied") throw new Error(`expected rule_denied, got ${d.code}: ${d.reason}`);
});
