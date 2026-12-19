import assert from "node:assert/strict";
import test from "node:test";
import { analyzeMysql, tokenize } from "../../src/guard/mysql.ts";
import { analyzeSqlite } from "../../src/guard/sqlite.ts";
import { analyzeSqlServer } from "../../src/guard/sqlserver.ts";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { Denied } from "../../src/guard/types.ts";
import type { Expr } from "../../src/guard/policy.ts";

function denied(fn: () => unknown): string {
  try {
    fn();
    return "ok";
  } catch (error) {
    if (error instanceof Denied) return error.code;
    throw error;
  }
}

test("SQLite and MSSQL treat backslash as a literal inside strings", () => {
  const sql = "select 'abc\\' OR 1=1--'";
  const sqlite = tokenize(sql, "sqlite");
  assert.equal(sqlite.some((tok) => tok.t === "word" && tok.up === "OR"), true);
  const mssql = tokenize("select 'abc\\' OR 1=1--'", "mssql");
  assert.equal(mssql.some((tok) => tok.t === "word" && tok.up === "OR"), true);
});

test("MySQL treats backslash as an escape inside strings", () => {
  const toks = tokenize("select 'abc\\' OR 1=1-- x'", "mysql");
  assert.equal(toks.filter((tok) => tok.t === "str").length, 1);
  assert.equal(toks.some((tok) => tok.t === "word" && tok.up === "OR"), false);
});

test("MySQL executable comments are denied", () => {
  assert.equal(denied(() => analyzeMysql("update orders set amount = 1 /*!50000 , status = 'x' */", [])), "executable_comment_denied");
  assert.equal(denied(() => analyzeMysql("/*!50000 DROP TABLE orders */", [])), "executable_comment_denied");
});

test("INSERT OR REPLACE without DELETE permission is denied", async () => {
  const insert: StoredRule = {
    guardId: "g",
    guardName: "g",
    revision: 1,
    operation: "insert",
    id: "ins",
    rule: {
      title: "ins",
      explanation: "ins",
      applies_to: ["main.orders"],
      deny_when: { op: "lit", type: "boolean", value: true } as Expr,
      effect: "allow",
      on_unknown: "deny",
      deny_message: "ins",
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
    },
  };
  const d = await check({
    dialect: "sqlite",
    sql: "insert or replace into orders (id) values (1)",
    params: [],
    rules: [insert],
    unmatched: "deny",
    sessionSchema: "main",
    now: "2026-12-19T12:00:00.000Z",
    recent: async () => 0,
    open: async () => {
      throw new Error("should deny before opening");
    },
  });
  assert.equal(d.code, "replace_write_denied");
});

test("SQL Server OUTPUT INTO is denied", () => {
  assert.equal(denied(() => analyzeSqlServer("update orders set amount = 1 output inserted.* into audit")), "output_into_denied");
});

test("SQL Server three-part names are denied", () => {
  assert.equal(denied(() => analyzeSqlServer("delete from otherdb.dbo.orders where id = 1")), "cross_database_denied");
});

test("MySQL multi-table UPDATE is denied", () => {
  assert.equal(denied(() => analyzeMysql("update orders join customers on customers.id = orders.customer_id set orders.amount = 1, customers.blocked = 1", [])), "multi_table_mutation_denied");
});

test("SQLite ON CONFLICT DO UPDATE is classified as an upsert", () => {
  const analysis = analyzeSqlite("insert into orders (id, amount) values (1, 2) on conflict (id) do update set amount = 3");
  assert.equal(analysis.kind, "dml");
  if (analysis.kind === "dml") assert.equal(analysis.conflictUpdate, true);
});

test("SQLite INSERT OR IGNORE stays an insert", () => {
  const analysis = analyzeSqlite("insert or ignore into orders (id) values (1)");
  assert.equal(analysis.kind, "dml");
  if (analysis.kind === "dml") {
    assert.equal(analysis.operation, "insert");
    assert.equal(analysis.replace, false);
  }
});

test("SQL Server SELECT TOP (n) is a read and TOP PERCENT is denied", () => {
  assert.equal(analyzeSqlServer("select top (10) id from orders").kind, "read");
  assert.equal(denied(() => analyzeSqlServer("select top 10 percent id from orders")), "unsupported_sql");
});

test("quoted identifiers follow the dialect profile", () => {
  assert.equal(tokenize("select `id` from `orders`", "mysql").some((tok) => tok.t === "qident" && tok.v === "id"), true);
  assert.equal(tokenize("select [id] from [orders]", "sqlite").some((tok) => tok.t === "qident" && tok.v === "id"), true);
  assert.equal(tokenize("select [id] from [orders]", "mssql").some((tok) => tok.t === "qident" && tok.v === "id"), true);
  assert.equal(denied(() => tokenize("select [id] from orders", "mysql")), "ambiguous_sql");
});

test("MySQL LOAD DATA and SELECT INTO OUTFILE are denied", () => {
  assert.equal(analyzeMysql("load data infile 'x' into table orders", []).kind, "lock");
  assert.equal(analyzeMysql("select id from orders into outfile '/tmp/x'", []).kind, "lock");
});
