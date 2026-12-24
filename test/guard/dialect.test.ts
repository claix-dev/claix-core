import assert from "node:assert/strict";
import test from "node:test";
import { analyzeMysql, countPlaceholders, tokenize } from "../../src/guard/mysql.ts";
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

test("MySQL denies a backslash inside strings: its meaning depends on sql_mode", () => {
  assert.equal(denied(() => tokenize("select 'abc\\' OR 1=1-- x'", "mysql")), "ambiguous_sql");
  assert.equal(denied(() => tokenize("select 'ope\\n'", "mysql")), "ambiguous_sql");
  assert.equal(denied(() => tokenize("select \"50\\%\"", "mysql")), "ambiguous_sql");
  assert.equal(denied(() => tokenize("select 'abc\\'", "sqlite")), "ok");
});

test("MySQL reads double quotes as a string, not an identifier", () => {
  const toks = tokenize(`select "note" from t`, "mysql");
  assert.equal(toks.some((tok) => tok.t === "str" && tok.v === "note"), true);
  assert.equal(toks.some((tok) => tok.t === "qident"), false);
});

test("placeholder count must match the parameters sent", () => {
  assert.equal(denied(() => analyzeMysql("update orders set amount = 1 where id = ?", [1, 2])), "parameter_count_mismatch");
  assert.equal(denied(() => analyzeMysql("update orders set amount = 1 where id = ?", [1, 2], "sqlite")), "parameter_count_mismatch");
  assert.equal(denied(() => analyzeMysql("update orders set amount = 1 where id = @p", [1, 2], "mssql")), "parameter_count_mismatch");
  assert.equal(denied(() => analyzeSqlServer("update orders set amount = 1 where id = @p", [1, 2])), "parameter_count_mismatch");
  assert.equal(denied(() => analyzeSqlite("update orders set amount = 1 where id = :id", [1, 2])), "parameter_count_mismatch");
  assert.equal(countPlaceholders("update t set a = '?' /* ? */ where id = ?"), 1);
});

test("MySQL executable comments are denied", () => {
  assert.equal(denied(() => analyzeMysql("update orders set amount = 1 /*!50000 , status = 'x' */", [])), "executable_comment_denied");
  assert.equal(denied(() => analyzeMysql("/*!50000 DROP TABLE orders */", [])), "executable_comment_denied");
  assert.equal(denied(() => analyzeMysql("update orders set amount = 1 /*M!100000 , status = 'x' */", [], "mariadb")), "executable_comment_denied");
  assert.equal(denied(() => analyzeMysql("/*M!100000 DROP TABLE orders */", [], "mariadb")), "executable_comment_denied");
});

test("MySQL # comments end at CR and Unicode line separators so a hidden WHERE stays visible", () => {
  for (const br of ["\r", "\u2028", "\u2029"]) {
    const sql = `update orders set amount = 1 # hide${br} where id = 1`;
    const tokens = tokenize(sql, "mysql");
    assert.ok(tokens.some((tok) => tok.t === "word" && tok.up === "WHERE"), sql);
    assert.equal(analyzeMysql(sql, []).kind, "dml", sql);
  }
  assert.equal(denied(() => analyzeMysql("update orders set amount = 1 # hide\u0085 where id = 1", [])), "ambiguous_sql");
  const hidden = tokenize("update orders set amount = 1 # where id = 1", "mysql");
  assert.equal(hidden.some((tok) => tok.t === "word" && tok.up === "WHERE"), false);
  assert.equal(denied(() => analyzeSqlite("update orders set amount = 1 # where id = 1", [])), "ambiguous_sql");
  assert.equal(denied(() => analyzeSqlServer("update orders set amount = 1 # where id = 1", [])), "ambiguous_sql");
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

test("C6: SQL Server only lets harmless SET options through", () => {
  for (const sql of ["set nocount on", "SET XACT_ABORT OFF;", "set lock_timeout 1000", "set deadlock_priority low", "set transaction isolation level snapshot"]) {
    assert.equal(analyzeSqlServer(sql).kind, "session", sql);
  }
  for (const sql of [
    "set quoted_identifier off",
    "set ansi_nulls off",
    "set dateformat dmy",
    "set language us_english",
    "set concat_null_yields_null off",
    "set implicit_transactions on",
    "set nocount on; delete from orders",
    "set nocount on delete from orders",
  ]) {
    const a = analyzeSqlServer(sql);
    assert.equal(a.kind, "lock", sql);
  }
  assert.equal(denied(() => analyzeSqlServer("set lock_timeout @p", [1, 2])), "parameter_count_mismatch");
  assert.equal(denied(() => analyzeSqlServer("set nocount on", [1])), "parameter_count_mismatch");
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
