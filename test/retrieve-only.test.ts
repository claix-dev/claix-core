import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { readEnv } from "../src/env.ts";
import { check, type StoredRule } from "../src/guard/check.ts";
import { analyzeSqlServer } from "../src/guard/sqlserver.ts";
import { analyzeSqlite } from "../src/guard/sqlite.ts";
import { buildMysqlRows, type MysqlPlan } from "../src/guard/mysql.ts";
import { withGuardSession } from "../src/guard/session.ts";
import { openSqliteFile } from "../src/db/sqlite.ts";
import type { Expr } from "../src/guard/policy.ts";
import { validateSqliteRetrieveSql } from "../src/retrieve/sql-guard-sqlite.ts";
import { validateSqlServerRetrieveSql } from "../src/retrieve/sql-guard-sqlserver.ts";

const KEY = "k".repeat(24);
const rule = { rule: { effect: "allow" } } as StoredRule;

function input(dialect: "sqlserver" | "sqlite", sql: string) {
  let opened = false;
  return {
    opened: () => opened,
    run: check({
      dialect,
      sql,
      params: [],
      rules: [rule],
      sessionSchema: dialect === "sqlserver" ? "dbo" : "main",
      unmatched: "deny",
      now: "2026-12-08T00:00:00.000Z",
      open: async () => {
        opened = true;
        throw new Error("opened");
      },
      recent: async () => 0,
    }),
  };
}

test("SQL Server and SQLite allow a read and deny an uncovered write without a session", async () => {
  for (const dialect of ["sqlserver", "sqlite"] as const) {
    const read = input(dialect, "select id from orders");
    const allowed = await read.run;
    assert.equal(allowed.allowed, true);
    assert.equal(allowed.code, "read_only");
    assert.equal(read.opened(), false);

    const write = input(dialect, "delete from orders");
    const denied = await write.run;
    assert.equal(denied.allowed, false);
    assert.equal(denied.code, "not_permitted");
    assert.equal(write.opened(), false);
  }
});

test("SQL Server treats SET as a session statement and denies SELECT INTO", async () => {
  const lock = await input("sqlserver", "set xact_abort on").run;
  assert.equal(lock.allowed, true);
  assert.equal(lock.code, "session_statement");
  const into = await input("sqlserver", "select id into copy from orders").run;
  assert.equal(into.allowed, false);
  assert.equal(into.code, "select_into");
  const dbcc = await input("sqlserver", "dbcc checkdb").run;
  assert.equal(dbcc.code, "session_system");
});

test("SQLite denies ATTACH and load_extension even inside a SELECT", async () => {
  const denied = await input("sqlite", "select 1 from orders where load_extension('x')").run;
  assert.equal(denied.code, "session_system");
});

test("SQL Server and SQLite classify the same writes MySQL does", () => {
  const deleted = analyzeSqlServer("delete from [sales].[orders] where id = 1");
  assert.equal(deleted.kind, "dml");
  if (deleted.kind === "dml") assert.equal(deleted.operation, "delete");
  const inserted = analyzeSqlite("insert into orders (id, status) values (1, 'open')");
  assert.equal(inserted.kind, "dml");
  const truncated = analyzeSqlServer("truncate table sales.orders");
  assert.equal(truncated.kind, "structural");
  if (truncated.kind === "structural") assert.equal(truncated.operation, "truncate");
  const dropped = analyzeSqlite("drop table orders");
  assert.equal(dropped.kind, "structural");
  if (dropped.kind === "structural") assert.equal(dropped.operation, "drop");
  const replaced = analyzeSqlite("insert or replace into orders (id) values (1)");
  assert.equal(replaced.kind, "dml");
  if (replaced.kind === "dml") {
    assert.equal(replaced.operation, "insert");
    assert.equal(replaced.replace, true);
  }
  const called = analyzeSqlServer("exec dbo.touch");
  assert.equal(called.kind, "structural");
  const dynamic = analyzeSqlServer("exec sp_executesql N'select 1'");
  assert.equal(dynamic.kind, "other");
  const granted = analyzeSqlServer("grant select on sales.orders to agent");
  assert.equal(granted.kind, "structural");
  if (granted.kind === "structural") assert.equal(granted.operation, "grant_revoke");
  assert.equal(analyzeSqlite("pragma foreign_keys = on").kind, "lock");

  if (deleted.kind !== "dml") return;
  const rows = buildMysqlRows(deleted.plan as MysqlPlan, {
    schema: "sales",
    name: "orders",
    kind: "table",
    columns: [{ name: "id", type: "int", cast: "int", generated: false, isPrimaryKey: true }, { name: "status", type: "string", cast: "nvarchar(max)", generated: false, isPrimaryKey: false }],
  }, ["id"], [], "sqlserver");
  assert.match(rows.sql, /\[sales\]\.\[orders\]/);
  const sqliteRows = buildMysqlRows(deleted.plan as MysqlPlan, {
    schema: "sales",
    name: "orders",
    kind: "table",
    columns: [{ name: "id", type: "int", cast: "INTEGER", generated: false, isPrimaryKey: true }],
  }, ["id"], [], "sqlite");
  assert.match(sqliteRows.sql, /"main"\."orders"/);
  assert.doesNotMatch(sqliteRows.sql, /`/);
});

test("SQL Server env defaults to port 1433 and refuses TLS disable", () => {
  const env = readEnv({
    CLAIX_API_KEY: KEY,
    CLAIX_DB_ENGINE: "sqlserver",
    CLAIX_DB_HOST: "sql.internal",
    CLAIX_DB_NAME: "app",
    CLAIX_DB_USER: "claix_agent",
    CLAIX_DB_PASSWORD: "pw",
  });
  assert.equal(env.db?.engine, "sqlserver");
  if (env.db?.engine !== "sqlserver") return;
  assert.equal(env.db.port, 1433);
  assert.equal(env.db.ssl, "verify-full");
  assert.equal(env.db.schema, "dbo");
  const sales = readEnv({
    CLAIX_API_KEY: KEY,
    CLAIX_DB_ENGINE: "sqlserver",
    CLAIX_DB_HOST: "sql.internal",
    CLAIX_DB_NAME: "app",
    CLAIX_DB_USER: "claix_agent",
    CLAIX_DB_PASSWORD: "pw",
    CLAIX_DB_SCHEMA: "sales",
  });
  assert.equal(sales.db && "schema" in sales.db ? sales.db.schema : "", "sales");
  const disabled = readEnv({
    CLAIX_API_KEY: KEY,
    CLAIX_DB_ENGINE: "sqlserver",
    CLAIX_DB_HOST: "localhost",
    CLAIX_DB_NAME: "app",
    CLAIX_DB_USER: "claix_agent",
    CLAIX_DB_PASSWORD: "pw",
    CLAIX_DB_SSL: "disable",
  });
  assert.equal(disabled.db, null);
  assert.match(disabled.dbIssues.join(" "), /not available for SQL Server/);
});

test("SQLite env reads a local file and opens it read-only", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-sqlite-"));
  const file = path.join(dir, "shop.sqlite");
  const writer = new DatabaseSync(file);
  writer.exec("create table orders (id integer primary key, status text)");
  writer.exec("insert into orders (id, status) values (1, 'open')");
  writer.close();

  const env = readEnv({ CLAIX_API_KEY: KEY, CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, dir);
  assert.equal(env.db?.engine, "sqlite");
  if (env.db?.engine !== "sqlite") return;
  assert.equal(env.db.path, file);
  assert.equal(env.db.database, "shop");
  assert.equal(env.db.schema, "main");

  const conn = openSqliteFile(file);
  try {
    const [rows] = conn.query("select id, status from orders");
    assert.equal(rows.length, 1);
    assert.equal(Number(rows[0].id), 1);
    assert.equal(rows[0].status, "open");
    assert.throws(() => conn.query("delete from orders"), (error: unknown) => (error as { code?: string }).code === "SQLITE_WRITE");
  } finally {
    conn.destroy();
  }

  const route = { label: "orders", tables: [{ name: "main.orders", columns: ["id", "status"] }] };
  assert.equal(validateSqliteRetrieveSql("select id from main.orders", route).ok, true);
  assert.equal(validateSqliteRetrieveSql("select id from main.orders; attach database 'x' as extra", route).ok, false);
  assert.equal(validateSqliteRetrieveSql("select id from main.orders where status = 'x\\' ; attach database 'z' as extra --'", route).ok, false);
  assert.equal(validateSqlServerRetrieveSql("select id from dbo.orders", { label: "orders", tables: [{ name: "dbo.orders", columns: ["id"] }] }).ok, true);
  assert.equal(validateSqlServerRetrieveSql("delete from dbo.orders", { label: "orders", tables: [{ name: "dbo.orders", columns: ["id"] }] }).ok, false);
});

test("SQLite Guard checks a delete against the configured schema and does not write", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-sqlite-guard-"));
  const file = path.join(dir, "shop.sqlite");
  const writer = new DatabaseSync(file);
  writer.exec("create table orders (id integer primary key, status text)");
  writer.exec("insert into orders (id, status) values (1, 'hold')");
  writer.close();
  const target = {
    settings: { engine: "sqlite" as const, path: file, database: "shop", schema: "shop" },
    policy: { allowPrivate: true, allowMetadata: false },
  };
  const when: Expr = { op: "eq", left: { op: "col", row: "old", column: "status" }, right: { op: "lit", type: "text", value: "open" } };
  const allow: StoredRule = {
    guardId: "g",
    guardName: "orders",
    revision: 1,
    operation: "delete",
    id: "r",
    rule: {
      title: "open orders",
      explanation: "open orders",
      applies_to: ["shop.orders"],
      deny_when: when,
      effect: "allow",
      on_unknown: "deny",
      deny_message: "only open orders",
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: ["DELETE FROM orders"], allowed: [] },
      source_text: null,
    },
  };
  const held = await check({
    dialect: "sqlite",
    sql: "delete from orders",
    params: [],
    rules: [allow],
    sessionSchema: "shop",
    unmatched: "deny",
    now: "2026-12-09T00:00:00.000Z",
    open: (work) => withGuardSession(target, work),
    recent: async () => 0,
  });
  assert.equal(held.allowed, false);
  const reader = openSqliteFile(file);
  try {
    const [rows] = reader.query("select status from orders");
    assert.equal(rows[0].status, "hold");
  } finally {
    reader.destroy();
  }
  const open = new DatabaseSync(file);
  open.exec("update orders set status = 'open'");
  open.close();
  const cleared = await check({
    dialect: "sqlite",
    sql: "delete from orders where status = 'open'",
    params: [],
    rules: [allow],
    sessionSchema: "shop",
    unmatched: "deny",
    now: "2026-12-09T00:00:00.000Z",
    open: (work) => withGuardSession(target, work),
    recent: async () => 0,
  });
  assert.equal(cleared.allowed, true, cleared.reason);
  const after = openSqliteFile(file);
  try {
    const [rows] = after.query("select count(*) as n from orders");
    assert.equal(Number(rows[0].n), 1);
  } finally {
    after.destroy();
  }
});
