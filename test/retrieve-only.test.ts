import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { readEnv } from "../src/env.ts";
import { check, type StoredRule } from "../src/guard/check.ts";
import { openSqliteFile } from "../src/db/sqlite.ts";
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

test("SQL Server and SQLite allow a read and deny a write without a session", async () => {
  for (const dialect of ["sqlserver", "sqlite"] as const) {
    const read = input(dialect, "select id from orders");
    const allowed = await read.run;
    assert.equal(allowed.allowed, true);
    assert.equal(allowed.code, "read_only");
    assert.equal(read.opened(), false);

    const write = input(dialect, "delete from orders");
    const denied = await write.run;
    assert.equal(denied.allowed, false);
    assert.equal(denied.code, "unsupported_statement");
    assert.equal(write.opened(), false);
  }
});

test("SQL Server denies session changes and SELECT INTO", async () => {
  const lock = await input("sqlserver", "set xact_abort on").run;
  assert.equal(lock.code, "session_system");
  const into = await input("sqlserver", "select id into copy from orders").run;
  assert.equal(into.allowed, false);
  assert.equal(into.code, "select_into");
});

test("SQLite denies ATTACH even inside a SELECT", async () => {
  const denied = await input("sqlite", "select 1 from orders where load_extension('x')").run;
  assert.equal(denied.code, "unsupported_statement");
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
  assert.equal(env.db.ssl, "require");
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
  assert.equal(validateSqlServerRetrieveSql("select id from dbo.orders", { label: "orders", tables: [{ name: "dbo.orders", columns: ["id"] }] }).ok, true);
  assert.equal(validateSqlServerRetrieveSql("delete from dbo.orders", { label: "orders", tables: [{ name: "dbo.orders", columns: ["id"] }] }).ok, false);
});
