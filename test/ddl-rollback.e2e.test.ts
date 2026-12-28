// 1-click schema rollback and mixed DDL+DML task undo on SQLite and live engines.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import postgres from "postgres";
import { createConnection } from "mysql2/promise";
import { testApp } from "./helpers.ts";
import { mssqlAdmin, mssqlHealthy } from "./mssql-admin.ts";

const live = process.env.CLAIX_E2E === "1" && process.env.CLAIX_E2E_WRITE === "1";
const engine = (process.env.CLAIX_E2E === "1" ? (process.env.CLAIX_DB_ENGINE ?? "postgres") : "sqlite").toLowerCase();

function writeGuards(dir: string) {
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", "create.yaml"), `
operation: create
rollback: true
execute_on_allow: true
rules:
  - title: Create
    applies_to: ["*"]
    actions: [table, index]
`);
  writeFileSync(path.join(dir, "guards", "alter.yaml"), `
operation: alter
rollback: true
execute_on_allow: true
allow_lossy_rollback: true
lock_timeout_ms: 500
rules:
  - title: Alter
    applies_to: ["*"]
    actions: [add_column, drop_column, enable_rls, disable_rls]
`);
  writeFileSync(path.join(dir, "guards", "rls.yaml"), `
operation: rls_policy
rollback: true
execute_on_allow: true
rules:
  - title: Policy
    applies_to: ["*"]
    actions: [create, drop]
`);
  writeFileSync(path.join(dir, "guards", "routine.yaml"), `
operation: routine
rollback: true
execute_on_allow: true
rules:
  - title: Routine
    applies_to: ["*"]
    actions: [create_function, drop_function]
`);
  writeFileSync(path.join(dir, "guards", "grant.yaml"), `
operation: grant_revoke
rollback: true
execute_on_allow: true
rules:
  - title: Grant
    applies_to: ["*"]
    actions: [grant, revoke, grant_public]
`);
  writeFileSync(path.join(dir, "guards", "drop.yaml"), `
operation: drop
rollback: true
execute_on_allow: true
allow_lossy_rollback: true
rules:
  - title: Drop
    applies_to: ["*"]
    actions: [table]
`);
  writeFileSync(path.join(dir, "guards", "insert.yaml"), `
operation: insert
rollback: true
execute_on_allow: true
rules:
  - title: Insert
    applies_to: ["*"]
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  writeFileSync(path.join(dir, "guards", "update.yaml"), `
operation: update
rollback: true
execute_on_allow: true
rules:
  - title: Update
    applies_to: ["*"]
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  mkdirSync(path.join(dir, "routes"), { recursive: true });
  mkdirSync(path.join(dir, "agents"), { recursive: true });
  writeFileSync(path.join(dir, "routes", "items.yaml"), `
kind: fixed
tables:
  - name: ddl_items
    columns: [id, name]
fixed_sql: SELECT id, name FROM ddl_items ORDER BY id
`);
  writeFileSync(path.join(dir, "agents", "shop.yaml"), "routes: [items]\nresponse_mode: raw\n");
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\nmax_capture_bytes: 1048576\n");
}

async function admin(sql: string) {
  if (engine === "postgres") {
    const db = postgres("postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop", { max: 1, prepare: false, onnotice: () => {} });
    try { await db.unsafe(sql); } finally { await db.end({ timeout: 1 }); }
    return;
  }
  if (engine === "mysql" || engine === "mariadb") {
    const port = engine === "mariadb" ? 3307 : 3306;
    const db = await createConnection({ host: "127.0.0.1", port, user: "root", password: "root_dev", database: "shop", multipleStatements: true });
    try { await db.query(sql); } finally { await db.end(); }
    return;
  }
  if (engine === "sqlserver") mssqlAdmin(sql, "shop");
}

function sqliteEnv(file: string) {
  return { CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file, CLAIX_DB_NAME: "main" };
}

function liveEnv() {
  if (engine === "postgres") {
    return {
      CLAIX_DB_ENGINE: "postgres",
      CLAIX_DB_HOST: "127.0.0.1",
      CLAIX_DB_PORT: "5432",
      CLAIX_DB_NAME: "shop",
      CLAIX_DB_USER: "shop_owner",
      CLAIX_DB_PASSWORD: "shop_owner_dev",
      CLAIX_DB_SSL: "disable",
    };
  }
  if (engine === "mysql" || engine === "mariadb") {
    return {
      CLAIX_DB_ENGINE: engine,
      CLAIX_DB_HOST: "127.0.0.1",
      CLAIX_DB_PORT: engine === "mariadb" ? "3307" : "3306",
      CLAIX_DB_NAME: "shop",
      CLAIX_DB_USER: "root",
      CLAIX_DB_PASSWORD: "root_dev",
      CLAIX_DB_SSL: "disable",
    };
  }
  return {
    CLAIX_DB_ENGINE: "sqlserver",
    CLAIX_DB_HOST: "127.0.0.1",
    CLAIX_DB_PORT: "1433",
    CLAIX_DB_NAME: "shop",
    CLAIX_DB_USER: "sa",
    CLAIX_DB_PASSWORD: "ClaixLocal_Mssql1!",
    CLAIX_DB_SSL: "require",
  };
}

async function seed(file?: string) {
  if (engine === "sqlite" && file) {
    const db = new DatabaseSync(file);
    db.exec("drop table if exists ddl_items; drop table if exists ddl_fresh; drop table if exists ddl_refunds; create table ddl_items (id integer primary key, name text not null); insert into ddl_items values (1, 'a');");
    db.close();
    return;
  }
  if (engine === "sqlserver") {
    await admin(`
      IF OBJECT_ID(N'dbo.ddl_refunds', N'U') IS NOT NULL DROP TABLE dbo.ddl_refunds;
      IF OBJECT_ID(N'dbo.ddl_fresh', N'U') IS NOT NULL DROP TABLE dbo.ddl_fresh;
      IF OBJECT_ID(N'dbo.ddl_items', N'U') IS NOT NULL DROP TABLE dbo.ddl_items;
      CREATE TABLE dbo.ddl_items (id int NOT NULL PRIMARY KEY, name nvarchar(40) NOT NULL);
      INSERT INTO dbo.ddl_items (id, name) VALUES (1, N'a');
    `);
    return;
  }
  await admin("drop table if exists ddl_refunds; drop table if exists ddl_fresh; drop table if exists ddl_items; create table ddl_items (id int primary key, name varchar(40) not null); insert into ddl_items values (1, 'a');");
}

async function cleanup() {
  if (engine === "sqlite") return;
  if (engine === "sqlserver") {
    await admin(`
      IF OBJECT_ID(N'dbo.ddl_refunds', N'U') IS NOT NULL DROP TABLE dbo.ddl_refunds;
      IF OBJECT_ID(N'dbo.ddl_fresh', N'U') IS NOT NULL DROP TABLE dbo.ddl_fresh;
      IF OBJECT_ID(N'dbo.ddl_items', N'U') IS NOT NULL DROP TABLE dbo.ddl_items;
    `);
    return;
  }
  await admin("drop table if exists ddl_refunds; drop table if exists ddl_fresh; drop table if exists ddl_items;");
}

test("schema CREATE TABLE apply drops the table; external rows need allow_lossy", { skip: engine !== "sqlite" && !live }, async () => {
  if (engine === "sqlserver" && !mssqlHealthy()) return;
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-rb-"));
  writeGuards(dir);
  const file = path.join(dir, "app.sqlite");
  const env = engine === "sqlite" ? sqliteEnv(file) : liveEnv();
  await seed(file);
  const app = testApp(env, dir);
  try {
    const created = await app.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "CREATE TABLE ddl_fresh (id int NOT NULL PRIMARY KEY, name nvarchar(40) NOT NULL)" : "CREATE TABLE ddl_fresh (id int primary key, name varchar(40) not null)" });
    assert.equal(created.body.executed, true, JSON.stringify(created.body));
    const id = created.body.rollback_id as string;
    const verified = await app.callAdmin("POST", `/rollback/${id}/verify`, {});
    assert.equal(verified.status, 200, JSON.stringify(verified.body));
    assert.equal(verified.body.scope, "schema");
    assert.equal(verified.body.status, "ready_to_revert");
    const applied = await app.callAdmin("POST", `/rollback/${id}/apply`, {});
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    assert.equal(applied.body.rollback_fidelity, "full");

    const again = await app.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "CREATE TABLE ddl_fresh (id int NOT NULL PRIMARY KEY, name nvarchar(40) NOT NULL)" : "CREATE TABLE ddl_fresh (id int primary key, name varchar(40) not null)" });
    assert.equal(again.body.executed, true, JSON.stringify(again.body));
    if (engine === "sqlite") {
      const db = new DatabaseSync(file);
      db.exec("insert into ddl_fresh values (1, 'x')");
      db.close();
    } else {
      await admin("insert into ddl_fresh values (1, 'x')");
    }
    const blocked = await app.callAdmin("POST", `/rollback/${again.body.rollback_id}/apply`, {});
    assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
    assert.equal(blocked.body.error, "rollback_schema_data_present");
    const lossy = await app.callAdmin("POST", `/rollback/${again.body.rollback_id}/apply`, { allow_lossy: true });
    assert.equal(lossy.status, 200, JSON.stringify(lossy.body));
  } finally {
    await app.close();
    await cleanup();
  }
});

test("schema ADD COLUMN apply restores the previous catalog", { skip: engine !== "sqlite" && !live }, async () => {
  if (engine === "sqlserver" && !mssqlHealthy()) return;
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-col-"));
  writeGuards(dir);
  const file = path.join(dir, "app.sqlite");
  const env = engine === "sqlite" ? sqliteEnv(file) : liveEnv();
  await seed(file);
  const app = testApp(env, dir);
  try {
    const added = await app.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "ALTER TABLE ddl_items ADD priority int NULL" : "ALTER TABLE ddl_items ADD COLUMN priority int" });
    assert.equal(added.body.executed, true, JSON.stringify(added.body));
    const applied = await app.callAdmin("POST", `/rollback/${added.body.rollback_id}/apply`, {});
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    assert.equal(applied.body.scope, "schema");
  } finally {
    await app.close();
    await cleanup();
  }
});

test("schema DROP TABLE full restore brings back rows", { skip: engine !== "sqlite" && !live }, async () => {
  if (engine === "sqlserver" && !mssqlHealthy()) return;
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-drop-"));
  writeGuards(dir);
  const file = path.join(dir, "app.sqlite");
  const env = engine === "sqlite" ? sqliteEnv(file) : liveEnv();
  await seed(file);
  const app = testApp(env, dir);
  try {
    const created = await app.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "CREATE TABLE ddl_fresh (id int NOT NULL PRIMARY KEY, name nvarchar(40) NOT NULL)" : "CREATE TABLE ddl_fresh (id int primary key, name varchar(40) not null)" });
    assert.equal(created.body.executed, true, JSON.stringify(created.body));
    if (engine === "sqlite") {
      const db = new DatabaseSync(file);
      db.exec("insert into ddl_fresh values (1, 'a')");
      db.close();
    } else {
      await admin("insert into ddl_fresh values (1, 'a')");
    }
    const dropped = await app.call("POST", "/check-sql", { sql: "DROP TABLE ddl_fresh" });
    assert.equal(dropped.body.executed, true, JSON.stringify(dropped.body));
    assert.equal(dropped.body.rollback_fidelity, "full");
    const applied = await app.callAdmin("POST", `/rollback/${dropped.body.rollback_id}/apply`, {});
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    if (engine === "sqlite") {
      const db = new DatabaseSync(file);
      const row = db.prepare("select name from ddl_fresh where id = 1").get() as { name: string };
      assert.equal(row.name, "a");
      db.close();
    }
  } finally {
    await app.close();
    await cleanup();
  }
});

test("mixed DDL and DML task undo restores rows and catalog", { skip: engine !== "sqlite" && !live }, async () => {
  if (engine === "sqlserver" && !mssqlHealthy()) return;
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-task-"));
  writeGuards(dir);
  const file = path.join(dir, "app.sqlite");
  const env = engine === "sqlite" ? sqliteEnv(file) : liveEnv();
  await seed(file);
  const app = testApp(env, dir);
  const task = { "x-claix-task-id": "mix-1" };
  try {
    const createSql = engine === "sqlserver"
      ? "CREATE TABLE ddl_refunds (id int NOT NULL PRIMARY KEY, note nvarchar(40) NOT NULL)"
      : "CREATE TABLE ddl_refunds (id int primary key, note varchar(40) not null)";
    const steps = [
      createSql,
      "CREATE INDEX idx_ddl_refunds_note ON ddl_refunds (note)",
      "INSERT INTO ddl_refunds (id, note) VALUES (1, 'r')",
      engine === "sqlserver" ? "ALTER TABLE ddl_items ADD refund_id int NULL" : "ALTER TABLE ddl_items ADD COLUMN refund_id int",
      "UPDATE ddl_items SET refund_id = 1 WHERE id = 1",
    ];
    for (const sql of steps) {
      const result = await app.call("POST", "/check-sql", { sql, task_id: "mix-1" }, undefined, task);
      assert.equal(result.body.executed, true, `${sql} ${JSON.stringify(result.body)}`);
    }
    const verified = await app.callAdmin("POST", "/rollback/task/mix-1/verify", {});
    assert.equal(verified.status, 200, JSON.stringify(verified.body));
    assert.equal(verified.body.status, "ready_to_revert");
    assert.ok(Array.isArray(verified.body.deferred_invariants) && verified.body.deferred_invariants.length > 0, JSON.stringify(verified.body));
    assert.equal(verified.body.execution_model, engine === "mysql" || engine === "mariadb" ? "compensating_saga" : "atomic_transaction");
    const applied = await app.callAdmin("POST", "/rollback/task/mix-1/apply", {});
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    if (engine === "sqlite") {
      const db = new DatabaseSync(file);
      const cols = db.prepare("pragma table_info(ddl_items)").all() as { name: string }[];
      assert.equal(cols.some((col) => col.name === "refund_id"), false);
      const gone = db.prepare("select name from sqlite_master where name = 'ddl_refunds'").get();
      assert.equal(gone, undefined);
      const row = db.prepare("select name from ddl_items where id = 1").get() as { name: string };
      assert.equal(row.name, "a");
      db.close();
    }
  } finally {
    await app.close();
    await cleanup();
  }
});

test("postgres mixed task undo strips CONCURRENTLY inside the transaction", { skip: !(live && engine === "postgres") }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-conc-task-"));
  writeGuards(dir);
  await seed();
  const app = testApp(liveEnv(), dir);
  try {
    const steps = [
      "CREATE TABLE ddl_refunds (id int primary key, note varchar(40) not null)",
      "CREATE INDEX CONCURRENTLY idx_ddl_refunds_note ON ddl_refunds (note)",
      "INSERT INTO ddl_refunds (id, note) VALUES (1, 'r')",
    ];
    for (const sql of steps) {
      const result = await app.call("POST", "/check-sql", { sql, task_id: "conc-1" });
      assert.equal(result.body.executed, true, JSON.stringify(result.body));
    }
    const applied = await app.callAdmin("POST", "/rollback/task/conc-1/apply", {});
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
  } finally {
    await app.close();
    await cleanup();
  }
});

test("MySQL mixed saga resumes from the failed schema step", { skip: !(live && (engine === "mysql" || engine === "mariadb")) }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-saga-"));
  writeGuards(dir);
  await seed();
  const app = testApp(liveEnv(), dir);
  try {
    const steps = [
      "CREATE TABLE ddl_refunds (id int primary key, note varchar(40) not null)",
      "CREATE INDEX idx_ddl_refunds_note ON ddl_refunds (note)",
      "INSERT INTO ddl_refunds (id, note) VALUES (1, 'r')",
    ];
    for (const sql of steps) {
      const result = await app.call("POST", "/check-sql", { sql, task_id: "saga-1" });
      assert.equal(result.body.executed, true, JSON.stringify(result.body));
    }
    await admin("insert into ddl_refunds values (2, 'ext')");
    const blocked = await app.callAdmin("POST", "/rollback/task/saga-1/apply", {});
    assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
    assert.equal(blocked.body.error, "rollback_schema_data_present");
    const retry = await app.callAdmin("POST", "/rollback/task/saga-1/apply", { allow_lossy: true });
    assert.equal(retry.status, 200, JSON.stringify(retry.body));
  } finally {
    await app.close();
    await cleanup();
  }
});

test("sqlite DROP COLUMN rebuild keeps child CASCADE rows and the secondary index", { skip: engine !== "sqlite" }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-fk-"));
  writeGuards(dir);
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    pragma foreign_keys = on;
    create table ddl_parent (id integer primary key, name text not null, note text);
    create index idx_ddl_parent_name on ddl_parent (name);
    create table ddl_child (id integer primary key, parent_id integer not null references ddl_parent(id) on delete cascade);
    insert into ddl_parent values (1, 'a', 'kept');
    insert into ddl_child values (1, 1);
  `);
  db.close();
  const app = testApp(sqliteEnv(file), dir);
  try {
    const dropped = await app.call("POST", "/check-sql", { sql: "ALTER TABLE ddl_parent DROP COLUMN note" });
    assert.equal(dropped.body.executed, true, JSON.stringify(dropped.body));
    assert.equal(dropped.body.rollback_fidelity, "full");
    const applied = await app.callAdmin("POST", `/rollback/${dropped.body.rollback_id}/apply`, {});
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    const liveDb = new DatabaseSync(file);
    liveDb.exec("pragma foreign_keys = on");
    const child = liveDb.prepare("select count(*) as n from ddl_child").get() as { n: number };
    assert.equal(child.n, 1);
    const index = liveDb.prepare("select name from sqlite_master where type = 'index' and name = 'idx_ddl_parent_name'").get() as { name: string } | undefined;
    assert.equal(index?.name, "idx_ddl_parent_name");
    const row = liveDb.prepare("select note from ddl_parent where id = 1").get() as { note: string };
    assert.equal(row.note, "kept");
    const broken = liveDb.prepare("pragma foreign_key_check").all();
    assert.equal(broken.length, 0);
    liveDb.close();
  } finally {
    await app.close();
  }
});

test("mixed task sql concatenates N to 1 statements and allow_partial blocks same-object DDL", { skip: engine !== "sqlite" && !live }, async () => {
  if (engine === "sqlserver" && !mssqlHealthy()) return;
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-sql-"));
  writeGuards(dir);
  const file = path.join(dir, "app.sqlite");
  const env = engine === "sqlite" ? sqliteEnv(file) : liveEnv();
  await seed(file);
  const app = testApp(env, dir);
  try {
    const created = await app.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "CREATE TABLE ddl_refunds (id int NOT NULL PRIMARY KEY, note nvarchar(40) NOT NULL)" : "CREATE TABLE ddl_refunds (id int primary key, note varchar(40) not null)", task_id: "sql-1" });
    assert.equal(created.body.executed, true, JSON.stringify(created.body));
    const inserted = await app.call("POST", "/check-sql", { sql: "INSERT INTO ddl_refunds (id, note) VALUES (1, 'r')", task_id: "sql-1" });
    assert.equal(inserted.body.executed, true, JSON.stringify(inserted.body));
    const shown = await app.callAdmin("GET", "/rollback/task/sql-1?sql=1");
    assert.equal(shown.status, 200, JSON.stringify(shown.body));
    assert.equal(typeof shown.body.sql, "string");
    assert.match(shown.body.sql, /-- task_seq 2 /);
    assert.match(shown.body.sql, /-- task_seq 1 /);
    assert.ok(shown.body.sql.indexOf("-- task_seq 2 ") < shown.body.sql.indexOf("-- task_seq 1 "));
    assert.match(shown.body.sql, /INSERT INTO|DELETE FROM/i);
    if (engine === "sqlite") {
      await app.close();
      writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\nmax_capture_bytes: 64\n");
      const lossyApp = testApp(env, dir);
      try {
        const fresh = await lossyApp.call("POST", "/check-sql", { sql: "CREATE TABLE ddl_fresh (id integer primary key, extra text not null)", task_id: "lossy-1" });
        assert.equal(fresh.body.executed, true, JSON.stringify(fresh.body));
        const db = new DatabaseSync(file);
        db.exec("insert into ddl_fresh values (1, 'payload-overflow-row')");
        db.close();
        const dropped = await lossyApp.call("POST", "/check-sql", { sql: "ALTER TABLE ddl_fresh DROP COLUMN extra", task_id: "lossy-1" });
        assert.equal(dropped.body.executed, true, JSON.stringify(dropped.body));
        assert.equal(dropped.body.rollback_fidelity, "schema_only");
        const lossySql = await lossyApp.callAdmin("GET", "/rollback/task/lossy-1?sql=1");
        assert.equal(lossySql.status, 200, JSON.stringify(lossySql.body));
        assert.match(lossySql.body.sql, /rollback_fidelity: schema_only/);
      } finally {
        await lossyApp.close();
      }
    } else {
      await app.close();
    }

    writeFileSync(path.join(dir, "guards", "insert.yaml"), `
operation: insert
execute_on_allow: true
rules:
  - title: Insert
    applies_to: ["*"]
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
    const partialApp = testApp(env, dir);
    try {
      const table = await partialApp.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "CREATE TABLE ddl_gap (id int NOT NULL PRIMARY KEY, name nvarchar(40) NOT NULL)" : "CREATE TABLE ddl_gap (id int primary key, name varchar(40) not null)", task_id: "part-1" });
      assert.equal(table.body.executed, true, JSON.stringify(table.body));
      const gap = await partialApp.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "INSERT INTO ddl_gap (id, name) VALUES (1, N'x')" : "INSERT INTO ddl_gap (id, name) VALUES (1, 'x')", task_id: "part-1" });
      assert.equal(gap.body.executed, true, JSON.stringify(gap.body));
      const blocked = await partialApp.callAdmin("POST", "/rollback/task/part-1/apply", { allow_partial: true });
      assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
      assert.equal(blocked.body.error, "task_rollback_partial_blocked");
      assert.equal(blocked.body.failed_step?.code, "task_rollback_partial_blocked");
    } finally {
      await partialApp.close();
    }
  } finally {
    await cleanup();
  }
});

test("postgres mixed task undo injects FORCE RLS GUCs without SET LOCAL ROLE", { skip: !(live && engine === "postgres") }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-force-"));
  writeGuards(dir);
  writeFileSync(path.join(dir, "rls_bridge.yaml"), `
set_local:
  app.user_id: principal_id
require_principal: true
`);
  await admin(`
    DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ddl_force_owner') THEN
        CREATE ROLE ddl_force_owner LOGIN PASSWORD 'ddl_force_owner_dev' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
      ELSE
        ALTER ROLE ddl_force_owner LOGIN PASSWORD 'ddl_force_owner_dev' NOSUPERUSER NOBYPASSRLS;
      END IF;
    END $$;
    GRANT CONNECT ON DATABASE shop TO ddl_force_owner;
    GRANT USAGE, CREATE ON SCHEMA public TO ddl_force_owner;
    DROP TABLE IF EXISTS ddl_force_items;
    CREATE TABLE ddl_force_items (
      id int PRIMARY KEY,
      user_id text NOT NULL,
      status text NOT NULL
    );
    ALTER TABLE ddl_force_items OWNER TO ddl_force_owner;
    INSERT INTO ddl_force_items VALUES (1, 'user-a', 'open');
    ALTER TABLE ddl_force_items ENABLE ROW LEVEL SECURITY;
    ALTER TABLE ddl_force_items FORCE ROW LEVEL SECURITY;
    CREATE POLICY ddl_force_owner_pol ON ddl_force_items
      USING (user_id = current_setting('app.user_id', true))
      WITH CHECK (user_id = current_setting('app.user_id', true));
  `);
  const app = testApp({
    CLAIX_DB_ENGINE: "postgres",
    CLAIX_DB_HOST: "127.0.0.1",
    CLAIX_DB_PORT: "5432",
    CLAIX_DB_NAME: "shop",
    CLAIX_DB_USER: "ddl_force_owner",
    CLAIX_DB_PASSWORD: "ddl_force_owner_dev",
    CLAIX_DB_SSL: "disable",
  }, dir);
  const who = { "x-claix-principal-id": "user-a", "x-claix-agent-id": "support-bot" };
  try {
    const added = await app.call("POST", "/check-sql", { sql: "ALTER TABLE ddl_force_items ADD COLUMN note varchar(40)", task_id: "force-1" }, undefined, who);
    assert.equal(added.body.executed, true, JSON.stringify(added.body));
    const updated = await app.call("POST", "/check-sql", { sql: "UPDATE ddl_force_items SET status = 'held' WHERE id = 1", task_id: "force-1" }, undefined, who);
    assert.equal(updated.body.executed, true, JSON.stringify(updated.body));
    const verified = await app.callAdmin("POST", "/rollback/task/force-1/verify", {}, who);
    assert.equal(verified.status, 200, JSON.stringify(verified.body));
    assert.equal(verified.body.execution_model, "atomic_transaction");
    const applied = await app.callAdmin("POST", "/rollback/task/force-1/apply", {}, who);
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    assert.equal(applied.body.execution_model, "atomic_transaction");
    const db = postgres("postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop", { max: 1, prepare: false, onnotice: () => {} });
    try {
      const cols = await db`select column_name from information_schema.columns where table_name = 'ddl_force_items' and column_name = 'note'`;
      assert.equal(cols.length, 0);
      const row = await db`select status from ddl_force_items where id = 1`;
      assert.equal(row[0]?.status, "open");
    } finally {
      await db.end({ timeout: 1 });
    }
  } finally {
    await app.close();
    await admin("DROP TABLE IF EXISTS ddl_force_items;");
    await cleanup();
  }
});

test("schema DROP COLUMN apply restores captured values or a relaxed schema", { skip: engine !== "sqlite" && !live }, async () => {
  if (engine === "sqlserver" && !mssqlHealthy()) return;
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-dropcol-"));
  writeGuards(dir);
  const file = path.join(dir, "app.sqlite");
  const env = engine === "sqlite" ? sqliteEnv(file) : liveEnv();
  await seed(file);
  const app = testApp(env, dir);
  try {
    const added = await app.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "ALTER TABLE ddl_items ADD note nvarchar(40) NULL" : "ALTER TABLE ddl_items ADD COLUMN note varchar(40)" });
    assert.equal(added.body.executed, true, JSON.stringify(added.body));
    if (engine === "sqlite") {
      const db = new DatabaseSync(file);
      db.exec("update ddl_items set note = 'kept' where id = 1");
      db.close();
    } else {
      await admin("update ddl_items set note = 'kept' where id = 1");
    }
    const dropped = await app.call("POST", "/check-sql", { sql: "ALTER TABLE ddl_items DROP COLUMN note" });
    assert.equal(dropped.body.executed, true, JSON.stringify(dropped.body));
    assert.equal(dropped.body.rollback_fidelity, "full");
    const applied = await app.callAdmin("POST", `/rollback/${dropped.body.rollback_id}/apply`, {});
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    assert.equal(applied.body.rollback_fidelity, "full");
    if (engine === "sqlite") {
      const db = new DatabaseSync(file);
      const row = db.prepare("select note from ddl_items where id = 1").get() as { note: string };
      assert.equal(row.note, "kept");
      db.close();
    }

    const created = await app.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "CREATE TABLE ddl_fresh (id int NOT NULL PRIMARY KEY, extra nvarchar(40) NOT NULL)" : "CREATE TABLE ddl_fresh (id int primary key, extra varchar(40) not null)" });
    assert.equal(created.body.executed, true, JSON.stringify(created.body));
    if (engine === "sqlite") {
      const db = new DatabaseSync(file);
      db.exec("insert into ddl_fresh values (1, 'payload-overflow-row')");
      db.close();
    } else {
      await admin("insert into ddl_fresh values (1, 'payload-overflow-row')");
    }
    await app.close();
    writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\nmax_capture_bytes: 64\n");
    const lossyApp = testApp(env, dir);
    try {
      const lossyDrop = await lossyApp.call("POST", "/check-sql", { sql: "ALTER TABLE ddl_fresh DROP COLUMN extra" });
      assert.equal(lossyDrop.body.executed, true, JSON.stringify(lossyDrop.body));
      assert.equal(lossyDrop.body.rollback_fidelity, "schema_only");
      const verified = await lossyApp.callAdmin("POST", `/rollback/${lossyDrop.body.rollback_id}/verify`, {});
      assert.equal(verified.status, 200, JSON.stringify(verified.body));
      assert.equal(verified.body.relaxed_not_null_for_lossy_restore, true);
      const restored = await lossyApp.callAdmin("POST", `/rollback/${lossyDrop.body.rollback_id}/apply`, {});
      assert.equal(restored.status, 200, JSON.stringify(restored.body));
      assert.equal(restored.body.rollback_fidelity, "schema_only");
      assert.equal(restored.body.relaxed_not_null_for_lossy_restore, true);
    } finally {
      await lossyApp.close();
    }
  } finally {
    await app.close();
    await cleanup();
  }
});

test("schema DROP TABLE over max_capture_bytes restores empty structure", { skip: engine !== "sqlite" && !live }, async () => {
  if (engine === "sqlserver" && !mssqlHealthy()) return;
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-lossy-drop-"));
  writeGuards(dir);
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\nmax_capture_bytes: 64\n");
  const file = path.join(dir, "app.sqlite");
  const env = engine === "sqlite" ? sqliteEnv(file) : liveEnv();
  await seed(file);
  const app = testApp(env, dir);
  try {
    const created = await app.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "CREATE TABLE ddl_fresh (id int NOT NULL PRIMARY KEY, name nvarchar(40) NOT NULL)" : "CREATE TABLE ddl_fresh (id int primary key, name varchar(40) not null)" });
    assert.equal(created.body.executed, true, JSON.stringify(created.body));
    if (engine === "sqlite") {
      const db = new DatabaseSync(file);
      db.exec("insert into ddl_fresh values (1, 'payload-overflow-row')");
      db.close();
    } else {
      await admin("insert into ddl_fresh values (1, 'payload-overflow-row')");
    }
    const dropped = await app.call("POST", "/check-sql", { sql: "DROP TABLE ddl_fresh" });
    assert.equal(dropped.body.executed, true, JSON.stringify(dropped.body));
    assert.equal(dropped.body.rollback_fidelity, "schema_only");
    const applied = await app.callAdmin("POST", `/rollback/${dropped.body.rollback_id}/apply`, {});
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    assert.equal(applied.body.rollback_fidelity, "schema_only");
    if (engine === "sqlite") {
      const db = new DatabaseSync(file);
      const count = db.prepare("select count(*) as n from ddl_fresh").get() as { n: number };
      assert.equal(count.n, 0);
      db.close();
    }
  } finally {
    await app.close();
    await cleanup();
  }
});

test("schema DROP TABLE full restore keeps identity generation", { skip: engine !== "sqlite" && !live }, async () => {
  if (engine === "sqlserver" && !mssqlHealthy()) return;
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-ident-"));
  writeGuards(dir);
  const file = path.join(dir, "app.sqlite");
  const env = engine === "sqlite" ? sqliteEnv(file) : liveEnv();
  await seed(file);
  const app = testApp(env, dir);
  const createSql = engine === "postgres"
    ? "CREATE TABLE ddl_fresh (id int generated always as identity primary key, name varchar(40) not null)"
    : engine === "mysql" || engine === "mariadb"
      ? "CREATE TABLE ddl_fresh (id int auto_increment primary key, name varchar(40) not null)"
      : engine === "sqlserver"
        ? "CREATE TABLE ddl_fresh (id int identity(1,1) primary key, name nvarchar(40) not null)"
        : "CREATE TABLE ddl_fresh (id integer primary key autoincrement, name text not null)";
  try {
    const created = await app.call("POST", "/check-sql", { sql: createSql });
    assert.equal(created.body.executed, true, JSON.stringify(created.body));
    if (engine === "sqlite") {
      const db = new DatabaseSync(file);
      db.exec("insert into ddl_fresh (name) values ('a')");
      db.close();
    } else if (engine === "sqlserver") {
      await admin("insert into dbo.ddl_fresh (name) values (N'a')");
    } else {
      await admin("insert into ddl_fresh (name) values ('a')");
    }
    const dropped = await app.call("POST", "/check-sql", { sql: "DROP TABLE ddl_fresh" });
    assert.equal(dropped.body.executed, true, JSON.stringify(dropped.body));
    const applied = await app.callAdmin("POST", `/rollback/${dropped.body.rollback_id}/apply`, {});
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    if (engine === "sqlite") {
      const db = new DatabaseSync(file);
      db.exec("insert into ddl_fresh (name) values ('b')");
      const row = db.prepare("select max(id) as id from ddl_fresh").get() as { id: number };
      assert.equal(row.id >= 2, true);
      db.close();
    }
  } finally {
    await app.close();
    await cleanup();
  }
});

test("postgres schema apply restores policy, function, grant and concurrent index", { skip: !(live && engine === "postgres") }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-pg-"));
  writeGuards(dir);
  await seed();
  const app = testApp(liveEnv(), dir);
  const db = postgres("postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop", { max: 1, prepare: false, onnotice: () => {} });
  try {
    const created = await app.call("POST", "/check-sql", { sql: "CREATE TABLE ddl_fresh (id int primary key, name varchar(40) not null)" });
    assert.equal(created.body.executed, true, JSON.stringify(created.body));

    const enabled = await app.call("POST", "/check-sql", { sql: "ALTER TABLE ddl_fresh ENABLE ROW LEVEL SECURITY" });
    assert.equal(enabled.body.executed, true, JSON.stringify(enabled.body));
    const enableApply = await app.callAdmin("POST", `/rollback/${enabled.body.rollback_id}/apply`, {});
    assert.equal(enableApply.status, 200, JSON.stringify(enableApply.body));

    const policy = await app.call("POST", "/check-sql", { sql: "CREATE POLICY ddl_fresh_all ON ddl_fresh USING (true)" });
    assert.equal(policy.body.executed, true, JSON.stringify(policy.body));
    const policyApply = await app.callAdmin("POST", `/rollback/${policy.body.rollback_id}/apply`, {});
    assert.equal(policyApply.status, 200, JSON.stringify(policyApply.body));

    const fn = await app.call("POST", "/check-sql", { sql: "CREATE FUNCTION ddl_answer() RETURNS int LANGUAGE plpgsql AS $$ BEGIN RETURN 1; END; $$" });
    assert.equal(fn.body.executed, true, JSON.stringify(fn.body));
    const fnApply = await app.callAdmin("POST", `/rollback/${fn.body.rollback_id}/apply`, {});
    assert.equal(fnApply.status, 200, JSON.stringify(fnApply.body));

    const grant = await app.call("POST", "/check-sql", { sql: "GRANT SELECT ON ddl_fresh TO claix_agent" });
    assert.equal(grant.body.executed, true, JSON.stringify(grant.body));
    const grantApply = await app.callAdmin("POST", `/rollback/${grant.body.rollback_id}/apply`, {});
    assert.equal(grantApply.status, 200, JSON.stringify(grantApply.body));

    const index = await app.call("POST", "/check-sql", { sql: "CREATE INDEX CONCURRENTLY ddl_items_name_idx ON ddl_items (name)" });
    assert.equal(index.body.executed, true, JSON.stringify(index.body));
    const verified = await app.callAdmin("POST", `/rollback/${index.body.rollback_id}/verify`, {});
    assert.equal(verified.status, 200, JSON.stringify(verified.body));
    const indexApply = await app.callAdmin("POST", `/rollback/${index.body.rollback_id}/apply`, {});
    assert.equal(indexApply.status, 200, JSON.stringify(indexApply.body));
    const gone = await db`select 1 from pg_class where relname = 'ddl_items_name_idx'`;
    assert.equal(gone.length, 0);
  } finally {
    await db.unsafe("drop function if exists ddl_answer(); drop policy if exists ddl_fresh_all on ddl_fresh;").catch(() => {});
    await db.end({ timeout: 1 });
    await app.close();
    await cleanup();
  }
});

test("MySQL failed DDL write-ahead stays unsealed and out of task_writes", { skip: !(live && (engine === "mysql" || engine === "mariadb")) }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-wal-"));
  writeGuards(dir);
  await seed();
  const hold = await createConnection({ host: "127.0.0.1", port: engine === "mariadb" ? 3307 : 3306, user: "root", password: "root_dev", database: "shop" });
  await hold.query("begin");
  await hold.query("select * from ddl_items");
  const app = testApp(liveEnv(), dir);
  try {
    const altered = await app.call("POST", "/check-sql", { sql: "ALTER TABLE ddl_items ADD COLUMN priority int", task_id: "wal-1" });
    assert.equal(altered.body.executed, false, JSON.stringify(altered.body));
    assert.equal(altered.body.code, "ddl_lock_timeout", JSON.stringify(altered.body));
    const id = altered.body.rollback_id as string;
    assert.ok(id, JSON.stringify(altered.body));
    const verified = await app.callAdmin("POST", `/rollback/${id}/verify`, {});
    assert.equal(verified.status, 409, JSON.stringify(verified.body));
    assert.equal(verified.body.error, "rollback_preimage_unverified");
    const applied = await app.callAdmin("POST", `/rollback/${id}/apply`, {});
    assert.equal(applied.status, 409, JSON.stringify(applied.body));
    assert.equal(applied.body.error, "rollback_preimage_unverified");
    const task = await app.callAdmin("GET", "/rollback/task/wal-1");
    assert.equal(task.status, 404, JSON.stringify(task.body));
  } finally {
    await hold.query("rollback");
    await hold.end();
    await app.close();
    await cleanup();
  }
});
