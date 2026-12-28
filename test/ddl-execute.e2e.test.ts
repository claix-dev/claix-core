// Live managed DDL execution: lock timeout, cache refresh, CONCURRENTLY, TOCTOU, RLS bridge.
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
import { withSqlServerWrite } from "../src/db/target.ts";

const live = process.env.CLAIX_E2E === "1" && process.env.CLAIX_E2E_WRITE === "1";
const engine = (process.env.CLAIX_E2E === "1" ? (process.env.CLAIX_DB_ENGINE ?? "postgres") : "sqlite").toLowerCase();

function writeGuards(dir: string, extra: Record<string, string> = {}) {
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", "items-alter.yaml"), `
operation: alter
rollback: true
execute_on_allow: true
lock_timeout_ms: 500
rules:
  - title: Alter items
    applies_to: ddl_items
    actions: [add_column, drop_column, rename]
`);
  writeFileSync(path.join(dir, "guards", "items-create.yaml"), `
operation: create
rollback: true
execute_on_allow: true
rules:
  - title: Create items
    applies_to: ["*"]
    actions: [table, index]
`);
  writeFileSync(path.join(dir, "guards", "items-drop.yaml"), `
operation: drop
rollback: true
execute_on_allow: true
allow_lossy_rollback: false
rules:
  - title: Drop items
    applies_to: ["*"]
    actions: [table]
`);
  writeFileSync(path.join(dir, "guards", "items-insert.yaml"), `
operation: insert
rollback: true
execute_on_allow: true
rules:
  - id: items-insert
    title: Insert items
    applies_to: ddl_items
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
    columns: [id, name, priority]
fixed_sql: SELECT id, name, priority FROM ddl_items ORDER BY id
`);
  writeFileSync(path.join(dir, "agents", "shop.yaml"), "routes: [items]\nresponse_mode: raw\n");
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\nmax_capture_bytes: 1048576\n");
  for (const [name, text] of Object.entries(extra)) writeFileSync(path.join(dir, name), text);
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
  if (engine === "sqlserver") {
    mssqlAdmin(sql, "shop");
  }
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

async function seedItems() {
  if (engine === "sqlite") return;
  if (engine === "sqlserver") {
    await admin(`
      IF OBJECT_ID(N'dbo.ddl_items', N'U') IS NOT NULL DROP TABLE dbo.ddl_items;
      CREATE TABLE dbo.ddl_items (id int NOT NULL PRIMARY KEY, name nvarchar(40) NOT NULL);
      INSERT INTO dbo.ddl_items (id, name) VALUES (1, N'a');
    `);
    return;
  }
  await admin("drop table if exists ddl_items; create table ddl_items (id int primary key, name varchar(40) not null); insert into ddl_items values (1, 'a');");
}

async function dropItems() {
  if (engine === "sqlite") return;
  if (engine === "sqlserver") {
    await admin("IF OBJECT_ID(N'dbo.ddl_items', N'U') IS NOT NULL DROP TABLE dbo.ddl_items; IF OBJECT_ID(N'dbo.ddl_fresh', N'U') IS NOT NULL DROP TABLE dbo.ddl_fresh;");
    return;
  }
  await admin("drop table if exists ddl_items; drop table if exists ddl_fresh;");
}

test("sqlite managed ADD COLUMN executes, refreshes catalog and records rollback fidelity", { skip: engine !== "sqlite" && !live }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-x-"));
  writeGuards(dir);
  let file = "";
  const env = engine === "sqlite"
    ? (() => {
      file = path.join(dir, "app.sqlite");
      const db = new DatabaseSync(file);
      db.exec("create table ddl_items (id integer primary key, name text not null); insert into ddl_items values (1, 'a');");
      db.close();
      return sqliteEnv(file);
    })()
    : liveEnv();
  if (engine !== "sqlite") await seedItems();
  const app = testApp(env, dir);
  try {
    const added = await app.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "ALTER TABLE ddl_items ADD priority int NULL" : "ALTER TABLE ddl_items ADD COLUMN priority int" });
    assert.equal(added.body.allowed, true, JSON.stringify(added.body));
    assert.equal(added.body.executed, true, JSON.stringify(added.body));
    assert.equal(added.body.rollback_fidelity, "full");
    assert.ok(added.body.rollback_id);
    const shown = await app.callAdmin("GET", `/rollback/${added.body.rollback_id}`);
    assert.equal(shown.status, 200, JSON.stringify(shown.body));
    assert.equal(shown.body.rollback_fidelity, "full");
    assert.match(String(shown.body.sql), /DROP COLUMN/i);
    const inserted = await app.call("POST", "/check-sql", { sql: "insert into ddl_items (id, name, priority) values (2, 'b', 7)" });
    assert.equal(inserted.body.executed, true, JSON.stringify(inserted.body));
    const retrieved = await app.call("POST", "/retrieve/shop", { route: "items" });
    assert.equal(retrieved.status, 200, JSON.stringify(retrieved.body));
    assert.equal(retrieved.body.rows.some((row: { priority: number }) => Number(row.priority) === 7), true);
  } finally {
    await app.close();
    await dropItems();
  }
});

test("ddl_lock_timeout aborts a blocked ALTER without hanging", { skip: engine !== "sqlite" && !live }, async () => {
  if (engine === "sqlserver" && !mssqlHealthy()) return;
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-lock-"));
  writeGuards(dir);
  let file = "";
  let blocker: DatabaseSync | null = null;
  const env = engine === "sqlite"
    ? (() => {
      file = path.join(dir, "app.sqlite");
      const db = new DatabaseSync(file);
      db.exec("create table ddl_items (id integer primary key, name text not null); insert into ddl_items values (1, 'a');");
      db.close();
      blocker = new DatabaseSync(file);
      blocker.exec("BEGIN IMMEDIATE");
      return sqliteEnv(file);
    })()
    : liveEnv();
  if (engine !== "sqlite") await seedItems();
  let release: (() => Promise<void>) | null = null;
  if (engine === "postgres") {
    const hold = postgres("postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop", { max: 1, prepare: false, onnotice: () => {} });
    await hold.unsafe("begin; select * from ddl_items for update");
    release = async () => { await hold.unsafe("rollback"); await hold.end({ timeout: 1 }); };
  } else if (engine === "mysql" || engine === "mariadb") {
    const hold = await createConnection({ host: "127.0.0.1", port: engine === "mariadb" ? 3307 : 3306, user: "root", password: "root_dev", database: "shop" });
    await hold.query("begin");
    await hold.query("select * from ddl_items");
    release = async () => { await hold.query("rollback"); await hold.end(); };
  } else if (engine === "sqlserver") {
    let unlock: (() => void) | null = null;
    let ready: (() => void) | null = null;
    const held = new Promise<void>((resolve) => { unlock = resolve; });
    const locked = new Promise<void>((resolve) => { ready = resolve; });
    const running = withSqlServerWrite({
      settings: {
        engine: "sqlserver",
        host: "127.0.0.1",
        port: 1433,
        database: "shop",
        user: "sa",
        password: "ClaixLocal_Mssql1!",
        ssl: "require",
        ca: null,
        schema: "dbo",
      },
      policy: { allowPrivate: true, allowMetadata: false },
    }, async (conn) => {
      await conn.exec("BEGIN TRANSACTION");
      await conn.query("SELECT * FROM dbo.ddl_items WITH (TABLOCKX, HOLDLOCK)");
      ready?.();
      await held;
      await conn.exec("ROLLBACK TRANSACTION");
    });
    await locked;
    release = async () => { unlock?.(); await running; };
  }
  const app = testApp(env, dir);
  const started = Date.now();
  try {
    const altered = await app.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "ALTER TABLE ddl_items ADD priority int NULL" : "ALTER TABLE ddl_items ADD COLUMN priority int" });
    assert.equal(altered.body.executed, false, JSON.stringify(altered.body));
    assert.equal(altered.body.code, "ddl_lock_timeout", JSON.stringify(altered.body));
    assert.ok(Date.now() - started < 8_000);
  } finally {
    blocker?.exec("ROLLBACK");
    blocker?.close();
    if (release) await release();
    await app.close();
    await dropItems();
  }
});

test("postgres CREATE INDEX CONCURRENTLY runs outside a transaction", { skip: !live || engine !== "postgres" }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-conc-"));
  writeGuards(dir);
  await seedItems();
  const app = testApp(liveEnv(), dir);
  const db = postgres("postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop", { max: 1, prepare: false, onnotice: () => {} });
  try {
    const created = await app.call("POST", "/check-sql", { sql: "CREATE INDEX CONCURRENTLY ddl_items_name_idx ON ddl_items (name)" });
    assert.equal(created.body.executed, true, JSON.stringify(created.body));
    const valid = await db`select indisvalid from pg_index ix join pg_class i on i.oid = ix.indexrelid where i.relname = 'ddl_items_name_idx'`;
    assert.equal(valid[0]?.indisvalid, true);
    const shown = await app.callAdmin("GET", `/rollback/${created.body.rollback_id}`);
    assert.equal(shown.body.non_transactional_ddl, true);
  } finally {
    await db.unsafe("drop index if exists ddl_items_name_idx");
    await db.end({ timeout: 1 });
    await app.close();
    await dropItems();
  }
});

test("approval redeem executes DDL and schema drift aborts", { skip: engine !== "sqlite" && !live }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-appr-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", "items-alter.yaml"), `
operation: alter
rollback: true
execute_on_allow: true
rules:
  - title: Alter items
    applies_to: ddl_items
    actions: [add_column]
    needs_approval_when: { op: lit, type: boolean, value: true }
    needs_approval_message: A person must approve this column.
`);
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\n");
  let file = "";
  const env = engine === "sqlite"
    ? (() => {
      file = path.join(dir, "app.sqlite");
      const db = new DatabaseSync(file);
      db.exec("create table ddl_items (id integer primary key, name text not null);");
      db.close();
      return sqliteEnv(file);
    })()
    : liveEnv();
  if (engine !== "sqlite") await seedItems();
  const app = testApp(env, dir);
  try {
    const pending = await app.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "ALTER TABLE ddl_items ADD priority int NULL" : "ALTER TABLE ddl_items ADD COLUMN priority int" });
    assert.equal(pending.body.needs_approval, true, JSON.stringify(pending.body));
    await app.approve(pending.body.decision_id);
    const redeemed = await app.call("POST", "/check-sql", { decision_id: pending.body.decision_id, sql: engine === "sqlserver" ? "ALTER TABLE ddl_items ADD priority int NULL" : "ALTER TABLE ddl_items ADD COLUMN priority int" });
    assert.equal(redeemed.body.executed, true, JSON.stringify(redeemed.body));
    assert.ok(redeemed.body.rollback_id);
    const pending2 = await app.call("POST", "/check-sql", { sql: engine === "sqlserver" ? "ALTER TABLE ddl_items ADD extra int NULL" : "ALTER TABLE ddl_items ADD COLUMN extra int" });
    await app.approve(pending2.body.decision_id);
    if (engine === "sqlite") {
      const db = new DatabaseSync(file);
      db.exec("alter table ddl_items add column sneaky int");
      db.close();
    } else if (engine === "sqlserver") {
      await admin("ALTER TABLE dbo.ddl_items ADD sneaky int NULL");
    } else {
      await admin("alter table ddl_items add column sneaky int");
    }
    const drifted = await app.call("POST", "/check-sql", { decision_id: pending2.body.decision_id, sql: engine === "sqlserver" ? "ALTER TABLE ddl_items ADD extra int NULL" : "ALTER TABLE ddl_items ADD COLUMN extra int" });
    assert.equal(drifted.body.executed, false, JSON.stringify(drifted.body));
    assert.equal(drifted.body.code, "schema_state_drift", JSON.stringify(drifted.body));
  } finally {
    await app.close();
    await dropItems();
  }
});

test("rls_bridge plus ddl_dsn executes DDL without SET LOCAL ROLE", { skip: !live || engine !== "postgres" }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-rls-"));
  writeGuards(dir);
  writeFileSync(path.join(dir, "rls_bridge.yaml"), "preset: supabase\nrequire_principal: true\n");
  await seedItems();
  const app = testApp({
    CLAIX_DB_ENGINE: "postgres",
    CLAIX_DB_HOST: "127.0.0.1",
    CLAIX_DB_PORT: "5432",
    CLAIX_DB_NAME: "shop",
    CLAIX_DB_USER: "claix_agent",
    CLAIX_DB_PASSWORD: "claix_agent_dev",
    CLAIX_DB_SSL: "disable",
    CLAIX_DDL_DSN: "postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop?sslmode=disable",
  }, dir);
  try {
    const added = await app.call(
      "POST",
      "/check-sql",
      { sql: "ALTER TABLE ddl_items ADD COLUMN priority int" },
      undefined,
      { "x-claix-principal-id": "user-a", "x-claix-agent-id": "support-bot" },
    );
    assert.equal(added.body.executed, true, JSON.stringify(added.body));
    const { findRollback, resolveRollbackRoot } = await import("../src/guard/rollback/store.ts");
    const record = findRollback(resolveRollbackRoot(app.dataDir, ".claix/rollbacks"), added.body.decision_id);
    assert.equal(record?.principal, "user-a");
  } finally {
    await app.close();
    await dropItems();
  }
});
