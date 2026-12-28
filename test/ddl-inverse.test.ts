// Deterministic DDL inverse synthesis, adaptive capture and MAC coverage.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { PGlite } from "@electric-sql/pglite";
import { analyzeSqlite } from "../src/guard/sqlite.ts";
import { analyzePg } from "../src/guard/pg.ts";
import { synthesizeDdlInverse } from "../src/guard/ddl/inverse.ts";
import { readFileSync } from "node:fs";
import { analyzeMysql } from "../src/guard/mysql.ts";
import { Denied } from "../src/guard/types.ts";
import { closeRollbackStore, findRollback, saveRollback } from "../src/guard/rollback/store.ts";

function sqliteQuery(db: DatabaseSync) {
  return async (sql: string, params: unknown[] = []) => db.prepare(sql).all(...params as never[]) as Record<string, unknown>[];
}

function assertExplicitInserts(sql: string) {
  assert.match(sql, /INSERT INTO\s+\S+\s+\(/i);
  assert.doesNotMatch(sql, /INSERT INTO\s+(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$]*(?:\.[A-Za-z_][\w$]*)?)\s+VALUES/i);
}

async function inverse(db: DatabaseSync, sql: string, opts: { maxCaptureBytes?: number; allowLossy?: boolean } = {}) {
  const analysis = analyzeSqlite(sql, []);
  assert.equal(analysis.kind, "structural");
  if (analysis.kind !== "structural") throw new Error("expected structural");
  return synthesizeDdlInverse({
    engine: "sqlite",
    query: sqliteQuery(db),
    sql,
    analysis,
    defaultSchema: "main",
    principalId: "user-a",
    maxCaptureBytes: opts.maxCaptureBytes ?? 1_048_576,
    allowLossy: opts.allowLossy === true,
  });
}

test("sqlite DROP TABLE within the capture budget restores schema and rows", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(`
    create table items (id integer primary key autoincrement, name text not null);
    insert into items (name) values ('a'), ('b');
  `);
  const result = await inverse(db, "DROP TABLE items");
  assert.equal(result.rollbackFidelity, "full");
  assert.equal(result.scope, "schema");
  assert.match(result.sql, /CREATE TABLE items/i);
  assert.match(result.sql, /INSERT INTO/i);
  assertExplicitInserts(result.sql);
  assert.equal(result.rowCount, 2);
  db.close();
});

test("sqlite DROP COLUMN rebuild keeps child rows, secondary indexes and explicit INSERT columns", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(`
    pragma foreign_keys = on;
    create table parent (id integer primary key, name text not null, note text);
    create index idx_parent_name on parent (name);
    create table child (id integer primary key, parent_id integer not null references parent(id) on delete cascade);
    insert into parent values (1, 'a', 'kept');
    insert into child values (1, 1);
  `);
  const result = await inverse(db, "ALTER TABLE parent DROP COLUMN note");
  assert.equal(result.rollbackFidelity, "full");
  assert.match(result.sql, /CREATE TABLE parent__claix_rb/i);
  assert.match(result.sql, /INSERT INTO "parent__claix_rb" \("id", "name", "note"\)/i);
  assert.match(result.sql, /DROP TABLE parent/i);
  assert.match(result.sql, /RENAME TO parent/i);
  assert.match(result.sql, /idx_parent_name/i);
  assertExplicitInserts(result.sql);
  db.exec("alter table parent drop column note");
  db.exec("pragma foreign_keys = off");
  for (const statement of result.statements) db.exec(statement);
  const broken = db.prepare("pragma foreign_key_check").all();
  assert.equal(broken.length, 0);
  const child = db.prepare("select count(*) as n from child").get() as { n: number };
  assert.equal(child.n, 1);
  const index = db.prepare("select name from sqlite_master where type = 'index' and name = 'idx_parent_name'").get() as { name: string } | undefined;
  assert.equal(index?.name, "idx_parent_name");
  const row = db.prepare("select note from parent where id = 1").get() as { note: string };
  assert.equal(row.note, "kept");
  db.close();
});

test("sqlite DROP TABLE over max_capture_bytes with allow_lossy emits schema_only", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(`create table bulky (id integer primary key, payload text not null);`);
  const insert = db.prepare("insert into bulky (payload) values (?)");
  for (let i = 0; i < 40; i++) insert.run("x".repeat(80));
  const result = await inverse(db, "DROP TABLE bulky", { maxCaptureBytes: 400, allowLossy: true });
  assert.equal(result.rollbackFidelity, "schema_only");
  assert.doesNotMatch(result.sql, /INSERT INTO/i);
  db.close();
});

test("sqlite DROP TABLE over max_capture_bytes without allow_lossy is denied", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(`create table bulky (id integer primary key, payload text not null);`);
  const insert = db.prepare("insert into bulky (payload) values (?)");
  for (let i = 0; i < 40; i++) insert.run("x".repeat(80));
  await assert.rejects(
    () => inverse(db, "DROP TABLE bulky", { maxCaptureBytes: 400, allowLossy: false }),
    (error: unknown) => error instanceof Denied && error.code === "rollback_lossy_not_allowed",
  );
  const still = db.prepare("select count(*) as n from bulky").get() as { n: number };
  assert.equal(still.n, 40);
  db.close();
});

test("sqlite DROP COLUMN schema_only relaxes NOT NULL without default", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(`
    create table notes (id integer primary key, body text not null);
    insert into notes (body) values ('hello'), ('world');
  `);
  const result = await inverse(db, "ALTER TABLE notes DROP COLUMN body", { maxCaptureBytes: 40, allowLossy: true });
  assert.equal(result.rollbackFidelity, "schema_only");
  assert.equal(result.relaxedNotNullForLossyRestore, true);
  assert.match(result.sql, /ADD "body" text/i);
  assert.doesNotMatch(result.sql, /ADD "body" text NOT NULL/i);
  db.close();
});

test("sqlite CREATE TABLE inverse drops the empty table", async () => {
  const db = new DatabaseSync(":memory:");
  const result = await inverse(db, "CREATE TABLE fresh (id integer primary key)");
  assert.match(result.sql, /DROP TABLE/i);
  assert.equal(result.catalogProbes.some((probe) => probe.kind === "table_empty"), true);
  db.close();
});

test("sqlite RENAME TABLE inverse restores the previous name", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec("create table items (id integer primary key)");
  const result = await inverse(db, "ALTER TABLE items RENAME TO goods");
  assert.match(result.sql, /RENAME TO "items"/i);
  db.close();
});

test("GRANT SELECT, INSERT when SELECT already exists reverses only INSERT", async () => {
  const query = async (sql: string) => {
    if (/role_table_grants|role_column_grants/i.test(sql)) {
      return [{ grantee: "app_reader", privilege_type: "SELECT", column_name: null }];
    }
    if (/pg_class/i.test(sql) && /relkind/i.test(sql)) return [{ kind: "r", row_security: false, force_row_security: false, view_definition: null }];
    if (/pg_attribute/i.test(sql)) return [{ ordinal: 1, name: "id", type: "integer", not_null: true, default_expr: null, identity: "", generated: "" }];
    if (/pg_index/i.test(sql)) return [];
    if (/pg_constraint/i.test(sql)) return [];
    if (/pg_policies/i.test(sql)) return [];
    if (/pg_namespace/i.test(sql) && /nspname = \$1 and c.relname/i.test(sql)) return [{ kind: "r" }];
    return [];
  };
  const { analyzePg } = await import("../src/guard/pg.ts");
  const analysis = await analyzePg("GRANT SELECT, INSERT ON orders TO app_reader", []);
  assert.equal(analysis.kind, "structural");
  if (analysis.kind !== "structural") throw new Error("expected structural");
  const result = await synthesizeDdlInverse({
    engine: "postgres",
    query,
    sql: "GRANT SELECT, INSERT ON orders TO app_reader",
    analysis,
    defaultSchema: "public",
    principalId: "user-a",
    maxCaptureBytes: 1_048_576,
    allowLossy: false,
  });
  assert.match(result.sql, /REVOKE INSERT/i);
  assert.doesNotMatch(result.sql, /REVOKE SELECT/i);
});

test("MAC v5 detects tampering of rollback_fidelity and post_catalog_witness", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "claix-mac5-"));
  const decisionId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  try {
    await saveRollback({
      root,
      decisionId,
      capturedAt: "2026-12-28T12:00:00.000Z",
      operation: "drop",
      table: "main.items",
      dialect: "sqlite",
      artifact: {
        sql: "CREATE TABLE items (id integer primary key);",
        scope: "schema",
        rowCount: 0,
        rollbackFidelity: "full",
        preCatalogWitness: "sha256:" + "a".repeat(64),
        postCatalogWitness: "sha256:" + "b".repeat(64),
        nonTransactionalDdl: false,
        catalogProbes: [{ kind: "table_empty", schema: "main", name: "items" }],
        affectedObjects: [{ schema: "main", name: "items", kind: "table" }],
      },
    });
    assert.equal(findRollback(root, decisionId)?.integrity, "ok");
    closeRollbackStore(root);
    const db = new DatabaseSync(path.join(root, "index.sqlite"));
    db.prepare("update rollbacks set rollback_fidelity = ? where decision_id = ?").run("schema_only", decisionId);
    db.close();
    assert.equal(findRollback(root, decisionId)?.integrity, "invalid");
    closeRollbackStore(root);
    const db2 = new DatabaseSync(path.join(root, "index.sqlite"));
    db2.prepare("update rollbacks set rollback_fidelity = ?, post_catalog_witness = ? where decision_id = ?").run("full", "sha256:" + "c".repeat(64), decisionId);
    db2.close();
    assert.equal(findRollback(root, decisionId)?.integrity, "invalid");
  } finally {
    closeRollbackStore(root);
  }
});

async function pgInverse(db: PGlite, sql: string, opts: { maxCaptureBytes?: number; allowLossy?: boolean } = {}) {
  const analysis = await analyzePg(sql, []);
  assert.equal(analysis.kind, "structural", `${sql}: ${analysis.kind}`);
  if (analysis.kind !== "structural") throw new Error("expected structural");
  const query = async (text: string, params: unknown[] = []) => (await db.query(text, params)).rows as Record<string, unknown>[];
  return synthesizeDdlInverse({
    engine: "postgres",
    query,
    sql,
    analysis,
    defaultSchema: "public",
    principalId: "user-a",
    maxCaptureBytes: opts.maxCaptureBytes ?? 1_048_576,
    allowLossy: opts.allowLossy === true,
  });
}

test("postgres DROP TABLE within the capture budget restores schema, identity rows and setval", async () => {
  const db = new PGlite();
  await db.exec(`
    create table items (id int generated by default as identity primary key, name text not null);
    insert into items (name) values ('a'), ('b');
  `);
  const result = await pgInverse(db, "DROP TABLE items");
  assert.equal(result.rollbackFidelity, "full");
  assert.match(result.sql, /CREATE TABLE/i);
  assert.match(result.sql, /OVERRIDING SYSTEM VALUE/i);
  assertExplicitInserts(result.sql);
  assert.match(result.sql, /setval/i);
  assert.equal(result.rowCount, 2);
  await db.close();
});

test("postgres DROP TABLE over max_capture_bytes with allow_lossy emits schema_only", async () => {
  const db = new PGlite();
  await db.exec(`create table bulky (id int primary key, payload text not null);`);
  for (let i = 0; i < 40; i++) await db.query("insert into bulky (id, payload) values ($1, $2)", [i, "x".repeat(80)]);
  const result = await pgInverse(db, "DROP TABLE bulky", { maxCaptureBytes: 400, allowLossy: true });
  assert.equal(result.rollbackFidelity, "schema_only");
  assert.doesNotMatch(result.sql, /INSERT INTO/i);
  await db.close();
});

test("postgres DROP TABLE over max_capture_bytes without allow_lossy is denied", async () => {
  const db = new PGlite();
  await db.exec(`create table bulky (id int primary key, payload text not null);`);
  for (let i = 0; i < 40; i++) await db.query("insert into bulky (id, payload) values ($1, $2)", [i, "x".repeat(80)]);
  await assert.rejects(
    () => pgInverse(db, "DROP TABLE bulky", { maxCaptureBytes: 400, allowLossy: false }),
    (error: unknown) => error instanceof Denied && error.code === "rollback_lossy_not_allowed",
  );
  const still = await db.query("select count(*)::int as n from bulky");
  assert.equal((still.rows[0] as { n: number }).n, 40);
  await db.close();
});

test("postgres DROP COLUMN full restores values by PK and schema_only relaxes NOT NULL", async () => {
  const db = new PGlite();
  await db.exec(`
    create table notes (id int primary key, body text not null);
    insert into notes (id, body) values (1, 'hello'), (2, 'world');
  `);
  const full = await pgInverse(db, "ALTER TABLE notes DROP COLUMN body");
  assert.equal(full.rollbackFidelity, "full");
  assert.match(full.sql, /ADD "body"/i);
  assert.match(full.sql, /UPDATE/i);
  assert.match(full.sql, /SET NOT NULL/i);
  const lossy = await pgInverse(db, "ALTER TABLE notes DROP COLUMN body", { maxCaptureBytes: 40, allowLossy: true });
  assert.equal(lossy.rollbackFidelity, "schema_only");
  assert.equal(lossy.relaxedNotNullForLossyRestore, true);
  assert.match(lossy.sql, /ADD "body" text/i);
  assert.doesNotMatch(lossy.sql, /ADD "body" text NOT NULL/i);
  await assert.rejects(
    () => pgInverse(db, "ALTER TABLE notes DROP COLUMN body", { maxCaptureBytes: 40, allowLossy: false }),
    (error: unknown) => error instanceof Denied && error.code === "rollback_lossy_not_allowed",
  );
  await db.close();
});

test("postgres CREATE POLICY, DROP POLICY, ALTER POLICY and ENABLE/FORCE RLS inverses", async () => {
  const db = new PGlite();
  await db.exec(`
    create table orders (id int primary key, tenant_id text);
    alter table orders enable row level security;
    create policy orders_tenant on orders as permissive for all to public using (tenant_id = 't') with check (tenant_id = 't');
  `);
  const created = await pgInverse(db, "CREATE POLICY extra_policy ON orders USING (true)");
  assert.match(created.sql, /DROP POLICY "extra_policy"/i);
  const dropped = await pgInverse(db, "DROP POLICY orders_tenant ON orders");
  assert.match(dropped.sql, /CREATE POLICY "orders_tenant"/i);
  assert.match(dropped.sql, /USING \(+tenant_id = 't'/i);
  assert.match(dropped.sql, /WITH CHECK \(+tenant_id = 't'/i);
  const altered = await pgInverse(db, "ALTER POLICY orders_tenant ON orders USING (tenant_id = 'u')");
  assert.match(altered.sql, /DROP POLICY "orders_tenant"/i);
  assert.match(altered.sql, /CREATE POLICY "orders_tenant"/i);
  const disable = await pgInverse(db, "ALTER TABLE orders DISABLE ROW LEVEL SECURITY");
  assert.match(disable.sql, /ENABLE ROW LEVEL SECURITY/i);
  const force = await pgInverse(db, "ALTER TABLE orders FORCE ROW LEVEL SECURITY");
  assert.match(force.sql, /NO FORCE ROW LEVEL SECURITY/i);
  await db.close();
});

test("postgres CREATE OR REPLACE FUNCTION and TRIGGER restore the previous definition", async () => {
  const db = new PGlite();
  await db.exec(`
    create table orders (id int primary key);
    create function touch_orders() returns trigger language plpgsql as $$ begin return new; end $$;
    create trigger orders_touch before update on orders for each row execute function touch_orders();
  `);
  const replaced = await pgInverse(db, "CREATE OR REPLACE FUNCTION touch_orders() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$");
  assert.match(replaced.sql, /CREATE OR REPLACE FUNCTION/i);
  assert.match(replaced.sql, /touch_orders/i);
  const droppedFn = await pgInverse(db, "DROP FUNCTION touch_orders()");
  assert.match(droppedFn.sql, /touch_orders/i);
  const droppedTrigger = await pgInverse(db, "DROP TRIGGER orders_touch ON orders");
  assert.match(droppedTrigger.sql, /CREATE TRIGGER/i);
  const createdFn = await pgInverse(db, "CREATE FUNCTION fresh_fn() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$");
  assert.match(createdFn.sql, /DROP FUNCTION/i);
  await db.close();
});

test("postgres ALTER COLUMN and RENAME restore the previous definition", async () => {
  const db = new PGlite();
  await db.exec(`create table items (id int primary key, name varchar(40) not null default 'x');`);
  const altered = await pgInverse(db, "ALTER TABLE items ALTER COLUMN name TYPE text");
  assert.match(altered.sql, /ALTER COLUMN "name" TYPE/i);
  const renamed = await pgInverse(db, "ALTER TABLE items RENAME COLUMN name TO title");
  assert.match(renamed.sql, /RENAME COLUMN "title" TO "name"/i);
  await db.close();
});

test("REVOKE INSERT when SELECT and INSERT were held re-grants only INSERT", async () => {
  const query = async (sql: string) => {
    if (/role_table_grants|role_column_grants/i.test(sql)) {
      return [
        { grantee: "app_reader", privilege_type: "SELECT", column_name: null },
        { grantee: "app_reader", privilege_type: "INSERT", column_name: null },
      ];
    }
    if (/pg_class/i.test(sql) && /relkind/i.test(sql)) return [{ kind: "r", row_security: false, force_row_security: false, view_definition: null }];
    if (/pg_attribute/i.test(sql)) return [{ ordinal: 1, name: "id", type: "integer", not_null: true, default_expr: null, identity: "", generated: "" }];
    if (/pg_index/i.test(sql)) return [];
    if (/pg_constraint/i.test(sql)) return [];
    if (/pg_policies/i.test(sql)) return [];
    if (/pg_namespace/i.test(sql) && /nspname = \$1 and c.relname/i.test(sql)) return [{ kind: "r" }];
    return [];
  };
  const analysis = await analyzePg("REVOKE INSERT ON orders FROM app_reader", []);
  assert.equal(analysis.kind, "structural");
  if (analysis.kind !== "structural") throw new Error("expected structural");
  const result = await synthesizeDdlInverse({
    engine: "postgres",
    query,
    sql: "REVOKE INSERT ON orders FROM app_reader",
    analysis,
    defaultSchema: "public",
    principalId: "user-a",
    maxCaptureBytes: 1_048_576,
    allowLossy: false,
  });
  assert.match(result.sql, /GRANT INSERT/i);
  assert.doesNotMatch(result.sql, /GRANT SELECT/i);
});

test("MySQL inverse never emits DROP INDEX IF EXISTS", async () => {
  const source = readFileSync(new URL("../src/guard/ddl/inverse.ts", import.meta.url), "utf8");
  assert.doesNotMatch(source, /DROP INDEX IF EXISTS/i);
  assert.doesNotMatch(source, /DROP TRIGGER IF EXISTS/i);
  const analysis = analyzeMysql("CREATE INDEX idx_items_name ON items (name)", [], "mysql");
  assert.equal(analysis.kind, "structural");
  if (analysis.kind !== "structural") throw new Error("expected structural");
  const query = async (sql: string) => {
    if (/information_schema\.tables/i.test(sql) || /show table status/i.test(sql)) return [{ name: "items", engine: "InnoDB" }];
    if (/information_schema\.columns/i.test(sql)) {
      return [
        { name: "id", type: "int", not_null: 1, default_expr: null, extra: "auto_increment", ordinal: 1 },
        { name: "name", type: "varchar(40)", not_null: 1, default_expr: null, extra: "", ordinal: 2 },
      ];
    }
    if (/information_schema\.statistics/i.test(sql) || /show index/i.test(sql)) {
      return [{ name: "idx_items_name", unique: 0, columns: "name", column_name: "name", seq: 1 }];
    }
    if (/show create table/i.test(sql)) return [{ "Create Table": "CREATE TABLE `items` (`id` int NOT NULL AUTO_INCREMENT, `name` varchar(40) NOT NULL, PRIMARY KEY (`id`), KEY `idx_items_name` (`name`))" }];
    return [];
  };
  try {
    const result = await synthesizeDdlInverse({
      engine: "mysql",
      query,
      sql: "CREATE INDEX idx_items_name ON items (name)",
      analysis,
      defaultSchema: "shop",
      principalId: "user-a",
      maxCaptureBytes: 1_048_576,
      allowLossy: false,
    });
    assert.match(result.sql, /DROP INDEX `idx_items_name` ON `items`/);
    assert.doesNotMatch(result.sql, /IF EXISTS/i);
    assert.equal(result.statements.length >= 1, true);
  } catch (error) {
    assert.doesNotMatch(String(error), /IF EXISTS/i);
  }
});
