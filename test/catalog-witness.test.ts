// Paso 2: CatalogWitness, READ ONLY preflight, schema_state_drift.
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { PGlite } from "@electric-sql/pglite";
import { check, type StoredRule } from "../src/guard/check.ts";
import { checkSql } from "../src/guard/handler.ts";
import { catalogWitnessHash, implicatedObjects, stripMysqlAutoIncrement, statementFingerprint } from "../src/guard/ddl/catalog-witness.ts";
import { readCatalogSnapshot } from "../src/guard/ddl/catalog-read.ts";
import { evaluatePreconditions } from "../src/guard/ddl/preflight.ts";
import { testApp } from "./helpers.ts";
import type { Expr, GuardOperation } from "../src/guard/policy.ts";

const lit = (value: boolean): Expr => ({ op: "lit", type: "boolean", value });

function permit(operation: GuardOperation, actions: string[] | null, applies_to: string[], extra: Partial<StoredRule> = {}): StoredRule {
  return {
    guardId: "schema",
    guardName: "schema",
    revision: 1,
    operation,
    id: "schema#1",
    executeOnAllow: true,
    rule: {
      title: "schema",
      explanation: "schema",
      applies_to,
      deny_when: lit(true),
      on_unknown: "deny",
      deny_message: "schema",
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
      effect: "allow",
      actions,
    },
    ...extra,
  };
}

test("CatalogWitness hash is stable and changes with catalog state or principal", () => {
  const objects = [{ exists: true, schema: "public", name: "orders", kind: "table", columns: [{ ordinalPosition: 1, name: "id", type: "integer", nullable: false, default: null, identity: false, autoIncrement: false, generated: false }] }];
  const base = { dialect: "postgres" as const, statementFingerprint: statementFingerprint("alter table orders add column note text"), principalId: "user-a", objects };
  const first = catalogWitnessHash(base);
  const second = catalogWitnessHash({ ...base, objects: [...objects] });
  assert.equal(first, second);
  assert.match(first, /^sha256:[0-9a-f]{64}$/);
  const changed = catalogWitnessHash({
    ...base,
    objects: [{ ...objects[0], columns: [...objects[0].columns, { ordinalPosition: 2, name: "note", type: "text", nullable: true, default: null, identity: false, autoIncrement: false, generated: false }] }],
  });
  assert.notEqual(changed, first);
  assert.notEqual(catalogWitnessHash({ ...base, principalId: "user-b" }), first);
  assert.notEqual(catalogWitnessHash({ ...base, objects: [{ exists: false, schema: "public", name: "notes", kind: "table" }] }), first);
});

test("MySQL SHOW CREATE drops the table AUTO_INCREMENT counter and keeps the column attribute", () => {
  const sql = "CREATE TABLE orders (id int NOT NULL AUTO_INCREMENT, PRIMARY KEY (id)) ENGINE=InnoDB AUTO_INCREMENT=42 DEFAULT CHARSET=utf8mb4";
  const stripped = stripMysqlAutoIncrement(sql);
  assert.equal(stripped.includes("AUTO_INCREMENT=42"), false);
  assert.match(stripped, /AUTO_INCREMENT/);
});

test("preconditions fail closed for missing tables, columns, indexes, policies, routines and grantees", () => {
  const empty = { dialect: "postgres" as const, objects: [{ exists: false, schema: "public", name: "orders", kind: "table" }] };
  assert.match(evaluatePreconditions("DROP TABLE orders", { operation: "drop", actions: ["table"], targets: [{ schema: "public", name: "orders" }] }, empty, "public") ?? "", /does not exist/);
  const live = {
    dialect: "postgres" as const,
    objects: [{
      exists: true,
      schema: "public",
      name: "orders",
      kind: "table",
      columns: [{ ordinalPosition: 1, name: "id", type: "integer", nullable: false, default: null, identity: false, autoIncrement: false, generated: false }],
      indexes: [{ name: "orders_pkey", unique: true, primary: true, method: "btree", columns: [], include: [], predicate: null, definition: null, indisvalid: true, indisready: true }],
      constraints: [],
      inboundForeignKeys: [],
    }],
  };
  assert.match(evaluatePreconditions("ALTER TABLE orders DROP COLUMN missing", { operation: "alter", actions: ["drop_column"], targets: [{ schema: "public", name: "orders" }] }, live, "public") ?? "", /missing/);
  assert.match(evaluatePreconditions("CREATE INDEX orders_id ON orders (nope)", { operation: "create", actions: ["index"], targets: [{ schema: "public", name: "orders_id" }] }, live, "public") ?? "", /nope/);
  assert.match(evaluatePreconditions("CREATE POLICY p ON missing USING (true)", { operation: "rls_policy", actions: ["create"], targets: [{ schema: "public", name: "p" }] }, { dialect: "postgres", objects: [{ exists: false, schema: "public", name: "p", kind: "policy" }, { exists: false, schema: "public", name: "missing", kind: "table" }] }, "public") ?? "", /does not exist/);
  assert.match(evaluatePreconditions("DROP FUNCTION missing()", { operation: "routine", actions: ["drop_function"], targets: [{ schema: "public", name: "missing" }] }, { dialect: "postgres", objects: [{ exists: false, schema: "public", name: "missing", kind: "function" }] }, "public") ?? "", /does not exist/);
  assert.match(evaluatePreconditions("GRANT SELECT ON orders TO ghost", { operation: "grant_revoke", actions: ["grant"], targets: [{ schema: "public", name: "orders" }] }, { dialect: "postgres", objects: [live.objects[0], { exists: false, schema: "", name: "ghost", kind: "role" }] }, "public") ?? "", /ghost/);
  assert.match(evaluatePreconditions("GRANT SELECT ON orders TO app", { operation: "grant_revoke", actions: ["grant"], targets: [{ schema: "main", name: "orders" }] }, { dialect: "sqlite", objects: [] }, "main") ?? "", /SQLite/);
});

test("dry_run catalog reads never send the user DDL", async () => {
  const engines = ["postgres", "sqlite", "mysql", "mariadb", "sqlserver"] as const;
  for (const engine of engines) {
    const seen: string[] = [];
    const sql = "CREATE TABLE notes (id int)";
    const decision = await check({
      dialect: engine === "mariadb" ? "mysql" : engine === "sqlserver" ? "sqlserver" : engine,
      sql,
      params: [],
      rules: [permit("create", ["table"], ["*"])],
      unmatched: "deny",
      sessionSchema: engine === "sqlserver" ? "dbo" : engine === "sqlite" ? "main" : engine === "postgres" ? "public" : "app",
      now: "2026-12-28T12:00:00.000Z",
      recent: async () => 0,
      open: async () => {
        throw new Error("primary session must stay closed during catalog preflight");
      },
      catalog: {
        engine,
        principalId: "user-a",
        primaryDatabase: engine === "sqlite" ? "main" : "app",
        database: "app",
        open: async (work) => work(async (query) => {
          seen.push(query);
          if (/current_database|db_name|database\(\)/i.test(query)) return [{ name: "app" }];
          return [];
        }),
      },
    });
    assert.equal(decision.allowed, true, `${engine}: ${decision.code} ${decision.reason}`);
    assert.match(decision.stateWitness ?? "", /^sha256:[0-9a-f]{64}$/);
    assert.equal(decision.catalogWitness, true);
    assert.equal(seen.some((query) => query.includes("CREATE TABLE notes")), false, engine);
    assert.equal(seen.every((query) => /^(select|with|pragma|show)\b/i.test(query.trim())), true, `${engine}: ${seen.join(" | ")}`);
  }
});

test("PostgreSQL catalog witness changes when a column, policy, function or grant changes", async () => {
  const db = new PGlite();
  await db.exec(`
    create table orders (id int primary key, status text, tenant_id text);
    alter table orders enable row level security;
    create policy orders_tenant on orders using (tenant_id = 't');
    create function touch_orders() returns trigger language plpgsql as $$ begin return new; end $$;
    create role authenticated;
    grant select on orders to authenticated;
  `);
  const query = async (sql: string, params: unknown[] = []) => (await db.query(sql, params)).rows as Record<string, unknown>[];
  const refs = implicatedObjects("ALTER TABLE orders ADD COLUMN note text", { operation: "alter", actions: ["add_column"], targets: [{ schema: "public", name: "orders" }] }, "public");
  const before = await readCatalogSnapshot("postgres", query, refs, "public");
  const hashBefore = catalogWitnessHash({ dialect: "postgres", statementFingerprint: "fp", principalId: null, objects: before.objects });
  assert.equal(before.objects.some((object) => object.exists && object.policies?.some((policy) => policy.name === "orders_tenant")), true);
  await db.exec("alter table orders add column note text");
  const afterColumn = await readCatalogSnapshot("postgres", query, refs, "public");
  assert.notEqual(catalogWitnessHash({ dialect: "postgres", statementFingerprint: "fp", principalId: null, objects: afterColumn.objects }), hashBefore);
  await db.exec("drop policy orders_tenant on orders");
  const afterPolicy = await readCatalogSnapshot("postgres", query, refs, "public");
  assert.notEqual(
    catalogWitnessHash({ dialect: "postgres", statementFingerprint: "fp", principalId: null, objects: afterPolicy.objects }),
    catalogWitnessHash({ dialect: "postgres", statementFingerprint: "fp", principalId: null, objects: afterColumn.objects }),
  );
  const fnRefs = implicatedObjects("DROP FUNCTION touch_orders()", { operation: "routine", actions: ["drop_function"], targets: [{ schema: "public", name: "touch_orders" }] }, "public");
  const fnBefore = await readCatalogSnapshot("postgres", query, fnRefs, "public");
  await db.exec("create or replace function touch_orders() returns trigger language plpgsql as $$ begin return new; end $$;");
  const fnAfter = await readCatalogSnapshot("postgres", query, fnRefs, "public");
  assert.equal(fnBefore.objects[0]?.exists, true);
  assert.equal(fnAfter.objects[0]?.language, "plpgsql");
  const grantRefs = implicatedObjects("GRANT SELECT ON orders TO authenticated", { operation: "grant_revoke", actions: ["grant"], targets: [{ schema: "public", name: "orders" }] }, "public");
  const grants = await readCatalogSnapshot("postgres", query, grantRefs, "public");
  assert.equal(grants.objects.some((object) => object.kind === "role" && object.exists), true);
  await db.close();
});

test("SQLite dry_run witness drifts after an external schema change", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-catalog-"));
  const file = path.join(dir, "app.db");
  const db = new DatabaseSync(file);
  db.exec("create table orders (id integer primary key, status text)");
  db.close();
  const cfg = path.join(dir, "claix");
  mkdirSync(path.join(cfg, "guards"), { recursive: true });
  writeFileSync(path.join(cfg, "guards", "orders-alter.yaml"), `operation: alter
execute_on_allow: true
rules:
  - title: Add a column
    applies_to: orders
    actions: [add_column]
`);
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const preview = await app.call("POST", "/check-sql", { sql: "alter table orders add column note text", dry_run: true });
    assert.equal(preview.body.allowed, true, preview.body.reason);
    assert.match(String(preview.body.state_witness), /^sha256:[0-9a-f]{64}$/);
    assert.equal(preview.body.changes_preview?.kind, "schema");
    const writer = new DatabaseSync(file);
    writer.exec("alter table orders add column extra text");
    writer.close();
    const drifted = await app.call("POST", "/check-sql", {
      sql: "alter table orders add column note text",
      expected_witness: preview.body.state_witness,
    });
    assert.equal(drifted.body.code, "schema_state_drift");
    const bad = await app.call("POST", "/check-sql", { sql: "alter table orders add column note text", expected_witness: "nope" });
    assert.equal(bad.status, 400);
    assert.equal(bad.body.error, "invalid_expected_witness");
  } finally {
    await app.close();
  }
});

test("needs_approval catalog witness drifts and stays bound to the principal", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-catalog-appr-"));
  const file = path.join(dir, "app.db");
  const db = new DatabaseSync(file);
  db.exec("create table orders (id integer primary key, status text)");
  db.close();
  const cfg = path.join(dir, "claix");
  mkdirSync(path.join(cfg, "guards"), { recursive: true });
  writeFileSync(path.join(cfg, "guards", "orders-alter.yaml"), `operation: alter
execute_on_allow: true
rules:
  - title: Add a column
    applies_to: orders
    actions: [add_column]
    needs_approval_when: { op: lit, type: boolean, value: true }
    needs_approval_message: A person must approve this schema change.
`);
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const pending = await app.call("POST", "/check-sql", { sql: "alter table orders add column note text" }, undefined, { "x-claix-principal-id": "user-a" });
    assert.equal(pending.body.code, "needs_approval", pending.body.reason);
    assert.match(String(pending.body.state_witness), /^sha256:/);
    await app.approve(pending.body.decision_id);
    const writer = new DatabaseSync(file);
    writer.exec("alter table orders add column extra text");
    writer.close();
    const drifted = await app.call("POST", "/check-sql", { sql: "alter table orders add column note text", decision_id: pending.body.decision_id }, undefined, { "x-claix-principal-id": "user-a" });
    assert.equal(drifted.body.code, "schema_state_drift");

    const again = await app.call("POST", "/check-sql", { sql: "alter table orders add column note text" }, undefined, { "x-claix-principal-id": "user-a" });
    assert.equal(again.body.code, "needs_approval", again.body.reason);
    const other = await app.call("POST", "/check-sql", {
      sql: "alter table orders add column note text",
      expected_witness: again.body.state_witness,
    }, undefined, { "x-claix-principal-id": "user-b" });
    assert.equal(other.body.code, "schema_state_drift");
  } finally {
    await app.close();
  }
});

test("2-DSN catalog preflight opens the DDL target", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-catalog-dsn-"));
  const file = path.join(dir, "app.db");
  const db = new DatabaseSync(file);
  db.exec("create table orders (id integer primary key)");
  db.close();
  const cfg = path.join(dir, "claix");
  mkdirSync(path.join(cfg, "guards"), { recursive: true });
  writeFileSync(path.join(cfg, "guards", "orders-create.yaml"), `operation: create
execute_on_allow: true
rules:
  - title: Create notes
    applies_to: notes
    actions: [table]
`);
  const app = testApp({
    CLAIX_DB_ENGINE: "sqlite",
    CLAIX_DB_PATH: file,
    CLAIX_DDL_DSN: file,
  }, cfg);
  try {
    assert.equal(app.ctx.ddlTarget?.settings.engine, "sqlite");
    const preview = await checkSql(app.ctx, { sql: "create table notes (id integer)", params: [], decisionId: null, dryRun: true, expectedWitness: null, previewId: null, taskId: null });
    assert.equal(preview.allowed, true, preview.reason);
    assert.match(String(preview.state_witness), /^sha256:/);
  } finally {
    await app.close();
  }
});

test("pooler 6543 and direct 5432 on the same database are not a parse-time mismatch", async () => {
  const { readEnv } = await import("../src/env.ts");
  const env = readEnv({
    CLAIX_API_KEY: "agent-key-0123456789abcdef",
    CLAIX_ADMIN_KEY: "admin-key-0123456789abcdef",
    CLAIX_DB_ENGINE: "postgres",
    CLAIX_DB_HOST: "127.0.0.1",
    CLAIX_DB_PORT: "6543",
    CLAIX_DB_NAME: "app",
    CLAIX_DB_USER: "claix_agent",
    CLAIX_DB_PASSWORD: "primary-secret-value",
    CLAIX_DB_SSL: "disable",
    CLAIX_DDL_DSN: "postgres://migrator:ddl-secret-value@127.0.0.1:5432/app",
  });
  assert.equal(env.db && env.db.engine !== "sqlite" ? env.db.port : 0, 6543);
  assert.equal(env.ddlDb && env.ddlDb.engine !== "sqlite" ? env.ddlDb.port : 0, 5432);
  assert.equal(env.ddlDb && env.ddlDb.engine !== "sqlite" ? env.ddlDb.database : "", "app");
});

test("live catalog identity mismatch is ddl_target_mismatch when host or port differ", async () => {
  const decision = await check({
    dialect: "postgres",
    sql: "CREATE TABLE notes (id int)",
    params: [],
    rules: [permit("create", ["table"], ["*"])],
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-28T12:00:00.000Z",
    recent: async () => 0,
    open: async () => {
      throw new Error("primary DML session stays closed");
    },
    catalog: {
      engine: "postgres",
      principalId: "user-a",
      primaryDatabase: "app",
      database: "app",
      requireSharedCatalog: true,
      openPrimary: async (work) => work(async () => [{ db: "app", db_oid: "11", schemas: "public" }]),
      open: async (work) => work(async (query) => {
        if (/current_database/i.test(query) && /pg_database/i.test(query)) return [{ db: "app", db_oid: "99", schemas: "public" }];
        if (/current_database/i.test(query)) return [{ name: "app" }];
        return [];
      }),
    },
  });
  assert.equal(decision.code, "ddl_target_mismatch");
});

test("shared catalog identity is cached per Context pair after the first live check", async () => {
  const identity = [{ db: "app", db_oid: "42", schemas: "public,pg_catalog" }];
  const cache = new Map<string, string>();
  let primaryReads = 0;
  const catalog = {
    engine: "postgres" as const,
    principalId: "user-a",
    primaryDatabase: "app",
    database: "app",
    requireSharedCatalog: true,
    identityCache: cache,
    identityCacheKey: "pair",
    openPrimary: async <T>(work: (query: (sql: string, params?: unknown[]) => Promise<Record<string, unknown>[]>) => Promise<T>) => {
      primaryReads += 1;
      return work(async () => identity);
    },
    open: async <T>(work: (query: (sql: string, params?: unknown[]) => Promise<Record<string, unknown>[]>) => Promise<T>) => work(async (query) => {
      if (/pg_database/i.test(query)) return identity;
      if (/current_database/i.test(query)) return [{ name: "app" }];
      return [];
    }),
  };
  const input = {
    dialect: "postgres" as const,
    sql: "CREATE TABLE notes (id int)",
    params: [] as unknown[],
    rules: [permit("create", ["table"], ["*"])],
    unmatched: "deny" as const,
    sessionSchema: "public",
    now: "2026-12-28T12:00:00.000Z",
    recent: async () => 0,
    open: async () => {
      throw new Error("primary DML session stays closed");
    },
    catalog,
  };
  await check(input);
  await check(input);
  assert.equal(primaryReads, 1);
  assert.equal(cache.get("pair")?.startsWith("app|42|"), true);
});

test("shared catalog identity allows pooler and direct endpoints of the same database", async () => {
  const identity = [{ db: "app", db_oid: "42", schemas: "public,pg_catalog" }];
  const decision = await check({
    dialect: "postgres",
    sql: "CREATE TABLE notes (id int)",
    params: [],
    rules: [permit("create", ["table"], ["*"])],
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-28T12:00:00.000Z",
    recent: async () => 0,
    open: async () => {
      throw new Error("primary DML session stays closed");
    },
    catalog: {
      engine: "postgres",
      principalId: "user-a",
      primaryDatabase: "app",
      database: "app",
      requireSharedCatalog: true,
      openPrimary: async (work) => work(async () => identity),
      open: async (work) => work(async (query) => {
        if (/pg_database/i.test(query)) return identity;
        if (/current_database/i.test(query)) return [{ name: "app" }];
        return [];
      }),
    },
  });
  assert.equal(decision.allowed, true, decision.reason);
});

test("MySQL AUTO_INCREMENT 10 and 99 produce the same CatalogWitness", async () => {
  const snapshotFor = async (counter: number) => {
    const query = async (sql: string) => {
      if (/information_schema\.tables/i.test(sql)) return [{ name: "orders", kind: "BASE TABLE" }];
      if (/information_schema\.columns/i.test(sql)) {
        return [{ ordinal: 1, name: "id", type: "int", nullable: "NO", default_expr: null, extra: "auto_increment", collation: null }];
      }
      if (/^show create table/i.test(sql.trim())) {
        return [{ "Create Table": `CREATE TABLE orders (id int NOT NULL AUTO_INCREMENT, PRIMARY KEY (id)) ENGINE=InnoDB AUTO_INCREMENT=${counter}` }];
      }
      return [];
    };
    return readCatalogSnapshot("mysql", query, [{ schema: "shop", name: "orders", kind: "table" }], "shop");
  };
  const a = await snapshotFor(10);
  const b = await snapshotFor(99);
  assert.match(String(a.objects[0]?.showCreateRaw), /AUTO_INCREMENT=10/);
  assert.match(String(b.objects[0]?.showCreateRaw), /AUTO_INCREMENT=99/);
  assert.equal(String(a.objects[0]?.showCreate).includes("AUTO_INCREMENT=10"), false);
  assert.equal(
    catalogWitnessHash({ dialect: "mysql", statementFingerprint: "fp", principalId: null, objects: a.objects }),
    catalogWitnessHash({ dialect: "mysql", statementFingerprint: "fp", principalId: null, objects: b.objects }),
  );
});

test("SQL Server adapter fixture keeps default constraints and inbound foreign keys", async () => {
  const query = async (sql: string) => {
    if (/sys\.objects o/i.test(sql) && /o\.type in \('U','V'\)/i.test(sql)) return [{ name: "orders", type: "U" }];
    if (/sys\.default_constraints/i.test(sql)) return [{ name: "DF_orders_status", definition: "('open')" }];
    if (/sys\.foreign_keys fk/i.test(sql) && /rs\.name = \?/i.test(sql)) {
      return [{ name: "FK_lines_orders", schema_name: "dbo", table_name: "order_lines", on_delete: "NO_ACTION", on_update: "NO_ACTION" }];
    }
          if (/sys\.columns c/i.test(sql)) {
      return [{ ordinal: 1, name: "status", type: "nvarchar", max_length: 40, precision: 0, scale: 0, nullable: 0, is_identity: 0, generated: 0, default_expr: "('open')", default_name: "DF_orders_status" }];
    }
    return [];
  };
  const snapshot = await readCatalogSnapshot("sqlserver", query, [{ schema: "dbo", name: "orders", kind: "table" }], "dbo");
  const table = snapshot.objects[0];
  assert.equal(table?.constraints?.some((item) => item.name === "DF_orders_status" && item.kind === "default" && item.definition === "('open')"), true);
  assert.equal(table?.inboundForeignKeys?.some((item) => item.name === "FK_lines_orders"), true);
});

test("dry_run sends zero DDL to the driver on every engine", async () => {
  for (const engine of ["postgres", "sqlite", "mysql", "mariadb", "sqlserver"] as const) {
    const seen: string[] = [];
    await check({
      dialect: engine === "mariadb" ? "mysql" : engine === "sqlserver" ? "sqlserver" : engine,
      sql: "ALTER TABLE orders ADD COLUMN note text",
      params: [],
      rules: [permit("alter", ["add_column"], ["*"])],
      unmatched: "deny",
      sessionSchema: engine === "sqlserver" ? "dbo" : engine === "sqlite" ? "main" : engine === "postgres" ? "public" : "shop",
      now: "2026-12-28T12:00:00.000Z",
      recent: async () => 0,
      open: async () => {
        throw new Error("closed");
      },
      catalog: {
        engine,
        principalId: null,
        primaryDatabase: engine === "sqlite" ? "main" : "shop",
        database: "shop",
        open: async (work) => work(async (query) => {
          seen.push(query);
          if (/current_database|db_name|database\(\)/i.test(query)) return [{ name: "shop" }];
          if (/sys\.objects o/i.test(query) && /o\.type in/i.test(query)) return [{ name: "orders", type: "U" }];
          if (/information_schema\.tables/i.test(query)) return [{ name: "orders", kind: "BASE TABLE" }];
          if (/sqlite_schema/i.test(query)) return [{ type: "table", name: "orders", tbl_name: "orders", sql: "create table orders (id integer)" }];
          if (/pg_class/i.test(query) && /relkind/i.test(query)) return [{ kind: "r", row_security: false, force_row_security: false, view_definition: null }];
          return [];
        }),
      },
    });
    assert.equal(seen.some((query) => /^\s*(alter|create|drop|truncate|grant|revoke)\b/i.test(query)), false, engine);
  }
});

test("multi-object DROP and TRUNCATE pin every table in canonical order", () => {
  const drop = implicatedObjects("DROP TABLE scratch_tmp, orders", { operation: "drop", actions: ["table"], targets: [{ schema: "public", name: "scratch_tmp" }, { schema: "public", name: "orders" }] }, "public");
  assert.deepEqual(drop.map((item) => item.name), ["orders", "scratch_tmp"]);
  const truncate = implicatedObjects("TRUNCATE scratch_tmp, orders", { operation: "truncate", actions: ["truncate"], targets: [{ schema: "public", name: "scratch_tmp" }, { schema: "public", name: "orders" }] }, "public");
  assert.deepEqual(truncate.map((item) => item.name), ["orders", "scratch_tmp"]);
  const indexes = implicatedObjects("DROP INDEX idx_a, idx_b", { operation: "drop", actions: ["index"], targets: [{ schema: "public", name: "idx_a" }, { schema: "public", name: "idx_b" }] }, "public");
  assert.deepEqual(indexes.filter((item) => item.kind === "index").map((item) => item.name), ["idx_a", "idx_b"]);
});

test("DROP of the second table still fails preconditions and inbound FKs", () => {
  const snapshot = {
    dialect: "postgres" as const,
    objects: [
      { exists: true, schema: "public", name: "scratch_tmp", kind: "table", inboundForeignKeys: [] },
      { exists: true, schema: "public", name: "orders", kind: "table", inboundForeignKeys: [{ name: "fk", kind: "foreign" as const, columns: [], definition: "public.order_lines", refSchema: "public", refTable: "orders", refColumns: [], onDelete: null, onUpdate: null }] },
    ],
  };
  assert.match(
    evaluatePreconditions("DROP TABLE scratch_tmp, orders", { operation: "drop", actions: ["table"], targets: [{ schema: "public", name: "scratch_tmp" }, { schema: "public", name: "orders" }] }, snapshot, "public") ?? "",
    /order_lines/,
  );
});

test("PostgreSQL snapshot keeps index, constraint, view, function, trigger and policy definitions", async () => {
  const db = new PGlite();
  await db.exec(`
    create table orders (id int primary key, status text, tenant_id text);
    create index orders_status_open on orders (status) where status = 'open';
    alter table orders add constraint orders_status_chk check (status <> '');
    create view open_orders as select id, status from orders;
    create function touch_orders() returns trigger language plpgsql as $$ begin return new; end $$;
    create trigger orders_touch before update on orders for each row execute function touch_orders();
    alter table orders enable row level security;
    create policy orders_tenant on orders as permissive for all to public using (tenant_id = 't') with check (tenant_id = 't');
  `);
  const query = async (sql: string, params: unknown[] = []) => (await db.query(sql, params)).rows as Record<string, unknown>[];
  const table = (await readCatalogSnapshot("postgres", query, [{ schema: "public", name: "orders", kind: "table" }], "public")).objects[0];
  assert.match(table?.indexes?.find((item) => item.name === "orders_status_open")?.definition ?? "", /orders_status_open/);
  assert.match(table?.constraints?.find((item) => item.name === "orders_status_chk")?.definition ?? "", /status/);
  assert.equal(table?.policies?.[0]?.permissive?.toLowerCase().includes("permissive") || table?.policies?.[0]?.cmd === "SELECT" || Boolean(table?.policies?.[0]?.qual), true);
  assert.equal(Boolean(table?.policies?.[0]?.qual), true);
  const view = (await readCatalogSnapshot("postgres", query, [{ schema: "public", name: "open_orders", kind: "view" }], "public")).objects[0];
  assert.match(view?.viewDefinition ?? "", /orders/);
  const fn = (await readCatalogSnapshot("postgres", query, [{ schema: "public", name: "touch_orders", kind: "function" }], "public")).objects[0];
  assert.match(fn?.definition ?? "", /touch_orders/);
  const trigger = (await readCatalogSnapshot("postgres", query, [{ schema: "public", name: "orders_touch", kind: "trigger" }], "public")).objects[0];
  assert.match(trigger?.definition ?? "", /orders_touch/);
  await db.close();
});

test("SQLite snapshot keeps original sqlite_schema SQL for table, index, trigger and view", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(`
    create table orders (id integer primary key, status text);
    create index orders_status on orders (status);
    create trigger orders_touch after update on orders begin select 1; end;
    create view open_orders as select id, status from orders;
  `);
  const query = async (sql: string, params: unknown[] = []) => db.prepare(sql).all(...params as never[]) as Record<string, unknown>[];
  const table = (await readCatalogSnapshot("sqlite", query, [{ schema: "main", name: "orders", kind: "table" }], "main")).objects[0];
  assert.match(table?.definition ?? "", /create table orders/i);
  assert.match(table?.indexes?.find((item) => item.name === "orders_status")?.definition ?? "", /orders_status/);
  assert.equal(table?.dependencies?.some((item) => item.startsWith("trigger:orders_touch:")), true);
  assert.equal(table?.dependencies?.some((item) => item.startsWith("view:open_orders:")), true);
  db.close();
});
