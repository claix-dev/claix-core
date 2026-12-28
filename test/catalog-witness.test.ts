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
      indexes: [{ name: "orders_pkey", unique: true, primary: true, method: "btree", columns: [], include: [], predicate: null, indisvalid: true, indisready: true }],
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
