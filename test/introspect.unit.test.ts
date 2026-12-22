// claix init --introspect: portable core, classifier, SQL Server contract, disk safety.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { classifyColumn, classifyTable, detectTenantColumn, isCredentialTable, isSystemTable, recommendedTenantColumn } from "../src/introspect/classify.ts";
import { ident } from "../src/introspect/dialects/sql.ts";
import { runIntrospect } from "../src/introspect/engine.ts";
import type { IntrospectQuery } from "../src/introspect/types.ts";
import { exerciseGeneratedPolicies } from "./introspect-runtime.ts";

test("the portable introspect core never imports node: or the filesystem", () => {
  const dir = path.resolve("src/introspect");
  const files = ["types.ts", "engine.ts", "classify.ts", "emit-yaml.ts",
    ...readdirSync(path.join(dir, "dialects")).map((name) => `dialects/${name}`)];
  for (const file of files) {
    const source = readFileSync(path.join(dir, file), "utf8");
    assert.doesNotMatch(source, /from\s+["']node:/);
    for (const match of source.matchAll(/from\s+["']([^"']+)["']/g)) {
      const spec = match[1];
      assert.ok(spec.startsWith("./") || spec.startsWith("../"), `${file} imports ${spec}`);
      const target = path.resolve(path.dirname(path.join(dir, file)), spec);
      assert.ok(target.startsWith(dir), `${file} imports ${spec} outside src/introspect`);
    }
  }
});

test("classifier hides secrets and pii, keeps token metrics and verified flags", () => {
  assert.equal(classifyColumn({ name: "password_hash", data_type: "text", nullable: false, is_generated: false, is_identity_or_serial: false, has_default: false }).sensitivity, "secret");
  assert.equal(classifyColumn({ name: "api_key", data_type: "text", nullable: false, is_generated: false, is_identity_or_serial: false, has_default: false }).sensitivity, "secret");
  assert.equal(classifyColumn({ name: "access_token", data_type: "text", nullable: true, is_generated: false, is_identity_or_serial: false, has_default: false }).sensitivity, "secret");
  assert.equal(classifyColumn({ name: "email", data_type: "text", nullable: true, is_generated: false, is_identity_or_serial: false, has_default: false }).sensitivity, "pii");
  assert.equal(classifyColumn({ name: "tax_id", data_type: "text", nullable: true, is_generated: false, is_identity_or_serial: false, has_default: false }).sensitivity, "pii");
  assert.equal(classifyColumn({ name: "prompt_tokens", data_type: "integer", nullable: false, is_generated: false, is_identity_or_serial: false, has_default: false }).sensitivity, "none");
  assert.equal(classifyColumn({ name: "total_tokens", data_type: "bigint", nullable: false, is_generated: false, is_identity_or_serial: false, has_default: false }).sensitivity, "none");
  assert.equal(classifyColumn({ name: "email_verified", data_type: "boolean", nullable: false, is_generated: false, is_identity_or_serial: false, has_default: false }).sensitivity, "none");
  assert.equal(isSystemTable("_prisma_migrations"), true);
  assert.equal(isCredentialTable("sessions"), true);
  assert.equal(isCredentialTable("api_tokens"), true);
  const orders = classifyTable({
    schema: "public", name: "orders", kind: "table",
    columns: [
      { name: "id", data_type: "integer", nullable: false, is_generated: false, is_identity_or_serial: true, has_default: true },
      { name: "workspace_id", data_type: "integer", nullable: false, is_generated: false, is_identity_or_serial: false, has_default: false },
    ],
    primary_key: ["id"], foreign_keys: [],
  });
  const items = classifyTable({
    schema: "public", name: "items", kind: "table",
    columns: [
      { name: "id", data_type: "integer", nullable: false, is_generated: false, is_identity_or_serial: true, has_default: true },
      { name: "workspace_id", data_type: "integer", nullable: false, is_generated: false, is_identity_or_serial: false, has_default: false },
    ],
    primary_key: ["id"], foreign_keys: [],
  });
  const invoices = classifyTable({
    schema: "public", name: "invoices", kind: "table",
    columns: [
      { name: "id", data_type: "integer", nullable: false, is_generated: false, is_identity_or_serial: true, has_default: true },
      { name: "tenant_id", data_type: "integer", nullable: false, is_generated: false, is_identity_or_serial: false, has_default: false },
    ],
    primary_key: ["id"], foreign_keys: [],
  });
  assert.equal(detectTenantColumn(orders), "workspace_id");
  assert.equal(detectTenantColumn(invoices), "tenant_id");
  assert.equal(recommendedTenantColumn([orders, items, invoices]), "workspace_id");
});

function fakeSqlServer(): { query: IntrospectQuery; seen: string[] } {
  const seen: string[] = [];
  const query: IntrospectQuery = async (...args: unknown[]) => {
    assert.equal(args.length, 1, "SQL Server introspect queries take sql only");
    const sql = args[0] as string;
    seen.push(sql);
    assert.doesNotMatch(sql, /@p\d|\$\d/);
    if (/DB_NAME\(\)/.test(sql)) return { rows: [{ d: "shop", s: "dbo" }] };
    if (/HAS_PERMS_BY_NAME/.test(sql)) {
      assert.match(sql, /QUOTENAME/);
      return { rows: [
        { s: "dbo", name: "ord'ers", kind: "table" },
        { s: "dbo", name: "v_order_summary", kind: "view" },
      ] };
    }
    if (/sys\.indexes/.test(sql) && /ord''ers/.test(sql)) return { rows: [{ name: "tenant_id" }, { name: "line_no" }] };
    if (/from sys\.columns/.test(sql) && /ord''ers/.test(sql)) {
      return { rows: [
        { name: "tenant_id", data_type: "int", nullable: false, identity: false, computed: false, def: 0 },
        { name: "line_no", data_type: "int", nullable: false, identity: false, computed: false, def: 0 },
        { name: "id", data_type: "int", nullable: false, identity: true, computed: false, def: 0 },
        { name: "total", data_type: "decimal", nullable: true, identity: false, computed: true, def: 0 },
      ] };
    }
    if (/from sys\.columns/.test(sql)) return { rows: [{ name: "id", data_type: "int", nullable: false, identity: false, computed: false, def: 0 }] };
    if (/sys\.indexes/.test(sql)) return { rows: [] };
    return { rows: [] };
  };
  return { query, seen };
}

test("SQL Server introspect uses query(sql) only, escapes quotes, and reads identity, computed columns, views and composite keys", async () => {
  const fake = fakeSqlServer();
  const report = await runIntrospect({ dialect: "sqlserver", query: fake.query });
  const table = report.tables.find((item) => item.name === "ord'ers");
  assert.ok(table, JSON.stringify(report.tables));
  assert.deepEqual(table?.primary_key, ["tenant_id", "line_no"]);
  assert.equal(table?.columns.find((column) => column.name === "id")?.is_identity_or_serial, true);
  assert.equal(table?.columns.find((column) => column.name === "total")?.is_generated, true);
  assert.ok(report.tables.some((item) => item.name === "v_order_summary" && item.kind === "view"));
  assert.ok(report.files.some((file) => file.kind === "retrieve" && file.target_table?.includes("ord'ers") || file.content.includes("ord'ers")));
  assert.ok(!report.files.some((file) => file.kind === "guard" && file.content.includes("v_order_summary")));
  assert.ok(fake.seen.some((sql) => sql.includes("ord''ers")));
  assert.ok(fake.seen.every((sql) => !sql.includes("N'ord'ers'")));
});

function sqliteFixture() {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-introspect-"));
  const dbFile = path.join(dir, "shop.sqlite");
  const db = new DatabaseSync(dbFile);
  db.exec(`
    create table customers (id integer primary key, tenant_id integer not null, name text not null, customer_email text, prompt_tokens integer not null default 0);
    create table orders (id integer primary key, tenant_id integer not null, status text not null, amount numeric not null, prompt_tokens integer not null default 0, customer_email text, secret_token text);
    create table audit_events (tenant_id integer not null, message text not null);
    create table user_sessions (id integer primary key, token text not null);
    create table _prisma_migrations (id text primary key);
    create view v_order_summary as select tenant_id, status, amount from orders;
    insert into customers (id, tenant_id, name, customer_email, prompt_tokens) values (1, 1, 'Acme', 'a@example.test', 3), (2, 2, 'Other', 'b@example.test', 1);
    insert into orders (id, tenant_id, status, amount, prompt_tokens, customer_email, secret_token) values
      (1, 1, 'open', 10, 4, 'a@example.test', 'tok-a'),
      (2, 1, 'open', 11, 1, 'a@example.test', 'tok-a'),
      (3, 1, 'open', 12, 1, 'a@example.test', 'tok-a'),
      (4, 1, 'open', 13, 1, 'a@example.test', 'tok-a'),
      (5, 1, 'open', 14, 1, 'a@example.test', 'tok-a'),
      (6, 1, 'open', 15, 1, 'a@example.test', 'tok-a'),
      (7, 2, 'open', 20, 2, 'b@example.test', 'tok-b'),
      (8, 2, 'open', 21, 1, 'b@example.test', 'tok-b'),
      (9, 2, 'open', 22, 1, 'b@example.test', 'tok-b'),
      (10, 2, 'open', 23, 1, 'b@example.test', 'tok-b'),
      (11, 2, 'open', 24, 1, 'b@example.test', 'tok-b'),
      (12, 2, 'open', 25, 1, 'b@example.test', 'tok-b');
  `);
  db.close();
  return { dir, dbFile };
}

function runCli(cwd: string, dbFile: string, args: string[], extra: Record<string, string> = {}) {
  return spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), path.resolve("src/cli.ts"), ...args], {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      CLAIX_API_KEY: "introspect-test-key-012345",
      CLAIX_CONFIG_DIR: path.join(cwd, "claix"),
      CLAIX_DATA_DIR: path.join(cwd, "data"),
      CLAIX_DB_ENGINE: "sqlite",
      CLAIX_DB_PATH: dbFile,
      CLAIX_DB_HOST: "", CLAIX_DB_NAME: "", CLAIX_DB_USER: "",
      ...extra,
    },
  });
}

test("SQLite pipeline: introspect drafts pass validate and doctor with 0 errors", async () => {
  const fixture = sqliteFixture();
  const run = runCli(fixture.dir, fixture.dbFile, ["init", "--introspect", "--json"]);
  assert.equal(run.status, 0, run.stdout + run.stderr);
  const report = JSON.parse(run.stdout);
  assert.equal(report.ok, true);
  assert.ok(report.warnings.some((warning: { code: string }) => warning.code === "skipped_sensitive_table"));
  assert.ok(report.warnings.some((warning: { code: string; target?: string }) => warning.code === "table_missing_primary_key" && warning.target === "audit_events"));
  assert.ok(!report.files.some((file: { path: string }) => file.path.includes("prisma")));
  assert.ok(!report.files.some((file: { kind: string; path: string }) => file.kind === "retrieve" && file.path.includes("user-sessions")));
  assert.ok(report.files.some((file: { path: string }) => file.path.includes("v-order-summary")));
  assert.ok(!report.files.some((file: { kind: string; path: string }) => file.kind === "guard" && file.path.includes("v-order-summary")));
  const orders = readFileSync(path.join(fixture.dir, "claix", "routes", "orders.yaml"), "utf8");
  assert.match(orders, /customer_email \(pii\)/);
  assert.match(orders, /secret_token \(secret\)/);
  assert.match(orders, /prompt_tokens/);
  assert.match(orders, /tenant_id/);
  const guard = readFileSync(path.join(fixture.dir, "claix", "guards", "orders-update.yaml"), "utf8");
  assert.match(guard, /execute_on_allow: false/);
  assert.match(guard, /rollback: true/);
  const audit = readFileSync(path.join(fixture.dir, "claix", "guards", "audit-events-update.yaml"), "utf8");
  assert.match(audit, /rollback: false/);
  for (const file of report.written_files as string[]) {
    const text = readFileSync(path.join(fixture.dir, file), "utf8");
    assert.ok(!text.includes(fixture.dbFile) && !/password\s*[:=]\s*\S+/i.test(text), file);
  }
  const validate = runCli(fixture.dir, fixture.dbFile, ["validate"]);
  assert.equal(validate.status, 0, validate.stdout + validate.stderr);
  const doctor = runCli(fixture.dir, fixture.dbFile, ["doctor", "--json"]);
  assert.equal(doctor.status, 0, doctor.stdout + doctor.stderr);
  const doctorReport = JSON.parse(doctor.stdout);
  assert.equal(doctorReport.summary.errors, 0, doctor.stdout);
  assert.equal(doctorReport.ok, true);
  await exerciseGeneratedPolicies({
    configDir: path.join(fixture.dir, "claix"),
    db: { CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: fixture.dbFile },
    ordersSql: "select id, tenant_id, status, amount, prompt_tokens from main.orders",
  });
});

test("introspect does not overwrite existing YAML without --force, and --dry-run writes nothing", () => {
  const fixture = sqliteFixture();
  mkdirSync(path.join(fixture.dir, "claix", "routes"), { recursive: true });
  const existing = path.join(fixture.dir, "claix", "routes", "orders.yaml");
  writeFileSync(existing, "kind: open\ntables:\n  - name: orders\n    columns: [id]\n");
  const dry = runCli(fixture.dir, fixture.dbFile, ["init", "--introspect", "--dry-run", "--json"]);
  assert.equal(dry.status, 0, dry.stdout + dry.stderr);
  assert.equal(readFileSync(existing, "utf8").includes("columns: [id]"), true);
  const kept = runCli(fixture.dir, fixture.dbFile, ["init", "--introspect", "--json"]);
  assert.equal(kept.status, 0, kept.stdout + kept.stderr);
  const report = JSON.parse(kept.stdout);
  assert.ok(report.skipped_files.includes("claix/routes/orders.yaml"));
  assert.equal(readFileSync(existing, "utf8").includes("columns: [id]"), true);
});

test("two schemas with the same table name get distinct file ids and qualified policies", async () => {
  const query: IntrospectQuery = async (sql, params = []) => {
    if (/current_database/.test(sql)) return { rows: [{ d: "shop", s: "public" }] };
    if (/from pg_namespace where/.test(sql)) return { rows: [{ s: "billing" }, { s: "public" }] };
    if (/from pg_class c join pg_namespace/.test(sql)) {
      const schema = String(params[0]);
      return { rows: [{ name: "orders", kind: "r", oid: schema === "billing" ? 20 : 10 }] };
    }
    if (/from pg_attribute a left join pg_attrdef/.test(sql)) {
      return { rows: [
        { name: "id", data_type: "integer", nullable: false, generated: "", identity: "d", def: "" },
        { name: "tenant_id", data_type: "integer", nullable: false, generated: "", identity: "", def: "" },
        { name: "status", data_type: "text", nullable: false, generated: "", identity: "", def: "" },
      ] };
    }
    if (/indisprimary/.test(sql)) return { rows: [{ name: "id" }] };
    return { rows: [] };
  };
  const report = await runIntrospect({ dialect: "postgres", query, options: { schemas: ["public", "billing"] } });
  const paths = report.files.map((file) => file.path);
  assert.ok(paths.includes("claix/routes/orders.yaml"), paths.join(","));
  assert.ok(paths.includes("claix/routes/billing-orders.yaml"), paths.join(","));
  assert.equal(new Set(paths).size, paths.length);
  const publicRoute = report.files.find((file) => file.path === "claix/routes/orders.yaml")?.content ?? "";
  const billingRoute = report.files.find((file) => file.path === "claix/routes/billing-orders.yaml")?.content ?? "";
  assert.match(publicRoute, /name: orders/);
  assert.match(billingRoute, /name: billing\.orders/);
  const billingGuard = report.files.find((file) => file.path === "claix/guards/billing-orders-update.yaml")?.content ?? "";
  assert.match(billingGuard, /applies_to: billing\.orders/);
  const agent = report.files.find((file) => file.path === "claix/agents/introspected.yaml")?.content ?? "";
  assert.match(agent, /orders/);
  assert.match(agent, /billing-orders/);
  assert.match(agent, /billing\.orders/);
});

test("YAML 1.1 boolean column names are quoted, and SQLite PRAGMA escapes double quotes in table names", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-introspect-quote-"));
  const dbFile = path.join(dir, "quoted.sqlite");
  const db = new DatabaseSync(dbFile);
  db.exec(`create table "ord""ers" (id integer primary key, tenant_id integer not null, "on" text, "off" text, yes text, no text)`);
  const seen: string[] = [];
  const query: IntrospectQuery = async (sql) => {
    seen.push(sql);
    return { rows: db.prepare(sql).all() as Record<string, unknown>[] };
  };
  const report = await runIntrospect({ dialect: "sqlite", query });
  db.close();
  assert.ok(seen.some((sql) => sql === `PRAGMA table_xinfo(${ident('ord"ers')})`), seen.join("\n"));
  assert.ok(seen.some((sql) => sql.includes('PRAGMA table_xinfo("ord""ers")')));
  const table = report.tables.find((item) => item.name === 'ord"ers');
  assert.ok(table, JSON.stringify(report.tables));
  assert.deepEqual(table?.columns.map((column) => column.name), ["id", "tenant_id", "on", "off", "yes", "no"]);
  const route = report.files.find((file) => file.kind === "retrieve")?.content ?? "";
  assert.match(route, /"on"/);
  assert.match(route, /"off"/);
  assert.match(route, /"yes"/);
  assert.match(route, /"no"/);
  const guard = report.files.find((file) => file.path.includes("-update"))?.content ?? "";
  assert.ok(guard.includes("rollback: true"));
});

test("introspect --json stays parseable on a closed port and hides the DSN password", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-introspect-fail-"));
  const secret = "introspect-dsn-password-xyz";
  const run = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), path.resolve("src/cli.ts"), "init", "--introspect", "--json", "--database-url", `postgres://claix_agent:${secret}@127.0.0.1:1/shop`], {
    cwd: dir,
    encoding: "utf8",
    env: { ...process.env, CLAIX_API_KEY: "introspect-test-key-012345", CLAIX_DB_SSL: "disable" },
  });
  assert.equal(run.status, 1, run.stdout + run.stderr);
  const report = JSON.parse(run.stdout);
  assert.equal(report.ok, false);
  const dumped = `${run.stdout}\n${run.stderr}`;
  assert.ok(!dumped.includes(secret), dumped);
});
