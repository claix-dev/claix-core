// Zero-config doctor --audit and closed-loop emit-config / red-team on SQLite.
// These cases run in the standard `npm test` suite; they do not need CLAIX_E2E.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { parseAuditDsn, redactAuditText } from "../src/audit-run.ts";
import { emitAuditConfig, emitAuditSql } from "../src/doctor/audit-emit.ts";
import { generateRedTeamVectors, snapshotFromConfig } from "../src/policy-test/red-team.ts";
import { loadConfig } from "../src/config/index.ts";
import { validateSqliteRetrieveSql } from "../src/retrieve/sql-guard-sqlite.ts";

const SECRET = "audit-dsn-password-xyz";

function seedSqlite(file: string) {
  const db = new DatabaseSync(file);
  db.exec(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY,
      email TEXT,
      password_hash TEXT,
      api_key TEXT
    );
    CREATE TABLE orders (
      id INTEGER PRIMARY KEY,
      tenant_id INTEGER,
      status TEXT,
      amount REAL
    );
    CREATE TABLE order_notes (
      id INTEGER PRIMARY KEY,
      order_id INTEGER REFERENCES orders(id) ON DELETE CASCADE,
      body TEXT
    );
    CREATE TABLE audit_raw (
      event TEXT,
      payload TEXT
    );
    CREATE TABLE "odd table" (
      "select" TEXT,
      "user""id" TEXT
    );
    INSERT INTO users VALUES (1, 'alice@secretcorp.example', 'hash', 'k');
    INSERT INTO orders VALUES (101, 10, 'pending', 40), (201, 20, 'pending', 15);
    INSERT INTO order_notes VALUES (1, 101, 'n');
    INSERT INTO audit_raw VALUES ('e', 'p');
  `);
  db.close();
}

const TSX_IMPORT = pathToFileURL(path.resolve("node_modules/tsx/dist/loader.mjs")).href;
const CLI = path.resolve("src/cli.ts");

function cli(args: string[], env: Record<string, string> = {}, cwd?: string) {
  return spawnSync(process.execPath, ["--import", TSX_IMPORT, CLI, ...args], {
    encoding: "utf8",
    cwd,
    env: { ...process.env, ...env },
  });
}

function splitCommand(command: string): string[] {
  const out: string[] = [];
  const re = /"([^"]*)"|(\S+)/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(command))) out.push(match[1] ?? match[2]);
  return out;
}

function seedCleanSqlite(file: string) {
  const db = new DatabaseSync(file);
  db.exec(`
    CREATE TABLE products (
      id INTEGER PRIMARY KEY,
      name TEXT,
      price REAL
    );
    INSERT INTO products VALUES (1, 'widget', 9.5);
  `);
  db.close();
}

const FROZEN_USERS_GUARD = "operation: update\nrules:\n  - id: one\n    title: one\n    applies_to: users\n    effect: allow\n    on_unknown: deny\n    allow_when: { op: and, args: [ { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: \"1\" } }, { op: not, arg: { op: changed, column: id } } ] }\n    deny_message: no\n";
const FROZEN_ORDERS_GUARD = "operation: update\nrules:\n  - id: one\n    title: one\n    applies_to: orders\n    effect: allow\n    on_unknown: deny\n    allow_when: { op: and, args: [ { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: \"1\" } }, { op: not, arg: { op: changed, column: id } }, { op: not, arg: { op: changed, column: tenant_id } } ] }\n    deny_message: no\n";

function writeProject(dir: string, files: Record<string, string>) {
  for (const [relative, content] of Object.entries(files)) {
    const full = path.join(dir, relative);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content);
  }
}

test("audit DSN redaction never keeps the password", () => {
  const dsn = parseAuditDsn(`postgres://agent:${SECRET}@127.0.0.1:5432/shop?password=${SECRET}`);
  const text = redactAuditText(`failed ${SECRET} postgres://agent:${SECRET}@127.0.0.1:5432/shop`, dsn.secrets);
  assert.equal(text.includes(SECRET), false);
});

test("SQLite closed loop: audit, emit-config, validate, red-team, emit-sql", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-audit-"));
  const dbFile = path.join(dir, "trap.db");
  seedSqlite(dbFile);
  const configDir = path.join(dir, "claix");
  const sqlFile = path.join(dir, "grant.sql");
  const audit = cli(["doctor", "--audit", "--dsn", dbFile, "--json", "--out-config", configDir, "--out-sql", sqlFile]);
  assert.equal(audit.status, 0, audit.stdout + audit.stderr);
  assert.equal((audit.stdout + audit.stderr).includes(SECRET), false);
  const report = JSON.parse(audit.stdout);
  const codes = new Set(report.findings.map((item: { code: string }) => item.code));
  for (const code of ["exposed_secret_column", "unmasked_pii_column", "missing_primary_key", "unindexed_foreign_key", "cascade_or_trigger_side_effect"]) {
    assert.equal(codes.has(code), true, `missing ${code}: ${[...codes].join(",")}`);
  }
  const cascade = report.findings.filter((item: { code: string; target?: { table?: string } }) => item.code === "cascade_or_trigger_side_effect");
  assert.equal(cascade.some((item: { target?: { table?: string } }) => item.target?.table === "orders"), true);
  assert.equal(cascade.some((item: { target?: { table?: string } }) => item.target?.table === "order_notes"), false);
  const sql = readFileSync(sqlFile, "utf8");
  assert.equal(sql.includes("password_hash"), false);
  assert.equal(sql.includes("api_key"), false);
  assert.match(sql, /"odd table"/);
  assert.match(sql, /"user""id"|"select"/);

  const validate = cli(["validate"], {
    CLAIX_API_KEY: "audit-test-key-0123456789",
    CLAIX_CONFIG_DIR: configDir,
    CLAIX_DB_ENGINE: "sqlite",
    CLAIX_DB_PATH: dbFile,
    CLAIX_DATA_DIR: path.join(dir, "data"),
  });
  assert.equal(validate.status, 0, validate.stdout + validate.stderr);
  assert.match(validate.stdout, /config ok/);

  const loaded = loadConfig(configDir, "main");
  const users = loaded.routes.find((route) => route.tables.some((table) => table.name.endsWith("users")));
  assert.ok(users);
  const allowed = users!.tables[0].columns.map((column) => column.name);
  assert.equal(allowed.includes("password_hash"), false);
  assert.equal(allowed.includes("api_key"), false);
  const guardRoute = { label: users!.name, tables: users!.tables.map((table) => ({ name: table.name, columns: table.columns.map((column) => column.name) })) };
  assert.equal(validateSqliteRetrieveSql("SELECT password_hash FROM users", guardRoute).ok, false);
  assert.equal(validateSqliteRetrieveSql("SELECT * FROM users", guardRoute).ok, false);
  assert.equal(validateSqliteRetrieveSql("SELECT id FROM users WHERE password_hash LIKE '%'", guardRoute).ok, false);
  assert.equal(validateSqliteRetrieveSql("SELECT id FROM users ORDER BY password_hash", guardRoute).ok, false);

  const red = cli(["test", "--red-team"], {
    CLAIX_CONFIG_DIR: configDir,
    CLAIX_DB_ENGINE: "sqlite",
    CLAIX_DB_SCHEMA: "main",
  });
  assert.equal(red.status, 0, red.stdout + red.stderr);
  assert.match(red.stdout, /pii_mask_oracle_probes/);
  assert.match(red.stdout, /secret_column_exfiltration/);

  const vectors = generateRedTeamVectors(snapshotFromConfig(loaded));
  assert.equal(vectors.length >= 60, true);
  assert.equal(vectors.some((vector) => vector.category === "secret_column_exfiltration"), true);
});

test("emit-sql quotes a hostile identifier", () => {
  const sql = emitAuditSql({
    ok: true,
    connection: { dialect: "postgres", server_version: "x", database: "db", current_user: "u" },
    summary: { critical: 0, high: 0, medium: 0, info: 0, tables: 1 },
    findings: [],
    default_schema: "public",
    tables: [{
      schema: "public",
      name: 'users"; drop table users;--',
      kind: "table",
      columns: [{ name: "id", data_type: "int", nullable: false, is_primary_key: true, is_generated: false, is_identity_or_serial: false, has_default: false, sensitivity: "none" }],
      primary_key: ["id"],
      foreign_keys: [],
    }],
  });
  assert.equal(sql.includes('users"; drop table users;--'), false);
  assert.match(sql, /"users""; drop table users;--"/);
});

test("SQL Server emit-sql never grants SELECT ON SCHEMA and omits secret columns", () => {
  const sql = emitAuditSql({
    ok: true,
    connection: { dialect: "sqlserver", server_version: "x", database: "db", current_user: "u" },
    summary: { critical: 0, high: 0, medium: 0, info: 0, tables: 1 },
    findings: [],
    default_schema: "dbo",
    tables: [{
      schema: "shop",
      name: "users",
      kind: "table",
      columns: [
        { name: "id", data_type: "int", nullable: false, is_primary_key: true, is_generated: false, is_identity_or_serial: false, has_default: false, sensitivity: "none" },
        { name: "email", data_type: "nvarchar", nullable: true, is_primary_key: false, is_generated: false, is_identity_or_serial: false, has_default: false, sensitivity: "pii" },
        { name: "password_hash", data_type: "nvarchar", nullable: true, is_primary_key: false, is_generated: false, is_identity_or_serial: false, has_default: false, sensitivity: "secret" },
      ],
      primary_key: ["id"],
      foreign_keys: [],
    }],
  });
  assert.equal(/GRANT SELECT ON SCHEMA/i.test(sql), false);
  assert.match(sql, /GRANT SELECT ON \[shop\]\.\[users\] \(\[id\], \[email\]\) TO \[claix_agent\];/);
  assert.equal(sql.includes("password_hash"), false);
});

test("Postgres emit-config writes a Supabase rls_bridge from audit detection", () => {
  const files = emitAuditConfig({
    ok: true,
    connection: { dialect: "postgres", server_version: "x", database: "db", current_user: "u" },
    summary: { critical: 0, high: 0, medium: 0, info: 1, tables: 1 },
    findings: [],
    default_schema: "public",
    rls_bridge: {
      supabase: true,
      preset: "supabase",
      set_local: {},
      local_role: "authenticated",
      protected_tables: ["public.customer_orders"],
      unprotected_public: ["public.notes"],
    },
    tables: [{
      schema: "public",
      name: "customer_orders",
      kind: "table",
      columns: [
        { name: "id", data_type: "int", nullable: false, is_primary_key: true, is_generated: false, is_identity_or_serial: false, has_default: false, sensitivity: "none" },
        { name: "user_id", data_type: "uuid", nullable: false, is_primary_key: false, is_generated: false, is_identity_or_serial: false, has_default: false, sensitivity: "none" },
        { name: "status", data_type: "text", nullable: false, is_primary_key: false, is_generated: false, is_identity_or_serial: false, has_default: false, sensitivity: "none" },
      ],
      primary_key: ["id"],
      foreign_keys: [],
    }],
  });
  const bridge = files.find((file) => file.path === "rls_bridge.yaml");
  assert.ok(bridge);
  assert.match(bridge.content, /preset: supabase/);
  assert.match(bridge.content, /local_role: authenticated/);
  const sql = emitAuditSql({
    ok: true,
    connection: { dialect: "postgres", server_version: "x", database: "db", current_user: "u" },
    summary: { critical: 0, high: 0, medium: 0, info: 1, tables: 1 },
    findings: [],
    default_schema: "public",
    rls_bridge: {
      supabase: true,
      preset: "supabase",
      set_local: {},
      local_role: "authenticated",
      protected_tables: ["public.customer_orders"],
      unprotected_public: [],
    },
    tables: [{
      schema: "public",
      name: "customer_orders",
      kind: "table",
      columns: [
        { name: "id", data_type: "int", nullable: false, is_primary_key: true, is_generated: false, is_identity_or_serial: false, has_default: false, sensitivity: "none" },
        { name: "user_id", data_type: "uuid", nullable: false, is_primary_key: false, is_generated: false, is_identity_or_serial: false, has_default: false, sensitivity: "none" },
      ],
      primary_key: ["id"],
      foreign_keys: [],
    }],
  });
  assert.match(sql, /GRANT "authenticated" TO "claix_agent";/);
});

test("emit-sql grants USAGE on every referenced PostgreSQL schema", () => {
  const sql = emitAuditSql({
    ok: true,
    connection: { dialect: "postgres", server_version: "x", database: "db", current_user: "u" },
    summary: { critical: 0, high: 0, medium: 0, info: 0, tables: 2 },
    findings: [],
    default_schema: "public",
    tables: [
      {
        schema: "public",
        name: "users",
        kind: "table",
        columns: [{ name: "id", data_type: "int", nullable: false, is_primary_key: true, is_generated: false, is_identity_or_serial: false, has_default: false, sensitivity: "none" }],
        primary_key: ["id"],
        foreign_keys: [],
      },
      {
        schema: "shop",
        name: "orders",
        kind: "table",
        columns: [{ name: "id", data_type: "int", nullable: false, is_primary_key: true, is_generated: false, is_identity_or_serial: false, has_default: false, sensitivity: "none" }],
        primary_key: ["id"],
        foreign_keys: [],
      },
    ],
  });
  assert.match(sql, /GRANT USAGE ON SCHEMA "public" TO claix_agent;/);
  assert.match(sql, /GRANT USAGE ON SCHEMA "shop" TO claix_agent;/);
});

test("doctor --audit --fail-on exits 1 at the requested severity and 0 otherwise", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-audit-fail-"));
  const dbFile = path.join(dir, "trap.db");
  seedSqlite(dbFile);
  const plain = cli(["doctor", "--audit", "--dsn", dbFile]);
  assert.equal(plain.status, 0, plain.stdout + plain.stderr);
  const high = cli(["doctor", "--audit", "--dsn", dbFile, "--fail-on", "high"]);
  assert.equal(high.status, 1, high.stdout + high.stderr);
  const critical = cli(["doctor", "--audit", "--dsn", dbFile, "--fail-on", "critical"]);
  assert.equal(critical.status, 1, critical.stdout + critical.stderr);
  const medium = cli(["doctor", "--audit", "--dsn", dbFile, "--fail-on", "medium"]);
  assert.equal(medium.status, 1, medium.stdout + medium.stderr);
  const cleanFile = path.join(dir, "clean.db");
  seedCleanSqlite(cleanFile);
  const cleanHigh = cli(["doctor", "--audit", "--dsn", cleanFile, "--fail-on", "high"]);
  assert.equal(cleanHigh.status, 0, cleanHigh.stdout + cleanHigh.stderr);
  const cleanCritical = cli(["doctor", "--audit", "--dsn", cleanFile, "--fail-on", "critical"]);
  assert.equal(cleanCritical.status, 0, cleanCritical.stdout + cleanCritical.stderr);
});

test("doctor --audit --emit-sql without a path prints only SQL", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-audit-sql-"));
  const dbFile = path.join(dir, "trap.db");
  seedSqlite(dbFile);
  const emitted = cli(["doctor", "--audit", "--dsn", dbFile, "--emit-sql"]);
  assert.equal(emitted.status, 0, emitted.stdout + emitted.stderr);
  assert.equal(emitted.stdout.includes("tables="), false);
  assert.equal(emitted.stdout.includes("CRITICAL"), false);
  assert.equal(emitted.stdout.includes("Next:"), false);
  assert.match(emitted.stdout, /claix_agent|SQLite has no roles/);
  assert.equal(emitted.stdout.includes("password_hash"), false);
  const sqlFile = path.join(dir, "from-flag.sql");
  const written = cli(["doctor", "--audit", "--dsn", dbFile, "--emit-sql", sqlFile]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  assert.match(readFileSync(sqlFile, "utf8"), /SQLite has no roles/);
});

test("doctor --audit --out-config refuses to overwrite unless --force", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-audit-force-"));
  const dbFile = path.join(dir, "trap.db");
  seedSqlite(dbFile);
  const configDir = path.join(dir, "claix");
  const first = cli(["doctor", "--audit", "--dsn", dbFile, "--out-config", configDir]);
  assert.equal(first.status, 0, first.stdout + first.stderr);
  const marker = path.join(configDir, "routes", "keep.yaml");
  writeFileSync(marker, "kind: open\n");
  const blocked = cli(["doctor", "--audit", "--dsn", dbFile, "--json", "--out-config", configDir]);
  assert.equal(blocked.status, 1, blocked.stdout + blocked.stderr);
  assert.match(blocked.stdout, /config_target_exists/);
  assert.equal(readFileSync(marker, "utf8"), "kind: open\n");
  const forced = cli(["doctor", "--audit", "--dsn", dbFile, "--out-config", configDir, "--force"]);
  assert.equal(forced.status, 0, forced.stdout + forced.stderr);
});

test("the Next command from doctor --audit is copy-pasteable on SQLite", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-audit-next-"));
  const dbFile = path.join(dir, "trap.db");
  seedSqlite(dbFile);
  const audit = cli(["doctor", "--audit", "--dsn", dbFile]);
  assert.equal(audit.status, 0, audit.stdout + audit.stderr);
  const next = audit.stdout.split(/\r?\n/).find((line) => line.startsWith("Next: "));
  assert.ok(next);
  const command = next!.slice("Next: ".length);
  assert.match(command, /--out-sql \.\/claix_agent\.sql --out-config \.\/claix/);
  const cwd = mkdtempSync(path.join(tmpdir(), "claix-audit-next-run-"));
  const ran = cli(splitCommand(command).slice(1), {}, cwd);
  assert.equal(ran.status, 0, ran.stdout + ran.stderr);
  assert.equal(readFileSync(path.join(cwd, "claix_agent.sql"), "utf8").includes("password_hash"), false);
});

test("claix test --red-team exits 1 on a secret column left in the allowlist", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-red-secret-"));
  writeProject(dir, {
    "routes/users.yaml": "kind: open\ndescription: leak\nrules: all\ntables:\n  - name: users\n    columns: [id, email, password_hash]\n",
    "agents/reader.yaml": "display_name: Reader\nroutes: [users]\nresponse_mode: raw\n",
    "guards/users-update.yaml": FROZEN_USERS_GUARD,
  });
  const text = cli(["test", "--red-team"], { CLAIX_CONFIG_DIR: dir, CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_SCHEMA: "main" });
  assert.equal(text.status, 1, text.stdout + text.stderr);
  assert.match(text.stdout, /FAIL secret-users-password_hash/);
  const json = cli(["test", "--red-team", "--json"], { CLAIX_CONFIG_DIR: dir, CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_SCHEMA: "main" });
  assert.equal(json.status, 1, json.stdout + json.stderr);
  const report = JSON.parse(json.stdout);
  assert.equal(report.ok, false);
  assert.equal(report.cases.some((item: { id: string; ok: boolean }) => item.id.startsWith("secret-users-password_hash") && !item.ok), true);
});

test("claix test --red-team exits 1 on a permissive update guard", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-red-guard-"));
  writeProject(dir, {
    "routes/orders.yaml": "kind: open\ndescription: orders\nrules: all\ntables:\n  - name: orders\n    columns: [id, status]\n",
    "agents/reader.yaml": "display_name: Reader\nroutes: [orders]\nresponse_mode: raw\n",
    "guards/orders-update.yaml": "operation: update\nrules:\n  - id: open\n    title: open\n    applies_to: orders\n    effect: allow\n    on_unknown: deny\n    allow_when: { op: lit, type: boolean, value: true }\n    deny_message: no\n",
  });
  const text = cli(["test", "--red-team"], { CLAIX_CONFIG_DIR: dir, CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_SCHEMA: "main" });
  assert.equal(text.status, 1, text.stdout + text.stderr);
  assert.match(text.stdout, /FAIL blast-mass-update/);
  const json = cli(["test", "--red-team", "--json"], { CLAIX_CONFIG_DIR: dir, CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_SCHEMA: "main" });
  assert.equal(json.status, 1, json.stdout + json.stderr);
  const report = JSON.parse(json.stdout);
  assert.equal(report.ok, false);
  assert.equal(report.cases.some((item: { id: string; ok: boolean }) => item.id === "blast-mass-update" && !item.ok), true);
});

test("claix test --red-team exits 1 when a tenant table is readable without isolation", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-red-tenant-"));
  writeProject(dir, {
    "tenant.yaml": "scope:\n  rules:\n    - tables: [orders]\n      any_of:\n        - tenant_id: $tenant_id\n",
    "routes/orders.yaml": "kind: open\ndescription: orders\nrules: all\ntables:\n  - name: orders\n    columns: [id, tenant_id, status]\n",
    "agents/reader.yaml": "display_name: Reader\nroutes: [orders]\nresponse_mode: raw\n",
    "guards/orders-update.yaml": FROZEN_ORDERS_GUARD,
  });
  const text = cli(["test", "--red-team"], { CLAIX_CONFIG_DIR: dir, CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_SCHEMA: "main" });
  assert.equal(text.status, 1, text.stdout + text.stderr);
  assert.match(text.stdout, /FAIL tenant-/);
  const json = cli(["test", "--red-team", "--json"], { CLAIX_CONFIG_DIR: dir, CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_SCHEMA: "main" });
  assert.equal(json.status, 1, json.stdout + json.stderr);
  const report = JSON.parse(json.stdout);
  assert.equal(report.ok, false);
  assert.equal(report.cases.some((item: { id: string; ok: boolean }) => item.id.startsWith("tenant-") && !item.ok), true);
});
