// Zero-config doctor --audit and closed-loop emit-config / red-team on SQLite.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { parseAuditDsn, redactAuditText } from "../src/audit-run.ts";
import { emitAuditSql } from "../src/doctor/audit-emit.ts";
import { generateRedTeamVectors, snapshotFromConfig } from "../src/policy-test/red-team.ts";
import { loadConfig } from "../src/config/index.ts";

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

function cli(args: string[], env: Record<string, string> = {}) {
  return spawnSync(process.execPath, ["--import", "tsx", path.resolve("src/cli.ts"), ...args], {
    encoding: "utf8",
    env: { ...process.env, ...env },
  });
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

  const red = cli(["test", "--red-team"], {
    CLAIX_CONFIG_DIR: configDir,
    CLAIX_DB_ENGINE: "sqlite",
    CLAIX_DB_SCHEMA: "main",
  });
  assert.equal(red.status, 0, red.stdout + red.stderr);
  assert.match(red.stdout, /pii_mask_oracle_probes/);

  const loaded = loadConfig(configDir, "main");
  const vectors = generateRedTeamVectors(snapshotFromConfig(loaded));
  assert.equal(vectors.length >= 60, true);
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
      columns: [{ name: 'id', data_type: "int", nullable: false, is_primary_key: true, is_generated: false, is_identity_or_serial: false, has_default: false, sensitivity: "none" }],
      primary_key: ["id"],
      foreign_keys: [],
    }],
  });
  assert.equal(sql.includes('users"; drop table users;--'), false);
  assert.match(sql, /"users""; drop table users;--"/);
});
