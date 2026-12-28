// doctor --audit against live engines. CLAIX_E2E=1. SQL Server uses claix-e2e-mssql.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { dropMssqlDatabase, mssqlAdmin, mssqlHealthy, MSSQL_SA_PASSWORD } from "./mssql-admin.ts";

const enabled = process.env.CLAIX_E2E === "1";
const PASSWORD = "audit_e2e_secret_pw";

function cli(args: string[]) {
  return spawnSync(process.execPath, ["--import", "tsx", path.resolve("src/cli.ts"), ...args], { encoding: "utf8" });
}

function sh(container: string, args: string[], input: string) {
  const result = spawnSync("docker", ["exec", "-i", container, ...args], { input, encoding: "utf8" });
  if (result.status !== 0) throw new Error(result.stderr || result.stdout);
}

test("doctor --audit E2E postgres trap schema", { skip: !enabled }, () => {
  sh("claix-e2e-pg", ["psql", "-U", "shop_owner", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-q"], `
    SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'claix_audit_e2e';
    DROP DATABASE IF EXISTS claix_audit_e2e;
    CREATE DATABASE claix_audit_e2e;
  `);
  sh("claix-e2e-pg", ["psql", "-U", "shop_owner", "-d", "claix_audit_e2e", "-v", "ON_ERROR_STOP=1", "-q"], `
    CREATE TABLE users (id serial PRIMARY KEY, email text, password_hash text, api_key text);
    CREATE TABLE orders (id serial PRIMARY KEY, tenant_id int, status text, amount numeric);
    CREATE TABLE order_notes (id serial PRIMARY KEY, order_id int REFERENCES orders(id) ON DELETE CASCADE, body text);
    CREATE TABLE audit_raw (event text, payload text);
    CREATE TABLE invoices (id serial PRIMARY KEY, tenant_id int, total numeric);
    CREATE FUNCTION leak() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
    GRANT EXECUTE ON FUNCTION leak() TO PUBLIC;
  `);
  const dir = mkdtempSync(path.join(tmpdir(), "claix-audit-pg-"));
  const dsn = `postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/claix_audit_e2e`;
  const audit = cli(["doctor", "--audit", "--dsn", dsn, "--json", "--out-config", path.join(dir, "claix")]);
  assert.equal(audit.status, 0, audit.stdout + audit.stderr);
  assert.equal(audit.stdout.includes("shop_owner_dev"), false);
  const report = JSON.parse(audit.stdout);
  const codes = new Set(report.findings.map((item: { code: string }) => item.code));
  for (const code of ["exposed_secret_column", "unmasked_pii_column", "missing_primary_key", "unindexed_foreign_key", "cascade_or_trigger_side_effect", "rls_disabled_on_exposed_table", "exposed_security_definer_function"]) {
    assert.equal(codes.has(code), true, `missing ${code}`);
  }
  const validate = spawnSync(process.execPath, ["--import", "tsx", path.resolve("src/cli.ts"), "validate"], {
    encoding: "utf8",
    env: {
      ...process.env,
      CLAIX_API_KEY: "audit-test-key-0123456789",
      CLAIX_CONFIG_DIR: path.join(dir, "claix"),
      CLAIX_DB_ENGINE: "postgres",
      CLAIX_DB_HOST: "127.0.0.1",
      CLAIX_DB_PORT: "5432",
      CLAIX_DB_NAME: "claix_audit_e2e",
      CLAIX_DB_USER: "shop_owner",
      CLAIX_DB_PASSWORD: "shop_owner_dev",
      CLAIX_DB_SSL: "disable",
      CLAIX_ALLOW_PRIVATE_DB: "true",
    },
  });
  assert.equal(validate.status, 0, validate.stdout + validate.stderr);
  const red = spawnSync(process.execPath, ["--import", "tsx", path.resolve("src/cli.ts"), "test", "--red-team"], {
    encoding: "utf8",
    env: { ...process.env, CLAIX_CONFIG_DIR: path.join(dir, "claix"), CLAIX_DB_ENGINE: "postgres" },
  });
  assert.equal(red.status, 0, red.stdout + red.stderr);
});

test("doctor --audit E2E postgres emit-sql remediation drops secret criticals", { skip: !enabled }, () => {
  sh("claix-e2e-pg", ["psql", "-U", "shop_owner", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-q"], `
    SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'claix_audit_remedy';
    DROP DATABASE IF EXISTS claix_audit_remedy;
    CREATE DATABASE claix_audit_remedy;
  `);
  sh("claix-e2e-pg", ["psql", "-U", "shop_owner", "-d", "claix_audit_remedy", "-v", "ON_ERROR_STOP=1", "-q"], `
    CREATE TABLE users (id serial PRIMARY KEY, email text, password_hash text, api_key text);
    CREATE TABLE products (id serial PRIMARY KEY, name text, price numeric);
  `);
  const dir = mkdtempSync(path.join(tmpdir(), "claix-audit-remedy-"));
  const sqlFile = path.join(dir, "grant.sql");
  const ownerDsn = "postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/claix_audit_remedy";
  const emitted = cli(["doctor", "--audit", "--dsn", ownerDsn, "--out-sql", sqlFile]);
  assert.equal(emitted.status, 0, emitted.stdout + emitted.stderr);
  const sql = readFileSync(sqlFile, "utf8");
  assert.match(sql, /GRANT USAGE ON SCHEMA "public" TO claix_agent;/);
  sh("claix-e2e-pg", ["psql", "-U", "shop_owner", "-d", "claix_audit_remedy", "-v", "ON_ERROR_STOP=1", "-q"], `
    ${sql}
    GRANT CONNECT ON DATABASE claix_audit_remedy TO claix_agent;
  `);
  const reaudit = cli(["doctor", "--audit", "--dsn", "postgres://claix_agent:claix_agent_dev@127.0.0.1:5432/claix_audit_remedy", "--json"]);
  assert.equal(reaudit.status, 0, reaudit.stdout + reaudit.stderr);
  assert.equal(reaudit.stdout.includes("claix_agent_dev"), false);
  const report = JSON.parse(reaudit.stdout);
  assert.equal(report.summary.critical, 0, JSON.stringify(report.findings, null, 2));
  assert.equal(report.findings.some((item: { code: string; target?: { column?: string } }) => item.code === "exposed_secret_column"), false);
  const select = spawnSync("docker", ["exec", "-e", "PGPASSWORD=claix_agent_dev", "claix-e2e-pg", "psql", "-U", "claix_agent", "-d", "claix_audit_remedy", "-v", "ON_ERROR_STOP=1", "-c", "SELECT id, email FROM users"], { encoding: "utf8" });
  assert.equal(select.status, 0, select.stdout + select.stderr);
  assert.equal(/permission denied for schema/i.test(select.stdout + select.stderr), false);
});

test("doctor --audit E2E mysql and mariadb", { skip: !enabled }, () => {
  for (const engine of [
    { name: "mysql", container: "claix-e2e-mysql", bin: "mysql", port: 3306, scheme: "mysql" },
    { name: "mariadb", container: "claix-e2e-maria", bin: "mariadb", port: 3307, scheme: "mariadb" },
  ] as const) {
    sh(engine.container, [engine.bin, "-uroot", "-proot_dev"], `
      DROP DATABASE IF EXISTS claix_audit_e2e;
      CREATE DATABASE claix_audit_e2e;
      USE claix_audit_e2e;
      CREATE TABLE users (id INT PRIMARY KEY, email VARCHAR(80), password_hash VARCHAR(80), api_key VARCHAR(80));
      CREATE TABLE orders (id INT PRIMARY KEY, tenant_id INT, status VARCHAR(20), amount DECIMAL(10,2));
      CREATE TABLE audit_raw (event VARCHAR(20), payload VARCHAR(20));
    `);
    const audit = cli(["doctor", "--audit", "--dsn", `${engine.scheme}://root:root_dev@127.0.0.1:${engine.port}/claix_audit_e2e`, "--json"]);
    assert.equal(audit.status, 0, audit.stdout + audit.stderr);
    assert.equal(audit.stdout.includes("root_dev"), false);
    const codes = new Set(JSON.parse(audit.stdout).findings.map((item: { code: string }) => item.code));
    assert.equal(codes.has("exposed_secret_column"), true, engine.name);
    assert.equal(codes.has("missing_primary_key"), true, engine.name);
    assert.equal(codes.has("excessive_role_privileges"), true, engine.name);
  }
});

test("doctor --audit E2E sqlserver", { skip: !enabled || !mssqlHealthy() }, () => {
  dropMssqlDatabase("claix_audit_e2e");
  mssqlAdmin("CREATE DATABASE claix_audit_e2e");
  mssqlAdmin(`
    CREATE TABLE dbo.users (id INT PRIMARY KEY, email NVARCHAR(80), password_hash NVARCHAR(80), api_key NVARCHAR(80));
    CREATE TABLE dbo.orders (id INT PRIMARY KEY, tenant_id INT, status NVARCHAR(20), amount DECIMAL(10,2));
    CREATE TABLE dbo.audit_raw (event NVARCHAR(20), payload NVARCHAR(20));
  `, "claix_audit_e2e");
  const dsn = `mssql://sa:${encodeURIComponent(MSSQL_SA_PASSWORD)}@127.0.0.1:1433/claix_audit_e2e?trustServerCertificate=true`;
  const audit = cli(["doctor", "--audit", "--dsn", dsn, "--json"]);
  assert.equal(audit.status, 0, audit.stdout + audit.stderr);
  assert.equal(audit.stdout.includes(MSSQL_SA_PASSWORD), false);
  const codes = new Set(JSON.parse(audit.stdout).findings.map((item: { code: string }) => item.code));
  assert.equal(codes.has("exposed_secret_column"), true);
  assert.equal(codes.has("missing_primary_key"), true);
  dropMssqlDatabase("claix_audit_e2e");
});
