// claix doctor against live PostgreSQL, MySQL and MariaDB. Runs only with CLAIX_E2E=1.
// Admin credentials default to the local e2e containers; override with CLAIX_DOCTOR_*_ADMIN.
// Case 4 is self-checking: it runs the GRANTs the doctor returned and expects zero errors.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { runDoctorOnTarget } from "../src/doctor/adapter.ts";
import type { DoctorPolicies, DoctorReport } from "../src/doctor/types.ts";
import type { SsrfPolicy } from "../src/db/net.ts";
import { dropMssqlDatabase, dropMssqlLogin, mssqlAdmin, mssqlHealthy, MSSQL_SA_PASSWORD } from "./mssql-admin.ts";

const enabled = process.env.CLAIX_E2E === "1";
const ROLE = "claix_e2e_ro";
const PASSWORD = "claix_e2e_ro_dev";
const MSSQL_PASSWORD = "ClaixE2eRo_9x";
const DB = "claix_doctor_e2e";
const policy: SsrfPolicy = { allowPrivate: true, allowMetadata: false } as SsrfPolicy;

type Engine = {
  name: "postgres" | "mysql" | "mariadb" | "sqlserver";
  port: number;
  container: string;
  schema: string;
  admin: (sql: string) => void;
  target: () => { settings: never; policy: SsrfPolicy };
};

function sh(container: string, args: string[], input: string) {
  execFileSync("docker", ["exec", "-i", container, ...args], { input, stdio: ["pipe", "pipe", "pipe"] });
}

const engines: Engine[] = [
  {
    name: "postgres", port: 5432, container: "claix-e2e-pg", schema: "public",
    admin: (sql) => sh("claix-e2e-pg", ["psql", "-U", "shop_owner", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-q"], sql),
    target: () => ({ settings: { engine: "postgres", host: "127.0.0.1", port: 5432, database: DB, user: ROLE, password: PASSWORD, ssl: "disable", ca: null, schema: "public" } as never, policy }),
  },
  {
    name: "mysql", port: 3306, container: "claix-e2e-mysql", schema: DB,
    admin: (sql) => sh("claix-e2e-mysql", ["mysql", "-uroot", "-proot_dev"], sql),
    target: () => ({ settings: { engine: "mysql", host: "127.0.0.1", port: 3306, database: DB, user: ROLE, password: PASSWORD, ssl: "disable", ca: null, schema: DB } as never, policy }),
  },
  {
    name: "mariadb", port: 3307, container: "claix-e2e-maria", schema: DB,
    admin: (sql) => sh("claix-e2e-maria", ["mariadb", "-uroot", "-proot_dev"], sql),
    target: () => ({ settings: { engine: "mariadb", host: "127.0.0.1", port: 3307, database: DB, user: ROLE, password: PASSWORD, ssl: "disable", ca: null, schema: DB } as never, policy }),
  },
  {
    name: "sqlserver", port: 1433, container: "claix-e2e-mssql", schema: "dbo",
    admin: (sql) => mssqlAdmin(sql),
    target: () => ({ settings: { engine: "sqlserver", host: "127.0.0.1", port: 1433, database: DB, user: ROLE, password: MSSQL_PASSWORD, ssl: "require", ca: null, schema: "dbo" } as never, policy }),
  },
];

function setup(engine: Engine) {
  if (engine.name === "sqlserver") {
    dropMssqlDatabase(DB);
    dropMssqlLogin(ROLE);
    mssqlAdmin(`
      CREATE LOGIN [${ROLE}] WITH PASSWORD = N'${MSSQL_PASSWORD}', CHECK_POLICY = ON, CHECK_EXPIRATION = OFF;
      CREATE DATABASE [${DB}];
    `);
    mssqlAdmin(`
      CREATE USER [${ROLE}] FOR LOGIN [${ROLE}];
      CREATE TABLE dbo.customers (id int IDENTITY(1,1) PRIMARY KEY, name nvarchar(100) NOT NULL);
      CREATE TABLE dbo.orders (
        id int IDENTITY(1,1) PRIMARY KEY,
        customer_id int NOT NULL REFERENCES dbo.customers(id),
        status nvarchar(20) NOT NULL,
        amount decimal(12,2) NOT NULL,
        total AS (amount) PERSISTED
      );
      CREATE TABLE dbo.api_tokens (id int IDENTITY(1,1) PRIMARY KEY, token nvarchar(100) NOT NULL);
      SET IDENTITY_INSERT dbo.customers ON;
      INSERT INTO dbo.customers (id, name) VALUES (1, N'Acme');
      SET IDENTITY_INSERT dbo.customers OFF;
      SET IDENTITY_INSERT dbo.orders ON;
      INSERT INTO dbo.orders (id, customer_id, status, amount) VALUES (1, 1, N'open', 10);
      SET IDENTITY_INSERT dbo.orders OFF;
      GRANT SELECT ON dbo.customers TO [${ROLE}];
      GRANT SELECT ON dbo.orders TO [${ROLE}];
    `, DB);
    return;
  }
  if (engine.name === "postgres") {
    engine.admin(`
      drop database if exists ${DB};
      do $$ begin if exists (select 1 from pg_roles where rolname = '${ROLE}') then execute 'drop owned by ${ROLE}'; end if; end $$;
      drop role if exists ${ROLE};
      create role ${ROLE} login password '${PASSWORD}';
      create database ${DB};
    `);
    sh(engine.container, ["psql", "-U", "shop_owner", "-d", DB, "-v", "ON_ERROR_STOP=1", "-q"], `
      create table customers (id serial primary key, name text not null);
      create table orders (
        id serial primary key,
        customer_id int not null references customers,
        status text not null,
        amount numeric(12,2) not null,
        total numeric(12,2) generated always as (amount) stored
      );
      create table api_tokens (id serial primary key, token text not null);
      insert into customers values (1, 'Acme');
      insert into orders (id, customer_id, status, amount) values (1, 1, 'open', 10);
      grant connect on database ${DB} to ${ROLE};
      grant usage on schema public to ${ROLE};
      grant select on customers, orders to ${ROLE};
    `);
    return;
  }
  engine.admin(`
    drop database if exists ${DB};
    create database ${DB};
    drop user if exists '${ROLE}'@'%';
    create user '${ROLE}'@'%' identified by '${PASSWORD}';
    use ${DB};
    create table customers (id int primary key auto_increment, name varchar(100) not null);
    create table orders (
      id int primary key auto_increment,
      customer_id int not null,
      status varchar(20) not null,
      amount decimal(12,2) not null,
      total decimal(12,2) generated always as (amount) stored,
      foreign key (customer_id) references customers(id)
    );
    create table api_tokens (id int primary key auto_increment, token varchar(100) not null);
    insert into customers values (1, 'Acme');
    insert into orders (id, customer_id, status, amount) values (1, 1, 'open', 10);
    grant select on ${DB}.customers to '${ROLE}'@'%';
    grant select on ${DB}.orders to '${ROLE}'@'%';
  `);
}

function teardown(engine: Engine) {
  if (engine.name === "sqlserver") {
    dropMssqlDatabase(DB);
    dropMssqlLogin(ROLE);
    return;
  }
  if (engine.name === "postgres") {
    engine.admin(`
      select pg_terminate_backend(pid) from pg_stat_activity where datname = '${DB}' and pid <> pg_backend_pid();
      drop database if exists ${DB};
      do $$ begin if exists (select 1 from pg_roles where rolname = '${ROLE}') then execute 'drop owned by ${ROLE}'; end if; end $$;
      drop role if exists ${ROLE};
    `);
    return;
  }
  engine.admin(`drop database if exists ${DB}; drop user if exists '${ROLE}'@'%';`);
}

const q = (engine: Engine, table: string) => `${engine.schema}.${table}`;

function policies(engine: Engine, writes: boolean): DoctorPolicies {
  return {
    retrieveRoutes: [{ id: "orders", tables: [{ name: q(engine, "orders"), columns: ["id", "status", "amount"] }, { name: q(engine, "customers"), columns: ["id", "name"] }] }],
    guards: [
      { id: "orders-update", operation: "update", tables: [q(engine, "orders")], columns: ["status", "amount"], reads: [], writtenColumns: [], executeOnAllow: writes, rollback: true },
      { id: "orders-insert", operation: "insert", tables: [q(engine, "orders")], columns: ["customer_id", "amount"], reads: [], writtenColumns: [], executeOnAllow: writes, rollback: writes },
      { id: "orders-delete", operation: "delete", tables: [q(engine, "orders")], columns: ["status"], reads: [], writtenColumns: [], executeOnAllow: false, rollback: writes },
    ],
    rollback: { allowApply: writes },
  };
}

const errors = (report: DoctorReport) => report.findings.filter((finding) => finding.severity === "error");

for (const engine of engines) {
  test(`doctor e2e ${engine.name}: superuser, least-privilege pass, missing writes, remediation`, { skip: !enabled || (engine.name === "sqlserver" && !mssqlHealthy()) }, async () => {
    setup(engine);
    try {
      // Case 1: the admin account is privileged.
      const adminTarget = engine.name === "postgres"
        ? { settings: { engine: "postgres", host: "127.0.0.1", port: 5432, database: DB, user: "shop_owner", password: "shop_owner_dev", ssl: "disable", ca: null, schema: "public" } as never, policy }
        : engine.name === "sqlserver"
          ? { settings: { engine: "sqlserver", host: "127.0.0.1", port: 1433, database: DB, user: "sa", password: MSSQL_SA_PASSWORD, ssl: "require", ca: null, schema: "dbo" } as never, policy }
          : { settings: { engine: engine.name, host: "127.0.0.1", port: engine.port, database: DB, user: "root", password: "root_dev", ssl: "disable", ca: null, schema: DB } as never, policy };
      const admin = await runDoctorOnTarget(adminTarget, policies(engine, false));
      assert.ok(admin.findings.some((finding) => finding.code === "role_is_superuser" && finding.severity === "warn"), JSON.stringify(admin.findings));

      // The minimal role can also read a sensitive table nobody scoped: one warning.
      const grantTokens = engine.name === "postgres"
        ? `grant select on api_tokens to ${ROLE};`
        : engine.name === "sqlserver"
          ? `GRANT SELECT ON dbo.api_tokens TO [${ROLE}];`
          : `grant select on ${DB}.api_tokens to '${ROLE}'@'%';`;
      if (engine.name === "postgres") sh(engine.container, ["psql", "-U", "shop_owner", "-d", DB, "-q"], grantTokens);
      else if (engine.name === "sqlserver") mssqlAdmin(grantTokens, DB);
      else engine.admin(`use ${DB}; ${grantTokens}`);
      const leak = await runDoctorOnTarget(engine.target(), policies(engine, false));
      assert.ok(leak.findings.some((finding) => finding.code === "unscoped_sensitive_table_select" && finding.target?.table === "api_tokens"), JSON.stringify(leak.findings));
      const revokeTokens = engine.name === "postgres"
        ? `revoke select on api_tokens from ${ROLE};`
        : engine.name === "sqlserver"
          ? `REVOKE SELECT ON dbo.api_tokens FROM [${ROLE}];`
          : `revoke select on ${DB}.api_tokens from '${ROLE}'@'%';`;
      if (engine.name === "postgres") sh(engine.container, ["psql", "-U", "shop_owner", "-d", DB, "-q"], revokeTokens);
      else if (engine.name === "sqlserver") mssqlAdmin(revokeTokens, DB);
      else engine.admin(`use ${DB}; ${revokeTokens}`);

      // Case 2: SELECT only, check-only policies: clean pass.
      const clean = await runDoctorOnTarget(engine.target(), policies(engine, false));
      assert.equal(clean.summary.errors, 0, JSON.stringify(errors(clean)));
      assert.equal(clean.summary.warnings, 0, JSON.stringify(clean.findings.filter((finding) => finding.severity === "warn")));
      assert.equal(clean.connection.current_user.startsWith(ROLE), true);
      const printed = JSON.stringify(clean);
      assert.ok(!printed.includes(PASSWORD) && !printed.includes(MSSQL_PASSWORD) && !printed.includes("root_dev") && !printed.includes(MSSQL_SA_PASSWORD), "no password in the report");

      // Case 3: writes on, role still SELECT only.
      const missing = await runDoctorOnTarget(engine.target(), policies(engine, true));
      const codes = new Set(errors(missing).map((finding) => finding.code));
      assert.ok(codes.has("missing_execute_privilege"), JSON.stringify(errors(missing)));
      assert.ok(codes.has("missing_rollback_apply_privilege"), "INSERT rollback needs DELETE");
      assert.ok(errors(missing).some((finding) => finding.code === "missing_rollback_apply_privilege" && /DELETE/.test(finding.message)));
      assert.ok(errors(missing).some((finding) => /lacks INSERT/.test(finding.message) && /rollback of guard orders-delete re-inserts/.test(finding.message)), "DELETE rollback needs INSERT");
      if (engine.name === "postgres") assert.ok(codes.has("missing_sequence_privilege"), "serial sequence USAGE");
      if (engine.name === "sqlserver") assert.ok(codes.has("mssql_identity_insert_requires_alter"), JSON.stringify(errors(missing)));
      assert.ok(!codes.has("missing_retrieve_select") && !codes.has("missing_guard_preflight_select"));
      assert.ok(!missing.remediation_sql.some((line) => /GRANT INSERT\s*\(/i.test(line) || /\btotal\b/.test(line)), JSON.stringify(missing.remediation_sql));
      assert.equal(missing.ok, false);

      // Case 4: run exactly the GRANTs the doctor returned; errors must drop to zero.
      const fixes = missing.remediation_sql.filter((line) => !line.startsWith("--"));
      assert.ok(fixes.length >= 3, JSON.stringify(missing.remediation_sql));
      assert.ok(fixes.some((line) => /^GRANT INSERT ON /.test(line)), JSON.stringify(fixes));
      if (engine.name === "postgres") sh(engine.container, ["psql", "-U", "shop_owner", "-d", DB, "-v", "ON_ERROR_STOP=1", "-q"], fixes.join("\n"));
      else if (engine.name === "sqlserver") mssqlAdmin(fixes.join("\n"), DB);
      else engine.admin(`use ${DB};\n${fixes.join("\n")}`);
      const fixed = await runDoctorOnTarget(engine.target(), policies(engine, true));
      assert.equal(fixed.summary.errors, 0, JSON.stringify(errors(fixed)));
    } finally {
      teardown(engine);
    }
  });

  test(`doctor e2e ${engine.name}: --json stays parseable on bad credentials and hides the password`, { skip: !enabled || (engine.name === "sqlserver" && !mssqlHealthy()) }, () => {
    const dir = mkdtempSync(path.join(tmpdir(), "claix-doctor-json-"));
    mkdirSync(path.join(dir, "guards"), { recursive: true });
    mkdirSync(path.join(dir, "routes"), { recursive: true });
    writeFileSync(path.join(dir, "routes", "orders.yaml"), "tables:\n  - name: orders\n    columns: [id]\n");
    const secret = "bad-cred-password-xyz";
    const user = engine.name === "postgres" ? "shop_owner" : engine.name === "sqlserver" ? "sa" : "root";
    const run = spawnSync(process.execPath, ["--import", "tsx", path.resolve("src/cli.ts"), "doctor", "--json"], {
      encoding: "utf8",
      env: {
        ...process.env,
        CLAIX_API_KEY: "doctor-e2e-key-0123456789",
        CLAIX_CONFIG_DIR: dir,
        CLAIX_DATA_DIR: path.join(dir, "data"),
        CLAIX_DB_ENGINE: engine.name,
        CLAIX_DB_HOST: "127.0.0.1",
        CLAIX_DB_PORT: String(engine.port),
        CLAIX_DB_NAME: engine.name === "postgres" ? "postgres" : engine.name === "sqlserver" ? "master" : "mysql",
        CLAIX_DB_USER: user,
        CLAIX_DB_PASSWORD: secret,
        CLAIX_DB_SSL: engine.name === "sqlserver" ? "require" : "disable",
        CLAIX_ALLOW_PRIVATE_DB: "true",
      },
    });
    assert.equal(run.status, 1, run.stdout + run.stderr);
    const report = JSON.parse(run.stdout);
    assert.equal(report.ok, false);
    assert.equal(report.error.code, "connection_failed");
    const dumped = `${run.stdout}\n${run.stderr}`;
    assert.ok(!dumped.includes(secret), dumped);
    assert.ok(!dumped.includes("root_dev") && !dumped.includes("shop_owner_dev") && !dumped.includes(MSSQL_SA_PASSWORD), dumped);
  });
}
