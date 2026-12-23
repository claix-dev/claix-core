// claix init --introspect against live PostgreSQL, MySQL and MariaDB. CLAIX_E2E=1.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { exerciseGeneratedPolicies } from "./introspect-runtime.ts";
import { dropMssqlDatabase, dropMssqlLogin, mssqlAdmin, mssqlHealthy } from "./mssql-admin.ts";

const enabled = process.env.CLAIX_E2E === "1";
const ROLE = "claix_intro_ro";
const PASSWORD = "claix_intro_ro_dev";
const MSSQL_PASSWORD = "ClaixIntro_9x";
const DB = "claix_introspect_e2e";

type Engine = { name: "postgres" | "mysql" | "mariadb" | "sqlserver"; port: number; container: string };

const engines: Engine[] = [
  { name: "postgres", port: 5432, container: "claix-e2e-pg" },
  { name: "mysql", port: 3306, container: "claix-e2e-mysql" },
  { name: "mariadb", port: 3307, container: "claix-e2e-maria" },
  { name: "sqlserver", port: 1433, container: "claix-e2e-mssql" },
];

function enginePassword(engine: Engine) {
  return engine.name === "sqlserver" ? MSSQL_PASSWORD : PASSWORD;
}

function engineSsl(engine: Engine) {
  return engine.name === "sqlserver" ? "require" : "disable";
}

function sh(container: string, args: string[], input: string) {
  execFileSync("docker", ["exec", "-i", container, ...args], { input, stdio: ["pipe", "pipe", "pipe"] });
}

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
      CREATE TABLE dbo.customers (id int IDENTITY(1,1) PRIMARY KEY, tenant_id int NOT NULL, name nvarchar(80) NOT NULL, customer_email nvarchar(120), prompt_tokens int NOT NULL CONSTRAINT DF_cust_pt DEFAULT 0);
      CREATE TABLE dbo.orders (id int IDENTITY(1,1) PRIMARY KEY, tenant_id int NOT NULL, status nvarchar(20) NOT NULL, amount decimal(12,2) NOT NULL, prompt_tokens int NOT NULL CONSTRAINT DF_ord_pt DEFAULT 0, customer_email nvarchar(120), secret_token nvarchar(80));
      CREATE TABLE dbo.audit_events (tenant_id int NOT NULL, message nvarchar(200) NOT NULL);
      CREATE TABLE dbo.user_sessions (id int IDENTITY(1,1) PRIMARY KEY, token nvarchar(80) NOT NULL);
      CREATE TABLE dbo._prisma_migrations (id nvarchar(80) PRIMARY KEY);
      EXEC(N'CREATE VIEW dbo.v_order_summary AS SELECT tenant_id, status, amount FROM dbo.orders');
      SET IDENTITY_INSERT dbo.customers ON;
      INSERT INTO dbo.customers (id, tenant_id, name, customer_email, prompt_tokens) VALUES (1, 1, N'Acme', N'a@example.test', 3), (2, 2, N'Other', N'b@example.test', 1);
      SET IDENTITY_INSERT dbo.customers OFF;
      SET IDENTITY_INSERT dbo.orders ON;
      INSERT INTO dbo.orders (id, tenant_id, status, amount, prompt_tokens, customer_email, secret_token) VALUES
        (1, 1, N'open', 10, 4, N'a@example.test', N'tok-a'),
        (2, 1, N'open', 11, 1, N'a@example.test', N'tok-a'),
        (3, 1, N'open', 12, 1, N'a@example.test', N'tok-a'),
        (4, 1, N'open', 13, 1, N'a@example.test', N'tok-a'),
        (5, 1, N'open', 14, 1, N'a@example.test', N'tok-a'),
        (6, 1, N'open', 15, 1, N'a@example.test', N'tok-a'),
        (7, 2, N'open', 20, 2, N'b@example.test', N'tok-b'),
        (8, 2, N'open', 21, 1, N'b@example.test', N'tok-b'),
        (9, 2, N'open', 22, 1, N'b@example.test', N'tok-b'),
        (10, 2, N'open', 23, 1, N'b@example.test', N'tok-b'),
        (11, 2, N'open', 24, 1, N'b@example.test', N'tok-b'),
        (12, 2, N'open', 25, 1, N'b@example.test', N'tok-b');
      SET IDENTITY_INSERT dbo.orders OFF;
      GRANT SELECT ON SCHEMA::dbo TO [${ROLE}];
    `, DB);
    return;
  }
  if (engine.name === "postgres") {
    sh(engine.container, ["psql", "-U", "shop_owner", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-q"], `
      drop database if exists ${DB};
      do $$ begin if exists (select 1 from pg_roles where rolname = '${ROLE}') then execute 'drop owned by ${ROLE}'; end if; end $$;
      drop role if exists ${ROLE};
      create role ${ROLE} login password '${PASSWORD}';
      create database ${DB};
    `);
    sh(engine.container, ["psql", "-U", "shop_owner", "-d", DB, "-v", "ON_ERROR_STOP=1", "-q"], `
      create table customers (id serial primary key, tenant_id int not null, name text not null, customer_email text, prompt_tokens int not null default 0);
      create table orders (id serial primary key, tenant_id int not null, status text not null, amount numeric(12,2) not null, prompt_tokens int not null default 0, customer_email text, secret_token text);
      create table audit_events (tenant_id int not null, message text not null);
      create table user_sessions (id serial primary key, token text not null);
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
      grant connect on database ${DB} to ${ROLE};
      grant usage on schema public to ${ROLE};
      grant select on all tables in schema public to ${ROLE};
    `);
    return;
  }
  const client = engine.name === "mariadb" ? "mariadb" : "mysql";
  sh(engine.container, [client, "-uroot", "-proot_dev"], `
    drop database if exists ${DB};
    create database ${DB};
    drop user if exists '${ROLE}'@'%';
    create user '${ROLE}'@'%' identified by '${PASSWORD}';
    use ${DB};
    create table customers (id int primary key auto_increment, tenant_id int not null, name varchar(80) not null, customer_email varchar(120), prompt_tokens int not null default 0);
    create table orders (id int primary key auto_increment, tenant_id int not null, status varchar(20) not null, amount decimal(12,2) not null, prompt_tokens int not null default 0, customer_email varchar(120), secret_token varchar(80));
    create table audit_events (tenant_id int not null, message varchar(200) not null);
    create table user_sessions (id int primary key auto_increment, token varchar(80) not null);
    create table _prisma_migrations (id varchar(80) primary key);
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
    grant select on ${DB}.* to '${ROLE}'@'%';
    grant process, trigger on *.* to '${ROLE}'@'%';
  `);
}

function teardown(engine: Engine) {
  if (engine.name === "sqlserver") {
    dropMssqlDatabase(DB);
    dropMssqlLogin(ROLE);
    return;
  }
  if (engine.name === "postgres") {
    sh(engine.container, ["psql", "-U", "shop_owner", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-q"], `
      select pg_terminate_backend(pid) from pg_stat_activity where datname = '${DB}' and pid <> pg_backend_pid();
      drop database if exists ${DB};
      do $$ begin if exists (select 1 from pg_roles where rolname = '${ROLE}') then execute 'drop owned by ${ROLE}'; end if; end $$;
      drop role if exists ${ROLE};
    `);
    return;
  }
  const client = engine.name === "mariadb" ? "mariadb" : "mysql";
  sh(engine.container, [client, "-uroot", "-proot_dev"], `drop database if exists ${DB}; drop user if exists '${ROLE}'@'%';`);
}

function cli(cwd: string, engine: Engine, args: string[]) {
  return spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), path.resolve("src/cli.ts"), ...args], {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      CLAIX_API_KEY: "introspect-e2e-key-012345",
      CLAIX_CONFIG_DIR: path.join(cwd, "claix"),
      CLAIX_DATA_DIR: path.join(cwd, "data"),
      CLAIX_DB_ENGINE: engine.name,
      CLAIX_DB_HOST: "127.0.0.1",
      CLAIX_DB_PORT: String(engine.port),
      CLAIX_DB_NAME: DB,
      CLAIX_DB_USER: ROLE,
      CLAIX_DB_PASSWORD: enginePassword(engine),
      CLAIX_DB_SSL: engineSsl(engine),
      CLAIX_DB_SCHEMA: engine.name === "postgres" ? "public" : engine.name === "sqlserver" ? "dbo" : DB,
    },
  });
}

for (const engine of engines) {
  test(`introspect e2e ${engine.name}: drafts validate and doctor with 0 errors`, { skip: !enabled || (engine.name === "sqlserver" && !mssqlHealthy()) }, async () => {
    const cwd = mkdtempSync(path.join(tmpdir(), "claix-introspect-e2e-"));
    try {
      setup(engine);
      const run = cli(cwd, engine, ["init", "--introspect", "--json"]);
      assert.equal(run.status, 0, run.stdout + run.stderr);
      const report = JSON.parse(run.stdout);
      assert.equal(report.ok, true, run.stdout);
      assert.ok(report.warnings.some((warning: { code: string }) => warning.code === "skipped_sensitive_table"), run.stdout);
      assert.ok(!report.files.some((file: { path: string }) => /prisma/.test(file.path)));
      assert.ok(!report.files.some((file: { kind: string; path: string }) => file.kind === "retrieve" && /user-sessions/.test(file.path)));
      assert.ok(report.files.some((file: { path: string }) => /v-order-summary/.test(file.path)));
      assert.ok(!report.files.some((file: { kind: string; path: string }) => file.kind === "guard" && /v-order-summary/.test(file.path)));
      const orders = readFileSync(path.join(cwd, "claix", "routes", "orders.yaml"), "utf8");
      assert.match(orders, /customer_email \(pii\)/);
      assert.match(orders, /secret_token \(secret\)/);
      assert.match(orders, /prompt_tokens/);
      assert.match(orders, /tenant_id/);
      assert.match(readFileSync(path.join(cwd, "claix", "guards", "orders-update.yaml"), "utf8"), /execute_on_allow: false/);
      assert.match(readFileSync(path.join(cwd, "claix", "guards", "orders-update.yaml"), "utf8"), /rollback: true/);
      assert.match(readFileSync(path.join(cwd, "claix", "guards", "audit-events-update.yaml"), "utf8"), /rollback: false/);
      assert.ok(report.warnings.some((warning: { code: string }) => warning.code === "table_missing_primary_key"));
      for (const file of report.written_files as string[]) {
        const text = readFileSync(path.join(cwd, file), "utf8");
        assert.ok(!text.includes(PASSWORD) && !text.includes(MSSQL_PASSWORD) && !text.includes("root_dev"), file);
      }
      const validate = cli(cwd, engine, ["validate"]);
      assert.equal(validate.status, 0, validate.stdout + validate.stderr);
      const doctor = cli(cwd, engine, ["doctor", "--json"]);
      const doctorReport = JSON.parse(doctor.stdout);
      assert.equal(doctorReport.summary.errors, 0, doctor.stdout);
      assert.equal(doctorReport.ok, true);
      const schema = engine.name === "postgres" ? "public" : engine.name === "sqlserver" ? "dbo" : DB;
      await exerciseGeneratedPolicies({
        configDir: path.join(cwd, "claix"),
        db: {
          CLAIX_DB_ENGINE: engine.name,
          CLAIX_DB_HOST: "127.0.0.1",
          CLAIX_DB_PORT: String(engine.port),
          CLAIX_DB_NAME: DB,
          CLAIX_DB_USER: ROLE,
          CLAIX_DB_PASSWORD: enginePassword(engine),
          CLAIX_DB_SSL: engineSsl(engine),
        },
        ordersSql: `select id, tenant_id, status, amount, prompt_tokens from ${schema}.orders`,
      });
    } finally {
      teardown(engine);
    }
  });
}
