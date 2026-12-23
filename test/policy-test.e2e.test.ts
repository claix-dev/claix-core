// claix test --database-url against live PostgreSQL, MySQL and MariaDB. CLAIX_E2E=1.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { dropMssqlDatabase, dropMssqlLogin, mssqlAdmin, mssqlHealthy } from "./mssql-admin.ts";

const enabled = process.env.CLAIX_E2E === "1";
const ROLE = "claix_ptest_ro";
const PASSWORD = "claix_ptest_ro_dev";
const MSSQL_PASSWORD = "ClaixPtest_9x";
const DB = "claix_policy_test_e2e";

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
      CREATE TABLE dbo.orders (id int IDENTITY(1,1) PRIMARY KEY, tenant_id int NOT NULL, status nvarchar(20) NOT NULL, amount decimal(12,2) NOT NULL);
      SET IDENTITY_INSERT dbo.orders ON;
      INSERT INTO dbo.orders (id, tenant_id, status, amount) VALUES (1, 10, N'pending', 40), (2, 10, N'paid', 500), (3, 20, N'pending', 25);
      SET IDENTITY_INSERT dbo.orders OFF;
      GRANT SELECT ON dbo.orders TO [${ROLE}];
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
      create table orders (id serial primary key, tenant_id int not null, status text not null, amount numeric(12,2) not null);
      insert into orders (id, tenant_id, status, amount) values (1, 10, 'pending', 40), (2, 10, 'paid', 500), (3, 20, 'pending', 25);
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
    create table orders (id int primary key auto_increment, tenant_id int not null, status varchar(20) not null, amount decimal(12,2) not null);
    insert into orders (id, tenant_id, status, amount) values (1, 10, 'pending', 40), (2, 10, 'paid', 500), (3, 20, 'pending', 25);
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

function writeProject(dir: string, engine: Engine) {
  mkdirSync(path.join(dir, "claix", "routes"), { recursive: true });
  mkdirSync(path.join(dir, "claix", "agents"), { recursive: true });
  mkdirSync(path.join(dir, "claix", "guards"), { recursive: true });
  mkdirSync(path.join(dir, "claix", "tests"), { recursive: true });
  const table = engine.name === "postgres" ? "public.orders" : engine.name === "sqlserver" ? "dbo.orders" : `${DB}.orders`;
  writeFileSync(path.join(dir, "claix", "routes", "orders.yaml"), `
kind: open
tables:
  - name: orders
    columns: [id, tenant_id, status, amount]
`);
  writeFileSync(path.join(dir, "claix", "agents", "portal.yaml"), `
routes: [orders]
response_mode: raw
scope_mode: dynamic
scope:
  rules:
    - tables: [orders]
      any_of:
        - tenant_id: $tenant_id
`);
  writeFileSync(path.join(dir, "claix", "guards", "orders-update.yaml"), `
operation: update
rollback: true
execute_on_allow: false
rules:
  - id: pending-only
    title: Pending orders only
    applies_to: orders
    effect: allow
    on_unknown: deny
    allow_when:
      op: eq
      left: { op: col, row: old, column: status }
      right: { op: lit, type: text, value: pending }
    deny_message: Only pending orders may be updated.
`);
  writeFileSync(path.join(dir, "claix", "rollback.yaml"), `
rollback:
  enabled: true
  dir: .claix/rollbacks
  max_rows: 500
  retention_days: 7
  max_storage_mb: 100
`);
  writeFileSync(path.join(dir, "claix", "tests", "live.test.yaml"), `
suite: live orders
live: true
cases:
  - name: retrieve tenant 10
    kind: retrieve
    agent: portal
    route: orders
    tenant:
      tenant_id: 10
    sql: "select id, tenant_id, status from ${table}"
    expect:
      allowed: true
      row_count: 2
      every_row_matches:
        tenant_id: 10
  - name: guard allows pending update
    kind: guard
    sql: "update orders set status = 'cancelled' where id = 1"
    expect:
      decision: allow
      expected_row_count: 1
      would_execute: false
      rollback_capturable: true
  - name: guard denies paid update
    kind: guard
    sql: "update orders set status = 'cancelled' where id = 2"
    expect:
      decision: deny
`);
  writeFileSync(path.join(dir, "claix", "tests", "memory.test.yaml"), `
suite: ephemeral fixtures
fixtures:
  sql: |
    CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT NOT NULL);
    INSERT INTO orders VALUES (1, 'pending');
cases:
  - name: should not run on the live database
    kind: guard
    sql: UPDATE orders SET status = 'cancelled' WHERE id = 1
    expect:
      decision: allow
`);
}

function databaseUrl(engine: Engine) {
  const scheme = engine.name === "postgres" ? "postgres" : engine.name;
  const auth = `${scheme}://${ROLE}:${encodeURIComponent(enginePassword(engine))}@127.0.0.1:${engine.port}/${DB}`;
  return engine.name === "sqlserver" ? `${auth}?trustServerCertificate=true` : auth;
}

for (const engine of engines) {
  test(`policy-test e2e ${engine.name}: live READ ONLY cases pass and fixture suites skip`, { skip: !enabled || (engine.name === "sqlserver" && !mssqlHealthy()) }, () => {
    const cwd = mkdtempSync(path.join(tmpdir(), "claix-policy-e2e-"));
    try {
      setup(engine);
      writeProject(cwd, engine);
      const run = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), path.resolve("src/cli.ts"), "test", "--json", "--database-url", databaseUrl(engine)], {
        cwd,
        encoding: "utf8",
        env: {
          ...process.env,
          CLAIX_API_KEY: "policy-test-e2e-key-012345",
          CLAIX_CONFIG_DIR: path.join(cwd, "claix"),
          CLAIX_DATA_DIR: path.join(cwd, "data"),
          ...(engine.name === "sqlserver" ? {} : { CLAIX_DB_SSL: "disable" }),
          CLAIX_DB_SCHEMA: engine.name === "postgres" ? "public" : engine.name === "sqlserver" ? "dbo" : DB,
        },
      });
      assert.equal(run.status, 0, run.stdout + run.stderr);
      assert.doesNotMatch(run.stdout, new RegExp(enginePassword(engine)));
      const report = JSON.parse(run.stdout);
      assert.equal(report.ok, true, run.stdout);
      const live = report.suites.find((suite: { name: string }) => suite.name === "live orders");
      const memory = report.suites.find((suite: { name: string }) => suite.name === "ephemeral fixtures");
      assert.equal(live.status, "pass", run.stdout);
      assert.equal(memory.status, "skip", run.stdout);
      assert.equal(memory.skip_reason, "ephemeral_fixture_suite_skipped_on_live_db");
    } finally {
      teardown(engine);
    }
  });
}
