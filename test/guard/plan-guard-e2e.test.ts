// Live plan_guard on PostgreSQL, MySQL, MariaDB and SQL Server with a SELECT-only role.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { withGuardSession } from "../../src/guard/session.ts";
import { clearPlanCatalogCache } from "../../src/guard/plan/indexes.ts";
import type { PlanGuardConfig } from "../../src/guard/plan/types.ts";
import type { SsrfPolicy } from "../../src/db/net.ts";
import { mssqlAdmin, mssqlHealthy } from "../mssql-admin.ts";

const enabled = process.env.CLAIX_E2E === "1";
const policy: SsrfPolicy = { allowPrivate: true, allowMetadata: false } as SsrfPolicy;
const MYSQL_2000 = `
  insert into claix_plan_orders (id, tenant_id, status, external_ref, amount)
  select n, 1, 'open', concat('ref-', n), 10 from (
    select a.n + b.n * 10 + c.n * 100 + d.n * 1000 + 1 as n
    from (select 0 n union all select 1 union all select 2 union all select 3 union all select 4 union all select 5 union all select 6 union all select 7 union all select 8 union all select 9) a
    cross join (select 0 n union all select 1 union all select 2 union all select 3 union all select 4 union all select 5 union all select 6 union all select 7 union all select 8 union all select 9) b
    cross join (select 0 n union all select 1 union all select 2 union all select 3 union all select 4 union all select 5 union all select 6 union all select 7 union all select 8 union all select 9) c
    cross join (select 0 n union all select 1 union all select 2 union all select 3 union all select 4 union all select 5 union all select 6 union all select 7 union all select 8 union all select 9) d
  ) seq where n <= 2000;
`;

const PLAN: PlanGuardConfig = {
  block_full_table_scan: true,
  full_scan_min_rows: 1000,
  max_estimated_rows: null,
  max_plan_cost: null,
  require_fk_indexes: true,
};

function permit(operation: "update" | "delete", table: string): StoredRule {
  return {
    guardId: "plan",
    guardName: "plan",
    revision: 1,
    operation,
    id: `plan#${operation}`,
    planGuard: PLAN,
    rule: {
      title: "permit",
      explanation: "permit",
      applies_to: [table],
      deny_when: { op: "lit", type: "boolean", value: true },
      effect: "allow",
      on_unknown: "deny",
      deny_message: "no",
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
    },
  };
}

function sh(container: string, args: string[], input: string) {
  execFileSync("docker", ["exec", "-i", container, ...args], { input, stdio: ["pipe", "pipe", "pipe"] });
}

type Engine = {
  name: string;
  schema: string;
  table: string;
  dialect: "postgres" | "mysql" | "sqlserver";
  setup: (withIndex: boolean, withFkIndex: boolean) => void;
  teardown: () => void;
  target: () => { settings: never; policy: SsrfPolicy };
};

const engines: Engine[] = [
  {
    name: "postgres",
    schema: "public",
    table: "public.claix_plan_orders",
    dialect: "postgres",
    setup: (withIndex, withFkIndex) => sh("claix-e2e-pg", ["psql", "-U", "shop_owner", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-q"], `
      drop table if exists claix_plan_notes;
      drop table if exists claix_plan_orders;
      create table claix_plan_orders (id int primary key, tenant_id int not null, status text not null, external_ref text not null, amount int not null);
      create index claix_plan_orders_tenant_status on claix_plan_orders (tenant_id, status);
      insert into claix_plan_orders select g, 1, 'open', 'ref-' || g, 10 from generate_series(1, 2000) g;
      ${withIndex ? "create index claix_plan_orders_external_ref on claix_plan_orders (external_ref);" : ""}
      analyze claix_plan_orders;
      create table claix_plan_notes (id int primary key, order_id int not null references claix_plan_orders(id));
      ${withFkIndex ? "create index claix_plan_notes_order_id on claix_plan_notes (order_id);" : ""}
      grant select on claix_plan_orders, claix_plan_notes to claix_agent;
    `),
    teardown: () => sh("claix-e2e-pg", ["psql", "-U", "shop_owner", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-q"], "drop table if exists claix_plan_notes; drop table if exists claix_plan_orders;"),
    target: () => ({ settings: { engine: "postgres", host: "127.0.0.1", port: 5432, database: "postgres", user: "claix_agent", password: "claix_agent_dev", ssl: "disable", ca: null, schema: "public" } as never, policy }),
  },
  {
    name: "mysql",
    schema: "shop",
    table: "shop.claix_plan_orders",
    dialect: "mysql",
    setup: (withIndex, withFkIndex) => sh("claix-e2e-mysql", ["mysql", "-uroot", "-proot_dev", "shop"], `
      drop table if exists claix_plan_notes;
      drop table if exists claix_plan_orders;
      create table claix_plan_orders (id int primary key, tenant_id int not null, status varchar(20) not null, external_ref varchar(40) not null, amount int not null, index (tenant_id, status));
      ${MYSQL_2000}
      ${withIndex ? "create index claix_plan_orders_external_ref on claix_plan_orders (external_ref);" : ""}
      analyze table claix_plan_orders;
      create table claix_plan_notes (id int primary key, order_id int not null, foreign key (order_id) references claix_plan_orders(id));
      ${withFkIndex ? "create index claix_plan_notes_order_id on claix_plan_notes (order_id);" : ""}
      grant select on shop.claix_plan_orders to 'claix_agent'@'%';
      grant select on shop.claix_plan_notes to 'claix_agent'@'%';
    `),
    teardown: () => sh("claix-e2e-mysql", ["mysql", "-uroot", "-proot_dev", "shop"], "drop table if exists claix_plan_notes; drop table if exists claix_plan_orders;"),
    target: () => ({ settings: { engine: "mysql", host: "127.0.0.1", port: 3306, database: "shop", user: "claix_agent", password: "claix_agent_dev", ssl: "disable", ca: null, schema: "shop" } as never, policy }),
  },
  {
    name: "mariadb",
    schema: "shop",
    table: "shop.claix_plan_orders",
    dialect: "mysql",
    setup: (withIndex, withFkIndex) => sh("claix-e2e-maria", ["mariadb", "-uroot", "-proot_dev", "shop"], `
      drop table if exists claix_plan_notes;
      drop table if exists claix_plan_orders;
      create table claix_plan_orders (id int primary key, tenant_id int not null, status varchar(20) not null, external_ref varchar(40) not null, amount int not null, index (tenant_id, status));
      ${MYSQL_2000}
      ${withIndex ? "create index claix_plan_orders_external_ref on claix_plan_orders (external_ref);" : ""}
      analyze table claix_plan_orders;
      create table claix_plan_notes (id int primary key, order_id int not null, foreign key (order_id) references claix_plan_orders(id));
      ${withFkIndex ? "create index claix_plan_notes_order_id on claix_plan_notes (order_id);" : ""}
      grant select on shop.claix_plan_orders to 'claix_agent'@'%';
      grant select on shop.claix_plan_notes to 'claix_agent'@'%';
    `),
    teardown: () => sh("claix-e2e-maria", ["mariadb", "-uroot", "-proot_dev", "shop"], "drop table if exists claix_plan_notes; drop table if exists claix_plan_orders;"),
    target: () => ({ settings: { engine: "mariadb", host: "127.0.0.1", port: 3307, database: "shop", user: "claix_agent", password: "claix_agent_dev", ssl: "disable", ca: null, schema: "shop" } as never, policy }),
  },
  {
    name: "sqlserver",
    schema: "dbo",
    table: "dbo.claix_plan_orders",
    dialect: "sqlserver",
    setup: (withIndex, withFkIndex) => mssqlAdmin(`
      IF OBJECT_ID(N'dbo.claix_plan_notes', N'U') IS NOT NULL DROP TABLE dbo.claix_plan_notes;
      IF OBJECT_ID(N'dbo.claix_plan_orders', N'U') IS NOT NULL DROP TABLE dbo.claix_plan_orders;
      CREATE TABLE dbo.claix_plan_orders (id int NOT NULL PRIMARY KEY, tenant_id int NOT NULL, status nvarchar(20) NOT NULL, external_ref nvarchar(40) NOT NULL, amount int NOT NULL);
      CREATE INDEX claix_plan_orders_tenant_status ON dbo.claix_plan_orders (tenant_id, status);
      WITH seq AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM seq WHERE n < 2000)
      INSERT INTO dbo.claix_plan_orders (id, tenant_id, status, external_ref, amount)
      SELECT n, 1, N'open', CONCAT(N'ref-', n), 10 FROM seq OPTION (MAXRECURSION 2000);
      ${withIndex ? "CREATE INDEX claix_plan_orders_external_ref ON dbo.claix_plan_orders (external_ref);" : ""}
      CREATE TABLE dbo.claix_plan_notes (id int NOT NULL PRIMARY KEY, order_id int NOT NULL REFERENCES dbo.claix_plan_orders(id));
      ${withFkIndex ? "CREATE INDEX claix_plan_notes_order_id ON dbo.claix_plan_notes (order_id);" : ""}
      GRANT SELECT ON dbo.claix_plan_orders TO claix_agent;
      GRANT SELECT ON dbo.claix_plan_notes TO claix_agent;
    `, "shop"),
    teardown: () => mssqlAdmin(`
      IF OBJECT_ID(N'dbo.claix_plan_notes', N'U') IS NOT NULL DROP TABLE dbo.claix_plan_notes;
      IF OBJECT_ID(N'dbo.claix_plan_orders', N'U') IS NOT NULL DROP TABLE dbo.claix_plan_orders;
    `, "shop"),
    target: () => ({ settings: { engine: "sqlserver", host: "127.0.0.1", port: 1433, database: "shop", user: "claix_agent", password: "claix_agent_dev", ssl: "require", ca: null, schema: "dbo" } as never, policy }),
  },
];

async function decide(engine: Engine, sql: string, operation: "update" | "delete") {
  const target = engine.target();
  return await withGuardSession(target as never, (session) => check({
    dialect: engine.dialect,
    sql,
    params: [],
    rules: [permit(operation, engine.table)],
    unmatched: "deny",
    sessionSchema: engine.schema,
    now: "2026-11-04T12:00:00.000Z",
    recent: () => Promise.resolve(0),
    open: (work) => work(session),
  }));
}

for (const engine of engines) {
  test(`e2e ${engine.name}: plan_guard blocks unindexed scans and missing FK indexes`, {
    skip: !enabled || (engine.name === "sqlserver" && !mssqlHealthy()),
  }, async () => {
    clearPlanCatalogCache();
    engine.setup(false, false);
    try {
      const byId = await decide(engine, "update claix_plan_orders set amount = 11 where id = 7", "update");
      assert.equal(byId.allowed, true, `${engine.name} id: ${byId.code} ${byId.reason}`);

      const scan = await decide(engine, "update claix_plan_orders set amount = 11 where external_ref = 'ref-7'", "update");
      assert.equal(scan.allowed, false, `${engine.name} scan: ${scan.code} ${scan.reason}`);
      assert.equal(scan.code, "full_table_scan_blocked", `${engine.name} ${scan.reason}`);

      const mixedOr = await decide(engine, "update claix_plan_orders set amount = 11 where id = 7 or external_ref = 'ext_7'", "update");
      assert.equal(mixedOr.allowed, false, `${engine.name} or: ${mixedOr.code} ${mixedOr.reason}`);
      assert.equal(mixedOr.code, "full_table_scan_blocked", `${engine.name} ${mixedOr.reason}`);

      const lowered = await decide(engine, "update claix_plan_orders set amount = 11 where lower(status) = 'pending'", "update");
      assert.equal(lowered.allowed, false, `${engine.name} lower: ${lowered.code} ${lowered.reason}`);
      assert.equal(lowered.code, "full_table_scan_blocked", `${engine.name} ${lowered.reason}`);

      const leading = await decide(engine, "update claix_plan_orders set amount = 11 where external_ref like '%abc'", "update");
      assert.equal(leading.allowed, false, `${engine.name} like: ${leading.code} ${leading.reason}`);
      assert.equal(leading.code, "full_table_scan_blocked", `${engine.name} ${leading.reason}`);

      engine.setup(true, false);
      clearPlanCatalogCache();
      const indexed = await decide(engine, "update claix_plan_orders set amount = 11 where external_ref = 'ref-7'", "update");
      assert.equal(indexed.allowed, true, `${engine.name} indexed: ${indexed.code} ${indexed.reason}`);

      if (engine.name === "sqlserver") {
        mssqlAdmin("ALTER INDEX claix_plan_orders_external_ref ON dbo.claix_plan_orders DISABLE;", "shop");
        clearPlanCatalogCache();
        const disabled = await decide(engine, "update claix_plan_orders set amount = 11 where external_ref = 'ref-7'", "update");
        assert.equal(disabled.allowed, false, `${engine.name} disabled index: ${disabled.code} ${disabled.reason}`);
        assert.equal(disabled.code, "full_table_scan_blocked", `${engine.name} ${disabled.reason}`);
        mssqlAdmin("ALTER INDEX claix_plan_orders_external_ref ON dbo.claix_plan_orders REBUILD;", "shop");
        clearPlanCatalogCache();
      }

      const del = await decide(engine, "delete from claix_plan_orders where id = 7", "delete");
      const amountOnly = await decide(engine, "update claix_plan_orders set amount = 50 where id = 7", "update");
      assert.equal(amountOnly.allowed, true, `${engine.name} amount: ${amountOnly.code} ${amountOnly.reason}`);
      if (engine.name === "mysql" || engine.name === "mariadb") {
        // InnoDB refuses a foreign key without a supporting index, so the child is already covered.
        assert.equal(del.allowed, true, `${engine.name} innodb fk: ${del.code} ${del.reason}`);
        const pkUpdate = await decide(engine, "update claix_plan_orders set id = 9999 where id = 7", "update");
        assert.equal(pkUpdate.allowed, true, `${engine.name} innodb pk: ${pkUpdate.code} ${pkUpdate.reason}`);
      } else {
        assert.equal(del.allowed, false, `${engine.name} fk: ${del.code} ${del.reason}`);
        assert.equal(del.code, "unindexed_foreign_key_blocked", `${engine.name} ${del.reason}`);
        assert.match(del.reason, /claix_plan_notes\.order_id/);
        const pkUpdate = await decide(engine, "update claix_plan_orders set id = 9999 where id = 7", "update");
        assert.equal(pkUpdate.allowed, false, `${engine.name} pk update: ${pkUpdate.code} ${pkUpdate.reason}`);
        assert.equal(pkUpdate.code, "unindexed_foreign_key_blocked", `${engine.name} ${pkUpdate.reason}`);
        engine.setup(true, true);
        clearPlanCatalogCache();
        const delOk = await decide(engine, "delete from claix_plan_orders where id = 7", "delete");
        assert.equal(delOk.allowed, true, `${engine.name} fk indexed: ${delOk.code} ${delOk.reason}`);
      }
    } finally {
      engine.teardown();
    }
  });
}
