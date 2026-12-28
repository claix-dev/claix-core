// Live catalog readers against the local Docker engines. CLAIX_E2E=1.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { createConnection } from "mysql2/promise";
import postgres from "postgres";
import { readCatalogIdentity, readCatalogSnapshot } from "../src/guard/ddl/catalog-read.ts";
import { catalogWitnessHash } from "../src/guard/ddl/catalog-witness.ts";
import { mssqlAdmin, mssqlHealthy } from "./mssql-admin.ts";
import { withSqlServer } from "../src/db/target.ts";
import { sqlServerBound } from "../src/db/params.ts";
import type { SsrfPolicy } from "../src/db/net.ts";

const enabled = process.env.CLAIX_E2E === "1";
const policy: SsrfPolicy = { allowPrivate: true, allowMetadata: false } as SsrfPolicy;

test("live postgres catalog identity and snapshot", { skip: !enabled }, async () => {
  const sql = postgres({ host: "127.0.0.1", port: 5432, database: "shop", username: "shop_owner", password: "shop_owner_dev", ssl: false, max: 1 });
  try {
    await sql.unsafe(`
      drop table if exists catalog_lines;
      drop table if exists catalog_orders;
      create table catalog_orders (id int primary key, status text default 'open');
      create table catalog_lines (id int primary key, order_id int references catalog_orders(id));
      create index catalog_orders_status on catalog_orders (status);
    `);
    const query = async (text: string, params: unknown[] = []) => sql.unsafe(text, params as never[]) as Promise<Record<string, unknown>[]>;
    const identity = await readCatalogIdentity("postgres", query);
    assert.match(identity, /^shop\|/);
    const snapshot = await readCatalogSnapshot("postgres", query, [{ schema: "public", name: "catalog_orders", kind: "table" }], "public");
    assert.equal(snapshot.objects[0]?.exists, true);
    assert.equal(snapshot.objects[0]?.inboundForeignKeys?.some((fk) => /catalog_lines/.test(fk.definition ?? "")), true);
    assert.match(snapshot.objects[0]?.indexes?.find((item) => item.name === "catalog_orders_status")?.definition ?? "", /catalog_orders_status/);
  } finally {
    await sql.unsafe("drop table if exists catalog_lines; drop table if exists catalog_orders;");
    await sql.end({ timeout: 2 });
  }
});

async function mysqlSnapshot(port: number, engine: "mysql" | "mariadb") {
  const admin = await createConnection({ host: "127.0.0.1", port, user: "root", password: "root_dev", database: "shop", multipleStatements: true, allowPublicKeyRetrieval: true });
  try {
    await admin.query(`
      drop table if exists catalog_lines;
      drop table if exists catalog_orders;
      create table catalog_orders (id int not null auto_increment primary key, status varchar(20) default 'open');
      create table catalog_lines (id int primary key, order_id int, constraint fk_catalog_lines foreign key (order_id) references catalog_orders(id));
      alter table catalog_orders auto_increment = 10;
    `);
    const query = async (text: string, params: unknown[] = []) => {
      const [rows] = await admin.query(text, params);
      return rows as Record<string, unknown>[];
    };
    const first = await readCatalogSnapshot(engine, query, [{ schema: "shop", name: "catalog_orders", kind: "table" }], "shop");
    await admin.query("alter table catalog_orders auto_increment = 99");
    const second = await readCatalogSnapshot(engine, query, [{ schema: "shop", name: "catalog_orders", kind: "table" }], "shop");
    assert.match(String(first.objects[0]?.showCreateRaw), /AUTO_INCREMENT=10/i);
    assert.match(String(second.objects[0]?.showCreateRaw), /AUTO_INCREMENT=99/i);
    assert.equal(
      catalogWitnessHash({ dialect: engine, statementFingerprint: "fp", principalId: null, objects: first.objects }),
      catalogWitnessHash({ dialect: engine, statementFingerprint: "fp", principalId: null, objects: second.objects }),
    );
    assert.equal(first.objects[0]?.inboundForeignKeys?.some((fk) => fk.name === "fk_catalog_lines" || /catalog_lines/.test(fk.definition ?? "")), true);
    const identity = await readCatalogIdentity(engine, query);
    assert.match(identity, /^shop\|/);
    await admin.query("drop table if exists catalog_lines; drop table if exists catalog_orders;");
  } finally {
    await admin.end();
  }
}

test("live mysql catalog AUTO_INCREMENT witness", { skip: !enabled }, async () => {
  await mysqlSnapshot(3306, "mysql");
});

test("live mariadb catalog AUTO_INCREMENT witness", { skip: !enabled }, async () => {
  await mysqlSnapshot(3307, "mariadb");
});

test("live sqlserver catalog defaults and inbound foreign keys", { skip: !enabled || !mssqlHealthy() }, async () => {
  mssqlAdmin(`
    IF OBJECT_ID(N'dbo.catalog_lines', N'U') IS NOT NULL DROP TABLE dbo.catalog_lines;
    IF OBJECT_ID(N'dbo.catalog_orders', N'U') IS NOT NULL DROP TABLE dbo.catalog_orders;
    CREATE TABLE dbo.catalog_orders (id int NOT NULL PRIMARY KEY, status nvarchar(20) NOT NULL CONSTRAINT DF_catalog_orders_status DEFAULT N'open');
    CREATE TABLE dbo.catalog_lines (id int NOT NULL PRIMARY KEY, order_id int NOT NULL CONSTRAINT FK_catalog_lines_orders REFERENCES dbo.catalog_orders(id));
    CREATE INDEX IX_catalog_orders_status ON dbo.catalog_orders (status) INCLUDE (id);
  `, "shop");
  const target = {
    settings: {
      engine: "sqlserver" as const,
      host: "127.0.0.1",
      port: 1433,
      database: "shop",
      user: "sa",
      password: "ClaixLocal_Mssql1!",
      ssl: "require" as const,
      ca: null,
      schema: "dbo",
    },
    policy,
  };
  await withSqlServer(target, 15_000, async (conn) => {
    const query = async (text: string, params: unknown[] = []) => {
      const [rows] = await conn.query(sqlServerBound(text, params, "qmark"));
      return rows as Record<string, unknown>[];
    };
    const snapshot = await readCatalogSnapshot("sqlserver", query, [{ schema: "dbo", name: "catalog_orders", kind: "table" }], "dbo");
    assert.equal(snapshot.objects[0]?.constraints?.some((item) => item.name === "DF_catalog_orders_status"), true);
    assert.equal(snapshot.objects[0]?.inboundForeignKeys?.some((item) => item.name === "FK_catalog_lines_orders"), true);
    const identity = await readCatalogIdentity("sqlserver", query);
    assert.match(identity, /^shop\|/i);
  });
  const agent = {
    settings: {
      engine: "sqlserver" as const,
      host: "127.0.0.1",
      port: 1433,
      database: "shop",
      user: "claix_agent",
      password: "claix_agent_dev",
      ssl: "require" as const,
      ca: null,
      schema: "dbo",
    },
    policy,
  };
  await withSqlServer(agent, 15_000, async (conn) => {
    const query = async (text: string, params: unknown[] = []) => {
      const [rows] = await conn.query(sqlServerBound(text, params, "qmark"));
      return rows as Record<string, unknown>[];
    };
    const identity = await readCatalogIdentity("sqlserver", query);
    assert.match(identity, /^shop\|/i);
    assert.equal(identity.split("|")[1]?.length > 0, true);
  });
  mssqlAdmin(`
    IF OBJECT_ID(N'dbo.catalog_lines', N'U') IS NOT NULL DROP TABLE dbo.catalog_lines;
    IF OBJECT_ID(N'dbo.catalog_orders', N'U') IS NOT NULL DROP TABLE dbo.catalog_orders;
  `, "shop");
});

test("docker engines used by catalog e2e are reachable", { skip: !enabled }, () => {
  const names = execFileSync("docker", ["ps", "--format", "{{.Names}}"], { encoding: "utf8" });
  assert.match(names, /claix-e2e-pg/);
});
