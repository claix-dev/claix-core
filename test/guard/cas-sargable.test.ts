import assert from "node:assert/strict";
import test from "node:test";
import mysql from "mysql2/promise";
import { buildCasBatches } from "../../src/guard/cas.ts";
import type { LiveTable } from "../../src/guard/types.ts";

const varcharLive: LiveTable = {
  schema: "shop",
  name: "orders",
  kind: "table",
  columns: [
    { name: "id", type: "string", cast: "varchar(32)", generated: false, isPrimaryKey: true },
    { name: "amount", type: "numeric", cast: null, generated: false, isPrimaryKey: false },
  ],
};

test("MySQL CAS keeps a SARGable VARCHAR PK equality and adds a binary filter", () => {
  const batches = buildCasBatches({
    dialect: "mysql",
    sql: "update orders set amount = 1 where id = 'ord_123'",
    params: [],
    live: varcharLive,
    columns: ["id", "amount"],
    rows: [{ pk: ["ord_123"], values: { id: "ord_123", amount: 50 } }],
  });
  assert.equal(batches.length, 1);
  assert.match(batches[0].sql, /`shop`\.`orders`\.`id` = \? AND CAST\(`shop`\.`orders`\.`id` AS BINARY\) <=> CAST\(\? AS BINARY\)/);
  assert.deepEqual(batches[0].params, ["ord_123", "ord_123", 50]);
});

test("SQL Server CAS keeps a SARGable VARCHAR PK equality and adds a hex filter", () => {
  const batches = buildCasBatches({
    dialect: "sqlserver",
    sql: "update orders set amount = 1 where id = 'ord_123'",
    params: [],
    live: { ...varcharLive, schema: "dbo" },
    columns: ["id", "amount"],
    rows: [{ pk: ["ord_123"], values: { id: "ord_123", amount: 50 } }],
  });
  assert.equal(batches.length, 1);
  assert.match(batches[0].sql, /\[dbo\]\.\[orders\]\.\[id\] = @p1 AND CONVERT\(varchar\(max\), CONVERT\(varbinary\(max\), \[dbo\]\.\[orders\]\.\[id\]\), 2\)/);
  assert.deepEqual(batches[0].params.slice(0, 2), ["ord_123", "ord_123"]);
});

test("SQL Server CAS casts decimal driver text before the binary compare", () => {
  const batches = buildCasBatches({
    dialect: "sqlserver",
    sql: "update orders set amount = 3 where id = 2",
    params: [],
    live: {
      schema: "dbo",
      name: "orders",
      kind: "table",
      columns: [
        { name: "id", type: "int", cast: "int", generated: false, isPrimaryKey: true },
        { name: "amount", type: "numeric", cast: "decimal(38,10)", generated: false, isPrimaryKey: false },
      ],
    },
    columns: ["id", "amount"],
    rows: [{ pk: [2], values: { id: 2, amount: "890.50" } }],
  });
  assert.equal(batches.length, 1);
  assert.match(batches[0].sql, /CAST\(\[dbo\]\.\[orders\]\.\[amount\] AS decimal\(38,10\)\)/);
  assert.match(batches[0].sql, /CAST\(@p2 AS decimal\(38,10\)\)/);
  assert.deepEqual(batches[0].params, [2, "890.50"]);
});

async function mysqlUp(port: number): Promise<boolean> {
  try {
    const conn = await mysql.createConnection({
      host: "127.0.0.1",
      port,
      user: "root",
      password: "root_dev",
      connectTimeout: 1500,
    });
    await conn.query("select 1");
    await conn.end();
    return true;
  } catch {
    return false;
  }
}

async function explainPk(port: number, engine: string) {
  const conn = await mysql.createConnection({
    host: "127.0.0.1",
    port,
    user: "root",
    password: "root_dev",
    multipleStatements: true,
  });
  const db = `claix_cas_${engine}_${Date.now()}`;
  try {
    await conn.query(`create database \`${db}\``);
    await conn.query(`use \`${db}\``);
    await conn.query("create table orders (id varchar(32) primary key, amount int not null)");
    await conn.query("insert into orders values ('ord_123', 50), ('ord_999', 10)");
    const [rows] = await conn.query(
      "explain select id from orders where id = ? AND CAST(id AS BINARY) <=> CAST(? AS BINARY)",
      ["ord_123", "ord_123"],
    ) as [Record<string, unknown>[], unknown];
    const plan = rows[0] ?? {};
    const key = String(plan.key ?? plan.KEY ?? "");
    const type = String(plan.type ?? plan.TYPE ?? "").toLowerCase();
    assert.notEqual(type, "all", `${engine} EXPLAIN used a full table scan: ${JSON.stringify(plan)}`);
    assert.match(key, /primary/i, `${engine} EXPLAIN did not use PRIMARY: ${JSON.stringify(plan)}`);
  } finally {
    await conn.query(`drop database if exists \`${db}\``).catch(() => {});
    await conn.end();
  }
}

const mysqlLive = await mysqlUp(3306);
const mariaLive = await mysqlUp(3307);

test("MySQL EXPLAIN uses PRIMARY for a VARCHAR PK CAS predicate", { skip: !mysqlLive }, async () => {
  await explainPk(3306, "mysql");
});

test("MariaDB EXPLAIN uses PRIMARY for a VARCHAR PK CAS predicate", { skip: !mariaLive }, async () => {
  await explainPk(3307, "mariadb");
});
