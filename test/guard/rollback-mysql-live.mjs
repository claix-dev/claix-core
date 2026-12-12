// Live MySQL rollback smoke: needs a running MySQL with SELECT+PROCESS on shop.
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import mysql from "mysql2/promise";
import { loadConfig } from "../../src/config/index.ts";
import { createContext, createLogger } from "../../src/context.ts";
import { readEnv } from "../../src/env.ts";
import { checkSql } from "../../src/guard/handler.ts";
import { Tracer } from "../../src/trace.ts";

const host = process.env.MYSQL_HOST ?? "127.0.0.1";
const port = Number(process.env.MYSQL_PORT ?? 3307);

async function waitReady() {
  for (let i = 0; i < 60; i++) {
    try {
      const conn = await mysql.createConnection({
        host, port, user: "root", password: "root", allowPublicKeyRetrieval: true,
      });
      await conn.query("select 1");
      await conn.end();
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  throw new Error("mysql not ready");
}

await waitReady();
const admin = await mysql.createConnection({
  host, port, user: "root", password: "root", multipleStatements: true, allowPublicKeyRetrieval: true,
});
await admin.query(`
  create database if not exists shop;
  use shop;
  drop table if exists items;
  create table items (
    id int primary key,
    name varchar(64) not null,
    qty int not null
  ) engine=InnoDB;
  insert into items values (1, 'a', 10), (2, 'b', 20), (3, 'c', 30);
  create user if not exists 'claix_agent'@'%' identified by 'claix_agent_dev';
  grant select, process, trigger on *.* to 'claix_agent'@'%';
  flush privileges;
`);
await admin.end();

const configDir = mkdtempSync(path.join(tmpdir(), "claix-mysql-cfg-"));
const dataDir = mkdtempSync(path.join(tmpdir(), "claix-mysql-data-"));
const rollbackDir = path.join(dataDir, "rollbacks");
mkdirSync(path.join(configDir, "guards"), { recursive: true });
writeFileSync(path.join(configDir, "rollback.yaml"), `rollback:\n  enabled: true\n  dir: ${rollbackDir.replace(/\\/g, "/")}\n  max_rows: 50\n`);
writeFileSync(path.join(configDir, "guards", "items-delete.yaml"), `
operation: delete
rollback: true
rules:
  - title: one row
    applies_to: items
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: one row only
`);

const prev = { ...process.env };
Object.assign(process.env, {
  CLAIX_API_KEY: "test-key-0123456789abcdef",
  CLAIX_CONFIG_DIR: configDir,
  CLAIX_DATA_DIR: dataDir,
  CLAIX_DB_ENGINE: "mysql",
  CLAIX_DB_HOST: host,
  CLAIX_DB_PORT: String(port),
  CLAIX_DB_NAME: "shop",
  CLAIX_DB_USER: "claix_agent",
  CLAIX_DB_PASSWORD: "claix_agent_dev",
  CLAIX_DB_SSL: "disable",
  CLAIX_ALLOW_PRIVATE_DB: "1",
});

try {
  const env = readEnv();
  const config = loadConfig(env.configDir, env.db?.schema ?? "shop");
  const log = createLogger("warn", () => {});
  const ctx = createContext(env, config, new Tracer(dataDir, false, () => {}), log);
  const cwd = process.cwd();
  process.chdir(dataDir);
  try {
    const res = await checkSql(ctx, { sql: "delete from items where id = 2", params: [] });
    assert.equal(res.allowed, true, res.reason);
    assert.equal(res.rollback?.status, "ready", JSON.stringify(res));
    assert.equal(res.rollback?.rows, 1);
    console.log("mysql rollback ok", res.rollback);
  } finally {
    process.chdir(cwd);
  }
} finally {
  for (const key of Object.keys(process.env)) {
    if (!(key in prev)) delete process.env[key];
    else process.env[key] = prev[key];
  }
  rmSync(configDir, { recursive: true, force: true });
  rmSync(dataDir, { recursive: true, force: true });
}
