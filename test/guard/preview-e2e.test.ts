// Live changes_preview on INSERT / UPDATE / DELETE. CLAIX_E2E=1.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { after } from "node:test";
import { e2eSchema, e2eSqlServer } from "../e2e-engine.ts";
import { testApp } from "../helpers.ts";
import { mssqlAdmin } from "../mssql-admin.ts";

const enabled = process.env.CLAIX_E2E === "1";
const db = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith("CLAIX_DB_")));
const engine = (process.env.CLAIX_DB_ENGINE ?? "postgres").toLowerCase();
const schema = e2eSchema();

function adminSql(sql: string) {
  const host = process.env.CLAIX_DB_HOST ?? "127.0.0.1";
  const port = process.env.CLAIX_DB_PORT ?? (engine === "postgres" ? "5432" : engine === "sqlserver" ? "1433" : engine === "mariadb" ? "3307" : "3306");
  if (engine === "postgres") {
    const attempts = [
      { cmd: "psql", args: ["-h", host, "-p", port, "-U", "shop_owner", "-d", "shop", "-v", "ON_ERROR_STOP=1", "-q", "-c", sql], env: { ...process.env, PGPASSWORD: "shop_owner_dev" } },
      { cmd: "docker", args: ["exec", "-e", "PGPASSWORD=shop_owner_dev", "claix-e2e-pg", "psql", "-U", "shop_owner", "-d", "shop", "-v", "ON_ERROR_STOP=1", "-q", "-c", sql] },
    ];
    for (const attempt of attempts) {
      try {
        execFileSync(attempt.cmd, attempt.args, { env: attempt.env, stdio: ["ignore", "pipe", "pipe"] });
        return;
      } catch { /* try the next client */ }
    }
    throw new Error(`postgres admin SQL failed: ${sql}`);
  }
  if (engine === "sqlserver") {
    mssqlAdmin(sql, "shop");
    return;
  }
  const client = engine === "mariadb" ? "mariadb" : "mysql";
  const container = engine === "mariadb" ? "claix-e2e-maria" : "claix-e2e-mysql";
  const attempts = [
    { cmd: client, args: ["-h", host, "-P", port, "-uroot", "-proot_dev", "shop", "-e", sql] },
    { cmd: "docker", args: ["exec", container, client, "-uroot", "-proot_dev", "shop", "-e", sql] },
  ];
  for (const attempt of attempts) {
    try {
      execFileSync(attempt.cmd, attempt.args, { stdio: ["ignore", "pipe", "pipe"] });
      return;
    } catch { /* try the next client */ }
  }
  throw new Error(`${engine} admin SQL failed: ${sql}`);
}

function q(name: string) {
  if (engine === "sqlserver") return `[${schema}].[${name}]`;
  if (engine === "postgres") return `${schema}.${name}`;
  return name;
}

function dropScratch() {
  if (engine === "sqlserver") {
    adminSql(`IF OBJECT_ID(N'dbo.preview_items', N'U') IS NOT NULL DROP TABLE dbo.preview_items`);
    return;
  }
  adminSql(`drop table if exists ${q("preview_items")}`);
}

function seed() {
  dropScratch();
  if (engine === "postgres") {
    adminSql(`create table ${q("preview_items")} (id int primary key, qty int not null)`);
    adminSql(`insert into ${q("preview_items")} values (2, 20)`);
    adminSql(`grant select on ${q("preview_items")} to claix_agent`);
    return;
  }
  if (engine === "sqlserver") {
    adminSql(`CREATE TABLE dbo.preview_items (id int NOT NULL PRIMARY KEY, qty int NOT NULL)`);
    adminSql(`INSERT INTO dbo.preview_items (id, qty) VALUES (2, 20)`);
    adminSql(`GRANT SELECT ON dbo.preview_items TO claix_agent`);
    return;
  }
  adminSql(`create table preview_items (id int primary key, qty int not null)`);
  adminSql(`insert into preview_items values (2, 20)`);
  adminSql(`grant select on shop.preview_items to 'claix_agent'@'%'`);
}

function guardDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-preview-e2e-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  const table = engine === "mysql" || engine === "mariadb" ? "preview_items" : `${schema}.preview_items`;
  for (const operation of ["insert", "update", "delete"]) {
    writeFileSync(path.join(dir, "guards", `preview-${operation}.yaml`), `
operation: ${operation}
rules:
  - title: Preview ${operation}
    applies_to: ${table}
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: denied
`);
  }
  return dir;
}

after(() => {
  if (enabled) dropScratch();
});

test("e2e: INSERT UPDATE DELETE changes_preview", { skip: !enabled }, async () => {
  if (e2eSqlServer && process.env.CLAIX_E2E !== "1") return;
  seed();
  const { call, close } = testApp(db, guardDir());
  const table = engine === "mysql" || engine === "mariadb" ? "preview_items" : `${schema}.preview_items`;
  try {
    const inserted = await call("POST", "/check-sql", { sql: `insert into ${table} (id, qty) values (3, 9)`, dry_run: true });
    assert.equal(inserted.body.allowed, true, JSON.stringify(inserted.body));
    assert.equal(inserted.body.dry_run, true);
    assert.equal(inserted.body.executed, false);
    assert.equal(inserted.body.changes_preview.operation, "insert");
    assert.equal(Number(inserted.body.changes_preview.rows[0].after.qty), 9);

    const updated = await call("POST", "/check-sql", { sql: `update ${table} set qty = 8 where id = 2`, dry_run: true });
    assert.equal(updated.body.allowed, true, JSON.stringify(updated.body));
    assert.equal(Number(updated.body.changes_preview.rows[0].before.qty), 20);
    assert.equal(Number(updated.body.changes_preview.rows[0].after.qty), 8);

    const deleted = await call("POST", "/check-sql", { sql: `delete from ${table} where id = 2`, dry_run: true });
    assert.equal(deleted.body.allowed, true, JSON.stringify(deleted.body));
    assert.equal(deleted.body.changes_preview.rows[0].after, null);
    assert.equal(Number(deleted.body.changes_preview.rows[0].before.qty), 20);
  } finally {
    await close();
  }
});
