// Live mask parity on PostgreSQL, MySQL, MariaDB and SQL Server. SQLite is covered
// by mask.test.ts. CLAIX_E2E=1. SQL Server also needs the mssql container.
import assert from "node:assert/strict";
import test from "node:test";
import { openSqlServer } from "../../src/db/sqlserver.ts";
import { MASK_PRESETS, maskSql, type MaskPreset } from "../../src/retrieve/mask.ts";
import type { ScopeEngine } from "../../src/retrieve/scope-rewrite.ts";
import { dropMssqlDatabase, mssqlAdmin, mssqlHealthy, MSSQL_SA_PASSWORD } from "../mssql-admin.ts";

const enabled = process.env.CLAIX_E2E === "1";

const INPUTS: (string | null)[] = [
  "alice@example.com",
  "a@b.co",
  "no-at-sign",
  "@leading.com",
  "trailing@",
  "",
  "ñandú@dominio.es",
  "4111222233334444",
  "1234",
  "+34611223344",
  "12345",
  "cus_123456789",
  "short",
  null,
];

const EXPECTED: Record<MaskPreset, (string | null)[]> = {
  redact: INPUTS.map((value) => value == null ? null : "[REDACTED]"),
  email: ["a***@example.com", "a***@b.co", "[REDACTED]", "[REDACTED]", "[REDACTED]", "[REDACTED]", "ñ***@dominio.es", "[REDACTED]", "[REDACTED]", "[REDACTED]", "[REDACTED]", "[REDACTED]", "[REDACTED]", null],
  last4: ["****.com", "****b.co", "****sign", "****.com", "****ing@", "****", "****o.es", "****4444", "****", "****3344", "****", "****6789", "****", null],
  phone: ["al***om", "***", "no***gn", "@l***om", "tr***g@", "***", "ña***es", "41***44", "***", "+3***44", "***", "cu***89", "***", null],
  prefix: ["alic***", "***", "no-a***", "@lea***", "trai***", "***", "ñand***", "4111***", "***", "+346***", "***", "cus_***", "***", null],
};

type Engine = {
  name: string;
  scope: ScopeEngine;
  ident: string;
  table: string;
  setup: () => Promise<void>;
  run: (sql: string) => Promise<Record<string, unknown>[]>;
  teardown: () => Promise<void>;
};

function cell(row: Record<string, unknown>, key: string): unknown {
  return row[key] ?? row[key.toUpperCase()] ?? row[key.toLowerCase()];
}

async function postgres(): Promise<Engine> {
  const postgres = (await import("postgres")).default;
  const sql = postgres({
    host: "127.0.0.1",
    port: 5432,
    database: "postgres",
    username: "shop_owner",
    password: "shop_owner_dev",
    max: 1,
    prepare: false,
  });
  return {
    name: "postgres",
    scope: "postgresql",
    ident: `"value"`,
    table: "claix_mask_parity",
    setup: async () => {
      await sql.unsafe("drop table if exists claix_mask_parity");
      await sql.unsafe("create table claix_mask_parity (id int primary key, value text)");
      for (const [index, value] of INPUTS.entries()) {
        await sql`insert into claix_mask_parity (id, value) values (${index + 1}, ${value})`;
      }
    },
    run: async (query) => await sql.unsafe(query) as Record<string, unknown>[],
    teardown: async () => {
      await sql.unsafe("drop table if exists claix_mask_parity");
      await sql.end({ timeout: 2 });
    },
  };
}

async function mysqlEngine(name: "mysql" | "mariadb", port: number): Promise<Engine> {
  const mysql = await import("mysql2/promise");
  const conn = await mysql.createConnection({
    host: "127.0.0.1",
    port,
    user: "root",
    password: "root_dev",
    charset: "utf8mb4",
    allowPublicKeyRetrieval: true,
  });
  const db = `claix_mask_${name}`;
  return {
    name,
    scope: name,
    ident: "`value`",
    table: `\`${db}\`.claix_mask_parity`,
    setup: async () => {
      await conn.query(`create database if not exists \`${db}\` character set utf8mb4`);
      await conn.query(`use \`${db}\``);
      await conn.query("drop table if exists claix_mask_parity");
      await conn.query("create table claix_mask_parity (id int primary key, value text)");
      for (const [index, value] of INPUTS.entries()) {
        await conn.query("insert into claix_mask_parity (id, value) values (?, ?)", [index + 1, value]);
      }
    },
    run: async (query) => {
      const [rows] = await conn.query(query);
      return rows as Record<string, unknown>[];
    },
    teardown: async () => {
      await conn.query(`drop database if exists \`${db}\``);
      await conn.end();
    },
  };
}

async function sqlserver(): Promise<Engine> {
  const db = "claix_mask_parity";
  let conn: Awaited<ReturnType<typeof openSqlServer>> | null = null;
  return {
    name: "sqlserver",
    scope: "sqlserver",
    ident: "[value]",
    table: "[dbo].[samples]",
    setup: async () => {
      dropMssqlDatabase(db);
      mssqlAdmin(`CREATE DATABASE [${db}]`);
      mssqlAdmin(`
        CREATE TABLE dbo.samples (id int NOT NULL PRIMARY KEY, value nvarchar(80) NULL);
      `, db);
      for (const [index, value] of INPUTS.entries()) {
        const literal = value == null ? "NULL" : `N'${value.replace(/'/g, "''")}'`;
        mssqlAdmin(`INSERT INTO dbo.samples (id, value) VALUES (${index + 1}, ${literal});`, db);
      }
      conn = await openSqlServer({
        host: "127.0.0.1",
        address: "127.0.0.1",
        port: 1433,
        database: db,
        username: "sa",
        password: MSSQL_SA_PASSWORD,
        ssl: "require",
        ca: null,
        resolveHost: async () => "127.0.0.1",
        readOnlyIntent: true,
      });
    },
    run: async (query) => {
      const [rows] = await conn!.query(query);
      return rows;
    },
    teardown: async () => {
      conn?.destroy();
      dropMssqlDatabase(db);
    },
  };
}

async function assertParity(engine: Engine) {
  await engine.setup();
  try {
    for (const preset of MASK_PRESETS) {
      const rows = await engine.run(`select ${maskSql(preset, engine.ident, engine.scope)} as masked from ${engine.table} order by id`);
      const actual = rows.map((row) => {
        const value = cell(row, "masked");
        return value == null ? null : String(value);
      });
      assert.deepEqual(actual, EXPECTED[preset], `${engine.name} ${preset}`);
    }
    const email = maskSql("email", engine.ident, engine.scope);
    const oracle = await engine.run(`select ${email} as masked from ${engine.table} where ${email} = ${engine.scope === "sqlserver" ? "N" : ""}'alice@example.com'`);
    assert.equal(oracle.length, 0, `${engine.name} oracle equality`);
  } finally {
    await engine.teardown();
  }
}

test("e2e postgres mask presets match the matrix", { skip: !enabled }, async () => {
  await assertParity(await postgres());
});

test("e2e mysql mask presets match the matrix", { skip: !enabled }, async () => {
  await assertParity(await mysqlEngine("mysql", 3306));
});

test("e2e mariadb mask presets match the matrix", { skip: !enabled }, async () => {
  await assertParity(await mysqlEngine("mariadb", 3307));
});

test("e2e sqlserver mask presets match the matrix, including empty strings", { skip: !enabled || !mssqlHealthy() }, async () => {
  await assertParity(await sqlserver());
});

const AUDIT_EMAILS = [
  "secret_part@internal.corp@evil.com",
  "a@@b.com",
  "alice @acme.com",
  "alice@acme.com\n",
  "alice@acme.com",
];
const AUDIT_EMAIL_MASKS = ["[REDACTED]", "[REDACTED]", "[REDACTED]", "[REDACTED]", "a***@acme.com"];

test("e2e postgres email fail-closed, CHAR trim, bigint and uuid masks", { skip: !enabled }, async () => {
  const engine = await postgres();
  await engine.setup();
  try {
    await engine.run("alter table claix_mask_parity add column pin char(10)");
    await engine.run("alter table claix_mask_parity add column card bigint");
    await engine.run("alter table claix_mask_parity add column uid uuid");
    await engine.run("update claix_mask_parity set pin = '1234', card = 4111222233334444, uid = '123e4567-e89b-12d3-a456-426614174000' where id = 1");
    await engine.run("update claix_mask_parity set card = null, uid = null where id = 14");
    for (const [index, value] of AUDIT_EMAILS.entries()) {
      await engine.run(`update claix_mask_parity set value = '${value.replace(/'/g, "''")}' where id = ${index + 1}`);
    }
    const emails = await engine.run(`select ${maskSql("email", `"value"`, "postgresql")} as masked from claix_mask_parity where id <= 5 order by id`);
    assert.deepEqual(emails.map((row) => String(cell(row, "masked"))), AUDIT_EMAIL_MASKS);
    const pin = (await engine.run(`select ${maskSql("prefix", `"pin"`, "postgresql")} as prefix, ${maskSql("last4", `"pin"`, "postgresql")} as last4 from claix_mask_parity where id = 1`))[0];
    assert.equal(cell(pin, "prefix"), "***");
    assert.equal(cell(pin, "last4"), "****");
    const cards = await engine.run(`select id, ${maskSql("last4", `"card"`, "postgresql")} as card, ${maskSql("redact", `"uid"`, "postgresql")} as uid from claix_mask_parity where id in (1, 14) order by id`);
    assert.equal(cell(cards[0], "card"), "****4444");
    assert.equal(cell(cards[0], "uid"), "[REDACTED]");
    assert.equal(cell(cards[1], "card"), null);
    assert.equal(cell(cards[1], "uid"), null);
  } finally {
    await engine.teardown();
  }
});

async function mysqlAudit(name: "mysql" | "mariadb", port: number) {
  const engine = await mysqlEngine(name, port);
  await engine.setup();
  try {
    await engine.run("alter table claix_mask_parity add column pin char(10)");
    await engine.run("set session sql_mode = concat(@@sql_mode, ',PAD_CHAR_TO_FULL_LENGTH')");
    await engine.run("update claix_mask_parity set pin = '1234' where id = 1");
    for (const [index, value] of AUDIT_EMAILS.entries()) {
      await engine.run(`update claix_mask_parity set value = ${JSON.stringify(value)} where id = ${index + 1}`);
    }
    const emails = await engine.run(`select ${maskSql("email", "`value`", name)} as masked from claix_mask_parity where id <= 5 order by id`);
    assert.deepEqual(emails.map((row) => String(cell(row, "masked"))), AUDIT_EMAIL_MASKS, `${name} email`);
    const pin = (await engine.run(`select ${maskSql("prefix", "`pin`", name)} as prefix, ${maskSql("last4", "`pin`", name)} as last4 from claix_mask_parity where id = 1`))[0];
    assert.equal(String(cell(pin, "prefix")), "***", `${name} CHAR prefix`);
    assert.equal(String(cell(pin, "last4")), "****", `${name} CHAR last4`);
  } finally {
    await engine.teardown();
  }
}

test("e2e mysql email fail-closed and CHAR padding trim", { skip: !enabled }, async () => {
  await mysqlAudit("mysql", 3306);
});

test("e2e mariadb email fail-closed and CHAR padding trim", { skip: !enabled }, async () => {
  await mysqlAudit("mariadb", 3307);
});

function hasOrphanSurrogate(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) return true;
  }
  return false;
}

test("e2e sqlserver CHAR trim, UTF-16 emoji, bigint and uuid masks", { skip: !enabled || !mssqlHealthy() }, async () => {
  const engine = await sqlserver();
  await engine.setup();
  try {
    mssqlAdmin("ALTER TABLE dbo.samples ADD pin char(10) NULL, secret nvarchar(40) NULL, card bigint NULL, uid uniqueidentifier NULL;", "claix_mask_parity");
    mssqlAdmin(`
      UPDATE dbo.samples SET pin = '1234', secret = N'🔑12345678', card = 4111222233334444, uid = '123e4567-e89b-12d3-a456-426614174000' WHERE id = 1;
      UPDATE dbo.samples SET value = N'🙂@acme.com' WHERE id = 2;
      UPDATE dbo.samples SET card = NULL, uid = NULL WHERE id = 14;
    `, "claix_mask_parity");
    const pin = (await engine.run(`select ${maskSql("prefix", "[pin]", "sqlserver")} as prefix, ${maskSql("last4", "[pin]", "sqlserver")} as last4 from dbo.samples where id = 1`))[0];
    assert.equal(String(cell(pin, "prefix")), "***");
    assert.equal(String(cell(pin, "last4")), "****");
    const emojiEmail = String(cell((await engine.run(`select ${maskSql("email", "[value]", "sqlserver")} as masked from dbo.samples where id = 2`))[0], "masked"));
    assert.equal(emojiEmail, "🙂***@acme.com");
    assert.equal(hasOrphanSurrogate(emojiEmail), false);
    JSON.stringify({ emojiEmail });
    for (const preset of ["prefix", "phone", "last4"] as const) {
      const masked = String(cell((await engine.run(`select ${maskSql(preset, "[secret]", "sqlserver")} as masked from dbo.samples where id = 1`))[0], "masked"));
      assert.equal(hasOrphanSurrogate(masked), false, `${preset} ${JSON.stringify(masked)}`);
      JSON.parse(JSON.stringify({ masked }));
    }
    const cards = await engine.run(`select id, ${maskSql("last4", "[card]", "sqlserver")} as card, ${maskSql("redact", "[uid]", "sqlserver")} as uid from dbo.samples where id in (1, 14) order by id`);
    assert.equal(String(cell(cards[0], "card")), "****4444");
    assert.equal(String(cell(cards[0], "uid")), "[REDACTED]");
    assert.equal(cell(cards[1], "card"), null);
    assert.equal(cell(cards[1], "uid"), null);
  } finally {
    await engine.teardown();
  }
});
