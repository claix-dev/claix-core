// Live TDS driver checks against SQL Server 2022. CLAIX_E2E=1 and CLAIX_DB_ENGINE=sqlserver.
import assert from "node:assert/strict";
import test from "node:test";
import { withSqlServer } from "../src/db/target.ts";
import { testApp } from "./helpers.ts";
import { mssqlAdmin } from "./mssql-admin.ts";

const enabled = process.env.CLAIX_E2E === "1" && process.env.CLAIX_DB_ENGINE === "sqlserver";
const db = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith("CLAIX_DB_")));

test("e2e sqlserver driver: TLS login, LOCK_TIMEOUT, and real T-SQL types", { skip: !enabled }, async () => {
  mssqlAdmin(`
    IF OBJECT_ID(N'dbo.claix_type_probe', N'U') IS NOT NULL DROP TABLE dbo.claix_type_probe;
    CREATE TABLE dbo.claix_type_probe (
      id int NOT NULL PRIMARY KEY,
      big bigint NOT NULL,
      flag bit NULL,
      amount decimal(10,2) NULL,
      label nvarchar(40) NULL,
      stamped datetime2(3) NULL
    );
    INSERT INTO dbo.claix_type_probe (id, big, flag, amount, label, stamped) VALUES
      (1, 9223372036854775807, 1, 12.30, N'ord''ers', '2026-12-23T16:41:48.123'),
      (2, -2, 0, NULL, N'café ☕', NULL);
    GRANT SELECT ON dbo.claix_type_probe TO claix_agent;
  `, "shop");

  try {
    const { ctx } = testApp(db);
    assert.ok(ctx.target, ctx.env.dbIssues.join(" "));
    await withSqlServer(ctx.target, 15_000, async (conn) => {
      const [timeout] = await conn.query("SELECT @@LOCK_TIMEOUT AS lock_timeout, @@TEXTSIZE AS text_size");
      assert.equal(Number(timeout[0]?.lock_timeout ?? timeout[0]?.LOCK_TIMEOUT), 5000);
      assert.equal(Number(timeout[0]?.text_size ?? timeout[0]?.TEXT_SIZE), 2147483647);
      const [long] = await conn.query("SELECT CAST(REPLICATE(N'x', 3000) AS nvarchar(max)) AS v");
      assert.equal(String(long[0]?.v ?? "").length, 3000);

      const [rows] = await conn.query(`
        SELECT id, big, flag, amount, label, stamped
        FROM dbo.claix_type_probe
        ORDER BY id
      `);
      assert.equal(rows.length, 2);
      assert.equal(rows[0].id, 1);
      assert.equal(String(rows[0].big), "9223372036854775807");
      assert.equal(rows[0].flag, true);
      assert.equal(String(rows[0].amount), "12.30");
      assert.equal(rows[0].label, "ord'ers");
      assert.match(String(rows[0].stamped), /^2026-12-23T16:41:48\.123/);
      assert.equal(rows[1].flag, false);
      assert.equal(rows[1].amount, null);
      assert.equal(rows[1].label, "café ☕");
      assert.equal(rows[1].stamped, null);

      const [quoted] = await conn.query("SELECT N'ord''ers' AS label");
      assert.equal(quoted[0].label, "ord'ers");
    });
  } finally {
    mssqlAdmin(`
      IF OBJECT_ID(N'dbo.claix_type_probe', N'U') IS NOT NULL DROP TABLE dbo.claix_type_probe;
    `, "shop");
  }
});

test("e2e sqlserver driver: default TLS verifies the certificate and rejects the local self-signed cert", { skip: !enabled }, async () => {
  const verified = testApp({ ...db, CLAIX_DB_SSL: "verify-full" });
  assert.ok(verified.ctx.target, verified.ctx.env.dbIssues.join(" "));
  await assert.rejects(
    () => withSqlServer(verified.ctx.target!, 15_000, async (conn) => conn.query("SELECT 1 AS n")),
    (error: unknown) => error instanceof Error && /tls_failed|certificate|TLS/i.test(`${error.message} ${(error as { code?: string }).code ?? ""}`),
  );

  const defaults = { ...db };
  delete defaults.CLAIX_DB_SSL;
  const implicit = testApp(defaults);
  assert.equal(implicit.ctx.env.db && "ssl" in implicit.ctx.env.db ? implicit.ctx.env.db.ssl : null, "verify-full");
  assert.ok(implicit.ctx.target, implicit.ctx.env.dbIssues.join(" "));
  await assert.rejects(
    () => withSqlServer(implicit.ctx.target!, 15_000, async (conn) => conn.query("SELECT 1 AS n")),
    (error: unknown) => error instanceof Error && /tls_failed|certificate|TLS/i.test(`${error.message} ${(error as { code?: string }).code ?? ""}`),
  );
});

test("e2e sqlserver driver: trustServerCertificate opt-in accepts the local self-signed cert", { skip: !enabled }, async () => {
  const { ctx } = testApp({ ...db, CLAIX_DB_SSL: "require" });
  assert.ok(ctx.target, ctx.env.dbIssues.join(" "));
  await withSqlServer(ctx.target, 15_000, async (conn) => {
    const [rows] = await conn.query("SELECT 1 AS n");
    assert.equal(Number(rows[0]?.n ?? rows[0]?.N), 1);
  });
});
