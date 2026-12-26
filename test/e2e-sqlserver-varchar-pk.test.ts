// Live SQL Server: execute_on_allow + rollback apply on a text PK, plus Index Seek.
// Runs only with CLAIX_E2E=1, CLAIX_E2E_WRITE=1 and CLAIX_DB_ENGINE=sqlserver.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { clearCatalogCache } from "../src/catalog/cache.ts";
import { testApp } from "./helpers.ts";
import { MSSQL_CONTAINER, MSSQL_SA_PASSWORD, mssqlAdmin } from "./mssql-admin.ts";

const enabled = process.env.CLAIX_E2E === "1" && process.env.CLAIX_E2E_WRITE === "1" && (process.env.CLAIX_DB_ENGINE ?? "").toLowerCase() === "sqlserver";
const db = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith("CLAIX_DB_")));

function sqlcmd(sql: string): string {
  const input = sql.endsWith("\n") ? sql : `${sql}\n`;
  try {
    return execFileSync("docker", ["exec", "-i", MSSQL_CONTAINER, "/opt/mssql-tools18/bin/sqlcmd", "-C", "-S", "localhost", "-U", "sa", "-P", MSSQL_SA_PASSWORD, "-d", "shop", "-b", "-I", "-W"], { input, encoding: "utf8" });
  } catch (first) {
    const output = first && typeof first === "object" && "stdout" in first ? String((first as { stdout?: unknown }).stdout ?? "") : "";
    const err = first && typeof first === "object" && "stderr" in first ? String((first as { stderr?: unknown }).stderr ?? "") : "";
    throw new Error(`sqlcmd failed${output || err ? `:\n${output}${err}` : ""}`);
  }
}

function configDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-mssql-varchar-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", "cas-text-pk-update.yaml"), `
operation: update
rollback: true
execute_on_allow: true
rules:
  - id: text-pk-amount
    title: Text PK amounts may change
    applies_to: cas_text_pk
    effect: allow
    allow_when:
      op: lte
      left: { op: col, row: new, column: amount }
      right: { op: lit, type: number, value: "100" }
    deny_message: Amount must stay at most 100.
`);
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\n");
  return dir;
}

test("e2e SQL Server: VARCHAR/NVARCHAR PK execute_on_allow, rollback apply, Index Seek", { skip: !enabled, timeout: 60_000 }, async () => {
  mssqlAdmin(`
    IF OBJECT_ID(N'dbo.cas_text_pk', N'U') IS NOT NULL DROP TABLE dbo.cas_text_pk;
    CREATE TABLE dbo.cas_text_pk (
      id nvarchar(32) COLLATE Latin1_General_CI_AS NOT NULL PRIMARY KEY,
      code varchar(32) COLLATE Latin1_General_CI_AS NOT NULL,
      amount int NOT NULL
    );
    INSERT INTO dbo.cas_text_pk (id, code, amount) VALUES (N'ORD-100', 'SKU-100', 10), (N'ORD-200', 'SKU-200', 20);
    GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.cas_text_pk TO claix_agent;
  `, "shop");
  clearCatalogCache();

  const plan = sqlcmd(`
    SET SHOWPLAN_TEXT ON;
    GO
    SELECT [id] FROM [dbo].[cas_text_pk]
    WHERE [dbo].[cas_text_pk].[id] = N'ORD-100'
      AND CONVERT(varchar(max), CONVERT(varbinary(max), [dbo].[cas_text_pk].[id]), 2)
        = CONVERT(varchar(max), CONVERT(varbinary(max), N'ORD-100'), 2);
    GO
    SET SHOWPLAN_TEXT OFF;
    GO
  `);
  assert.match(plan, /Index Seek|Clustered Index Seek/i, plan);
  assert.doesNotMatch(plan, /Table Scan|Clustered Index Scan/i, plan);

  const { call, callAdmin, close } = testApp(db, configDir());
  try {
    const updated = await call("POST", "/check-sql", { sql: "update dbo.cas_text_pk set amount = 11 where id = N'ORD-100'" });
    assert.equal(updated.status, 200, JSON.stringify(updated.body));
    assert.equal(updated.body.allowed, true, JSON.stringify(updated.body));
    assert.equal(updated.body.executed, true, JSON.stringify(updated.body));
    assert.equal(updated.body.affected_row_count, 1);
    assert.match(sqlcmd("SELECT CAST(amount AS varchar(12)) FROM dbo.cas_text_pk WHERE id = N'ORD-100';"), /\b11\b/);

    const applied = await callAdmin("POST", `/rollback/${updated.body.decision_id}/apply`);
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    assert.equal(applied.body.status, "applied");
    assert.match(sqlcmd("SELECT CAST(amount AS varchar(12)) FROM dbo.cas_text_pk WHERE id = N'ORD-100';"), /\b10\b/);

    const second = await call("POST", "/check-sql", { sql: "update dbo.cas_text_pk set amount = 12 where id = N'ORD-100'" });
    assert.equal(second.body.executed, true, JSON.stringify(second.body));
    mssqlAdmin("UPDATE dbo.cas_text_pk SET id = N'ord-100' WHERE id = N'ORD-100';", "shop");
    const drifted = await callAdmin("POST", `/rollback/${second.body.decision_id}/apply`);
    assert.notEqual(drifted.status, 200, JSON.stringify(drifted.body));
    assert.match(sqlcmd("SELECT CAST(amount AS varchar(12)) FROM dbo.cas_text_pk WHERE id = N'ord-100';"), /\b12\b/);
  } finally {
    await close();
    mssqlAdmin("IF OBJECT_ID(N'dbo.cas_text_pk', N'U') IS NOT NULL DROP TABLE dbo.cas_text_pk;", "shop");
  }
});
