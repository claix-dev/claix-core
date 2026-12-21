import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { describeDbError, explainDbError, maskSecrets, sqlServerSession, withGuardSession } from "../../src/guard/session.ts";
import type { Target } from "../../src/db/target.ts";

function sqliteTarget(): { target: Target; file: string } {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-session-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec("create table t (id integer primary key, code text not null); insert into t values (1, '5'), (2, '5.0');");
  db.close();
  return {
    file,
    target: { settings: { engine: "sqlite", path: file, database: "main", schema: "main" }, policy: { allowPrivate: true, allowMetadata: true } } as Target,
  };
}

test("H12: database errors come back as a code and a generic message; the raw text is detail only", () => {
  const leak = Object.assign(new Error('invalid input syntax for type integer: "4111-1111-1111-1111"'), { code: "22P02" });
  const info = describeDbError(leak);
  assert.equal(info.code, "db_invalid_value");
  assert.doesNotMatch(info.message, /4111/);
  assert.match(info.detail, /4111/, "the detail keeps the cause for the server log");
  assert.doesNotMatch(explainDbError(leak), /4111/);

  const unknown = describeDbError(Object.assign(new Error("ERROR 1292: Truncated incorrect DOUBLE value: 'secret'"), { code: "ER_TRUNCATED_WRONG_VALUE" }));
  assert.equal(unknown.code, "db_error");
  assert.equal(unknown.message, "The database rejected the check.");

  const sqlServer = describeDbError(Object.assign(new Error("Conversion failed when converting the nvarchar value 'top-secret' to data type int."), { code: "SQL_245" }));
  assert.equal(sqlServer.code, "db_invalid_value");
  assert.doesNotMatch(sqlServer.message, /top-secret/);
});

test("L2: secrets are masked in the log detail", () => {
  assert.equal(maskSecrets("connect postgres://claix:hunter2@db.internal:5432/app failed"), "connect postgres://***@db.internal:5432/app failed");
  assert.equal(maskSecrets("Server=x;User Id=sa;Password=hunter2;"), "Server=x;User Id=sa;Password=***;");
  assert.doesNotMatch(describeDbError(new Error("mysql://root:root_dev@127.0.0.1/shop refused")).detail, /root_dev/);
});

test("C2: the SQL Server preflight session sends typed sp_executesql parameters, not inlined text", async () => {
  const seen: string[] = [];
  const session = sqlServerSession({
    async query(sql: string) {
      seen.push(sql);
      return [[{ n: 1 }]];
    },
  });
  const row = await session.run("SELECT COUNT(*) AS n FROM [we?ird] WHERE code = ? AND id = ?", ["x' OR 1=1 --", 2]);
  assert.equal(row.n, 1);
  assert.equal(seen.length, 1);
  assert.match(seen[0], /^EXEC sp_executesql N'SELECT COUNT\(\*\) AS n FROM \[we\?ird\] WHERE code = @__claix_p0 AND id = @__claix_p1'/);
  assert.match(seen[0], /@__claix_p0 = N'x'' OR 1=1 --'/);
  await assert.rejects(session.run("SELECT 1 AS n WHERE a = ?", [1, 2]), /placeholders/);
});

test("H8: SQLite preflight binds integers as INTEGER (5 is not 5.0 on a TEXT column)", async () => {
  const { target } = sqliteTarget();
  const row = await withGuardSession(target, (session) => session.run("SELECT count(*) AS n, min(id) AS id FROM t WHERE code = ?", [5]));
  // INTEGER 5 converts to '5' under TEXT affinity; a REAL 5.0 would have matched only '5.0'.
  assert.equal(Number(row.n), 1);
  assert.equal(Number(row.id), 1);
  await assert.rejects(withGuardSession(target, (session) => session.run("SELECT ? AS v", [Number.NaN])), /NaN/);
});

test("M16: a SQLite preflight statement over budget is abandoned and the session stays read-only", async () => {
  const { target } = sqliteTarget();
  const started = Date.now();
  await assert.rejects(
    withGuardSession(target, (session) =>
      session.run("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) AS n FROM c", [])),
    (error: unknown) => (error as { code?: string }).code === "BUDGET",
  );
  assert.ok(Date.now() - started < 15_000, "the 5 second statement budget ended the query");
  // The event loop was never blocked: a fresh session works right away.
  const row = await withGuardSession(target, (session) => session.run("SELECT count(*) AS n FROM t", []));
  assert.equal(Number(row.n), 2);
});
