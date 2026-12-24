import assert from "node:assert/strict";
import test from "node:test";
import { expandPlaceholders } from "../../src/db/mysql.ts";
import {
  mysqlParam,
  ParamError,
  pgParam,
  scanPlaceholders,
  serializeParam,
  sqliteBound,
  sqliteParam,
  sqlServerBound,
  sqlServerParam,
} from "../../src/db/params.ts";
import { MYSQL_SQL_MODE, sessionSettingsFor } from "../../src/db/session-settings.ts";

const rejects = (fn: () => unknown, pattern?: RegExp) =>
  assert.throws(fn, (error: unknown) => error instanceof ParamError && error.code === "bad_params" && (!pattern || pattern.test(error.message)));

test("C2: SQL Server binder ignores ? and @x inside comments, strings and [names]", () => {
  // Guard-built SQL uses ?. A ? in a comment or a bracketed name is not a placeholder.
  const scan = scanPlaceholders("SELECT [a?b], '?', \"c?\" /* ? */ FROM t -- ?\nWHERE x = ?", "qmark");
  assert.equal(scan.marks.length, 1);

  // Before the fix the inliner replaced the ? inside /* */ and shifted every later value.
  const bound = sqlServerBound("SELECT 1 /* ? */ WHERE a = ? AND b = ?", ["x", 2], "qmark");
  assert.match(bound, /^EXEC sp_executesql N'SELECT 1 \/\* \? \*\/ WHERE a = @__claix_p0 AND b = @__claix_p1'/);
  assert.match(bound, /N'@__claix_p0 nvarchar\(max\), @__claix_p1 int'/);
  assert.match(bound, /@__claix_p0 = N'x', @__claix_p1 = 2$/);

  const agent = sqlServerBound("UPDATE [a@b] SET v = @v WHERE id = @id AND n = '@id'", [1.5, 7], "mssql");
  assert.match(agent, /N'UPDATE \[a@b\] SET v = @__claix_p0 WHERE id = @__claix_p1 AND n = ''@id'''/);
  assert.match(agent, /@__claix_p0 decimal\(38,1\)/);
});

test("C2: the placeholder count must match the parameters exactly", () => {
  rejects(() => sqlServerBound("SELECT 1 /* ? */ WHERE a = ?", ["x", "y"], "qmark"), /1 placeholders and 2/);
  rejects(() => sqlServerBound("SELECT 1 -- ?\n WHERE a = ?", [], "qmark"), /1 placeholders and 0/);
  rejects(() => sqlServerBound("SELECT [a?b] WHERE a = ?", [1, 2], "qmark"));
  rejects(() => sqliteBound("select ? -- ?", [1, 2], "qmark"));
  rejects(() => expandPlaceholders("select ? /* ? */", [1, 2]));
});

test("MySQL binder treats # as a line comment and rejects MariaDB executable comments", () => {
  const scan = scanPlaceholders("UPDATE t SET a = ? # ?\rWHERE id = ?", "qmark", { mysql: true });
  assert.equal(scan.marks.length, 2);
  rejects(() => scanPlaceholders("UPDATE t SET a = 1 /*M!100000 , b = ? */ WHERE id = ?", "qmark", { mysql: true }), /Executable comments/);
  const pg = scanPlaceholders("SELECT data #> '{a}' FROM t WHERE id = ?", "qmark");
  assert.equal(pg.marks.length, 1);
});

test("C2: executed SQL Server statements reject comments, ;, ?, @@ and glued names", () => {
  const exec = { comments: "reject" as const, single: true };
  rejects(() => sqlServerBound("DELETE FROM t WHERE id = @id /* x */", [1], "mssql", exec), /Comments/);
  rejects(() => sqlServerBound("DELETE FROM t WHERE id = @id -- x", [1], "mssql", exec), /Comments/);
  rejects(() => sqlServerBound("DELETE FROM t WHERE id = @id; DROP TABLE t", [1], "mssql", exec), /one statement/);
  rejects(() => sqlServerBound("DELETE FROM t WHERE id = ?", [1], "mssql", exec), /@name/);
  rejects(() => sqlServerBound("DELETE FROM t WHERE id = @@ROWCOUNT", [], "mssql", exec));
  rejects(() => sqlServerBound("DELETE FROM t WHERE id = @a@b", [1], "mssql", exec));
  // Inside a string the same characters are data.
  assert.match(sqlServerBound("UPDATE t SET n = '-- ; /* ?' WHERE id = @id", [1], "mssql", exec), /''-- ; \/\* \?''/);
});

test("C2: SQL Server NULL stays a bare NULL and values never need quoting by the caller", () => {
  const sql = sqlServerBound("UPDATE t SET a = ?, b = ? WHERE id = ?", [null, "O'Brien", 3], "qmark");
  assert.match(sql, /SET a = {2}NULL , b = @__claix_p1/);
  assert.match(sql, /@__claix_p1 = N'O''Brien'/);
  assert.equal(sqlServerBound("SELECT 1", [], "qmark"), "SELECT 1");
});

test("H8: one serializer per engine with defined behaviour for every type", () => {
  const when = new Date("2026-01-02T03:04:05.678Z");
  const bytes = Buffer.from([0xde, 0xad]);
  assert.equal(pgParam(5), "5");
  assert.equal(pgParam(5n), "5");
  assert.equal(pgParam(true), true);
  assert.equal(pgParam(when), "2026-01-02T03:04:05.678Z");
  assert.equal(pgParam(bytes), "\\xdead");
  assert.equal(pgParam({ a: 1 }), '{"a":1}');
  assert.equal(pgParam([1, null, 'x"y']), '{"1",NULL,"x\\"y"}');

  assert.equal(mysqlParam(true), 1);
  assert.equal(mysqlParam(9007199254740991), 9007199254740991);
  assert.equal(mysqlParam(2n ** 60n), "1152921504606846976");
  assert.equal(mysqlParam(when), "2026-01-02 03:04:05.678");
  assert.deepEqual(mysqlParam(bytes), Buffer.from([0xde, 0xad]));
  assert.equal(mysqlParam({ a: 1 }), '{"a":1}');
  assert.deepEqual(mysqlParam([1, "a"]), [1, "a"]);
  rejects(() => mysqlParam([[1]]), /flat/);

  // SQLite: integers bind as INTEGER, not REAL, so 5 matches a TEXT '5' column the way Guard saw it.
  assert.equal(sqliteParam(5), 5n);
  assert.equal(sqliteParam(true), 1n);
  assert.equal(sqliteParam(1.5), 1.5);
  assert.equal(sqliteParam(when), "2026-01-02 03:04:05.678");
  rejects(() => sqliteParam({ a: 1 }), /scalars/);
  rejects(() => sqliteParam([1]), /scalars/);
  rejects(() => sqliteParam(2n ** 63n), /64-bit/);

  assert.deepEqual(sqlServerParam(true), { type: "bit", literal: "1" });
  assert.deepEqual(sqlServerParam(3_000_000_000), { type: "bigint", literal: "3000000000" });
  assert.deepEqual(sqlServerParam(0.1), { type: "decimal(38,1)", literal: "0.1" });
  assert.deepEqual(sqlServerParam(1e-7), { type: "float", literal: "1e-7" });
  assert.deepEqual(sqlServerParam(bytes), { type: "varbinary(max)", literal: "0xdead" });
  assert.deepEqual(sqlServerParam(when), { type: "datetime2(3)", literal: "N'2026-01-02T03:04:05.678'" });
  rejects(() => sqlServerParam({ a: 1 }));

  for (const engine of ["postgres", "mysql", "sqlite", "sqlserver"] as const) {
    rejects(() => serializeParam(engine, Number.NaN), /NaN/);
    rejects(() => serializeParam(engine, Number.POSITIVE_INFINITY), /NaN or Infinity/);
    rejects(() => serializeParam(engine, 2 ** 53), /2\^53/);
    rejects(() => serializeParam(engine, new Date("nope")), /invalid date/);
    rejects(() => serializeParam(engine, new Map()), /unsupported/);
    rejects(() => serializeParam(engine, () => 1), /unsupported/);
  }
});

test("H8: SQLite named parameters bind by occurrence, as Guard counts them", () => {
  const bound = sqliteBound("update t set a = :v where b = @w and c = ? and d = ':x'", ["1", 2, 3.5], "sqlite");
  assert.equal(bound.sql, "update t set a = ? where b = ? and c = ? and d = ':x'");
  assert.deepEqual(bound.params, ["1", 2n, 3.5]);
  rejects(() => sqliteBound("select $v", [1], "sqlite"), /\$name/);
  rejects(() => sqliteBound("select ?1", [1], "sqlite"), /\?NNN/);
});

test("MySQL expansion skips comments and backticks and keeps arrays as lists", () => {
  const out = expandPlaceholders("select `a?` from t where x in (?) and y = ? -- ?\n", [[1, 2], "z"]);
  assert.equal(out.sql, "select `a?` from t where x in (?, ?) and y = ? -- ?\n");
  assert.deepEqual(out.params, [1, 2, "z"]);
  assert.equal(expandPlaceholders("select ? in (?)", [1, []]).sql, "select ? in (null)");
  rejects(() => expandPlaceholders("select '\\' ?", [1]), /backslash/);
  rejects(() => expandPlaceholders("select /*! 1 */ ?", [1]), /Executable/);
  rejects(() => expandPlaceholders("select /*M! 1 */ ?", [1]), /Executable/);
});

test("H7: one settings builder for preflight, write and apply sessions", () => {
  const pg = sessionSettingsFor("postgres", { schema: 'we"ird' });
  assert.ok(pg.includes(`set local search_path = "we""ird"`));
  assert.ok(pg.includes("set local DateStyle = 'ISO, YMD'"));
  assert.ok(pg.includes("set local IntervalStyle = 'iso_8601'"));
  assert.ok(sessionSettingsFor("postgres", { scope: "session" }).every((line) => !line.startsWith("set local")));
  const mysql = sessionSettingsFor("mysql");
  assert.ok(mysql.includes(`set session sql_mode = '${MYSQL_SQL_MODE}'`));
  assert.ok(mysql.includes("set session time_zone = '+00:00'"));
  assert.deepEqual(sessionSettingsFor("mariadb"), mysql);
  assert.ok(sessionSettingsFor("sqlserver").includes("SET DATEFORMAT ymd"));
  assert.deepEqual(sessionSettingsFor("sqlite"), []);
});
