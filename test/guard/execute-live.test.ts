// Live execute_on_allow checks on scratch databases (audit_ex_*), dropped at the end.
// Runs only with CLAIX_E2E=1 plus admin logins that may create databases:
//   CLAIX_E2E_PG_ADMIN=shop_owner:shop_owner_dev@127.0.0.1:5432
//   CLAIX_E2E_MYSQL_ADMIN=root:root_dev@127.0.0.1:3306
//   CLAIX_E2E_MARIADB_ADMIN=root:root_dev@127.0.0.1:3307
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import mysql from "mysql2/promise";
import postgres from "postgres";
import { type Target, withMysqlWrite, withPostgresWrite } from "../../src/db/target.ts";
import { MYSQL_SQL_MODE } from "../../src/db/session-settings.ts";
import { check, type CheckInput, type StoredRule } from "../../src/guard/check.ts";
import { executeApprovedWrite } from "../../src/guard/execute.ts";
import type { Expr } from "../../src/guard/policy.ts";
import { withGuardSession } from "../../src/guard/session.ts";
import type { Dialect } from "../../src/guard/types.ts";

const enabled = process.env.CLAIX_E2E === "1";

function parseAdmin(raw: string | undefined) {
  const match = raw ? /^([^:]+):([^@]*)@([^:]+):(\d+)$/.exec(raw) : null;
  return match ? { user: match[1], password: match[2], host: match[3], port: Number(match[4]) } : null;
}

const lit = (type: "number" | "text", value: string): Expr => ({ op: "lit", type, value });

/** Updates are allowed while the old row has qty up to 100. */
const ruleFor = (schema: string): StoredRule => ({
  guardId: "items-update",
  guardName: "items-update",
  revision: 1,
  operation: "update",
  id: "items-update#1",
  rollbackMaxRows: 50,
  rule: {
    title: "Only small rows",
    explanation: "Only small rows",
    applies_to: [`${schema}.items`],
    deny_when: { op: "lte", left: { op: "col", row: "old", column: "qty" }, right: lit("number", "100") },
    effect: "allow",
    on_unknown: "deny",
    deny_message: "Only rows with qty up to 100 may change.",
    needs_approval_when: null,
    needs_approval_message: null,
    examples: { denied: [], allowed: [] },
    source_text: null,
    actions: null,
  },
});

function checkInput(target: Target, dialect: Dialect, sql: string, params: unknown[], schema: string): CheckInput {
  return {
    dialect,
    sql,
    params,
    rules: [ruleFor(schema)],
    unmatched: "deny",
    sessionSchema: schema,
    now: new Date().toISOString(),
    recent: async () => 0,
    open: (work) => withGuardSession(target, work),
  };
}

async function staleWriteIsRefused(target: Target, dialect: Dialect, schema: string, change: () => Promise<unknown>, p: (n: number) => string) {
  const sql = `update items set name = ${p(1)} where id = ${p(2)}`;
  const input = checkInput(target, dialect, sql, ["late", 2], schema);
  const decision = await check(input);
  assert.equal(decision.allowed, true, decision.reason);
  await change();
  const outcome = await executeApprovedWrite(target, { sql, params: ["late", 2], expected: 1, dialect, verify: { input, decision } });
  assert.equal(outcome.ok, false, "H9: the recheck saw the new qty");
  if (!outcome.ok) assert.equal(outcome.code, "state_changed", outcome.detail);

  const fresh = checkInput(target, dialect, `update items set name = ${p(1)} where id = ${p(2)}`, ["fresh", 1], schema);
  const allowed = await check(fresh);
  assert.equal(allowed.allowed, true, allowed.reason);
  const written = await executeApprovedWrite(target, { sql: fresh.sql, params: ["fresh", 1], expected: 1, dialect, verify: { input: fresh, decision: allowed } });
  assert.deepEqual(written, { ok: true, affected: 1 });
}

test("live postgres: write session settings, timeouts, binding, upsert count and H9 recheck", { skip: !enabled || !parseAdmin(process.env.CLAIX_E2E_PG_ADMIN) }, async () => {
  const admin = parseAdmin(process.env.CLAIX_E2E_PG_ADMIN)!;
  const db = `audit_ex_${randomUUID().replaceAll("-", "").slice(0, 12)}`;
  const root = postgres({ ...admin, username: admin.user, database: "postgres", onnotice: () => {} });
  await root.unsafe(`create database ${db}`);
  const scratch = postgres({ ...admin, username: admin.user, database: db, onnotice: () => {} });
  try {
    await scratch.unsafe("create table items (id int primary key, name text not null, qty int not null, at timestamptz)");
    await scratch.unsafe("insert into items values (1, 'a', 10, null), (2, 'b', 20, null)");
    const target: Target = {
      settings: { engine: "postgres", host: admin.host, port: admin.port, database: db, user: admin.user, password: admin.password, ssl: "disable", ca: null, schema: "public" },
      policy: { allowPrivate: true, allowMetadata: false },
    } as Target;

    // H7/M4: the write session carries the preflight formats and server-side timeouts.
    const settings = await withPostgresWrite(target, async (run) => {
      await run("begin");
      const row = (await run(
        "select current_setting('DateStyle') ds, current_setting('IntervalStyle') iv, current_setting('statement_timeout') st, current_setting('lock_timeout') lt, current_setting('idle_in_transaction_session_timeout') it, current_setting('TimeZone') tz",
      )).rows[0];
      await run("commit");
      return row;
    });
    assert.deepEqual(settings, { ds: "ISO, YMD", iv: "iso_8601", st: "5s", lt: "2s", it: "5s", tz: "UTC" });
    const started = Date.now();
    await assert.rejects(withPostgresWrite(target, async (run) => {
      await run("begin");
      try {
        await run("select pg_sleep(8)");
      } finally {
        await run("rollback").catch(() => {});
      }
    }), (error: unknown) => (error as { code?: string }).code === "57014");
    assert.ok(Date.now() - started < 8_000);

    // H8: Date and integer parameters go through the shared serializer.
    const at = new Date("2026-01-02T03:04:05.678Z");
    assert.deepEqual(await executeApprovedWrite(target, { sql: "update items set at = $1 where id = $2", params: [at, 1], expected: 1, dialect: "postgres" }), { ok: true, affected: 1 });
    const [{ at: stored }] = await scratch.unsafe("select at from items where id = 1");
    assert.equal((stored as Date).toISOString(), at.toISOString());

    // M14: ON CONFLICT DO UPDATE counts each proposed row once.
    const upsert = "insert into items (id, name, qty) values (2, 'b2', 20), (3, 'c', 30) on conflict (id) do update set name = excluded.name";
    assert.deepEqual(await executeApprovedWrite(target, { sql: upsert, params: [], expected: 2, dialect: "postgres" }), { ok: true, affected: 2 });
    const short = await executeApprovedWrite(target, { sql: "insert into items (id, name, qty) values (4, 'd', 1) on conflict (id) do update set name = excluded.name", params: [], expected: 2, dialect: "postgres" });
    assert.equal(!short.ok && short.code, "execution_row_count_mismatch");
    assert.equal((await scratch.unsafe("select count(*)::int n from items where id = 4"))[0].n, 0);

    await staleWriteIsRefused(target, "postgres", "public", () => scratch.unsafe("update items set qty = 500 where id = 2"), (n) => `$${n}`);
    assert.equal((await scratch.unsafe("select name from items where id = 2"))[0].name, "b2");
  } finally {
    await scratch.end({ timeout: 1 });
    await root.unsafe(`drop database if exists ${db} with (force)`);
    await root.end({ timeout: 1 });
  }
});

for (const engine of [
  { name: "mysql" as const, admin: parseAdmin(process.env.CLAIX_E2E_MYSQL_ADMIN) },
  { name: "mariadb" as const, admin: parseAdmin(process.env.CLAIX_E2E_MARIADB_ADMIN) },
]) {
  test(`live ${engine.name}: write session settings, binding, upsert counts and H9 recheck`, { skip: !enabled || !engine.admin }, async () => {
    const admin = engine.admin!;
    const db = `audit_ex_${randomUUID().replaceAll("-", "").slice(0, 12)}`;
    const root = await mysql.createConnection({ ...admin });
    await root.query(`create database \`${db}\``);
    try {
      await root.query(`create table \`${db}\`.items (id int primary key, name varchar(20) not null, qty int not null, at datetime(3) null)`);
      await root.query(`insert into \`${db}\`.items values (1, 'a', 10, null), (2, 'b', 20, null)`);
      const target: Target = {
        settings: { engine: engine.name, host: admin.host, port: admin.port, database: db, user: admin.user, password: admin.password, ssl: "disable", ca: null, schema: db },
        policy: { allowPrivate: true, allowMetadata: false },
      } as Target;

      const [row] = await withMysqlWrite(target, async (conn) => (await conn.query("select @@session.sql_mode as m, @@session.time_zone as tz, @@session.character_set_client as cs"))[0]);
      for (const mode of MYSQL_SQL_MODE.split(",")) assert.match(String(row.m), new RegExp(mode));
      assert.equal(row.tz, "+00:00");
      assert.equal(row.cs, "utf8mb4");

      const at = new Date("2026-01-02T03:04:05.678Z");
      assert.deepEqual(await executeApprovedWrite(target, { sql: "update items set at = ?, name = ? where id = ?", params: [at, true, 1], expected: 1, dialect: "mysql" }), { ok: true, affected: 1 });
      const [[stored]] = await root.query(`select date_format(at, '%Y-%m-%d %H:%i:%s.%f') as at, name from \`${db}\`.items where id = 1`) as unknown as [Record<string, unknown>[]];
      assert.equal(stored.at, "2026-01-02 03:04:05.678000");
      assert.equal(stored.name, "1");

      // M14: with CLIENT_FOUND_ROWS a changed duplicate counts 2, an insert 1.
      const odku = "insert into items (id, name, qty) values (2, 'b2', 20), (3, 'c', 30) on duplicate key update name = 'b2'";
      assert.deepEqual(await executeApprovedWrite(target, { sql: odku, params: [], expected: 2, dialect: "mysql" }), { ok: true, affected: 3 });
      // Same statement again: the duplicate is unchanged (1) and row 3 now also is a duplicate (1).
      const again = "insert into items (id, name, qty) values (2, 'b2', 20), (3, 'c', 30) on duplicate key update name = 'b2'";
      const second = await executeApprovedWrite(target, { sql: again, params: [], expected: 2, dialect: "mysql" });
      assert.equal(second.ok, true, JSON.stringify(second));
      const bad = await executeApprovedWrite(target, { sql: "insert into items (id, name, qty) values (9, 'z', 1) on duplicate key update name = 'z'", params: [], expected: 2, dialect: "mysql" });
      assert.equal(!bad.ok && bad.code, "execution_row_count_mismatch");
      const [[nine]] = await root.query(`select count(*) as n from \`${db}\`.items where id = 9`) as unknown as [Record<string, unknown>[]];
      assert.equal(Number(nine.n), 0);

      // Strict mode: a value that would be truncated is an error, not a silent change.
      const truncated = await executeApprovedWrite(target, { sql: "update items set name = ? where id = 1", params: ["x".repeat(30)], expected: 1, dialect: "mysql" });
      assert.equal(!truncated.ok && truncated.code, "execution_failed");
      if (!truncated.ok) assert.doesNotMatch(truncated.reason, /xxxx/);

      await staleWriteIsRefused(target, "mysql", db, () => root.query(`update \`${db}\`.items set qty = 500 where id = 2`), () => "?");
    } finally {
      await root.query(`drop database if exists \`${db}\``);
      await root.end();
    }
  });
}
