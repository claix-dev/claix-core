// Live MySQL/MariaDB rollback checks on a scratch database (audit_rb_*).
// Runs only with CLAIX_E2E=1 plus an admin login that may create databases:
//   CLAIX_E2E_MYSQL_ADMIN=root:root_dev@127.0.0.1:3306
//   CLAIX_E2E_MARIADB_ADMIN=root:root_dev@127.0.0.1:3307
// The scratch database is dropped at the end.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import mysql from "mysql2/promise";
import type { Target } from "../../src/db/target.ts";
import { withMysqlWrite } from "../../src/db/target.ts";
import { applyMysqlRollback, mysqlPlanFromProbes } from "../../src/guard/rollback/mysql.ts";
import { prepareRollback } from "../../src/guard/rollback/prepare.ts";
import { RollbackApplyRefused, type RollbackVerifyPlan } from "../../src/guard/rollback/types.ts";
import { verifyRollbackPlan } from "../../src/guard/rollback/verify.ts";
import { withGuardSession } from "../../src/guard/session.ts";
import { type Analysis, Denied } from "../../src/guard/types.ts";

type Dml = Extract<Analysis, { kind: "dml" }>;
type GuardOperation = "insert" | "update" | "delete";

const enabled = process.env.CLAIX_E2E === "1";

function parseAdmin(raw: string | undefined) {
  const match = raw ? /^([^:]+):([^@]*)@([^:]+):(\d+)$/.exec(raw) : null;
  return match ? { user: match[1], password: match[2], host: match[3], port: Number(match[4]) } : null;
}

const engines = [
  { name: "mysql" as const, admin: parseAdmin(process.env.CLAIX_E2E_MYSQL_ADMIN) },
  { name: "mariadb" as const, admin: parseAdmin(process.env.CLAIX_E2E_MARIADB_ADMIN) },
];

for (const engine of engines) {
  test(`e2e ${engine.name} rollback: temporal, decimal, on update and metadata checks`, { skip: !enabled || !engine.admin }, async (t) => {
    const admin = engine.admin!;
    const db = `audit_rb_${randomUUID().replaceAll("-", "").slice(0, 12)}`;
    const root = await mysql.createConnection({ ...admin, multipleStatements: true });
    await root.query("set session time_zone = '+00:00'");
    await root.query(`create database \`${db}\``);
    const target: Target = {
      settings: {
        engine: engine.name,
        host: admin.host,
        port: admin.port,
        database: db,
        user: admin.user,
        password: admin.password,
        ssl: "disable",
        ca: null,
        schema: db,
      },
      policy: { allowPrivate: true, allowMetadata: false },
    };
    const exec = async (sql: string) => {
      await root.query(sql);
    };
    const one = async (sql: string) => ((await root.query(sql))[0] as Record<string, unknown>[])[0];
    const capture = async (sql: string, operation: "insert" | "update" | "delete", table: string) => {
      const analysis: Dml = {
        kind: "dml",
        operation,
        refs: [],
        conflictUpdate: /on duplicate key update/i.test(sql),
        replace: false,
        target: { schema: null, name: table },
        plan: null,
      };
      try {
        const rollback = await withGuardSession(target, async (session) => {
          const [live] = await session.catalog([{ schema: db, name: table }], []);
          return await prepareRollback({
            dialect: "mysql",
            sql,
            params: [],
            analysis,
            decisionId: randomUUID(),
            maxRows: 50,
            retentionDays: 7,
            session,
            table: live,
            open: (work) => withGuardSession(target, work),
          });
        });
        return { allowed: true, code: "allowed", reason: "", rollback };
      } catch (error) {
        if (!(error instanceof Denied)) throw error;
        return { allowed: false, code: error.code, reason: error.reason, rollback: undefined };
      }
    };
    const probesOf = async (sql: string, operation: GuardOperation, table: string): Promise<RollbackVerifyPlan> => {
      const result = await capture(sql, operation, table);
      assert.equal(result.allowed, true, `${result.code}: ${result.reason}`);
      assert.equal(result.rollback?.status, "ready");
      if (result.rollback?.status !== "ready") throw new Error("no rollback");
      assert.doesNotMatch(result.rollback.artifact.sql, /AS timestamp/i);
      assert.match(result.rollback.artifact.sql, /SET SESSION time_zone = '\+00:00'/);
      return result.rollback.artifact.probes!;
    };
    const verify = (probes: RollbackVerifyPlan) => withGuardSession(target, (session) => verifyRollbackPlan(session, probes));
    const apply = (probes: RollbackVerifyPlan) => withMysqlWrite(target, (conn) => applyMysqlRollback(conn, mysqlPlanFromProbes(probes)));
    try {
      await exec(`
        use \`${db}\`;
        create table ev (
          id int primary key,
          d6 datetime(6) not null,
          ts3 timestamp(3) null,
          ts0 timestamp null,
          price decimal(10,2) not null,
          frac decimal(4,4) not null,
          note varchar(20) not null
        ) engine=InnoDB;
        insert into ev values
          (1, '2023-05-05 12:34:56.789012', '2023-05-05 12:34:56.789', '2023-05-05 12:34:56', 12.34, 0.1234, 'a'),
          (2, '2024-02-02 01:02:03.000001', '2024-02-02 01:02:03.500', '2024-02-02 01:02:03', 5.00, 0.5000, 'b'),
          (3, '2025-03-03 03:03:03.999999', null, null, -7.25, 0.0001, 'c'),
          (4, '2025-04-04 04:04:04.000000', null, null, 1.00, 0.0000, 'd');
        create table stamped (
          id int primary key,
          qty int not null,
          created_at datetime(6) not null default current_timestamp(6),
          updated_at datetime(6) not null default current_timestamp(6) on update current_timestamp(6)
        ) engine=InnoDB;
        insert into stamped values (1, 10, '2020-01-01 00:00:00.000000', '2020-01-01 00:00:00.000000');
      `);
      const row = (id: number) => one(`select cast(d6 as char) d6, cast(ts3 as char) ts3, cast(ts0 as char) ts0, cast(price as char) price, cast(frac as char) frac, note from \`${db}\`.ev where id = ${id}`);

      await t.test("C7/H4: DELETE with DATETIME(6), TIMESTAMP(3), DECIMAL(4,4) restores exact values", async () => {
        const before = await row(1);
        const probes = await probesOf("delete from ev where id = 1", "delete", "ev");
        await exec(`delete from \`${db}\`.ev where id = 1`);
        assert.equal((await verify(probes)).status, "ready_to_revert");
        assert.equal(await apply(probes), 1);
        assert.deepEqual(await row(1), before);
        assert.equal((await verify(probes)).status, "write_not_applied");
      });

      await t.test("H5: predicted DECIMAL and DATETIME post-images are normalized", async () => {
        const before = await row(2);
        const probes = await probesOf(
          "update ev set price = 10, d6 = '2024-01-01 10:00:00', ts3 = '2024-01-01 10:00:00.5', frac = 0.5 where id = 2",
          "update",
          "ev",
        );
        await exec(`update \`${db}\`.ev set price = 10, d6 = '2024-01-01 10:00:00', ts3 = '2024-01-01 10:00:00.5', frac = 0.5 where id = 2`);
        assert.equal((await verify(probes)).status, "ready_to_revert");
        assert.equal(await apply(probes), 1);
        assert.deepEqual(await row(2), before);
      });

      await t.test("H5: a value the server would round is not capturable", async () => {
        const rounded = await capture("update ev set ts0 = '2024-01-01 00:00:00.6' where id = 2", "update", "ev");
        assert.equal(rounded.allowed, false);
        assert.equal(rounded.code, "rollback_ambiguous_dml");
        const overflow = await capture("update ev set price = 10.005 where id = 2", "update", "ev");
        assert.equal(overflow.code, "rollback_ambiguous_dml");
      });

      await t.test("H6: ON UPDATE column must be assigned; DEFAULT-only is accepted", async () => {
        const implicit = await capture("update stamped set qty = 11 where id = 1", "update", "stamped");
        assert.equal(implicit.allowed, false);
        assert.equal(implicit.code, "rollback_ambiguous_dml");
        const before = await one(`select qty, cast(updated_at as char) u, cast(created_at as char) c from \`${db}\`.stamped where id = 1`);
        const sql = "update stamped set qty = 11, updated_at = '2021-01-01 00:00:00' where id = 1";
        const probes = await probesOf(sql, "update", "stamped");
        await exec(`update \`${db}\`.stamped set qty = 11, updated_at = '2021-01-01 00:00:00' where id = 1`);
        assert.equal((await verify(probes)).status, "ready_to_revert");
        assert.equal(await apply(probes), 1);
        assert.deepEqual(await one(`select qty, cast(updated_at as char) u, cast(created_at as char) c from \`${db}\`.stamped where id = 1`), before);
        const deleted = await probesOf("delete from stamped where id = 1", "delete", "stamped");
        assert.equal(deleted.rows.length, 1);
      });

      const refused = async (probes: RollbackVerifyPlan, code: string) => {
        await assert.rejects(apply(probes), (error: unknown) => error instanceof RollbackApplyRefused && error.code === code);
      };

      await t.test("H3: a trigger added after the write blocks apply", async () => {
        const probes = await probesOf("update ev set note = 'x' where id = 3", "update", "ev");
        await exec(`update \`${db}\`.ev set note = 'x' where id = 3`);
        await exec(`create trigger \`${db}\`.ev_audit after update on \`${db}\`.ev for each row set @claix_fired = 1`);
        await refused(probes, "rollback_target_changed");
        assert.equal((await row(3)).note, "x");
        await exec(`drop trigger \`${db}\`.ev_audit`);
        assert.equal(await apply(probes), 1);
        assert.equal((await row(3)).note, "c");
      });

      await t.test("H3: ALTER MODIFY after the write blocks apply", async () => {
        const probes = await probesOf("update ev set note = 'y' where id = 4", "update", "ev");
        await exec(`update \`${db}\`.ev set note = 'y' where id = 4`);
        await exec(`alter table \`${db}\`.ev modify note varchar(5) not null`);
        await refused(probes, "rollback_target_changed");
        assert.equal((await row(4)).note, "y");
        await exec(`alter table \`${db}\`.ev modify note varchar(20) not null`);
      });

      await t.test("H3: a recreated table blocks apply", async () => {
        const probes = await probesOf("update stamped set qty = 12, updated_at = '2022-01-01 00:00:00' where id = 1", "update", "stamped");
        await exec(`update \`${db}\`.stamped set qty = 12, updated_at = '2022-01-01 00:00:00' where id = 1`);
        await exec(`
          use \`${db}\`;
          create table stamped2 like stamped;
          insert into stamped2 select * from stamped;
          drop table stamped;
          rename table stamped2 to stamped;
        `);
        await refused(probes, "rollback_target_changed");
        assert.equal(Number((await one(`select qty from \`${db}\`.stamped where id = 1`)).qty), 12);
      });

      await t.test("H3: drift after verify is caught by the locking pre-verify", async () => {
        const probes = await probesOf("update ev set price = 2 where id = 4", "update", "ev");
        await exec(`update \`${db}\`.ev set price = 2 where id = 4`);
        await exec(`update \`${db}\`.ev set price = 3 where id = 4`);
        await refused(probes, "rollback_drifted");
      });
    } finally {
      await root.query(`drop database if exists \`${db}\``);
      await root.end();
    }
  });
}
