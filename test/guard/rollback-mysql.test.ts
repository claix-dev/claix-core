import assert from "node:assert/strict";
import test from "node:test";
import type { Analysis, LiveTable } from "../../src/guard/types.ts";
import { Denied } from "../../src/guard/types.ts";
import {
  applyMysqlRollback,
  captureMysql,
  decimalText,
  emitMysqlRollbackSql,
  mysqlPlanFromProbes,
  temporalText,
} from "../../src/guard/rollback/mysql.ts";
import { probesFromMysql } from "../../src/guard/rollback/probes.ts";
import { RollbackApplyRefused, type RollbackVerifyPlan } from "../../src/guard/rollback/types.ts";
import { verifyRollbackPlan } from "../../src/guard/rollback/verify.ts";

type Dml = Extract<Analysis, { kind: "dml" }>;
type Row = Record<string, unknown>;

const hex = (text: string) => Buffer.from(text, "utf8").toString("hex").toUpperCase();
const fp = (n: number) => n.toString(16).padStart(64, "0");
const table: LiveTable = { schema: "shop", name: "ev", kind: "table", columns: [] };

type Col = { name: string; datatype: string; coltype: string; extra?: string; nullable?: "YES" | "NO"; pk?: boolean; fsp?: number | null; charset?: string | null };

function metadata(cols: Col[]): Row[] {
  return cols.map((c, i) => ({
    name: c.name,
    datatype: c.datatype,
    coltype: c.coltype,
    nullable: c.nullable ?? "NO",
    charset: c.charset ?? null,
    extra: c.extra ?? "",
    keytype: c.pk ? "PRI" : "",
    char_limit: c.charset ? 20 : null,
    byte_limit: c.charset ? 80 : null,
    fsp_limit: c.fsp ?? null,
    fp: fp(i + 1),
    is_pk: c.pk ? 1 : 0,
    table_id: "1234",
    unsafe_table: 0,
    competing_unique: 0,
  }));
}

function session(cols: Col[], rows: Row[], server: "mysql" | "mariadb" = "mysql") {
  const seen: string[] = [];
  return {
    seen,
    rollbackRead: async (sql: string, _params: unknown[]) => {
      seen.push(sql);
      if (/VERSION\(\)/.test(sql)) {
        return [server === "mysql"
          ? { version: "8.4.3", version_comment: "MySQL Community Server - GPL", db: "shop", tz: "+00:00" }
          : { version: "11.4.2-MariaDB", version_comment: "mariadb.org binary distribution", db: "shop", tz: "+00:00" }];
      }
      if (/visible_triggers/.test(sql)) return [{ visible_triggers: 1, visible_fks: 1 }];
      if (/LIMIT 0$/.test(sql)) return [];
      if (/information_schema\.COLUMNS c ON/.test(sql)) return metadata(cols);
      if (/too_large/.test(sql)) return rows;
      throw new Error(`unexpected read: ${sql.slice(0, 80)}`);
    },
  };
}

const dml = (operation: "insert" | "update" | "delete"): Dml => ({
  kind: "dml",
  operation,
  refs: [],
  conflictUpdate: false,
  replace: false,
  target: { schema: null, name: "ev" },
  plan: null,
});

const evCols: Col[] = [
  { name: "id", datatype: "int", coltype: "int", pk: true },
  { name: "d6", datatype: "datetime", coltype: "datetime(6)", fsp: 6 },
  { name: "ts0", datatype: "timestamp", coltype: "timestamp", fsp: 0, nullable: "YES" },
  { name: "price", datatype: "decimal", coltype: "decimal(10,2)" },
  { name: "frac", datatype: "decimal", coltype: "decimal(4,4)" },
];
const evRow = (id: number): Row => ({
  too_large: 0,
  c_0: hex(String(id)),
  c_1: hex("2023-05-05 12:34:56.789012"),
  c_2: hex("2023-05-05 12:34:56"),
  c_3: hex("12.34"),
  c_4: hex("0.1234"),
});

async function denied(promise: Promise<unknown>, code: string) {
  await assert.rejects(promise, (error: unknown) => error instanceof Denied && error.code === code);
}

test("decimalText pads to the scale, normalizes -0 and rejects rounding or overflow (H5, L8)", () => {
  assert.equal(decimalText({ precision: 10, scale: 2 }, 10), "10.00");
  assert.equal(decimalText({ precision: 10, scale: 2 }, "10.5"), "10.50");
  assert.equal(decimalText({ precision: 10, scale: 2 }, "-0"), "0.00");
  assert.equal(decimalText({ precision: 10, scale: 2 }, "-0.00"), "0.00");
  assert.equal(decimalText({ precision: 10, scale: 2 }, "1.230"), "1.23");
  assert.equal(decimalText({ precision: 10, scale: 2 }, "10.005"), null);
  assert.equal(decimalText({ precision: 4, scale: 2 }, "100"), null);
  assert.equal(decimalText({ precision: 10, scale: 0 }, "7"), "7");
  assert.equal(decimalText({ precision: 4, scale: 4 }, "0.5"), "0.5000");
  assert.equal(decimalText({ precision: 4, scale: 4 }, "-0.1234"), "-0.1234");
  assert.equal(decimalText({ precision: 4, scale: 4 }, "1.5"), null);
  assert.equal(decimalText({ precision: 10, scale: 2 }, 1e21), null);
});

test("temporalText pads to fsp and rejects extra digits or zero dates (H5)", () => {
  assert.equal(temporalText({ fsp: 3 }, "2024-01-01 10:00:00"), "2024-01-01 10:00:00.000");
  assert.equal(temporalText({ fsp: 6 }, "2024-01-01 10:00:00.5"), "2024-01-01 10:00:00.500000");
  assert.equal(temporalText({ fsp: 0 }, "2024-01-01 10:00:00.000"), "2024-01-01 10:00:00");
  assert.equal(temporalText({ fsp: 0 }, "2024-01-01 10:00:00.6"), null);
  assert.equal(temporalText({ fsp: 3 }, "2024-01-01 10:00:00.1234"), null);
  assert.equal(temporalText({ fsp: 0 }, "0000-00-00 00:00:00"), null);
  assert.equal(temporalText({ fsp: 0 }, "2024-01-01T10:00:00"), null);
});

test("delete rollback casts DATETIME(fsp)/TIMESTAMP to DATETIME(fsp) under +00:00 (C7, H4, H7)", async () => {
  const fake = session(evCols, [evRow(1)]);
  const capture = await captureMysql(fake, dml("delete"), "DELETE FROM ev WHERE id = 1", [], table, 10);
  const { sql } = emitMysqlRollbackSql(capture, "dec-1", "2026-12-21T00:00:00Z", "");
  assert.doesNotMatch(sql, /AS timestamp/i);
  assert.match(sql, /CAST\(CONVERT\(X'[0-9A-F]+' USING utf8mb4\) AS DATETIME\(6\)\)/);
  assert.match(sql, /CAST\(CONVERT\(X'[0-9A-F]+' USING utf8mb4\) AS DATETIME\)/);
  assert.match(sql, /AS DECIMAL\(4,4\)/);
  assert.match(sql, /SET SESSION time_zone = '\+00:00';/);
  assert.match(sql, /SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_BACKSLASH_ESCAPES,NO_AUTO_VALUE_ON_ZERO';/);
  const probes = probesFromMysql(capture);
  assert.deepEqual(probes.mysql?.columns.map((c) => c.kind === "temporal" ? c.fsp : null), [null, 6, 0, null, null]);
});

test("predicted post-images use the stored text of DECIMAL and DATETIME (H5)", async () => {
  const cols: Col[] = [...evCols.slice(0, 1), { name: "d3", datatype: "datetime", coltype: "datetime(3)", fsp: 3 }, evCols[3]];
  const fake = session(cols, [{ too_large: 0, c_0: hex("2"), c_1: hex("2023-01-01 00:00:00.000"), c_2: hex("5.00") }]);
  const capture = await captureMysql(fake, dml("update"), "UPDATE ev SET price = 10, d3 = '2024-01-01 10:00:00' WHERE id = 2", [], table, 10);
  assert.deepEqual(capture.rows[0].after, [hex("2"), hex("2024-01-01 10:00:00.000"), hex("10.00")]);
  await denied(
    captureMysql(session(evCols, [evRow(2)]), dml("update"), "UPDATE ev SET ts0 = '2024-01-01 10:00:00.6' WHERE id = 2", [], table, 10),
    "rollback_ambiguous_dml",
  );
});

test("DECIMAL(p,p) values are capturable (L8)", async () => {
  const capture = await captureMysql(session(evCols, [evRow(3)]), dml("update"), "UPDATE ev SET frac = 0.5 WHERE id = 3", [], table, 10);
  assert.equal(capture.rows[0].after?.[4], hex("0.5000"));
});

test("ON UPDATE CURRENT_TIMESTAMP columns: case-insensitive, must be assigned, DEFAULT-only accepted (H6)", async () => {
  for (const [server, extra, defaultOnly] of [
    ["mysql", "DEFAULT_GENERATED on update CURRENT_TIMESTAMP(6)", "DEFAULT_GENERATED"],
    ["mysql", "on update CURRENT_TIMESTAMP", "DEFAULT_GENERATED"],
    ["mariadb", "on update current_timestamp(6)", ""],
    ["mariadb", "on update current_timestamp()", ""],
  ] as const) {
    const cols: Col[] = [
      { name: "id", datatype: "int", coltype: "int", pk: true },
      { name: "qty", datatype: "int", coltype: "int" },
      { name: "created_at", datatype: "datetime", coltype: "datetime(6)", fsp: 6, extra: defaultOnly },
      { name: "updated_at", datatype: "datetime", coltype: "datetime(6)", fsp: 6, extra },
    ];
    const row = { too_large: 0, c_0: hex("1"), c_1: hex("10"), c_2: hex("2020-01-01 00:00:00.000000"), c_3: hex("2020-01-01 00:00:00.000000") };
    await denied(captureMysql(session(cols, [row], server), dml("update"), "UPDATE ev SET qty = 11 WHERE id = 1", [], table, 10), "rollback_ambiguous_dml");
    const capture = await captureMysql(
      session(cols, [row], server),
      dml("update"),
      "UPDATE ev SET qty = 11, updated_at = '2020-01-01 00:00:00' WHERE id = 1",
      [],
      table,
      10,
    );
    const { sql } = emitMysqlRollbackSql(capture, "dec-2", "2026-12-21T00:00:00Z", "");
    // Inverse UPDATE restores only columns whose captured image changed.
    assert.match(sql, /UPDATE `shop`\.`ev` SET `qty` = /);
    assert.doesNotMatch(sql, /UPDATE `shop`\.`ev` SET `qty` = .*, `updated_at` = CAST/);
    const deleted = await captureMysql(session(cols, [row], server), dml("delete"), "DELETE FROM ev WHERE id = 1", [], table, 10);
    assert.equal(deleted.rows.length, 1);
  }
});

test("a capture session not at time_zone +00:00 is refused", async () => {
  const fake = session(evCols, [evRow(1)]);
  const read = fake.rollbackRead;
  fake.rollbackRead = async (sql, params) => {
    const rows = await read(sql, params);
    return /VERSION\(\)/.test(sql) ? [{ ...rows[0], tz: "+05:00" }] : rows;
  };
  await denied(captureMysql(fake, dml("delete"), "DELETE FROM ev WHERE id = 1", [], table, 10), "rollback_capture_failed");
});

type Call = { kind: "query" | "write" | "commit" | "rollback"; sql?: string };

function fakeConn(options: { changed?: number; pre?: Row[]; post?: Row[]; affected?: number } = {}) {
  const calls: Call[] = [];
  let selects = 0;
  return {
    calls,
    query: async (sql: string) => {
      calls.push({ kind: "query", sql });
      if (/AS changed$/.test(sql)) return [[{ changed: options.changed ?? 0 }]] as [Row[]];
      if (/FOR UPDATE$/.test(sql)) {
        selects += 1;
        return [selects === 1 ? options.pre ?? [] : options.post ?? []] as [Row[]];
      }
      return [[]] as [Row[]];
    },
    write: async (sql: string) => {
      calls.push({ kind: "write", sql });
      return options.affected ?? 1;
    },
    commit: async () => {
      calls.push({ kind: "commit" });
    },
    rollback: async () => {
      calls.push({ kind: "rollback" });
    },
  };
}

async function updateProbes(): Promise<RollbackVerifyPlan> {
  const capture = await captureMysql(session(evCols, [evRow(2)]), dml("update"), "UPDATE ev SET price = 10 WHERE id = 2", [], table, 10);
  return probesFromMysql(capture);
}

const live = (cells: (string | null)[]) => Object.fromEntries(cells.map((cell, i) => [`c_${i}`, cell]));

test("mysql apply runs metadata checks, locking pre-verify, DML and post-verify in one transaction (H3)", async () => {
  const probes = await updateProbes();
  const row = probes.rows[0];
  const conn = fakeConn({ pre: [live(row.after!)], post: [live(row.before!)] });
  assert.equal(await applyMysqlRollback(conn, mysqlPlanFromProbes(probes)), 1);
  const sql = conn.calls.map((c) => c.sql ?? c.kind);
  assert.ok(sql.includes("SET SESSION time_zone = '+00:00'"));
  const start = sql.indexOf("START TRANSACTION READ WRITE");
  const lock = sql.findIndex((s) => /FOR UPDATE$/.test(s));
  const meta = sql.findIndex((s) => /AS changed$/.test(s));
  const write = conn.calls.findIndex((c) => c.kind === "write");
  const post = sql.findLastIndex((s) => /FOR UPDATE$/.test(s));
  assert.ok(start >= 0 && start < lock && lock < meta && meta < write && write < post, sql.join("\n"));
  assert.match(sql[meta], /information_schema\.TRIGGERS/);
  assert.match(sql[meta], /INNODB_TABLES/);
  assert.match(sql[lock], /`id` = CAST\(2 AS DECIMAL\(20,0\)\) FOR UPDATE$/);
  assert.equal(conn.calls.at(-1)?.kind, "commit");
});

test("mysql apply rolls back when metadata changed, before any DML (H3)", async () => {
  const probes = await updateProbes();
  const conn = fakeConn({ changed: 1, pre: [live(probes.rows[0].after!)] });
  await assert.rejects(applyMysqlRollback(conn, mysqlPlanFromProbes(probes)), (e: unknown) => e instanceof RollbackApplyRefused && e.code === "rollback_target_changed");
  assert.equal(conn.calls.some((c) => c.kind === "write"), false);
  assert.equal(conn.calls.at(-1)?.kind, "rollback");
});

test("mysql apply rolls back on pre-verify drift and on a post-verify mismatch (H3)", async () => {
  const probes = await updateProbes();
  const drifted = fakeConn({ pre: [live(probes.rows[0].before!)] });
  await assert.rejects(applyMysqlRollback(drifted, mysqlPlanFromProbes(probes)), (e: unknown) => e instanceof RollbackApplyRefused && e.code === "rollback_drifted");
  assert.equal(drifted.calls.some((c) => c.kind === "write"), false);
  const truncated = probes.rows[0].before!.map((cell, i) => i === 1 ? hex("2023-05-05 12:34:57.000000") : cell);
  const mismatch = fakeConn({ pre: [live(probes.rows[0].after!)], post: [live(truncated)] });
  await assert.rejects(applyMysqlRollback(mismatch, mysqlPlanFromProbes(probes)), (e: unknown) => e instanceof RollbackApplyRefused && e.code === "rollback_restore_mismatch");
  assert.equal(mismatch.calls.at(-1)?.kind, "rollback");
  assert.equal(mismatch.calls.some((c) => c.kind === "commit"), false);
});

test("stored MySQL plans are re-validated before any value reaches SQL", async () => {
  const probes = await updateProbes();
  const tampered = (change: (p: RollbackVerifyPlan) => void) => {
    const copy = structuredClone(probes);
    change(copy);
    return () => mysqlPlanFromProbes(copy);
  };
  const refused = (fn: () => unknown) =>
    assert.throws(fn, (e: unknown) => e instanceof RollbackApplyRefused && e.code === "rollback_integrity_failed");
  refused(tampered((p) => { p.rows[0].key = ["2 OR 1=1"]; }));
  refused(tampered((p) => { p.rows[0].before![0] = hex("2); DROP TABLE x; --"); }));
  refused(tampered((p) => { p.rows[0].before![1] = "ZZ"; }));
  refused(tampered((p) => { p.schema = "shop`; DROP"; }));
  refused(tampered((p) => { p.mysql!.tableId = "1 OR 1"; }));
  refused(tampered((p) => { delete p.mysql; }));
});

test("mysql verify binds keys as DECIMAL(20,0) and rejects non-integer keys (M15)", async () => {
  const probes = await updateProbes();
  const seen: unknown[][] = [];
  const fake = {
    rollbackRead: async (sql: string, params: unknown[]) => {
      seen.push([sql, ...params]);
      return [live(probes.rows[0].after!)];
    },
  } as never;
  assert.equal((await verifyRollbackPlan(fake, probes)).status, "ready_to_revert");
  assert.match(String(seen[0][0]), /WHERE `id` = CAST\(\? AS DECIMAL\(20,0\)\)$/);
  assert.deepEqual(seen[0].slice(1), ["2"]);
  const tampered = structuredClone(probes);
  tampered.rows[0].key = ["2abc"];
  await assert.rejects(verifyRollbackPlan(fake, tampered));
});

test("a rollback of zero rows emits no DML and applies as a no-op (L7)", async () => {
  const capture = await captureMysql(session(evCols, []), dml("delete"), "DELETE FROM ev WHERE id = 99", [], table, 10);
  assert.equal(capture.rows.length, 0);
  const artifact = emitMysqlRollbackSql(capture, "dec-0", "2026-12-21T00:00:00Z", "");
  assert.equal(artifact.rowCount, 0);
  const conn = fakeConn();
  assert.equal(await applyMysqlRollback(conn, mysqlPlanFromProbes(probesFromMysql(capture))), 0);
  assert.equal(conn.calls.length, 0);
});
