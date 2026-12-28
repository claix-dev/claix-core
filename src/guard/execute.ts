// Optional write after an allow verdict. Preflight stays READ ONLY; this module
// opens a dedicated write transaction, re-runs the Guard decision inside it (rows
// locked), and only then runs the exact approved SQL.
import { isDml, isManagedDdl } from "./statements.ts";
import { captureRollbackIfNeeded, check, type CheckInput, type Decision, type StoredRule } from "./check.ts";
import { analyzeMysql, countPlaceholders } from "./mysql.ts";
import { analyzePg } from "./pg.ts";
import { analyzeSqlite } from "./sqlite.ts";
import { analyzeSqlServer } from "./sqlserver.ts";
import { type Analysis, Denied, type Dialect } from "./types.ts";
import {
  DbError,
  type Target,
  withMysqlWrite,
  withPostgresWrite,
  withSqliteWrite,
  withSqlServerWrite,
} from "../db/target.ts";
import { ParamError, pgParam, sqliteBound, sqlServerExec, sqlServerParts } from "../db/params.ts";
import { wrapCatalogSession } from "../catalog/cache.ts";
import { maskSecrets, mysqlSession, pgSession, type Session, sqliteSession, sqlServerSession } from "./session.ts";
import { buildCasBatches, readCasRows } from "./cas.ts";
import { casColumnsFor, setColumnsOf, whereColumnsOf } from "./witness.ts";
import { buildMysqlRows, type MysqlPlan } from "./mysql.ts";
import { buildPgRows, type PgPlan } from "./pg.ts";

export const DB_PERMISSION_DENIED =
  "The Claix database role does not have permission to execute this statement. Grant the needed INSERT, UPDATE, or DELETE privileges to that role.";

export type ExecuteOk = { ok: true; affected: number };
export type ExecuteFailCode =
  | "execution_row_count_mismatch"
  | "db_permission_denied"
  | "execution_failed"
  | "state_changed"
  | "write_timeout"
  | "outcome_unknown"
  | "bad_params"
  | "rollback_webhook_failed";
export type ExecuteFail = {
  ok: false;
  code: ExecuteFailCode;
  /** Safe for the API response: no SQL text, values or raw database messages. */
  reason: string;
  /** Raw, secret-masked cause for the server log. Never return it to the caller. */
  detail?: string;
  /** false: the transaction was rolled back. "unknown": COMMIT was sent and its result was lost. */
  applied: false | "unknown";
  expected_row_count?: number;
  actual_row_count?: number;
};

/**
 * What the write transaction re-checks before it runs the statement. The Guard
 * decision is evaluated again on the locked rows, and the row count, primary-key
 * hash and rollback pre-image must match the decision that was returned.
 */
export type WriteVerify = {
  /** The CheckInput of the decision. `open` is replaced by the write transaction's session. */
  input: CheckInput;
  /** The allowed decision being executed (after approval promotion and rollback capture). */
  decision: Decision;
  /** Redeemed approval: a recheck that still needs approval from exactly these rules passes. */
  approvedRuleIds?: string[] | null;
};

export type ExecuteInput = {
  sql: string;
  params: unknown[];
  expected: number;
  dialect: Dialect;
  verify?: WriteVerify;
  /** Persist the write-time rollback artifact before the CAS DML. A throw rolls the SQL transaction back. */
  persist?: (decision: Decision) => Promise<void>;
  expectedWitness?: string | null;
};

const PERMISSION_CODES = new Set([
  "42501",
  "1044",
  "1142",
  "1143",
  "1227",
  "1370",
  "ER_DBACCESS_DENIED_ERROR",
  "ER_TABLEACCESS_DENIED_ERROR",
  "ER_COLUMNACCESS_DENIED_ERROR",
  "ER_SPECIFIC_ACCESS_DENIED_ERROR",
  "ER_PROCACCESS_DENIED_ERROR",
  "SQL_229",
  "SQL_230",
  "SQLITE_READONLY",
  "SQLITE_PERM",
  "SQLITE_AUTH",
]);

export function isDbPermissionError(error: unknown): boolean {
  const code = String((error as { code?: unknown; errno?: unknown })?.code ?? "");
  const errno = String((error as { errno?: unknown })?.errno ?? "");
  const errcode = Number((error as { errcode?: unknown })?.errcode);
  if (PERMISSION_CODES.has(code) || PERMISSION_CODES.has(errno)) return true;
  if (errcode === 3 || errcode === 8) return true;
  const message = error instanceof Error ? error.message : "";
  return /SQLITE_READONLY|SQLITE_PERM|readonly database|read-only|permission denied|permission was denied|command denied|access denied/i.test(message);
}

export function executeOnAllowFor(
  rules: StoredRule[],
  dialect: Dialect,
  operation: string,
  table: string | null,
): boolean {
  if (isManagedDdl(operation)) {
    const norm = (value: string) => (dialect === "postgres" ? value : value.toLowerCase());
    return rules.some((rule) => {
      if (!rule.executeOnAllow || rule.operation !== operation) return false;
      if (rule.rule.applies_to.includes("*")) return true;
      if (!table) return false;
      return rule.rule.applies_to.some((name) => norm(name) === norm(table) || norm(name.split(".").pop() ?? name) === norm(table.split(".").pop() ?? table));
    });
  }
  if (!isDml(operation) || !table) return false;
  const norm = (value: string) => (dialect === "postgres" ? value : value.toLowerCase());
  return rules.some((rule) => {
    if (!rule.executeOnAllow || rule.operation !== operation) return false;
    if (rule.rule.applies_to.includes("*")) return true;
    return rule.rule.applies_to.some((name) => norm(name) === norm(table));
  });
}

const CONFLICT_CODES = new Set(["40001", "40P01", "ER_LOCK_DEADLOCK", "SQL_1205", "SQL_3960"]);
const LOCKED_CODES = new Set(["55P03", "ER_LOCK_WAIT_TIMEOUT", "SQL_1222"]);
const STATE_CHANGED =
  "The rows this write touches changed after Guard checked them, so the write was not applied. Run the check again.";

class Mismatch extends Error {
  constructor(readonly actual: number, readonly expected: number) {
    super(`affected ${actual}, expected ${expected}`);
  }
}

class StateChanged extends Error {}

function detailOf(error: unknown): string {
  const code = String((error as { code?: unknown })?.code ?? "");
  const message = error instanceof Error ? error.message.replace(/\s+/g, " ") : String(error ?? "unknown");
  return maskSecrets(`${code ? `${code}: ` : ""}${message}`).slice(0, 500);
}

function failFrom(error: unknown): ExecuteFail {
  const detail = detailOf(error);
  if (error instanceof Mismatch) {
    return {
      ok: false,
      code: "execution_row_count_mismatch",
      reason: `The write affected ${error.actual} rows; Guard expected ${error.expected}. The transaction was rolled back.`,
      detail,
      applied: false,
      expected_row_count: error.expected,
      actual_row_count: error.actual,
    };
  }
  if (error instanceof StateChanged) return { ok: false, code: "state_changed", reason: STATE_CHANGED, detail, applied: false };
  if (error instanceof Error && error.message === "rollback_webhook_failed") {
    return { ok: false, code: "rollback_webhook_failed", reason: "Guard could not deliver rollback SQL to the webhook, so the write was not applied.", detail, applied: false };
  }
  if (error instanceof Error && error.message === "rollback_capture_failed") {
    return { ok: false, code: "execution_failed", reason: "Guard captured rollback SQL but could not save it, so the write was not applied.", detail, applied: false };
  }
  const code = String((error as { code?: unknown })?.code ?? "");
  const errcode = Number((error as { errcode?: unknown })?.errcode);
  if (error instanceof ParamError || code === "bad_params" || code === "SQLITE_BIND") {
    const reason = error instanceof ParamError ? error.message : "A parameter cannot be sent to the database as is.";
    return { ok: false, code: "bad_params", reason, detail, applied: false };
  }
  if (error instanceof DbError && error.code === "outcome_unknown") {
    return {
      ok: false,
      code: "outcome_unknown",
      reason: "The database did not confirm the write after COMMIT was sent, so Claix cannot tell whether it was applied. Check the rows before retrying.",
      detail,
      applied: "unknown",
    };
  }
  if (error instanceof DbError && error.code === "write_timeout") {
    return { ok: false, code: "write_timeout", reason: "The write did not finish in time. The transaction was rolled back and nothing was applied.", detail, applied: false };
  }
  if (CONFLICT_CODES.has(code)) {
    return { ok: false, code: "state_changed", reason: STATE_CHANGED, detail, applied: false };
  }
  if (isDbPermissionError(error)) {
    return { ok: false, code: "db_permission_denied", reason: DB_PERMISSION_DENIED, detail, applied: false };
  }
  if (LOCKED_CODES.has(code) || errcode === 5 || errcode === 6) {
    return {
      ok: false,
      code: "execution_failed",
      reason: "Guard allowed the write but a row or table it needs is locked by another session. The transaction was rolled back; retry later.",
      detail,
      applied: false,
    };
  }
  return {
    ok: false,
    code: "execution_failed",
    reason: "Guard allowed the write but the database could not execute it. The transaction was rolled back; the detail is in the server log.",
    detail,
    applied: false,
  };
}

/**
 * Accepted affected-row counts. Guard counts the rows the statement proposes;
 * engines count upserts differently:
 * - MySQL/MariaDB (CLIENT_FOUND_ROWS on): ON DUPLICATE KEY UPDATE counts 1 per
 *   inserted or unchanged row and 2 per changed row; REPLACE counts 1 per insert
 *   and 2 per replaced row. Accepted: expected..2*expected.
 * - PostgreSQL ON CONFLICT DO UPDATE and SQLite upserts/REPLACE count 1 per row.
 * Everything else must match exactly. Any other count rolls the write back.
 */
export function rowCountAccepted(dialect: Dialect, analysis: Analysis | null, expected: number, actual: number): boolean {
  if (actual === expected) return true;
  const upsert = analysis?.kind === "dml" && analysis.operation === "insert" && (analysis.conflictUpdate || analysis.replace);
  if (dialect === "mysql" && upsert) return actual >= expected && actual <= 2 * expected;
  return false;
}

async function analyze(dialect: Dialect, sql: string, params: unknown[], mode: "mysql" | "mariadb"): Promise<Analysis | null> {
  try {
    if (dialect === "postgres") return await analyzePg(sql, params);
    if (dialect === "mysql") return analyzeMysql(sql, params, mode);
    if (dialect === "sqlite") return analyzeSqlite(sql, params);
    return analyzeSqlServer(sql, params);
  } catch (error) {
    if (error instanceof Denied) return null;
    throw error;
  }
}

/** Guard's own placeholder count: the binder below must find exactly the same, or the SQL is not what Guard checked. */
function requireGuardCount(sql: string, params: unknown[], mode: "mysql" | "mariadb" | "sqlite" | "mssql") {
  let used: number;
  try {
    used = countPlaceholders(sql, mode);
  } catch {
    throw new ParamError("Guard cannot count the placeholders of this statement.");
  }
  if (used !== params.length) {
    throw new ParamError(`The SQL has ${used} placeholders and ${params.length} parameters were sent. Send exactly one value per placeholder.`);
  }
}

function ruleIdsOf(result: Decision): string[] {
  return [...new Set(result.violations.map((violation) => violation.rule_id).filter((id): id is string => typeof id === "string"))].sort();
}

/** Rollback SQL without its comment header (decision id, capture time) and per-capture random names. */
export function preimageOf(sql: string): string {
  return sql
    .split(/\r?\n/)
    .filter((line) => !/^\s*--/.test(line))
    .join("\n")
    .replace(/(_claix_[a-z_]*?)[0-9a-f]{32}/gi, "$1#")
    .trim();
}

/** Re-evaluates the decision on the write transaction. Returns why it no longer holds, or null. */
export async function recheckWrite(verify: WriteVerify, session: Session, expectedWitness?: string | null): Promise<{ problem: string | null; again: Decision | null }> {
  // Recheck the rows, but keep the recent_actions slot reserved by the first
  // check. Counting that slot again would make a write deny itself, and dropping the
  // store would skip max_rows against writes that committed after the preflight.
  const frozenRecent = verify.decision.recentCounts
    ? new Map(Object.entries(verify.decision.recentCounts))
    : undefined;
  const input: CheckInput = { ...verify.input, open: (work) => work(session), windowHeld: true, frozenRecent };
  let again = await check(input);
  if (!again.allowed) {
    const approved = verify.approvedRuleIds ? [...verify.approvedRuleIds].sort().join("\n") : null;
    if (!again.needsApproval || approved === null || ruleIdsOf(again).join("\n") !== approved) return { problem: `verdict ${again.code}`, again };
    again = await captureRollbackIfNeeded(input, { ...again, allowed: true, needsApproval: false, code: "allowed", violations: [] });
  }
  const before = verify.decision;
  if ((again.rowCount ?? 0) !== (before.rowCount ?? 0)) return { problem: `row count ${before.rowCount ?? 0} -> ${again.rowCount ?? 0}`, again };
  if ((again.pksHash ?? null) !== (before.pksHash ?? null)) return { problem: "primary key set changed", again };
  if ((before.stateWitness ?? null) && (again.stateWitness ?? null) !== (before.stateWitness ?? null)) {
    return { problem: "state witness changed", again };
  }
  if (expectedWitness && (again.stateWitness ?? null) !== expectedWitness) {
    return { problem: "preview witness changed", again };
  }
  if (before.rollback?.status === "ready") {
    if (again.rollback?.status !== "ready") return { problem: `rollback ${again.rollback?.status ?? "missing"}`, again };
    // UPDATE pre-image now follows the scoped witness, so a noise column does not fail the write.
    if (again.operation !== "update" && preimageOf(again.rollback.artifact.sql) !== preimageOf(before.rollback.artifact.sql)) {
      return { problem: "pre-image changed", again };
    }
  }
  return { problem: null, again };
}

async function verifyOn(verify: WriteVerify | undefined, session: () => Session, expectedWitness?: string | null): Promise<Decision | null> {
  if (!verify) return null;
  const { problem, again } = await recheckWrite(verify, session(), expectedWitness);
  if (problem) throw new StateChanged(problem);
  return again;
}

async function casWrite(
  dialect: Dialect,
  session: Session,
  input: ExecuteInput,
  analysis: Analysis | null,
  runBatch: (sql: string, params: unknown[]) => Promise<number>,
  snapshot?: Decision | null,
): Promise<number> {
  if (!analysis || analysis.kind !== "dml" || (analysis.operation !== "update" && analysis.operation !== "delete")) {
    return await runBatch(input.sql, input.params);
  }
  const schema = analysis.target.schema;
  const live = (await session.catalog(
    schema ? [{ schema, name: analysis.target.name }] : [],
    schema ? [] : [analysis.target.name],
  )).find((table) => table.name.toLowerCase() === analysis.target.name.toLowerCase());
  if (!live || live.columns.every((col) => !col.isPrimaryKey)) throw new StateChanged("execute_on_allow_requires_pk");
  const witnessCols = snapshot?.witness?.columns
    ?? input.verify?.decision.witness?.columns
    ?? [...live.columns.filter((col) => col.isPrimaryKey).map((col) => col.name), ...whereColumnsOf(dialect, analysis, live), ...setColumnsOf(dialect, analysis)];
  const columns = casColumnsFor(analysis.operation, live, witnessCols, setColumnsOf(dialect, analysis));
  const pinned = snapshot?.witness ?? input.verify?.decision.witness ?? null;
  let casRows;
  if (pinned) {
    // Pin CAS to the PKs and cell values captured at recheck. Re-reading WHERE
    // after persist would follow a same-count swap onto a different row.
    casRows = pinned.rows.map((row) => ({
      pk: row.pkRaw ?? row.pk,
      values: Object.fromEntries(columns.map((name) => [name, row.raw?.[name] ?? null])),
    }));
  } else if (!input.verify) {
    const read = session.rollbackRead?.bind(session);
    if (!read) throw new StateChanged("cas read unavailable");
    const needed = [...new Set([...columns, ...live.columns.filter((col) => col.isPrimaryKey).map((col) => col.name)])];
    const rows = dialect === "postgres"
      ? await buildPgRows(analysis.plan as PgPlan, live, needed, input.params)
      : buildMysqlRows(analysis.plan as MysqlPlan, live, needed, input.params, dialect === "sqlite" ? "sqlite" : dialect === "sqlserver" ? "sqlserver" : "mysql");
    casRows = await readCasRows({
      read,
      dialect,
      live,
      rowsSql: rows.sql,
      rowsParams: rows.params,
      columns,
      operation: analysis.operation,
      index: rows.index,
    });
  } else {
    throw new StateChanged("cas witness unavailable");
  }
  if (casRows.length !== input.expected) throw new Mismatch(casRows.length, input.expected);
  if (casRows.length === 0) {
    const read = session.rollbackRead?.bind(session);
    if (!read) throw new StateChanged("cas read unavailable");
    const needed = live.columns.filter((col) => col.isPrimaryKey).map((col) => col.name);
    const rows = dialect === "postgres"
      ? await buildPgRows(analysis.plan as PgPlan, live, needed, input.params)
      : buildMysqlRows(analysis.plan as MysqlPlan, live, needed, input.params, dialect === "sqlite" ? "sqlite" : dialect === "sqlserver" ? "sqlserver" : "mysql");
    const liveRows = await read(`SELECT * FROM (${rows.sql}) AS __claix_cas0`, rows.params);
    if (liveRows.length !== 0) throw new Mismatch(liveRows.length, 0);
    return 0;
  }
  const batches = buildCasBatches({ dialect, sql: input.sql, params: input.params, live, columns, rows: casRows });
  let affected = 0;
  for (const batch of batches) affected += await runBatch(batch.sql, batch.params);
  return affected;
}

/**
 * Runs the approved DML in a READ COMMITTED write transaction (BEGIN IMMEDIATE on
 * SQLite). With `verify`, Guard re-evaluates the decision, persists rollback, then
 * runs a PK-and-witness CAS so a concurrent change cannot swap the row set.
 */
export async function executeApprovedWrite(target: Target, input: ExecuteInput): Promise<ExecuteOk | ExecuteFail> {
  const { expected, dialect } = input;
  const settings = target.settings;
  const mode = settings.engine === "mariadb" ? "mariadb" : "mysql";
  const database = settings.engine === "mysql" || settings.engine === "mariadb" ? settings.database : "";
  try {
    const analysis = await analyze(dialect, input.sql, input.params, mode);
    const accept = (count: number) => {
      if (!rowCountAccepted(dialect, analysis, expected, count)) throw new Mismatch(count, expected);
      return count;
    };

    if (dialect === "postgres") {
      const params = input.params.map((value, i) => pgParam(value, i));
      const affected = await withPostgresWrite(target, async (run) => {
        await run("begin isolation level read committed");
        try {
          const session = wrapCatalogSession(pgSession(async (sql, p) => (await run(sql, (p ?? []).map((value, i) => pgParam(value, i)))).rows), target);
          const again = await verifyOn(input.verify, () => session, input.expectedWitness);
          if (input.persist && again) await input.persist(again);
          const count = accept(await casWrite("postgres", session, input, analysis, async (sql, p) => (await run(sql, p.map((value, i) => pgParam(value, i)))).count, again));
          await run("commit");
          return count;
        } catch (error) {
          await run("rollback").catch(() => {});
          throw error;
        }
      });
      return { ok: true, affected };
    }

    if (dialect === "mysql") {
      requireGuardCount(input.sql, input.params, mode);
      const affected = await withMysqlWrite(target, async (conn) => {
        await conn.query("set transaction isolation level read committed");
        await conn.query("start transaction");
        try {
          const session = wrapCatalogSession(mysqlSession(conn, database), target);
          const again = await verifyOn(input.verify, () => session, input.expectedWitness);
          if (input.persist && again) await input.persist(again);
          const count = accept(await casWrite("mysql", session, input, analysis, (sql, p) => conn.write(sql, p), again));
          await conn.commit();
          return count;
        } catch (error) {
          await conn.query("rollback").catch(() => {});
          throw error;
        }
      });
      return { ok: true, affected };
    }

    if (dialect === "sqlserver") {
      requireGuardCount(input.sql, input.params, "mssql");
      const runSqlServer = async (conn: { query: (sql: string) => Promise<[Record<string, unknown>[]]> }, sql: string, params: unknown[]) => {
        const statement = sql.trim().replace(/;+\s*$/u, "");
        const parts = sqlServerParts(statement, params, statement.includes("@p") || statement.includes("@P") ? "mssql" : "mssql", { comments: "reject", single: true });
        const batch = `DECLARE @__claix_rc bigint; ${sqlServerExec({
          statement: `${parts.statement}; SET @__claix_rc = @@ROWCOUNT`,
          declarations: [...parts.declarations, "@__claix_rc bigint OUTPUT"],
          values: [...parts.values, "@__claix_rc = @__claix_rc OUTPUT"],
        })}; SELECT @__claix_rc AS claix_rowcount;`;
        const [rows] = await conn.query(batch);
        const reported = rows[0]?.claix_rowcount ?? rows[0]?.CLAIX_ROWCOUNT;
        const count = Number(reported);
        if (reported === undefined || reported === null || !Number.isSafeInteger(count)) {
          throw new DbError("execution_failed", "The database did not report an affected-row count.");
        }
        return count;
      };
      const affected = await withSqlServerWrite(target, async (conn) => {
        await conn.query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED; SET XACT_ABORT ON; BEGIN TRANSACTION;");
        try {
          const session = wrapCatalogSession(sqlServerSession(conn), target);
          const again = await verifyOn(input.verify, () => session, input.expectedWitness);
          if (input.persist && again) await input.persist(again);
          const count = accept(await casWrite("sqlserver", session, input, analysis, (sql, p) => runSqlServer(conn, sql, p), again));
          await conn.query("COMMIT TRANSACTION;");
          return count;
        } catch (error) {
          await conn.query("IF @@TRANCOUNT <> 0 ROLLBACK TRANSACTION;").catch(() => {});
          throw error;
        }
      });
      return { ok: true, affected };
    }

    requireGuardCount(input.sql, input.params, "sqlite");
    const affected = await withSqliteWrite(target, async (conn) => {
      conn.exec("BEGIN IMMEDIATE");
      try {
        const session = wrapCatalogSession(sqliteSession(conn, target.settings.schema), target);
        const again = await verifyOn(input.verify, () => session, input.expectedWitness);
        if (input.persist && again) await input.persist(again);
        const count = accept(await casWrite("sqlite", session, input, analysis, async (sql, p) => {
          const bound = sqliteBound(sql.trim().replace(/;+\s*$/u, ""), p, "sqlite", { single: true });
          return conn.run(bound.sql, bound.params).changes;
        }, again));
        conn.exec("COMMIT");
        return count;
      } catch (error) {
        try {
          conn.exec("ROLLBACK");
        } catch {
          // The transaction may already be closed.
        }
        throw error;
      }
    });
    return { ok: true, affected };
  } catch (error) {
    return failFrom(error);
  }
}
