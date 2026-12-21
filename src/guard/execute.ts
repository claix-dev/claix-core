// Optional write after an allow verdict. Preflight stays READ ONLY; this module
// opens a dedicated write transaction and runs the exact approved SQL.
import { isDml } from "./statements.ts";
import type { StoredRule } from "./check.ts";
import type { Dialect } from "./types.ts";
import {
  type Target,
  withMysqlWrite,
  withPostgresWrite,
  withSqliteWrite,
  withSqlServerWrite,
} from "../db/target.ts";
import { inlineParams } from "./session.ts";

export const DB_PERMISSION_DENIED =
  "The Claix database role does not have permission to execute this statement. Grant the needed INSERT, UPDATE, or DELETE privileges to that role.";

export type ExecuteOk = { ok: true; affected: number };
export type ExecuteFail = {
  ok: false;
  code: "execution_row_count_mismatch" | "db_permission_denied" | "execution_failed";
  reason: string;
  expected_row_count?: number;
  actual_row_count?: number;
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
  return /SQLITE_READONLY|SQLITE_PERM|readonly database|read-only|permission denied|command denied|access denied/i.test(message);
}

export function executeOnAllowFor(
  rules: StoredRule[],
  dialect: Dialect,
  operation: string,
  table: string | null,
): boolean {
  if (!isDml(operation) || !table) return false;
  const norm = (value: string) => (dialect === "postgres" ? value : value.toLowerCase());
  return rules.some((rule) => {
    if (!rule.executeOnAllow || rule.operation !== operation) return false;
    if (rule.rule.applies_to.includes("*")) return true;
    return rule.rule.applies_to.some((name) => norm(name) === norm(table));
  });
}

function failFrom(error: unknown, expected: number, actual?: number): ExecuteFail {
  if (actual !== undefined && actual !== expected) {
    return {
      ok: false,
      code: "execution_row_count_mismatch",
      reason: `The write affected ${actual} rows; Guard expected ${expected}. The transaction was rolled back.`,
      expected_row_count: expected,
      actual_row_count: actual,
    };
  }
  if (isDbPermissionError(error)) {
    return { ok: false, code: "db_permission_denied", reason: DB_PERMISSION_DENIED };
  }
  const detail = error instanceof Error ? error.message.replace(/\s+/g, " ").slice(0, 180) : "unknown";
  const safe = /password|postgres:\/\/|mysql:\/\/|mongodb:/i.test(detail) ? "The database rejected the write." : detail;
  return {
    ok: false,
    code: "execution_failed",
    reason: `Guard allowed the write but the database could not execute it. ${safe}`.slice(0, 400),
  };
}

class Mismatch extends Error {
  constructor(readonly actual: number, readonly expected: number) {
    super("mismatch");
  }
}

/** Runs the approved DML in a write transaction and checks affected rows. */
export async function executeApprovedWrite(
  target: Target,
  input: { sql: string; params: unknown[]; expected: number; dialect: Dialect },
): Promise<ExecuteOk | ExecuteFail> {
  const expected = input.expected;
  try {
    if (input.dialect === "postgres") {
      const affected = await withPostgresWrite(target, async (run) => {
        await run("SET LOCAL lock_timeout = '2s'");
        await run("SET LOCAL statement_timeout = '5s'");
        const result = await run(input.sql, input.params);
        if (result.count !== expected) throw new Mismatch(result.count, expected);
        return result.count;
      });
      return { ok: true, affected };
    }
    if (input.dialect === "mysql") {
      const affected = await withMysqlWrite(target, async (conn) => {
        await conn.query("start transaction");
        try {
          const count = await conn.write(input.sql, input.params);
          if (count !== expected) throw new Mismatch(count, expected);
          await conn.query("commit");
          return count;
        } catch (error) {
          await conn.query("rollback").catch(() => {});
          throw error;
        }
      });
      return { ok: true, affected };
    }
    if (input.dialect === "sqlserver") {
      const affected = await withSqlServerWrite(target, async (conn) => {
        await conn.query("SET XACT_ABORT ON; BEGIN TRANSACTION;");
        try {
          const text = inlineParams(input.sql, input.params, true);
          const count = await conn.write(text);
          if (count !== expected) throw new Mismatch(count, expected);
          await conn.query("COMMIT TRANSACTION;");
          return count;
        } catch (error) {
          await conn.query("IF @@TRANCOUNT <> 0 ROLLBACK TRANSACTION;").catch(() => {});
          throw error;
        }
      });
      return { ok: true, affected };
    }
    const affected = await withSqliteWrite(target, async (conn) => {
      conn.exec("BEGIN IMMEDIATE");
      try {
        const count = conn.run(input.sql, input.params).changes;
        if (count !== expected) throw new Mismatch(count, expected);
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
    if (error instanceof Mismatch) return failFrom(error, error.expected, error.actual);
    return failFrom(error, expected);
  }
}
