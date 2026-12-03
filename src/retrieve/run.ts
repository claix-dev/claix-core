// Runs one already-validated SELECT in a read-only transaction and returns at most
// MAX_ROWS rows. The caller has passed it through sql-guard (open routes) or the
// fixed binder, and through the row scope when the agent has one.
import { DbError, type Target, withMysql, withPostgres } from "../db/target.ts";
import type { LiveTable, TableName } from "../guard/types.ts";
import { mysqlSession, pgSession } from "../guard/session.ts";

export const MAX_ROWS = 100;
const STATEMENT_TIMEOUT_MS = 5_000;
const BUDGET_MS = 20_000;

export class RetrieveDbError extends Error {
  constructor(message: string, readonly retryable: boolean) {
    super(message);
    this.name = "RetrieveDbError";
  }
}

export type QueryResult = { rows: Record<string, unknown>[]; truncated: boolean };

function serialize(value: unknown, depth: number): unknown {
  if (value == null) return null;
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return value;
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value.toISOString();
  if (value instanceof Uint8Array) return value.byteLength > 256 ? { binary_bytes: value.byteLength } : Array.from(value);
  if (depth > 6) return null;
  if (Array.isArray(value)) return value.slice(0, 100).map((item) => serialize(item, depth + 1));
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>).slice(0, 80)) out[key] = serialize(item, depth + 1);
    return out;
  }
  return String(value);
}

/** Message the planner can act on, and whether another attempt could fix it. */
function explain(error: unknown): RetrieveDbError {
  if (error instanceof RetrieveDbError) return error;
  if (error instanceof DbError) return new RetrieveDbError(error.message, false);
  const code = typeof (error as { code?: unknown })?.code === "string" ? (error as { code: string }).code : "";
  if (["BUDGET", "57014", "ER_QUERY_TIMEOUT", "ER_STATEMENT_TIMEOUT"].includes(code)) {
    return new RetrieveDbError("The query exceeded the 5 second limit.", true);
  }
  const fixable: Record<string, string> = {
    "42501": "The database role has no SELECT on that table or those columns.",
    "42P01": "The database cannot find one of the tables in the query.",
    "42703": "The database cannot find one of the columns in the query.",
    "42601": "The database rejected the query syntax.",
    "42883": "The database does not know a function or operator in the query.",
    "42804": "A value or comparison has an incompatible type.",
    "22P02": "A value does not match the column type.",
    "42803": "A selected column is neither grouped nor aggregated.",
    "25006": "The query tried to write inside a read-only transaction.",
    ER_TABLEACCESS_DENIED_ERROR: "The database user has no SELECT on that table.",
    ER_COLUMNACCESS_DENIED_ERROR: "The database user has no SELECT on those columns.",
    ER_NO_SUCH_TABLE: "The database cannot find one of the tables in the query.",
    ER_BAD_FIELD_ERROR: "The database cannot find one of the columns in the query.",
    ER_PARSE_ERROR: "The database rejected the query syntax.",
    ER_SP_DOES_NOT_EXIST: "The database does not know a function in the query.",
    ER_DUP_FIELDNAME: "Two selected columns have the same name. Give them distinct aliases.",
    ER_WRONG_FIELD_WITH_GROUP: "A selected column is neither in GROUP BY nor aggregated.",
    ER_MIX_OF_GROUP_FUNC_AND_FIELDS: "The query mixes aggregates and plain columns without GROUP BY.",
    ER_TRUNCATED_WRONG_VALUE: "A value does not match the column type.",
    ER_WRONG_VALUE: "A value does not match the column type.",
    ER_NOT_SUPPORTED_YET: "This database version does not support part of the query.",
  };
  const fatal: Record<string, string> = {
    "08006": "The database connection was lost.",
    "08001": "The database connection could not be opened.",
    "28P01": "The database rejected the user or password.",
    ER_ACCESS_DENIED_ERROR: "The database rejected the user or password.",
    ER_DBACCESS_DENIED_ERROR: "The database user has no access to that database.",
    ECONNREFUSED: "The database refused the connection.",
    ETIMEDOUT: "The database connection timed out.",
    PROTOCOL_CONNECTION_LOST: "The database connection was lost.",
    HANDSHAKE_NO_SSL_SUPPORT: "The database server does not support TLS. Set CLAIX_DB_SSL=disable only for a local database.",
  };
  const lead = fixable[code] ?? fatal[code] ?? "The database rejected the query.";
  const raw = error instanceof Error ? error.message.replace(/\s+/g, " ").slice(0, 280) : "";
  const message = raw && raw !== "budget" && !/password/i.test(raw) ? `${lead} ${raw}` : lead;
  return new RetrieveDbError(message, !fatal[code]);
}

export async function runSelect(target: Target, sql: string): Promise<QueryResult> {
  const wrapped = `select * from (${sql}) as claix_q limit ${MAX_ROWS + 1}`;
  const shape = (list: Record<string, unknown>[]): QueryResult => ({
    rows: list.slice(0, MAX_ROWS).map((row) => serialize(row, 0) as Record<string, unknown>),
    truncated: list.length > MAX_ROWS,
  });
  try {
    if (target.settings.engine === "postgres") {
      return await withPostgres(target, {
        application: "claix-retrieve",
        statementTimeoutMs: STATEMENT_TIMEOUT_MS,
        budgetMs: BUDGET_MS,
        setup: [
          "set local lock_timeout = 1000",
          "set local idle_in_transaction_session_timeout = 8000",
          // Open SQL is always schema.table (sql-guard); fixed SQL may use bare names in public.
          "set local search_path = public",
          "set local standard_conforming_strings = on",
        ],
      }, async (query) => shape(await query(wrapped)));
    }
    return await withMysql(target, {
      statementTimeoutMs: STATEMENT_TIMEOUT_MS,
      budgetMs: BUDGET_MS,
      setup: ["set session sql_mode = trim(both ',' from concat(@@sql_mode, ',NO_BACKSLASH_ESCAPES'))"],
    }, async (conn) => {
      const [rows] = await conn.query(wrapped);
      return shape(Array.isArray(rows) ? rows : []);
    });
  } catch (error) {
    throw explain(error);
  }
}

/** Live column types for route tables, so hand-written routes can list bare column names. */
export async function describeTables(target: Target, tables: TableName[]): Promise<LiveTable[]> {
  if (tables.length === 0) return [];
  if (target.settings.engine === "postgres") {
    return await withPostgres(target, { application: "claix-retrieve", statementTimeoutMs: STATEMENT_TIMEOUT_MS, budgetMs: BUDGET_MS, setup: [] },
      (query) => pgSession(query).catalog(tables, []));
  }
  return await withMysql(target, { statementTimeoutMs: STATEMENT_TIMEOUT_MS, budgetMs: BUDGET_MS, setup: [] },
    (conn) => mysqlSession(conn, target.settings.database).catalog(tables, []));
}
