// Runs one already-validated SELECT in a read-only transaction and returns at most
// MAX_ROWS rows. The caller has passed it through sql-guard (open routes) or the
// fixed binder, and through the row scope when the agent has one.
import { mapSqlServerType, mapSqliteType } from "../db/column-types.ts";
import { DbError, type Target, withMysql, withPostgres, withSqlite, withSqlServer } from "../db/target.ts";
import type { LiveTable, TableName } from "../guard/types.ts";
import { noteCatalogLoad, readCachedTables, wrapCatalogSession, writeCachedTables } from "../catalog/cache.ts";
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
    SQL_229: "The database user has no SELECT on that table.",
    SQL_230: "The database user has no SELECT on those columns.",
    SQL_208: "The database cannot find one of the tables in the query.",
    SQL_207: "The database cannot find one of the columns in the query.",
    SQL_102: "The database rejected the query syntax.",
    SQL_156: "The database rejected the query syntax.",
    SQL_1033: "SQL Server does not allow ORDER BY in a subquery without TOP or OFFSET. Add OFFSET 0 ROWS.",
    SQL_18456: "The database rejected the user or password.",
    ELOGIN: "The database rejected the user or password.",
    TLS_FAILED: "The SQL Server did not accept TLS.",
    UNSUPPORTED_VERSION: "SQL Server 2017 or newer is required. Azure SQL is accepted from version 12.",
    SQLITE_ERROR: "SQLite rejected the query.",
    SQLITE_WRITE: "That statement is not a read.",
    NOT_SQLITE: "The file is not a SQLite database.",
    SQLITE_WRITABLE: "The SQLite file opened with write permission. Claix only opens it read-only.",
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
    TLS_FAILED: "The SQL Server TLS certificate could not be verified. Use verify-full with a trusted certificate, or set trustServerCertificate=true / CLAIX_DB_SSL=require for a local self-signed certificate.",
    UNSUPPORTED_VERSION: "SQL Server 2017 or newer is required. Azure SQL is accepted from version 12.",
    NOT_SQLITE: "The file is not a SQLite database.",
    SQLITE_WRITABLE: "The SQLite file opened with write permission. Claix only opens it read-only.",
  };
  const lead = fixable[code] ?? fatal[code] ?? "The database rejected the query.";
  const raw = error instanceof Error ? error.message.replace(/\s+/g, " ").slice(0, 280) : "";
  const message = raw && raw !== "budget" && !/password/i.test(raw) ? `${lead} ${raw}` : lead;
  return new RetrieveDbError(message, !fatal[code]);
}

/** SQL Server rejects ORDER BY in a derived table unless TOP or OFFSET is present. */
function sqlServerLimitedSelect(sql: string): string {
  const inner = sql.trim().replace(/;+\s*$/u, "");
  const ordered = /\border\s+by\b/i.test(inner) && !/\boffset\b/i.test(inner);
  const body = ordered ? `${inner} OFFSET 0 ROWS` : inner;
  return `SET NOCOUNT ON; SELECT TOP (${MAX_ROWS + 1}) * FROM (${body}) AS claix_q`;
}

export async function runSelect(target: Target, sql: string): Promise<QueryResult> {
  const wrapped = target.settings.engine === "sqlserver"
    ? sqlServerLimitedSelect(sql)
    : `select * from (${sql}) as claix_q limit ${MAX_ROWS + 1}`;
  const shape = (list: Record<string, unknown>[]): QueryResult => ({
    rows: list.slice(0, MAX_ROWS).map((row) => serialize(row, 0) as Record<string, unknown>),
    truncated: list.length > MAX_ROWS,
  });
  try {
    if (target.settings.engine === "sqlserver") {
      return await withSqlServer(target, BUDGET_MS, async (conn) => {
        const [rows] = await conn.query(wrapped);
        return shape(Array.isArray(rows) ? rows : []);
      });
    }
    if (target.settings.engine === "sqlite") {
      return await withSqlite(target, async (conn) => {
        const [rows] = conn.query(wrapped);
        return shape(Array.isArray(rows) ? rows : []);
      });
    }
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

const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;

function cell(row: Record<string, unknown>, key: string): string {
  const value = row[key] ?? row[key.toUpperCase()];
  return value == null ? "" : String(value);
}

function groupDescribed(rows: Record<string, unknown>[], typeOf: (dataType: string) => LiveTable["columns"][number]["type"], viewWhen: (row: Record<string, unknown>) => boolean): LiveTable[] {
  const tables = new Map<string, LiveTable>();
  for (const row of rows) {
    const schema = cell(row, "table_schema");
    const name = cell(row, "table_name");
    const column = cell(row, "column_name");
    if (!IDENT.test(schema) || !IDENT.test(name) || !IDENT.test(column)) continue;
    const key = `${schema}.${name}`;
    const table = tables.get(key) ?? { schema, name, kind: viewWhen(row) ? "view" : "table", columns: [] };
    table.columns.push({
      name: column,
      type: typeOf(cell(row, "data_type")),
      cast: null,
      generated: false,
      isPrimaryKey: cell(row, "is_pk") === "1" || Number(row.is_pk ?? row.IS_PK) === 1,
    });
    tables.set(key, table);
  }
  return [...tables.values()];
}

async function describeSqlServer(target: Target, tables: TableName[]): Promise<LiveTable[]> {
  const literals: string[] = [];
  for (const table of tables) {
    const schema = table.schema ?? target.settings.schema;
    if (!IDENT.test(schema) || !IDENT.test(table.name)) continue;
    literals.push(`N'${schema}.${table.name}'`);
  }
  if (literals.length === 0) return [];
  return await withSqlServer(target, BUDGET_MS, async (conn) => {
    const [rows] = await conn.query(`
      SELECT c.TABLE_SCHEMA AS table_schema, c.TABLE_NAME AS table_name, t.TABLE_TYPE AS table_type,
             c.COLUMN_NAME AS column_name, c.DATA_TYPE AS data_type,
             CASE WHEN pk.COLUMN_NAME IS NULL THEN 0 ELSE 1 END AS is_pk
      FROM INFORMATION_SCHEMA.COLUMNS c
      JOIN INFORMATION_SCHEMA.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
      LEFT JOIN (
        SELECT ku.TABLE_SCHEMA, ku.TABLE_NAME, ku.COLUMN_NAME
        FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS tc
        JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE ku
          ON ku.CONSTRAINT_SCHEMA = tc.CONSTRAINT_SCHEMA AND ku.CONSTRAINT_NAME = tc.CONSTRAINT_NAME
         AND ku.TABLE_SCHEMA = tc.TABLE_SCHEMA AND ku.TABLE_NAME = tc.TABLE_NAME
        WHERE tc.CONSTRAINT_TYPE = N'PRIMARY KEY'
      ) pk ON pk.TABLE_SCHEMA = c.TABLE_SCHEMA AND pk.TABLE_NAME = c.TABLE_NAME AND pk.COLUMN_NAME = c.COLUMN_NAME
      WHERE c.TABLE_SCHEMA + N'.' + c.TABLE_NAME IN (${literals.join(", ")})
      ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME, c.ORDINAL_POSITION
    `);
    return groupDescribed(rows, mapSqlServerType, (row) => cell(row, "table_type").toUpperCase() === "VIEW");
  });
}

async function describeSqlite(target: Target, tables: TableName[]): Promise<LiveTable[]> {
  const cached = readCachedTables(target, tables);
  if (cached) return cached;
  noteCatalogLoad();
  const live = await withSqlite(target, async (conn) => {
    const out: LiveTable[] = [];
    for (const table of tables) {
      const logical = target.settings.schema;
      const asked = table.schema?.toLowerCase();
      if ((asked && asked !== logical.toLowerCase() && asked !== "main") || !IDENT.test(table.name)) continue;
      const [rows] = conn.query(`SELECT name, type, pk FROM pragma_table_info('${table.name}')`);
      const columns = rows.filter((row) => IDENT.test(cell(row, "name"))).map((row) => ({
        name: cell(row, "name"),
        type: mapSqliteType(cell(row, "type")),
        cast: null,
        generated: false,
        isPrimaryKey: cell(row, "pk") !== "0" && cell(row, "pk") !== "",
      }));
      if (columns.length === 0) continue;
      out.push({ schema: target.settings.schema, name: table.name, kind: "table", columns });
    }
    return out;
  });
  writeCachedTables(target, live);
  return live;
}

/** Live column types for route tables, so hand-written routes can list bare column names. */
export async function describeTables(target: Target, tables: TableName[]): Promise<LiveTable[]> {
  if (tables.length === 0) return [];
  if (target.settings.engine === "sqlserver") return await describeSqlServer(target, tables);
  if (target.settings.engine === "sqlite") return await describeSqlite(target, tables);
  if (target.settings.engine === "postgres") {
    return await withPostgres(target, { application: "claix-retrieve", statementTimeoutMs: STATEMENT_TIMEOUT_MS, budgetMs: BUDGET_MS, setup: [] },
      (query) => wrapCatalogSession(pgSession(query), target).catalog(tables, []));
  }
  return await withMysql(target, { statementTimeoutMs: STATEMENT_TIMEOUT_MS, budgetMs: BUDGET_MS, setup: [] },
    (conn) => wrapCatalogSession(mysqlSession(conn, target.settings.database), target).catalog(tables, []));
}
