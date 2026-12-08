// The customer database side of a check: one read-only session per call. Guard only
// reads: the catalog, the rows a statement would touch, and the tables the rules look at.
import { mapMysqlType, mapPgType } from "../db/column-types.ts";
import type { MysqlConnection } from "../db/mysql.ts";
import { DbError, type Target, withMysql, withPostgres } from "../db/target.ts";
import type { Dialect, LiveColumn, LiveTable, TableName } from "./types.ts";

const STATEMENT_TIMEOUT_MS = 5_000;
const SESSION_BUDGET_MS = 25_000;

export type Session = {
  catalog(qualified: TableName[], bare: string[]): Promise<LiveTable[]>;
  run(sql: string, params: unknown[]): Promise<Record<string, unknown>>;
};

const PG_CATALOG = `
select n.nspname as schema, c.relname as name, c.relkind::text as kind,
  coalesce((
    select json_agg(json_build_object(
      'name', a.attname,
      'typname', t.typname,
      'array', t.typcategory = 'A',
      'format', format_type(a.atttypid, a.atttypmod),
      'generated', a.attgenerated <> '',
      'pk', exists (select 1 from pg_index i where i.indrelid = c.oid and i.indisprimary and a.attnum = any (i.indkey))
    ) order by a.attnum)
    from pg_attribute a join pg_type t on t.oid = a.atttypid
    where a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped
  ), '[]'::json)::text as columns
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('r', 'p', 'v', 'm', 'f')
  and n.nspname not in ('pg_catalog', 'information_schema')
  and n.nspname not like 'pg\\_%'
  and (
    (n.nspname, c.relname) in (select x.s, x.t from json_to_recordset(($1::text)::json -> 'qualified') as x(s text, t text))
    or c.relname in (select json_array_elements_text(($1::text)::json -> 'bare'))
  )
order by n.nspname, c.relname
limit 50`;

function pgKind(kind: string): LiveTable["kind"] {
  return kind === "r" || kind === "p" ? "table" : kind === "v" || kind === "m" ? "view" : "other";
}

export function pgSession(query: (sql: string, params: unknown[]) => Promise<Record<string, unknown>[]>): Session {
  return {
    async catalog(qualified, bare) {
      const rows = await query(PG_CATALOG, [JSON.stringify({
        qualified: qualified.map((table) => ({ s: table.schema ?? "", t: table.name })),
        bare,
      })]);
      return rows.map((row) => ({
        schema: String(row.schema),
        name: String(row.name),
        kind: pgKind(String(row.kind)),
        columns: (JSON.parse(String(row.columns)) as Record<string, unknown>[]).map((col): LiveColumn => ({
          name: String(col.name),
          type: mapPgType(String(col.typname), col.array === true),
          cast: String(col.format),
          generated: col.generated === true,
          isPrimaryKey: col.pk === true,
        })),
      }));
    },
    async run(sql, params) {
      const rows = await query(sql, params.map(pgParam));
      return rows[0] ?? {};
    },
  };
}

/** Agent parameters go as text with an unknown type, so PostgreSQL infers each one from where it is used. */
function pgParam(value: unknown): unknown {
  if (value === null || value === undefined) return null;
  if (typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number" || typeof value === "bigint") return String(value);
  if (Array.isArray(value)) return pgArrayLiteral(value);
  return JSON.stringify(value);
}

/** JS array -> PostgreSQL array literal text, so the server parses it with the element type it infers. */
function pgArrayLiteral(items: unknown[]): string {
  const element = (item: unknown): string => {
    if (item === null || item === undefined) return "NULL";
    if (Array.isArray(item)) return pgArrayLiteral(item);
    const text = typeof item === "object" ? JSON.stringify(item) : String(item);
    return `"${text.replace(/[\\"]/g, (ch) => `\\${ch}`)}"`;
  };
  return `{${items.map(element).join(",")}}`;
}

function mysqlCast(dataType: string, columnType: string): string | null {
  const data = dataType.toLowerCase();
  const full = columnType.toLowerCase();
  const size = /\((\d+)(?:,(\d+))?\)/.exec(full);
  switch (data) {
    case "tinyint":
    case "smallint":
    case "mediumint":
    case "int":
    case "integer":
    case "bigint":
      return full.includes("unsigned") ? "UNSIGNED" : "SIGNED";
    case "year":
      return "SIGNED";
    case "decimal":
    case "numeric":
      return size ? `DECIMAL(${size[1]},${size[2] ?? 0})` : "DECIMAL(10,0)";
    case "char":
    case "varchar":
    case "tinytext":
    case "text":
    case "mediumtext":
    case "longtext":
    case "enum":
    case "set":
      return "CHAR";
    case "date":
      return "DATE";
    case "datetime":
    case "timestamp":
      return size ? `DATETIME(${size[1]})` : "DATETIME";
    case "time":
      return size ? `TIME(${size[1]})` : "TIME";
    default:
      return null;
  }
}

const MYSQL_SYSTEM = ["mysql", "information_schema", "performance_schema", "sys"];

export function mysqlSession(db: Pick<MysqlConnection, "query">, database: string): Session {
  return {
    async catalog(qualified, bare) {
      const pairs = qualified.map((table) => [(table.schema ?? database).toLowerCase(), table.name.toLowerCase()]);
      const pairSql = pairs.length ? pairs.map(() => "(?, ?)").join(", ") : "(NULL, NULL)";
      const bareSql = bare.length ? bare.map(() => "?").join(", ") : "NULL";
      const [rows] = await db.query(
        `select c.table_schema as s, c.table_name as t, t.table_type as k, c.column_name as name,
                c.data_type as dt, c.column_type as ct, c.column_key as ck, c.extra as extra
         from information_schema.columns c
         join information_schema.tables t on t.table_schema = c.table_schema and t.table_name = c.table_name
         where c.table_schema not in (${MYSQL_SYSTEM.map(() => "?").join(", ")})
           and ((lower(c.table_schema), lower(c.table_name)) in (${pairSql}) or lower(c.table_name) in (${bareSql}))
         order by c.table_schema, c.table_name, c.ordinal_position
         limit 5000`,
        [...MYSQL_SYSTEM, ...pairs.flat(), ...bare.map((name) => name.toLowerCase())],
      );
      const tables = new Map<string, LiveTable>();
      for (const row of rows) {
        const key = `${row.s}.${row.t}`;
        const kind = String(row.k).toUpperCase();
        const table = tables.get(key) ?? {
          schema: String(row.s),
          name: String(row.t),
          kind: kind === "BASE TABLE" || kind === "SYSTEM VERSIONED" ? "table" : kind === "VIEW" ? "view" : "other",
          columns: [],
        } as LiveTable;
        table.columns.push({
          name: String(row.name),
          type: mapMysqlType(String(row.dt), String(row.ct)),
          cast: mysqlCast(String(row.dt), String(row.ct)),
          generated: /\b(VIRTUAL|STORED|PERSISTENT) GENERATED\b/i.test(String(row.extra ?? "")),
          isPrimaryKey: String(row.ck) === "PRI",
        });
        tables.set(key, table);
      }
      return [...tables.values()];
    },
    async run(sql, params) {
      const [rows] = await db.query(sql, params);
      return rows[0] ?? {};
    },
  };
}

export function dialectOf(engine: Target["settings"]["engine"]): Dialect {
  if (engine === "postgres") return "postgres";
  if (engine === "sqlserver") return "sqlserver";
  if (engine === "sqlite") return "sqlite";
  return "mysql";
}

/** Opens a read-only session on the configured database, runs the work inside it and always closes it. */
export async function withGuardSession<T>(target: Target, work: (session: Session) => Promise<T>): Promise<T> {
  if (target.settings.engine === "sqlserver" || target.settings.engine === "sqlite") {
    throw new DbError("retrieve_only", "This engine is retrieve-only. Guard allows reads and denies writes without opening a write session.");
  }
  if (target.settings.engine === "postgres") {
    return await withPostgres(target, {
      application: "claix-guard",
      statementTimeoutMs: STATEMENT_TIMEOUT_MS,
      budgetMs: SESSION_BUDGET_MS,
      setup: [
        "set local lock_timeout = 1000",
        "set local idle_in_transaction_session_timeout = 20000",
        "set local search_path = public",
        "set local timezone = 'UTC'",
        "set local standard_conforming_strings = on",
      ],
    }, (query) => work(pgSession(query)));
  }
  return await withMysql(target, {
    statementTimeoutMs: STATEMENT_TIMEOUT_MS,
    budgetMs: SESSION_BUDGET_MS,
    setup: [
      "set session time_zone = '+00:00'",
      "set session div_precision_increment = 30",
      "set session sql_mode = 'NO_BACKSLASH_ESCAPES'",
    ],
  }, (conn) => work(mysqlSession(conn, target.settings.database)));
}

/** Database error as a short sentence for the caller. Never includes the connection secret. */
export function explainDbError(error: unknown): string {
  if (error instanceof DbError) return error.message;
  const code = typeof (error as { code?: unknown })?.code === "string" ? (error as { code: string }).code : "";
  const known: Record<string, string> = {
    BUDGET: "The check exceeded the time budget.",
    "57014": "The check exceeded the 5 second statement timeout.",
    "42501": "The database role has no SELECT on a table the rule needs.",
    "42P01": "The database cannot find one of the tables.",
    "42703": "The database cannot find one of the columns.",
    "22P02": "A value does not match its column type.",
    "28P01": "The database rejected the user or password.",
    ECONNREFUSED: "The database refused the connection.",
    ETIMEDOUT: "The database connection timed out.",
    ER_QUERY_TIMEOUT: "The check exceeded the 5 second statement timeout.",
    ER_STATEMENT_TIMEOUT: "The check exceeded the 5 second statement timeout.",
    ER_TABLEACCESS_DENIED_ERROR: "The database user has no SELECT on a table the rule needs.",
    ER_COLUMNACCESS_DENIED_ERROR: "The database user has no SELECT on a column the rule needs.",
    ER_NO_SUCH_TABLE: "The database cannot find one of the tables.",
    ER_BAD_FIELD_ERROR: "The database cannot find one of the columns.",
    ER_PARSE_ERROR: "The database does not accept the statement syntax.",
    ER_ACCESS_DENIED_ERROR: "The database rejected the user or password.",
  };
  const raw = error instanceof Error ? error.message.replace(/\s+/g, " ").slice(0, 240) : "";
  const lead = known[code] ?? "The database rejected the check.";
  return raw && raw !== "budget" && !/password/i.test(raw) ? `${lead} ${raw}` : lead;
}
