// The customer database side of a check: one read-only session per call. Guard only
// reads: the catalog, the rows a statement would touch, and the tables the rules look at.
import { mapMysqlType, mapPgType, mapSqlServerType, mapSqliteType } from "../db/column-types.ts";
import type { MysqlConnection } from "../db/mysql.ts";
import { pgParam, sqliteBound, sqlServerBound } from "../db/params.ts";
import { sessionSettingsFor } from "../db/session-settings.ts";
import type { SqlServerConnection } from "../db/sqlserver.ts";
import type { SqliteConnection } from "../db/sqlite.ts";
import { DbError, type Target, withMysql, withPostgres, withSqlServer, withSqliteReader } from "../db/target.ts";

export { sessionSettingsFor } from "../db/session-settings.ts";
import { wrapCatalogSession } from "../catalog/cache.ts";
import { pgSafeTable, pgTableSignature, pgPlainTable } from "./rollback/pg-catalog.ts";
import { currentRequestScope } from "../request-scope.ts";
import type { Dialect, LiveColumn, LiveTable, TableName } from "./types.ts";

const STATEMENT_TIMEOUT_MS = 5_000;
const SESSION_BUDGET_MS = 25_000;

export type SideEffects = {
  cascade: { schema: string; table: string; constraint?: string; referenced?: string[]; on_delete: string; on_update: string }[];
  triggers: string[];
  triggerEvents?: { name: string; events: string[] }[];
};

export type Session = {
  catalog(qualified: TableName[], bare: string[]): Promise<LiveTable[]>;
  run(sql: string, params: unknown[]): Promise<Record<string, unknown>>;
  /** Multi-row read used only while capturing rollback SQL. Optional when rollback is off. */
  rollbackRead?(sql: string, params: unknown[]): Promise<Record<string, unknown>[]>;
  /** Inbound FKs and user triggers for Guard preflight. Read-only catalog. */
  sideEffects?(schema: string, table: string): Promise<SideEffects>;
  /** EXPLAIN of a SELECT, or a catalog SELECT that returns several rows. Never ANALYZE. */
  planRead?(sql: string, params: unknown[]): Promise<Record<string, unknown>[]>;
  /** Internal catalog SELECT, PRAGMA or SHOW. Never user SQL. */
  catalogRead?(sql: string, params: unknown[]): Promise<Record<string, unknown>[]>;
};

function pgCatalogSql(): string {
  const allowRls = Boolean(currentRequestScope()?.rlsBridge);
  return `
select n.nspname as schema, c.relname as name, c.relkind::text as kind,
  case when ${pgSafeTable(allowRls)} then ${pgTableSignature} end as rollback_signature,
  case when ${pgPlainTable(allowRls)} then ${pgTableSignature} end as rollback_plain_signature,
  coalesce((
    select json_agg(json_build_object(
      'name', a.attname,
      'typname', t.typname,
      'array', t.typcategory = 'A',
      'format', format_type(a.atttypid, a.atttypmod),
      'generated', a.attgenerated <> '',
      'identity_always', a.attidentity = 'a',
      'native_type', case when t.typnamespace = 'pg_catalog'::regnamespace then t.typname else null end,
      'pk', exists (select 1 from pg_index i where i.indrelid = c.oid and i.indisprimary
        and exists (select 1 from unnest(i.indkey) with ordinality as att(num, pos)
          where att.num = a.attnum and att.pos <= i.indnkeyatts))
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
}

function pgKind(kind: string): LiveTable["kind"] {
  return kind === "r" || kind === "p" ? "table" : kind === "v" || kind === "m" ? "view" : "other";
}

export function pgSession(query: (sql: string, params: unknown[]) => Promise<Record<string, unknown>[]>): Session {
  return {
    async catalog(qualified, bare) {
      const rows = await query(pgCatalogSql(), [JSON.stringify({
        qualified: qualified.map((table) => ({ s: table.schema ?? "", t: table.name })),
        bare,
      })]);
      return rows.map((row) => ({
        schema: String(row.schema),
        name: String(row.name),
        kind: pgKind(String(row.kind)),
        pgRollbackSignature: typeof row.rollback_signature === "string" ? row.rollback_signature : undefined,
        pgRollbackPlainSignature: typeof row.rollback_plain_signature === "string" ? row.rollback_plain_signature : undefined,
        columns: (JSON.parse(String(row.columns)) as Record<string, unknown>[]).map((col): LiveColumn => ({
          name: String(col.name),
          type: mapPgType(String(col.typname), col.array === true),
          cast: String(col.format),
          generated: col.generated === true,
          isPrimaryKey: col.pk === true,
          pgRollbackType: typeof col.native_type === "string" ? col.native_type : null,
          identityAlways: col.identity_always === true,
        })),
      }));
    },
    async run(sql, params) {
      const rows = await query(sql, params.map((value, i) => pgParam(value, i)));
      return rows[0] ?? {};
    },
    rollbackRead: (sql, params) => query(sql, params.map((value, i) => pgParam(value, i))),
    planRead: (sql, params) => {
      assertPlanRead(sql);
      return query(sql, params.map((value, i) => pgParam(value, i)));
    },
    catalogRead: (sql, params) => {
      assertCatalogRead(sql);
      return query(sql, params.map((value, i) => pgParam(value, i)));
    },
    async sideEffects(schema, table) {
      const fks = await query(
        `select n.nspname as schema, c.relname as table, fk.conname as cname, af.attname as refcol,
                fk.confdeltype as on_delete, fk.confupdtype as on_update, u.n as ord
         from pg_catalog.pg_constraint fk
         join pg_catalog.pg_class c on c.oid = fk.conrelid
         join pg_catalog.pg_namespace n on n.oid = c.relnamespace
         join pg_catalog.pg_class p on p.oid = fk.confrelid
         join pg_catalog.pg_namespace pn on pn.oid = p.relnamespace
         join lateral unnest(fk.confkey) with ordinality as u(attnum, n) on true
         join pg_catalog.pg_attribute af on af.attrelid = p.oid and af.attnum = u.attnum
         where fk.contype = 'f' and pn.nspname = $1 and p.relname = $2
         order by n.nspname, c.relname, fk.conname, u.n`,
        [schema, table],
      );
      const triggers = await query(
        `select t.tgname as name, t.tgtype as typ
         from pg_catalog.pg_trigger t
         join pg_catalog.pg_class c on c.oid = t.tgrelid
         join pg_catalog.pg_namespace n on n.oid = c.relnamespace
         where n.nspname = $1 and c.relname = $2 and not t.tgisinternal and t.tgenabled <> 'D'`,
        [schema, table],
      );
      const rules = await query(
        `select r.rulename as name, r.ev_type as ev
         from pg_catalog.pg_rewrite r
         join pg_catalog.pg_class c on c.oid = r.ev_class
         join pg_catalog.pg_namespace n on n.oid = c.relnamespace
         where n.nspname = $1 and c.relname = $2 and r.rulename <> '_RETURN'
         order by r.rulename`,
        [schema, table],
      );
      const action = (code: unknown) => {
        const value = String(code ?? "");
        return value === "c" ? "cascade" : value === "n" ? "set_null" : value === "d" ? "set_default" : value === "r" ? "restrict" : "no_action";
      };
      const grouped = new Map<string, { schema: string; table: string; constraint: string; referenced: string[]; on_delete: string; on_update: string }>();
      for (const row of fks) {
        const key = `${row.schema}.${row.table}.${row.cname}`;
        const current = grouped.get(key) ?? {
          schema: String(row.schema),
          table: String(row.table),
          constraint: String(row.cname),
          referenced: [],
          on_delete: action(row.on_delete),
          on_update: action(row.on_update),
        };
        const ref = String(row.refcol ?? "");
        if (ref && !current.referenced.includes(ref)) current.referenced.push(ref);
        grouped.set(key, current);
      }
      const eventsOf = (typ: unknown) => {
        const bits = Number(typ);
        const events: string[] = [];
        if (bits & 4) events.push("insert");
        if (bits & 8) events.push("delete");
        if (bits & 16) events.push("update");
        return events;
      };
      const ruleEvents = (code: unknown) => {
        const value = String(code ?? "");
        return value === "2" ? "update" : value === "3" ? "insert" : value === "4" ? "delete" : "";
      };
      const rewrite = rules.map((row) => {
        const event = ruleEvents(row.ev);
        return { name: `rule ${String(row.name)}`, events: event ? [event] : ["insert", "update", "delete"] };
      });
      return {
        cascade: [...grouped.values()],
        triggers: [...triggers.map((row) => String(row.name)), ...rewrite.map((rule) => rule.name)],
        triggerEvents: [
          ...triggers.map((row) => ({ name: String(row.name), events: eventsOf(row.typ) })),
          ...rewrite,
        ],
      };
    },
  };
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
                c.data_type as dt, c.column_type as ct, c.extra as extra,
                case when pk.column_name is null then 0 else 1 end as pk
         from information_schema.columns c
         join information_schema.tables t on t.table_schema = c.table_schema and t.table_name = c.table_name
         left join information_schema.key_column_usage pk
           on pk.table_schema = c.table_schema and pk.table_name = c.table_name
          and pk.column_name = c.column_name and pk.constraint_name = 'PRIMARY'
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
          isPrimaryKey: Number(row.pk) === 1,
        });
        tables.set(key, table);
      }
      return [...tables.values()];
    },
    async run(sql, params) {
      const [rows] = await db.query(sql, params);
      return rows[0] ?? {};
    },
    async rollbackRead(sql, params) {
      assertSelect(sql);
      return (await db.query(sql, params))[0];
    },
    async planRead(sql, params) {
      assertPlanRead(sql);
      return (await db.query(sql, params))[0];
    },
    async catalogRead(sql, params) {
      assertCatalogRead(sql);
      return (await db.query(sql, params))[0];
    },
    async sideEffects(schema, table) {
      const [fks] = await db.query(
        `select k.table_schema as s, k.table_name as t, k.constraint_name as cname,
                k.referenced_column_name as refcol, r.delete_rule as on_delete, r.update_rule as on_update
         from information_schema.referential_constraints r
         join information_schema.key_column_usage k
           on k.constraint_schema = r.constraint_schema and k.constraint_name = r.constraint_name
         where r.unique_constraint_schema = ? and r.referenced_table_name = ?
         order by k.table_schema, k.table_name, k.constraint_name, k.ordinal_position`,
        [schema || database, table],
      );
      const [triggers] = await db.query(
        `select trigger_name as name, event_manipulation as ev from information_schema.triggers
         where event_object_schema = ? and event_object_table = ?`,
        [schema || database, table],
      );
      const action = (value: unknown) => String(value ?? "RESTRICT").toLowerCase().replace(/ /g, "_");
      const grouped = new Map<string, { schema: string; table: string; constraint: string; referenced: string[]; on_delete: string; on_update: string }>();
      for (const row of fks) {
        const key = `${row.s}.${row.t}.${row.cname}`;
        const current = grouped.get(key) ?? {
          schema: String(row.s),
          table: String(row.t),
          constraint: String(row.cname),
          referenced: [],
          on_delete: action(row.on_delete),
          on_update: action(row.on_update),
        };
        const ref = String(row.refcol ?? "");
        if (ref && !current.referenced.includes(ref)) current.referenced.push(ref);
        grouped.set(key, current);
      }
      return {
        cascade: [...grouped.values()],
        triggers: [...new Set(triggers.map((row) => String(row.name)))],
        triggerEvents: triggers.map((row) => ({ name: String(row.name), events: [String(row.ev ?? "").toLowerCase()] })),
      };
    },
  };
}

export function dialectOf(engine: Target["settings"]["engine"]): Dialect {
  if (engine === "postgres") return "postgres";
  if (engine === "sqlserver") return "sqlserver";
  if (engine === "sqlite") return "sqlite";
  return "mysql";
}

/** Internal catalog names only (schema and table names Guard already resolved). Never agent values. */
function sqlLiteral(value: string, national: boolean): string {
  const quoted = `'${value.replace(/'/g, "''")}'`;
  return national ? `N${quoted}` : quoted;
}

function assertPlanRead(sql: string) {
  const head = sql.trim().replace(/^\(+/, "").trim();
  if (/\banalyze\b/i.test(head)) throw new DbError("not_select", "Guard never runs EXPLAIN ANALYZE.");
  if (/^explain\b/i.test(head)) {
    if (!/\bselect\b/i.test(head)) throw new DbError("not_select", "Guard only explains a SELECT.");
    return;
  }
  assertSelect(sql);
}

/** Catalog adapter statements only. User SQL never reaches this gate. */
export function assertCatalogRead(sql: string) {
  const head = sql.trim().replace(/^\(+/, "").trim();
  if (/^(select|with)\b/i.test(head)) {
    assertSelect(sql);
    return;
  }
  if (/^pragma\s+(?:table_xinfo|index_list|index_info|index_xinfo|foreign_key_list|table_list)\b/i.test(head) && !head.includes(";")) return;
  if (/^show\s+(?:create\s+)?(?:table|view|function|procedure|trigger|grants)\b/i.test(head) && !head.includes(";")) return;
  throw new DbError("not_select", "Catalog inspection only runs an internal SELECT, PRAGMA or SHOW.");
}

function assertSelect(sql: string) {
  const head = sql.trim().replace(/^\(+/, "").trim();
  if (!/^(select|with)\b/i.test(head)) throw new DbError("not_select", "Guard only runs a SELECT while it checks a write.");
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (quote) {
      if (ch === quote && sql[i + 1] === quote) {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === ";") throw new DbError("multiple_statements", "The check can only be one SELECT.");
  }
}

/** SQL Server has no READ ONLY transaction mode; keep rollback capture to a single trusted SELECT. */
function assertSqlServerRollbackRead(sql: string) {
  const tokens = sql.match(/N?'(?:''|[^'])*'|\[(?:\]\]|[^\]])*\]|"(?:\"\"|[^"])*"|[A-Za-z_][A-Za-z_0-9]*|--|\/\*|;|['"\[]/gi) ?? [];
  if (
    !/^(select|with)$/i.test(tokens[0] ?? "") ||
    tokens.some((token) =>
      /^(?:into|insert|update|delete|merge|exec(?:ute)?|create|alter|drop|truncate|backup|restore|openrowset|openquery|opendatasource|;|--|\/\*|['"\[])$/i
        .test(token)
    )
  ) {
    throw new DbError("not_select", "Guard only reads the customer database during rollback capture.");
  }
}

function cell(row: Record<string, unknown>, name: string): unknown {
  if (name in row) return row[name];
  const found = Object.keys(row).find((key) => key.toLowerCase() === name.toLowerCase());
  return found ? row[found] : undefined;
}

function sqlServerCast(dataType: string): string | null {
  switch (dataType.toLowerCase()) {
    case "bit":
      return "bit";
    case "tinyint":
    case "smallint":
    case "int":
    case "integer":
      return "int";
    case "bigint":
      return "bigint";
    case "decimal":
    case "numeric":
    case "money":
    case "smallmoney":
    case "float":
    case "real":
      return "decimal(38,10)";
    case "date":
    case "datetime":
    case "datetime2":
    case "smalldatetime":
    case "datetimeoffset":
      return "datetime2";
    case "char":
    case "varchar":
    case "nchar":
    case "nvarchar":
    case "text":
    case "ntext":
      return "nvarchar(max)";
    default:
      return null;
  }
}

function sqliteCast(declared: string): string | null {
  const type = mapSqliteType(declared);
  if (type === "int" || type === "boolean") return "INTEGER";
  if (type === "numeric") return "REAL";
  return "TEXT";
}

const SQLSERVER_SYSTEM = new Set(["sys", "information_schema", "guest"]);

function quoteSqlite(name: string): string {
  return `"${name.replace(/"/g, '""')}"`;
}

export function sqlServerSession(db: Pick<SqlServerConnection, "query">): Session {
  return {
    async catalog(qualified, bare) {
      const pairs = qualified
        .map((table) => [(table.schema ?? "").toLowerCase(), table.name.toLowerCase()])
        .filter(([schema]) => schema.length > 0 && !SQLSERVER_SYSTEM.has(schema));
      const bareNames = bare.map((name) => name.toLowerCase());
      if (pairs.length === 0 && bareNames.length === 0) return [];
      const pairSql = pairs.length
        ? pairs.map(([schema, name]) => `(LOWER(c.TABLE_SCHEMA) = ${sqlLiteral(schema, true)} AND LOWER(c.TABLE_NAME) = ${sqlLiteral(name, true)})`).join(" OR ")
        : "1 = 0";
      const bareSql = bareNames.length
        ? `LOWER(c.TABLE_NAME) IN (${bareNames.map((name) => sqlLiteral(name, true)).join(", ")})`
        : "1 = 0";
      const [rows] = await db.query(
        `SELECT c.TABLE_SCHEMA AS s, c.TABLE_NAME AS t, t.TABLE_TYPE AS k, c.COLUMN_NAME AS name, c.DATA_TYPE AS dt,
                CASE WHEN pk.COLUMN_NAME IS NULL THEN 0 ELSE 1 END AS pk
         FROM INFORMATION_SCHEMA.COLUMNS c
         JOIN INFORMATION_SCHEMA.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
         LEFT JOIN (
           SELECT ku.TABLE_SCHEMA, ku.TABLE_NAME, ku.COLUMN_NAME
           FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS tc
           JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE ku
             ON ku.CONSTRAINT_NAME = tc.CONSTRAINT_NAME AND ku.TABLE_SCHEMA = tc.TABLE_SCHEMA AND ku.TABLE_NAME = tc.TABLE_NAME
           WHERE tc.CONSTRAINT_TYPE = 'PRIMARY KEY'
         ) pk ON pk.TABLE_SCHEMA = c.TABLE_SCHEMA AND pk.TABLE_NAME = c.TABLE_NAME AND pk.COLUMN_NAME = c.COLUMN_NAME
         WHERE c.TABLE_SCHEMA NOT IN ('sys', 'INFORMATION_SCHEMA', 'guest')
           AND (${pairSql} OR ${bareSql})
         ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME, c.ORDINAL_POSITION`,
      );
      const tables = new Map<string, LiveTable>();
      for (const row of rows) {
        const schema = String(cell(row, "s") ?? "");
        const name = String(cell(row, "t") ?? "");
        if (!schema || !name || SQLSERVER_SYSTEM.has(schema.toLowerCase())) continue;
        const key = `${schema}.${name}`;
        const kind = String(cell(row, "k") ?? "").toUpperCase();
        const table = tables.get(key) ?? { schema, name, kind: kind === "BASE TABLE" ? "table" : kind === "VIEW" ? "view" : "other", columns: [] };
        const dataType = String(cell(row, "dt") ?? "");
        table.columns.push({
          name: String(cell(row, "name") ?? ""),
          type: mapSqlServerType(dataType),
          cast: sqlServerCast(dataType),
          generated: false,
          isPrimaryKey: Number(cell(row, "pk") ?? 0) === 1,
        });
        tables.set(key, table);
      }
      return [...tables.values()];
    },
    async run(sql, params) {
      assertSelect(sql);
      const [rows] = await db.query(sqlServerBound(sql, params, "qmark"));
      return rows[0] ?? {};
    },
    async rollbackRead(sql, params) {
      assertSqlServerRollbackRead(sql);
      return (await db.query(sqlServerBound(sql, params, "qmark")))[0];
    },
    async planRead(sql, params) {
      assertPlanRead(sql);
      return (await db.query(sqlServerBound(sql, params, "qmark")))[0];
    },
    async catalogRead(sql, params) {
      assertCatalogRead(sql);
      return (await db.query(sqlServerBound(sql, params, "qmark")))[0];
    },
    async sideEffects(schema, table) {
      const [fks] = await db.query(
        `SELECT sch.name AS s, tab.name AS t, fk.name AS cname, refcol.name AS refcol,
                fk.delete_referential_action AS on_delete, fk.update_referential_action AS on_update
         FROM sys.foreign_keys fk
         JOIN sys.foreign_key_columns fkc ON fkc.constraint_object_id = fk.object_id
         JOIN sys.tables tab ON tab.object_id = fk.parent_object_id
         JOIN sys.schemas sch ON sch.schema_id = tab.schema_id
         JOIN sys.tables ref ON ref.object_id = fk.referenced_object_id
         JOIN sys.schemas rsch ON rsch.schema_id = ref.schema_id
         JOIN sys.columns refcol ON refcol.object_id = ref.object_id AND refcol.column_id = fkc.referenced_column_id
         WHERE rsch.name = ${sqlLiteral(schema, true)} AND ref.name = ${sqlLiteral(table, true)}
         ORDER BY sch.name, tab.name, fk.name, fkc.constraint_column_id`,
      );
      const [triggers] = await db.query(
        `SELECT tr.name AS name, te.type_desc AS ev
         FROM sys.triggers tr
         JOIN sys.tables tab ON tab.object_id = tr.parent_id
         JOIN sys.schemas sch ON sch.schema_id = tab.schema_id
         JOIN sys.trigger_events te ON te.object_id = tr.object_id
         WHERE sch.name = ${sqlLiteral(schema, true)} AND tab.name = ${sqlLiteral(table, true)} AND tr.is_disabled = 0`,
      );
      const action = (code: unknown) => {
        const n = Number(code);
        return n === 1 ? "cascade" : n === 2 ? "set_null" : n === 3 ? "set_default" : "no_action";
      };
      const grouped = new Map<string, { schema: string; table: string; constraint: string; referenced: string[]; on_delete: string; on_update: string }>();
      for (const row of fks) {
        const key = `${cell(row, "s")}.${cell(row, "t")}.${cell(row, "cname")}`;
        const current = grouped.get(key) ?? {
          schema: String(cell(row, "s") ?? ""),
          table: String(cell(row, "t") ?? ""),
          constraint: String(cell(row, "cname") ?? ""),
          referenced: [],
          on_delete: action(cell(row, "on_delete")),
          on_update: action(cell(row, "on_update")),
        };
        const ref = String(cell(row, "refcol") ?? "");
        if (ref && !current.referenced.includes(ref)) current.referenced.push(ref);
        grouped.set(key, current);
      }
      const triggerEvents = triggers.map((row) => ({
        name: String(cell(row, "name") ?? ""),
        events: [String(cell(row, "ev") ?? "").toLowerCase()],
      }));
      return {
        cascade: [...grouped.values()],
        triggers: [...new Set(triggerEvents.map((item) => item.name))],
        triggerEvents,
      };
    },
  };
}

type SqliteReader = {
  query: (
    sql: string,
    paramsOrMode?: unknown[] | "select" | "internal",
    mode?: "select" | "internal",
  ) => ReturnType<SqliteConnection["query"]> | Promise<ReturnType<SqliteConnection["query"]>>;
};

/** Read session over a SQLite handle: the preflight worker, or the write handle inside BEGIN IMMEDIATE. */
export function sqliteSession(db: SqliteReader, schema: string): Session {
  return {
    async catalog(qualified, bare) {
      const wanted = new Set<string>();
      const logical = schema.toLowerCase();
      for (const table of qualified) {
        const home = (table.schema ?? logical).toLowerCase();
        if (home !== logical && home !== "main") continue;
        wanted.add(table.name.toLowerCase());
      }
      for (const name of bare) wanted.add(name.toLowerCase());
      if (wanted.size === 0) return [];
      const [master] = await db.query(`SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%'`);
      const tables: LiveTable[] = [];
      for (const row of master) {
        const name = String(cell(row, "name") ?? "");
        if (!wanted.has(name.toLowerCase())) continue;
        const kind = String(cell(row, "type") ?? "").toLowerCase() === "view" ? "view" : "table";
        const [info] = await db.query(`PRAGMA table_info(${quoteSqlite(name)})`, "internal");
        tables.push({
          schema,
          name,
          kind,
          columns: info.map((column) => {
            const declared = String(cell(column, "type") ?? "");
            return {
              name: String(cell(column, "name") ?? ""),
              type: mapSqliteType(declared),
              cast: sqliteCast(declared),
              generated: false,
              isPrimaryKey: Number(cell(column, "pk") ?? 0) > 0,
            };
          }),
        });
      }
      return tables;
    },
    async run(sql, params) {
      assertSelect(sql);
      const bound = sqliteBound(sql, params, "qmark");
      const [rows] = await db.query(bound.sql, bound.params, "select");
      return rows[0] ?? {};
    },
    async rollbackRead(sql, params) {
      assertSelect(sql);
      const bound = sqliteBound(sql, params, "qmark");
      return (await db.query(bound.sql, bound.params, "select"))[0];
    },
    async planRead(sql, params) {
      assertPlanRead(sql);
      const bound = sqliteBound(sql, params, "qmark");
      return (await db.query(bound.sql, bound.params, "select"))[0];
    },
    async catalogRead(sql, params) {
      assertCatalogRead(sql);
      const bound = sqliteBound(sql, params, "qmark");
      return (await db.query(bound.sql, bound.params, "select"))[0];
    },
    async sideEffects(_schema, table) {
      const [master] = await db.query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`);
      const cascade: SideEffects["cascade"] = [];
      for (const row of master) {
        const child = String(cell(row, "name") ?? "");
        const [fks] = await db.query(`PRAGMA foreign_key_list(${quoteSqlite(child)})`, "internal");
        const grouped = new Map<string, { schema: string; table: string; constraint: string; referenced: string[]; on_delete: string; on_update: string }>();
        for (const fk of fks) {
          if (String(cell(fk, "table") ?? "").toLowerCase() !== table.toLowerCase()) continue;
          const id = String(cell(fk, "id") ?? "0");
          const current = grouped.get(id) ?? {
            schema,
            table: child,
            constraint: `fk_${child}_${id}`,
            referenced: [],
            on_delete: String(cell(fk, "on_delete") ?? "NO ACTION").toLowerCase().replace(/ /g, "_"),
            on_update: String(cell(fk, "on_update") ?? "NO ACTION").toLowerCase().replace(/ /g, "_"),
          };
          const ref = String(cell(fk, "to") ?? "rowid");
          if (ref && !current.referenced.includes(ref)) current.referenced.push(ref);
          grouped.set(id, current);
        }
        cascade.push(...grouped.values());
      }
      const [triggers] = await db.query(
        `SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ? COLLATE NOCASE`,
        [table],
        "internal",
      );
      const triggerEvents = triggers.map((row) => {
        const sql = String(cell(row, "sql") ?? "");
        const events: string[] = [];
        const timing = /\b(?:before|after|instead\s+of)\s+(insert|update|delete)\b/i.exec(sql);
        if (timing) events.push(timing[1].toLowerCase());
        else {
          if (/\binsert\b/i.test(sql)) events.push("insert");
          if (/\bupdate\b/i.test(sql)) events.push("update");
          if (/\bdelete\b/i.test(sql)) events.push("delete");
        }
        return { name: String(cell(row, "name") ?? ""), events: events.length ? events : ["insert", "update", "delete"] };
      });
      return { cascade, triggers: triggerEvents.map((item) => item.name), triggerEvents };
    },
  };
}

/** Opens a read-only session on the configured database, runs the work inside it and always closes it. */
export async function withGuardSession<T>(target: Target, work: (session: Session) => Promise<T>, options: { skipRls?: boolean } = {}): Promise<T> {
  if (target.settings.engine === "sqlserver") {
    return await withSqlServer(target, SESSION_BUDGET_MS, async (conn) => {
      await conn.query(sessionSettingsFor("sqlserver").join("; "));
      return await work(wrapCatalogSession(sqlServerSession(conn), target));
    });
  }
  if (target.settings.engine === "sqlite") {
    return await withSqliteReader(
      target,
      { statementMs: STATEMENT_TIMEOUT_MS, budgetMs: SESSION_BUDGET_MS },
      (conn) => work(wrapCatalogSession(sqliteSession(conn, target.settings.schema), target)),
    );
  }
  if (target.settings.engine === "postgres") {
    return await withPostgres(target, {
      application: "claix-guard",
      statementTimeoutMs: STATEMENT_TIMEOUT_MS,
      budgetMs: SESSION_BUDGET_MS,
      setup: [
        "set local lock_timeout = 1000",
        "set local idle_in_transaction_session_timeout = 20000",
        ...sessionSettingsFor("postgres", { schema: target.settings.schema }),
      ],
      skipRls: options.skipRls === true,
    }, (query) => work(wrapCatalogSession(pgSession(query), target)));
  }
  return await withMysql(target, {
    statementTimeoutMs: STATEMENT_TIMEOUT_MS,
    budgetMs: SESSION_BUDGET_MS,
    setup: sessionSettingsFor(target.settings.engine),
  }, (conn) => work(wrapCatalogSession(mysqlSession(conn, target.settings.database), target)));
}

export type DbErrorInfo = {
  /** Stable machine code for the caller. */
  code: string;
  /** Generic sentence safe to return in an HTTP or MCP response: no SQL, no values, no raw server text. */
  message: string;
  /** Raw driver message for server-side logs only. Never put it in a response. */
  detail: string;
};

const KNOWN_DB_ERRORS: Record<string, [string, string]> = {
  BUDGET: ["db_timeout", "The check exceeded the time budget."],
  timeout: ["db_timeout", "The database did not answer in time."],
  write_timeout: ["db_timeout", "The write did not finish in time and was rolled back."],
  outcome_unknown: ["outcome_unknown", "The write did not answer after COMMIT was sent; it may or may not have been applied."],
  "57014": ["db_timeout", "The check exceeded the 5 second statement timeout."],
  "55P03": ["db_lock_timeout", "A row or table the check needs is locked by another session."],
  "40001": ["db_serialization_failure", "A concurrent change conflicted with this statement."],
  "40P01": ["db_deadlock", "A concurrent change conflicted with this statement."],
  "42501": ["db_permission_denied", "The database role has no SELECT on a table the rule needs."],
  "42P01": ["db_unknown_table", "The database cannot find one of the tables."],
  "42703": ["db_unknown_column", "The database cannot find one of the columns."],
  "42601": ["db_syntax_error", "The database does not accept the statement syntax."],
  "22P02": ["db_invalid_value", "A value does not match its column type."],
  "28P01": ["db_auth_failed", "The database rejected the user or password."],
  ECONNREFUSED: ["db_unreachable", "The database refused the connection."],
  ETIMEDOUT: ["db_timeout", "The database connection timed out."],
  ER_QUERY_TIMEOUT: ["db_timeout", "The check exceeded the 5 second statement timeout."],
  ER_STATEMENT_TIMEOUT: ["db_timeout", "The check exceeded the 5 second statement timeout."],
  ER_LOCK_WAIT_TIMEOUT: ["db_lock_timeout", "A row or table the check needs is locked by another session."],
  ER_LOCK_DEADLOCK: ["db_deadlock", "A concurrent change conflicted with this statement."],
  ER_TABLEACCESS_DENIED_ERROR: ["db_permission_denied", "The database user has no SELECT on a table the rule needs."],
  ER_COLUMNACCESS_DENIED_ERROR: ["db_permission_denied", "The database user has no SELECT on a column the rule needs."],
  ER_NO_SUCH_TABLE: ["db_unknown_table", "The database cannot find one of the tables."],
  ER_BAD_FIELD_ERROR: ["db_unknown_column", "The database cannot find one of the columns."],
  ER_PARSE_ERROR: ["db_syntax_error", "The database does not accept the statement syntax."],
  ER_ACCESS_DENIED_ERROR: ["db_auth_failed", "The database rejected the user or password."],
  SQL_1222: ["db_lock_timeout", "A row or table the check needs is locked by another session."],
  SQL_1205: ["db_deadlock", "A concurrent change conflicted with this statement."],
  SQL_208: ["db_unknown_table", "The database cannot find one of the tables."],
  SQL_207: ["db_unknown_column", "The database cannot find one of the columns."],
  SQL_229: ["db_permission_denied", "The database user lacks a permission the check needs."],
  SQL_102: ["db_syntax_error", "The database does not accept the statement syntax."],
  SQL_245: ["db_invalid_value", "A value does not match its column type."],
  SQL_8114: ["db_invalid_value", "A value does not match its column type."],
};

/** Hides passwords and connection strings in a raw driver message kept for logs. */
export function maskSecrets(text: string): string {
  return text
    .replace(/\b([a-z][a-z0-9+.-]*:\/\/)([^:@/\s]+)(?::[^@/\s]*)?@/gi, "$1***@")
    .replace(/(password|pwd|passwd)\s*[=:]\s*("[^"]*"|'[^']*'|[^\s;,]+)/gi, "$1=***");
}

/** Same URL and password masking as maskSecrets, plus the configured database passwords. */
export function redactConfiguredSecrets(text: string, secrets: readonly string[]): string {
  return secrets.reduce((acc, secret) => (secret.length >= 4 ? acc.split(secret).join("***") : acc), maskSecrets(text));
}

/**
 * Database error split in two: `code` + `message` are safe for API callers;
 * `detail` (the raw, secret-masked driver text) is for server logs only. Raw
 * messages can carry row values from any table a subquery read.
 */
export function describeDbError(error: unknown): DbErrorInfo {
  const rawCode = typeof (error as { code?: unknown })?.code === "string" ? (error as { code: string }).code : "";
  const detail = maskSecrets(error instanceof Error ? error.message.replace(/\s+/g, " ").slice(0, 500) : String(error ?? "")).slice(0, 500);
  if (rawCode === "bad_params") {
    // Parameter problems describe the request, not database content.
    return { code: "bad_params", message: error instanceof Error ? error.message.slice(0, 300) : "Bad parameters.", detail };
  }
  const known = KNOWN_DB_ERRORS[rawCode];
  if (known) return { code: known[0], message: known[1], detail };
  if (error instanceof DbError) {
    // DbError messages are written by Claix and never carry database values.
    return { code: error.code, message: error.message, detail };
  }
  return { code: "db_error", message: "The database rejected the check.", detail };
}

/** Database error as a short generic sentence for the caller. Never includes raw database text. */
export function explainDbError(error: unknown): string {
  return describeDbError(error).message;
}
