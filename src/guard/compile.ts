// Rule compiler. A rule's deny_when tree becomes one SQL boolean that the customer
// database evaluates on every row the statement touches. Literals are inlined with
// strict quoting (the check session pins standard_conforming_strings in PostgreSQL and
// NO_BACKSLASH_ESCAPES in MySQL). A value the statement leaves to the database
// (omitted column, DEFAULT, sequence, generated column) is NULL plus an "unknown"
// flag. Every operator that is not NULL-strict is forced to NULL when it reads such a
// value, so a TRUE or FALSE result holds whatever the database would have stored.
import { columnValueType, type Expr, type GuardOperation, type Lit, type PolicyRule, type ValueType } from "./policy.ts";
import { quoteMysql } from "./mysql.ts";
import { BATCH, type Dialect, type LiveTable, ROW, ROWS, type RowSet } from "./types.ts";

export class Unsupported extends Error {
  constructor(readonly reason: string) {
    super(reason);
  }
}

export type CompileCtx = {
  dialect: Dialect;
  operation: GuardOperation;
  rows: RowSet;
  /** Live tables by the exact name the rules use. */
  tables: Map<string, LiveTable>;
  now: string;
  /** recent_actions counts, keyed `${window_seconds}:${same_table}`. */
  recent: Map<string, number>;
  identity?: { principalId: string | null; agentId: string | null; claims: Record<string, string | number | boolean> };
};

type Out = { sql: string; unk: string[] };
type Scope = Map<string, LiveTable>;

const TIMESTAMP_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,6}))?)?(Z|([+-])(\d{2}):(\d{2}))$/;

export const quoteIdent = (dialect: Dialect, name: string) =>
  dialect === "postgres" || dialect === "sqlite"
    ? `"${name.replace(/"/g, '""')}"`
    : dialect === "sqlserver"
      ? `[${name.replace(/]/g, "]]")}]`
      : quoteMysql(name);
const quoteText = (value: string) => `'${value.replace(/'/g, "''")}'`;

/** ISO timestamp with offset -> UTC "YYYY-MM-DD HH:MM:SS.ffffff", keeping microseconds. */
export function utcDatetime(value: string): string {
  const m = TIMESTAMP_RE.exec(value);
  if (!m) throw new Unsupported("There is a date Guard cannot read.");
  const offset = m[8] === "Z" ? 0 : (m[9] === "-" ? -1 : 1) * (Number(m[10]) * 60 + Number(m[11]));
  const ms = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] ?? "0")) - offset * 60_000;
  const d = new Date(ms);
  const pad = (n: number, w = 2) => String(n).padStart(w, "0");
  const fraction = (m[7] ?? "").padEnd(6, "0");
  return `${pad(d.getUTCFullYear(), 4)}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}.${fraction}`;
}

function flag(dialect: Dialect, on: boolean): string {
  if (dialect === "sqlserver") return on ? "(1=1)" : "(1=0)";
  return on ? "TRUE" : "FALSE";
}

/** SQL Server has no boolean result, so a predicate becomes bit 1, bit 0, or NULL. */
function bitExpr(dialect: Dialect, predicate: string): string {
  if (dialect !== "sqlserver") return predicate;
  return `(CASE WHEN ${predicate} THEN CAST(1 AS bit) WHEN NOT (${predicate}) THEN CAST(0 AS bit) ELSE NULL END)`;
}

function numberLit(dialect: Dialect, value: string) {
  if (dialect === "postgres") return `${quoteText(value)}::numeric`;
  if (dialect === "sqlite") return `CAST(${quoteText(value)} AS NUMERIC)`;
  if (dialect === "sqlserver") return `CAST(${quoteText(value)} AS decimal(38,10))`;
  return `CAST(${quoteText(value)} AS DECIMAL(65,30))`;
}

function timestampLit(dialect: Dialect, value: string) {
  const utc = quoteText(utcDatetime(value));
  if (dialect === "postgres") return `${utc}::timestamptz`;
  if (dialect === "sqlite") return utc;
  if (dialect === "sqlserver") return `CAST(${utc} AS datetime2)`;
  return `CAST(${utc} AS DATETIME(6))`;
}

/**
 * MySQL text with no backslash in the SQL. The client expands `?` placeholders and
 * reads a backslash inside quotes as an escape, while the check session runs with
 * NO_BACKSLASH_ESCAPES. A hex literal reads the same in both.
 */
function mysqlText(value: string) {
  if (!value.includes("\\")) return quoteText(value);
  const hex = [...new TextEncoder().encode(value)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  return `CONVERT(X'${hex}' USING utf8mb4)`;
}

/** Rule LIKE patterns escape with backslash. MySQL gets the same pattern escaped with "!". */
function mysqlLikePattern(pattern: string) {
  let out = "";
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "\\") {
      if (i + 1 >= pattern.length) throw new Unsupported("The LIKE pattern ends with a backslash.");
      out += `!${pattern[++i]}`;
    } else out += ch === "!" ? "!!" : ch;
  }
  return out;
}

/** The rule's LIKE pattern as a case-sensitive SQLite GLOB: % is *, _ is ?, and every other character is literal. */
function globPattern(pattern: string) {
  const literalChar = (ch: string) => ch === "*" || ch === "?" || ch === "[" ? `[${ch}]` : ch;
  let out = "";
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "\\") {
      if (i + 1 >= pattern.length) throw new Unsupported("The LIKE pattern ends with a backslash.");
      out += literalChar(pattern[++i]);
    } else if (ch === "%") out += "*";
    else if (ch === "_") out += "?";
    else out += literalChar(ch);
  }
  return out;
}

function textLit(dialect: Dialect, value: string) {
  if (dialect === "postgres") return `${quoteText(value)}::text`;
  if (dialect === "sqlserver") return `CAST(${quoteText(value)} AS nvarchar(max))`;
  if (dialect === "sqlite") return quoteText(value);
  return mysqlText(value);
}

export function literal(dialect: Dialect, lit: Lit): string {
  switch (lit.type) {
    case "number":
      return numberLit(dialect, String(lit.value));
    case "text":
      return textLit(dialect, String(lit.value));
    case "boolean":
      return flag(dialect, lit.value === true);
    case "timestamp":
      return timestampLit(dialect, String(lit.value));
  }
}

function typed(dialect: Dialect, ref: string, type: ValueType): string {
  if (dialect === "postgres") {
    if (type === "number") return `(${ref})::numeric`;
    if (type === "text") return `(${ref})::text`;
    if (type === "json") return `(${ref})::jsonb`;
    return ref;
  }
  if (type === "boolean") return `(${ref} <> 0)`;
  return ref;
}

/**
 * Text compares character by character on every engine: case and accents count.
 * MySQL would otherwise use the column collation (usually case- and
 * accent-insensitive with PAD SPACE), so the same rule would mean different things.
 * SQL Server first goes through nvarchar, so varchar, char and nvarchar values share
 * one byte encoding, and drops trailing spaces as its own = and unique keys do (a
 * CHAR(n) value is always padded).
 */
export function exactText(dialect: Dialect, sql: string): string {
  if (dialect === "postgres") return `(${sql} COLLATE "C")`;
  if (dialect === "sqlite") return `CAST(${sql} AS BLOB)`;
  if (dialect === "sqlserver") return `CAST(RTRIM(CAST(${sql} AS nvarchar(max))) AS varbinary(max))`;
  return `CAST(CONVERT(${sql} USING utf8mb4) AS BINARY)`;
}

const unique = (list: string[]) => [...new Set(list)];

/** NULL when any of the flags says the input value is not known yet. */
function guarded(sql: string, unk: string[]): string {
  const flags = unique(unk);
  return flags.length === 0 ? sql : `(CASE WHEN (${flags.join(" OR ")}) THEN NULL ELSE ${sql} END)`;
}

class Compiler {
  readonly d: Dialect;
  constructor(readonly ctx: CompileCtx, readonly target: LiveTable) {
    this.d = ctx.dialect;
  }

  rowColumn(alias: string, prefix: "n" | "o" | "u" | "w", column: string) {
    const i = this.ctx.rows.index.get(column);
    if (i === undefined) throw new Unsupported(`Guard did not prepare column ${column}.`);
    return `${alias}.${prefix}_${i}`;
  }

  columnType(column: string): ValueType {
    const col = this.target.columns.find((item) => item.name === column);
    if (!col) throw new Unsupported(`Column ${column} no longer exists in ${this.target.schema}.${this.target.name}.`);
    return columnValueType(col.type);
  }

  isBoolean(e: Expr, scope: Scope): boolean {
    switch (e.op) {
      case "lit":
        return e.type === "boolean";
      case "col":
        return this.columnType(e.column) === "boolean";
      case "ref": {
        const col = scope.get(e.alias)?.columns.find((item) => item.name === e.column);
        return col !== undefined && columnValueType(col.type) === "boolean";
      }
      default:
        return false;
    }
  }

  isText(e: Expr, scope: Scope): boolean {
    switch (e.op) {
      case "identity":
        return true;
      case "lit":
        return e.type === "text";
      case "col":
        return this.columnType(e.column) === "text";
      case "ref": {
        const col = scope.get(e.alias)?.columns.find((item) => item.name === e.column);
        return col !== undefined && columnValueType(col.type) === "text";
      }
      case "fn":
        return e.name === "lower" || e.name === "upper" || e.name === "trim" || (e.name === "coalesce" && e.args.some((arg) => this.isText(arg, scope)));
      case "json_get":
        return e.as === "text";
      case "agg":
        return (e.fn === "min" || e.fn === "max") && this.isText(e.arg, new Map(scope).set(e.from.alias, this.table(e.from.table)));
      case "batch":
        return (e.fn === "min" || e.fn === "max") && e.arg !== null && this.isText(e.arg, new Map());
      default:
        return false;
    }
  }

  table(name: string): LiveTable {
    const table = this.ctx.tables.get(name);
    if (!table) throw new Unsupported(`Table ${name} no longer exists.`);
    return table;
  }

  source(from: { table: string; alias: string; where: Expr | null }, scope: Scope, row: string): { sql: string; unk: string[]; scope: Scope } {
    const table = this.table(from.table);
    const inner = new Map(scope).set(from.alias, table);
    const where = from.where ? this.expr(from.where, inner, row) : null;
    const name = `${quoteIdent(this.d, table.schema)}.${quoteIdent(this.d, table.name)} AS ${quoteIdent(this.d, from.alias)}`;
    return { sql: `FROM ${name}${where ? ` WHERE ${where.sql}` : ""}`, unk: where?.unk ?? [], scope: inner };
  }

  expr(e: Expr, scope: Scope, row: string): Out {
    const d = this.d;
    const rows = this.ctx.rows;
    switch (e.op) {
      case "identity": {
        const identity = this.ctx.identity;
        let value: string | number | boolean | null | undefined;
        if (e.field === "principal_id") value = identity?.principalId;
        else if (e.field === "agent_id") value = identity?.agentId;
        else if (e.field.startsWith("claims.")) value = identity?.claims[e.field.slice(7)];
        if (value === undefined || value === null) return { sql: "NULL", unk: ["TRUE"] };
        if (typeof value === "boolean") return { sql: flag(d, value), unk: [] };
        if (typeof value === "number") return { sql: numberLit(d, String(value)), unk: [] };
        return { sql: textLit(d, value), unk: [] };
      }
      case "lit":
        return { sql: literal(d, e), unk: [] };
      case "col": {
        const prefix = e.row === "new" ? "n" : "o";
        const sql = typed(d, this.rowColumn(row, prefix, e.column), this.columnType(e.column));
        const unk = e.row === "new" && rows.unknown.has(e.column) ? [this.rowColumn(row, "u", e.column)] : [];
        return { sql, unk };
      }
      case "ref": {
        const table = scope.get(e.alias);
        const col = table?.columns.find((item) => item.name === e.column);
        if (!table || !col) throw new Unsupported(`Column ${e.alias}.${e.column} no longer exists.`);
        return { sql: typed(d, `${quoteIdent(d, e.alias)}.${quoteIdent(d, e.column)}`, columnValueType(col.type)), unk: [] };
      }
      case "and":
      case "or": {
        const args = e.args.map((arg) => this.expr(arg, scope, row));
        return { sql: `(${args.map((arg) => arg.sql).join(e.op === "and" ? " AND " : " OR ")})`, unk: args.flatMap((arg) => arg.unk) };
      }
      case "not": {
        const arg = this.expr(e.arg, scope, row);
        return { sql: `(NOT ${arg.sql})`, unk: arg.unk };
      }
      case "eq":
      case "ne":
      case "lt":
      case "lte":
      case "gt":
      case "gte": {
        const l = this.expr(e.left, scope, row);
        const r = this.expr(e.right, scope, row);
        const op = { eq: "=", ne: "<>", lt: "<", lte: "<=", gt: ">", gte: ">=" }[e.op];
        const text = this.isText(e.left, scope) || this.isText(e.right, scope);
        // SQL Server predicates are not values: (bit <> 0) = (1=1) is a syntax error.
        const bool = d === "sqlserver" && (e.op === "eq" || e.op === "ne") && (this.isBoolean(e.left, scope) || this.isBoolean(e.right, scope));
        const side = (sql: string) => text ? exactText(d, sql) : bool ? bitExpr(d, sql) : sql;
        return { sql: `(${side(l.sql)} ${op} ${side(r.sql)})`, unk: [...l.unk, ...r.unk] };
      }
      case "in":
      case "not_in": {
        const arg = this.expr(e.arg, scope, row);
        const text = this.isText(e.arg, scope);
        const side = (sql: string) => text ? exactText(d, sql) : sql;
        const values = e.values.map((v) => side(literal(d, v))).join(", ");
        return { sql: `(${side(arg.sql)} ${e.op === "in" ? "IN" : "NOT IN"} (${values}))`, unk: arg.unk };
      }
      case "is_null":
      case "is_not_null": {
        const arg = this.expr(e.arg, scope, row);
        return { sql: guarded(`(${arg.sql} IS ${e.op === "is_null" ? "" : "NOT "}NULL)`, arg.unk), unk: arg.unk };
      }
      case "like":
      case "not_like": {
        const arg = this.expr(e.arg, scope, row);
        const not = e.op === "not_like" ? "NOT " : "";
        let sql: string;
        if (d === "postgres") sql = `(${arg.sql} ${not}${e.case_insensitive ? "ILIKE" : "LIKE"} ${quoteText(e.pattern)} ESCAPE '\\')`;
        else if (d === "sqlite" && !e.case_insensitive) {
          // SQLite LIKE ignores ASCII case whatever the collation; GLOB does not.
          sql = `(${arg.sql} ${not}GLOB ${quoteText(globPattern(e.pattern))})`;
        } else if (d === "sqlserver" && !e.case_insensitive) {
          const exact = (x: string) => `CAST(${x} AS nvarchar(max)) COLLATE Latin1_General_100_BIN2`;
          sql = `(${exact(arg.sql)} ${not}LIKE ${exact(quoteText(e.pattern))} ESCAPE '\\')`;
        } else if (d === "sqlserver" || d === "sqlite") {
          sql = `(LOWER(${arg.sql}) ${not}LIKE LOWER(${quoteText(e.pattern)}) ESCAPE '\\')`;
        } else {
          const utf8 = (x: string) => e.case_insensitive ? `LOWER(CONVERT(${x} USING utf8mb4)) COLLATE utf8mb4_bin` : `CONVERT(${x} USING utf8mb4) COLLATE utf8mb4_bin`;
          sql = `(${utf8(arg.sql)} ${not}LIKE ${utf8(mysqlText(mysqlLikePattern(e.pattern)))} ESCAPE '!')`;
        }
        return { sql, unk: arg.unk };
      }
      case "add":
      case "sub":
      case "mul":
      case "div": {
        const l = this.expr(e.left, scope, row);
        const r = this.expr(e.right, scope, row);
        const sql = e.op === "div"
          ? `(${l.sql} / NULLIF(${r.sql}, 0))`
          : `(${l.sql} ${{ add: "+", sub: "-", mul: "*" }[e.op]} ${r.sql})`;
        return { sql, unk: [...l.unk, ...r.unk] };
      }
      case "fn":
        return this.fn(e, scope, row);
      case "json_get": {
        const arg = this.expr(e.arg, scope, row);
        return { sql: this.jsonGet(arg.sql, e.path, e.as), unk: arg.unk };
      }
      case "array_contains": {
        const arg = this.expr(e.arg, scope, row);
        if (d === "postgres") {
          const element = { number: "numeric", text: "text", boolean: "boolean", timestamp: "timestamptz" }[e.value.type];
          return { sql: `(${literal(d, e.value)} = ANY((${arg.sql})::${element}[]))`, unk: arg.unk };
        }
        if (d !== "mysql") throw new Unsupported("array_contains is only available on MySQL and MariaDB.");
        const text = e.value.type === "boolean" ? (e.value.value ? "1" : "0") : e.value.type === "timestamp" ? utcDatetime(String(e.value.value)) : String(e.value.value);
        return { sql: `(FIND_IN_SET(${mysqlText(text)}, ${arg.sql}) > 0)`, unk: arg.unk };
      }
      case "changed": {
        if (!rows.setColumns.has(e.column)) return { sql: flag(d, false), unk: [] };
        const type = this.columnType(e.column);
        const json = type === "json" && d === "postgres" ? "::jsonb" : "";
        const exact = (x: string) => type === "text" ? exactText(d, d === "postgres" ? `${x}::text` : x) : x;
        const n = exact(`${this.rowColumn(row, "n", e.column)}${json}`);
        const o = exact(`${this.rowColumn(row, "o", e.column)}${json}`);
        const unk = rows.unknown.has(e.column) ? [this.rowColumn(row, "u", e.column)] : [];
        const sql = d === "postgres"
          ? `(${n} IS DISTINCT FROM ${o})`
          : d === "sqlite"
            ? `(${n} IS NOT ${o})`
            : d === "sqlserver"
              ? `(CASE WHEN ${n} = ${o} OR (${n} IS NULL AND ${o} IS NULL) THEN 0 ELSE 1 END = 1)`
              : `(NOT (${n} <=> ${o}))`;
        return { sql: guarded(sql, unk), unk };
      }
      case "written": {
        if (this.ctx.operation === "update") return { sql: flag(d, rows.setColumns.has(e.column)), unk: [] };
        const state = rows.written.get(e.column) ?? "never";
        if (state === "row") return { sql: `(${this.rowColumn(row, "w", e.column)} = ${d === "sqlserver" ? "CAST(1 AS bit)" : "TRUE"})`, unk: [] };
        return { sql: flag(d, state === "always"), unk: [] };
      }
      case "exists":
      case "not_exists": {
        const from = this.source(e.from, scope, row);
        const sql = `(${e.op === "exists" ? "" : "NOT "}EXISTS (SELECT 1 ${from.sql}))`;
        return { sql: guarded(sql, from.unk), unk: from.unk };
      }
      case "count": {
        const from = this.source(e.from, scope, row);
        return { sql: guarded(`(SELECT COUNT(*) ${from.sql})`, from.unk), unk: from.unk };
      }
      case "agg": {
        const from = this.source(e.from, scope, row);
        const arg = this.expr(e.arg, from.scope, row);
        const unk = [...from.unk, ...arg.unk];
        return { sql: guarded(`(SELECT ${e.fn.toUpperCase()}(${arg.sql}) ${from.sql})`, unk), unk };
      }
      case "row_count":
        return { sql: this.rowCount(), unk: [] };
      case "batch": {
        if (e.fn === "count" && e.arg === null) return { sql: this.rowCount(), unk: [] };
        if (rows.cap !== null) {
          throw new Unsupported("The statement uses LIMIT without an ORDER BY on the primary key: MySQL picks the rows at run time and Guard cannot compute the exact aggregate.");
        }
        const arg = this.expr(e.arg!, new Map(), BATCH);
        const from = `FROM ${ROWS} ${BATCH}`;
        const sql = e.fn === "count" ? `(SELECT COUNT(*) ${from} WHERE ${arg.sql})` : `(SELECT ${e.fn.toUpperCase()}(${arg.sql}) ${from})`;
        if (arg.unk.length === 0) return { sql, unk: [] };
        const flag = `(EXISTS (SELECT 1 ${from} WHERE ${unique(arg.unk).join(" OR ")}))`;
        return { sql: guarded(sql, [flag]), unk: [flag] };
      }
      case "recent_actions": {
        const count = this.ctx.recent.get(`${e.window_seconds}:${e.same_table}:${e.scope ?? "global"}`) ?? 0;
        return { sql: numberLit(d, String(count)), unk: [] };
      }
      case "where_pins": {
        const hit = (name: string) => rows.pins.has(name);
        const pinned = e.mode === "all" ? e.columns.every(hit) : e.columns.some(hit);
        return { sql: flag(d, pinned), unk: [] };
      }
    }
  }

  rowCount() {
    const count = `(SELECT COUNT(*) FROM ${ROWS})`;
    return this.ctx.rows.cap === null ? count : `LEAST(${count}, ${this.ctx.rows.cap})`;
  }

  jsonGet(arg: string, path: string[], as: "text" | "number" | "boolean"): string {
    if (this.d === "postgres") {
      const j = `jsonb_extract_path(${arg}, VARIADIC ARRAY[${path.map(quoteText).join(", ")}]::text[])`;
      if (as === "text") return `(${j} #>> '{}')`;
      if (as === "number") return `(CASE WHEN jsonb_typeof(${j}) = 'number' THEN (${j} #>> '{}')::numeric END)`;
      return `(CASE WHEN jsonb_typeof(${j}) = 'boolean' THEN (${j} #>> '{}')::boolean END)`;
    }
    if (path.some((key) => /["\\]/.test(key))) throw new Unsupported("The JSON path has quotes or backslashes that MySQL cannot check safely.");
    const j = `JSON_EXTRACT(${arg}, ${quoteText(`$${path.map((key) => `."${key}"`).join("")}`)})`;
    if (as === "text") return `(CASE WHEN JSON_TYPE(${j}) = 'NULL' THEN NULL ELSE JSON_UNQUOTE(${j}) END)`;
    if (as === "number") return `(CASE WHEN JSON_TYPE(${j}) IN ('INTEGER', 'UNSIGNED INTEGER', 'DOUBLE', 'DECIMAL') THEN CAST(JSON_UNQUOTE(${j}) AS DECIMAL(65,30)) END)`;
    return `(CASE WHEN JSON_TYPE(${j}) = 'BOOLEAN' THEN JSON_UNQUOTE(${j}) = 'true' END)`;
  }

  fn(e: Extract<Expr, { op: "fn" }>, scope: Scope, row: string): Out {
    const d = this.d;
    if (e.name === "now") return { sql: timestampLit(d, this.ctx.now), unk: [] };
    if (e.name === "round" && e.args.length === 2) {
      const value = this.expr(e.args[0], scope, row);
      const digits = String((e.args[1] as Lit).value);
      return { sql: `ROUND(${value.sql}, ${Number(digits)})`, unk: value.unk };
    }
    const args = e.args.map((arg) => this.expr(arg, scope, row));
    const unk = args.flatMap((arg) => arg.unk);
    const [a, b] = args.map((arg) => arg.sql);
    const utc = (x: string) => `((${x})::timestamptz AT TIME ZONE 'UTC')`;
    switch (e.name) {
      case "lower":
      case "upper":
      case "trim":
        return { sql: `${e.name.toUpperCase()}(${a})`, unk };
      case "length":
        return { sql: d === "sqlite" ? `length(${a})` : d === "sqlserver" ? `LEN(${a})` : `CHAR_LENGTH(${a})`, unk };
      case "abs":
      case "floor":
      case "round":
        return { sql: `${e.name.toUpperCase()}(${a})`, unk };
      case "ceil":
        if (d === "sqlite") return { sql: `(CAST(${a} AS INTEGER) + CASE WHEN ${a} > CAST(${a} AS INTEGER) THEN 1 ELSE 0 END)`, unk };
        return { sql: `CEILING(${a})`, unk };
      case "coalesce":
        return { sql: guarded(`COALESCE(${args.map((arg) => arg.sql).join(", ")})`, unk), unk };
      case "year":
      case "month":
      case "day":
      case "hour":
      case "minute":
        if (d === "postgres") return { sql: `EXTRACT(${e.name.toUpperCase()} FROM ${utc(a)})`, unk };
        if (d === "sqlite") {
          const part = { year: "%Y", month: "%m", day: "%d", hour: "%H", minute: "%M" }[e.name];
          return { sql: `CAST(strftime('${part}', ${a}) AS INTEGER)`, unk };
        }
        if (d === "sqlserver") return { sql: `DATEPART(${e.name}, ${a})`, unk };
        return { sql: `${e.name === "day" ? "DAYOFMONTH" : e.name.toUpperCase()}(${a})`, unk };
      case "dow":
        if (d === "postgres") return { sql: `EXTRACT(DOW FROM ${utc(a)})`, unk };
        if (d === "sqlite") return { sql: `CAST(strftime('%w', ${a}) AS INTEGER)`, unk };
        if (d === "sqlserver") return { sql: `(DATEDIFF(day, '19000107', ${a}) % 7)`, unk };
        return { sql: `(DAYOFWEEK(${a}) - 1)`, unk };
      case "seconds_between":
        return {
          sql: d === "postgres"
            ? `EXTRACT(EPOCH FROM ((${b})::timestamptz - (${a})::timestamptz))`
            : d === "sqlite"
              ? `((julianday(${b}) - julianday(${a})) * 86400)`
              : d === "sqlserver"
                ? `DATEDIFF(second, ${a}, ${b})`
                : `(TIMESTAMPDIFF(MICROSECOND, ${a}, ${b}) / 1000000)`,
          unk,
        };
      case "add_seconds":
        return {
          sql: d === "postgres"
            ? `((${a})::timestamptz + (${b}) * INTERVAL '1 second')`
            : d === "sqlite"
              ? `datetime(${a}, (${b}) || ' seconds')`
              : d === "sqlserver"
                ? `DATEADD(second, ${b}, ${a})`
                : `TIMESTAMPADD(MICROSECOND, CAST(ROUND((${b}) * 1000000) AS SIGNED), ${a})`,
          unk,
        };
    }
    throw new Unsupported(`Function ${e.name} is not supported.`);
  }
}

export type CompiledRule = { sql: string; flags: string };

export function compileRule(rule: PolicyRule, ctx: CompileCtx, target: LiveTable): CompiledRule {
  const out = new Compiler(ctx, target).expr(rule.deny_when, new Map(), ROW);
  const flags = unique(out.unk).map((name) => ctx.dialect === "sqlserver" ? `(${name} = 1)` : name);
  return {
    sql: bitExpr(ctx.dialect, out.sql),
    flags: bitExpr(ctx.dialect, flags.length ? `(${flags.join(" OR ")})` : flag(ctx.dialect, false)),
  };
}

/** One query: the rows CTE, then per rule whether it fired, could not decide, or read a value the statement leaves out. */
export function checkQuery(dialect: Dialect, rows: RowSet, rules: CompiledRule[]): string {
  const cte = dialect === "postgres" ? `${ROWS} AS MATERIALIZED` : `${ROWS} AS`;
  const head = [`(SELECT COUNT(*) FROM ${ROWS}) AS row_count`];
  if (rows.repeats) head.push(`(SELECT COUNT(*) - COUNT(DISTINCT (__claix_toid, __claix_rid)) FROM ${ROWS}) AS repeats`);
  const inner: string[] = [];
  rules.forEach((rule, i) => {
    const hit = dialect === "sqlserver" ? `e_${i} = 1` : `e_${i}`;
    const omit = dialect === "sqlserver" ? `f_${i} = 1` : `f_${i}`;
    head.push(
      `COALESCE(SUM(CASE WHEN ${hit} THEN 1 ELSE 0 END), 0) AS hit_${i}`,
      `COALESCE(MAX(CASE WHEN e_${i} IS NULL THEN 1 ELSE 0 END), 0) AS unk_${i}`,
      `COALESCE(MAX(CASE WHEN e_${i} IS NULL AND ${omit} THEN 1 ELSE 0 END), 0) AS omit_${i}`,
    );
    inner.push(`${rule.sql} AS e_${i}`, `${rule.flags} AS f_${i}`);
  });
  if (inner.length === 0) inner.push("1 AS __claix_x");
  return `WITH ${cte} (${rows.sql}) SELECT ${head.join(", ")} FROM (SELECT ${inner.join(", ")} FROM ${ROWS} ${ROW}) AS __claix_e`;
}
