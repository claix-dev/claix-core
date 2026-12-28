// Optimistic Compare-And-Swap for execute_on_allow. UPDATE/DELETE are rewritten to
// match each captured row as a tuple (never independent IN lists). Batches stay
// inside the same write transaction.
import { scanPlaceholders } from "../db/params.ts";
import type { Dialect, LiveColumn, LiveTable } from "./types.ts";

export type CasRow = {
  pk: unknown[];
  values: Record<string, unknown>;
};

export type CasBatch = { sql: string; params: unknown[] };

const PARAM_LIMIT: Record<Dialect, number> = {
  postgres: 20_000,
  mysql: 20_000,
  sqlite: 20_000,
  sqlserver: 1_500,
};

const pgIdent = (name: string) => `"${name.replaceAll('"', '""')}"`;
const mysqlIdent = (name: string) => `\`${name.replaceAll("`", "``")}\``;
const sqliteIdent = (name: string) => `"${name.replaceAll('"', '""')}"`;
const sqlServerIdent = (name: string) => `[${name.replaceAll("]", "]]")}]`;

export function identOf(dialect: Dialect, name: string): string {
  if (dialect === "postgres") return pgIdent(name);
  if (dialect === "mysql") return mysqlIdent(name);
  if (dialect === "sqlserver") return sqlServerIdent(name);
  return sqliteIdent(name);
}

export function qualifyTable(dialect: Dialect, live: LiveTable): string {
  if (dialect === "mysql") return `${mysqlIdent(live.schema)}.${mysqlIdent(live.name)}`;
  if (dialect === "sqlite") return `main.${sqliteIdent(live.name)}`;
  return `${identOf(dialect, live.schema)}.${identOf(dialect, live.name)}`;
}

function placeholder(dialect: Dialect, n: number): string {
  if (dialect === "postgres") return `$${n}`;
  if (dialect === "sqlserver") return `@p${n}`;
  return "?";
}

function pgType(col: LiveColumn): string {
  return (col.pgRollbackType ?? "").replace(/^_/, "").toLowerCase();
}

function textLike(col: LiveColumn): boolean {
  const type = `${col.cast ?? ""} ${col.type ?? ""} ${col.pgRollbackType ?? ""}`.toLowerCase();
  if (col.type === "string" || col.type === "json") return true;
  return /(char|text|uuid|clob|enum|json|xml)/.test(type);
}

const SQLSERVER_CAST = /^(?:bit|int|bigint|decimal\(38,10\)|datetime2|nvarchar\(max\))$/;

function sqlServerExact(ident: string, param: string, cast: string | null): string {
  // Driver values for decimal/datetime arrive as text. CAST both sides to the
  // live column type before the binary compare so a captured "890.50" still
  // matches decimal(12,2) 890.50, while a drifted cell still fails closed.
  const typedIdent = cast && SQLSERVER_CAST.test(cast) ? `CAST(${ident} AS ${cast})` : ident;
  const typedParam = cast && SQLSERVER_CAST.test(cast) ? `CAST(${param} AS ${cast})` : param;
  return `CONVERT(varchar(max), CONVERT(varbinary(max), ${typedIdent}), 2) = CONVERT(varchar(max), CONVERT(varbinary(max), ${typedParam}), 2)`;
}

function needsExactPk(dialect: Dialect, col: LiveColumn): boolean {
  return col.isPrimaryKey === true && (dialect === "mysql" || dialect === "sqlserver") && textLike(col);
}

function compareSql(dialect: Dialect, col: LiveColumn, alias: string, param: string, value: unknown, exactParam?: string): string {
  const ident = dialect === "sqlite" ? identOf(dialect, col.name) : `${alias}.${identOf(dialect, col.name)}`;
  if (value == null) return `${ident} IS NULL`;
  if (dialect === "postgres") {
    const type = pgType(col);
    if (type === "json" || type === "xml") return `${ident}::pg_catalog.text IS NOT DISTINCT FROM ${param}::pg_catalog.text`;
    if (type === "jsonb") return `${ident} IS NOT DISTINCT FROM ${param}::pg_catalog.jsonb`;
    if (type === "bytea") return `${ident} IS NOT DISTINCT FROM ${param}::pg_catalog.bytea`;
    if (type === "float4" || type === "float8") return `${ident} IS NOT DISTINCT FROM ${param}::pg_catalog.${type}`;
    return `${ident} IS NOT DISTINCT FROM ${param}`;
  }
  if (dialect === "mysql") {
    // PK equality stays SARGable so PRIMARY can seek. Text PKs add a binary
    // filter so CI collations cannot match a drifted key. Non-PK cells stay binary.
    if (col.isPrimaryKey) {
      if (needsExactPk(dialect, col) && exactParam) {
        return `${ident} = ${param} AND CAST(${ident} AS BINARY) <=> CAST(${exactParam} AS BINARY)`;
      }
      return `${ident} = ${param}`;
    }
    return `CAST(${ident} AS BINARY) <=> CAST(${param} AS BINARY)`;
  }
  if (dialect === "sqlserver") {
    const type = `${col.cast ?? ""} ${col.type ?? ""}`.toLowerCase();
    const exact = /(char|text|xml|float|real|decimal|numeric|money|datetime|bytes|json|binary|image)/.test(type) || col.type === "string" || col.type === "numeric" || col.type === "json" || col.type === "timestamp";
    if (col.isPrimaryKey) {
      if (needsExactPk(dialect, col) && exactParam) return `${ident} = ${param} AND ${sqlServerExact(ident, exactParam, col.cast)}`;
      return `${ident} = ${param}`;
    }
    // CI collations, trailing-space padding, float and decimal scale must not
    // make CAS match a drifted cell. Integer/bit keep typed equality.
    if (exact) return sqlServerExact(ident, param, col.cast);
    return `${ident} = ${param}`;
  }
  return `(${ident} IS ${param})`;
}

function bindValue(dialect: Dialect, value: unknown): unknown {
  if (value == null) return null;
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(value)) return dialect === "postgres" ? `\\x${value.toString("hex")}` : value;
  if (value instanceof Uint8Array) {
    const buf = Buffer.from(value);
    return dialect === "postgres" ? `\\x${buf.toString("hex")}` : buf;
  }
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "bigint") return value.toString();
  return value;
}

function statementCuts(text: string): { head: string; tail: string } {
  const cutAt = (keyword: string) => {
    const re = new RegExp(`\\b${keyword}\\b`, "i");
    const match = re.exec(text);
    return match ? match.index : -1;
  };
  const cuts = ["returning", "option", "limit", "order by", "fetch"]
    .map(cutAt)
    .filter((index) => index >= 0);
  const cut = cuts.length ? Math.min(...cuts) : text.length;
  return { head: text.slice(0, cut).trimEnd(), tail: text.slice(cut) };
}

/** Insert `AND (tuple OR tuple)` before ORDER BY / LIMIT / RETURNING / OPTION. */
export function appendCasPredicate(sql: string, predicate: string): string {
  const text = sql.trim().replace(/;+\s*$/u, "");
  const { head, tail } = statementCuts(text);
  const hasWhere = /\bwhere\b/i.test(head);
  const joined = hasWhere ? `${head} AND (${predicate})` : `${head} WHERE (${predicate})`;
  return tail ? `${joined} ${tail}` : joined;
}

/**
 * Pin the write to the validated snapshot tuples. The original WHERE is not
 * re-evaluated, so a later batch cannot see aggregates mutated by an earlier batch,
 * and a phantom INSERT cannot enter the write set.
 */
export function replaceWhereWithCas(sql: string, predicate: string): string {
  const text = sql.trim().replace(/;+\s*$/u, "");
  const { head, tail } = statementCuts(text);
  const where = /\bwhere\b/i.exec(head);
  const kept = where ? head.slice(0, where.index).trimEnd() : head;
  const joined = `${kept} WHERE (${predicate})`;
  return tail ? `${joined} ${tail}` : joined;
}

export function paramLimit(dialect: Dialect): number {
  const override = Number(process.env.CLAIX_CAS_PARAM_LIMIT);
  if (Number.isSafeInteger(override) && override > 0) return override;
  return PARAM_LIMIT[dialect];
}

function splitWrite(sql: string): { head: string; tail: string } {
  const text = sql.trim().replace(/;+\s*$/u, "");
  const { head, tail } = statementCuts(text);
  const where = /\bwhere\b/i.exec(head);
  return { head: where ? head.slice(0, where.index).trimEnd() : head, tail };
}

/** Keep only SET/target placeholders, then number CAS tuples after them. */
function bindKept(sql: string, dialect: Dialect, params: unknown[]): { head: string; tail: string; params: unknown[] } {
  const { head, tail } = splitWrite(sql);
  if (dialect === "mysql" || dialect === "sqlite") {
    const count = scanPlaceholders(head, dialect === "sqlite" ? "sqlite" : "qmark", { mysql: dialect === "mysql" }).marks.length;
    return { head, tail, params: params.slice(0, count) };
  }
  if (dialect === "postgres") {
    const order: number[] = [];
    const seen = new Set<number>();
    for (const match of head.matchAll(/\$(\d+)/g)) {
      const n = Number(match[1]);
      if (!seen.has(n)) {
        seen.add(n);
        order.push(n);
      }
    }
    const map = new Map(order.map((n, i) => [n, i + 1]));
    return {
      head: head.replace(/\$(\d+)/g, (_, raw) => `$${map.get(Number(raw)) ?? raw}`),
      tail,
      params: order.map((n) => params[n - 1]),
    };
  }
  const order: number[] = [];
  const seen = new Set<number>();
  for (const match of head.matchAll(/@p(\d+)/gi)) {
    const n = Number(match[1]);
    if (!seen.has(n)) {
      seen.add(n);
      order.push(n);
    }
  }
  const map = new Map(order.map((n, i) => [n, i + 1]));
  return {
    head: head.replace(/@p(\d+)/gi, (_, raw) => `@p${map.get(Number(raw)) ?? raw}`),
    tail,
    params: order.map((n) => params[n - 1]),
  };
}

export function buildCasBatches(input: {
  dialect: Dialect;
  sql: string;
  params: unknown[];
  live: LiveTable;
  columns: string[];
  rows: CasRow[];
}): CasBatch[] {
  const { dialect, live, columns, rows } = input;
  if (rows.length === 0) return [];
  const liveCols = columns.map((name) => live.columns.find((col) => col.name === name)).filter((col): col is LiveColumn => !!col);
  const pk = live.columns.filter((col) => col.isPrimaryKey);
  const alias = qualifyTable(dialect, live);
  const kept = bindKept(input.sql, dialect, input.params);
  const bindsPerRow = liveCols.reduce((n, col) => n + (needsExactPk(dialect, col) ? 2 : 1), 0);
  const budget = Math.max(1, paramLimit(dialect) - kept.params.length);
  const batchSize = Math.max(1, Math.floor(budget / Math.max(1, bindsPerRow)));
  const batches: CasBatch[] = [];
  for (let offset = 0; offset < rows.length; offset += batchSize) {
    const slice = rows.slice(offset, offset + batchSize);
    const params = [...kept.params];
    const tuples = slice.map((row) => {
      const parts = liveCols.map((col) => {
        const value = pk.some((item) => item.name === col.name)
          ? row.values[col.name] ?? row.pk[pk.findIndex((item) => item.name === col.name)]
          : row.values[col.name];
        if (value == null) {
          const ident = dialect === "sqlite" ? identOf(dialect, col.name) : `${alias}.${identOf(dialect, col.name)}`;
          return `${ident} IS NULL`;
        }
        const bound = bindValue(dialect, value);
        params.push(bound);
        const ph = placeholder(dialect, params.length);
        if (needsExactPk(dialect, col)) {
          params.push(bound);
          return compareSql(dialect, col, alias, ph, value, placeholder(dialect, params.length));
        }
        return compareSql(dialect, col, alias, ph, value);
      });
      return `(${parts.join(" AND ")})`;
    });
    const sql = `${kept.head} WHERE (${tuples.join(" OR ")})${kept.tail ? ` ${kept.tail}` : ""}`;
    batches.push({ sql, params });
  }
  return batches;
}

export async function readCasRows(input: {
  read: (sql: string, params: unknown[]) => Promise<Record<string, unknown>[]>;
  dialect: Dialect;
  live: LiveTable;
  rowsSql: string;
  rowsParams: unknown[];
  columns: string[];
  operation: "update" | "delete" | "insert";
  index: Map<string, number>;
}): Promise<CasRow[]> {
  const prefix = input.operation === "insert" ? "n" : "o";
  const fetched = await input.read(`SELECT * FROM (${input.rowsSql}) AS __claix_cas`, input.rowsParams);
  const pk = input.live.columns.filter((col) => col.isPrimaryKey);
  return fetched.map((raw) => {
    const values: Record<string, unknown> = {};
    for (const name of input.columns) {
      const i = input.index.get(name);
      const key = i === undefined ? null : `${prefix}_${i}`;
      values[name] = key ? (raw[key] ?? raw[key.toUpperCase()] ?? null) : null;
    }
    return {
      pk: pk.map((col) => values[col.name] ?? null),
      values,
    };
  });
}
