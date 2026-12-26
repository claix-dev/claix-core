// Optimistic Compare-And-Swap for execute_on_allow. UPDATE/DELETE are rewritten to
// match each captured row as a tuple (never independent IN lists). Batches stay
// inside the same write transaction.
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

function compareSql(dialect: Dialect, col: LiveColumn, alias: string, param: string, value: unknown): string {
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
    // `?` is positional, so the value is bound once. NULL cells never reach here.
    return `CAST(${ident} AS BINARY) <=> CAST(${param} AS BINARY)`;
  }
  if (dialect === "sqlserver") {
    const type = `${col.cast ?? ""} ${col.type ?? ""}`.toLowerCase();
    if (/(text|ntext|image|xml|float|real|datetime|bytes|json)/.test(type)) {
      return `CONVERT(varbinary(max), ${ident}) = CONVERT(varbinary(max), ${param})`;
    }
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

/** Insert `AND (tuple OR tuple)` before ORDER BY / LIMIT / RETURNING / OPTION. */
export function appendCasPredicate(sql: string, predicate: string): string {
  const text = sql.trim().replace(/;+\s*$/u, "");
  const lower = text.toLowerCase();
  const cutAt = (keyword: string) => {
    const re = new RegExp(`\\b${keyword}\\b`, "i");
    const match = re.exec(text);
    return match ? match.index : -1;
  };
  const cuts = ["returning", "option", "limit", "order by", "fetch"]
    .map(cutAt)
    .filter((index) => index >= 0);
  const cut = cuts.length ? Math.min(...cuts) : text.length;
  const head = text.slice(0, cut).trimEnd();
  const tail = text.slice(cut);
  const hasWhere = /\bwhere\b/i.test(head);
  const joined = hasWhere ? `${head} AND (${predicate})` : `${head} WHERE (${predicate})`;
  return tail ? `${joined} ${tail}` : joined;
}

export function paramLimit(dialect: Dialect): number {
  return PARAM_LIMIT[dialect];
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
  const originalCount = input.params.length;
  const perRow = liveCols.length;
  const budget = Math.max(1, paramLimit(dialect) - originalCount);
  const batchSize = Math.max(1, Math.floor(budget / Math.max(1, perRow)));
  const batches: CasBatch[] = [];
  for (let offset = 0; offset < rows.length; offset += batchSize) {
    const slice = rows.slice(offset, offset + batchSize);
    const params = [...input.params];
    const tuples = slice.map((row) => {
      const parts = liveCols.map((col) => {
        const value = pk.some((item) => item.name === col.name)
          ? row.values[col.name] ?? row.pk[pk.findIndex((item) => item.name === col.name)]
          : row.values[col.name];
        if (value == null) {
          const ident = dialect === "sqlite" ? identOf(dialect, col.name) : `${alias}.${identOf(dialect, col.name)}`;
          return `${ident} IS NULL`;
        }
        params.push(bindValue(dialect, value));
        const ph = placeholder(dialect, params.length);
        return compareSql(dialect, col, alias, ph, value);
      });
      return `(${parts.join(" AND ")})`;
    });
    batches.push({ sql: appendCasPredicate(input.sql, tuples.join(" OR ")), params });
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
