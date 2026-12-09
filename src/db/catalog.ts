// Catalog read for the data map and guard authoring: tables, columns, keys, comments
// and enum labels. Needs only what the read-only role can see; no row is read. Every
// name, comment and label is untrusted text and is clipped before it reaches a model.
import type { ColumnType } from "../guard/policy.ts";
import { mapMysqlType, mapPgType, mapSqlServerType, mapSqliteType } from "./column-types.ts";
import { type Target, withMysql, withPostgres, withSqlite, withSqlServer } from "./target.ts";

export type CatalogColumn = {
  name: string;
  /** Type as the database prints it, e.g. numeric(12,2) or enum('a','b'). */
  type: string;
  /** Claix type used by guard rules. */
  kind: ColumnType;
  nullable: boolean;
  default: string | null;
  is_primary_key: boolean;
  comment: string;
  enum_values: string[] | null;
};

export type CatalogTable = {
  name: string;
  kind: "table" | "view";
  comment: string;
  primary_key: string[];
  unique: string[][];
  checks: string[];
  columns: CatalogColumn[];
};

export type CatalogForeignKey = { from: string; from_columns: string[]; to: string; to_columns: string[]; on_delete: string };

export type Catalog = { tables: CatalogTable[]; foreignKeys: CatalogForeignKey[] };

export const MAX_CATALOG_TABLES = 200;
const MAX_COLUMNS = 120;
const IDENT = /^[A-Za-z_][A-Za-z0-9_$]{0,62}$/;
const STATEMENT_TIMEOUT_MS = 15_000;
const BUDGET_MS = 40_000;

export function clipUntrusted(value: string, max = 240): string {
  return value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").slice(0, max);
}

const PG_SKIP = [
  "pg_catalog", "information_schema", "auth", "storage", "realtime", "_realtime", "supabase_functions",
  "supabase_migrations", "vault", "extensions", "graphql", "graphql_public", "net", "cron", "pgsodium",
  "pgsodium_masks", "private",
];

const PG_CATALOG = `
with wanted as (
  select x.s, x.t from json_to_recordset(($1::text)::json) as x(s text, t text)
),
rels as (
  select c.oid, n.nspname as schema_name, c.relname as table_name,
         case when c.relkind in ('v', 'm') then 'view' else 'table' end as kind
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  where c.relkind in ('r', 'p', 'v', 'm')
    and n.nspname <> all (($2::text)::text[])
    and n.nspname not like 'pg\\_%'
    and has_schema_privilege(current_user, n.oid, 'USAGE')
    and (not exists (select 1 from wanted) or (n.nspname, c.relname) in (select s, t from wanted))
  order by n.nspname, c.relname
  limit ${MAX_CATALOG_TABLES}
)
select coalesce((
  select json_agg(json_build_object(
    'name', r.schema_name || '.' || r.table_name,
    'kind', r.kind,
    'comment', left(coalesce(obj_description(r.oid, 'pg_class'), ''), 240),
    'primary_key', coalesce((
      select json_agg(a.attname order by u.ord)
      from pg_index i
      join lateral unnest(i.indkey) with ordinality as u(attnum, ord) on true
      join pg_attribute a on a.attrelid = r.oid and a.attnum = u.attnum
      where i.indrelid = r.oid and i.indisprimary
    ), '[]'::json),
    'unique', coalesce((
      select json_agg(cols) from (
        select json_agg(a.attname order by u.ord) as cols
        from pg_constraint con
        join lateral unnest(con.conkey) with ordinality as u(attnum, ord) on true
        join pg_attribute a on a.attrelid = con.conrelid and a.attnum = u.attnum
        where con.conrelid = r.oid and con.contype = 'u'
        group by con.oid
      ) uq
    ), '[]'::json),
    'checks', coalesce((
      select json_agg(left(pg_get_constraintdef(con.oid), 120))
      from pg_constraint con where con.conrelid = r.oid and con.contype = 'c'
    ), '[]'::json),
    'columns', coalesce((
      select json_agg(json_build_object(
        'name', a.attname,
        'type', format_type(a.atttypid, a.atttypmod),
        'typname', t.typname,
        'array', t.typcategory = 'A',
        'nullable', not a.attnotnull,
        'pk', exists (select 1 from pg_index i where i.indrelid = r.oid and i.indisprimary and a.attnum = any (i.indkey)),
        'default', left(pg_get_expr(ad.adbin, ad.adrelid), 80),
        'comment', left(coalesce(col_description(r.oid, a.attnum), ''), 240),
        'enum_values', case when t.typtype = 'e' then (
          select json_agg(e.enumlabel order by e.enumsortorder) from pg_enum e where e.enumtypid = t.oid
        ) else null end
      ) order by a.attnum)
      from pg_attribute a
      join pg_type t on t.oid = a.atttypid
      left join pg_attrdef ad on ad.adrelid = a.attrelid and ad.adnum = a.attnum
      where a.attrelid = r.oid and a.attnum > 0 and not a.attisdropped
    ), '[]'::json)
  ) order by r.schema_name, r.table_name)
  from rels r
), '[]'::json)::text as tables,
coalesce((
  select json_agg(json_build_object(
    'from', nf.nspname || '.' || cf.relname,
    'to', nt.nspname || '.' || ct.relname,
    'from_columns', (select json_agg(af.attname order by u.ord) from unnest(con.conkey) with ordinality as u(attnum, ord)
                     join pg_attribute af on af.attrelid = con.conrelid and af.attnum = u.attnum),
    'to_columns', (select json_agg(at.attname order by u.ord) from unnest(con.confkey) with ordinality as u(attnum, ord)
                   join pg_attribute at on at.attrelid = con.confrelid and at.attnum = u.attnum),
    'on_delete', con.confdeltype
  ))
  from pg_constraint con
  join rels rf on rf.oid = con.conrelid
  join pg_class cf on cf.oid = con.conrelid
  join pg_namespace nf on nf.oid = cf.relnamespace
  join rels rt on rt.oid = con.confrelid
  join pg_class ct on ct.oid = con.confrelid
  join pg_namespace nt on nt.oid = ct.relnamespace
  where con.contype = 'f'
), '[]'::json)::text as foreign_keys`;

const asList = (value: unknown): unknown[] => Array.isArray(value) ? value : [];
const text = (value: unknown, max: number) => typeof value === "string" ? clipUntrusted(value, max) : "";
const idents = (value: unknown) => asList(value).filter((item): item is string => typeof item === "string" && IDENT.test(item));
const qualified = (value: unknown) => typeof value === "string" && /^[A-Za-z_][A-Za-z0-9_$]{0,62}\.[A-Za-z_][A-Za-z0-9_$]{0,62}$/.test(value);

function split(names: string[]) {
  return names.map((name) => {
    const dot = name.indexOf(".");
    return { s: name.slice(0, dot), t: name.slice(dot + 1) };
  });
}

export { PG_CATALOG };

export function pgCatalogParams(tables: string[]): string[] {
  return [JSON.stringify(split(tables)), `{${PG_SKIP.join(",")}}`];
}

async function readPostgres(target: Target, tables: string[]): Promise<Catalog> {
  const [row] = await withPostgres(target, { application: "claix-catalog", statementTimeoutMs: STATEMENT_TIMEOUT_MS, budgetMs: BUDGET_MS, setup: [] },
    (query) => query(PG_CATALOG, pgCatalogParams(tables)));
  return parsePgCatalog(row ?? {});
}

export function parsePgCatalog(row: Record<string, unknown>): Catalog {
  const rawTables = JSON.parse(String(row?.tables ?? "[]")) as Record<string, unknown>[];
  const rawKeys = JSON.parse(String(row?.foreign_keys ?? "[]")) as Record<string, unknown>[];
  const out: CatalogTable[] = [];
  for (const table of rawTables) {
    if (!qualified(table.name)) continue;
    const columns: CatalogColumn[] = [];
    for (const column of asList(table.columns).slice(0, MAX_COLUMNS) as Record<string, unknown>[]) {
      if (typeof column.name !== "string" || !IDENT.test(column.name)) continue;
      const enumValues = asList(column.enum_values).filter((item): item is string => typeof item === "string").slice(0, 40).map((item) => clipUntrusted(item, 64));
      columns.push({
        name: column.name,
        type: text(column.type, 160) || "text",
        kind: mapPgType(String(column.typname ?? "text"), column.array === true),
        nullable: column.nullable !== false,
        default: typeof column.default === "string" && column.default ? clipUntrusted(column.default, 80) : null,
        is_primary_key: column.pk === true,
        comment: text(column.comment, 240),
        enum_values: enumValues.length ? enumValues : null,
      });
    }
    if (columns.length === 0) continue;
    out.push({
      name: table.name as string,
      kind: table.kind === "view" ? "view" : "table",
      comment: text(table.comment, 240),
      primary_key: idents(table.primary_key),
      unique: asList(table.unique).map(idents).filter((cols) => cols.length > 0),
      checks: asList(table.checks).filter((item): item is string => typeof item === "string").slice(0, 20).map((item) => clipUntrusted(item, 120)),
      columns,
    });
  }
  return { tables: out, foreignKeys: keysWithin(out, rawKeys) };
}

function keysWithin(tables: CatalogTable[], raw: Record<string, unknown>[]): CatalogForeignKey[] {
  const names = new Set(tables.map((table) => table.name));
  const keys: CatalogForeignKey[] = [];
  for (const key of raw) {
    const from = String(key.from ?? "");
    const to = String(key.to ?? "");
    const fromColumns = idents(key.from_columns);
    const toColumns = idents(key.to_columns);
    if (!names.has(from) || !names.has(to) || fromColumns.length === 0 || fromColumns.length !== toColumns.length) continue;
    keys.push({ from, from_columns: fromColumns, to, to_columns: toColumns, on_delete: text(key.on_delete, 8) || "a" });
    if (keys.length >= 2000) break;
  }
  return keys;
}

const MYSQL_SKIP = ["mysql", "sys", "performance_schema", "information_schema"];
const MYSQL_DELETE: Record<string, string> = { "NO ACTION": "a", RESTRICT: "r", CASCADE: "c", "SET NULL": "n", "SET DEFAULT": "d" };

function field(row: Record<string, unknown>, key: string): string {
  const value = row[key] ?? row[key.toUpperCase()];
  if (typeof value === "string") return value;
  if (value instanceof Uint8Array) return new TextDecoder().decode(value);
  return value == null ? "" : String(value);
}

/** enum('a','b''c') -> ["a", "b'c"] */
export function mysqlEnumValues(columnType: string): string[] | null {
  const match = /^(?:enum|set)\((.*)\)$/is.exec(columnType.trim());
  if (!match) return null;
  const values: string[] = [];
  for (const found of match[1].matchAll(/'((?:[^']|'')*)'/g)) {
    values.push(clipUntrusted(found[1].replace(/''/g, "'"), 64));
    if (values.length >= 40) break;
  }
  return values.length ? values : null;
}

async function readMysql(target: Target, tables: string[]): Promise<Catalog> {
  const skip = MYSQL_SKIP.map(() => "?").join(", ");
  const pick = tables.length ? `and concat(x.table_schema, '.', x.table_name) in (${tables.map(() => "?").join(", ")})` : "";
  const where = (alias: string) => `${alias}.table_schema not in (${skip}) ${pick.replaceAll("x.", `${alias}.`)}`;
  const params = [...MYSQL_SKIP, ...tables];
  return await withMysql(target, { statementTimeoutMs: STATEMENT_TIMEOUT_MS, budgetMs: BUDGET_MS, setup: [] }, async (conn) => {
    const [tableRows] = await conn.query(
      `select t.table_schema as s, t.table_name as t, t.table_type as k, t.table_comment as c
       from information_schema.tables t where ${where("t")} order by t.table_schema, t.table_name limit ${MAX_CATALOG_TABLES}`, params);
    const [columnRows] = await conn.query(
      `select c.table_schema as s, c.table_name as t, c.column_name as n, c.data_type as dt, c.column_type as ct, c.is_nullable as nl,
              c.column_default as df, c.column_key as ck, c.column_comment as cm, c.extra as ex
       from information_schema.columns c where ${where("c")} order by c.table_schema, c.table_name, c.ordinal_position`, params);
    const [indexRows] = await conn.query(
      `select s.table_schema as s, s.table_name as t, s.index_name as i, s.column_name as n, s.non_unique as nu
       from information_schema.statistics s where ${where("s")} order by s.table_schema, s.table_name, s.index_name, s.seq_in_index`, params);
    const [keyRows] = await conn.query(
      `select k.constraint_schema as cs, k.constraint_name as cn, k.table_schema as fs, k.table_name as ft, k.column_name as fc,
              k.referenced_table_schema as ts, k.referenced_table_name as tt, k.referenced_column_name as tc, r.delete_rule as dr
       from information_schema.key_column_usage k
       left join information_schema.referential_constraints r on r.constraint_schema = k.constraint_schema and r.constraint_name = k.constraint_name
       where k.referenced_table_name is not null and ${where("k")}
       order by k.table_schema, k.table_name, k.constraint_name, k.ordinal_position limit 2000`, params);
    let checkRows: Record<string, unknown>[] = [];
    try {
      [checkRows] = await conn.query(
        `select tc.table_schema as s, tc.table_name as t, cc.check_clause as cc
         from information_schema.table_constraints tc
         join information_schema.check_constraints cc on cc.constraint_schema = tc.constraint_schema and cc.constraint_name = tc.constraint_name
         where tc.constraint_type = 'CHECK' and ${where("tc")}`, params);
    } catch {
      // CHECK constraints are listed from MySQL 8.0.16 on; older servers have none.
    }

    const byName = new Map<string, CatalogTable>();
    for (const row of tableRows) {
      const schema = field(row, "s");
      const name = field(row, "t");
      if (!IDENT.test(schema) || !IDENT.test(name)) continue;
      byName.set(`${schema}.${name}`, {
        name: `${schema}.${name}`,
        kind: field(row, "k").toUpperCase() === "VIEW" ? "view" : "table",
        comment: clipUntrusted(field(row, "c"), 240),
        primary_key: [],
        unique: [],
        checks: [],
        columns: [],
      });
    }
    for (const row of columnRows) {
      const table = byName.get(`${field(row, "s")}.${field(row, "t")}`);
      const name = field(row, "n");
      if (!table || !IDENT.test(name) || table.columns.length >= MAX_COLUMNS) continue;
      const columnType = field(row, "ct");
      const rawDefault = row.df ?? row.DF;
      table.columns.push({
        name,
        type: clipUntrusted(columnType, 160) || "text",
        kind: mapMysqlType(field(row, "dt"), columnType),
        nullable: field(row, "nl").toUpperCase() !== "NO",
        default: rawDefault != null && field(row, "df") ? clipUntrusted(field(row, "df"), 80) : field(row, "ex").toLowerCase().includes("auto_increment") ? "auto_increment" : null,
        is_primary_key: field(row, "ck").toUpperCase() === "PRI",
        comment: clipUntrusted(field(row, "cm"), 240),
        enum_values: mysqlEnumValues(columnType),
      });
    }
    const indexes = new Map<string, { table: CatalogTable; unique: boolean; primary: boolean; columns: string[] }>();
    for (const row of indexRows) {
      const table = byName.get(`${field(row, "s")}.${field(row, "t")}`);
      const column = field(row, "n");
      if (!table || !IDENT.test(column)) continue;
      const key = `${table.name}\u0000${field(row, "i")}`;
      const index = indexes.get(key) ?? { table, unique: Number(row.nu ?? row.NU) === 0, primary: field(row, "i") === "PRIMARY", columns: [] };
      index.columns.push(column);
      indexes.set(key, index);
    }
    for (const index of indexes.values()) {
      if (index.primary) index.table.primary_key = index.columns.slice(0, 16);
      else if (index.unique) index.table.unique.push(index.columns.slice(0, 16));
    }
    for (const row of checkRows) {
      const table = byName.get(`${field(row, "s")}.${field(row, "t")}`);
      if (table && field(row, "cc") && table.checks.length < 20) table.checks.push(clipUntrusted(`CHECK (${field(row, "cc")})`, 120));
    }
    const kept = [...byName.values()].filter((table) => table.columns.length > 0);
    const grouped = new Map<string, Record<string, unknown> & { from_columns: string[]; to_columns: string[] }>();
    for (const row of keyRows) {
      const key = `${field(row, "cs")}\u0000${field(row, "cn")}\u0000${field(row, "fs")}.${field(row, "ft")}`;
      const entry = grouped.get(key) ?? {
        from: `${field(row, "fs")}.${field(row, "ft")}`,
        to: `${field(row, "ts")}.${field(row, "tt")}`,
        from_columns: [],
        to_columns: [],
        on_delete: MYSQL_DELETE[field(row, "dr").toUpperCase()] ?? "a",
      };
      entry.from_columns.push(field(row, "fc"));
      entry.to_columns.push(field(row, "tc"));
      grouped.set(key, entry);
    }
    return { tables: kept, foreignKeys: keysWithin(kept, [...grouped.values()]) };
  });
}

const HIDDEN_SQLSERVER = ["sys", "INFORMATION_SCHEMA", "guest"];

function namedTables(tables: string[]): string[] {
  return tables.filter((name) => /^[A-Za-z_][A-Za-z0-9_]{0,62}\.[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(name));
}

async function readSqlServer(target: Target, tables: string[]): Promise<Catalog> {
  const wanted = namedTables(tables);
  const hidden = HIDDEN_SQLSERVER.map((name) => `N'${name}'`).join(", ");
  const filter = wanted.length > 0 ? `AND t.TABLE_SCHEMA + N'.' + t.TABLE_NAME IN (${wanted.map((name) => `N'${name}'`).join(", ")})` : "";
  return await withSqlServer(target, BUDGET_MS, async (conn) => {
    const [tableRows] = await conn.query(`
      SELECT TOP (${MAX_CATALOG_TABLES}) t.TABLE_SCHEMA AS table_schema, t.TABLE_NAME AS table_name,
             CASE WHEN t.TABLE_TYPE = N'VIEW' THEN N'view' ELSE N'table' END AS kind
      FROM INFORMATION_SCHEMA.TABLES t
      WHERE t.TABLE_TYPE IN (N'BASE TABLE', N'VIEW') AND t.TABLE_SCHEMA NOT IN (${hidden}) ${filter}
      ORDER BY t.TABLE_SCHEMA, t.TABLE_NAME
    `);
    const [columnRows] = await conn.query(`
      SELECT c.TABLE_SCHEMA AS table_schema, c.TABLE_NAME AS table_name, c.COLUMN_NAME AS column_name,
             c.DATA_TYPE AS data_type, c.IS_NULLABLE AS is_nullable,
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
      WHERE t.TABLE_TYPE IN (N'BASE TABLE', N'VIEW') AND c.TABLE_SCHEMA NOT IN (${hidden}) ${filter}
      ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME, c.ORDINAL_POSITION
    `);
    const [fkRows] = await conn.query(`
      SELECT fk.TABLE_SCHEMA AS from_schema, fk.TABLE_NAME AS from_table, fk.COLUMN_NAME AS from_column,
             pk.TABLE_SCHEMA AS to_schema, pk.TABLE_NAME AS to_table, pk.COLUMN_NAME AS to_column
      FROM INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS rc
      JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE fk
        ON fk.CONSTRAINT_SCHEMA = rc.CONSTRAINT_SCHEMA AND fk.CONSTRAINT_NAME = rc.CONSTRAINT_NAME
      JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE pk
        ON pk.CONSTRAINT_SCHEMA = rc.UNIQUE_CONSTRAINT_SCHEMA AND pk.CONSTRAINT_NAME = rc.UNIQUE_CONSTRAINT_NAME
       AND pk.ORDINAL_POSITION = fk.ORDINAL_POSITION
      WHERE fk.TABLE_SCHEMA NOT IN (${hidden})
    `);
    const byName = new Map<string, CatalogTable>();
    for (const row of tableRows) {
      const schema = field(row, "table_schema");
      const name = field(row, "table_name");
      if (!IDENT.test(schema) || !IDENT.test(name)) continue;
      byName.set(`${schema}.${name}`, {
        name: `${schema}.${name}`,
        kind: field(row, "kind") === "view" ? "view" : "table",
        comment: "",
        primary_key: [],
        unique: [],
        checks: [],
        columns: [],
      });
    }
    for (const row of columnRows) {
      const table = byName.get(`${field(row, "table_schema")}.${field(row, "table_name")}`);
      const column = field(row, "column_name");
      if (!table || table.columns.length >= MAX_COLUMNS || !IDENT.test(column)) continue;
      const pk = field(row, "is_pk") === "1" || Number(row.is_pk ?? row.IS_PK) === 1;
      if (pk) table.primary_key.push(column);
      table.columns.push({
        name: column,
        type: field(row, "data_type"),
        kind: mapSqlServerType(field(row, "data_type")),
        nullable: !["NO", "0", "FALSE"].includes(field(row, "is_nullable").toUpperCase()),
        default: null,
        is_primary_key: pk,
        comment: "",
        enum_values: null,
      });
    }
    const foreignKeys: CatalogForeignKey[] = [];
    for (const row of fkRows) {
      const from = `${field(row, "from_schema")}.${field(row, "from_table")}`;
      const to = `${field(row, "to_schema")}.${field(row, "to_table")}`;
      if (!byName.has(from) || !byName.has(to)) continue;
      foreignKeys.push({ from, from_columns: [field(row, "from_column")], to, to_columns: [field(row, "to_column")], on_delete: "a" });
    }
    return { tables: [...byName.values()].filter((table) => table.columns.length > 0), foreignKeys };
  });
}

async function readSqlite(target: Target, tables: string[]): Promise<Catalog> {
  const wanted = new Set(namedTables(tables).map((name) => name.toLowerCase()));
  return await withSqlite(target, async (conn) => {
    const [listed] = conn.query("SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name");
    const out: CatalogTable[] = [];
    const foreignKeys: CatalogForeignKey[] = [];
    for (const item of listed) {
      if (out.length >= MAX_CATALOG_TABLES) break;
      const name = field(item, "name");
      if (!IDENT.test(name)) continue;
      const id = `${target.settings.schema}.${name}`;
      const aliases = [id.toLowerCase(), `main.${name}`.toLowerCase()];
      if (wanted.size > 0 && !aliases.some((item) => wanted.has(item))) continue;
      const [columns] = conn.query(`SELECT name, type, [notnull], pk FROM pragma_table_info('${name}')`);
      const table: CatalogTable = { name: id, kind: field(item, "type") === "view" ? "view" : "table", comment: "", primary_key: [], unique: [], checks: [], columns: [] };
      for (const column of columns) {
        if (table.columns.length >= MAX_COLUMNS) break;
        const columnName = field(column, "name");
        if (!IDENT.test(columnName)) continue;
        const pk = field(column, "pk") !== "0" && field(column, "pk") !== "";
        if (pk) table.primary_key.push(columnName);
        table.columns.push({
          name: columnName,
          type: field(column, "type") || "text",
          kind: mapSqliteType(field(column, "type")),
          nullable: field(column, "notnull") !== "1",
          default: null,
          is_primary_key: pk,
          comment: "",
          enum_values: null,
        });
      }
      if (table.columns.length === 0) continue;
      out.push(table);
      if (table.kind !== "table") continue;
      const [fks] = conn.query(`SELECT [table], [from], [to] FROM pragma_foreign_key_list('${name}')`);
      for (const fk of fks) {
        const targetName = field(fk, "table");
        const fromColumn = field(fk, "from");
        const toColumn = field(fk, "to");
        if (!IDENT.test(targetName) || !IDENT.test(fromColumn) || !IDENT.test(toColumn)) continue;
        foreignKeys.push({ from: id, from_columns: [fromColumn], to: `${target.settings.schema}.${targetName}`, to_columns: [toColumn], on_delete: "a" });
      }
    }
    const ids = new Set(out.map((table) => table.name));
    return { tables: out, foreignKeys: foreignKeys.filter((key) => ids.has(key.from) && ids.has(key.to)) };
  });
}

/** Every visible table (up to 200), or only `tables` (schema.table names). */
export async function readCatalog(target: Target, tables: string[] = []): Promise<Catalog> {
  if (target.settings.engine === "postgres") return await readPostgres(target, tables);
  if (target.settings.engine === "sqlserver") return await readSqlServer(target, tables);
  if (target.settings.engine === "sqlite") return await readSqlite(target, tables);
  return await readMysql(target, tables);
}
