import type { Session } from "../session.ts";
import type { Dialect } from "../types.ts";
import { qualifyTable } from "./sql.ts";

export type IndexCatalog = {
  indexes: string[][];
  tableRows: number | null;
};

export type InboundFk = {
  schema: string;
  table: string;
  columns: string[];
  referenced: string[];
};

type CacheEntry = {
  at: number;
  indexes?: IndexCatalog;
  fks?: InboundFk[];
};

const cache = new Map<string, CacheEntry>();
const TTL_MS = 15_000;

function cacheKey(targetKey: string | null | undefined, dialect: Dialect, schema: string, table: string): string | null {
  return targetKey ? `${targetKey}\u0000${dialect}:${schema}.${table}` : null;
}

export function clearPlanCatalogCache() {
  cache.clear();
}

async function readAll(session: Session, sql: string, params: unknown[]): Promise<Record<string, unknown>[]> {
  if (session.planRead) return await session.planRead(sql, params);
  if (session.rollbackRead) return await session.rollbackRead(sql, params);
  return [await session.run(sql, params)];
}

function text(value: unknown): string {
  return value == null ? "" : String(value);
}

function num(value: unknown): number | null {
  if (value == null || value === "") return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

function fresh(entry: CacheEntry | undefined): entry is CacheEntry {
  return !!entry && Date.now() - entry.at < TTL_MS;
}

export async function readIndexCatalog(
  session: Session,
  dialect: Dialect,
  schema: string,
  table: string,
  targetKey?: string | null,
): Promise<IndexCatalog> {
  const key = cacheKey(targetKey, dialect, schema, table);
  const hit = key ? cache.get(key) : undefined;
  if (fresh(hit) && hit.indexes) return hit.indexes;
  const indexes = dialect === "postgres" ? await pgIndexes(session, schema, table)
    : dialect === "mysql" ? await mysqlIndexes(session, schema, table)
      : dialect === "sqlserver" ? await mssqlIndexes(session, schema, table)
        : await sqliteIndexes(session, table);
  const tableRows = dialect === "postgres" ? await pgRows(session, schema, table)
    : dialect === "mysql" ? await mysqlRows(session, schema, table)
      : dialect === "sqlserver" ? await mssqlRows(session, schema, table)
        : null;
  const value = { indexes, tableRows };
  if (key) cache.set(key, { at: Date.now(), indexes: value, fks: fresh(hit) ? hit.fks : undefined });
  return value;
}

export async function readInboundFks(
  session: Session,
  dialect: Dialect,
  schema: string,
  table: string,
  targetKey?: string | null,
): Promise<InboundFk[]> {
  const key = cacheKey(targetKey, dialect, schema, table);
  const hit = key ? cache.get(key) : undefined;
  if (fresh(hit) && hit.fks) return hit.fks;
  const fks = dialect === "postgres" ? await pgFks(session, schema, table)
    : dialect === "mysql" ? await mysqlFks(session, schema, table)
      : dialect === "sqlserver" ? await mssqlFks(session, schema, table)
        : await sqliteFks(session, table);
  if (key) cache.set(key, { at: Date.now(), indexes: fresh(hit) ? hit.indexes : undefined, fks });
  return fks;
}

/** Bounded size probe: stops after `limit` rows so a 50M-row table stays O(limit). */
export async function probeTableRows(
  session: Session,
  dialect: Dialect,
  schema: string,
  table: string,
  limit: number,
): Promise<number | null> {
  const cap = Math.trunc(limit);
  if (!Number.isSafeInteger(cap) || cap < 1 || cap > 1_000_000_000) return null;
  const target = qualifyTable(schema, table, dialect);
  const sql = dialect === "sqlserver"
    ? `select count(*) as n from (select top (${cap}) 1 as one from ${target}) as _probe`
    : `select count(*) as n from (select 1 from ${target} limit ${cap}) as _probe`;
  const row = await session.run(sql, []);
  return num(row.n ?? row.N);
}

async function pgIndexes(session: Session, schema: string, table: string): Promise<string[][]> {
  const rows = await readAll(session, `
    select i.relname as idx, a.attname as col, x.n as ord
    from pg_index xnd
    join pg_class t on t.oid = xnd.indrelid
    join pg_namespace n on n.oid = t.relnamespace
    join pg_class i on i.oid = xnd.indexrelid
    join lateral unnest(xnd.indkey) with ordinality as x(attnum, n) on true
    join pg_attribute a on a.attrelid = t.oid and a.attnum = x.attnum
    where n.nspname = $1 and t.relname = $2 and xnd.indisvalid and x.n <= xnd.indnkeyatts
    order by i.relname, x.n
  `, [schema, table]);
  return groupIndexes(rows, "idx", "col");
}

async function pgRows(session: Session, schema: string, table: string): Promise<number | null> {
  const row = await session.run(`
    select c.reltuples::bigint as n
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = $1 and c.relname = $2
  `, [schema, table]);
  const n = num(row.n);
  return n == null || n < 0 ? null : n;
}

async function pgFks(session: Session, schema: string, table: string): Promise<InboundFk[]> {
  const rows = await readAll(session, `
    select n.nspname as schema, c.relname as table, fk.conname as cname, a.attname as col, af.attname as ref, u.n as ord
    from pg_constraint fk
    join pg_class c on c.oid = fk.conrelid
    join pg_namespace n on n.oid = c.relnamespace
    join pg_class p on p.oid = fk.confrelid
    join pg_namespace pn on pn.oid = p.relnamespace
    join lateral unnest(fk.conkey, fk.confkey) with ordinality as u(conkey, confkey, n) on true
    join pg_attribute a on a.attrelid = c.oid and a.attnum = u.conkey
    join pg_attribute af on af.attrelid = p.oid and af.attnum = u.confkey
    where fk.contype = 'f' and pn.nspname = $1 and p.relname = $2
    order by n.nspname, c.relname, fk.conname, u.n
  `, [schema, table]);
  return groupFks(rows);
}

async function mysqlIndexes(session: Session, schema: string, table: string): Promise<string[][]> {
  const rows = await readAll(session, `
    select index_name as idx, column_name as col, seq_in_index as ord
    from information_schema.statistics
    where table_schema = ? and table_name = ?
    order by index_name, seq_in_index
  `, [schema, table]);
  return groupIndexes(rows, "idx", "col");
}

async function mysqlRows(session: Session, schema: string, table: string): Promise<number | null> {
  const row = await session.run(`
    select table_rows as n from information_schema.tables
    where table_schema = ? and table_name = ?
  `, [schema, table]);
  return num(row.n);
}

async function mysqlFks(session: Session, schema: string, table: string): Promise<InboundFk[]> {
  const rows = await readAll(session, `
    select k.table_schema as \`schema\`, k.table_name as \`table\`, k.column_name as col,
           k.constraint_name as cname, k.referenced_column_name as ref, k.ordinal_position as ord
    from information_schema.key_column_usage k
    where k.referenced_table_schema = ? and k.referenced_table_name = ?
    order by k.table_schema, k.table_name, k.constraint_name, k.ordinal_position
  `, [schema, table]);
  return groupFks(rows);
}

async function mssqlIndexes(session: Session, schema: string, table: string): Promise<string[][]> {
  const rows = await readAll(session, `
    select i.name as idx, c.name as col, ic.key_ordinal as ord
    from sys.indexes i
    join sys.tables t on t.object_id = i.object_id
    join sys.schemas s on s.schema_id = t.schema_id
    join sys.index_columns ic on ic.object_id = i.object_id and ic.index_id = i.index_id
    join sys.columns c on c.object_id = t.object_id and c.column_id = ic.column_id
    where s.name = ? and t.name = ? and i.is_disabled = 0 and i.type > 0 and ic.is_included_column = 0 and ic.key_ordinal > 0
    order by i.name, ic.key_ordinal
  `, [schema, table]);
  return groupIndexes(rows, "idx", "col");
}

async function mssqlRows(session: Session, schema: string, table: string): Promise<number | null> {
  try {
    const row = await session.run(`
      select sum(p.row_count) as n
      from sys.dm_db_partition_stats p
      join sys.tables t on t.object_id = p.object_id
      join sys.schemas s on s.schema_id = t.schema_id
      where s.name = ? and t.name = ? and p.index_id in (0, 1)
    `, [schema, table]);
    return num(row.n);
  } catch {
    // SELECT-only roles often lack VIEW DATABASE STATE; COUNT(*) stays available.
    return null;
  }
}

async function mssqlFks(session: Session, schema: string, table: string): Promise<InboundFk[]> {
  const rows = await readAll(session, `
    select sch.name as [schema], tab.name as [table], fk.name as cname, col.name as col, refcol.name as ref, fkc.constraint_column_id as ord
    from sys.foreign_keys fk
    join sys.foreign_key_columns fkc on fkc.constraint_object_id = fk.object_id
    join sys.tables tab on tab.object_id = fk.parent_object_id
    join sys.schemas sch on sch.schema_id = tab.schema_id
    join sys.columns col on col.object_id = tab.object_id and col.column_id = fkc.parent_column_id
    join sys.tables ref on ref.object_id = fk.referenced_object_id
    join sys.schemas rsch on rsch.schema_id = ref.schema_id
    join sys.columns refcol on refcol.object_id = ref.object_id and refcol.column_id = fkc.referenced_column_id
    where rsch.name = ? and ref.name = ?
    order by sch.name, tab.name, fk.name, fkc.constraint_column_id
  `, [schema, table]);
  return groupFks(rows);
}

async function sqliteIndexes(session: Session, table: string): Promise<string[][]> {
  const list = await readAll(session, `select name as idx from pragma_index_list(?)`, [table]);
  const indexes: string[][] = [];
  const pk = await readAll(session, `select name as col from pragma_table_info(?) where pk > 0 order by pk`, [table]);
  if (pk.length > 0) indexes.push(pk.map((row) => text(row.col)));
  for (const item of list) {
    const name = text(item.idx);
    if (!name) continue;
    const cols = await readAll(session, `select name as col from pragma_index_info(?) order by seqno`, [name]);
    indexes.push(cols.map((row) => text(row.col)).filter(Boolean));
  }
  return indexes;
}

async function sqliteFks(session: Session, table: string): Promise<InboundFk[]> {
  const master = await readAll(session, `select name from sqlite_master where type = 'table' and name not like 'sqlite_%'`, []);
  const fks: InboundFk[] = [];
  for (const item of master) {
    const child = text(item.name);
    const rows = await readAll(session, `select "table" as ref, "from" as col, "to" as refcol, id as fk_id, seq as ord from pragma_foreign_key_list(?) order by id, seq`, [child]);
    const grouped = new Map<string, InboundFk>();
    for (const row of rows) {
      if (text(row.ref).toLowerCase() !== table.toLowerCase()) continue;
      const id = text(row.fk_id);
      const current = grouped.get(id) ?? { schema: "main", table: child, columns: [], referenced: [] };
      current.columns.push(text(row.col));
      current.referenced.push(text(row.refcol) || "rowid");
      grouped.set(id, current);
    }
    fks.push(...grouped.values());
  }
  return fks;
}

function groupIndexes(rows: Record<string, unknown>[], idx: string, col: string): string[][] {
  const map = new Map<string, string[]>();
  for (const row of rows) {
    const name = text(row[idx] ?? row[idx.toUpperCase()]);
    const column = text(row[col] ?? row[col.toUpperCase()]);
    if (!name || !column) continue;
    const list = map.get(name) ?? [];
    list.push(column);
    map.set(name, list);
  }
  return [...map.values()];
}

function groupFks(rows: Record<string, unknown>[]): InboundFk[] {
  const map = new Map<string, InboundFk>();
  for (const row of rows) {
    const schema = text(row.schema ?? row.SCHEMA);
    const table = text(row.table ?? row.TABLE);
    const col = text(row.col ?? row.COL);
    const ref = text(row.ref ?? row.REF);
    if (!table || !col) continue;
    const groupKey = `${schema}.${table}.${text(row.cname ?? row.CNAME)}`;
    const current = map.get(groupKey) ?? { schema, table, columns: [], referenced: [] };
    if (!current.columns.includes(col)) current.columns.push(col);
    if (ref && !current.referenced.includes(ref)) current.referenced.push(ref);
    map.set(groupKey, current);
  }
  return [...map.values()];
}
