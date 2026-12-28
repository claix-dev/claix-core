// Optional doctor warning: DELETE on a table whose inbound foreign keys have no
// supporting index prefix. Pure: only the injected READ ONLY query is used.
import type { DoctorDialect, DoctorFinding, DoctorGuardPolicy, DoctorQuery } from "./types.ts";

const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;

type Fk = { schema: string; table: string; columns: string[] };

function splitName(qualified: string, defaultSchema: string): { schema: string; table: string } {
  const dot = qualified.indexOf(".");
  if (dot < 0) return { schema: defaultSchema, table: qualified };
  return { schema: qualified.slice(0, dot), table: qualified.slice(dot + 1) };
}

function ident(name: string): string | null {
  return IDENT.test(name) ? name : null;
}

function quote(dialect: DoctorDialect, name: string): string {
  if (dialect === "sqlserver") return `[${name.replace(/]/g, "]]")}]`;
  if (dialect === "mysql" || dialect === "mariadb") return `\`${name.replace(/`/g, "``")}\``;
  return `"${name.replace(/"/g, '""')}"`;
}

/** SQLite PRAGMA arguments are string literals, not quoted identifiers. */
function sqliteLit(name: string): string {
  return `'${name.replace(/'/g, "''")}'`;
}

function text(row: Record<string, unknown>, key: string): string {
  const value = row[key] ?? row[key.toUpperCase()] ?? row[key.toLowerCase()];
  return value == null ? "" : String(value);
}

async function rows(query: DoctorQuery, sql: string, params: unknown[] = []) {
  return (await query(sql, params)).rows;
}

function group(found: Record<string, unknown>[]): Fk[] {
  const map = new Map<string, Fk>();
  for (const row of found) {
    const schema = text(row, "schema");
    const table = text(row, "table");
    const col = text(row, "col");
    const cname = text(row, "cname") || `${schema}.${table}`;
    if (!table || !col) continue;
    const key = `${schema}.${table}.${cname}`;
    const current = map.get(key) ?? { schema, table, columns: [] };
    if (!current.columns.includes(col)) current.columns.push(col);
    map.set(key, current);
  }
  return [...map.values()];
}

function covered(indexes: string[][], needed: string[]): boolean {
  const want = needed.map((name) => name.toLowerCase());
  return indexes.some((columns) => want.every((name, index) => columns[index]?.toLowerCase() === name));
}

async function inbound(query: DoctorQuery, dialect: DoctorDialect, schema: string, table: string): Promise<Fk[]> {
  if (dialect === "postgres") {
    return group(await rows(query, `
      select n.nspname as schema, c.relname as table, fk.conname as cname, a.attname as col
      from pg_constraint fk
      join pg_class c on c.oid = fk.conrelid
      join pg_namespace n on n.oid = c.relnamespace
      join pg_class p on p.oid = fk.confrelid
      join pg_namespace pn on pn.oid = p.relnamespace
      join lateral unnest(fk.conkey) with ordinality as u(attnum, n) on true
      join pg_attribute a on a.attrelid = c.oid and a.attnum = u.attnum
      where fk.contype = 'f' and pn.nspname = $1 and p.relname = $2
      order by n.nspname, c.relname, fk.conname, u.n
    `, [schema, table]));
  }
  if (dialect === "mysql" || dialect === "mariadb") {
    return group(await rows(query, `
      select k.table_schema as \`schema\`, k.table_name as \`table\`, k.constraint_name as cname, k.column_name as col
      from information_schema.key_column_usage k
      where k.referenced_table_schema = ? and k.referenced_table_name = ?
      order by k.table_schema, k.table_name, k.constraint_name, k.ordinal_position
    `, [schema, table]));
  }
  if (dialect === "sqlserver") {
    const s = ident(schema);
    const t = ident(table);
    if (!s || !t) return [];
    return group(await rows(query, `
      select sch.name as [schema], tab.name as [table], fk.name as cname, col.name as col
      from sys.foreign_keys fk
      join sys.foreign_key_columns fkc on fkc.constraint_object_id = fk.object_id
      join sys.tables tab on tab.object_id = fk.parent_object_id
      join sys.schemas sch on sch.schema_id = tab.schema_id
      join sys.columns col on col.object_id = tab.object_id and col.column_id = fkc.parent_column_id
      join sys.tables ref on ref.object_id = fk.referenced_object_id
      join sys.schemas rsch on rsch.schema_id = ref.schema_id
      where rsch.name = N'${s}' and ref.name = N'${t}'
      order by sch.name, tab.name, fk.name, fkc.constraint_column_id
    `));
  }
  const master = await rows(query, "select name from sqlite_master where type = 'table' and name not like 'sqlite_%'");
  const fks: Fk[] = [];
  for (const item of master) {
    const child = text(item, "name");
    if (!ident(child)) continue;
    const list = await rows(query, `select "table" as ref, "from" as col, id as cname, seq as ord from pragma_foreign_key_list(${sqliteLit(child)}) order by id, seq`);
    const grouped = new Map<string, Fk>();
    for (const row of list) {
      if (text(row, "ref").toLowerCase() !== table.toLowerCase()) continue;
      const id = text(row, "cname");
      const current = grouped.get(id) ?? { schema: "main", table: child, columns: [] };
      current.columns.push(text(row, "col"));
      grouped.set(id, current);
    }
    fks.push(...grouped.values());
  }
  return fks;
}

async function indexesOf(query: DoctorQuery, dialect: DoctorDialect, schema: string, table: string): Promise<string[][]> {
  if (dialect === "postgres") {
    const found = await rows(query, `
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
    return groupIndexes(found);
  }
  if (dialect === "mysql" || dialect === "mariadb") {
    return groupIndexes(await rows(query, `
      select index_name as idx, column_name as col
      from information_schema.statistics
      where table_schema = ? and table_name = ?
      order by index_name, seq_in_index
    `, [schema, table]));
  }
  if (dialect === "sqlserver") {
    const s = ident(schema);
    const t = ident(table);
    if (!s || !t) return [];
    return groupIndexes(await rows(query, `
      select i.name as idx, c.name as col
      from sys.indexes i
      join sys.tables t on t.object_id = i.object_id
      join sys.schemas s on s.schema_id = t.schema_id
      join sys.index_columns ic on ic.object_id = i.object_id and ic.index_id = i.index_id
      join sys.columns c on c.object_id = t.object_id and c.column_id = ic.column_id
      where s.name = N'${s}' and t.name = N'${t}' and i.is_disabled = 0 and ic.is_included_column = 0 and ic.key_ordinal > 0
      order by i.name, ic.key_ordinal
    `));
  }
  const list = await rows(query, `select name as idx from pragma_index_list(${sqliteLit(table)})`);
  const indexes: string[][] = [];
  const pk = await rows(query, `select name as col from pragma_table_info(${sqliteLit(table)}) where pk > 0 order by pk`);
  if (pk.length) indexes.push(pk.map((row) => text(row, "col")));
  for (const item of list) {
    const name = text(item, "idx");
    if (!ident(name) && !/^[A-Za-z0-9_]+$/.test(name)) continue;
    const cols = await rows(query, `select name as col from pragma_index_info(${sqliteLit(name)}) order by seqno`);
    indexes.push(cols.map((row) => text(row, "col")).filter(Boolean));
  }
  return indexes;
}

function groupIndexes(found: Record<string, unknown>[]): string[][] {
  const map = new Map<string, string[]>();
  for (const row of found) {
    const name = text(row, "idx");
    const col = text(row, "col");
    if (!name || !col) continue;
    const list = map.get(name) ?? [];
    list.push(col);
    map.set(name, list);
  }
  return [...map.values()];
}

export type UnindexedInboundFk = { schema: string; table: string; columns: string[]; parentSchema: string; parentTable: string };

/** Inbound foreign keys of one parent table whose child columns have no prefix index. */
export async function unindexedInboundFks(
  query: DoctorQuery,
  dialect: DoctorDialect,
  schema: string,
  table: string,
): Promise<UnindexedInboundFk[]> {
  if (!ident(schema) || !ident(table)) return [];
  const missing: UnindexedInboundFk[] = [];
  const fks = await inbound(query, dialect, schema, table);
  for (const fk of fks) {
    const indexes = await indexesOf(query, dialect, fk.schema || schema, fk.table);
    if (covered(indexes, fk.columns)) continue;
    missing.push({ schema: fk.schema || schema, table: fk.table, columns: fk.columns, parentSchema: schema, parentTable: table });
  }
  return missing;
}

export async function unindexedFkWarnings(
  query: DoctorQuery,
  dialect: DoctorDialect,
  defaultSchema: string,
  guards: DoctorGuardPolicy[],
): Promise<DoctorFinding[]> {
  const findings: DoctorFinding[] = [];
  const seen = new Set<string>();
  for (const guard of guards) {
    if (guard.operation !== "delete") continue;
    for (const name of guard.tables) {
      if (name === "*") continue;
      const { schema, table } = splitName(name, defaultSchema);
      const key = `${schema}.${table}`.toLowerCase();
      if (seen.has(key) || !ident(schema) || !ident(table)) continue;
      seen.add(key);
      try {
        const fks = await inbound(query, dialect, schema, table);
        for (const fk of fks) {
          const indexes = await indexesOf(query, dialect, fk.schema || schema, fk.table);
          if (covered(indexes, fk.columns)) continue;
          const label = `${fk.table}.${fk.columns.join(",")}`;
          const cols = fk.columns.map((column) => quote(dialect, column)).join(", ");
          const create = dialect === "sqlserver"
            ? `CREATE INDEX ix_${fk.table}_${fk.columns.join("_")} ON ${quote(dialect, fk.schema || "dbo")}.${quote(dialect, fk.table)} (${cols});`
            : `CREATE INDEX ix_${fk.table}_${fk.columns.join("_")} ON ${quote(dialect, fk.table)} (${cols});`;
          findings.push({
            code: "unindexed_inbound_fk",
            severity: "warn",
            category: "guard",
            target: { schema: fk.schema, table: fk.table, column: fk.columns[0], policy_id: guard.id },
            message: `DELETE on ${schema}.${table} is allowed, but inbound foreign key ${label} has no supporting index. Add ${create}`,
            remediation_sql: [`-- Optional hardening: ${create}`],
          });
        }
      } catch {
        // Missing catalog visibility is not a privilege error for a SELECT-only role.
      }
    }
  }
  return findings;
}
