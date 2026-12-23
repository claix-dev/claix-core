// SQL Server. The Core driver takes query(sql) with no bound parameters, so literals are escaped.
import type { CatalogSnapshot, IntrospectDialectDriver, IntrospectInput, IntrospectQuery, RawTable } from "../types.ts";
import { nlit, text, truthy, wantedTable } from "./sql.ts";

const INTERNAL = new Set(["sys", "information_schema", "guest", "cdc"]);

async function rows(query: IntrospectQuery, sql: string) {
  return (await query(sql)).rows;
}

async function read(query: IntrospectQuery, input: IntrospectInput): Promise<CatalogSnapshot> {
  const who = (await rows(query, "select DB_NAME() as d, SCHEMA_NAME() as s"))[0] ?? {};
  const database = text(who.d);
  const defaultSchema = text(who.s) || "dbo";
  const includeViews = input.options?.includeViews !== false;
  const schemaFilter = input.options?.schemas?.length
    ? `s.name in (${input.options.schemas.map(nlit).join(", ")})`
    : `s.name not in (${[...INTERNAL].map(nlit).join(", ")})`;
  const found = await rows(query,
    "select s.name as s, o.name as name, o.kind as kind from (" +
    "select schema_id, name, 'table' as kind from sys.tables union all select schema_id, name, 'view' as kind from sys.views" +
    ") o join sys.schemas s on s.schema_id = o.schema_id " +
    `where ${schemaFilter} and HAS_PERMS_BY_NAME(QUOTENAME(s.name) + N'.' + QUOTENAME(o.name), N'OBJECT', N'SELECT') = 1 ` +
    "order by s.name, o.name");
  const tables: RawTable[] = [];
  for (const item of found) {
    const schema = text(item.s);
    const name = text(item.name);
    const kind = text(item.kind) === "view" ? "view" : "table";
    if (kind === "view" && !includeViews) continue;
    if (!wantedTable(schema, name, input.options?.tables)) continue;
    tables.push(await describe(query, schema, name, kind));
  }
  return { database, defaultSchema, tables };
}

async function describe(query: IntrospectQuery, schema: string, name: string, kind: "table" | "view"): Promise<RawTable> {
  const object = `OBJECT_ID(${nlit(`[${schema.replace(/]/g, "]]")}].[${name.replace(/]/g, "]]")}]`)})`;
  const cols = await rows(query,
    `select c.name as name, t.name as data_type, c.is_nullable as nullable, c.is_identity as [identity], c.is_computed as computed, c.default_object_id as def ` +
    `from sys.columns c join sys.types t on t.user_type_id = c.user_type_id where c.object_id = ${object} order by c.column_id`);
  const pk = await rows(query,
    `select c.name as name from sys.indexes i join sys.index_columns ic on ic.object_id = i.object_id and ic.index_id = i.index_id ` +
    `join sys.columns c on c.object_id = ic.object_id and c.column_id = ic.column_id where i.object_id = ${object} and i.is_primary_key = 1 order by ic.key_ordinal`);
  const fks = await rows(query,
    `select pc.name as col, OBJECT_SCHEMA_NAME(fk.referenced_object_id) as ref_schema, OBJECT_NAME(fk.referenced_object_id) as ref_table, rc.name as ref_column, fk.delete_referential_action_desc as on_delete ` +
    `from sys.foreign_keys fk join sys.foreign_key_columns fkc on fkc.constraint_object_id = fk.object_id ` +
    `join sys.columns pc on pc.object_id = fkc.parent_object_id and pc.column_id = fkc.parent_column_id ` +
    `join sys.columns rc on rc.object_id = fkc.referenced_object_id and rc.column_id = fkc.referenced_column_id ` +
    `where fk.parent_object_id = ${object} order by fk.name, fkc.constraint_column_id`);
  return {
    schema, name, kind,
    columns: cols.map((row) => ({
      name: text(row.name),
      data_type: text(row.data_type),
      nullable: truthy(row.nullable),
      is_generated: truthy(row.computed),
      is_identity_or_serial: truthy(row.identity),
      has_default: Number(row.def ?? 0) !== 0,
    })),
    primary_key: pk.map((row) => text(row.name)),
    foreign_keys: fks.map((row) => ({
      column: text(row.col),
      ref_schema: text(row.ref_schema),
      ref_table: text(row.ref_table),
      ref_column: text(row.ref_column),
      on_delete: text(row.on_delete),
    })),
  };
}

export const sqlServerIntrospect: IntrospectDialectDriver = { read };
