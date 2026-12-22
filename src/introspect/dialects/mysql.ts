// MySQL 8 and MariaDB. MariaDB is detected with VERSION(). Default schema is DATABASE().
import type { CatalogSnapshot, IntrospectDialectDriver, IntrospectInput, IntrospectQuery, RawTable } from "../types.ts";
import { text, wantedSchema, wantedTable } from "./sql.ts";

async function rows(query: IntrospectQuery, sql: string, params: unknown[] = []) {
  return (await query(sql, params)).rows;
}

const field = (row: Record<string, unknown>, name: string) => row[name] ?? row[name.toUpperCase()];

async function read(query: IntrospectQuery, input: IntrospectInput): Promise<CatalogSnapshot> {
  const version = text((await rows(query, "select version() as v"))[0]?.v);
  void /mariadb/i.test(version);
  const database = text((await rows(query, "select database() as d"))[0]?.d);
  const schemas = input.options?.schemas?.length ? input.options.schemas : [database];
  const includeViews = input.options?.includeViews !== false;
  const tables: RawTable[] = [];
  for (const schema of schemas) {
    if (!wantedSchema(schema, schemas, schemas)) continue;
    const found = await rows(query,
      "select table_name as name, table_type as kind from information_schema.tables where table_schema = ? and table_type in ('BASE TABLE', 'VIEW') order by table_name",
      [schema]);
    for (const item of found) {
      const kind = /view/i.test(text(field(item, "kind"))) ? "view" : "table";
      if (kind === "view" && !includeViews) continue;
      const name = text(field(item, "name"));
      if (!wantedTable(schema, name, input.options?.tables)) continue;
      tables.push(await describe(query, schema, name, kind));
    }
  }
  return { database, defaultSchema: database, tables };
}

async function describe(query: IntrospectQuery, schema: string, name: string, kind: "table" | "view"): Promise<RawTable> {
  const cols = await rows(query,
    "select column_name, column_type, is_nullable, extra, column_default from information_schema.columns where table_schema = ? and table_name = ? order by ordinal_position",
    [schema, name]);
  const pk = await rows(query,
    "select column_name from information_schema.key_column_usage where table_schema = ? and table_name = ? and constraint_name = 'PRIMARY' order by ordinal_position",
    [schema, name]);
  const fks = await rows(query,
    "select k.column_name as col, k.referenced_table_schema as ref_schema, k.referenced_table_name as ref_table, k.referenced_column_name as ref_column, r.delete_rule as on_delete " +
    "from information_schema.key_column_usage k join information_schema.referential_constraints r " +
    "on r.constraint_schema = k.constraint_schema and r.constraint_name = k.constraint_name " +
    "where k.table_schema = ? and k.table_name = ? and k.referenced_table_name is not null order by k.constraint_name, k.ordinal_position",
    [schema, name]);
  return {
    schema, name, kind,
    columns: cols.map((row) => {
      const extra = text(field(row, "extra")).toLowerCase();
      const fallback = field(row, "column_default");
      return {
        name: text(field(row, "column_name")),
        data_type: text(field(row, "column_type")),
        nullable: text(field(row, "is_nullable")).toUpperCase() === "YES",
        is_generated: extra.includes("generated") && !extra.includes("default_generated"),
        is_identity_or_serial: extra.includes("auto_increment"),
        has_default: fallback !== null && fallback !== undefined && text(fallback) !== "",
      };
    }),
    primary_key: pk.map((row) => text(field(row, "column_name"))),
    foreign_keys: fks.map((row) => ({
      column: text(field(row, "col")),
      ref_schema: text(field(row, "ref_schema")),
      ref_table: text(field(row, "ref_table")),
      ref_column: text(field(row, "ref_column")),
      on_delete: text(field(row, "on_delete")),
    })),
  };
}

export const mysqlIntrospect: IntrospectDialectDriver = { read };
