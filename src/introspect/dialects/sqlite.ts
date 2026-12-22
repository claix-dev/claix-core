// SQLite catalog. PRAGMA table_xinfo and foreign_key_list are read through the injected query.
import type { CatalogSnapshot, IntrospectDialectDriver, IntrospectInput, IntrospectQuery, RawTable } from "../types.ts";
import { ident, text, wantedTable } from "./sql.ts";

async function rows(query: IntrospectQuery, sql: string) {
  return (await query(sql)).rows;
}

async function read(query: IntrospectQuery, input: IntrospectInput): Promise<CatalogSnapshot> {
  const file = text((await rows(query, "select file as f from pragma_database_list where name = 'main'"))[0]?.f) || "main";
  const includeViews = input.options?.includeViews !== false;
  const found = await rows(query, "select name, type from sqlite_master where type in ('table', 'view') and name not like 'sqlite_%' order by name");
  const tables: RawTable[] = [];
  for (const item of found) {
    const name = text(item.name);
    const kind = text(item.type) === "view" ? "view" : "table";
    if (kind === "view" && !includeViews) continue;
    if (!wantedTable("main", name, input.options?.tables)) continue;
    tables.push(await describe(query, name, kind));
  }
  return { database: file, defaultSchema: "main", tables };
}

async function describe(query: IntrospectQuery, name: string, kind: "table" | "view"): Promise<RawTable> {
  const cols = await rows(query, `PRAGMA table_xinfo(${ident(name)})`);
  const visible = cols.filter((row) => Number(row.hidden ?? 0) !== 1);
  const pk = visible.filter((row) => Number(row.pk) > 0).sort((a, b) => Number(a.pk) - Number(b.pk)).map((row) => text(row.name));
  let fks: Record<string, unknown>[] = [];
  try {
    fks = await rows(query, `PRAGMA foreign_key_list(${ident(name)})`);
  } catch {
    fks = [];
  }
  return {
    schema: "main",
    name,
    kind,
    columns: visible.map((row) => ({
      name: text(row.name),
      data_type: text(row.type) || "text",
      nullable: Number(row.notnull ?? 0) === 0,
      is_generated: Number(row.hidden ?? 0) >= 2,
      is_identity_or_serial: false,
      has_default: row.dflt_value !== null && row.dflt_value !== undefined,
    })),
    primary_key: pk,
    foreign_keys: fks.map((row) => ({
      column: text(row.from),
      ref_table: text(row.table),
      ref_column: text(row.to),
      on_delete: text(row.on_delete),
    })),
  };
}

export const sqliteIntrospect: IntrospectDialectDriver = { read };
