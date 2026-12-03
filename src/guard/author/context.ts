// What the authoring model reads about the database: the live catalog, plus descriptions,
// known values and the glossary from data-map.yaml when there is one.
import { type Catalog, clipUntrusted } from "../../db/catalog.ts";
import type { DataMap } from "../../datamap/document.ts";
import type { ColumnType, PolicySchema, SchemaColumn } from "../policy.ts";

type Column = SchemaColumn & { description?: string; knownValues?: string[] };
type Table = { name: string; description?: string; columns: Column[] };
type ForeignKey = { fromTable: string; fromColumn: string; toTable: string; toColumn: string };

export type SchemaContext = { tables: Table[]; foreignKeys: ForeignKey[]; summary: string; glossary: unknown };

export function buildContext(catalog: Catalog, map: DataMap | null): SchemaContext {
  const described = new Map((map?.tables ?? []).map((table) => [table.name.toLowerCase(), table]));
  const tables: Table[] = catalog.tables.map((table) => {
    const doc = described.get(table.name.toLowerCase());
    const docColumns = new Map((doc?.columns ?? []).map((column) => [column.name, column]));
    const description = doc?.description?.trim() || table.comment;
    return {
      name: table.name,
      ...(description ? { description: clipUntrusted(description, 300) } : {}),
      columns: table.columns.map((column) => {
        const entry = docColumns.get(column.name);
        const text = entry?.description?.trim() || column.comment;
        const values = column.enum_values ?? entry?.enum_values ?? null;
        return {
          name: column.name,
          type: column.kind,
          nullable: column.nullable,
          isPrimaryKey: column.is_primary_key,
          ...(text ? { description: clipUntrusted(text, 240) } : {}),
          ...(values?.length ? { knownValues: values.slice(0, 40).map((value) => clipUntrusted(value, 80)) } : {}),
        };
      }),
    };
  });
  const foreignKeys = catalog.foreignKeys.flatMap((key) => key.from_columns.map((fromColumn, index) => ({
    fromTable: key.from, fromColumn, toTable: key.to, toColumn: key.to_columns[index],
  })));
  const glossary = map?.glossary?.length && JSON.stringify(map.glossary).length <= 6000 ? map.glossary.map(({ term, definition }) => ({ term, definition })) : null;
  return { tables, foreignKeys, summary: clipUntrusted(map?.summary ?? "", 1200), glossary };
}

export function policySchema(context: SchemaContext): PolicySchema {
  return new Map(context.tables.map((table) => [table.name, new Map(table.columns.map((column) => [column.name, column as SchemaColumn]))]));
}

const TYPE_LABEL: Record<ColumnType, string> = {
  string: "text", int: "number(int)", numeric: "number", boolean: "boolean", timestamp: "timestamp", json: "json", array: "array",
};

/** One block per table, foreign keys inline on the column. */
export function renderSchema(context: SchemaContext, only?: Set<string>): string {
  const fkByColumn = new Map(context.foreignKeys.map((fk) => [`${fk.fromTable}.${fk.fromColumn}`, `${fk.toTable}.${fk.toColumn}`]));
  const lines: string[] = [];
  for (const table of context.tables) {
    if (only && !only.has(table.name)) continue;
    lines.push(`TABLE ${table.name}${table.description ? ` -- ${table.description}` : ""}`);
    for (const column of table.columns) {
      const parts = [`  ${column.name} ${TYPE_LABEL[column.type]}`];
      if (column.isPrimaryKey) parts.push("PK");
      parts.push(column.nullable ? "NULL" : "NOT NULL");
      const fk = fkByColumn.get(`${table.name}.${column.name}`);
      if (fk) parts.push(`-> ${fk}`);
      if (column.knownValues?.length) parts.push(`values: ${column.knownValues.join(" | ")}`);
      if (column.description) parts.push(`-- ${column.description}`);
      lines.push(parts.join(" "));
    }
  }
  return lines.join("\n");
}

/** Table names with descriptions and column names, for the table-selection pass on large schemas. */
export function renderTableIndex(context: SchemaContext): string {
  return context.tables
    .map((table) => `${table.name}${table.description ? ` -- ${table.description}` : ""} [${table.columns.map((column) => column.name).join(", ").slice(0, 400)}]`)
    .join("\n");
}

/** Adds the foreign-key neighbours of the picked tables so the joins a policy implies are visible. */
export function withNeighbours(context: SchemaContext, picked: string[]): Set<string> {
  const out = new Set(picked);
  for (const fk of context.foreignKeys) {
    if (picked.includes(fk.fromTable)) out.add(fk.toTable);
    if (picked.includes(fk.toTable)) out.add(fk.fromTable);
  }
  return out;
}
