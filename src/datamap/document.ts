// data-map.yaml: the same document Cloud stores as a data map version (format_version 1).
// Descriptions help the authoring model; they never grant access to anything.
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { parse } from "yaml";
import { z } from "zod";
import { type Catalog, clipUntrusted } from "../db/catalog.ts";

export const DATA_MAP_FILE = "data-map.yaml";
export const MAX_DATA_MAP_TABLES = 40;

const reviewStatus = z.enum(["suggested", "approved", "rejected"]);

const columnSchema = z.object({
  name: z.string().min(1).max(128),
  type: z.string().min(1).max(160),
  nullable: z.boolean(),
  is_primary_key: z.boolean(),
  description: z.string().max(400),
  description_source: z.enum(["ai", "user"]),
  review_status: reviewStatus,
  enum_values: z.array(z.string().max(80)).max(40).optional(),
  sensitivity_hint: z.enum(["none", "personal", "high"]),
  removed: z.boolean().optional(),
});

const tableSchema = z.object({
  name: z.string().min(3).max(140),
  included: z.boolean(),
  description: z.string().max(500),
  description_source: z.enum(["ai", "user"]),
  review_status: reviewStatus,
  primary_key: z.array(z.string().min(1).max(128)).max(16),
  removed: z.boolean().optional(),
  columns: z.array(columnSchema).min(1).max(80),
});

const relationSchema = z.object({
  id: z.string().min(1).max(220),
  from: z.object({ table: z.string().min(3).max(140), column: z.string().min(1).max(128) }),
  to: z.object({ table: z.string().min(3).max(140), column: z.string().min(1).max(128) }),
  cardinality: z.enum(["many_to_one", "one_to_many", "one_to_one", "many_to_many"]),
  description: z.string().max(400),
  origin: z.enum(["foreign_key", "ai_suggested", "user_created"]),
  review_status: reviewStatus,
});

const glossarySchema = z.object({
  term: z.string().min(1).max(80),
  definition: z.string().max(400),
  source: z.enum(["ai", "user"]),
  review_status: reviewStatus,
});

export const dataMapSchema = z.object({
  format_version: z.literal(1),
  engine: z.enum(["postgresql", "mysql", "mariadb"]),
  schema_hash: z.string().regex(/^[0-9a-f]{64}$/),
  generated_at: z.string().min(10).max(40),
  summary: z.string().max(500),
  tables: z.array(tableSchema).max(MAX_DATA_MAP_TABLES),
  relations: z.array(relationSchema).max(200),
  glossary: z.array(glossarySchema).max(40),
});

export const draftSchema = z.object({
  tables: z.array(z.object({
    name: z.string().max(140),
    description: z.string().max(500).optional(),
    columns: z.array(z.object({
      name: z.string().max(128),
      description: z.string().max(400).optional(),
      sensitivity_hint: z.enum(["none", "personal", "high"]).optional(),
    })).max(80).optional(),
  })).max(20),
  relations: z.array(z.object({
    from_table: z.string().max(140),
    from_column: z.string().max(128),
    to_table: z.string().max(140),
    to_column: z.string().max(128),
    cardinality: z.enum(["many_to_one", "one_to_many", "one_to_one", "many_to_many"]).optional(),
    description: z.string().max(400).optional(),
  })).max(40).optional(),
  glossary: z.array(z.object({ term: z.string().max(80), definition: z.string().max(400) })).max(12).optional(),
});

export type DataMap = z.infer<typeof dataMapSchema>;
export type Draft = z.infer<typeof draftSchema>;
type Relation = DataMap["relations"][number];

/** Order-independent hash of names, types and keys, so a rerun shows whether the schema moved. */
export function schemaHash(catalog: Catalog): string {
  const tables = [...catalog.tables].sort((a, b) => a.name.localeCompare(b.name)).map((table) => ({
    name: table.name,
    primary_key: table.primary_key,
    columns: [...table.columns].sort((a, b) => a.name.localeCompare(b.name)).map((column) => ({
      name: column.name, type: column.type, nullable: column.nullable, is_primary_key: column.is_primary_key,
    })),
  }));
  const foreignKeys = catalog.foreignKeys
    .map((key) => ({ from: key.from, from_columns: key.from_columns, to: key.to, to_columns: key.to_columns }))
    .sort((a, b) => `${a.from}.${a.from_columns}>${a.to}`.localeCompare(`${b.from}.${b.from_columns}>${b.to}`));
  return createHash("sha256").update(JSON.stringify({ tables, foreign_keys: foreignKeys })).digest("hex");
}

/** A description the operator approved or wrote survives regeneration. */
const kept = (item: { description_source: string; review_status: string } | undefined) =>
  !!item && (item.description_source === "user" || item.review_status === "approved");

export function assemble(catalog: Catalog, drafts: Draft[], engine: DataMap["engine"], previous: DataMap | null): DataMap {
  const names = new Set(catalog.tables.map((table) => table.name));
  const drafted = new Map(drafts.flatMap((draft) => draft.tables).map((table) => [table.name, table]));
  const before = new Map((previous?.tables ?? []).map((table) => [table.name, table]));
  const relations: Relation[] = [];
  const fkPairs = new Set<string>();

  for (const key of catalog.foreignKeys) {
    const oneToOne = catalog.tables.some((table) => table.name === key.from && table.unique.some((cols) => cols.join(",") === key.from_columns.join(",")));
    key.from_columns.forEach((fromColumn, index) => {
      const toColumn = key.to_columns[index];
      fkPairs.add(`${key.from}.${fromColumn}>${key.to}.${toColumn}`);
      relations.push({
        id: `foreign_key:${key.from}.${fromColumn}>${key.to}.${toColumn}`,
        from: { table: key.from, column: fromColumn },
        to: { table: key.to, column: toColumn },
        cardinality: oneToOne ? "one_to_one" : "many_to_one",
        description: `${key.from}.${fromColumn} references ${key.to}.${toColumn}`,
        origin: "foreign_key",
        review_status: "approved",
      });
    });
  }
  const keepRelations = (previous?.relations ?? []).filter((item) => item.origin === "user_created" || (item.origin === "ai_suggested" && item.review_status === "approved"));
  for (const relation of keepRelations) {
    if (names.has(relation.from.table) && names.has(relation.to.table) && !relations.some((item) => item.id === relation.id)) relations.push(relation);
  }
  for (const draft of drafts) {
    for (const relation of draft.relations ?? []) {
      if (!names.has(relation.from_table) || !names.has(relation.to_table)) continue;
      if (fkPairs.has(`${relation.from_table}.${relation.from_column}>${relation.to_table}.${relation.to_column}`)) continue;
      const id = `ai_suggested:${relation.from_table}.${relation.from_column}>${relation.to_table}.${relation.to_column}`;
      if (relations.some((item) => item.id === id) || relations.length >= 200) continue;
      relations.push({
        id,
        from: { table: relation.from_table, column: relation.from_column },
        to: { table: relation.to_table, column: relation.to_column },
        cardinality: relation.cardinality ?? "many_to_one",
        description: clipUntrusted(relation.description ?? "Suggested from the column name.", 400),
        origin: "ai_suggested",
        review_status: "suggested",
      });
    }
  }

  const glossary: DataMap["glossary"] = (previous?.glossary ?? []).filter((term) => term.source === "user" || term.review_status === "approved");
  const seen = new Set(glossary.map((term) => term.term.trim().toLowerCase()));
  for (const term of drafts.flatMap((draft) => draft.glossary ?? [])) {
    const key = term.term.trim().toLowerCase();
    if (!key || seen.has(key) || glossary.length >= 40) continue;
    seen.add(key);
    glossary.push({ term: clipUntrusted(term.term, 80), definition: clipUntrusted(term.definition, 400), source: "ai", review_status: "suggested" });
  }

  const tables = catalog.tables.slice(0, MAX_DATA_MAP_TABLES).map((table) => {
    const ai = drafted.get(table.name);
    const old = before.get(table.name);
    const aiColumns = new Map((ai?.columns ?? []).map((column) => [column.name, column]));
    const oldColumns = new Map((old?.columns ?? []).map((column) => [column.name, column]));
    return {
      name: table.name,
      included: old?.included ?? true,
      ...(kept(old)
        ? { description: old!.description, description_source: old!.description_source, review_status: old!.review_status }
        : { description: clipUntrusted(ai?.description ?? table.comment, 500), description_source: "ai" as const, review_status: "suggested" as const }),
      primary_key: table.primary_key.slice(0, 16),
      columns: table.columns.slice(0, 80).map((column) => {
        const hint = aiColumns.get(column.name);
        const prior = oldColumns.get(column.name);
        return {
          name: column.name,
          type: column.type,
          nullable: column.nullable,
          is_primary_key: column.is_primary_key,
          ...(kept(prior)
            ? { description: prior!.description, description_source: prior!.description_source, review_status: prior!.review_status }
            : { description: clipUntrusted(hint?.description ?? column.comment, 400), description_source: "ai" as const, review_status: "suggested" as const }),
          ...(column.enum_values?.length ? { enum_values: column.enum_values.slice(0, 40).map((value) => clipUntrusted(value, 80)) } : {}),
          sensitivity_hint: prior && kept(prior) ? prior.sensitivity_hint : hint?.sensitivity_hint ?? "none",
        };
      }),
    };
  });

  return {
    format_version: 1,
    engine,
    schema_hash: schemaHash(catalog),
    generated_at: new Date().toISOString(),
    summary: `${tables.length} tables and ${relations.length} relations.`,
    tables,
    relations,
    glossary,
  };
}

export type LoadedDataMap = { map: DataMap | null; issue: string | null };

/** The data map in the config folder, if any. A broken file is reported, never fatal. */
export function loadDataMap(configDir: string): LoadedDataMap {
  const file = path.join(configDir, DATA_MAP_FILE);
  if (!existsSync(file)) return { map: null, issue: null };
  try {
    const parsed = dataMapSchema.safeParse(parse(readFileSync(file, "utf8")));
    if (parsed.success) return { map: parsed.data, issue: null };
    return { map: null, issue: `${DATA_MAP_FILE}: ${parsed.error.issues.slice(0, 3).map((item) => `${item.path.join(".")}: ${item.message}`).join("; ")}` };
  } catch (error) {
    return { map: null, issue: `${DATA_MAP_FILE}: ${error instanceof Error ? error.message.slice(0, 200) : "unreadable"}` };
  }
}
