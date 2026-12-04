// routes/<name>.yaml. Field names follow the portable route schema (tables / RouteColumn,
// fixed_sql, fixed_variables, trigger_questions). Hand-written files may shorten a
// column to its name; types then come from the live catalog at query time.
import { z } from "zod";
import { parseFixedSelect } from "../retrieve/fixed-sql.ts";
import type { ConfigDocument, ConfigIssue } from "./files.ts";

export type RouteColumn = {
  name: string;
  type: string | null;
  description: string;
  nullable: boolean | null;
  enumValues: string[];
};

export type RouteTable = { name: string; description: string; columns: RouteColumn[] };

export type RouteConfig = {
  name: string;
  file: string;
  kind: "open" | "fixed";
  description: string;
  rules: string;
  tables: RouteTable[];
  fixedSql: string;
  variables: { name: string; description: string }[];
  triggerQuestions: string[];
};

const IDENT = /^[A-Za-z_][A-Za-z0-9_$]{0,62}$/;
const TABLE = /^[A-Za-z_][A-Za-z0-9_$]{0,62}(?:\.[A-Za-z_][A-Za-z0-9_$]{0,62})?$/;
const VARIABLE = /^[a-z][a-z0-9_]{0,63}$/;

const columnSchema = z.union([
  z.string().regex(IDENT, "column names are plain SQL identifiers"),
  z.object({
    name: z.string().regex(IDENT, "column names are plain SQL identifiers"),
    type: z.string().max(160).optional(),
    nullable: z.boolean().optional(),
    is_primary_key: z.boolean().optional(),
    description: z.string().max(400).optional(),
    enum_values: z.array(z.string().max(80)).max(40).optional(),
    sensitivity_hint: z.enum(["none", "personal", "high"]).optional(),
  }).strict(),
]);

const tableSchema = z.object({
  name: z.string().regex(TABLE, "write tables as schema.table or table"),
  description: z.string().max(500).optional(),
  columns: z.array(columnSchema).min(1).max(200),
}).strict();

const routeSchema = z.object({
  schema_version: z.literal(1).optional(),
  kind: z.enum(["open", "fixed"]).optional(),
  description: z.string().trim().max(300).optional(),
  rules: z.string().max(20_000).optional(),
  tables: z.array(tableSchema).max(30).optional(),
  fixed_sql: z.string().max(50_000).optional(),
  fixed_variables: z.array(z.union([
    z.string().regex(VARIABLE),
    z.object({ name: z.string().regex(VARIABLE), description: z.string().max(240).optional(), type: z.string().max(40).optional() }).strict(),
  ])).max(30).optional(),
  trigger_questions: z.array(z.string().trim().min(1).max(400)).max(40).optional(),
}).strict();

function zodIssue(error: z.ZodError): string {
  return error.issues.slice(0, 4).map((item) => `${item.path.join(".") || "document"}: ${item.message}`).join("; ");
}

const qualify = (name: string, schema: string) => name.includes(".") ? name : `${schema}.${name}`;

export function loadRoutes(documents: ConfigDocument[], issues: ConfigIssue[], defaultSchema: string): RouteConfig[] {
  const routes: RouteConfig[] = [];
  for (const doc of documents) {
    const parsed = routeSchema.safeParse(doc.data);
    if (!parsed.success) {
      issues.push({ file: doc.file, message: zodIssue(parsed.error) });
      continue;
    }
    const raw = parsed.data;
    const kind = raw.kind ?? (raw.fixed_sql ? "fixed" : "open");
    const problems: string[] = [];
    const tables: RouteTable[] = (raw.tables ?? []).map((table) => ({
      name: qualify(table.name, defaultSchema),
      description: table.description ?? "",
      columns: table.columns.map((column) => typeof column === "string"
        ? { name: column, type: null, description: "", nullable: null, enumValues: [] }
        : { name: column.name, type: column.type ?? null, description: column.description ?? "", nullable: column.nullable ?? null, enumValues: column.enum_values ?? [] }),
    }));
    const seen = new Set<string>();
    for (const table of tables) {
      const key = table.name.toLowerCase();
      if (seen.has(key)) problems.push(`table ${table.name} is listed twice.`);
      seen.add(key);
      const names = new Set<string>();
      for (const column of table.columns) {
        if (names.has(column.name.toLowerCase())) problems.push(`column ${table.name}.${column.name} is listed twice.`);
        names.add(column.name.toLowerCase());
      }
    }
    const variables = (raw.fixed_variables ?? []).map((item) => typeof item === "string"
      ? { name: item, description: "" }
      : { name: item.name, description: item.description ?? "" });
    const fixedSql = raw.fixed_sql?.trim() ?? "";

    if (kind === "open") {
      if (tables.length === 0) problems.push("an open route needs tables with the columns the agent may read.");
      if (fixedSql) problems.push("fixed_sql is only used by kind: fixed.");
    } else {
      if (!fixedSql) problems.push("a fixed route needs fixed_sql.");
      else {
        const check = parseFixedSelect(fixedSql);
        if (!check.ok) problems.push(`fixed_sql: ${check.message}`);
        else {
          const declared = new Set(variables.map((item) => item.name));
          const undeclared = check.placeholders.filter((name) => !declared.has(name));
          const unused = [...declared].filter((name) => !check.placeholders.includes(name));
          if (undeclared.length) problems.push(`fixed_sql uses ${undeclared.map((name) => `:${name}`).join(", ")}; declare them in fixed_variables.`);
          if (unused.length) problems.push(`fixed_variables declares ${unused.join(", ")}, which fixed_sql never uses.`);
        }
      }
      if (variables.length !== new Set(variables.map((item) => item.name)).size) problems.push("fixed_variables has a duplicate name.");
    }
    if (problems.length) {
      for (const message of problems) issues.push({ file: doc.file, message });
      continue;
    }
    routes.push({
      name: doc.name,
      file: doc.file,
      kind,
      description: raw.description ?? "",
      rules: raw.rules?.trim() ?? "",
      tables,
      fixedSql,
      variables,
      triggerQuestions: raw.trigger_questions ?? [],
    });
  }
  return routes;
}
