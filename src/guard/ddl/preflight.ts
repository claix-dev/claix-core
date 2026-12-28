// READ ONLY DDL preflight: catalog snapshot, preconditions, preview and CatalogWitness.
// The user's DDL is never sent to the driver from this module.
import { nonTransactionalDdl } from "../ddl-policy.ts";
import type { ChangesPreview } from "../preview.ts";
import { readCatalogIdentity, readCatalogSnapshot, readLiveDatabaseName, type CatalogQuery } from "./catalog-read.ts";
import {
  catalogWitnessHash,
  defaultSchemaForEngine,
  findObject,
  implicatedObjects,
  splitQualified,
  statementFingerprint,
  type CatalogEngine,
  type CatalogObject,
  type CatalogSnapshot,
} from "./catalog-witness.ts";

export const DDL_PRECONDITION = "ddl_precondition_failed";
export const DDL_TARGET_MISMATCH = "ddl_target_mismatch";

export type CatalogSession = {
  engine: CatalogEngine;
  principalId: string | null;
  primaryDatabase: string;
  /** Active MySQL/MariaDB database when session schema is empty. */
  database?: string;
  requireSharedCatalog?: boolean;
  identityCache?: Map<string, string>;
  identityCacheKey?: string;
  openPrimary?: <T>(work: (query: CatalogQuery) => Promise<T>) => Promise<T>;
  open: <T>(work: (query: CatalogQuery) => Promise<T>) => Promise<T>;
};

type Structural = {
  operation: string;
  actions: string[];
  targets: { schema: string | null; name: string }[];
};

type DecisionLike = {
  allowed: boolean;
  needsApproval: boolean;
  code: string;
  reason: string;
  operation: string;
  table: string | null;
  violations: unknown[];
  stateWitness?: string | null;
  catalogWitness?: boolean;
  changesPreview?: ChangesPreview | null;
  warnings?: string[];
  nonTransactionalDdl?: boolean;
};

function deny<T extends DecisionLike>(base: T, code: string, reason: string): T {
  return {
    ...base,
    allowed: false,
    needsApproval: false,
    code,
    reason,
    violations: [{ guard_id: null, guard_name: null, rule_id: null, rule_title: null, code, message: reason }],
  };
}

function sqlFlags(sql: string) {
  const text = sql.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/--[^\n]*/g, " ");
  return {
    ifNotExists: /\bif\s+not\s+exists\b/i.test(text),
    ifExists: /\bif\s+exists\b/i.test(text),
    orReplace: /\bor\s+replace\b/i.test(text),
    cascade: /\bcascade\b/i.test(text),
    text,
  };
}

function columnNames(object: CatalogObject | undefined): Set<string> {
  return new Set((object?.columns ?? []).map((column) => column.name.toLowerCase()));
}

export function evaluatePreconditions(sql: string, analysis: Structural, snapshot: CatalogSnapshot, defaultSchema: string): string | null {
  if (analysis.operation === "grant_revoke" && snapshot.dialect === "sqlite") {
    return "SQLite has no GRANT or REVOKE.";
  }
  const flags = sqlFlags(sql);
  const target = analysis.targets[0];
  const schema = target?.schema ?? defaultSchema;
  const name = target?.name ?? "";
  const create = analysis.operation === "create"
    || (analysis.operation === "rls_policy" && analysis.actions.includes("create"))
    || (analysis.operation === "routine" && analysis.actions.some((action) => action.startsWith("create_")));
  const drop = analysis.operation === "drop"
    || (analysis.operation === "rls_policy" && analysis.actions.includes("drop"))
    || (analysis.operation === "routine" && analysis.actions.some((action) => action.startsWith("drop_")));

  if (analysis.actions.includes("index") || /\bcreate\s+(?:unique\s+)?index\b/i.test(flags.text)) {
    const indexName = /\bcreate\s+(?:unique\s+)?index\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?([^\s(]+)/i.exec(flags.text)?.[1] ?? name;
    const tableName = /\bon\s+([^\s(]+)/i.exec(flags.text)?.[1];
    const table = tableName ? splitQualified(tableName, defaultSchema) : { schema, name };
    const parent = findObject(snapshot, "table", table.schema, table.name);
    if (!parent?.exists) return `Table ${table.schema}.${table.name} does not exist.`;
    const index = findObject(snapshot, "index", splitQualified(indexName, defaultSchema).schema, splitQualified(indexName, defaultSchema).name)
      ?? parent.indexes?.find((item) => item.name.toLowerCase() === splitQualified(indexName, defaultSchema).name.toLowerCase());
    const exists = Boolean(index && ("exists" in index ? index.exists : true));
    if (exists && !flags.ifNotExists) {
      const invalid = parent.indexes?.find((item) => item.name.toLowerCase() === splitQualified(indexName, defaultSchema).name.toLowerCase() && item.indisvalid === false);
      return invalid
        ? `Index ${indexName} already exists and is invalid (indisvalid = false).`
        : `Index ${indexName} already exists.`;
    }
    const cols = [...flags.text.matchAll(/\(([^)]+)\)/g)].at(-1)?.[1] ?? "";
    for (const part of cols.split(",")) {
      const column = part.trim().split(/\s+/)[0]?.replace(/["`\[\]]/g, "");
      if (column && !columnNames(parent).has(column.toLowerCase()) && !/^\d+$/.test(column)) {
        return `Column ${column} does not exist on ${table.schema}.${table.name}.`;
      }
    }
    return null;
  }

  if (create) {
    const kind = analysis.operation === "rls_policy" ? "policy"
      : analysis.operation === "routine" ? (analysis.actions.some((action) => action.includes("trigger")) ? "trigger" : analysis.actions.some((action) => action.includes("procedure")) ? "procedure" : "function")
        : analysis.actions.includes("view") ? "view" : "table";
    const object = findObject(snapshot, kind, schema, name);
    if (object?.exists && !flags.ifNotExists && !flags.orReplace) return `${kind} ${schema}.${name} already exists.`;
    if (kind === "policy" || kind === "trigger") {
      const parentName = /\bon\s+([^\s(]+)/i.exec(flags.text)?.[1];
      if (parentName) {
        const parent = splitQualified(parentName, defaultSchema);
        if (!findObject(snapshot, "table", parent.schema, parent.name)?.exists) return `Table ${parent.schema}.${parent.name} does not exist.`;
      }
    }
    return null;
  }

  if (drop || analysis.operation === "truncate") {
    const kind = analysis.operation === "rls_policy" ? "policy"
      : analysis.operation === "routine" ? (analysis.actions.some((action) => action.includes("trigger")) ? "trigger" : analysis.actions.some((action) => action.includes("procedure")) ? "procedure" : "function")
        : analysis.actions.includes("view") ? "view"
          : analysis.actions.includes("index") ? "index" : "table";
    const refs = implicatedObjects(sql, analysis, defaultSchema).filter((ref) => ref.kind === kind || ref.kind === "table" || ref.kind === "index" || ref.kind === "view");
    const targets = refs.length > 0 ? refs : [{ schema, name, kind }];
    for (const ref of targets) {
      const object = findObject(snapshot, ref.kind, ref.schema ?? defaultSchema, ref.name) ?? findObject(snapshot, "table", ref.schema ?? defaultSchema, ref.name);
      if (!object?.exists && !flags.ifExists) return `${ref.kind} ${ref.schema ?? defaultSchema}.${ref.name} does not exist.`;
      if (analysis.operation === "drop" && analysis.actions.includes("table") && object?.exists && !flags.cascade) {
        const inbound = object.inboundForeignKeys ?? [];
        if (inbound.length > 0) return `Table ${ref.schema ?? defaultSchema}.${ref.name} is referenced by ${inbound.map((fk) => fk.definition ?? fk.name).join(", ")}.`;
      }
    }
    return null;
  }

  if (analysis.operation === "alter") {
    const table = findObject(snapshot, "table", schema, name);
    if (!table?.exists) return `Table ${schema}.${name} does not exist.`;
    const columns = columnNames(table);
    const alter = /\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?[^\s]+\s+([\s\S]+)$/i.exec(flags.text)?.[1] ?? "";
    for (const clause of alter.split(",")) {
      const add = /\badd\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?([A-Za-z_"][\w$"]*)/i.exec(clause);
      if (add && !/\badd\s+constraint\b/i.test(clause) && columns.has(add[1].replace(/"/g, "").toLowerCase()) && !/\bif\s+not\s+exists\b/i.test(clause)) {
        return `Column ${add[1]} already exists on ${schema}.${name}.`;
      }
      const dropCol = /\bdrop\s+column\s+(?:if\s+exists\s+)?([A-Za-z_"][\w$"]*)/i.exec(clause);
      if (dropCol && !columns.has(dropCol[1].replace(/"/g, "").toLowerCase()) && !/\bif\s+exists\b/i.test(clause)) {
        return `Column ${dropCol[1]} does not exist on ${schema}.${name}.`;
      }
      const renameCol = /\brename\s+column\s+([A-Za-z_"][\w$"]*)\s+to\s+([A-Za-z_"][\w$"]*)/i.exec(clause);
      if (renameCol) {
        if (!columns.has(renameCol[1].replace(/"/g, "").toLowerCase())) return `Column ${renameCol[1]} does not exist on ${schema}.${name}.`;
        if (columns.has(renameCol[2].replace(/"/g, "").toLowerCase())) return `Column ${renameCol[2]} already exists on ${schema}.${name}.`;
      }
      const dropConstraint = /\bdrop\s+constraint\s+(?:if\s+exists\s+)?([A-Za-z_"][\w$"]*)/i.exec(clause);
      if (dropConstraint && !(table.constraints ?? []).some((item) => item.name.toLowerCase() === dropConstraint[1].replace(/"/g, "").toLowerCase()) && !/\bif\s+exists\b/i.test(clause)) {
        return `Constraint ${dropConstraint[1]} does not exist on ${schema}.${name}.`;
      }
    }
    return null;
  }

  if (analysis.operation === "grant_revoke") {
    const schemaAll = /\bon\s+all\s+(?:tables|sequences|functions|routines|procedures)\s+in\s+schema\s+([^\s]+)/i.exec(flags.text)?.[1];
    const objectName = schemaAll ? null : /\bon\s+(?:table\s+|function\s+|procedure\s+|sequence\s+|schema\s+)?([^\s]+)/i.exec(flags.text)?.[1];
    const grantee = /\b(?:to|from)\s+([A-Za-z_"][\w$"]*)/i.exec(flags.text)?.[1]?.replace(/"/g, "");
    if (schemaAll) {
      const named = splitQualified(schemaAll, defaultSchema);
      const schemaName = named.name === defaultSchema || !schemaAll.includes(".") ? (schemaAll.includes(".") ? named.name : schemaAll.replace(/["`\[\]]/g, "")) : named.name;
      if (!findObject(snapshot, "schema", schemaName, schemaName)?.exists && !findObject(snapshot, "schema", named.schema, named.name)?.exists) {
        return `Schema ${schemaName} does not exist.`;
      }
    }
    if (objectName) {
      const named = splitQualified(objectName, defaultSchema);
      const object = findObject(snapshot, "table", named.schema, named.name)
        ?? findObject(snapshot, "view", named.schema, named.name)
        ?? findObject(snapshot, "function", named.schema, named.name)
        ?? findObject(snapshot, "schema", named.schema, named.name);
      if (!object?.exists) return `Object ${named.schema}.${named.name} does not exist.`;
      const cols = /\(([^)]+)\)/.exec(flags.text)?.[1];
      if (cols) {
        for (const part of cols.split(",")) {
          const column = part.trim().replace(/["`\[\]]/g, "");
          if (column && !columnNames(object).has(column.toLowerCase())) return `Column ${column} does not exist on ${named.schema}.${named.name}.`;
        }
      }
    }
    if (grantee && grantee.toLowerCase() !== "public" && !findObject(snapshot, "role", "", grantee)?.exists) return `Role ${grantee} does not exist.`;
    return null;
  }
  return null;
}

export function structuralPreview(input: {
  sql: string;
  analysis: Structural;
  snapshot: CatalogSnapshot;
  defaultSchema: string;
  warnings?: string[];
}): ChangesPreview {
  const names = input.snapshot.objects
    .filter((item) => item.kind !== "role")
    .map((item) => item.schema ? `${item.schema}.${item.name}` : item.name);
  const target = input.analysis.targets[0];
  const schema = target?.schema ?? input.defaultSchema;
  const name = target?.name ?? "";
  const object = findObject(input.snapshot, "table", schema, name) ?? input.snapshot.objects.find((item) => item.exists);
  const inbound = input.snapshot.objects.flatMap((item) => (item.inboundForeignKeys ?? []).map((fk) => fk.definition ?? fk.name));
  const policies = input.warnings?.length
    ? input.snapshot.objects.flatMap((item) => (item.policies ?? []).map((policy) => policy.name))
    : [];
  return {
    kind: "schema",
    operation: input.analysis.operation,
    object_kind: input.analysis.actions[0] ?? input.analysis.operation,
    name: names.length > 1 ? names.join(", ") : (schema ? `${schema}.${name}` : name),
    sub_operations: input.analysis.actions,
    inbound_fks: inbound,
    ...(policies.length ? { affected_policies: policies } : {}),
    ...(nonTransactionalDdl(input.sql) ? { non_transactional: true } : {}),
    ...(input.warnings?.length ? { warnings: input.warnings } : {}),
  };
}

export async function attachCatalogWitness<T extends DecisionLike>(
  input: {
    sql: string;
    sessionSchema: string;
    catalog?: CatalogSession;
  },
  analysis: Structural,
  regular: T,
): Promise<T | null> {
  if (!input.catalog) return null;
  if (!regular.allowed && !regular.needsApproval) return null;
  const catalog = input.catalog;
  const defaultSchema = defaultSchemaForEngine(catalog.engine, input.sessionSchema) || catalog.database || "";
  try {
    return await catalog.open(async (query) => {
      if (catalog.primaryDatabase) {
        const live = await readLiveDatabaseName(catalog.engine, query);
        if (live && catalog.primaryDatabase && live.toLowerCase() !== catalog.primaryDatabase.toLowerCase() && catalog.engine !== "sqlite") {
          return deny(regular, DDL_TARGET_MISMATCH, "ddl_dsn and the primary DSN point at different databases.");
        }
      }
      if (catalog.requireSharedCatalog) {
        if (!catalog.openPrimary) return deny(regular, DDL_TARGET_MISMATCH, "ddl_dsn and the primary DSN point at different databases.");
        const cacheKey = catalog.identityCacheKey ?? "";
        const cached = cacheKey ? catalog.identityCache?.get(cacheKey) : undefined;
        if (!cached) {
          const ddlIdentity = await readCatalogIdentity(catalog.engine, query);
          const primaryIdentity = await catalog.openPrimary((primaryQuery) => readCatalogIdentity(catalog.engine, primaryQuery));
          if (!ddlIdentity || !primaryIdentity || ddlIdentity !== primaryIdentity) {
            return deny(regular, DDL_TARGET_MISMATCH, "ddl_dsn and the primary DSN point at different databases.");
          }
          if (cacheKey) catalog.identityCache?.set(cacheKey, ddlIdentity);
        }
      }
      const refs = implicatedObjects(input.sql, analysis, defaultSchema);
      const snapshot = await readCatalogSnapshot(catalog.engine, query, refs, defaultSchema);
      const failed = evaluatePreconditions(input.sql, analysis, snapshot, defaultSchema);
      if (failed) return deny(regular, DDL_PRECONDITION, failed);
      const hash = catalogWitnessHash({
        dialect: catalog.engine,
        statementFingerprint: statementFingerprint(input.sql),
        principalId: catalog.principalId,
        objects: snapshot.objects,
      });
      return {
        ...regular,
        stateWitness: hash,
        catalogWitness: true,
        changesPreview: structuralPreview({
          sql: input.sql,
          analysis,
          snapshot,
          defaultSchema,
          warnings: regular.warnings,
        }),
        ...(nonTransactionalDdl(input.sql) ? { nonTransactionalDdl: true } : {}),
      };
    });
  } catch {
    return deny(regular, "ddl_policy_unverified", "Guard could not read the catalog, so this schema change is denied.");
  }
}
