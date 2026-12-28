// Canonical catalog snapshot and CatalogWitness hash. Deterministic. No user SQL.
import { createHash } from "node:crypto";

export type CatalogEngine = "postgres" | "sqlite" | "mysql" | "mariadb" | "sqlserver";

export type CatalogColumn = {
  ordinalPosition: number;
  name: string;
  type: string;
  nullable: boolean;
  default: string | null;
  identity: boolean;
  autoIncrement: boolean;
  generated: boolean;
};

export type CatalogIndex = {
  name: string;
  unique: boolean;
  primary: boolean;
  method: string | null;
  columns: { name: string; order: string | null }[];
  include: string[];
  predicate: string | null;
  definition: string | null;
  indisvalid: boolean | null;
  indisready: boolean | null;
};

export type CatalogConstraint = {
  name: string;
  kind: "primary" | "unique" | "check" | "foreign" | "default";
  columns: string[];
  definition: string | null;
  refSchema: string | null;
  refTable: string | null;
  refColumns: string[];
  onDelete: string | null;
  onUpdate: string | null;
};

export type CatalogPolicy = {
  name: string;
  permissive: string | null;
  roles: string[];
  cmd: string | null;
  qual: string | null;
  withCheck: string | null;
};

export type CatalogPrivilege = {
  grantee: string;
  privilege: string;
  column: string | null;
};

export type CatalogObject = {
  exists: boolean;
  schema: string;
  name: string;
  kind: string;
  columns?: CatalogColumn[];
  indexes?: CatalogIndex[];
  constraints?: CatalogConstraint[];
  inboundForeignKeys?: CatalogConstraint[];
  viewDefinition?: string | null;
  dependencies?: string[];
  rowSecurity?: boolean | null;
  forceRowSecurity?: boolean | null;
  policies?: CatalogPolicy[];
  language?: string | null;
  signature?: string | null;
  securityDefiner?: boolean | null;
  volatility?: string | null;
  triggerTiming?: string | null;
  triggerEvent?: string | null;
  definition?: string | null;
  privileges?: CatalogPrivilege[];
  /** Normalized SHOW CREATE used by the witness hash. */
  showCreate?: string | null;
  /** Full SHOW CREATE TABLE / VIEW / FUNCTION, including the live AUTO_INCREMENT counter. */
  showCreateRaw?: string | null;
};

export type CatalogRef = {
  schema: string | null;
  name: string;
  kind: string;
  signature?: string;
};

export type CatalogSnapshot = {
  dialect: CatalogEngine;
  objects: CatalogObject[];
};

const ID = String.raw`(?:"[^"]+"|` + "`[^`]+`" + String.raw`|\[[^\]]+\]|[A-Za-z_][\w$]*)`;
const QNAME = `${ID}(?:\\s*\\.\\s*${ID})?`;

export function defaultSchemaForEngine(engine: CatalogEngine, configured: string): string {
  if (configured) return configured;
  if (engine === "postgres") return "public";
  if (engine === "sqlserver") return "dbo";
  if (engine === "sqlite") return "main";
  return "";
}

export function unquoteIdent(raw: string): string {
  const text = raw.trim();
  if ((text.startsWith("\"") && text.endsWith("\"")) || (text.startsWith("`") && text.endsWith("`"))) return text.slice(1, -1).replace(/""/g, "\"");
  if (text.startsWith("[") && text.endsWith("]")) return text.slice(1, -1);
  return text;
}

export function splitQualified(raw: string, fallback: string): { schema: string; name: string } {
  const text = raw.trim();
  const dot = text.search(/\.(?![^"]*"[^"]*$)/);
  if (dot < 0) return { schema: fallback, name: unquoteIdent(text) };
  return { schema: unquoteIdent(text.slice(0, dot)), name: unquoteIdent(text.slice(dot + 1)) };
}

export function foldName(engine: CatalogEngine, value: string): string {
  return engine === "postgres" || engine === "sqlite" ? value : value.toLowerCase();
}

/** Drop the table-level AUTO_INCREMENT counter. Column AUTO_INCREMENT stays. */
export function stripMysqlAutoIncrement(sql: string): string {
  return sql.replace(/\sAUTO_INCREMENT=\d+/gi, "");
}

export function statementFingerprint(sql: string): string {
  const normalized = sql.replace(/\s+/g, " ").trim().toLowerCase();
  return createHash("sha256").update(normalized).digest("hex");
}

function sqliteCanonicalSql(sql: string | null | undefined): string | null | undefined {
  if (sql == null) return sql;
  return sql.replace(/"([A-Za-z_][\w$]*)"/g, "$1");
}

function sqliteCanonicalObject(object: CatalogObject): CatalogObject {
  return {
    ...object,
    definition: sqliteCanonicalSql(object.definition) ?? object.definition,
    viewDefinition: sqliteCanonicalSql(object.viewDefinition) ?? object.viewDefinition,
    indexes: object.indexes?.map((index) => ({ ...index, definition: sqliteCanonicalSql(index.definition) ?? index.definition })),
    dependencies: object.dependencies?.map((item) => sqliteCanonicalSql(item) ?? item),
  };
}

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortValue);
  if (!value || typeof value !== "object") return value;
  const record = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(record).sort()) out[key] = sortValue(record[key]);
  return out;
}

export function catalogWitnessHash(input: {
  dialect: CatalogEngine;
  statementFingerprint: string;
  principalId: string | null;
  objects: CatalogObject[];
}): string {
  const objects = [...input.objects]
    .map(({ showCreateRaw: _raw, ...rest }) => {
      const canonical = input.dialect === "sqlite" ? sqliteCanonicalObject(rest) : rest;
      if (!canonical.columns?.length) return canonical;
      const columns = [...canonical.columns]
        .sort((a, b) => a.ordinalPosition - b.ordinalPosition)
        .map((column, index) => ({ ...column, ordinalPosition: index + 1 }));
      return { ...canonical, columns };
    })
    .sort((a, b) =>
      `${a.kind}\0${a.schema}\0${a.name}\0${a.signature ?? ""}`.localeCompare(`${b.kind}\0${b.schema}\0${b.name}\0${b.signature ?? ""}`),
    );
  const payload = sortValue({
    version: 1,
    kind: "catalog",
    dialect: input.dialect,
    statementFingerprint: input.statementFingerprint,
    principalId: input.principalId,
    objects,
  });
  return `sha256:${createHash("sha256").update(JSON.stringify(payload)).digest("hex")}`;
}

function pushRef(out: CatalogRef[], seen: Set<string>, ref: CatalogRef) {
  const key = `${ref.kind}\0${ref.schema ?? ""}\0${ref.name}\0${ref.signature ?? ""}`;
  if (seen.has(key) || !ref.name) return;
  seen.add(key);
  out.push(ref);
}

/** Objects whose catalog state the witness must pin, including names that do not exist yet. */
export function implicatedObjects(
  sql: string,
  analysis: { operation: string; actions: string[]; targets: { schema: string | null; name: string }[] },
  defaultSchema: string,
): CatalogRef[] {
  const text = sql.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/--[^\n]*/g, " ").replace(/'(?:''|[^'])*'/g, "''");
  const out: CatalogRef[] = [];
  const seen = new Set<string>();
  const add = (raw: string | null | undefined, kind: string, schema?: string | null) => {
    if (!raw) return;
    const named = splitQualified(raw, schema ?? defaultSchema);
    pushRef(out, seen, { schema: named.schema, name: named.name, kind });
  };

  const createIndexTarget = new RegExp(String.raw`\bcreate\s+(?:unique\s+)?index\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?(${QNAME})\s+on\s+(${QNAME})`, "i").exec(text);
  for (const target of analysis.targets) {
    const triggerAction = analysis.actions.some((action) => action.includes("trigger"));
    const procedureAction = analysis.actions.some((action) => action.includes("procedure"));
    const indexOnTable = Boolean(createIndexTarget && splitQualified(createIndexTarget[2], defaultSchema).name.toLowerCase() === target.name.toLowerCase());
    const kind = analysis.operation === "routine"
      ? (triggerAction ? "table" : procedureAction ? "procedure" : analysis.targets.length ? "function" : "table")
      : analysis.operation === "rls_policy" ? "table"
        : analysis.actions.includes("view") ? "view"
          : analysis.actions.includes("index") && !indexOnTable ? "index"
            : "table";
    pushRef(out, seen, { schema: target.schema ?? defaultSchema, name: target.name, kind });
  }

  const createTable = new RegExp(String.raw`\bcreate\s+(?:temp(?:orary)?\s+)?table\s+(?:if\s+not\s+exists\s+)?(${QNAME})`, "i").exec(text);
  if (createTable) add(createTable[1], "table");
  const createView = new RegExp(String.raw`\bcreate\s+(?:or\s+replace\s+)?(?:temp(?:orary)?\s+)?view\s+(${QNAME})`, "i").exec(text);
  if (createView) add(createView[1], "view");
  const createIndex = new RegExp(String.raw`\bcreate\s+(?:unique\s+)?index\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?(${QNAME})\s+on\s+(${QNAME})`, "i").exec(text);
  if (createIndex) {
    add(createIndex[1], "index");
    add(createIndex[2], "table");
  }
  const dropIndex = new RegExp(String.raw`\bdrop\s+index\s+(?:concurrently\s+)?(?:if\s+exists\s+)?(${QNAME}(?:\s*,\s*${QNAME})*)`, "i").exec(text);
  if (dropIndex) {
    for (const part of dropIndex[1].split(",")) add(part, "index");
  }
  const dropTable = new RegExp(String.raw`\bdrop\s+table\s+(?:if\s+exists\s+)?(${QNAME}(?:\s*,\s*${QNAME})*)`, "i").exec(text);
  if (dropTable) {
    for (const part of dropTable[1].split(",")) add(part, "table");
  }
  const truncate = new RegExp(String.raw`\btruncate\s+(?:table\s+)?(?:only\s+)?(${QNAME}(?:\s*,\s*${QNAME})*)`, "i").exec(text);
  if (truncate) {
    for (const part of truncate[1].split(",")) add(part, "table");
  }
  const schemaGrant = new RegExp(String.raw`\bon\s+all\s+(?:tables|sequences|functions|routines|procedures)\s+in\s+schema\s+(${QNAME})`, "i").exec(text);
  if (schemaGrant) add(schemaGrant[1], "schema");
  const createPolicy = new RegExp(String.raw`\bcreate\s+policy\s+(${ID})\s+on\s+(${QNAME})`, "i").exec(text);
  if (createPolicy) {
    const table = splitQualified(createPolicy[2], defaultSchema);
    pushRef(out, seen, { schema: table.schema, name: unquoteIdent(createPolicy[1]), kind: "policy" });
    add(createPolicy[2], "table");
  }
  const policyOn = new RegExp(String.raw`\b(?:alter|drop)\s+policy\s+(?:if\s+exists\s+)?(${ID})\s+on\s+(${QNAME})`, "i").exec(text);
  if (policyOn) {
    const table = splitQualified(policyOn[2], defaultSchema);
    pushRef(out, seen, { schema: table.schema, name: unquoteIdent(policyOn[1]), kind: "policy" });
    add(policyOn[2], "table");
  }
  const routine = new RegExp(String.raw`\b(?:create(?:\s+or\s+replace)?|alter|drop)\s+(function|procedure|trigger)\s+(?:if\s+(?:not\s+)?exists\s+)?(${QNAME})`, "i").exec(text);
  if (routine) add(routine[2], routine[1].toLowerCase());
  const triggerOn = new RegExp(String.raw`\bcreate\s+(?:or\s+replace\s+)?trigger\s+${ID}[\s\S]*?\bon\s+(${QNAME})`, "i").exec(text);
  if (triggerOn) add(triggerOn[1], "table");
  const renameTo = new RegExp(String.raw`\brename\s+(?:table\s+${QNAME}\s+)?to\s+(${QNAME})`, "i").exec(text)
    ?? new RegExp(String.raw`\balter\s+table\s+${QNAME}\s+rename\s+to\s+(${QNAME})`, "i").exec(text);
  if (renameTo) add(renameTo[1], "table");
  const grantOn = new RegExp(String.raw`\b(?:grant|revoke)\b[\s\S]*\bon\s+(?:table\s+|function\s+|procedure\s+|sequence\s+|schema\s+)?(${QNAME})`, "i").exec(text);
  if (grantOn && !schemaGrant) add(grantOn[1], /\bschema\b/i.test(text) ? "schema" : /\bfunction\b/i.test(text) ? "function" : "table");
  const grantee = /\b(?:grant\b[\s\S]*\bto|revoke\b[\s\S]*\bfrom)\s+([A-Za-z_][\w$]*|"[^"]+"|`[^`]+`|\[[^\]]+\])/i.exec(text);
  if (grantee) add(grantee[1], "role");
  const references = [...text.matchAll(new RegExp(String.raw`\breferences\s+(${QNAME})`, "gi"))];
  for (const match of references) add(match[1], "table");
  const alterTable = new RegExp(String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(${QNAME})`, "i").exec(text);
  if (alterTable) add(alterTable[1], "table");
  return out.sort((a, b) => `${a.kind}\0${a.schema ?? ""}\0${a.name}`.localeCompare(`${b.kind}\0${b.schema ?? ""}\0${b.name}`));
}

export function objectKey(object: { schema: string; name: string; kind: string }): string {
  return `${object.kind}\0${object.schema}\0${object.name}`;
}

export function findObject(snapshot: CatalogSnapshot, kind: string, schema: string, name: string): CatalogObject | undefined {
  const schemaFold = schema.toLowerCase();
  const nameFold = name.toLowerCase();
  return snapshot.objects.find((object) =>
    object.kind === kind
    && object.name.toLowerCase() === nameFold
    && (object.schema.toLowerCase() === schemaFold || object.schema === "" || schema === ""),
  );
}
