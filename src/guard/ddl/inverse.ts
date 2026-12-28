// Deterministic typed DDL inverse. Uses CatalogSnapshot plus bounded catalog reads.
// Never loads an unbounded table into memory. Fail-closed when the inverse is not exact.
import { nonTransactionalDdl } from "../ddl-policy.ts";
import { failRollback } from "../rollback/types.ts";
import {
  catalogWitnessHash,
  defaultSchemaForEngine,
  findObject,
  implicatedObjects,
  splitQualified,
  statementFingerprint,
  unquoteIdent,
  type CatalogColumn,
  type CatalogConstraint,
  type CatalogEngine,
  type CatalogIndex,
  type CatalogObject,
  type CatalogPolicy,
  type CatalogPrivilege,
  type CatalogSnapshot,
} from "./catalog-witness.ts";
import { readCatalogSnapshot, type CatalogQuery } from "./catalog-read.ts";

export type CatalogProbeKind =
  | "object_exists"
  | "object_absent"
  | "post_witness_equals"
  | "table_empty"
  | "column_empty"
  | "column_all_null_or_default"
  | "index_valid"
  | "table_structure";

export type CatalogProbe = {
  kind: CatalogProbeKind;
  schema?: string;
  name?: string;
  column?: string;
  witness?: string;
};

export type RollbackFidelity = "full" | "schema_only";

export type DdlInverse = {
  sql: string;
  statements: string[];
  statementFingerprint: string;
  scope: "schema";
  rollbackFidelity: RollbackFidelity;
  relaxedNotNullForLossyRestore: boolean;
  nonTransactionalDdl: boolean;
  catalogProbes: CatalogProbe[];
  affectedObjects: { schema: string; name: string; kind: string }[];
  preCatalogWitness: string;
  rowCount: number;
};

export type SynthesizeInput = {
  engine: CatalogEngine;
  query: CatalogQuery;
  sql: string;
  analysis: { operation: string; actions: string[]; targets: { schema: string | null; name: string }[] };
  defaultSchema: string;
  principalId: string | null;
  maxCaptureBytes: number;
  allowLossy: boolean;
  snapshot?: CatalogSnapshot;
};

const BATCH = 100;

function quote(engine: CatalogEngine, name: string): string {
  if (engine === "mysql" || engine === "mariadb") return `\`${name.replace(/`/g, "``")}\``;
  if (engine === "sqlserver") return `[${name.replace(/]/g, "]]")}]`;
  return `"${name.replace(/"/g, "\"\"")}"`;
}

function qn(engine: CatalogEngine, schema: string, name: string): string {
  if (!schema || engine === "sqlite" || ((engine === "mysql" || engine === "mariadb") && !schema)) return quote(engine, name);
  if (engine === "mysql" || engine === "mariadb") return quote(engine, name);
  return `${quote(engine, schema)}.${quote(engine, name)}`;
}

function lit(engine: CatalogEngine, value: unknown): string {
  if (value == null) return "NULL";
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  if (typeof value === "bigint") return String(value);
  if (typeof value === "boolean") return engine === "postgres" ? (value ? "TRUE" : "FALSE") : value ? "1" : "0";
  if (value instanceof Date) return `'${value.toISOString().replace(/'/g, "''")}'`;
  if (Buffer.isBuffer(value)) {
    if (engine === "postgres") return `'\\x${value.toString("hex")}'`;
    if (engine === "sqlserver") return `0x${value.toString("hex")}`;
    return `X'${value.toString("hex")}'`;
  }
  return `'${String(value).replace(/'/g, "''")}'`;
}

function bytes(text: string): number {
  return Buffer.byteLength(text, "utf8");
}

function cell(row: Record<string, unknown>, name: string): unknown {
  if (row[name] !== undefined) return row[name];
  const found = Object.keys(row).find((key) => key.toLowerCase() === name.toLowerCase());
  return found ? row[found] : undefined;
}

function pkColumns(object: CatalogObject): string[] {
  const pk = object.constraints?.find((item) => item.kind === "primary");
  if (pk?.columns.length) return pk.columns;
  const index = object.indexes?.find((item) => item.primary);
  if (index?.columns.length) return index.columns.map((col) => col.name);
  const unique = object.indexes?.find((item) => item.unique && item.columns.length > 0);
  return unique?.columns.map((col) => col.name) ?? [];
}

function storedColumns(object: CatalogObject): CatalogColumn[] {
  return (object.columns ?? []).filter((column) => !column.generated);
}

function mssqlType(raw: string): string {
  const match = /^([a-z0-9_]+)\((\d+),(\d+),(-?\d+)\)$/i.exec(raw);
  if (!match) return raw;
  const [, type, precision, scale, maxLength] = match;
  const name = type.toLowerCase();
  if (["decimal", "numeric"].includes(name)) return `${name}(${precision},${scale})`;
  if (["varchar", "char", "varbinary", "binary"].includes(name)) return Number(maxLength) < 0 ? `${name}(max)` : `${name}(${maxLength})`;
  if (["nvarchar", "nchar"].includes(name)) return Number(maxLength) < 0 ? `${name}(max)` : `${name}(${Math.trunc(Number(maxLength) / 2)})`;
  if (["datetime2", "time", "datetimeoffset"].includes(name)) return `${name}(${scale})`;
  return name;
}

function sqlType(engine: CatalogEngine, raw: string): string {
  if (engine === "sqlserver") return mssqlType(raw);
  if (engine === "mysql" || engine === "mariadb") {
    const match = /^(.*\S)\s+([A-Za-z0-9_]+)$/.exec(raw);
    if (match && match[2].includes("_") && !match[2].includes("(")) return match[1];
  }
  return raw;
}

function columnSql(engine: CatalogEngine, column: CatalogColumn, object: CatalogObject): string {
  const type = sqlType(engine, column.type);
  const parts = [quote(engine, column.name), type];
  if (engine === "postgres" && column.identity) parts.push("GENERATED BY DEFAULT AS IDENTITY");
  if ((engine === "mysql" || engine === "mariadb") && column.autoIncrement) parts.push("AUTO_INCREMENT");
  if (engine === "sqlserver" && column.identity) parts.push("IDENTITY(1,1)");
  if (!column.nullable) parts.push("NOT NULL");
  if (column.default && !column.identity) {
    const named = object.constraints?.find((item) => item.kind === "default" && item.definition === column.default);
    if (engine === "sqlserver" && named) parts.push(`CONSTRAINT ${quote(engine, named.name)} DEFAULT ${column.default}`);
    else parts.push(`DEFAULT ${column.default}`);
  }
  return parts.join(" ");
}

function createTableSql(engine: CatalogEngine, object: CatalogObject): string {
  if ((engine === "mysql" || engine === "mariadb") && object.showCreateRaw) return object.showCreateRaw.replace(/;+\s*$/, "");
  if (engine === "sqlite" && object.definition) return object.definition.replace(/;+\s*$/, "");
  const cols = storedColumns(object).map((column) => `  ${columnSql(engine, column, object)}`);
  const extras: string[] = [];
  for (const constraint of object.constraints ?? []) {
    if (constraint.kind === "primary" && constraint.columns.length) {
      extras.push(`  CONSTRAINT ${quote(engine, constraint.name)} PRIMARY KEY (${constraint.columns.map((name) => quote(engine, name)).join(", ")})`);
    } else if (constraint.kind === "unique" && constraint.columns.length) {
      extras.push(`  CONSTRAINT ${quote(engine, constraint.name)} UNIQUE (${constraint.columns.map((name) => quote(engine, name)).join(", ")})`);
    } else if (constraint.kind === "check" && constraint.definition) {
      extras.push(`  CONSTRAINT ${quote(engine, constraint.name)} CHECK ${constraint.definition.startsWith("(") ? constraint.definition : `(${constraint.definition})`}`);
    } else if (constraint.kind === "foreign" && constraint.columns.length && constraint.refTable) {
      extras.push(
        `  CONSTRAINT ${quote(engine, constraint.name)} FOREIGN KEY (${constraint.columns.map((name) => quote(engine, name)).join(", ")}) REFERENCES ${qn(engine, constraint.refSchema ?? object.schema, constraint.refTable)} (${constraint.refColumns.map((name) => quote(engine, name)).join(", ")})`,
      );
    }
  }
  return `CREATE TABLE ${qn(engine, object.schema, object.name)} (\n${[...cols, ...extras].join(",\n")}\n)`;
}

function indexSql(engine: CatalogEngine, table: CatalogObject, index: CatalogIndex, concurrently: boolean): string {
  if (index.definition && /create\s+(unique\s+)?index/i.test(index.definition)) {
    return concurrently ? index.definition.replace(/\bindex\b/i, "INDEX CONCURRENTLY") : index.definition.replace(/;+\s*$/, "");
  }
  const unique = index.unique ? "UNIQUE " : "";
  const conc = concurrently && engine === "postgres" ? "CONCURRENTLY " : "";
  const method = engine === "postgres" && index.method && index.method !== "btree" ? ` USING ${index.method}` : "";
  const cols = index.columns.map((col) => `${quote(engine, col.name)}${col.order === "desc" ? " DESC" : ""}`).join(", ");
  const include = engine === "postgres" && index.include.length ? ` INCLUDE (${index.include.map((name) => quote(engine, name)).join(", ")})` : "";
  const where = engine === "postgres" && index.predicate && /\bWHERE\b/i.test(index.predicate)
    ? ` ${index.predicate.slice(index.predicate.toUpperCase().indexOf("WHERE"))}`
    : engine === "sqlserver" && index.predicate ? ` WHERE ${index.predicate}` : "";
  if (engine === "mysql" || engine === "mariadb" || engine === "sqlserver") {
    return `CREATE ${unique}INDEX ${quote(engine, index.name)} ON ${qn(engine, table.schema, table.name)} (${cols})${where}`;
  }
  return `CREATE ${unique}INDEX ${conc}${quote(engine, index.name)} ON ${qn(engine, table.schema, table.name)}${method} (${cols})${include}${where}`;
}

function dropIndexSql(engine: CatalogEngine, schema: string, table: string, index: string, concurrently: boolean): string {
  if (engine === "mysql" || engine === "mariadb" || engine === "sqlserver") {
    return `DROP INDEX ${quote(engine, index)} ON ${qn(engine, schema, table)}`;
  }
  return `DROP INDEX ${concurrently && engine === "postgres" ? "CONCURRENTLY " : ""}${qn(engine, schema, index)}`;
}

function policySql(schema: string, table: string, policy: CatalogPolicy): string {
  const perm = (policy.permissive ?? "PERMISSIVE").toUpperCase().includes("RESTRICT") ? "RESTRICTIVE" : "PERMISSIVE";
  const cmd = (policy.cmd ?? "ALL").toUpperCase();
  const roles = policy.roles.length ? policy.roles.map((role) => (role === "public" ? "PUBLIC" : quote("postgres", role))).join(", ") : "PUBLIC";
  const using = policy.qual ? ` USING (${policy.qual})` : "";
  const check = policy.withCheck ? ` WITH CHECK (${policy.withCheck})` : "";
  return `CREATE POLICY ${quote("postgres", policy.name)} ON ${qn("postgres", schema, table)} AS ${perm} FOR ${cmd} TO ${roles}${using}${check}`;
}

function grantSql(engine: CatalogEngine, schema: string, table: string, privilege: string, grantee: string, revoke: boolean): string {
  const who = /^(public|PUBLIC)$/.test(grantee) ? "PUBLIC" : quote(engine, grantee);
  const on = qn(engine, schema, table);
  return revoke ? `REVOKE ${privilege} ON ${on} FROM ${who}` : `GRANT ${privilege} ON ${on} TO ${who}`;
}

function parseGrant(sql: string): { revoke: boolean; privileges: string[]; table: string; grantee: string } | null {
  const text = sql.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/--[^\n]*/g, " ");
  const match = /^\s*(grant|revoke)\s+(.+?)\s+on\s+(?:table\s+)?(.+?)\s+(?:to|from)\s+(.+?)\s*$/i.exec(text.replace(/;+\s*$/, ""));
  if (!match) return null;
  const privileges = match[2].split(",").map((item) => item.trim().toUpperCase()).filter(Boolean);
  return {
    revoke: match[1].toLowerCase() === "revoke",
    privileges: privileges.includes("ALL") || privileges.includes("ALL PRIVILEGES") ? ["SELECT", "INSERT", "UPDATE", "DELETE"] : privileges,
    table: match[3].trim(),
    grantee: unquoteIdent(match[4].trim()),
  };
}

function heldPrivileges(privileges: CatalogPrivilege[] | undefined, grantee: string): Set<string> {
  const held = new Set<string>();
  for (const item of privileges ?? []) {
    if (item.grantee.toLowerCase() === grantee.toLowerCase() && !item.column) held.add(item.privilege.toUpperCase());
  }
  return held;
}

function limitSql(engine: CatalogEngine, inner: string, limit: number, offset: number): string {
  if (engine === "sqlserver") return `${inner} ORDER BY 1 OFFSET ${offset} ROWS FETCH NEXT ${limit} ROWS ONLY`;
  return `${inner} LIMIT ${limit} OFFSET ${offset}`;
}

async function tableHasRows(engine: CatalogEngine, query: CatalogQuery, object: CatalogObject): Promise<boolean> {
  const sql = engine === "sqlserver"
    ? `select top 1 1 as n from ${qn(engine, object.schema, object.name)}`
    : `select 1 as n from ${qn(engine, object.schema, object.name)} limit 1`;
  const rows = await query(sql);
  return rows.length > 0;
}

async function captureRows(input: {
  engine: CatalogEngine;
  query: CatalogQuery;
  object: CatalogObject;
  columns: string[];
  maxCaptureBytes: number;
  used: number;
  emit: (row: Record<string, unknown>) => string;
}): Promise<{ overflow: boolean; statements: string[]; rowCount: number; used: number }> {
  const statements: string[] = [];
  let used = input.used;
  let rowCount = 0;
  let offset = 0;
  const select = `select ${input.columns.map((name) => quote(input.engine, name)).join(", ")} from ${qn(input.engine, input.object.schema, input.object.name)}`;
  while (true) {
    const rows = await input.query(limitSql(input.engine, select, BATCH, offset));
    if (rows.length === 0) break;
    for (const row of rows) {
      const statement = input.emit(row);
      used += bytes(statement) + 1;
      if (used > input.maxCaptureBytes) return { overflow: true, statements: [], rowCount, used };
      statements.push(statement);
      rowCount += 1;
    }
    if (rows.length < BATCH) break;
    offset += rows.length;
  }
  return { overflow: false, statements, rowCount, used };
}

function insertSql(engine: CatalogEngine, object: CatalogObject, columns: CatalogColumn[], row: Record<string, unknown>): string {
  const names = columns.map((column) => quote(engine, column.name)).join(", ");
  const values = columns.map((column) => lit(engine, cell(row, column.name))).join(", ");
  const overriding = engine === "postgres" && columns.some((column) => column.identity) ? " OVERRIDING SYSTEM VALUE" : "";
  return `INSERT INTO ${qn(engine, object.schema, object.name)} (${names})${overriding} VALUES (${values})`;
}

function lossyOrDeny(allowLossy: boolean, reason: string): never | "schema_only" {
  if (!allowLossy) failRollback("rollback_lossy_not_allowed", reason);
  return "schema_only";
}

function unsupported(reason: string): never {
  failRollback("rollback_unsupported_ddl", reason);
}

function probesFor(objects: CatalogObject[], extra: CatalogProbe[] = []): CatalogProbe[] {
  return [
    ...objects.map((object) => ({
      kind: (object.exists ? "object_exists" : "object_absent") as CatalogProbeKind,
      schema: object.schema,
      name: object.name,
    })),
    ...extra,
  ];
}

async function restoreTable(input: SynthesizeInput, object: CatalogObject, withRows: boolean): Promise<{ sql: string[]; fidelity: RollbackFidelity; rows: number; relaxed: boolean }> {
  if ((object.inboundForeignKeys ?? []).length > 0) {
    unsupported("DROP TABLE of a referenced table cannot restore inbound foreign keys from other tables.");
  }
  const schemaSql = [createTableSql(input.engine, object)];
  for (const index of object.indexes ?? []) {
    if (index.primary) continue;
    if (input.engine === "sqlite" && !index.definition) continue;
    schemaSql.push(index.definition && input.engine === "sqlite" ? index.definition : indexSql(input.engine, object, index, false));
  }
  if (input.engine === "postgres") {
    if (object.rowSecurity) schemaSql.push(`ALTER TABLE ${qn("postgres", object.schema, object.name)} ENABLE ROW LEVEL SECURITY`);
    if (object.forceRowSecurity) schemaSql.push(`ALTER TABLE ${qn("postgres", object.schema, object.name)} FORCE ROW LEVEL SECURITY`);
    for (const policy of object.policies ?? []) schemaSql.push(policySql(object.schema, object.name, policy));
  }
  for (const privilege of object.privileges ?? []) {
    if (privilege.column) continue;
    schemaSql.push(grantSql(input.engine, object.schema, object.name, privilege.privilege.toUpperCase(), privilege.grantee, false));
  }
  if (input.engine === "sqlite") {
    for (const dep of object.dependencies ?? []) {
      const sql = dep.split(":").slice(2).join(":");
      if (sql) schemaSql.push(sql);
    }
  }
  let used = schemaSql.reduce((sum, line) => sum + bytes(line) + 1, 0);
  if (!withRows) return { sql: schemaSql, fidelity: "schema_only", rows: 0, relaxed: false };
  const columns = storedColumns(object);
  const captured = await captureRows({
    engine: input.engine,
    query: input.query,
    object,
    columns: columns.map((column) => column.name),
    maxCaptureBytes: input.maxCaptureBytes,
    used,
    emit: (row) => insertSql(input.engine, object, columns, row),
  });
  if (captured.overflow) {
    lossyOrDeny(input.allowLossy, "The table data exceeds max_capture_bytes.");
    return { sql: schemaSql, fidelity: "schema_only", rows: 0, relaxed: false };
  }
  const sql = [...schemaSql];
  if (input.engine === "sqlserver" && columns.some((column) => column.identity) && captured.statements.length) {
    sql.push(`SET IDENTITY_INSERT ${qn("sqlserver", object.schema, object.name)} ON`);
    sql.push(...captured.statements);
    sql.push(`SET IDENTITY_INSERT ${qn("sqlserver", object.schema, object.name)} OFF`);
  } else {
    sql.push(...captured.statements);
  }
  if (input.engine === "postgres") {
    for (const column of columns.filter((item) => item.autoIncrement || item.identity)) {
      sql.push(
        `SELECT setval(pg_get_serial_sequence('${object.schema}.${object.name}', '${column.name}'), COALESCE((SELECT MAX(${quote("postgres", column.name)}) FROM ${qn("postgres", object.schema, object.name)}), 1), true)`,
      );
    }
  }
  return { sql, fidelity: "full", rows: captured.rowCount, relaxed: false };
}

function sqliteTempTableName(name: string): string {
  return `${name}__claix_rb`;
}

function sqliteTableNameToken(definition: string): string | null {
  const match = /^\s*CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:(?:(?:"(?:[^"]|"")+")|(?:`[^`]+`)|(?:\[[^\]]+\])|(?:[A-Za-z_][\w$]*))\s*\.\s*)?((?:"(?:[^"]|"")+")|(?:`[^`]+`)|(?:\[[^\]]+\])|(?:[A-Za-z_][\w$]*))/i.exec(definition);
  return match?.[1] ?? null;
}

function sqliteRewriteCreateTable(definition: string, toName: string): string {
  const rewritten = definition.replace(
    /^(\s*CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?)(?:(?:(?:"(?:[^"]|"")+")|(?:`[^`]+`)|(?:\[[^\]]+\])|(?:[A-Za-z_][\w$]*))\s*\.\s*)?((?:"(?:[^"]|"")+")|(?:`[^`]+`)|(?:\[[^\]]+\])|(?:[A-Za-z_][\w$]*))/i,
    `$1${toName}`,
  );
  if (rewritten === definition) unsupported("The SQLite CREATE TABLE definition could not be rewritten for a safe rebuild.");
  return rewritten.replace(/;+\s*$/, "");
}

async function sqliteRebuildAfterDropColumn(
  input: SynthesizeInput,
  table: CatalogObject,
): Promise<{ sql: string[]; fidelity: RollbackFidelity; rows: number; relaxed: boolean }> {
  if (!table.definition) unsupported("The SQLite table definition is missing from the catalog snapshot.");
  const temp = sqliteTempTableName(table.name);
  const originalToken = sqliteTableNameToken(table.definition) ?? quote("sqlite", table.name);
  const schemaSql = [sqliteRewriteCreateTable(table.definition, temp)];
  const columns = storedColumns(table);
  const captured = await captureRows({
    engine: input.engine,
    query: input.query,
    object: table,
    columns: columns.map((column) => column.name),
    maxCaptureBytes: input.maxCaptureBytes,
    used: schemaSql.reduce((sum, line) => sum + bytes(line) + 1, 0),
    emit: (row) => insertSql(input.engine, { ...table, name: temp }, columns, row),
  });
  if (captured.overflow) {
    lossyOrDeny(input.allowLossy, "The table data exceeds max_capture_bytes.");
    return { sql: [], fidelity: "schema_only", rows: 0, relaxed: false };
  }
  const sql = [...schemaSql, ...captured.statements];
  sql.push(`DROP TABLE ${originalToken}`);
  sql.push(`ALTER TABLE ${temp} RENAME TO ${originalToken}`);
  for (const index of table.indexes ?? []) {
    if (index.primary || !index.definition) continue;
    sql.push(index.definition.replace(/;+\s*$/, ""));
  }
  for (const dep of table.dependencies ?? []) {
    const kind = dep.split(":")[0];
    if (kind !== "trigger") continue;
    const triggerSql = dep.split(":").slice(2).join(":");
    if (triggerSql) sql.push(triggerSql.replace(/;+\s*$/, ""));
  }
  return { sql, fidelity: "full", rows: captured.rowCount, relaxed: false };
}

function dropColumnName(sql: string): string | null {
  const match = /\bdrop\s+column\s+(?:if\s+exists\s+)?([A-Za-z_][\w$]*|"[^"]+"|`[^`]+`|\[[^\]]+\])/i.exec(sql);
  return match ? unquoteIdent(match[1]) : null;
}

function addColumnName(sql: string): string | null {
  const match = /\badd\s+(?:column\s+)?([A-Za-z_][\w$]*|"[^"]+"|`[^`]+`|\[[^\]]+\])/i.exec(sql);
  return match ? unquoteIdent(match[1]) : null;
}

function renameInfo(sql: string): { table?: { from: string; to: string }; column?: { from: string; to: string } } {
  const text = sql.replace(/;+\s*$/, "");
  const table = /\balter\s+table\s+(.+?)\s+rename\s+to\s+(.+)$/i.exec(text)
    ?? /\brename\s+table\s+(.+?)\s+to\s+(.+)$/i.exec(text);
  if (table) return { table: { from: table[1].trim(), to: table[2].trim() } };
  const column = /\brename\s+column\s+(.+?)\s+to\s+(.+)$/i.exec(text);
  if (column) return { column: { from: unquoteIdent(column[1]), to: unquoteIdent(column[2]) } };
  const sp = /\b(?:exec|execute)\s+sp_rename\s+N?'([^']+)'\s*,\s*N?'([^']+)'(?:\s*,\s*N?'([^']+)')?/i.exec(text);
  if (sp) {
    const kind = (sp[3] ?? "OBJECT").toUpperCase();
    if (kind === "COLUMN") {
      const parts = sp[1].split(".");
      return { column: { from: unquoteIdent(parts.at(-1) ?? ""), to: unquoteIdent(sp[2]) } };
    }
    return { table: { from: sp[1], to: sp[2] } };
  }
  return {};
}

export async function synthesizeDdlInverse(input: SynthesizeInput): Promise<DdlInverse> {
  const defaultSchema = defaultSchemaForEngine(input.engine, input.defaultSchema);
  const refs = implicatedObjects(input.sql, input.analysis, defaultSchema);
  const snapshot = input.snapshot ?? await readCatalogSnapshot(input.engine, input.query, refs, defaultSchema);
  const preCatalogWitness = catalogWitnessHash({
    dialect: input.engine,
    statementFingerprint: statementFingerprint(input.sql),
    principalId: input.principalId,
    objects: snapshot.objects,
  });
  const affectedObjects = snapshot.objects.map((object) => ({ schema: object.schema, name: object.name, kind: object.kind }));
  const concurrent = nonTransactionalDdl(input.sql);
  const target = input.analysis.targets[0];
  const schema = target?.schema ?? defaultSchema;
  const name = target?.name ?? "";
  const table = findObject(snapshot, "table", schema, name) ?? findObject(snapshot, "view", schema, name);
  const lines: string[] = [];
  const extraProbes: CatalogProbe[] = [];
  let fidelity: RollbackFidelity = "full";
  let relaxed = false;
  let rowCount = 0;
  const op = input.analysis.operation;
  const actions = input.analysis.actions;
  const sql = input.sql;

  if (/\bcascade\b/i.test(sql) && /\bdrop\b/i.test(sql)) {
    unsupported("DROP ... CASCADE cannot rebuild dependent objects that were not captured.");
  }

  if (op === "create" && actions.includes("table")) {
    lines.push(`DROP TABLE ${qn(input.engine, schema, name)}`);
    extraProbes.push({ kind: "table_empty", schema, name });
  } else if (op === "create" && actions.includes("view")) {
    if (/\bor\s+replace\b/i.test(sql) && table?.exists && (table.viewDefinition || table.definition)) {
      const def = table.viewDefinition || table.definition || "";
      lines.push(def.toLowerCase().startsWith("create") ? def : `CREATE VIEW ${qn(input.engine, schema, name)} AS ${def}`);
    } else {
      lines.push(`DROP VIEW ${qn(input.engine, schema, name)}`);
    }
  } else if (op === "create" && actions.includes("index")) {
    const parsedIndex = /\bcreate\s+(?:unique\s+)?index\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?([A-Za-z_][\w$]*|"[^"]+"|`[^`]+`|\[[^\]]+\])/i.exec(sql);
    const indexName = parsedIndex ? unquoteIdent(parsedIndex[1]) : (refs.find((ref) => ref.kind === "index")?.name ?? name);
    const tableName = refs.find((ref) => ref.kind === "table")?.name ?? name;
    lines.push(dropIndexSql(input.engine, schema, tableName, indexName, concurrent));
    extraProbes.push({ kind: "object_absent", schema, name: indexName });
  } else if (op === "drop" && (actions.includes("table") || table?.kind === "table")) {
    if (!table?.exists) unsupported("The table to drop is not in the catalog snapshot.");
    const restored = await restoreTable(input, table, true);
    lines.push(...restored.sql);
    fidelity = restored.fidelity;
    rowCount = restored.rows;
  } else if (op === "truncate") {
    if (!table?.exists) unsupported("The table to truncate is not in the catalog snapshot.");
    const columns = storedColumns(table);
    const captured = await captureRows({
      engine: input.engine,
      query: input.query,
      object: table,
      columns: columns.map((column) => column.name),
      maxCaptureBytes: input.maxCaptureBytes,
      used: 0,
      emit: (row) => insertSql(input.engine, table, columns, row),
    });
    if (captured.overflow) {
      fidelity = lossyOrDeny(input.allowLossy, "TRUNCATE data exceeds max_capture_bytes.");
      extraProbes.push({ kind: "table_structure", schema: table.schema, name: table.name });
    } else {
      if (input.engine === "sqlserver" && columns.some((column) => column.identity) && captured.statements.length) {
        lines.push(`SET IDENTITY_INSERT ${qn("sqlserver", table.schema, table.name)} ON`);
        lines.push(...captured.statements);
        lines.push(`SET IDENTITY_INSERT ${qn("sqlserver", table.schema, table.name)} OFF`);
      } else lines.push(...captured.statements);
      rowCount = captured.rowCount;
    }
  } else if (op === "drop" && (actions.includes("view") || table?.kind === "view")) {
    const view = findObject(snapshot, "view", schema, name) ?? table;
    const def = view?.viewDefinition || view?.definition;
    if (!def) unsupported("The view definition is missing from the catalog snapshot.");
    lines.push(def.toLowerCase().startsWith("create") ? def : `CREATE VIEW ${qn(input.engine, schema, name)} AS ${def}`);
  } else if (op === "drop" && actions.includes("index")) {
    const index = snapshot.objects.find((object) => object.kind === "index" && object.exists);
    const host = snapshot.objects.find((object) => object.kind === "table");
    if (!index?.indexes?.[0] || !host) unsupported("The index definition is missing from the catalog snapshot.");
    lines.push(indexSql(input.engine, host, index.indexes[0], concurrent));
    extraProbes.push({ kind: "index_valid", schema: host.schema, name: index.name });
  } else if (op === "alter") {
    if (!table?.exists) unsupported("The table to alter is not in the catalog snapshot.");
    if (actions.includes("add_column") || /\badd\s+(?:column\s+)?/i.test(sql) && !/\badd\s+constraint\b/i.test(sql)) {
      const column = addColumnName(sql);
      if (!column) unsupported("ADD COLUMN name could not be parsed.");
      if (input.engine === "sqlserver") {
        lines.push(
          `DECLARE @df sysname; SELECT @df = dc.name FROM sys.default_constraints dc JOIN sys.columns c ON c.object_id = dc.parent_object_id AND c.column_id = dc.parent_column_id JOIN sys.tables t ON t.object_id = c.object_id JOIN sys.schemas s ON s.schema_id = t.schema_id WHERE s.name = N'${table.schema.replace(/'/g, "''")}' AND t.name = N'${table.name.replace(/'/g, "''")}' AND c.name = N'${column.replace(/'/g, "''")}'; IF @df IS NOT NULL EXEC(N'ALTER TABLE ${qn("sqlserver", table.schema, table.name)} DROP CONSTRAINT [' + @df + N']');`,
        );
      }
      lines.push(`ALTER TABLE ${qn(input.engine, table.schema, table.name)} DROP COLUMN ${quote(input.engine, column)}`);
      extraProbes.push({ kind: "column_all_null_or_default", schema: table.schema, name: table.name, column });
    } else if (actions.includes("drop_column") || /\bdrop\s+column\b/i.test(sql)) {
      const columnName = dropColumnName(sql);
      const column = table.columns?.find((item) => item.name.toLowerCase() === (columnName ?? "").toLowerCase());
      if (!column || !columnName) unsupported("The dropped column is missing from the catalog snapshot.");
      const populated = await tableHasRows(input.engine, input.query, table);
      const keys = pkColumns(table);
      const needsValues = populated && !column.nullable;
      if (needsValues && keys.length === 0) {
        fidelity = lossyOrDeny(input.allowLossy, "DROP COLUMN restore needs a primary or unique key.");
      }
      let sqliteRebuilt = false;
      if (input.engine === "sqlite" && fidelity !== "schema_only" && table.definition) {
        const restored = await sqliteRebuildAfterDropColumn(input, table);
        if (restored.fidelity === "full") {
          lines.push(...restored.sql);
          fidelity = restored.fidelity;
          relaxed = restored.relaxed;
          rowCount = restored.rows;
          sqliteRebuilt = true;
        } else {
          fidelity = restored.fidelity;
          relaxed = restored.relaxed || relaxed;
        }
      }
      if (!sqliteRebuilt) {
      const addNullable = fidelity === "schema_only" || populated;
      if (fidelity === "schema_only" && !column.nullable && !column.default && populated) relaxed = true;
      const addParts = [`ALTER TABLE ${qn(input.engine, table.schema, table.name)} ADD ${quote(input.engine, column.name)} ${sqlType(input.engine, column.type)}`];
      if (column.default) addParts.push(`DEFAULT ${column.default}`);
      if (!addNullable && !column.nullable) addParts.push("NOT NULL");
      lines.push(addParts.join(" "));
      if (fidelity !== "schema_only" && populated && keys.length > 0) {
        const captured = await captureRows({
          engine: input.engine,
          query: input.query,
          object: table,
          columns: [...keys, column.name],
          maxCaptureBytes: input.maxCaptureBytes,
          used: bytes(lines.join("\n")),
          emit: (row) => {
            const where = keys.map((key) => `${quote(input.engine, key)} = ${lit(input.engine, cell(row, key))}`).join(" AND ");
            return `UPDATE ${qn(input.engine, table.schema, table.name)} SET ${quote(input.engine, column.name)} = ${lit(input.engine, cell(row, column.name))} WHERE ${where}`;
          },
        });
        if (captured.overflow) {
          fidelity = lossyOrDeny(input.allowLossy, "DROP COLUMN data exceeds max_capture_bytes.");
          if (!column.nullable && !column.default) relaxed = true;
        } else {
          lines.push(...captured.statements);
          rowCount = captured.rowCount;
          if (!column.nullable) {
            lines.push(
              input.engine === "mysql" || input.engine === "mariadb"
                ? `ALTER TABLE ${qn(input.engine, table.schema, table.name)} MODIFY COLUMN ${quote(input.engine, column.name)} ${sqlType(input.engine, column.type)} NOT NULL`
                : input.engine === "sqlserver"
                  ? `ALTER TABLE ${qn(input.engine, table.schema, table.name)} ALTER COLUMN ${quote(input.engine, column.name)} ${mssqlType(column.type)} NOT NULL`
                  : `ALTER TABLE ${qn(input.engine, table.schema, table.name)} ALTER COLUMN ${quote(input.engine, column.name)} SET NOT NULL`,
            );
          }
        }
      }
      if (input.engine === "sqlserver" && column.default) {
        const named = table.constraints?.find((item) => item.kind === "default" && item.definition === column.default);
        if (named) lines.push(`ALTER TABLE ${qn(input.engine, table.schema, table.name)} ADD CONSTRAINT ${quote(input.engine, named.name)} DEFAULT ${column.default} FOR ${quote(input.engine, column.name)}`);
      }
      }
    } else if (renameInfo(sql).table || actions.includes("rename_table") || /\brename\s+to\b/i.test(sql) || /\brename\s+table\b/i.test(sql)) {
      const info = renameInfo(sql);
      if (!info.table) unsupported("RENAME TABLE could not be parsed.");
      const to = splitQualified(info.table.to, table.schema);
      if (input.engine === "mysql" || input.engine === "mariadb") lines.push(`RENAME TABLE ${qn(input.engine, to.schema, to.name)} TO ${qn(input.engine, table.schema, table.name)}`);
      else if (input.engine === "sqlserver") lines.push(`EXEC sp_rename N'${to.schema}.${to.name}', N'${table.name}', N'OBJECT'`);
      else lines.push(`ALTER TABLE ${qn(input.engine, to.schema, to.name)} RENAME TO ${quote(input.engine, table.name)}`);
    } else if (renameInfo(sql).column || actions.includes("rename_column") || /\brename\s+column\b/i.test(sql)) {
      const info = renameInfo(sql);
      if (!info.column) unsupported("RENAME COLUMN could not be parsed.");
      if (input.engine === "mysql" || input.engine === "mariadb") lines.push(`ALTER TABLE ${qn(input.engine, table.schema, table.name)} RENAME COLUMN ${quote(input.engine, info.column.to)} TO ${quote(input.engine, info.column.from)}`);
      else if (input.engine === "sqlserver") lines.push(`EXEC sp_rename N'${table.schema}.${table.name}.${info.column.to}', N'${info.column.from}', N'COLUMN'`);
      else lines.push(`ALTER TABLE ${qn(input.engine, table.schema, table.name)} RENAME COLUMN ${quote(input.engine, info.column.to)} TO ${quote(input.engine, info.column.from)}`);
    } else if (/\balter\s+column\b/i.test(sql) || /\bmodify\s+column\b/i.test(sql) || actions.includes("alter_column")) {
      if (input.engine === "sqlite") unsupported("SQLite cannot reverse this ALTER COLUMN without recreating the table.");
      const colMatch = /\b(?:alter|modify)\s+column\s+([A-Za-z_][\w$]*|"[^"]+"|`[^`]+`|\[[^\]]+\])/i.exec(sql);
      const column = table.columns?.find((item) => item.name.toLowerCase() === unquoteIdent(colMatch?.[1] ?? "").toLowerCase());
      if (!column) unsupported("The altered column is missing from the catalog snapshot.");
      if (/\btype\b/i.test(sql) && await tableHasRows(input.engine, input.query, table)) {
        fidelity = lossyOrDeny(input.allowLossy, "ALTER COLUMN type may truncate existing values.");
      }
      if (input.engine === "mysql" || input.engine === "mariadb") {
        lines.push(`ALTER TABLE ${qn(input.engine, table.schema, table.name)} MODIFY COLUMN ${columnSql(input.engine, column, table)}`);
      } else if (input.engine === "sqlserver") {
        lines.push(`ALTER TABLE ${qn(input.engine, table.schema, table.name)} ALTER COLUMN ${quote(input.engine, column.name)} ${mssqlType(column.type)} ${column.nullable ? "NULL" : "NOT NULL"}`);
        const named = table.constraints?.find((item) => item.kind === "default");
        if (column.default && named) {
          lines.push(`ALTER TABLE ${qn(input.engine, table.schema, table.name)} DROP CONSTRAINT ${quote(input.engine, named.name)}`);
          lines.push(`ALTER TABLE ${qn(input.engine, table.schema, table.name)} ADD CONSTRAINT ${quote(input.engine, named.name)} DEFAULT ${column.default} FOR ${quote(input.engine, column.name)}`);
        }
      } else {
        lines.push(`ALTER TABLE ${qn(input.engine, table.schema, table.name)} ALTER COLUMN ${quote(input.engine, column.name)} TYPE ${sqlType(input.engine, column.type)}`);
        lines.push(column.default
          ? `ALTER TABLE ${qn(input.engine, table.schema, table.name)} ALTER COLUMN ${quote(input.engine, column.name)} SET DEFAULT ${column.default}`
          : `ALTER TABLE ${qn(input.engine, table.schema, table.name)} ALTER COLUMN ${quote(input.engine, column.name)} DROP DEFAULT`);
        lines.push(column.nullable
          ? `ALTER TABLE ${qn(input.engine, table.schema, table.name)} ALTER COLUMN ${quote(input.engine, column.name)} DROP NOT NULL`
          : `ALTER TABLE ${qn(input.engine, table.schema, table.name)} ALTER COLUMN ${quote(input.engine, column.name)} SET NOT NULL`);
      }
    } else if (/\bdrop\s+constraint\b/i.test(sql) || actions.includes("drop_constraint")) {
      const match = /\bdrop\s+constraint\s+(?:if\s+exists\s+)?([A-Za-z_][\w$]*|"[^"]+"|`[^`]+`|\[[^\]]+\])/i.exec(sql);
      const constraint = table.constraints?.find((item) => item.name.toLowerCase() === unquoteIdent(match?.[1] ?? "").toLowerCase());
      if (!constraint?.definition && constraint?.kind !== "primary") unsupported("The dropped constraint is missing from the catalog snapshot.");
      if (constraint?.kind === "primary") lines.push(`ALTER TABLE ${qn(input.engine, table.schema, table.name)} ADD CONSTRAINT ${quote(input.engine, constraint.name)} PRIMARY KEY (${constraint.columns.map((col) => quote(input.engine, col)).join(", ")})`);
      else if (constraint?.kind === "unique") lines.push(`ALTER TABLE ${qn(input.engine, table.schema, table.name)} ADD CONSTRAINT ${quote(input.engine, constraint.name)} UNIQUE (${constraint.columns.map((col) => quote(input.engine, col)).join(", ")})`);
      else if (constraint?.definition) lines.push(`ALTER TABLE ${qn(input.engine, table.schema, table.name)} ADD CONSTRAINT ${quote(input.engine, constraint.name)} ${constraint.kind === "check" ? `CHECK ${constraint.definition}` : constraint.definition}`);
    } else if (/\badd\s+constraint\b/i.test(sql) || actions.includes("add_constraint")) {
      const match = /\badd\s+constraint\s+([A-Za-z_][\w$]*|"[^"]+"|`[^`]+`|\[[^\]]+\])/i.exec(sql);
      if (!match) unsupported("ADD CONSTRAINT name could not be parsed.");
      lines.push(`ALTER TABLE ${qn(input.engine, table.schema, table.name)} DROP CONSTRAINT ${quote(input.engine, unquoteIdent(match[1]))}`);
    } else if (/\benable\s+row\s+level\s+security\b/i.test(sql)) {
      lines.push(table.rowSecurity ? `ALTER TABLE ${qn("postgres", table.schema, table.name)} ENABLE ROW LEVEL SECURITY` : `ALTER TABLE ${qn("postgres", table.schema, table.name)} DISABLE ROW LEVEL SECURITY`);
    } else if (/\bdisable\s+row\s+level\s+security\b/i.test(sql)) {
      lines.push(table.rowSecurity ? `ALTER TABLE ${qn("postgres", table.schema, table.name)} ENABLE ROW LEVEL SECURITY` : `ALTER TABLE ${qn("postgres", table.schema, table.name)} DISABLE ROW LEVEL SECURITY`);
    } else if (/\bno\s+force\s+row\s+level\s+security\b/i.test(sql) || /\bforce\s+row\s+level\s+security\b/i.test(sql)) {
      lines.push(table.forceRowSecurity ? `ALTER TABLE ${qn("postgres", table.schema, table.name)} FORCE ROW LEVEL SECURITY` : `ALTER TABLE ${qn("postgres", table.schema, table.name)} NO FORCE ROW LEVEL SECURITY`);
    } else {
      unsupported("This ALTER TABLE variant has no deterministic inverse.");
    }
  } else if (op === "rls_policy") {
    const policyName = /\b(?:create|alter|drop)\s+policy\s+(?:if\s+exists\s+)?([A-Za-z_][\w$]*|"[^"]+")/i.exec(sql)?.[1];
    const pname = policyName ? unquoteIdent(policyName) : "";
    const policy = snapshot.objects.find((object) => object.kind === "policy" && object.name.toLowerCase() === pname.toLowerCase());
    const host = snapshot.objects.find((object) => object.kind === "table") ?? table;
    if (!host) unsupported("The policy table is missing from the catalog snapshot.");
    if (/\bcreate\s+policy\b/i.test(sql)) {
      if (!pname) unsupported("CREATE POLICY name could not be parsed.");
      lines.push(`DROP POLICY ${quote("postgres", pname)} ON ${qn("postgres", host.schema, host.name)}`);
    } else {
      const previous = policy?.policies?.[0] ?? host.policies?.find((item) => item.name.toLowerCase() === pname.toLowerCase());
      if (!previous) unsupported("The previous policy definition is missing from the catalog snapshot.");
      if (/\bdrop\s+policy\b/i.test(sql) || /\balter\s+policy\b/i.test(sql)) {
        if (/\balter\s+policy\b/i.test(sql)) lines.push(`DROP POLICY ${quote("postgres", previous.name)} ON ${qn("postgres", host.schema, host.name)}`);
        lines.push(policySql(host.schema, host.name, previous));
      } else unsupported("This RLS statement has no deterministic inverse.");
    }
  } else if (op === "routine") {
    const routineMatch = /\b(?:create(?:\s+or\s+replace)?|drop)\s+(function|procedure|trigger)\s+(?:if\s+(?:not\s+)?exists\s+)?([A-Za-z_][\w$]*|"[^"]+"|`[^`]+`|\[[^\]]+\]|(?:[A-Za-z_][\w$]*|"[^"]+")\s*\.\s*(?:[A-Za-z_][\w$]*|"[^"]+"))/i.exec(sql);
    const kind = (routineMatch?.[1] ?? (actions.some((action) => action.includes("trigger")) ? "trigger" : actions.some((action) => action.includes("procedure")) ? "procedure" : "function")).toLowerCase();
    const rname = routineMatch ? splitQualified(routineMatch[2], schema).name : name;
    const routine = snapshot.objects.find((object) => object.kind === kind && object.name.toLowerCase() === rname.toLowerCase())
      ?? snapshot.objects.find((object) => (object.kind === "function" || object.kind === "procedure" || object.kind === "trigger") && object.exists && object.name.toLowerCase() === rname.toLowerCase());
    if (/\bdrop\s+(function|procedure|trigger)\b/i.test(sql) || /\bor\s+replace\b/i.test(sql)) {
      const def = routine?.definition || routine?.showCreateRaw;
      if (!routine?.exists || !def) unsupported("The previous routine definition is missing from the catalog snapshot.");
      lines.push(def);
    } else {
      if (!rname) unsupported("The routine name could not be parsed.");
      if (kind === "trigger") {
        const host = snapshot.objects.find((object) => object.kind === "table");
        lines.push(input.engine === "postgres"
          ? `DROP TRIGGER ${quote(input.engine, rname)} ON ${qn(input.engine, host?.schema ?? schema, host?.name ?? "")}`
          : input.engine === "mysql" || input.engine === "mariadb"
            ? `DROP TRIGGER ${quote(input.engine, rname)}`
            : `DROP TRIGGER ${qn(input.engine, schema, rname)}`);
      } else if (kind === "procedure") {
        lines.push(input.engine === "postgres" ? `DROP PROCEDURE ${qn(input.engine, schema, rname)}(${routine?.signature ?? ""})` : `DROP PROCEDURE ${qn(input.engine, schema, rname)}`);
      } else {
        lines.push(input.engine === "postgres" ? `DROP FUNCTION ${qn(input.engine, schema, rname)}(${routine?.signature ?? ""})` : `DROP FUNCTION ${qn(input.engine, schema, rname)}`);
      }
    }
  } else if (op === "grant_revoke") {
    const parsed = parseGrant(sql);
    const host = table ?? snapshot.objects.find((object) => object.kind === "table" || object.kind === "view");
    if (!parsed || !host) unsupported("GRANT/REVOKE could not be parsed against the catalog snapshot.");
    const held = heldPrivileges(host.privileges, parsed.grantee);
    if (parsed.revoke) {
      for (const privilege of parsed.privileges) {
        if (held.has(privilege)) lines.push(grantSql(input.engine, host.schema, host.name, privilege, parsed.grantee, false));
      }
    } else {
      for (const privilege of parsed.privileges) {
        if (!held.has(privilege)) lines.push(grantSql(input.engine, host.schema, host.name, privilege, parsed.grantee, true));
      }
    }
    if (lines.length === 0) lines.push(`SELECT 1`);
  } else {
    unsupported("This managed DDL statement has no deterministic inverse.");
  }

  extraProbes.push({ kind: "post_witness_equals", witness: preCatalogWitness });
  const statements = lines.filter(Boolean);
  const inverseSql = `${statements.join(";\n")};\n`;
  return {
    sql: inverseSql,
    statements,
    statementFingerprint: statementFingerprint(input.sql),
    scope: "schema",
    rollbackFidelity: fidelity,
    relaxedNotNullForLossyRestore: relaxed,
    nonTransactionalDdl: concurrent,
    catalogProbes: probesFor(snapshot.objects, extraProbes),
    affectedObjects,
    preCatalogWitness,
    rowCount,
  };
}
