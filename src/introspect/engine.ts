// Pure introspect engine: catalog snapshot -> classified tables + in-memory YAML.
import { applyRecommendedTenant, classifyTable, recommendedTenantColumn } from "./classify.ts";
import { mysqlIntrospect } from "./dialects/mysql.ts";
import { postgresIntrospect } from "./dialects/postgres.ts";
import { sqliteIntrospect } from "./dialects/sqlite.ts";
import { sqlServerIntrospect } from "./dialects/sqlserver.ts";
import { emitAgent, emitConnectionNote, emitGuards, emitRollback, emitRoute, fileId, policyBase } from "./emit-yaml.ts";
import type {
  IntrospectDialectDriver,
  IntrospectInput,
  IntrospectReport,
  IntrospectWarning,
  IntrospectedTable,
} from "./types.ts";

export const DEFAULT_MAX_TABLES = 50;

function driverFor(dialect: IntrospectInput["dialect"]): IntrospectDialectDriver {
  if (dialect === "postgres") return postgresIntrospect;
  if (dialect === "sqlserver") return sqlServerIntrospect;
  if (dialect === "sqlite") return sqliteIntrospect;
  return mysqlIntrospect;
}

/** Keep route and guard file ids unique when two schemas share a table name. */
function assignPolicyIds(tables: IntrospectedTable[], defaultSchema: string): Map<IntrospectedTable, string> {
  const ids = new Map<IntrospectedTable, string>();
  const used = new Set<string>();
  for (const table of tables) {
    const preferred = fileId(policyBase(table, defaultSchema));
    let id = preferred;
    if (used.has(id) && table.schema) id = fileId(`${table.schema}-${table.name}`);
    let n = 2;
    while (used.has(id)) {
      id = fileId(`${policyBase(table, defaultSchema)}-${n}`);
      n++;
    }
    used.add(id);
    ids.set(table, id);
  }
  return ids;
}

export async function runIntrospect(input: IntrospectInput): Promise<IntrospectReport> {
  const snapshot = await driverFor(input.dialect).read(input.query, input);
  const maxTables = input.options?.maxTables ?? DEFAULT_MAX_TABLES;
  const warnings: IntrospectWarning[] = [];
  const classified = snapshot.tables.map(classifyTable);
  const system = classified.filter((table) => table.skip_reason === "system_or_migration_table");
  const visible = classified.filter((table) => table.skip_reason !== "system_or_migration_table");
  const kept = visible.slice(0, Math.max(0, maxTables));
  const tenant = recommendedTenantColumn(kept);
  for (const table of kept) applyRecommendedTenant(table, tenant);
  const omitted = visible.length - kept.length;
  if (omitted > 0) {
    warnings.push({
      code: "table_limit_reached",
      message: `${omitted} table(s) were omitted because maxTables is ${maxTables}. Pass tables to choose which ones to inspect.`,
    });
  }
  if (kept.length === 0) {
    warnings.push({ code: "no_user_tables_found", message: "No user tables or views were visible to this role." });
  }

  const prefix = "claix";
  const files = [emitConnectionNote(prefix), emitRollback(prefix)];
  let excluded = 0;
  let routes = 0;
  let guards = 0;
  const routeIds: string[] = [];
  const policyIds = assignPolicyIds(kept.filter((table) => !table.skip_reason), snapshot.defaultSchema);

  for (const table of kept) {
    const target = table.schema && table.schema !== snapshot.defaultSchema ? `${table.schema}.${table.name}` : table.name;
    if (table.skip_reason === "sensitive_credential_table") {
      warnings.push({
        code: "skipped_sensitive_table",
        target,
        message: `${target} looks like a credential or session store, so no Retrieve route or Guard was generated.`,
      });
      continue;
    }
    if (table.skip_reason === "no_safe_columns") {
      warnings.push({
        code: "all_columns_sensitive",
        target,
        message: `${target} has no column that is safe to expose, so no Retrieve route was generated.`,
      });
      continue;
    }
    excluded += table.columns.filter((column) => column.sensitivity !== "none").length;
    const id = policyIds.get(table) ?? fileId(policyBase(table, snapshot.defaultSchema));
    const route = emitRoute(table, snapshot.defaultSchema, prefix, id);
    if (route) {
      files.push(route);
      routes++;
      routeIds.push(id);
    }
    if (table.kind === "table") {
      if (table.primary_key.length === 0) {
        warnings.push({
          code: "table_missing_primary_key",
          target,
          message: `${target} has no primary key, so generated guards set rollback: false.`,
        });
      }
      if (!table.detected_tenant_column) {
        warnings.push({
          code: "no_tenant_column_detected",
          target,
          message: `${target} has no tenant column. Review row-level scoping before exposing it.`,
        });
      }
      const generated = emitGuards(table, snapshot.defaultSchema, prefix, id);
      files.push(...generated);
      guards += generated.length;
    }
  }

  const agent = emitAgent(prefix, routeIds, kept, tenant, snapshot.defaultSchema, policyIds);
  if (agent) files.push(agent);

  const sensitive = kept.filter((table) => table.skip_reason === "sensitive_credential_table").length;
  return {
    ok: true,
    connection: { dialect: input.dialect, database: snapshot.database, default_schema: snapshot.defaultSchema },
    summary: {
      inspected_tables: kept.length,
      skipped_system_tables: system.length,
      skipped_sensitive_tables: sensitive,
      generated_routes: routes,
      generated_guards: guards,
      excluded_sensitive_columns: excluded,
    },
    ...(tenant ? { recommended_tenant_column: tenant } : {}),
    tables: [...system, ...kept],
    files,
    warnings,
  };
}

export type { IntrospectedTable };
