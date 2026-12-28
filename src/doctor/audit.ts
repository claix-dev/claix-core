// Forensic READ ONLY audit of a live catalog. Reuses introspect for tables/columns
// and doctor dialect drivers for role facts, keys, triggers and inbound FKs.
import { applyRecommendedTenant, classifyTable, recommendedTenantColumn } from "../introspect/classify.ts";
import { runIntrospect } from "../introspect/engine.ts";
import type { IntrospectedTable, RawColumn } from "../introspect/types.ts";
import { auditClassifyColumn, auditSkipTable, tableHasTenantCandidate } from "./audit-classify.ts";
import type { AuditFinding, AuditInput, AuditReport, AuditRlsBridge } from "./audit-types.ts";
import { mysqlDriver } from "./dialects/mysql.ts";
import { postgresDriver } from "./dialects/postgres.ts";
import { sqliteDriver } from "./dialects/sqlite.ts";
import { sqlServerDriver } from "./dialects/sqlserver.ts";
import { unindexedInboundFks } from "./fk-indexes.ts";
import type { DoctorDialectDriver, DoctorInput, DoctorQuery, TableFacts } from "./types.ts";

const MAX_TABLES = 500;
const PG_FILE_ROLES = ["pg_read_server_files", "pg_write_server_files", "pg_execute_server_program", "service_role", "supabase_admin"];
const MYSQL_DANGEROUS = ["SUPER", "GRANT OPTION", "FILE", "SHUTDOWN", "DROP", "ALTER", "ALL PRIVILEGES"];

const text = (value: unknown) => (value === null || value === undefined ? "" : String(value));
const truthy = (value: unknown) => value === true || value === "t" || value === "true" || value === "on" || Number(value) === 1;

function driverFor(dialect: AuditInput["dialect"]): DoctorDialectDriver {
  if (dialect === "postgres") return postgresDriver;
  if (dialect === "sqlserver") return sqlServerDriver;
  if (dialect === "sqlite") return sqliteDriver;
  return mysqlDriver;
}

function dummyInput(input: AuditInput): DoctorInput {
  return {
    dialect: input.dialect,
    query: input.query,
    policies: { retrieveRoutes: [], guards: [], rollback: { allowApply: false } },
    defaultSchema: input.defaultSchema,
  };
}

async function rows(query: DoctorQuery, sql: string, params: unknown[] = []) {
  return (await query(sql, params)).rows;
}

function reclassify(table: IntrospectedTable): IntrospectedTable {
  const columns = table.columns.map((column) => {
    const raw: RawColumn = {
      name: column.name,
      data_type: column.data_type,
      nullable: column.nullable,
      is_generated: column.is_generated,
      is_identity_or_serial: column.is_identity_or_serial,
      has_default: column.has_default,
    };
    const classified = auditClassifyColumn(raw);
    return { ...column, sensitivity: classified.sensitivity, ...(classified.reason ? { sensitivity_reason: classified.reason } : { sensitivity_reason: undefined }) };
  });
  const skip = auditSkipTable(table.name) ?? (columns.some((column) => column.sensitivity === "none" || column.sensitivity === "pii") ? undefined : "no_safe_columns");
  return { ...table, columns, skip_reason: skip };
}

function add(findings: AuditFinding[], finding: AuditFinding) {
  findings.push(finding);
}

async function probePostgresPrivileges(query: DoctorQuery, findings: AuditFinding[]) {
  const role = (await rows(query, "select rolsuper, rolbypassrls, rolcreatedb, rolcreaterole from pg_roles where rolname = current_user"))[0] ?? {};
  const flags = [
    truthy(role.rolsuper) ? "SUPERUSER" : "",
    truthy(role.rolbypassrls) ? "BYPASSRLS" : "",
    truthy(role.rolcreatedb) ? "CREATEDB" : "",
    truthy(role.rolcreaterole) ? "CREATEROLE" : "",
  ].filter(Boolean);
  if (flags.length) {
    add(findings, { code: "excessive_role_privileges", severity: "critical", message: `The connected role holds ${flags.join(", ")}.` });
  }
  for (const name of PG_FILE_ROLES) {
    try {
      const hit = await rows(query, "select pg_has_role(current_user, oid, 'USAGE') as m from pg_roles where rolname = $1", [name]);
      if (hit.length && truthy(hit[0].m)) {
        add(findings, { code: "excessive_role_privileges", severity: "critical", message: `The connected role is a member of ${name}.` });
      }
    } catch {
      add(findings, { code: "introspection_limited", severity: "info", message: `Membership in ${name} could not be checked.` });
    }
  }
}

async function probeMysqlPrivileges(query: DoctorQuery, findings: AuditFinding[]) {
  const lines = (await rows(query, "show grants")).map((row) => text(Object.values(row)[0]).toUpperCase());
  const blob = lines.join("\n");
  for (const priv of MYSQL_DANGEROUS) {
    if (blob.includes(priv)) {
      add(findings, { code: "excessive_role_privileges", severity: priv === "DROP" || priv === "ALTER" ? "high" : "critical", message: `The connected account holds ${priv}.` });
    }
  }
  if (/\bWITH GRANT OPTION\b/.test(blob)) {
    add(findings, { code: "excessive_role_privileges", severity: "critical", message: "The connected account holds GRANT OPTION." });
  }
}

async function probeSqlServerPrivileges(query: DoctorQuery, findings: AuditFinding[]) {
  const yes = async (sql: string) => truthy((await rows(query, sql))[0]?.ok);
  if (await yes("select IS_SRVROLEMEMBER(N'sysadmin') as ok")) {
    add(findings, { code: "excessive_role_privileges", severity: "critical", message: "The connected login is a member of sysadmin." });
  }
  if (await yes("select IS_MEMBER(N'db_owner') as ok")) {
    add(findings, { code: "excessive_role_privileges", severity: "critical", message: "The connected user is a member of db_owner." });
  }
  if (await yes("select IS_MEMBER(N'db_ddladmin') as ok")) {
    add(findings, { code: "excessive_role_privileges", severity: "high", message: "The connected user is a member of db_ddladmin." });
  }
  if (await yes("select HAS_PERMS_BY_NAME(NULL, 'DATABASE', 'CONTROL') as ok")) {
    add(findings, { code: "excessive_role_privileges", severity: "critical", message: "The connected user holds CONTROL on the database." });
  }
}

async function probePostgresRls(query: DoctorQuery, tables: IntrospectedTable[], findings: AuditFinding[]) {
  for (const table of tables) {
    if (table.kind !== "table" || table.skip_reason === "system_or_migration_table") continue;
    const schema = table.schema ?? "public";
    try {
      const meta = (await rows(query,
        "select c.relrowsecurity as rls, c.relforcerowsecurity as force, pg_has_role(current_user, c.relowner, 'USAGE') as owner " +
        "from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = $1 and c.relname = $2",
        [schema, table.name]))[0];
      if (!meta) continue;
      const tenant = tableHasTenantCandidate(table.columns);
      const bump = tenant ? "high" as const : "medium" as const;
      if (!truthy(meta.rls)) {
        add(findings, {
          code: "rls_disabled_on_exposed_table",
          severity: tenant ? "critical" : bump,
          target: { schema, table: table.name },
          message: `${schema}.${table.name} is readable and row-level security is off${tenant ? ` (tenant column ${tenant})` : ""}.`,
        });
      } else {
        const policies = await rows(query, "select policyname from pg_policies where schemaname = $1 and tablename = $2", [schema, table.name]);
        if (policies.length === 0) {
          add(findings, {
            code: "rls_enabled_without_policies",
            severity: tenant ? "critical" : "high",
            target: { schema, table: table.name },
            message: `${schema}.${table.name} has RLS enabled and zero policies${tenant ? ` (tenant column ${tenant})` : ""}.`,
          });
        }
        if (truthy(meta.owner) && !truthy(meta.force)) {
          add(findings, {
            code: "table_owner_ddl_risk",
            severity: "high",
            target: { schema, table: table.name },
            message: `The connected role owns ${schema}.${table.name} and FORCE ROW LEVEL SECURITY is off, so the owner bypasses RLS.`,
          });
        }
      }
      if (truthy(meta.owner)) {
        add(findings, {
          code: "table_owner_ddl_risk",
          severity: "high",
          target: { schema, table: table.name },
          message: `The connected role owns ${schema}.${table.name} and can DROP, ALTER or TRUNCATE it.`,
        });
      }
    } catch {
      add(findings, { code: "introspection_limited", severity: "high", target: { schema, table: table.name }, message: `RLS posture of ${schema}.${table.name} could not be verified.` });
    }
  }
  try {
    const fns = await rows(query,
      "select n.nspname as schema, p.proname as name from pg_proc p join pg_namespace n on n.oid = p.pronamespace " +
      "where p.prosecdef and n.nspname not like 'pg\\_%' and n.nspname <> 'information_schema' " +
      "and (has_function_privilege('public', p.oid, 'EXECUTE') or has_function_privilege(current_user, p.oid, 'EXECUTE')) " +
      "order by 1, 2 limit 200");
    for (const fn of fns) {
      add(findings, {
        code: "exposed_security_definer_function",
        severity: "high",
        target: { schema: text(fn.schema), function: text(fn.name) },
        message: `SECURITY DEFINER function ${text(fn.schema)}.${text(fn.name)} is executable by PUBLIC or the current role.`,
      });
    }
  } catch {
    add(findings, { code: "introspection_limited", severity: "high", message: "SECURITY DEFINER functions could not be listed." });
  }
}

const SETTING_KEY = /current_setting\(\s*'([a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+)'/gi;
const CLAIM_KEY = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;

function sourceForSetting(name: string): string | null {
  const folded = name.toLowerCase();
  if (folded === "app.user_id" || folded.endsWith(".user_id") || folded.endsWith(".principal_id")) return "principal_id";
  if (folded === "app.tenant_id" || folded.endsWith(".tenant_id")) return "tenant";
  if (folded === "app.agent_id" || folded.endsWith(".agent_id")) return "agent_id";
  const leaf = folded.split(".").pop() ?? "";
  return CLAIM_KEY.test(leaf) ? `claims.${leaf}` : null;
}

async function probePostgresRlsBridge(query: DoctorQuery, tables: IntrospectedTable[], findings: AuditFinding[]): Promise<AuditRlsBridge | null> {
  const protectedTables: string[] = [];
  const unprotectedPublic: string[] = [];
  const setLocal: Record<string, string> = {};
  let supabase = false;
  let authenticated = false;
  try {
    const authSchema = truthy((await rows(query, "select exists(select 1 from pg_namespace where nspname = 'auth') as ok"))[0]?.ok);
    const authUid = truthy((await rows(query, "select exists(select 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'auth' and p.proname = 'uid') as ok"))[0]?.ok);
    authenticated = truthy((await rows(query, "select exists(select 1 from pg_roles where rolname = 'authenticated') as ok"))[0]?.ok);
    const policies = await rows(query, "select schemaname, tablename, coalesce(qual, '') as qual, coalesce(with_check, '') as with_check from pg_policies");
    for (const policy of policies) {
      const expr = `${text(policy.qual)} ${text(policy.with_check)}`;
      if (/auth\.uid\s*\(|auth\.jwt\s*\(|request\.jwt\.claim/i.test(expr)) supabase = true;
      SETTING_KEY.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = SETTING_KEY.exec(expr))) {
        const source = sourceForSetting(match[1]);
        if (source) setLocal[match[1].toLowerCase()] = source;
      }
    }
    if (authSchema && (authUid || authenticated)) supabase = true;
    for (const table of tables) {
      if (table.kind !== "table" || table.skip_reason === "system_or_migration_table") continue;
      const schema = table.schema ?? "public";
      const meta = (await rows(query,
        "select c.relrowsecurity as rls from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = $1 and c.relname = $2",
        [schema, table.name]))[0];
      const label = `${schema}.${table.name}`;
      if (truthy(meta?.rls) && supabase) protectedTables.push(label);
      if (schema === "public" && !truthy(meta?.rls)) unprotectedPublic.push(label);
    }
  } catch {
    add(findings, { code: "introspection_limited", severity: "high", message: "PostgreSQL RLS bridge posture could not be verified." });
    return null;
  }
  if (supabase) {
    add(findings, {
      code: "supabase_rls_detected",
      severity: "info",
      message: protectedTables.length
        ? `Supabase RLS is active on ${protectedTables.join(", ")}. ${unprotectedPublic.length ? `public tables without RLS: ${unprotectedPublic.join(", ")}.` : "Every scanned public table has RLS."}`
        : `Supabase auth helpers are present. ${unprotectedPublic.length ? `public tables without RLS: ${unprotectedPublic.join(", ")}.` : "No scanned table has RLS yet."}`,
    });
    return { supabase: true, preset: "supabase", set_local: {}, local_role: authenticated ? "authenticated" : null, protected_tables: protectedTables, unprotected_public: unprotectedPublic };
  }
  if (Object.keys(setLocal).length) {
    add(findings, {
      code: "postgres_rls_settings_detected",
      severity: "info",
      message: `RLS policies read ${Object.keys(setLocal).join(", ")}. --emit-config will write a matching rls_bridge.set_local map.`,
    });
    return { supabase: false, preset: null, set_local: setLocal, local_role: null, protected_tables: protectedTables, unprotected_public: unprotectedPublic };
  }
  return null;
}

function canSelectColumn(privs: { table: { SELECT: boolean }; columns: { SELECT: Set<string> } }, column: string): boolean {
  return privs.columns.SELECT.has(column.toLowerCase());
}

async function probeColumns(
  input: AuditInput,
  driver: DoctorDialectDriver,
  tables: IntrospectedTable[],
  findings: AuditFinding[],
) {
  const doctorInput = dummyInput(input);
  for (const table of tables) {
    const schema = table.schema ?? input.defaultSchema;
    let selectable = new Set(table.columns.map((column) => column.name.toLowerCase()));
    try {
      const facts = await driver.table(input.query, schema, table.name, doctorInput);
      if (facts.exists) {
        const privs = await driver.privileges(input.query, facts, doctorInput);
        selectable = new Set(
          table.columns.filter((column) => canSelectColumn(privs, column.name)).map((column) => column.name.toLowerCase()),
        );
      }
    } catch {
      add(findings, {
        code: "introspection_limited",
        severity: "high",
        target: { schema, table: table.name },
        message: `SELECT privilege on ${schema}.${table.name} columns could not be verified.`,
      });
      continue;
    }
    if (table.skip_reason === "sensitive_credential_table" && selectable.size > 0) {
      add(findings, {
        code: "exposed_secret_column",
        severity: "critical",
        target: { schema, table: table.name },
        message: `${table.name} looks like a credential or session store and is readable by this role.`,
      });
    }
    for (const column of table.columns) {
      if (!selectable.has(column.name.toLowerCase())) continue;
      if (column.sensitivity === "secret") {
        add(findings, {
          code: "exposed_secret_column",
          severity: /password|secret|private_key|api_?key/i.test(column.name) ? "critical" : "high",
          target: { schema, table: table.name, column: column.name },
          message: `${table.name}.${column.name} looks like a secret and this role holds SELECT on that column.`,
        });
      } else if (column.sensitivity === "pii") {
        add(findings, {
          code: "unmasked_pii_column",
          severity: /ssn|tax_id|nif|iban|card/i.test(column.name) ? "high" : "medium",
          target: { schema, table: table.name, column: column.name },
          message: `${table.name}.${column.name} looks like personal data and this role holds SELECT on that column.`,
        });
      }
    }
  }
}

async function probeTableOps(
  input: AuditInput,
  driver: DoctorDialectDriver,
  tables: IntrospectedTable[],
  findings: AuditFinding[],
) {
  const doctorInput = dummyInput(input);
  for (const table of tables) {
    if (table.kind !== "table" || table.skip_reason === "system_or_migration_table") continue;
    const schema = table.schema ?? input.defaultSchema;
    let facts: TableFacts;
    try {
      facts = await driver.table(input.query, schema, table.name, doctorInput);
    } catch {
      add(findings, { code: "introspection_limited", severity: "medium", target: { schema, table: table.name }, message: `Catalog facts for ${schema}.${table.name} could not be read.` });
      continue;
    }
    if (!facts.exists) continue;
    if (facts.primaryKey.length === 0) {
      add(findings, {
        code: "missing_primary_key",
        severity: "high",
        target: { schema, table: table.name },
        message: `${schema}.${table.name} has no PRIMARY KEY, so Guard cannot bind execute_on_allow or row rollback.`,
      });
    }
    if (facts.cascadingRefs.length) {
      add(findings, {
        code: "cascade_or_trigger_side_effect",
        severity: "medium",
        target: { schema, table: table.name },
        message: `${schema}.${table.name} has inbound foreign keys with ON DELETE/UPDATE CASCADE, SET NULL or SET DEFAULT: ${facts.cascadingRefs.join(", ")}.`,
      });
    }
    if (facts.triggers.length) {
      add(findings, {
        code: "cascade_or_trigger_side_effect",
        severity: "medium",
        target: { schema, table: table.name },
        message: `${schema}.${table.name} has active triggers: ${facts.triggers.join(", ")}.`,
      });
    }
    if (input.dialect !== "mysql" && input.dialect !== "mariadb") {
      try {
        const missing = await unindexedInboundFks(input.query, input.dialect, schema, table.name);
        for (const fk of missing) {
          add(findings, {
            code: "unindexed_foreign_key",
            severity: "medium",
            target: { schema: fk.schema, table: fk.table, column: fk.columns[0] },
            message: `Inbound foreign key ${fk.table}(${fk.columns.join(", ")}) referencing ${schema}.${table.name} has no prefix index.`,
          });
        }
      } catch {
        add(findings, { code: "introspection_limited", severity: "info", target: { schema, table: table.name }, message: `Inbound foreign-key indexes of ${schema}.${table.name} could not be checked.` });
      }
    }
  }
}

export async function runAudit(input: AuditInput): Promise<AuditReport> {
  const findings: AuditFinding[] = [];
  const driver = driverFor(input.dialect);
  const doctorInput = dummyInput(input);
  const server = await driver.server(input.query, doctorInput);
  if (server.superuser) {
    add(findings, { code: "excessive_role_privileges", severity: "critical", message: `The connected role is over-privileged: ${server.superuser}.` });
  }
  if (server.bypassRls) {
    add(findings, { code: "excessive_role_privileges", severity: "critical", message: "The connected role can bypass row-level security." });
  }
  if (server.ddl) {
    add(findings, { code: "table_owner_ddl_risk", severity: "high", message: `The connected role can change schema: ${server.ddl}.` });
  }

  if (input.dialect === "postgres") await probePostgresPrivileges(input.query, findings);
  else if (input.dialect === "mysql" || input.dialect === "mariadb") await probeMysqlPrivileges(input.query, findings);
  else if (input.dialect === "sqlserver") await probeSqlServerPrivileges(input.query, findings);

  const snapshot = await runIntrospect({ dialect: input.dialect, query: input.query, options: { maxTables: MAX_TABLES, includeViews: false } });
  const classified = snapshot.tables.map((table) => reclassify(classifyTable({
    schema: table.schema ?? snapshot.connection.default_schema ?? input.defaultSchema,
    name: table.name,
    kind: table.kind,
    columns: table.columns.map((column) => ({
      name: column.name,
      data_type: column.data_type,
      nullable: column.nullable,
      is_generated: column.is_generated,
      is_identity_or_serial: column.is_identity_or_serial,
      has_default: column.has_default,
    })),
    primary_key: table.primary_key,
    foreign_keys: table.foreign_keys,
  })));
  const tenant = recommendedTenantColumn(classified);
  for (const table of classified) applyRecommendedTenant(table, tenant);

  await probeColumns(input, driver, classified, findings);
  if (input.dialect === "postgres") await probePostgresRls(input.query, classified, findings);
  const rlsBridge = input.dialect === "postgres" ? await probePostgresRlsBridge(input.query, classified, findings) : null;
  await probeTableOps(input, driver, classified, findings);

  const summary = {
    critical: findings.filter((item) => item.severity === "critical").length,
    high: findings.filter((item) => item.severity === "high").length,
    medium: findings.filter((item) => item.severity === "medium").length,
    info: findings.filter((item) => item.severity === "info").length,
    tables: classified.length,
  };
  return {
    ok: summary.critical === 0 && summary.high === 0,
    connection: {
      dialect: input.dialect,
      server_version: server.connection.server_version,
      database: server.connection.database,
      current_user: server.connection.current_user,
    },
    summary,
    findings,
    tables: classified,
    default_schema: snapshot.connection.default_schema || input.defaultSchema,
    rls_bridge: rlsBridge,
  };
}
