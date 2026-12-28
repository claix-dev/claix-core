// `claix doctor` engine: crosses the loaded policies with the live catalog and the
// effective privileges of the connected role. Pure: it only calls the injected
// READ ONLY query (and the optional SQLite file check), so Claix Cloud can reuse it.
import { unindexedFkWarnings } from "./fk-indexes.ts";
import { mysqlDriver } from "./dialects/mysql.ts";
import { postgresDriver } from "./dialects/postgres.ts";
import { sqliteDriver } from "./dialects/sqlite.ts";
import { sqlServerDriver } from "./dialects/sqlserver.ts";
import {
  grantAlterSql,
  grantSchemaUsageSql,
  grantSequenceSql,
  grantSql,
  orderRemediation,
  revokeSql,
  type Grantee,
} from "./remediation.ts";
import type {
  DoctorDialectDriver,
  DoctorFinding,
  DoctorGuardPolicy,
  DoctorInput,
  DoctorQuery,
  DoctorReport,
  Privilege,
  ServerFacts,
  TableFacts,
  TablePrivileges,
} from "./types.ts";

export const MAX_SCANNED_TABLES = 500;

const SENSITIVE_NAME = /(password|passwd|secret|token|credential|api_?key|session|oauth|private_key)/i;
const DML = new Set(["insert", "update", "delete"]);
/** Duplicated from guard statements so this module stays inside src/doctor. */
const MANAGED_DDL = new Set(["create", "alter", "drop", "truncate"]);

/** Server facts for one READ ONLY session. Used for the optional DDL connection. */
export async function readServerFacts(input: { dialect: DoctorInput["dialect"]; query: DoctorQuery; defaultSchema: string }): Promise<ServerFacts> {
  return driverFor(input.dialect).server(input.query, {
    ...input,
    policies: { retrieveRoutes: [], guards: [], rollback: { allowApply: false } },
  });
}

function driverFor(dialect: DoctorInput["dialect"]): DoctorDialectDriver {
  if (dialect === "postgres") return postgresDriver;
  if (dialect === "sqlserver") return sqlServerDriver;
  if (dialect === "sqlite") return sqliteDriver;
  return mysqlDriver;
}

function splitName(qualified: string, defaultSchema: string): { schema: string; table: string } {
  const dot = qualified.indexOf(".");
  if (dot < 0) return { schema: defaultSchema, table: qualified };
  return { schema: qualified.slice(0, dot), table: qualified.slice(dot + 1) };
}

const key = (schema: string, table: string) => `${schema.toLowerCase()}.${table.toLowerCase()}`;

/** Privileges the policies need on one table, with the columns they touch. */
type Need = {
  schema: string;
  table: string;
  /** Columns policies read (Retrieve projections, Guard rules). Empty means the whole table. */
  readColumns: Set<string>;
  retrieve: Set<string>;
  guards: Set<string>;
  /** Columns each write verb needs. `null` means the whole table. */
  writes: Map<Privilege, Set<string> | null>;
  /** Why each write is needed, for messages. */
  writeReasons: Map<Privilege, string[]>;
  rollbackGuards: DoctorGuardPolicy[];
  executeGuards: DoctorGuardPolicy[];
  invariantGuards: Set<string>;
};

export async function runDoctor(input: DoctorInput): Promise<DoctorReport> {
  const driver = driverFor(input.dialect);
  const findings: DoctorFinding[] = [];
  const add = (finding: DoctorFinding) => findings.push(finding);
  const sqlite = input.dialect === "sqlite";

  const server: ServerFacts = await driver.server(input.query, input);
  findings.push(...server.notes);
  if (input.rlsBridge && input.dialect === "postgres") {
    try {
      const role = (await input.query(
        "select rolsuper, rolbypassrls from pg_roles where rolname = current_user",
      )).rows[0] ?? {};
      const bypass = role.rolsuper === true || role.rolsuper === "t" || role.rolbypassrls === true || role.rolbypassrls === "t";
      if (bypass) {
        add({
          code: "rls_bridge_bypassed_by_role",
          severity: "error",
          category: "connection",
          message: "rls_bridge is configured, but the connection role is SUPERUSER or BYPASSRLS, so PostgreSQL will ignore row-level security.",
        });
      }
      if (input.rlsBridge.localRole) {
        const local = (await input.query(
          "select rolsuper, rolbypassrls from pg_roles where rolname = $1",
          [input.rlsBridge.localRole],
        )).rows[0];
        const member = (await input.query(
          "select pg_has_role(current_user, $1, 'MEMBER') as m",
          [input.rlsBridge.localRole],
        )).rows[0];
        const localBypass = !local || local.rolsuper === true || local.rolsuper === "t" || local.rolbypassrls === true || local.rolbypassrls === "t";
        const canSet = member?.m === true || member?.m === "t";
        if (localBypass || !canSet) {
          add({
            code: "rls_bridge_bypassed_by_role",
            severity: "error",
            category: "connection",
            message: !canSet
              ? `rls_bridge.local_role ${input.rlsBridge.localRole} cannot be assumed by the connection role.`
              : `rls_bridge.local_role ${input.rlsBridge.localRole} is SUPERUSER or BYPASSRLS, so PostgreSQL will ignore row-level security.`,
          });
        }
      }
    } catch {
      add({
        code: "rls_bridge_bypassed_by_role",
        severity: "error",
        category: "connection",
        message: "rls_bridge is configured, but doctor could not verify that the connection role respects row-level security.",
      });
    }
  } else if (input.rlsBridge && input.dialect !== "postgres") {
    add({
      code: "rls_bridge_unsupported_engine",
      severity: "error",
      category: "connection",
      message: "rls_bridge is supported on PostgreSQL only.",
    });
  }
  const who: Grantee = { dialect: server.connection.dialect, user: server.connection.current_user, grantee: server.connection.grantee };
  const grants: string[] = [];
  const hardening: string[] = [];
  const grant = (lines: string[]) => {
    if (!sqlite) grants.push(...lines);
    return sqlite ? undefined : lines;
  };

  // ---- Policies -> what each table must allow -------------------------------
  const needs = new Map<string, Need>();
  const needOf = (qualified: string): Need => {
    const { schema, table } = splitName(qualified, input.defaultSchema);
    const id = key(schema, table);
    let need = needs.get(id);
    if (!need) {
      need = { schema, table, readColumns: new Set(), retrieve: new Set(), guards: new Set(), writes: new Map(), writeReasons: new Map(), rollbackGuards: [], executeGuards: [], invariantGuards: new Set() };
      needs.set(id, need);
    }
    return need;
  };
  const requireWrite = (need: Need, privilege: Privilege, columns: string[] | null, reason: string) => {
    const current = need.writes.get(privilege);
    if (columns === null || current === null) need.writes.set(privilege, null);
    else need.writes.set(privilege, new Set([...(current ?? []), ...columns.map((column) => column.toLowerCase())]));
    need.writeReasons.set(privilege, [...(need.writeReasons.get(privilege) ?? []), reason]);
  };

  for (const route of input.policies.retrieveRoutes) {
    for (const table of route.tables) {
      const need = needOf(table.name);
      need.retrieve.add(route.id);
      for (const column of table.columns) need.readColumns.add(column.toLowerCase());
    }
  }
  const guards = input.policies.guards;
  for (const guard of guards) {
    for (const name of guard.tables) {
      if (name === "*") continue;
      const need = needOf(name);
      need.guards.add(guard.id);
      for (const column of guard.columns) need.readColumns.add(column.toLowerCase());
      for (const other of guard.reads ?? []) {
        const read = needOf(other.name);
        read.guards.add(guard.id);
        for (const column of other.columns) read.readColumns.add(column.toLowerCase());
      }
      if (!DML.has(guard.operation)) continue;
      if (guard.executeOnAllow) {
        need.executeGuards.push(guard);
        const verb = guard.operation.toUpperCase() as Privilege;
        const pinned = guard.operation === "update" && guard.writtenColumns.length ? guard.writtenColumns : null;
        requireWrite(need, verb, pinned, `guard ${guard.id} runs ${guard.operation.toUpperCase()} (execute_on_allow)`);
      }
      for (const sibling of guard.invariantTables ?? []) {
        const read = needOf(sibling.includes(".") ? sibling : `${input.defaultSchema}.${sibling}`);
        read.guards.add(guard.id);
        read.invariantGuards.add(guard.id);
      }
      if (guard.rollback && input.policies.rollback.allowApply) {
        need.rollbackGuards.push(guard);
        if (guard.operation === "insert") requireWrite(need, "DELETE", null, `rollback of guard ${guard.id} deletes the inserted rows`);
        if (guard.operation === "delete") requireWrite(need, "INSERT", null, `rollback of guard ${guard.id} re-inserts the deleted rows`);
        if (guard.operation === "update") requireWrite(need, "UPDATE", null, `rollback of guard ${guard.id} restores the previous values`);
      } else if (guard.rollback) {
        need.rollbackGuards.push(guard);
      }
    }
  }

  // ---- A. Connection and read-only state ------------------------------------
  const wantsWrites = guards.some((guard) => guard.executeOnAllow) || input.policies.rollback.allowApply;
  let fileReadOnly = false;
  if (sqlite && input.sqliteFileCheck) {
    const facts = await input.sqliteFileCheck();
    fileReadOnly = facts.readOnlyUri;
    if (wantsWrites && !facts.memory) {
      if (facts.readOnlyUri) {
        add({ code: "sqlite_read_only_uri", severity: "error", category: "connection", message: "CLAIX_DB_PATH opens the SQLite file with mode=ro, but a guard sets execute_on_allow or rollback.yaml sets allow_apply. Writes will fail." });
      }
      if (!facts.fileWritable) {
        add({ code: "sqlite_file_not_writable", severity: "error", category: "connection", message: "The SQLite file is not writable by this process, but a guard sets execute_on_allow or rollback.yaml sets allow_apply." });
      }
      if (!facts.directoryWritable) {
        add({ code: "sqlite_directory_not_writable", severity: "error", category: "connection", message: "The directory of the SQLite file is not writable. SQLite must create -wal, -shm or -journal files next to the database, so writes will fail." });
      }
    }
    if (wantsWrites && server.journalMode && server.journalMode !== "wal" && server.journalMode !== "memory") {
      add({ code: "sqlite_journal_not_wal", severity: "warn", category: "hygiene", message: `journal_mode is ${server.journalMode}. Run PRAGMA journal_mode = WAL; to avoid SQLITE_BUSY when reads and writes overlap.` });
    }
  }
  if (sqlite && server.queryOnly === false) {
    add({ code: "sqlite_query_only_off", severity: "warn", category: "connection", message: "The read session does not have PRAGMA query_only = 1." });
  }
  const readOnly = sqlite ? false : server.connection.read_only_mode;
  if (readOnly || fileReadOnly) {
    if (wantsWrites && !fileReadOnly) {
      add({ code: "server_is_read_only", severity: "error", category: "connection", message: "The server or role is read-only, but a guard sets execute_on_allow or rollback.yaml sets allow_apply. Those writes will fail with db_permission_denied." });
    } else if (!wantsWrites) {
      add({ code: "server_read_only", severity: "info", category: "connection", message: "The server or role is read-only and no policy writes. This is the recommended check-only setup." });
    }
  }

  // ---- B. Least-privilege hygiene -------------------------------------------
  if (server.superuser) {
    add({ code: "role_is_superuser", severity: "warn", category: "hygiene", message: `The connected role is privileged: ${server.superuser}. Use a dedicated least-privilege role such as claix_agent.` });
  }
  if (server.bypassRls) {
    add({ code: "role_bypasses_rls", severity: "warn", category: "hygiene", message: "The connected role bypasses row-level security (BYPASSRLS, superuser or database CONTROL)." });
  }
  const managedDdl = guards.some((guard) => guard.executeOnAllow && MANAGED_DDL.has(guard.operation));
  const split = input.ddlRole;
  if (!managedDdl) {
    if (server.ddl) {
      add({ code: "role_can_ddl", severity: "warn", category: "hygiene", message: `The connected role can change schemas or tables: ${server.ddl}. Guard never needs DDL.` });
    }
  } else if (!split) {
    if (server.ddl) {
      add({
        code: "role_can_ddl",
        severity: "info",
        category: "hygiene",
        message: `The connected role can change schemas or tables: ${server.ddl}. That matches the managed DDL guards (execute_on_allow). For production, set CLAIX_DDL_DSN so the agent role stays without DDL.`,
      });
    } else if (input.dialect !== "sqlite") {
      add({ code: "ddl_role_missing_privileges", severity: "warn", category: "hygiene", message: "A guard runs schema changes with execute_on_allow, but this role has no DDL privilege." });
    } else {
      add({ code: "role_can_ddl", severity: "info", category: "hygiene", message: "Managed DDL guards use execute_on_allow on this SQLite file. For production, set CLAIX_DDL_DSN so the agent role stays without DDL." });
    }
  } else {
    if (server.ddl) {
      add({ code: "role_can_ddl", severity: "warn", category: "hygiene", message: `The agent DSN can change schemas or tables: ${server.ddl}. With CLAIX_DDL_DSN set, the agent role must not have DDL.` });
    }
    if (split.database && server.connection.database && split.database !== server.connection.database) {
      add({ code: "ddl_dsn_database_mismatch", severity: "error", category: "connection", message: `CLAIX_DDL_DSN connects to ${split.database} and the primary DSN connects to ${server.connection.database}. They must be the same database.` });
    }
    if (!split.ddl && input.dialect !== "sqlite") {
      add({ code: "ddl_role_missing_privileges", severity: "warn", category: "hygiene", message: "CLAIX_DDL_DSN is set, but that role has no DDL privilege." });
    }
    if (split.superuser) {
      add({ code: "role_is_superuser", severity: "warn", category: "hygiene", message: `The CLAIX_DDL_DSN role is privileged: ${split.superuser}. Use a dedicated least-privilege role.` });
    }
    if (split.bypassRls) {
      add({ code: "role_bypasses_rls", severity: "warn", category: "hygiene", message: "The CLAIX_DDL_DSN role bypasses row-level security (BYPASSRLS, superuser or database CONTROL)." });
    }
  }
  if (server.routineAdmin) {
    add({ code: "role_can_manage_routines", severity: "warn", category: "hygiene", message: "The account holds CREATE ROUTINE or ALTER ROUTINE globally. Claix rollback apply does not need them." });
  }

  // ---- C/D. Catalog and privileges per table --------------------------------
  const cache = new Map<string, { facts: TableFacts; privs: TablePrivileges | null }>();
  const load = async (schema: string, table: string) => {
    const id = key(schema, table);
    let hit = cache.get(id);
    if (!hit) {
      const facts = await driver.table(input.query, schema, table, input);
      hit = { facts, privs: facts.exists ? await driver.privileges(input.query, facts, input) : null };
      cache.set(id, hit);
    }
    return hit;
  };
  const usageReported = new Set<string>();

  for (const need of needs.values()) {
    const target = { schema: need.schema, table: need.table };
    const label = `${need.schema}.${need.table}`;
    const { facts, privs } = await load(need.schema, need.table);
    const policies = [...need.retrieve, ...need.guards].join(", ");
    if (!facts.exists || !privs) {
      if (need.invariantGuards.size) {
        const lines = [grantSql(who, "SELECT", need.schema, need.table, [])];
        add({
          code: "missing_rollback_invariant_select",
          severity: "error",
          category: "rollback",
          target,
          message: `Guard ${[...need.invariantGuards].join(", ")} runs a READ ONLY rollback invariant on ${label}, but the role cannot SELECT it.`,
          remediation_sql: grant(lines),
        });
        continue;
      }
      add({ code: "missing_target_table", severity: "error", category: need.retrieve.size ? "retrieve" : "guard", target, message: `Table ${label} (${policies}) does not exist or the role cannot see it.` });
      continue;
    }
    const known = new Set(facts.columns.map((column) => column.name.toLowerCase()));
    // MySQL TRIGGER (and similar catalog rights) can list a table while hiding its
    // columns. An existing table with no visible columns is treated as unreadable.
    if (!sqlite && facts.columns.length === 0) {
      const lines = [grantSql(who, "SELECT", need.schema, need.table, [])];
      if (need.invariantGuards.size) {
        add({
          code: "missing_rollback_invariant_select",
          severity: "error",
          category: "rollback",
          target,
          message: `Guard ${[...need.invariantGuards].join(", ")} runs a READ ONLY rollback invariant on ${label}, but the role cannot SELECT it.`,
          remediation_sql: grant(lines),
        });
        continue;
      }
      if (need.retrieve.size) {
        add({ code: "missing_retrieve_select", severity: "error", category: "retrieve", target, message: `Route ${[...need.retrieve].join(", ")} reads ${label}, but the role cannot SELECT it.`, remediation_sql: grant(lines) });
      } else if (need.guards.size) {
        add({ code: "missing_guard_preflight_select", severity: "error", category: "guard", target, message: `Guard ${[...need.guards].join(", ")} reads the current rows of ${label} in a READ ONLY preflight, but the role cannot SELECT it.`, remediation_sql: grant(lines) });
      } else {
        add({ code: "missing_target_table", severity: "error", category: "guard", target, message: `Table ${label} (${policies}) does not exist or the role cannot see it.` });
      }
      continue;
    }
    const missingColumns = [...need.readColumns].filter((column) => !known.has(column));
    if (missingColumns.length) {
      add({ code: "missing_target_column", severity: "error", category: need.retrieve.size ? "retrieve" : "guard", target, message: `Table ${label} has no column ${missingColumns.join(", ")} (${policies}).` });
    }
    if (!sqlite && !privs.schemaUsage && !usageReported.has(need.schema.toLowerCase())) {
      usageReported.add(need.schema.toLowerCase());
      add({ code: "missing_schema_usage", severity: "error", category: "retrieve", target: { schema: need.schema }, message: `The role lacks USAGE on schema ${need.schema}.`, remediation_sql: grant([grantSchemaUsageSql(who, need.schema)]) });
    }

    // Read access: Retrieve and Guard preflight both read the table.
    const readCols = need.readColumns.size ? [...need.readColumns].filter((column) => known.has(column)) : [...known];
    const unreadable = readCols.filter((column) => !privs.columns.SELECT.has(column));
    if (!sqlite && (unreadable.length || !privs.schemaUsage)) {
      const whole = !privs.table.SELECT && unreadable.length === readCols.length;
      const lines = [grantSql(who, "SELECT", need.schema, need.table, whole ? [] : unreadable)];
      if (need.retrieve.size) {
        add({ code: "missing_retrieve_select", severity: "error", category: "retrieve", target, message: `Route ${[...need.retrieve].join(", ")} reads ${label}${whole ? "" : ` (${unreadable.join(", ")})`}, but the role cannot SELECT it.`, remediation_sql: grant(lines) });
      }
      if (need.invariantGuards.size) {
        add({ code: "missing_rollback_invariant_select", severity: "error", category: "rollback", target, message: `Guard ${[...need.invariantGuards].join(", ")} runs a READ ONLY rollback invariant on ${label}, but the role cannot SELECT ${whole ? "it" : unreadable.join(", ")}.`, remediation_sql: grant(lines) });
      } else if (need.guards.size) {
        add({ code: "missing_guard_preflight_select", severity: "error", category: "guard", target, message: `Guard ${[...need.guards].join(", ")} reads the current rows of ${label} in a READ ONLY preflight, but the role cannot SELECT ${whole ? "it" : unreadable.join(", ")}.`, remediation_sql: grant(lines) });
      }
    }

    // Rollback needs a primary key to pin the rows it restores.
    const rollbackDml = need.rollbackGuards.filter((guard) => DML.has(guard.operation));
    if (rollbackDml.length && facts.kind === "table" && facts.primaryKey.length === 0) {
      add({ code: "missing_rollback_pk", severity: "error", category: "rollback", target, message: `Table ${label} has no primary key, so guard ${rollbackDml.map((guard) => guard.id).join(", ")} with rollback: true fails closed (rollback_requires_pk). Add a primary key or turn rollback off.` });
    }
    const executeDml = need.executeGuards.filter((guard) => DML.has(guard.operation));
    if (executeDml.length && facts.kind === "table" && facts.primaryKey.length === 0) {
      add({ code: "execute_on_allow_requires_pk", severity: "error", category: "guard", target, message: `Table ${label} has no primary key, so guard ${executeDml.map((guard) => guard.id).join(", ")} with execute_on_allow: true fails closed (execute_on_allow_requires_pk). Add a primary key or set execute_on_allow: false.` });
    }
    const risky = (action: string) => ["cascade", "set_null", "set_default", "set null", "set default"].includes(action.toLowerCase().replace(/ /g, "_")) || ["cascade", "set null", "set default"].includes(action.toLowerCase());
    const inbound = facts.inboundFks ?? facts.cascadingRefs.map((table) => ({ table, onDelete: "cascade", onUpdate: "no_action" }));
    const deleteCascade = inbound.filter((fk) => risky(fk.onDelete)).map((fk) => fk.table);
    const updateCascade = inbound.filter((fk) => risky(fk.onUpdate)).map((fk) => fk.table);
    if (rollbackDml.some((guard) => guard.operation === "delete" || guard.operation === "insert") && deleteCascade.length) {
      add({ code: "rollback_cascade_fk", severity: "warn", category: "rollback", target, message: `Tables ${deleteCascade.join(", ")} reference ${label} with ON DELETE CASCADE, SET NULL or SET DEFAULT. A DELETE (or the reverse of an INSERT) is denied as rollback_unsafe_cascade.` });
    }
    if (rollbackDml.some((guard) => guard.operation === "update") && updateCascade.length) {
      add({ code: "rollback_cascade_fk", severity: "warn", category: "rollback", target, message: `Tables ${updateCascade.join(", ")} reference ${label} with ON UPDATE CASCADE, SET NULL or SET DEFAULT. An UPDATE of a referenced parent column is denied as rollback_unsafe_cascade.` });
    }
    const events = facts.triggerEvents ?? facts.triggers.map((name) => ({ name, events: ["insert", "update", "delete"] }));
    for (const guard of rollbackDml) {
      const hits = events.filter((item) => item.events.includes(guard.operation) || (guard.operation === "insert" && item.events.includes("delete"))).map((item) => item.name);
      if (hits.length) {
        add({ code: "rollback_table_triggers", severity: "warn", category: "rollback", target, message: `Table ${label} has ${guard.operation.toUpperCase()} triggers (${hits.join(", ")}). Guard denies that write as rollback_unsafe_trigger unless rollback.allow_triggers is set with rollback_scope: rows_only.` });
      }
    }
    if (facts.rowSecurity) {
      add({ code: "row_security_enabled", severity: "info", category: "guard", target, message: `Row-level security is enabled on ${label}. The role only sees and changes rows its policies allow.` });
    }

    // Writes: execute_on_allow and rollback apply.
    for (const [verb, columns] of need.writes) {
      const reasons = (need.writeReasons.get(verb) ?? []).join("; ");
      const category = (need.writeReasons.get(verb) ?? []).some((reason) => reason.startsWith("rollback")) &&
        !(need.writeReasons.get(verb) ?? []).some((reason) => reason.startsWith("guard")) ? "rollback" : "guard";
      const code = category === "rollback" ? "missing_rollback_apply_privilege" : "missing_execute_privilege";
      if (sqlite) continue;
      let missing: string[] | null = null;
      let lines: string[] = [];
      if (verb === "UPDATE" && columns === null) {
        const rollbackUpdate = (need.writeReasons.get("UPDATE") ?? []).some((reason) => reason.startsWith("rollback"));
        // Rollback restores the captured row, so it needs table-level UPDATE.
        // Execute-only UPDATE with no named write column accepts table UPDATE or
        // UPDATE on at least one column; the SQL engine enforces the granted columns.
        if (rollbackUpdate ? !privs.table.UPDATE : !privs.table.UPDATE && privs.columns.UPDATE.size === 0) {
          missing = [];
          lines = [grantSql(who, "UPDATE", need.schema, need.table)];
        }
      } else if (verb === "DELETE" || columns === null) {
        if (!privs.table[verb]) {
          missing = [];
          lines = [grantSql(who, verb, need.schema, need.table)];
        }
      } else {
        const lacking = [...columns].filter((column) => known.has(column) && !privs.columns[verb as "INSERT" | "UPDATE"].has(column));
        if (lacking.length) {
          missing = lacking;
          lines = [grantSql(who, verb, need.schema, need.table, lacking)];
        }
      }
      if (missing) {
        add({ code, severity: "error", category, target, message: `The role lacks ${verb}${missing.length ? ` (${missing.join(", ")})` : ""} on ${label}: ${reasons}.`, remediation_sql: grant(lines) });
      }
      if (verb === "UPDATE" && !privs.table.UPDATE && privs.columns.UPDATE.size > 0 && !missing) {
        const enabled = [...privs.columns.UPDATE].sort();
        add({
          code: "column_scoped_update_privilege",
          severity: "info",
          category: "hygiene",
          target,
          message: `The role has column-level UPDATE on ${label} (${enabled.join(", ")}). The database will reject writes to any other column.`,
        });
      }
      // UPDATE pinned to a few columns while the role may update every column.
      if (verb === "UPDATE" && columns && privs.table.UPDATE) {
        const others = facts.columns.filter((column) => !columns.has(column.name.toLowerCase()) && !facts.primaryKey.includes(column.name)).map((column) => column.name);
        if (others.length) {
          add({ code: "broad_column_update_privilege", severity: "info", category: "hygiene", target, message: `The role can UPDATE every column of ${label}, but the guards only write ${[...columns].join(", ")}. Consider GRANT UPDATE (${[...columns].join(", ")}).` });
        }
      }
    }

    // INSERT needs the sequence behind a serial default.
    if (!sqlite && need.writes.has("INSERT") && facts.sequencesWithoutUsage.length) {
      const lines = facts.sequencesWithoutUsage.map((sequence) => grantSequenceSql(who, sequence));
      add({ code: "missing_sequence_privilege", severity: "error", category: "guard", target, message: `INSERT on ${label} draws from sequence ${facts.sequencesWithoutUsage.join(", ")}, which the role cannot use.`, remediation_sql: grant(lines) });
    }

    // SQL Server: undoing a DELETE re-inserts IDENTITY values, which needs ALTER.
    if (input.dialect === "sqlserver" && input.policies.rollback.allowApply &&
      rollbackDml.some((guard) => guard.operation === "delete") && facts.columns.some((column) => column.identity) && !privs.alter) {
      add({ code: "mssql_identity_insert_requires_alter", severity: "error", category: "rollback", target, message: `Rolling back a DELETE on ${label} re-inserts the original IDENTITY values with SET IDENTITY_INSERT ON, which needs ALTER on the table.`, remediation_sql: grant([grantAlterSql(who, need.schema, need.table)]) });
    }

    // Leftover write privileges.
    if (!sqlite) {
      for (const verb of ["INSERT", "UPDATE", "DELETE"] as Privilege[]) {
        const held = verb === "DELETE" ? privs.table.DELETE : privs.table[verb] || privs.columns[verb].size > 0;
        if (held && !need.writes.has(verb)) {
          const line = revokeSql(who, verb, need.schema, need.table);
          hardening.push(line);
          add({ code: "excessive_table_write_privilege", severity: "warn", category: "hygiene", target, message: `The role holds ${verb} on ${label}, but no guard runs ${verb} there and no rollback needs it.`, remediation_sql: [line] });
        }
      }
    }
  }

  try {
    findings.push(...await unindexedFkWarnings(input.query, input.dialect, input.defaultSchema, guards));
  } catch {
    // Catalog visibility for inbound foreign keys is optional.
  }

  // Sensitive tables outside every policy.
  if (!sqlite) {
    try {
      const visible = await driver.listTables(input.query, input, MAX_SCANNED_TABLES);
      for (const item of visible) {
        if (needs.has(key(item.schema, item.table)) || !SENSITIVE_NAME.test(item.table)) continue;
        if (await driver.canSelect(input.query, item.schema, item.table, input)) {
          add({ code: "unscoped_sensitive_table_select", severity: "warn", category: "hygiene", target: { schema: item.schema, table: item.table }, message: `The role can SELECT ${item.schema}.${item.table}, whose name looks sensitive, and no route or guard uses it. Revoke SELECT if the agent does not need it.` });
        }
      }
    } catch {
      add({ code: "introspection_limited", severity: "info", category: "hygiene", message: "The list of tables could not be read, so sensitive tables outside the policies were not scanned." });
    }
  }

  const errors = findings.filter((finding) => finding.severity === "error").length;
  const warnings = findings.filter((finding) => finding.severity === "warn").length;
  const infos = findings.filter((finding) => finding.severity === "info").length;
  return {
    ok: errors === 0 && (!input.strict || warnings === 0),
    connection: server.connection,
    summary: { errors, warnings, infos, checked_routes: input.policies.retrieveRoutes.length, checked_guards: guards.length },
    findings,
    remediation_sql: orderRemediation([...grants, ...hardening]),
  };
}

/** Exit code of `claix doctor`: 0 clean, 1 errors, 2 warnings under --strict. */
export function doctorExitCode(report: DoctorReport, strict: boolean): 0 | 1 | 2 {
  if (report.summary.errors > 0) return 1;
  if (strict && report.summary.warnings > 0) return 2;
  return 0;
}
