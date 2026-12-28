// MySQL 8 and MariaDB 10/11. Works with a role that can only SHOW its own grants.
import type { DoctorDialectDriver, DoctorFinding, DoctorInput, DoctorQuery, Privilege, TableFacts, TablePrivileges } from "../types.ts";
import {
  hasAnyPrivilege,
  hasColumnPrivilege,
  hasGlobalPrivilege,
  hasTablePrivilege,
  parseShowGrants,
  type ParsedGrants,
} from "./mysql-grants.ts";

const PRIVILEGES: Privilege[] = ["SELECT", "INSERT", "UPDATE", "DELETE"];

type MysqlState = { grants: ParsedGrants; mariadb: boolean; fold: boolean; database: string };
const states = new WeakMap<DoctorQuery, MysqlState>();

const text = (value: unknown) => (value === null || value === undefined ? "" : String(value));
const num = (value: unknown) => Number(value ?? 0);
const field = (row: Record<string, unknown>, name: string) => row[name] ?? row[name.toUpperCase()];

async function rows(query: DoctorQuery, sql: string, params: unknown[] = []) {
  return (await query(sql, params)).rows;
}

function grantLines(found: Record<string, unknown>[]): string[] {
  return found.map((row) => text(Object.values(row)[0]));
}

/** Role grants are not expanded by plain SHOW GRANTS on MySQL 8 unless the role is active. */
async function expandRoles(query: DoctorQuery, parsed: ParsedGrants, mariadb: boolean): Promise<void> {
  const queue = [...parsed.roles];
  try {
    const active = text((await rows(query, "select current_role() as r"))[0]?.r);
    if (active && active.toUpperCase() !== "NONE") {
      // MySQL prints `role`@`%`, MariaDB prints role names.
      for (const match of active.matchAll(/`((?:[^`]|``)+)`@|(?:^|,)\s*([^,`\s]+)/g)) {
        queue.push((match[1] ?? match[2] ?? "").replace(/``/g, "`"));
      }
    }
  } catch {
    // Older MariaDB has no CURRENT_ROLE(); plain SHOW GRANTS already lists its active roles.
  }
  const seen = new Set<string>();
  while (queue.length) {
    const role = queue.shift()!;
    if (!role || seen.has(role) || seen.size > 50) continue;
    seen.add(role);
    try {
      // A role name cannot be bound as a parameter in SHOW GRANTS; it is quoted as an identifier literal.
      const literal = mariadb ? `\`${role.replace(/`/g, "``")}\`` : `'${role.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
      const inner = parseShowGrants(grantLines(await rows(query, `show grants for ${literal}`)));
      parsed.grants.push(...inner.grants);
      queue.push(...inner.roles);
    } catch {
      // The role's grants are not visible: the grants already read still apply.
    }
  }
}

async function state(query: DoctorQuery, input: DoctorInput): Promise<MysqlState> {
  const known = states.get(query);
  if (known) return known;
  const version = text((await rows(query, "select version() as v"))[0]?.v);
  const mariadb = /mariadb/i.test(version) || input.dialect === "mariadb";
  const database = text((await rows(query, "select database() as d"))[0]?.d);
  const grants = parseShowGrants(grantLines(await rows(query, "show grants")), database);
  await expandRoles(query, grants, mariadb);
  let fold = false;
  try {
    const vars = await rows(query, "show global variables where Variable_name = 'lower_case_table_names'");
    fold = num(field(vars[0] ?? {}, "Value")) !== 0;
  } catch {
    fold = false;
  }
  const value = { grants, mariadb, fold, database };
  states.set(query, value);
  return value;
}

async function server(query: DoctorQuery, input: DoctorInput) {
  const notes: DoctorFinding[] = [];
  const version = text((await rows(query, "select version() as v"))[0]?.v);
  const mariadb = /mariadb/i.test(version);
  const who = (await rows(query, "select current_user() as u, database() as d"))[0] ?? {};
  const currentUser = text(who.u);
  const database = text(who.d);
  const st = await state(query, input);

  // MariaDB has no super_read_only: SHOW GLOBAL VARIABLES never raises on an unknown name.
  const vars = await rows(query, "show global variables where Variable_name in ('read_only', 'super_read_only')");
  const flag = (name: string) => vars.some((row) => text(field(row, "Variable_name")).toLowerCase() === name &&
    /^(on|1)$/i.test(text(field(row, "Value"))));
  const canBypassReadOnly = hasGlobalPrivilege(st.grants, "SUPER") || hasGlobalPrivilege(st.grants, "CONNECTION_ADMIN");
  const forcedReadOnly = flag("super_read_only") || (flag("read_only") && !canBypassReadOnly);

  const superuser = hasGlobalPrivilege(st.grants, "SUPER") || hasGlobalPrivilege(st.grants, "ALL PRIVILEGES")
    ? "the account holds SUPER or ALL PRIVILEGES on *.*"
    : /^(root|mysql\.sys|mariadb\.sys)@/i.test(currentUser) ? `the account is ${currentUser}` : null;
  const ddlPrivs = ["CREATE", "DROP", "ALTER", "CREATE ROUTINE", "ALTER ROUTINE", "TRIGGER", "EVENT", "CREATE USER", "FILE"]
    .filter((priv) => hasGlobalPrivilege(st.grants, priv));
  const schemaDdl = st.grants.grants.some((grant) => grant.scope.level === "schema" &&
    grant.privileges.some((priv) => ["CREATE", "DROP", "ALTER", "ALL PRIVILEGES"].includes(priv)));
  const ddl = ddlPrivs.length ? `global ${ddlPrivs.join(", ")}` : schemaDdl ? "CREATE, DROP or ALTER on a whole schema" : null;
  if (st.grants.unparsed.length) {
    notes.push({
      code: "introspection_limited",
      severity: "info",
      category: "connection",
      message: `${st.grants.unparsed.length} SHOW GRANTS line(s) could not be parsed; privileges were also read from information_schema.`,
    });
  }
  return {
    connection: {
      dialect: mariadb ? "mariadb" as const : "mysql" as const,
      server_version: version,
      database,
      current_user: currentUser,
      grantee: currentUser,
      read_only_mode: forcedReadOnly,
    },
    superuser,
    bypassRls: false,
    ddl,
    routineAdmin: hasGlobalPrivilege(st.grants, "CREATE ROUTINE") || hasGlobalPrivilege(st.grants, "ALTER ROUTINE"),
    queryOnly: null,
    journalMode: null,
    notes,
  };
}

async function table(query: DoctorQuery, schema: string, name: string, input: DoctorInput): Promise<TableFacts> {
  const st = await state(query, input);
  const db = schema || st.database;
  const found = await rows(query,
    "select table_type from information_schema.tables where table_schema = ? and table_name = ?", [db, name]);
  const base: TableFacts = {
    schema: db, table: name, exists: found.length > 0,
    kind: /view/i.test(text(field(found[0] ?? {}, "table_type"))) ? "view" : "table",
    columns: [], primaryKey: [], cascadingRefs: [], triggers: [], rowSecurity: false, sequencesWithoutUsage: [],
  };
  if (!base.exists) return base;
  const cols = await rows(query,
    "select column_name, extra, column_default from information_schema.columns where table_schema = ? and table_name = ? order by ordinal_position",
    [db, name]);
  base.columns = cols.map((row) => {
    const extra = text(field(row, "extra")).toLowerCase();
    const fallback = text(field(row, "column_default"));
    return {
      name: text(field(row, "column_name")),
      generated: extra.includes("generated") && !extra.includes("default_generated"),
      identity: extra.includes("auto_increment"),
      hasDefault: fallback !== "" || extra.includes("auto_increment") || extra.includes("default_generated"),
    };
  });
  const pk = await rows(query,
    "select column_name from information_schema.key_column_usage where table_schema = ? and table_name = ? and constraint_name = 'PRIMARY' order by ordinal_position",
    [db, name]);
  base.primaryKey = pk.map((row) => text(field(row, "column_name")));
  try {
    const refs = await rows(query,
      "select k.table_schema as s, k.table_name as t, r.delete_rule as del, r.update_rule as upd from information_schema.referential_constraints r " +
      "join information_schema.key_column_usage k on k.constraint_schema = r.constraint_schema and k.constraint_name = r.constraint_name " +
      "where r.referenced_table_name = ? and k.referenced_table_schema = ?",
      [name, db]);
    const seen = new Set<string>();
    base.inboundFks = [];
    for (const row of refs) {
      const table = `${text(field(row, "s"))}.${text(field(row, "t"))}`;
      if (seen.has(table)) continue;
      seen.add(table);
      base.inboundFks.push({
        table,
        onDelete: text(field(row, "del")).toLowerCase().replace(/ /g, "_"),
        onUpdate: text(field(row, "upd")).toLowerCase().replace(/ /g, "_"),
      });
    }
    base.cascadingRefs = [...new Set(base.inboundFks.filter((fk) => ["cascade", "set_null", "set_default"].includes(fk.onDelete) || ["cascade", "set_null", "set_default"].includes(fk.onUpdate)).map((fk) => fk.table))];
  } catch {
    base.cascadingRefs = [];
  }
  try {
    const triggers = await rows(query,
      "select trigger_name, event_manipulation from information_schema.triggers where event_object_schema = ? and event_object_table = ?", [db, name]);
    base.triggerEvents = triggers.map((row) => ({
      name: text(field(row, "trigger_name")),
      events: [text(field(row, "event_manipulation")).toLowerCase()],
    }));
    base.triggers = [...new Set(base.triggerEvents.map((item) => item.name))];
  } catch {
    base.triggers = [];
  }
  return base;
}

/** information_schema fallback for grants SHOW GRANTS did not reveal (proxy users, some role setups). */
async function infoSchemaPrivileges(query: DoctorQuery, schema: string, name: string) {
  const tableWide = new Set<string>();
  const columns = new Map<string, Set<string>>();
  try {
    for (const row of await rows(query,
      "select privilege_type from information_schema.table_privileges where table_schema = ? and table_name = ?", [schema, name])) {
      tableWide.add(text(field(row, "privilege_type")).toUpperCase());
    }
    for (const row of await rows(query,
      "select privilege_type from information_schema.schema_privileges where table_schema = ?", [schema])) {
      tableWide.add(text(field(row, "privilege_type")).toUpperCase());
    }
    for (const row of await rows(query,
      "select privilege_type, column_name from information_schema.column_privileges where table_schema = ? and table_name = ?", [schema, name])) {
      const priv = text(field(row, "privilege_type")).toUpperCase();
      if (!columns.has(priv)) columns.set(priv, new Set());
      columns.get(priv)!.add(text(field(row, "column_name")).toLowerCase());
    }
  } catch {
    // information_schema is readable for the current user; ignore a driver quirk.
  }
  return { tableWide, columns };
}

async function privileges(query: DoctorQuery, facts: TableFacts, input: DoctorInput): Promise<TablePrivileges> {
  const st = await state(query, input);
  const fallback = await infoSchemaPrivileges(query, facts.schema, facts.table);
  const table = {} as Record<Privilege, boolean>;
  const columns = { SELECT: new Set<string>(), INSERT: new Set<string>(), UPDATE: new Set<string>() };
  for (const priv of PRIVILEGES) {
    const grantedWide = hasTablePrivilege(st.grants, facts.schema, facts.table, priv, st.fold);
    const listed = fallback.columns.get(priv);
    const infoWide = fallback.tableWide.has(priv) && !(listed && listed.size > 0 && listed.size < facts.columns.length);
    table[priv] = grantedWide || infoWide;
    if (priv === "DELETE") continue;
    const columnPriv = priv;
    for (const column of facts.columns) {
      const lower = column.name.toLowerCase();
      if (grantedWide || hasColumnPrivilege(st.grants, facts.schema, facts.table, column.name, columnPriv, st.fold) || listed?.has(lower) || (infoWide && !listed?.size)) {
        columns[columnPriv].add(lower);
      }
    }
    table[priv] = facts.columns.length > 0 && facts.columns.every((column) => columns[columnPriv].has(column.name.toLowerCase()));
  }
  return { table, columns, schemaUsage: true, alter: hasTablePrivilege(st.grants, facts.schema, facts.table, "ALTER", st.fold) };
}

async function listTables(query: DoctorQuery, _input: DoctorInput, limit: number) {
  const found = await rows(query,
    "select table_schema, table_name from information_schema.tables where table_schema not in ('mysql','information_schema','performance_schema','sys') and table_type = 'BASE TABLE' order by table_schema, table_name limit " + Math.trunc(limit));
  return found.map((row) => ({ schema: text(field(row, "table_schema")), table: text(field(row, "table_name")) }));
}

async function canSelect(query: DoctorQuery, schema: string, name: string, input: DoctorInput) {
  const st = await state(query, input);
  if (hasAnyPrivilege(st.grants, schema, name, "SELECT", st.fold)) return true;
  const fallback = await infoSchemaPrivileges(query, schema, name);
  return fallback.tableWide.has("SELECT") || (fallback.columns.get("SELECT")?.size ?? 0) > 0;
}

export const mysqlDriver: DoctorDialectDriver = { server, table, privileges, listTables, canSelect };
