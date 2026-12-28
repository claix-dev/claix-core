// SQL Server. HAS_PERMS_BY_NAME resolves nested roles and DENY exactly, without admin rights.
// The SQL Server driver takes no bound parameters here, so every literal is escaped.
import type { DoctorDialectDriver, DoctorInput, DoctorQuery, Privilege, TableFacts, TablePrivileges } from "../types.ts";

const PRIVILEGES: Privilege[] = ["SELECT", "INSERT", "UPDATE", "DELETE"];

const text = (value: unknown) => (value === null || value === undefined ? "" : String(value));
const yes = (value: unknown) => value === true || Number(value) === 1;
const lit = (value: string) => `N'${value.replace(/'/g, "''")}'`;
const bracket = (value: string) => `[${value.replace(/]/g, "]]")}]`;

async function rows(query: DoctorQuery, sql: string) {
  return (await query(sql)).rows;
}

async function perm(query: DoctorQuery, securable: string | null, klass: string, permission: string, sub?: string): Promise<boolean> {
  const args = [securable === null ? "NULL" : lit(securable), lit(klass), lit(permission), ...(sub === undefined ? [] : [lit(sub), lit("COLUMN")])];
  const row = (await rows(query, `select HAS_PERMS_BY_NAME(${args.join(", ")}) as ok`))[0];
  return yes(row?.ok);
}

async function member(query: DoctorQuery, fn: "IS_SRVROLEMEMBER" | "IS_MEMBER", role: string): Promise<boolean> {
  try {
    return yes((await rows(query, `select ${fn}(${lit(role)}) as ok`))[0]?.ok);
  } catch {
    return false;
  }
}

async function server(query: DoctorQuery, _input: DoctorInput) {
  const who = (await rows(query,
    "select @@VERSION as v, DB_NAME() as d, USER_NAME() as u, SUSER_SNAME() as login, " +
    "CONVERT(nvarchar(60), DATABASEPROPERTYEX(DB_NAME(), 'Updateability')) as upd"))[0] ?? {};
  const serverRoles: string[] = [];
  for (const role of ["sysadmin", "securityadmin", "serveradmin"]) if (await member(query, "IS_SRVROLEMEMBER", role)) serverRoles.push(role);
  const dbRoles: string[] = [];
  for (const role of ["db_owner", "db_securityadmin", "db_accessadmin"]) if (await member(query, "IS_MEMBER", role)) dbRoles.push(role);
  const control = await perm(query, null, "DATABASE", "CONTROL");
  const reasons = [...serverRoles.map((role) => `server role ${role}`), ...dbRoles.map((role) => `database role ${role}`), control ? "CONTROL on the database" : ""].filter(Boolean);
  const ddlRoles: string[] = [];
  for (const role of ["db_ddladmin", "db_datawriter"]) if (await member(query, "IS_MEMBER", role)) ddlRoles.push(role);
  const dbDdl: string[] = [];
  for (const permission of ["CREATE TABLE", "ALTER ANY SCHEMA"]) if (await perm(query, null, "DATABASE", permission)) dbDdl.push(permission);
  const ddl = ddlRoles.length || dbDdl.length ? [...ddlRoles.map((role) => `database role ${role}`), ...dbDdl].join(", ") : null;
  return {
    connection: {
      dialect: "sqlserver" as const,
      server_version: text(who.v).split("\n")[0].trim(),
      database: text(who.d),
      current_user: text(who.u),
      grantee: text(who.login),
      read_only_mode: text(who.upd).toUpperCase() === "READ_ONLY",
    },
    superuser: reasons.length ? reasons.join(", ") : null,
    bypassRls: serverRoles.includes("sysadmin") || dbRoles.includes("db_owner") || control,
    ddl,
    routineAdmin: false,
    queryOnly: null,
    journalMode: null,
    notes: [],
  };
}

async function objectId(query: DoctorQuery, schema: string, table: string): Promise<number | null> {
  const row = (await rows(query, `select OBJECT_ID(${lit(`${bracket(schema)}.${bracket(table)}`)}) as id`))[0];
  return row?.id === null || row?.id === undefined ? null : Number(row.id);
}

async function table(query: DoctorQuery, schema: string, name: string): Promise<TableFacts> {
  const base: TableFacts = {
    schema, table: name, exists: false, kind: "table", columns: [], primaryKey: [], cascadingRefs: [], triggers: [],
    rowSecurity: false, sequencesWithoutUsage: [],
  };
  const id = await objectId(query, schema, name);
  if (id === null) return base;
  base.exists = true;
  const type = text((await rows(query, `select type from sys.objects where object_id = ${id}`))[0]?.type).trim();
  base.kind = type === "V" ? "view" : "table";
  const cols = await rows(query,
    `select c.name, c.is_identity, c.is_computed, case when c.default_object_id <> 0 then 1 else 0 end as has_default from sys.columns c where c.object_id = ${id} order by c.column_id`);
  base.columns = cols.map((row) => ({
    name: text(row.name),
    generated: yes(row.is_computed),
    identity: yes(row.is_identity),
    hasDefault: yes(row.has_default),
  }));
  const pk = await rows(query,
    `select c.name from sys.indexes i join sys.index_columns ic on ic.object_id = i.object_id and ic.index_id = i.index_id ` +
    `join sys.columns c on c.object_id = ic.object_id and c.column_id = ic.column_id where i.object_id = ${id} and i.is_primary_key = 1 order by ic.key_ordinal`);
  base.primaryKey = pk.map((row) => text(row.name));
  const action = (code: unknown) => {
    const n = Number(code);
    return n === 1 ? "cascade" : n === 2 ? "set_null" : n === 3 ? "set_default" : "no_action";
  };
  const refs = await rows(query,
    `select OBJECT_SCHEMA_NAME(fk.parent_object_id) + '.' + OBJECT_NAME(fk.parent_object_id) as t, fk.delete_referential_action as del, fk.update_referential_action as upd from sys.foreign_keys fk ` +
    `where fk.referenced_object_id = ${id}`);
  base.inboundFks = refs.map((row) => ({ table: text(row.t), onDelete: action(row.del), onUpdate: action(row.upd) }));
  base.cascadingRefs = [...new Set(base.inboundFks.filter((fk) => ["cascade", "set_null", "set_default"].includes(fk.onDelete) || ["cascade", "set_null", "set_default"].includes(fk.onUpdate)).map((fk) => fk.table))];
  try {
    const triggers = await rows(query, `select tr.name as name, te.type_desc as ev from sys.triggers tr join sys.trigger_events te on te.object_id = tr.object_id where tr.parent_id = ${id} and tr.is_disabled = 0`);
    base.triggerEvents = triggers.map((row) => ({ name: text(row.name), events: [text(row.ev).toLowerCase()] }));
    base.triggers = [...new Set(base.triggerEvents.map((item) => item.name))];
  } catch {
    base.triggers = [];
  }
  try {
    base.rowSecurity = (await rows(query, `select 1 as ok from sys.security_policies where is_enabled = 1 and object_id in (select object_id from sys.security_predicates where target_object_id = ${id})`)).length > 0;
  } catch {
    base.rowSecurity = false;
  }
  return base;
}

async function privileges(query: DoctorQuery, facts: TableFacts): Promise<TablePrivileges> {
  const securable = `${bracket(facts.schema)}.${bracket(facts.table)}`;
  const table = { SELECT: false, INSERT: false, UPDATE: false, DELETE: false };
  const columns = { SELECT: new Set<string>(), INSERT: new Set<string>(), UPDATE: new Set<string>() };
  if (!facts.exists) return { table, columns, schemaUsage: false, alter: false };
  for (const priv of PRIVILEGES) table[priv] = await perm(query, securable, "OBJECT", priv);
  for (const priv of ["SELECT", "UPDATE"] as const) {
    for (const column of facts.columns) {
      const ok = await perm(query, securable, "OBJECT", priv, column.name);
      if (ok) columns[priv].add(column.name.toLowerCase());
    }
  }
  table.SELECT = facts.columns.length > 0 && facts.columns.every((column) => columns.SELECT.has(column.name.toLowerCase()));
  table.UPDATE = facts.columns.length > 0 && facts.columns.every((column) => columns.UPDATE.has(column.name.toLowerCase()));
  // SQL Server has no column-level INSERT.
  if (table.INSERT) for (const column of facts.columns) columns.INSERT.add(column.name.toLowerCase());
  // SQL Server has no separate schema USAGE requirement for SELECT on a table.
  const schemaUsage = true;
  return { table, columns, schemaUsage, alter: await perm(query, securable, "OBJECT", "ALTER") };
}

async function listTables(query: DoctorQuery, _input: DoctorInput, limit: number) {
  const found = await rows(query,
    `select top (${Math.trunc(limit)}) s.name as s, t.name as t from sys.tables t join sys.schemas s on s.schema_id = t.schema_id where t.is_ms_shipped = 0 order by s.name, t.name`);
  return found.map((row) => ({ schema: text(row.s), table: text(row.t) }));
}

async function canSelect(query: DoctorQuery, schema: string, name: string) {
  return perm(query, `${bracket(schema)}.${bracket(name)}`, "OBJECT", "SELECT");
}

export const sqlServerDriver: DoctorDialectDriver = { server, table, privileges, listTables, canSelect };
