// SQLite has no roles or GRANT. The audit checks the catalog, query_only, and (through
// the injected sqliteFileCheck) the file and directory permissions writes need.
import type { DoctorDialectDriver, DoctorInput, DoctorQuery, Privilege, TableFacts, TablePrivileges } from "../types.ts";

const text = (value: unknown) => (value === null || value === undefined ? "" : String(value));
const lit = (value: string) => `'${value.replace(/'/g, "''")}'`;
const ident = (value: string) => `"${value.replace(/"/g, '""')}"`;

async function rows(query: DoctorQuery, sql: string) {
  return (await query(sql)).rows;
}

/** Guards name tables `main.orders` or `<CLAIX_DB_SCHEMA>.orders`; the file is always `main`. */
function bare(name: string): string {
  const dot = name.indexOf(".");
  return dot < 0 ? name : name.slice(dot + 1);
}

async function server(query: DoctorQuery, input: DoctorInput) {
  const version = text((await rows(query, "select sqlite_version() as v"))[0]?.v);
  const queryOnly = Number((await rows(query, "PRAGMA query_only"))[0]?.query_only ?? 0) === 1;
  const journal = text(Object.values((await rows(query, "PRAGMA journal_mode"))[0] ?? {})[0]).toLowerCase();
  const database = text((await rows(query, "select file as f from pragma_database_list where name = 'main'"))[0]?.f) || input.defaultSchema;
  return {
    connection: {
      dialect: "sqlite" as const,
      server_version: `SQLite ${version}`,
      database,
      current_user: "sqlite",
      read_only_mode: queryOnly,
    },
    superuser: null,
    bypassRls: false,
    ddl: null,
    routineAdmin: false,
    queryOnly,
    journalMode: journal,
    notes: [],
  };
}

async function table(query: DoctorQuery, schema: string, name: string): Promise<TableFacts> {
  const tableName = bare(name);
  const base: TableFacts = {
    schema, table: tableName, exists: false, kind: "table", columns: [], primaryKey: [], cascadingRefs: [], triggers: [],
    rowSecurity: false, sequencesWithoutUsage: [],
  };
  const found = await rows(query, `select type from sqlite_master where name = ${lit(tableName)} and type in ('table','view')`);
  if (!found.length) return base;
  base.exists = true;
  base.kind = text(found[0].type) === "view" ? "view" : "table";
  const cols = await rows(query, `PRAGMA table_xinfo(${ident(tableName)})`);
  const pk: { name: string; order: number }[] = [];
  base.columns = cols.map((row) => {
    if (Number(row.pk) > 0) pk.push({ name: text(row.name), order: Number(row.pk) });
    return {
      name: text(row.name),
      generated: Number(row.hidden ?? 0) >= 2,
      identity: false,
      hasDefault: row.dflt_value !== null && row.dflt_value !== undefined,
    };
  });
  // Only a declared PRIMARY KEY counts: rollback pins rows by it.
  base.primaryKey = pk.sort((a, b) => a.order - b.order).map((item) => item.name);
  try {
    const refs = await rows(query,
      `select m.name as t, f.on_delete as del, f.on_update as upd from sqlite_master m join pragma_foreign_key_list(m.name) f where m.type = 'table' and f."table" = ${lit(tableName)}`);
    const grouped = new Map<string, { table: string; onDelete: string; onUpdate: string }>();
    for (const row of refs) {
      const table = `main.${text(row.t)}`;
      grouped.set(table, {
        table,
        onDelete: text(row.del).toLowerCase().replace(/ /g, "_") || "no_action",
        onUpdate: text(row.upd).toLowerCase().replace(/ /g, "_") || "no_action",
      });
    }
    base.inboundFks = [...grouped.values()];
    base.cascadingRefs = base.inboundFks.filter((fk) => ["cascade", "set_null", "set_default"].includes(fk.onDelete) || ["cascade", "set_null", "set_default"].includes(fk.onUpdate)).map((fk) => fk.table);
  } catch {
    base.cascadingRefs = [];
  }
  const triggers = await rows(query, `select name, sql from sqlite_master where type = 'trigger' and tbl_name = ${lit(tableName)}`);
  base.triggerEvents = triggers.map((row) => {
    const sql = text(row.sql);
    const timing = /\b(?:before|after|instead\s+of)\s+(insert|update|delete)\b/i.exec(sql);
    return { name: text(row.name), events: timing ? [timing[1].toLowerCase()] : ["insert", "update", "delete"] };
  });
  base.triggers = base.triggerEvents.map((item) => item.name);
  return base;
}

async function privileges(_query: DoctorQuery, facts: TableFacts): Promise<TablePrivileges> {
  // File access is the only permission in SQLite; the engine checks it through sqliteFileCheck.
  const all = new Set(facts.columns.map((column) => column.name.toLowerCase()));
  const table = { SELECT: true, INSERT: true, UPDATE: true, DELETE: true } as Record<Privilege, boolean>;
  return { table, columns: { SELECT: all, INSERT: new Set(all), UPDATE: new Set(all) }, schemaUsage: true, alter: true };
}

async function listTables(query: DoctorQuery, _input: DoctorInput, limit: number) {
  const found = await rows(query, `select name from sqlite_master where type = 'table' and name not like 'sqlite\\_%' escape '\\' order by name limit ${Math.trunc(limit)}`);
  return found.map((row) => ({ schema: "main", table: text(row.name) }));
}

async function canSelect() {
  return true;
}

export const sqliteDriver: DoctorDialectDriver = { server, table, privileges, listTables, canSelect };
