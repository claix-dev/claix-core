// PostgreSQL. Every privilege check takes a resolved OID: has_table_privilege() on a
// missing name raises, and inside the READ ONLY transaction that aborts everything after it.
import type { DoctorDialectDriver, DoctorFinding, DoctorInput, DoctorQuery, TableFacts, TablePrivileges } from "../types.ts";

const CLOUD_ADMIN_ROLES = ["rds_superuser", "cloudsqlsuperuser", "azure_pg_admin", "supabase_admin"];

const text = (value: unknown) => (value === null || value === undefined ? "" : String(value));
const truthy = (value: unknown) => value === true || value === "t" || value === "true" || value === "on";

async function rows(query: DoctorQuery, sql: string, params: unknown[] = []) {
  return (await query(sql, params)).rows;
}

type PgTable = { oid: number; nspOid: number };
const oids = new WeakMap<DoctorQuery, Map<string, PgTable | null>>();

async function resolve(query: DoctorQuery, schema: string, table: string): Promise<PgTable | null> {
  let cache = oids.get(query);
  if (!cache) oids.set(query, (cache = new Map()));
  const key = `${schema}.${table}`;
  if (cache.has(key)) return cache.get(key)!;
  const found = await rows(query,
    "select c.oid::int as oid, n.oid::int as nsp from pg_class c join pg_namespace n on n.oid = c.relnamespace " +
    "where n.nspname = $1 and c.relname = $2 and c.relkind in ('r','p','v','m','f')", [schema, table]);
  const value = found.length ? { oid: Number(found[0].oid), nspOid: Number(found[0].nsp) } : null;
  cache.set(key, value);
  return value;
}

async function server(query: DoctorQuery, _input: DoctorInput) {
  const notes: DoctorFinding[] = [];
  const who = (await rows(query,
    "select version() as v, current_database() as d, current_user as u, pg_is_in_recovery() as replica, " +
    "current_setting('default_transaction_read_only') as ro"))[0] ?? {};
  const role = (await rows(query,
    "select rolsuper, rolbypassrls, rolcreatedb, rolcreaterole from pg_roles where rolname = current_user"))[0] ?? {};
  const adminRoles: string[] = [];
  for (const name of CLOUD_ADMIN_ROLES) {
    try {
      const hit = await rows(query,
        "select pg_has_role(current_user, oid, 'USAGE') as m from pg_roles where rolname = $1", [name]);
      if (hit.length && truthy(hit[0].m)) adminRoles.push(name);
    } catch {
      notes.push({ code: "introspection_limited", severity: "info", category: "connection", message: `Membership in ${name} could not be checked.` });
    }
  }
  const reasons = [
    truthy(role.rolsuper) ? "SUPERUSER" : "",
    truthy(role.rolcreatedb) ? "CREATEDB" : "",
    truthy(role.rolcreaterole) ? "CREATEROLE" : "",
    ...adminRoles.map((name) => `member of ${name}`),
  ].filter(Boolean);
  let ddl: string | null = null;
  try {
    const create = await rows(query,
      "select nspname from pg_namespace where nspname not like 'pg\\_%' and nspname <> 'information_schema' " +
      "and has_schema_privilege(current_user, oid, 'CREATE') order by nspname limit 5");
    if (create.length) ddl = `CREATE on schema ${create.map((row) => text(row.nspname)).join(", ")}`;
  } catch {
    ddl = null;
  }
  if (!ddl) {
    const owned = await rows(query,
      "select count(*)::int as n from pg_class c join pg_namespace n on n.oid = c.relnamespace " +
      "where c.relkind in ('r','p') and n.nspname not like 'pg\\_%' and n.nspname <> 'information_schema' and pg_has_role(current_user, c.relowner, 'USAGE')");
    if (Number(owned[0]?.n ?? 0) > 0) ddl = `owner of ${Number(owned[0].n)} table(s), so it can ALTER, DROP or TRUNCATE them`;
  }
  return {
    connection: {
      dialect: "postgres" as const,
      server_version: text(who.v),
      database: text(who.d),
      current_user: text(who.u),
      read_only_mode: truthy(who.replica) || text(who.ro) === "on",
    },
    superuser: reasons.length ? reasons.join(", ") : null,
    bypassRls: truthy(role.rolbypassrls) || truthy(role.rolsuper),
    ddl,
    routineAdmin: false,
    queryOnly: null,
    journalMode: null,
    notes,
  };
}

async function table(query: DoctorQuery, schema: string, name: string): Promise<TableFacts> {
  const base: TableFacts = {
    schema, table: name, exists: false, kind: "table", columns: [], primaryKey: [], cascadingRefs: [], triggers: [],
    rowSecurity: false, sequencesWithoutUsage: [],
  };
  const hit = await resolve(query, schema, name);
  if (!hit) return base;
  base.exists = true;
  const meta = (await rows(query, "select relkind, relrowsecurity from pg_class where oid = $1", [hit.oid]))[0] ?? {};
  base.kind = meta.relkind === "v" || meta.relkind === "m" ? "view" : "table";
  base.rowSecurity = truthy(meta.relrowsecurity);
  const cols = await rows(query,
    "select a.attname, a.attidentity, a.attgenerated, pg_get_expr(ad.adbin, ad.adrelid) as def from pg_attribute a " +
    "left join pg_attrdef ad on ad.adrelid = a.attrelid and ad.adnum = a.attnum " +
    "where a.attrelid = $1 and a.attnum > 0 and not a.attisdropped order by a.attnum", [hit.oid]);
  base.columns = cols.map((row) => ({
    name: text(row.attname),
    generated: text(row.attgenerated) !== "",
    identity: text(row.attidentity) !== "",
    hasDefault: row.def !== null && row.def !== undefined,
  }));
  const pk = await rows(query,
    "select a.attname from pg_index i join lateral unnest(i.indkey) with ordinality as u(attnum, ord) on true " +
    "join pg_attribute a on a.attrelid = i.indrelid and a.attnum = u.attnum where i.indrelid = $1 and i.indisprimary order by u.ord", [hit.oid]);
  base.primaryKey = pk.map((row) => text(row.attname));
  const action = (code: unknown) => {
    const value = text(code);
    return value === "c" ? "cascade" : value === "n" ? "set_null" : value === "d" ? "set_default" : value === "r" ? "restrict" : "no_action";
  };
  const refs = await rows(query,
    "select n.nspname || '.' || c.relname as t, con.confdeltype as del, con.confupdtype as upd from pg_constraint con join pg_class c on c.oid = con.conrelid " +
    "join pg_namespace n on n.oid = c.relnamespace where con.contype = 'f' and con.confrelid = $1", [hit.oid]);
  base.inboundFks = refs.map((row) => ({ table: text(row.t), onDelete: action(row.del), onUpdate: action(row.upd) }));
  base.cascadingRefs = [...new Set(base.inboundFks.filter((fk) => ["cascade", "set_null", "set_default"].includes(fk.onDelete) || ["cascade", "set_null", "set_default"].includes(fk.onUpdate)).map((fk) => fk.table))];
  try {
    const triggers = await rows(query,
      "select tgname, tgtype from pg_trigger where tgrelid = $1 and not tgisinternal and tgenabled <> 'D'", [hit.oid]);
    const eventsOf = (typ: unknown) => {
      const bits = Number(typ);
      const events: string[] = [];
      if (bits & 4) events.push("insert");
      if (bits & 8) events.push("delete");
      if (bits & 16) events.push("update");
      return events;
    };
    base.triggerEvents = triggers.map((row) => ({ name: text(row.tgname), events: eventsOf(row.tgtype) }));
    const rules = await rows(query, "select rulename, ev_type from pg_rewrite where ev_class = $1 and rulename <> '_RETURN'", [hit.oid]);
    for (const row of rules) {
      const ev = text(row.ev_type);
      const events = ev === "2" ? ["update"] : ev === "3" ? ["insert"] : ev === "4" ? ["delete"] : ["insert", "update", "delete"];
      base.triggerEvents.push({ name: text(row.rulename), events });
    }
    base.triggers = base.triggerEvents.map((item) => item.name);
  } catch {
    base.triggers = [];
  }
  // Serial columns: a nextval() default on a column that is not IDENTITY.
  for (const row of cols) {
    const def = text(row.def);
    if (text(row.attidentity) !== "" || !/^nextval\(/.test(def)) continue;
    const seq = (await rows(query, "select pg_get_serial_sequence(format('%I.%I', $1::text, $2::text), $3) as s", [schema, name, text(row.attname)]))[0]?.s;
    if (!seq) continue;
    const seqOid = (await rows(query, "select to_regclass($1)::oid::int as oid", [text(seq)]))[0]?.oid;
    if (!seqOid) continue;
    const usage = (await rows(query, "select has_sequence_privilege(current_user, $1::oid, 'USAGE') as ok", [seqOid]))[0]?.ok;
    if (!truthy(usage)) base.sequencesWithoutUsage.push(text(seq));
  }
  return base;
}

async function privileges(query: DoctorQuery, facts: TableFacts): Promise<TablePrivileges> {
  const hit = await resolve(query, facts.schema, facts.table);
  const table = { SELECT: false, INSERT: false, UPDATE: false, DELETE: false };
  const columns = { SELECT: new Set<string>(), INSERT: new Set<string>(), UPDATE: new Set<string>() };
  if (!hit) return { table, columns, schemaUsage: false, alter: false };
  const usage = (await rows(query, "select has_schema_privilege(current_user, $1::oid, 'USAGE') as ok", [hit.nspOid]))[0]?.ok;
  const attnums = await rows(query, "select attname, attnum::int as n from pg_attribute where attrelid = $1 and attnum > 0 and not attisdropped", [hit.oid]);
  for (const priv of ["SELECT", "INSERT", "UPDATE"] as const) {
    for (const column of attnums) {
      const ok = (await rows(query, "select has_column_privilege(current_user, $1::oid, $2::smallint, $3::text) as ok", [hit.oid, Number(column.n), priv]))[0]?.ok;
      if (truthy(ok)) columns[priv].add(text(column.attname).toLowerCase());
    }
  }
  table.SELECT = attnums.length > 0 && attnums.every((column) => columns.SELECT.has(text(column.attname).toLowerCase()));
  table.INSERT = attnums.length > 0 && attnums.every((column) => columns.INSERT.has(text(column.attname).toLowerCase()));
  table.UPDATE = attnums.length > 0 && attnums.every((column) => columns.UPDATE.has(text(column.attname).toLowerCase()));
  table.DELETE = truthy((await rows(query, "select has_table_privilege(current_user, $1::oid, 'DELETE') as ok", [hit.oid]))[0]?.ok);
  return { table, columns, schemaUsage: truthy(usage), alter: false };
}

async function listTables(query: DoctorQuery, _input: DoctorInput, limit: number) {
  const found = await rows(query,
    "select n.nspname as s, c.relname as t from pg_class c join pg_namespace n on n.oid = c.relnamespace " +
    "where c.relkind in ('r','p') and n.nspname not like 'pg\\_%' and n.nspname <> 'information_schema' " +
    "order by n.nspname, c.relname limit " + Math.trunc(limit));
  return found.map((row) => ({ schema: text(row.s), table: text(row.t) }));
}

async function canSelect(query: DoctorQuery, schema: string, name: string) {
  const hit = await resolve(query, schema, name);
  if (!hit) return false;
  const usage = (await rows(query, "select has_schema_privilege(current_user, $1::oid, 'USAGE') as ok", [hit.nspOid]))[0]?.ok;
  if (!truthy(usage)) return false;
  const ok = (await rows(query, "select has_any_column_privilege(current_user, $1::oid, 'SELECT') as ok", [hit.oid]))[0]?.ok;
  return truthy(ok);
}

export const postgresDriver: DoctorDialectDriver = { server, table, privileges, listTables, canSelect };
