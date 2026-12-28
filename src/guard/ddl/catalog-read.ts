// READ ONLY catalog readers. Every statement is an internal SELECT, PRAGMA or SHOW.
import {
  foldName,
  stripMysqlAutoIncrement,
  type CatalogColumn,
  type CatalogConstraint,
  type CatalogEngine,
  type CatalogIndex,
  type CatalogObject,
  type CatalogPolicy,
  type CatalogPrivilege,
  type CatalogRef,
  type CatalogSnapshot,
} from "./catalog-witness.ts";

export type CatalogQuery = (sql: string, params?: unknown[]) => Promise<Record<string, unknown>[]>;

function cell(row: Record<string, unknown>, ...names: string[]): unknown {
  for (const name of names) {
    if (row[name] !== undefined) return row[name];
    const found = Object.keys(row).find((key) => key.toLowerCase() === name.toLowerCase());
    if (found) return row[found];
  }
  return undefined;
}

function text(row: Record<string, unknown>, ...names: string[]): string {
  const value = cell(row, ...names);
  return value == null ? "" : String(value);
}

function flag(row: Record<string, unknown>, ...names: string[]): boolean {
  const value = cell(row, ...names);
  return value === true || value === "t" || value === "YES" || value === 1 || value === "1";
}

function missing(ref: CatalogRef, schema: string): CatalogObject {
  return { exists: false, schema, name: ref.name, kind: ref.kind, signature: ref.signature ?? null };
}

function quoteSqlite(name: string): string {
  return `"${name.replace(/"/g, "\"\"")}"`;
}

async function readPostgres(query: CatalogQuery, ref: CatalogRef, schema: string): Promise<CatalogObject> {
  if (ref.kind === "role") {
    const rows = await query("select rolname from pg_catalog.pg_roles where rolname = $1", [ref.name]);
    return rows[0] ? { exists: true, schema: "", name: ref.name, kind: "role" } : missing(ref, "");
  }
  if (ref.kind === "function" || ref.kind === "procedure") {
    const rows = await query(
      `select n.nspname as schema, p.proname as name, p.prokind as kind,
              pg_get_function_identity_arguments(p.oid) as signature,
              l.lanname as language, p.prosecdef as security_definer, p.provolatile as volatility,
              pg_get_functiondef(p.oid) as definition
       from pg_catalog.pg_proc p
       join pg_catalog.pg_namespace n on n.oid = p.pronamespace
       join pg_catalog.pg_language l on l.oid = p.prolang
       where n.nspname = $1 and p.proname = $2
       order by pg_get_function_identity_arguments(p.oid)`,
      [schema, ref.name],
    );
    if (!rows[0]) return missing(ref, schema);
    const row = rows[0];
    return {
      exists: true,
      schema,
      name: ref.name,
      kind: text(row, "kind") === "p" ? "procedure" : "function",
      signature: text(row, "signature"),
      language: text(row, "language"),
      securityDefiner: flag(row, "security_definer"),
      volatility: text(row, "volatility"),
      definition: text(row, "definition"),
    };
  }
  if (ref.kind === "trigger") {
    const rows = await query(
      `select n.nspname as schema, t.tgname as name, c.relname as table_name,
              pg_get_triggerdef(t.oid) as definition, t.tgtype as tgtype
       from pg_catalog.pg_trigger t
       join pg_catalog.pg_class c on c.oid = t.tgrelid
       join pg_catalog.pg_namespace n on n.oid = c.relnamespace
       where n.nspname = $1 and t.tgname = $2 and not t.tgisinternal`,
      [schema, ref.name],
    );
    if (!rows[0]) return missing(ref, schema);
    return {
      exists: true,
      schema,
      name: ref.name,
      kind: "trigger",
      definition: text(rows[0], "definition"),
      triggerEvent: text(rows[0], "table_name"),
    };
  }
  if (ref.kind === "policy") {
    const rows = await query(
      `select schemaname, tablename, policyname, permissive, roles, cmd, qual, with_check
       from pg_catalog.pg_policies where schemaname = $1 and policyname = $2`,
      [schema, ref.name],
    );
    if (!rows[0]) return missing(ref, schema);
    const row = rows[0];
    return {
      exists: true,
      schema,
      name: ref.name,
      kind: "policy",
      policies: [{
        name: text(row, "policyname"),
        permissive: text(row, "permissive") || null,
        roles: Array.isArray(row.roles) ? row.roles.map(String) : String(row.roles ?? "").replace(/[{}]/g, "").split(",").filter(Boolean),
        cmd: text(row, "cmd") || null,
        qual: text(row, "qual") || null,
        withCheck: text(row, "with_check") || null,
      }],
    };
  }
  if (ref.kind === "index") {
    const rows = await query(
      `select n.nspname as schema, i.relname as name, t.relname as table_name,
              ix.indisunique as is_unique, ix.indisprimary as is_primary, am.amname as method,
              ix.indisvalid as indisvalid, ix.indisready as indisready, pg_get_indexdef(ix.indexrelid) as definition
       from pg_catalog.pg_index ix
       join pg_catalog.pg_class i on i.oid = ix.indexrelid
       join pg_catalog.pg_class t on t.oid = ix.indrelid
       join pg_catalog.pg_namespace n on n.oid = i.relnamespace
       join pg_catalog.pg_am am on am.oid = i.relam
       where n.nspname = $1 and i.relname = $2`,
      [schema, ref.name],
    );
    if (!rows[0]) return missing(ref, schema);
    const row = rows[0];
    return {
      exists: true,
      schema,
      name: ref.name,
      kind: "index",
      indexes: [{
        name: ref.name,
        unique: flag(row, "is_unique"),
        primary: flag(row, "is_primary"),
        method: text(row, "method") || null,
        columns: [],
        include: [],
        predicate: text(row, "definition") || null,
        definition: text(row, "definition") || null,
        indisvalid: flag(row, "indisvalid"),
        indisready: flag(row, "indisready"),
      }],
      definition: text(row, "definition"),
    };
  }
  if (ref.kind === "schema") {
    const rows = await query("select nspname from pg_catalog.pg_namespace where nspname = $1", [ref.name]);
    return rows[0] ? { exists: true, schema: ref.name, name: ref.name, kind: "schema" } : missing(ref, ref.name);
  }

  const rel = await query(
    `select c.relkind as kind, c.relrowsecurity as row_security, c.relforcerowsecurity as force_row_security,
            pg_get_viewdef(c.oid, true) as view_definition
     from pg_catalog.pg_class c
     join pg_catalog.pg_namespace n on n.oid = c.relnamespace
     where n.nspname = $1 and c.relname = $2 and c.relkind in ('r','p','v','m','S','f')`,
    [schema, ref.name],
  );
  if (!rel[0]) return missing(ref, schema);
  const kindCode = text(rel[0], "kind");
  const kind = kindCode === "v" || kindCode === "m" ? "view" : kindCode === "S" ? "sequence" : "table";
  const columns = (await query(
    `select a.attnum as ordinal, a.attname as name, pg_catalog.format_type(a.atttypid, a.atttypmod) as type,
            a.attnotnull as not_null, pg_get_expr(ad.adbin, ad.adrelid) as default_expr,
            a.attidentity as identity, a.attgenerated as generated
     from pg_catalog.pg_attribute a
     join pg_catalog.pg_class c on c.oid = a.attrelid
     join pg_catalog.pg_namespace n on n.oid = c.relnamespace
     left join pg_catalog.pg_attrdef ad on ad.adrelid = a.attrelid and ad.adnum = a.attnum
     where n.nspname = $1 and c.relname = $2 and a.attnum > 0 and not a.attisdropped
     order by a.attnum`,
    [schema, ref.name],
  )).map((row): CatalogColumn => ({
    ordinalPosition: Number(cell(row, "ordinal") ?? 0),
    name: text(row, "name"),
    type: text(row, "type"),
    nullable: !flag(row, "not_null"),
    default: text(row, "default_expr") || null,
    identity: text(row, "identity") !== "",
    autoIncrement: text(row, "identity") !== "" || /nextval\(/i.test(text(row, "default_expr")),
    generated: text(row, "generated") !== "",
  }));
  const indexes = (await query(
    `select i.relname as name, ix.indisunique as is_unique, ix.indisprimary as is_primary, am.amname as method,
            ix.indisvalid as indisvalid, ix.indisready as indisready, pg_get_indexdef(ix.indexrelid) as definition,
            (select string_agg(a.attname, ',' order by x.n)
               from unnest(ix.indkey) with ordinality as x(attnum, n)
               join pg_catalog.pg_attribute a on a.attrelid = t.oid and a.attnum = x.attnum
              where x.n <= ix.indnkeyatts) as columns,
            (select string_agg(a.attname, ',' order by x.n)
               from unnest(ix.indkey) with ordinality as x(attnum, n)
               join pg_catalog.pg_attribute a on a.attrelid = t.oid and a.attnum = x.attnum
              where x.n > ix.indnkeyatts) as include
     from pg_catalog.pg_index ix
     join pg_catalog.pg_class i on i.oid = ix.indexrelid
     join pg_catalog.pg_class t on t.oid = ix.indrelid
     join pg_catalog.pg_namespace n on n.oid = t.relnamespace
     join pg_catalog.pg_am am on am.oid = i.relam
     where n.nspname = $1 and t.relname = $2
     order by i.relname`,
    [schema, ref.name],
  )).map((row): CatalogIndex => ({
    name: text(row, "name"),
    unique: flag(row, "is_unique"),
    primary: flag(row, "is_primary"),
    method: text(row, "method") || null,
    columns: text(row, "columns").split(",").filter(Boolean).map((name) => ({ name, order: "asc" })),
    include: text(row, "include").split(",").filter(Boolean),
    predicate: text(row, "definition") || null,
    definition: text(row, "definition") || null,
    indisvalid: flag(row, "indisvalid"),
    indisready: flag(row, "indisready"),
  }));
  const constraints = (await query(
    `select con.conname as name, con.contype as kind, pg_get_constraintdef(con.oid) as definition,
            fn.nspname as ref_schema, fc.relname as ref_table, con.confdeltype as on_delete, con.confupdtype as on_update,
            (select string_agg(a.attname, ',' order by x.n)
               from unnest(con.conkey) with ordinality as x(attnum, n)
               join pg_catalog.pg_attribute a on a.attrelid = c.oid and a.attnum = x.attnum) as columns,
            (select string_agg(a.attname, ',' order by x.n)
               from unnest(con.confkey) with ordinality as x(attnum, n)
               join pg_catalog.pg_attribute a on a.attrelid = fc.oid and a.attnum = x.attnum) as ref_columns
     from pg_catalog.pg_constraint con
     join pg_catalog.pg_class c on c.oid = con.conrelid
     join pg_catalog.pg_namespace n on n.oid = c.relnamespace
     left join pg_catalog.pg_class fc on fc.oid = con.confrelid
     left join pg_catalog.pg_namespace fn on fn.oid = fc.relnamespace
     where n.nspname = $1 and c.relname = $2
     order by con.conname`,
    [schema, ref.name],
  )).map((row): CatalogConstraint => ({
    name: text(row, "name"),
    kind: text(row, "kind") === "p" ? "primary" : text(row, "kind") === "u" ? "unique" : text(row, "kind") === "c" ? "check" : text(row, "kind") === "f" ? "foreign" : "default",
    columns: text(row, "columns").split(",").filter(Boolean),
    definition: text(row, "definition") || null,
    refSchema: text(row, "ref_schema") || null,
    refTable: text(row, "ref_table") || null,
    refColumns: text(row, "ref_columns").split(",").filter(Boolean),
    onDelete: text(row, "on_delete") || null,
    onUpdate: text(row, "on_update") || null,
  }));
  const inbound = (await query(
    `select con.conname as name, n.nspname as schema, c.relname as table_name, pg_get_constraintdef(con.oid) as definition,
            con.confdeltype as on_delete, con.confupdtype as on_update
     from pg_catalog.pg_constraint con
     join pg_catalog.pg_class c on c.oid = con.conrelid
     join pg_catalog.pg_namespace n on n.oid = c.relnamespace
     join pg_catalog.pg_class p on p.oid = con.confrelid
     join pg_catalog.pg_namespace pn on pn.oid = p.relnamespace
     where con.contype = 'f' and pn.nspname = $1 and p.relname = $2
     order by n.nspname, c.relname, con.conname`,
    [schema, ref.name],
  )).map((row): CatalogConstraint => ({
    name: text(row, "name"),
    kind: "foreign",
    columns: [],
    definition: `${text(row, "schema")}.${text(row, "table_name")}: ${text(row, "definition")}`,
    refSchema: schema,
    refTable: ref.name,
    refColumns: [],
    onDelete: text(row, "on_delete") || null,
    onUpdate: text(row, "on_update") || null,
  }));
  const policies: CatalogPolicy[] = kind === "table" ? (await query(
    `select policyname, permissive, roles, cmd, qual, with_check
     from pg_catalog.pg_policies where schemaname = $1 and tablename = $2 order by policyname`,
    [schema, ref.name],
  )).map((row) => ({
    name: text(row, "policyname"),
    permissive: text(row, "permissive") || null,
    roles: Array.isArray(row.roles) ? row.roles.map(String) : String(row.roles ?? "").replace(/[{}]/g, "").split(",").filter(Boolean),
    cmd: text(row, "cmd") || null,
    qual: text(row, "qual") || null,
    withCheck: text(row, "with_check") || null,
  })) : [];
  const privileges = await readPostgresPrivileges(query, schema, ref.name);
  return {
    exists: true,
    schema,
    name: ref.name,
    kind,
    columns,
    indexes,
    constraints,
    inboundForeignKeys: inbound,
    viewDefinition: kind === "view" ? text(rel[0], "view_definition") || null : null,
    rowSecurity: flag(rel[0], "row_security"),
    forceRowSecurity: flag(rel[0], "force_row_security"),
    policies,
    privileges,
  };
}

async function readPostgresPrivileges(query: CatalogQuery, schema: string, name: string): Promise<CatalogPrivilege[]> {
  const rows = await query(
    `select grantee, privilege_type, null as column_name
     from information_schema.role_table_grants
     where table_schema = $1 and table_name = $2
     union all
     select grantee, privilege_type, column_name
     from information_schema.role_column_grants
     where table_schema = $1 and table_name = $2
     order by 1, 2, 3`,
    [schema, name],
  );
  return rows.map((row) => ({
    grantee: text(row, "grantee"),
    privilege: text(row, "privilege_type"),
    column: text(row, "column_name") || null,
  }));
}

async function readSqlite(query: CatalogQuery, ref: CatalogRef, schema: string): Promise<CatalogObject> {
  if (ref.kind === "role") return missing(ref, "");
  if (ref.kind === "schema") return { exists: true, schema: ref.name, name: ref.name, kind: "schema" };
  const type = ref.kind === "view" ? "view" : ref.kind === "index" ? "index" : ref.kind === "trigger" ? "trigger" : "table";
  const rows = await query("select type, name, tbl_name, sql from sqlite_schema where name = ? and type = ?", [ref.name, type]);
  const any = rows[0] ?? (await query("select type, name, tbl_name, sql from sqlite_schema where name = ?", [ref.name]))[0];
  if (!any) return missing(ref, schema);
  const kind = text(any, "type") || ref.kind;
  if (kind === "index" || kind === "trigger" || kind === "view") {
    return {
      exists: true,
      schema,
      name: ref.name,
      kind,
      definition: text(any, "sql") || null,
      viewDefinition: kind === "view" ? text(any, "sql") || null : null,
    };
  }
  const columns = (await query(`pragma table_xinfo(${quoteSqlite(ref.name)})`)).map((row): CatalogColumn => ({
    ordinalPosition: Number(cell(row, "cid") ?? 0) + 1,
    name: text(row, "name"),
    type: text(row, "type"),
    nullable: !flag(row, "notnull"),
    default: cell(row, "dflt_value") == null ? null : String(cell(row, "dflt_value")),
    identity: false,
    autoIncrement: false,
    generated: Number(cell(row, "hidden") ?? 0) > 1,
  }));
  const indexes: CatalogIndex[] = [];
  for (const index of await query(`pragma index_list(${quoteSqlite(ref.name)})`)) {
    const indexName = text(index, "name");
    const cols = (await query(`pragma index_xinfo(${quoteSqlite(indexName)})`))
      .filter((row) => Number(cell(row, "cid") ?? -1) >= 0)
      .map((row) => ({ name: text(row, "name"), order: flag(row, "desc") ? "desc" : "asc" }));
    indexes.push({
      name: indexName,
      unique: flag(index, "unique"),
      primary: text(index, "origin") === "pk",
      method: null,
      columns: cols,
      include: [],
      predicate: null,
      definition: null,
      indisvalid: null,
      indisready: null,
    });
  }
  const related = await query("select type, name, sql from sqlite_schema where tbl_name = ? and type in ('index', 'trigger') order by type, name", [ref.name]);
  for (const item of related) {
    const index = indexes.find((entry) => entry.name === text(item, "name"));
    if (index) index.definition = text(item, "sql") || null;
  }
  const views = await query("select name, sql from sqlite_schema where type = 'view' order by name");
  const associatedViews = views.filter((item) => new RegExp(`\\b${ref.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i").test(text(item, "sql")));
  const outbound = (await query(`pragma foreign_key_list(${quoteSqlite(ref.name)})`)).map((row): CatalogConstraint => ({
    name: `fk_${text(row, "id")}`,
    kind: "foreign",
    columns: [text(row, "from")],
    definition: null,
    refSchema: schema,
    refTable: text(row, "table"),
    refColumns: [text(row, "to")],
    onDelete: text(row, "on_delete") || null,
    onUpdate: text(row, "on_update") || null,
  }));
  const inbound: CatalogConstraint[] = [];
  for (const table of await query("select name from sqlite_schema where type = 'table' and name not like 'sqlite_%' order by name")) {
    const child = text(table, "name");
    if (child === ref.name) continue;
    for (const fk of await query(`pragma foreign_key_list(${quoteSqlite(child)})`)) {
      if (text(fk, "table") !== ref.name) continue;
      inbound.push({
        name: `${child}.fk_${text(fk, "id")}`,
        kind: "foreign",
        columns: [text(fk, "from")],
        definition: child,
        refSchema: schema,
        refTable: ref.name,
        refColumns: [text(fk, "to")],
        onDelete: text(fk, "on_delete") || null,
        onUpdate: text(fk, "on_update") || null,
      });
    }
  }
  return {
    exists: true,
    schema,
    name: ref.name,
    kind: kind === "view" ? "view" : "table",
    columns,
    indexes,
    constraints: outbound,
    inboundForeignKeys: inbound,
    definition: text(any, "sql") || null,
    dependencies: [
      ...related.map((item) => `${text(item, "type")}:${text(item, "name")}:${text(item, "sql")}`),
      ...associatedViews.map((item) => `view:${text(item, "name")}:${text(item, "sql")}`),
    ],
  };
}

async function readMysql(query: CatalogQuery, ref: CatalogRef, schema: string, engine: CatalogEngine): Promise<CatalogObject> {
  const database = schema;
  if (ref.kind === "schema") {
    const rows = await query("select schema_name as name from information_schema.schemata where schema_name = ?", [ref.name]);
    return rows[0] ? { exists: true, schema: ref.name, name: ref.name, kind: "schema" } : missing(ref, ref.name);
  }
  if (ref.kind === "role") {
    const rows = await query(
      "select grantee from information_schema.user_privileges where grantee like ? limit 1",
      [`%'${ref.name.replace(/'/g, "")}'%`],
    ).catch(() => []);
    const named = rows[0] ? ref.name : "";
    if (named) return { exists: true, schema: "", name: ref.name, kind: "role" };
    const users = await query("select user from mysql.user where user = ? limit 1", [ref.name]).catch(() => []);
    return users[0] ? { exists: true, schema: "", name: ref.name, kind: "role" } : missing(ref, "");
  }
  if (ref.kind === "function" || ref.kind === "procedure") {
    const rows = await query(
      `select routine_name as name, routine_type as kind, data_type as returns, security_type as security, sql_data_access as access, routine_definition as definition
       from information_schema.routines where routine_schema = ? and routine_name = ?`,
      [database, ref.name],
    );
    if (!rows[0]) return missing(ref, schema);
    const show = ref.kind === "procedure"
      ? await query(`show create procedure \`${ref.name.replace(/`/g, "")}\``).catch(() => [])
      : await query(`show create function \`${ref.name.replace(/`/g, "")}\``).catch(() => []);
    return {
      exists: true,
      schema,
      name: ref.name,
      kind: text(rows[0], "kind").toLowerCase() === "procedure" ? "procedure" : "function",
      language: "sql",
      securityDefiner: text(rows[0], "security").toUpperCase() === "DEFINER",
      definition: text(show[0] ?? {}, "Create Procedure", "Create Function", "definition") || text(rows[0], "definition") || null,
      showCreateRaw: text(show[0] ?? {}, "Create Procedure", "Create Function") || null,
    };
  }
  if (ref.kind === "trigger") {
    const rows = await query(
      `select trigger_name as name, event_manipulation as event, action_timing as timing, action_statement as definition, event_object_table as table_name
       from information_schema.triggers where trigger_schema = ? and trigger_name = ?`,
      [database, ref.name],
    );
    if (!rows[0]) return missing(ref, schema);
    const show = await query(`show create trigger \`${ref.name.replace(/`/g, "")}\``).catch(() => []);
    const raw = text(show[0] ?? {}, "SQL Original Statement", "Create Trigger") || text(rows[0], "definition") || null;
    return {
      exists: true,
      schema,
      name: ref.name,
      kind: "trigger",
      triggerTiming: text(rows[0], "timing") || null,
      triggerEvent: text(rows[0], "event") || null,
      definition: raw,
      showCreateRaw: raw,
    };
  }
  if (ref.kind === "index") {
    const rows = await query(
      `select index_name as name, non_unique as non_unique, index_type as method, column_name as column_name, seq_in_index as seq
       from information_schema.statistics where table_schema = ? and index_name = ? order by seq_in_index`,
      [database, ref.name],
    );
    if (!rows[0]) return missing(ref, schema);
    return {
      exists: true,
      schema,
      name: ref.name,
      kind: "index",
      indexes: [{
        name: ref.name,
        unique: !flag(rows[0], "non_unique") && Number(cell(rows[0], "non_unique") ?? 1) === 0,
        primary: ref.name === "PRIMARY",
        method: text(rows[0], "method") || null,
        columns: rows.map((row) => ({ name: text(row, "column_name"), order: "asc" })),
        include: [],
        predicate: null,
        definition: null,
        indisvalid: null,
        indisready: null,
      }],
    };
  }
  const table = await query(
    `select table_name as name, table_type as kind from information_schema.tables where table_schema = ? and table_name = ?`,
    [database, ref.name],
  );
  if (!table[0]) return missing(ref, schema);
  const kind = /view/i.test(text(table[0], "kind")) ? "view" : "table";
  const columns = (await query(
    `select ordinal_position as ordinal, column_name as name, column_type as type, is_nullable as nullable,
            column_default as default_expr, extra as extra, collation_name as collation
     from information_schema.columns where table_schema = ? and table_name = ? order by ordinal_position`,
    [database, ref.name],
  )).map((row): CatalogColumn => ({
    ordinalPosition: Number(cell(row, "ordinal") ?? 0),
    name: text(row, "name"),
    type: [text(row, "type"), text(row, "collation")].filter(Boolean).join(" "),
    nullable: text(row, "nullable").toUpperCase() === "YES",
    default: cell(row, "default_expr") == null ? null : String(cell(row, "default_expr")),
    identity: /auto_increment/i.test(text(row, "extra")),
    autoIncrement: /auto_increment/i.test(text(row, "extra")),
    generated: /generated/i.test(text(row, "extra")),
  }));
  const show = kind === "view"
    ? await query(`show create view \`${ref.name.replace(/`/g, "")}\``).catch(() => [])
    : await query(`show create table \`${ref.name.replace(/`/g, "")}\``).catch(() => []);
  const showCreateRaw = text(show[0] ?? {}, "Create Table", "Create View", "create table") || null;
  const showCreate = showCreateRaw ? stripMysqlAutoIncrement(showCreateRaw) : "";
  const indexes = (await query(
    `select index_name as name, non_unique as non_unique, index_type as method, column_name as column_name, seq_in_index as seq
     from information_schema.statistics where table_schema = ? and table_name = ? order by index_name, seq_in_index`,
    [database, ref.name],
  )).reduce<CatalogIndex[]>((list, row) => {
    const name = text(row, "name");
    const current = list.find((item) => item.name === name);
    const column = { name: text(row, "column_name"), order: "asc" };
    if (current) current.columns.push(column);
    else list.push({
      name,
      unique: Number(cell(row, "non_unique") ?? 1) === 0,
      primary: name === "PRIMARY",
      method: text(row, "method") || null,
      columns: [column],
      include: [],
      predicate: null,
      definition: null,
      indisvalid: null,
      indisready: null,
    });
    return list;
  }, []);
  const constraints = (await query(
    `select constraint_name as name, constraint_type as kind from information_schema.table_constraints
     where table_schema = ? and table_name = ? order by constraint_name`,
    [database, ref.name],
  )).map((row): CatalogConstraint => ({
    name: text(row, "name"),
    kind: /primary/i.test(text(row, "kind")) ? "primary" : /unique/i.test(text(row, "kind")) ? "unique" : /foreign/i.test(text(row, "kind")) ? "foreign" : "check",
    columns: [],
    definition: null,
    refSchema: null,
    refTable: null,
    refColumns: [],
    onDelete: null,
    onUpdate: null,
  }));
  const outboundFk = (await query(
    `select constraint_name as name, referenced_table_name as ref_table, update_rule as on_update, delete_rule as on_delete
     from information_schema.referential_constraints
     where constraint_schema = ? and table_name = ? order by constraint_name`,
    [database, ref.name],
  ).catch(() => [])).map((row): CatalogConstraint => ({
    name: text(row, "name"),
    kind: "foreign",
    columns: [],
    definition: null,
    refSchema: schema,
    refTable: text(row, "ref_table") || null,
    refColumns: [],
    onDelete: text(row, "on_delete") || null,
    onUpdate: text(row, "on_update") || null,
  }));
  const inbound = (await query(
    `select rc.constraint_name as name, rc.table_name as table_name, rc.referenced_table_name as ref_table,
            rc.update_rule as on_update, rc.delete_rule as on_delete
     from information_schema.referential_constraints rc
     where rc.constraint_schema = ? and rc.referenced_table_name = ? and rc.table_name <> ?
     order by rc.table_name, rc.constraint_name`,
    [database, ref.name, ref.name],
  ).catch(() => [])).map((row): CatalogConstraint => ({
    name: text(row, "name"),
    kind: "foreign",
    columns: [],
    definition: text(row, "table_name"),
    refSchema: schema,
    refTable: ref.name,
    refColumns: [],
    onDelete: text(row, "on_delete") || null,
    onUpdate: text(row, "on_update") || null,
  }));
  const privileges = (await query(
    `select grantee, privilege_type, null as column_name from information_schema.table_privileges
     where table_schema = ? and table_name = ?
     union all
     select grantee, privilege_type, column_name from information_schema.column_privileges
     where table_schema = ? and table_name = ?
     order by 1, 2, 3`,
    [database, ref.name, database, ref.name],
  ).catch(() => [])).map((row): CatalogPrivilege => ({
    grantee: text(row, "grantee"),
    privilege: text(row, "privilege_type"),
    column: text(row, "column_name") || null,
  }));
  void engine;
  return {
    exists: true,
    schema,
    name: ref.name,
    kind,
    columns,
    indexes,
    constraints: [...constraints.filter((item) => item.kind !== "foreign"), ...outboundFk],
    inboundForeignKeys: inbound,
    privileges,
    showCreate: showCreate || null,
    showCreateRaw,
    viewDefinition: kind === "view" ? showCreateRaw || showCreate || null : null,
  };
}

async function readSqlServer(query: CatalogQuery, ref: CatalogRef, schema: string): Promise<CatalogObject> {
  if (ref.kind === "role") {
    const rows = await query("select name from sys.database_principals where name = ?", [ref.name]);
    return rows[0] ? { exists: true, schema: "", name: ref.name, kind: "role" } : missing(ref, "");
  }
  if (ref.kind === "schema") {
    const rows = await query("select name from sys.schemas where name = ?", [ref.name]);
    return rows[0] ? { exists: true, schema: ref.name, name: ref.name, kind: "schema" } : missing(ref, ref.name);
  }
  if (ref.kind === "function" || ref.kind === "procedure" || ref.kind === "trigger") {
    const rows = await query(
      `select o.name as name, o.type as type, m.definition as definition
       from sys.objects o
       join sys.schemas s on s.schema_id = o.schema_id
       left join sys.sql_modules m on m.object_id = o.object_id
       where s.name = ? and o.name = ?`,
      [schema, ref.name],
    );
    if (!rows[0]) return missing(ref, schema);
    const params = await query(
      `select p.name as name, t.name as type from sys.parameters p
       join sys.types t on t.user_type_id = p.user_type_id
       join sys.objects o on o.object_id = p.object_id
       join sys.schemas s on s.schema_id = o.schema_id
       where s.name = ? and o.name = ? order by p.parameter_id`,
      [schema, ref.name],
    );
    return {
      exists: true,
      schema,
      name: ref.name,
      kind: ref.kind,
      language: "tsql",
      signature: params.map((row) => `${text(row, "name")} ${text(row, "type")}`).join(", "),
      definition: text(rows[0], "definition") || null,
    };
  }
  if (ref.kind === "index") {
    const rows = await query(
      `select i.name as name, i.is_unique as is_unique, i.is_primary_key as is_primary, i.type_desc as method, i.filter_definition as predicate
       from sys.indexes i
       join sys.objects o on o.object_id = i.object_id
       join sys.schemas s on s.schema_id = o.schema_id
       where s.name = ? and i.name = ?`,
      [schema, ref.name],
    );
    if (!rows[0]) return missing(ref, schema);
    const cols = await query(
      `select c.name as name, ic.is_included_column as included, ic.is_descending_key as descending, ic.key_ordinal as ordinal
       from sys.index_columns ic
       join sys.columns c on c.object_id = ic.object_id and c.column_id = ic.column_id
       join sys.indexes i on i.object_id = ic.object_id and i.index_id = ic.index_id
       join sys.objects o on o.object_id = i.object_id
       join sys.schemas s on s.schema_id = o.schema_id
       where s.name = ? and i.name = ?
       order by ic.is_included_column, ic.key_ordinal`,
      [schema, ref.name],
    );
    return {
      exists: true,
      schema,
      name: ref.name,
      kind: "index",
      indexes: [{
        name: ref.name,
        unique: flag(rows[0], "is_unique"),
        primary: flag(rows[0], "is_primary"),
        method: text(rows[0], "method") || null,
        columns: cols.filter((row) => !flag(row, "included")).map((row) => ({ name: text(row, "name"), order: flag(row, "descending") ? "desc" : "asc" })),
        include: cols.filter((row) => flag(row, "included")).map((row) => text(row, "name")),
        predicate: text(rows[0], "predicate") || null,
        definition: text(rows[0], "predicate") || null,
        indisvalid: null,
        indisready: null,
      }],
    };
  }
  const object = await query(
    `select o.name as name, o.type as type from sys.objects o
     join sys.schemas s on s.schema_id = o.schema_id
     where s.name = ? and o.name = ? and o.type in ('U','V')`,
    [schema, ref.name],
  );
  if (!object[0]) return missing(ref, schema);
  const kind = text(object[0], "type") === "V" ? "view" : "table";
  const columns = (await query(
    `select c.column_id as ordinal, c.name as name, t.name as type, c.max_length as max_length, c.precision as precision,
            c.scale as scale, c.is_nullable as nullable, c.is_identity as is_identity, c.is_computed as generated,
            dc.definition as default_expr, dc.name as default_name
     from sys.columns c
     join sys.types t on t.user_type_id = c.user_type_id
     join sys.objects o on o.object_id = c.object_id
     join sys.schemas s on s.schema_id = o.schema_id
     left join sys.default_constraints dc on dc.parent_object_id = c.object_id and dc.parent_column_id = c.column_id
     where s.name = ? and o.name = ? order by c.column_id`,
    [schema, ref.name],
  )).map((row): CatalogColumn => ({
    ordinalPosition: Number(cell(row, "ordinal") ?? 0),
    name: text(row, "name"),
    type: `${text(row, "type")}(${text(row, "precision")},${text(row, "scale")},${text(row, "max_length")})`,
    nullable: flag(row, "nullable"),
    default: text(row, "default_expr") || null,
    identity: flag(row, "is_identity"),
    autoIncrement: flag(row, "is_identity"),
    generated: flag(row, "generated"),
  }));
  const defaults = (await query(
    `select dc.name as name, dc.definition as definition
     from sys.default_constraints dc
     join sys.objects o on o.object_id = dc.parent_object_id
     join sys.schemas s on s.schema_id = o.schema_id
     where s.name = ? and o.name = ? order by dc.name`,
    [schema, ref.name],
  )).map((row): CatalogConstraint => ({
    name: text(row, "name"),
    kind: "default",
    columns: [],
    definition: text(row, "definition") || null,
    refSchema: null,
    refTable: null,
    refColumns: [],
    onDelete: null,
    onUpdate: null,
  }));
  const constraints = (await query(
    `select kc.name as name, kc.type as type, null as definition from sys.key_constraints kc
     join sys.objects o on o.object_id = kc.parent_object_id
     join sys.schemas s on s.schema_id = o.schema_id
     where s.name = ? and o.name = ?
     union all
     select cc.name, 'C', cc.definition from sys.check_constraints cc
     join sys.objects o on o.object_id = cc.parent_object_id
     join sys.schemas s on s.schema_id = o.schema_id
     where s.name = ? and o.name = ?
     order by 1`,
    [schema, ref.name, schema, ref.name],
  )).map((row): CatalogConstraint => ({
    name: text(row, "name"),
    kind: text(row, "type") === "PK" ? "primary" : text(row, "type") === "UQ" ? "unique" : "check",
    columns: [],
    definition: text(row, "definition") || null,
    refSchema: null,
    refTable: null,
    refColumns: [],
    onDelete: null,
    onUpdate: null,
  }));
  for (const constraint of constraints) {
    const cols = await query(
      `select c.name as name
       from sys.index_columns ic
       join sys.columns c on c.object_id = ic.object_id and c.column_id = ic.column_id
       join sys.indexes i on i.object_id = ic.object_id and i.index_id = ic.index_id
       join sys.objects o on o.object_id = i.object_id
       join sys.schemas s on s.schema_id = o.schema_id
       where s.name = ? and o.name = ? and i.name = ? and ic.is_included_column = 0
       order by ic.key_ordinal`,
      [schema, ref.name, constraint.name],
    );
    constraint.columns = cols.map((row) => text(row, "name"));
  }
  const outbound = (await query(
    `select fk.name as name, rs.name as ref_schema, ro.name as ref_table, fk.delete_referential_action_desc as on_delete, fk.update_referential_action_desc as on_update
     from sys.foreign_keys fk
     join sys.objects o on o.object_id = fk.parent_object_id
     join sys.schemas s on s.schema_id = o.schema_id
     join sys.objects ro on ro.object_id = fk.referenced_object_id
     join sys.schemas rs on rs.schema_id = ro.schema_id
     where s.name = ? and o.name = ? order by fk.name`,
    [schema, ref.name],
  )).map((row): CatalogConstraint => ({
    name: text(row, "name"),
    kind: "foreign",
    columns: [],
    definition: null,
    refSchema: text(row, "ref_schema") || null,
    refTable: text(row, "ref_table") || null,
    refColumns: [],
    onDelete: text(row, "on_delete") || null,
    onUpdate: text(row, "on_update") || null,
  }));
  const inbound = (await query(
    `select fk.name as name, s.name as schema_name, o.name as table_name, fk.delete_referential_action_desc as on_delete, fk.update_referential_action_desc as on_update
     from sys.foreign_keys fk
     join sys.objects o on o.object_id = fk.parent_object_id
     join sys.schemas s on s.schema_id = o.schema_id
     join sys.objects ro on ro.object_id = fk.referenced_object_id
     join sys.schemas rs on rs.schema_id = ro.schema_id
     where rs.name = ? and ro.name = ? order by s.name, o.name, fk.name`,
    [schema, ref.name],
  )).map((row): CatalogConstraint => ({
    name: text(row, "name"),
    kind: "foreign",
    columns: [],
    definition: `${text(row, "schema_name")}.${text(row, "table_name")}`,
    refSchema: schema,
    refTable: ref.name,
    refColumns: [],
    onDelete: text(row, "on_delete") || null,
    onUpdate: text(row, "on_update") || null,
  }));
  const indexes = (await query(
    `select i.name as name, i.is_unique as is_unique, i.is_primary_key as is_primary, i.type_desc as method, i.filter_definition as predicate
     from sys.indexes i
     join sys.objects o on o.object_id = i.object_id
     join sys.schemas s on s.schema_id = o.schema_id
     where s.name = ? and o.name = ? and i.name is not null order by i.name`,
    [schema, ref.name],
  )).map((row): CatalogIndex => ({
    name: text(row, "name"),
    unique: flag(row, "is_unique"),
    primary: flag(row, "is_primary"),
    method: text(row, "method") || null,
    columns: [],
    include: [],
    predicate: text(row, "predicate") || null,
    definition: text(row, "predicate") || null,
    indisvalid: null,
    indisready: null,
  }));
  for (const index of indexes) {
    const cols = await query(
      `select c.name as name, ic.is_included_column as included, ic.is_descending_key as descending, ic.key_ordinal as ordinal
       from sys.index_columns ic
       join sys.columns c on c.object_id = ic.object_id and c.column_id = ic.column_id
       join sys.indexes i on i.object_id = ic.object_id and i.index_id = ic.index_id
       join sys.objects o on o.object_id = i.object_id
       join sys.schemas s on s.schema_id = o.schema_id
       where s.name = ? and o.name = ? and i.name = ?
       order by ic.is_included_column, ic.key_ordinal`,
      [schema, ref.name, index.name],
    );
    index.columns = cols.filter((row) => !flag(row, "included")).map((row) => ({ name: text(row, "name"), order: flag(row, "descending") ? "desc" : "asc" }));
    index.include = cols.filter((row) => flag(row, "included")).map((row) => text(row, "name"));
  }
  const privileges = (await query(
    `select pr.name as grantee, pe.permission_name as privilege, c.name as column_name
     from sys.database_permissions pe
     join sys.database_principals pr on pr.principal_id = pe.grantee_principal_id
     join sys.objects o on o.object_id = pe.major_id
     join sys.schemas s on s.schema_id = o.schema_id
     left join sys.columns c on c.object_id = o.object_id and c.column_id = pe.minor_id
     where s.name = ? and o.name = ?
     order by pr.name, pe.permission_name, c.name`,
    [schema, ref.name],
  )).map((row): CatalogPrivilege => ({
    grantee: text(row, "grantee"),
    privilege: text(row, "privilege"),
    column: text(row, "column_name") || null,
  }));
  const view = kind === "view"
    ? await query(
      `select m.definition as definition from sys.sql_modules m
       join sys.objects o on o.object_id = m.object_id
       join sys.schemas s on s.schema_id = o.schema_id
       where s.name = ? and o.name = ?`,
      [schema, ref.name],
    )
    : [];
  return {
    exists: true,
    schema,
    name: ref.name,
    kind,
    columns,
    indexes,
    constraints: [...constraints, ...defaults, ...outbound],
    inboundForeignKeys: inbound,
    privileges,
    viewDefinition: text(view[0] ?? {}, "definition") || null,
  };
}

export async function readCatalogSnapshot(
  engine: CatalogEngine,
  query: CatalogQuery,
  refs: CatalogRef[],
  defaultSchema: string,
): Promise<CatalogSnapshot> {
  const objects: CatalogObject[] = [];
  for (const ref of refs) {
    const schema = ref.schema ?? defaultSchema;
    const object = engine === "postgres"
      ? await readPostgres(query, ref, schema)
      : engine === "sqlite"
        ? await readSqlite(query, ref, schema)
        : engine === "sqlserver"
          ? await readSqlServer(query, ref, schema)
          : await readMysql(query, ref, schema || defaultSchema, engine);
    object.schema = foldName(engine, object.schema);
    object.name = foldName(engine, object.name);
    objects.push(object);
  }
  return { dialect: engine, objects };
}

export async function readLiveDatabaseName(engine: CatalogEngine, query: CatalogQuery): Promise<string> {
  if (engine === "postgres") return text((await query("select current_database() as name"))[0] ?? {}, "name");
  if (engine === "sqlite") return "main";
  if (engine === "sqlserver") return text((await query("select db_name() as name"))[0] ?? {}, "name");
  return text((await query("select database() as name"))[0] ?? {}, "name");
}

/** Logical identity of the live database, used when pooler and direct endpoints differ. */
export async function readCatalogIdentity(engine: CatalogEngine, query: CatalogQuery): Promise<string> {
  if (engine === "postgres") {
    const row = (await query(
      `select current_database() as db,
              (select oid::text from pg_catalog.pg_database where datname = current_database()) as db_oid,
              (select string_agg(nspname, ',' order by nspname) from pg_catalog.pg_namespace) as schemas`,
    ))[0] ?? {};
    let system = "";
    try {
      system = text((await query("select system_identifier::text as system_identifier from pg_catalog.pg_control_system()"))[0] ?? {}, "system_identifier");
    } catch {
      // Restricted roles may not execute pg_control_system(); oid + schemas still bind the pair.
    }
    return `${text(row, "db")}|${text(row, "db_oid")}|${system}|${text(row, "schemas")}`;
  }
  if (engine === "sqlite") return "main";
  if (engine === "sqlserver") {
    const row = (await query(
      `select db_name() as db, convert(varchar(36), service_broker_guid) as guid
       from sys.databases where database_id = db_id()`,
    ))[0] ?? {};
    return `${text(row, "db")}|${text(row, "guid")}`;
  }
  try {
    const row = (await query("select database() as db, @@server_uuid as server"))[0] ?? {};
    if (text(row, "server")) return `${text(row, "db")}|${text(row, "server")}`;
  } catch {
    // MariaDB before 10.10 has no @@server_uuid.
  }
  const fallback = (await query("select database() as db, @@server_id as server"))[0] ?? {};
  return `${text(fallback, "db")}|${text(fallback, "server")}`;
}
