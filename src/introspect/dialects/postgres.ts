// PostgreSQL catalog. SELECT privilege is checked so tables the role cannot read are skipped.
import type { CatalogSnapshot, IntrospectDialectDriver, IntrospectInput, IntrospectQuery, RawTable } from "../types.ts";
import { text, truthy, wantedSchema, wantedTable } from "./sql.ts";

const INTERNAL = new Set([
  "pg_catalog", "information_schema", "auth", "storage", "realtime", "_realtime", "supabase_functions",
  "supabase_migrations", "extensions", "vault", "pgsodium", "graphql", "graphql_public", "drizzle", "cron", "net",
]);

async function rows(query: IntrospectQuery, sql: string, params: unknown[] = []) {
  return (await query(sql, params)).rows;
}

async function read(query: IntrospectQuery, input: IntrospectInput): Promise<CatalogSnapshot> {
  const who = (await rows(query, "select current_database() as d, current_schema() as s"))[0] ?? {};
  const database = text(who.d);
  const defaultSchema = text(who.s) || "public";
  const includeViews = input.options?.includeViews !== false;
  const schemas = (await rows(query, "select nspname as s from pg_namespace where nspname not like 'pg\\_%' and nspname <> 'information_schema' order by nspname"))
    .map((row) => text(row.s))
    .filter((schema) => input.options?.schemas?.length ? wantedSchema(schema, input.options.schemas, []) : !INTERNAL.has(schema) && !schema.startsWith("pg_toast"));
  const tables: RawTable[] = [];
  for (const schema of schemas) {
    const found = await rows(query,
      "select c.relname as name, c.relkind as kind, c.oid::int as oid from pg_class c join pg_namespace n on n.oid = c.relnamespace " +
      "where n.nspname = $1 and c.relkind in ('r','p','v') and has_table_privilege(current_user, c.oid, 'SELECT') order by c.relname",
      [schema]);
    for (const item of found) {
      const kind = text(item.kind) === "v" ? "view" : "table";
      if (kind === "view" && !includeViews) continue;
      const name = text(item.name);
      if (!wantedTable(schema, name, input.options?.tables)) continue;
      tables.push(await describe(query, schema, name, kind, Number(item.oid)));
    }
  }
  return { database, defaultSchema, tables };
}

async function describe(query: IntrospectQuery, schema: string, name: string, kind: "table" | "view", oid: number): Promise<RawTable> {
  const cols = await rows(query,
    "select a.attname as name, format_type(a.atttypid, a.atttypmod) as data_type, not a.attnotnull as nullable, " +
    "a.attgenerated as generated, a.attidentity as identity, pg_get_expr(ad.adbin, ad.adrelid) as def " +
    "from pg_attribute a left join pg_attrdef ad on ad.adrelid = a.attrelid and ad.adnum = a.attnum " +
    "where a.attrelid = $1 and a.attnum > 0 and not a.attisdropped order by a.attnum", [oid]);
  const pk = await rows(query,
    "select a.attname as name from pg_index i join lateral unnest(i.indkey) with ordinality as u(attnum, ord) on true " +
    "join pg_attribute a on a.attrelid = i.indrelid and a.attnum = u.attnum where i.indrelid = $1 and i.indisprimary order by u.ord", [oid]);
  const fks = await rows(query,
    "select att.attname as column, nf.nspname as ref_schema, cf.relname as ref_table, af.attname as ref_column, con.confdeltype as on_delete " +
    "from pg_constraint con join lateral unnest(con.conkey, con.confkey) as cols(attnum, refattnum) on true " +
    "join pg_attribute att on att.attrelid = con.conrelid and att.attnum = cols.attnum " +
    "join pg_class cf on cf.oid = con.confrelid join pg_namespace nf on nf.oid = cf.relnamespace " +
    "join pg_attribute af on af.attrelid = con.confrelid and af.attnum = cols.refattnum " +
    "where con.conrelid = $1 and con.contype = 'f' order by con.conname, cols.attnum", [oid]);
  const deleteAction: Record<string, string> = { a: "NO ACTION", r: "RESTRICT", c: "CASCADE", n: "SET NULL", d: "SET DEFAULT" };
  return {
    schema, name, kind,
    columns: cols.map((row) => {
      const def = text(row.def);
      return {
        name: text(row.name),
        data_type: text(row.data_type),
        nullable: truthy(row.nullable),
        is_generated: text(row.generated) !== "",
        is_identity_or_serial: text(row.identity) !== "" || /^nextval\(/.test(def),
        has_default: def !== "",
      };
    }),
    primary_key: pk.map((row) => text(row.name)),
    foreign_keys: fks.map((row) => ({
      column: text(row.column),
      ref_schema: text(row.ref_schema),
      ref_table: text(row.ref_table),
      ref_column: text(row.ref_column),
      on_delete: deleteAction[text(row.on_delete)] ?? text(row.on_delete),
    })),
  };
}

export const postgresIntrospect: IntrospectDialectDriver = { read };
