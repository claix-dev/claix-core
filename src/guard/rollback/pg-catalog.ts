// Only ordinary, persistent tables without cross-table side effects. These
// fragments are used both at capture and again when the human runs the script.
// RLS tables stay excluded unless the request is inside rls_bridge, where the
// same transaction-local identity is restored on capture and apply.
export function pgPlainTable(allowRls = false): string {
  const rls = allowRls ? "" : " and not c.relrowsecurity";
  return `c.relkind = 'r' and c.relpersistence = 'p'${rls} and not c.relhasrules
  and not exists (select 1 from pg_catalog.pg_inherits inh where c.oid in (inh.inhrelid, inh.inhparent))`;
}

export function pgSafeTable(allowRls = false): string {
  return `${pgPlainTable(allowRls)}
  and not exists (select 1 from pg_catalog.pg_trigger tr where tr.tgrelid = c.oid and not tr.tgisinternal)
  and not exists (select 1 from pg_catalog.pg_constraint fk where fk.confrelid = c.oid and fk.contype = 'f'
    and (fk.confdeltype in ('c', 'n', 'd') or fk.confupdtype in ('c', 'n', 'd')))`;
}

export const plainPgTable = pgPlainTable(false);

export const safePgTable = pgSafeTable(false);

export const pgTableSignature = `pg_catalog.md5(pg_catalog.json_build_array(
    pg_catalog.current_database(), c.oid,
    (select pg_catalog.json_agg(pg_catalog.json_build_array(a.attname, a.atttypid, a.atttypmod, a.attcollation,
       a.attnotnull, a.attidentity, a.attgenerated) order by a.attnum)
     from pg_catalog.pg_attribute a where a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped),
    (select pg_catalog.json_agg(pg_catalog.json_build_array(i.indexrelid, i.indkey, i.indisvalid) order by i.indexrelid)
     from pg_catalog.pg_index i where i.indrelid = c.oid and i.indisprimary)
  )::pg_catalog.text)`;
