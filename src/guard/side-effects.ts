// Catalog look-ups for inbound FK actions, user triggers, rewrite rules and unique
// keys. Structural FK/trigger metadata is stored on the CatalogCache table entry
// (15 s by default) so a burst of Guard checks does not re-read the catalog.
import type { LiveTable, Dialect } from "./types.ts";
import type { Session, SideEffects } from "./session.ts";
import type { UniqueKey } from "./mysql.ts";

const RISKY = new Set(["cascade", "set_null", "set_default", "c", "n", "d", "CASCADE", "SET NULL", "SET DEFAULT"]);

export function riskyFkAction(action: string): boolean {
  return RISKY.has(action) || RISKY.has(action.toLowerCase().replace(/ /g, "_"));
}

/** Unknown or empty trigger events deny every DML operation. */
export function triggerEventsOf(effects: SideEffects): { name: string; events: string[] }[] {
  const listed = effects.triggerEvents;
  if (!listed || (listed.length === 0 && effects.triggers.length > 0)) {
    return effects.triggers.map((name) => ({ name, events: ["insert", "update", "delete"] }));
  }
  return listed.map((item) => ({
    name: item.name,
    events: item.events.length ? item.events : ["insert", "update", "delete"],
  }));
}

export async function readSideEffects(
  session: Session,
  _dialect: Dialect,
  schema: string,
  table: string,
  _targetKey?: string | null,
): Promise<SideEffects> {
  if (!session.sideEffects) {
    return { cascade: [], triggers: [] };
  }
  return await session.sideEffects(schema, table);
}

/** Kept so existing tests can reset process state; CatalogCache is the live store. */
export function clearSideEffectCache() {}

/** Unique keys a conflict can hit. `opaque` names why Guard cannot model them all (expression or prefix keys). */
export type UniqueKeys = { keys: UniqueKey[]; opaque: string | null };

const MYSQL_UNIQUE = `select s.index_name as idx, s.column_name as col, s.sub_part as sub,
       c.character_set_name as cs, c.collation_name as coll
from information_schema.statistics s
left join information_schema.columns c
  on c.table_schema = s.table_schema and c.table_name = s.table_name and c.column_name = s.column_name
where s.table_schema = ? and s.table_name = ? and s.non_unique = 0
order by s.index_name, s.seq_in_index`;

const SQLITE_UNIQUE = `select il.name as idx, x.name as col, x.coll as coll
from pragma_index_list(?) as il
join pragma_index_xinfo(il.name) as x
where il."unique" = 1 and x.key = 1
order by il.name, x.seqno`;

function field(row: Record<string, unknown>, name: string): unknown {
  if (name in row) return row[name];
  const found = Object.keys(row).find((key) => key.toLowerCase() === name);
  return found ? row[found] : undefined;
}

const text = (value: unknown) => value === null || value === undefined ? null : String(value);

/**
 * Every unique key of the table, primary key included, for MySQL/MariaDB and SQLite.
 * Partial SQLite indexes are kept without their predicate: matching more rows only
 * makes the check stricter.
 */
export async function readUniqueKeys(session: Session, dialect: Dialect, live: LiveTable): Promise<UniqueKeys> {
  const primary = live.columns.filter((col) => col.isPrimaryKey).map((col) => ({ name: col.name, charset: null, collation: null }));
  const keys: UniqueKey[] = primary.length ? [{ name: "PRIMARY", columns: primary }] : [];
  if ((dialect !== "mysql" && dialect !== "sqlite") || !session.rollbackRead) {
    return { keys, opaque: "Guard cannot read this table's unique indexes." };
  }
  const rows = dialect === "mysql"
    ? await session.rollbackRead(MYSQL_UNIQUE, [live.schema, live.name])
    : await session.rollbackRead(SQLITE_UNIQUE, [live.name]);
  const byIndex = new Map<string, UniqueKey>();
  let opaque: string | null = null;
  for (const row of rows) {
    const idx = String(field(row, "idx") ?? "");
    const col = text(field(row, "col"));
    if (!col) {
      opaque = `Unique index ${idx} is built on an expression.`;
      continue;
    }
    if (dialect === "mysql" && text(field(row, "sub")) !== null) {
      opaque = `Unique index ${idx} only covers a prefix of ${col}.`;
      continue;
    }
    const liveCol = live.columns.find((item) => item.name.toLowerCase() === col.toLowerCase());
    if (!liveCol) {
      opaque = `Unique index ${idx} uses a column Guard cannot see.`;
      continue;
    }
    const entry = byIndex.get(idx) ?? { name: idx, columns: [] };
    entry.columns.push({
      name: liveCol.name,
      charset: dialect === "mysql" ? text(field(row, "cs")) : null,
      collation: text(field(row, "coll")),
    });
    byIndex.set(idx, entry);
  }
  const sameColumns = (a: UniqueKey, b: UniqueKey) =>
    a.columns.length === b.columns.length && a.columns.every((col, i) => col.name.toLowerCase() === b.columns[i].name.toLowerCase());
  for (const key of byIndex.values()) {
    const existing = keys.findIndex((item) => sameColumns(item, key));
    if (existing >= 0) keys[existing] = key;
    else keys.push(key);
  }
  return { keys, opaque };
}
