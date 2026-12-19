// Catalog look-ups for inbound FK actions and user triggers. Cached briefly so a
// burst of checks on the same table does not re-read pg_catalog every time.
import type { Dialect } from "./types.ts";
import type { Session, SideEffects } from "./session.ts";

const TTL_MS = 5_000;
const cache = new Map<string, { at: number; value: SideEffects }>();

const RISKY = new Set(["cascade", "set_null", "set_default", "c", "n", "d", "CASCADE", "SET NULL", "SET DEFAULT"]);

export function riskyFkAction(action: string): boolean {
  return RISKY.has(action) || RISKY.has(action.toLowerCase().replace(/ /g, "_"));
}

export async function readSideEffects(
  session: Session,
  dialect: Dialect,
  schema: string,
  table: string,
): Promise<SideEffects> {
  const key = `${dialect}:${schema}.${table}`;
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < TTL_MS) return hit.value;
  if (!session.sideEffects) {
    return { cascade: [], triggers: [] };
  }
  const value = await session.sideEffects(schema, table);
  cache.set(key, { at: Date.now(), value });
  return value;
}

export function clearSideEffectCache() {
  cache.clear();
}
