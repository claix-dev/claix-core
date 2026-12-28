// In-memory catalog metadata and FK/trigger side effects only. Live rows,
// preflight simulations, doctor reports and introspect drafts never enter this cache.
import { createHash } from "node:crypto";
import type { Target } from "../db/target.ts";
import type { Session, SideEffects } from "../guard/session.ts";
import type { LiveTable, TableName } from "../guard/types.ts";
import { currentRequestScope } from "../request-scope.ts";

export const DEFAULT_CATALOG_CACHE_TTL_MS = 15_000;
export const DEFAULT_CATALOG_CACHE_MAX_ENTRIES = 256;

type CatalogEntry = {
  at: number;
  table: LiveTable;
  sideEffects?: SideEffects;
};

type CacheConfig = {
  ttlMs: number;
  maxEntries: number;
  now: () => number;
};

const entries = new Map<string, CatalogEntry>();
let config: CacheConfig = {
  ttlMs: DEFAULT_CATALOG_CACHE_TTL_MS,
  maxEntries: DEFAULT_CATALOG_CACHE_MAX_ENTRIES,
  now: () => Date.now(),
};
let loads = 0;

export function configureCatalogCache(options: { ttlMs?: number; maxEntries?: number; now?: () => number } = {}) {
  if (options.ttlMs !== undefined) config.ttlMs = options.ttlMs;
  if (options.maxEntries !== undefined) config.maxEntries = options.maxEntries;
  if (options.now) config.now = options.now;
}

export function clearCatalogCache() {
  entries.clear();
  loads = 0;
}

export function catalogCacheStats() {
  return { entries: entries.size, loads, ttlMs: config.ttlMs, maxEntries: config.maxEntries };
}

export function readCachedTables(target: Target, tables: TableName[]): LiveTable[] | null {
  if (config.ttlMs <= 0) return null;
  const identity = catalogIdentity(target);
  const dialect = dialectOf(target);
  const out: LiveTable[] = [];
  for (const name of tables) {
    const hit = lookup(identity, dialect, name.schema ?? target.settings.schema, name.name);
    if (!hit || hit.table.columns.length === 0) return null;
    out.push(hit.table);
  }
  return out;
}

export function writeCachedTables(target: Target, tables: LiveTable[]) {
  const identity = catalogIdentity(target);
  const dialect = dialectOf(target);
  for (const table of tables) store(identity, dialect, table);
}

export function noteCatalogLoad() {
  loads += 1;
}

export function catalogIdentity(target: Target): string {
  const settings = target.settings;
  const material = settings.engine === "sqlite"
    ? `sqlite|${settings.path}|${settings.schema}|${settings.database}`
    : `${settings.engine}|${settings.host}|${settings.port}|${settings.database}|${settings.user}|${settings.schema}`;
  const rls = currentRequestScope()?.rlsBridge ? "|rls" : "";
  return createHash("sha256").update(material + rls).digest("hex");
}

function tableKey(identity: string, dialect: string, schema: string, table: string) {
  return `${identity}\0${dialect}\0${schema}\0${table}`;
}

function dialectOf(target: Target): string {
  return target.settings.engine === "mariadb" ? "mysql" : target.settings.engine === "sqlserver" ? "sqlserver" : target.settings.engine;
}

function touch(key: string, entry: CatalogEntry) {
  entries.delete(key);
  entries.set(key, entry);
}

function evict() {
  while (entries.size > config.maxEntries) {
    const oldest = entries.keys().next().value;
    if (oldest === undefined) break;
    entries.delete(oldest);
  }
}

function fresh(entry: CatalogEntry | undefined): entry is CatalogEntry {
  return !!entry && config.ttlMs > 0 && config.now() - entry.at < config.ttlMs;
}

export function invalidateCatalogTable(identity: string, dialect: string, schema: string, table: string) {
  entries.delete(tableKey(identity, dialect, schema, table));
}

/** Drop every cached table for one target identity after a managed DDL commit. */
export function invalidateCatalogTarget(target: Target) {
  const identity = catalogIdentity(target);
  for (const key of [...entries.keys()]) {
    if (key.startsWith(`${identity}\0`)) entries.delete(key);
  }
}

export function isStaleCatalogError(error: unknown): boolean {
  const code = typeof error === "object" && error && "code" in error ? String((error as { code?: unknown }).code ?? "") : "";
  const message = error instanceof Error ? error.message : String(error ?? "");
  if (["42703", "42P01", "42804", "42704", "ER_BAD_FIELD_ERROR", "ER_NO_SUCH_TABLE", "1054", "1146", "207", "208"].includes(code)) {
    return true;
  }
  return /no such column|no such table|does not exist|unknown column|invalid column name|invalid object name|undefined column|undefined table/i.test(message);
}

function lookup(identity: string, dialect: string, schema: string, table: string): CatalogEntry | null {
  if (config.ttlMs <= 0) return null;
  const key = tableKey(identity, dialect, schema, table);
  const hit = entries.get(key);
  if (!fresh(hit)) {
    if (hit) entries.delete(key);
    return null;
  }
  touch(key, hit);
  return hit;
}

function store(identity: string, dialect: string, table: LiveTable, sideEffects?: SideEffects) {
  if (config.ttlMs <= 0) return;
  const key = tableKey(identity, dialect, table.schema, table.name);
  const previous = entries.get(key);
  touch(key, { at: previous?.at ?? config.now(), table, sideEffects: sideEffects ?? previous?.sideEffects });
  evict();
}

export function wrapCatalogSession(session: Session, target: Target): Session {
  const identity = catalogIdentity(target);
  const dialect = dialectOf(target);
  const schemaOf = (name: TableName) => name.schema ?? target.settings.schema;
  const seen = new Set<string>();
  const remember = (schema: string, table: string) => {
    seen.add(tableKey(identity, dialect, schema, table));
  };
  const dropSeen = () => {
    for (const key of seen) entries.delete(key);
  };

  const wrapped: Session = {
    async catalog(qualified, bare) {
      if (config.ttlMs <= 0) {
        loads += 1;
        return session.catalog(qualified, bare);
      }
      const missingQualified: TableName[] = [];
      const missingBare: string[] = [];
      const cached: LiveTable[] = [];
      for (const name of qualified) {
        remember(schemaOf(name), name.name);
        const hit = lookup(identity, dialect, schemaOf(name), name.name);
        if (hit) cached.push(hit.table);
        else missingQualified.push(name);
      }
      for (const name of bare) {
        remember(target.settings.schema, name);
        const hit = lookup(identity, dialect, target.settings.schema, name);
        if (hit) cached.push(hit.table);
        else missingBare.push(name);
      }
      if (missingQualified.length === 0 && missingBare.length === 0) return cached;
      loads += 1;
      try {
        const live = await session.catalog(missingQualified, missingBare);
        for (const table of live) store(identity, dialect, table);
        return [...cached, ...live];
      } catch (error) {
        for (const name of missingQualified) invalidateCatalogTable(identity, dialect, schemaOf(name), name.name);
        for (const name of missingBare) invalidateCatalogTable(identity, dialect, target.settings.schema, name);
        throw error;
      }
    },
    async run(sql, params) {
      try {
        return await session.run(sql, params);
      } catch (error) {
        if (isStaleCatalogError(error)) dropSeen();
        throw error;
      }
    },
  };
  if (session.rollbackRead) {
    wrapped.rollbackRead = async (sql, params) => {
      try {
        return await session.rollbackRead!(sql, params);
      } catch (error) {
        if (isStaleCatalogError(error)) dropSeen();
        throw error;
      }
    };
  }
  if (session.planRead) {
    wrapped.planRead = async (sql, params) => {
      try {
        return await session.planRead!(sql, params);
      } catch (error) {
        if (isStaleCatalogError(error)) dropSeen();
        throw error;
      }
    };
  }
  if (session.catalogRead) {
    wrapped.catalogRead = async (sql, params) => {
      try {
        return await session.catalogRead!(sql, params);
      } catch (error) {
        if (isStaleCatalogError(error)) dropSeen();
        throw error;
      }
    };
  }
  if (session.sideEffects) {
    wrapped.sideEffects = async (schema, table) => {
      if (config.ttlMs > 0) {
        const hit = lookup(identity, dialect, schema, table);
        if (hit?.sideEffects) return hit.sideEffects;
      }
      loads += 1;
      try {
        const value = await session.sideEffects!(schema, table);
        const hit = lookup(identity, dialect, schema, table);
        if (hit) store(identity, dialect, hit.table, value);
        return value;
      } catch (error) {
        invalidateCatalogTable(identity, dialect, schema, table);
        throw error;
      }
    };
  }
  return wrapped;
}
