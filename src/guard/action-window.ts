// recent_actions state. Core ships an in-memory store; a multi-replica deploy can
// plug SQLite, Postgres or Redis behind the same interface.
//
// Limits are only as strong as the store is atomic. A check reads the window and
// reserves its own slot in one synchronous step (reserve), so a concurrent check
// already sees it. The slot is kept or dropped once the decision is final (settle).
export type ActionScope = "global" | "tenant" | "actor" | "task" | "principal" | "agent";

export type ActionEvent = {
  at: number;
  operation: string;
  table: string | null;
  rows: number;
  sums: Record<string, number>;
  tenant: string | null;
  actor: string | null;
  task?: string | null;
  principal?: string | null;
  agent?: string | null;
  /** Events merged into this one when old events are compacted. Absent means 1. */
  count?: number;
};

export type ActionQuery = {
  windowSeconds: number;
  sameTable: boolean;
  operation: string;
  table: string;
  scope: ActionScope;
  tenant?: string | null;
  actor?: string | null;
  task?: string | null;
  principal?: string | null;
  agent?: string | null;
};

/** A pending event that already counts. set() fills in rows and sums once they are known. */
export type ActionReservation = {
  set(rows: number, sums: Record<string, number>): void;
  /** Drops this one event now (the write turned out not to touch this operation). */
  release(): void;
};

export interface ActionWindowStore {
  record(event: ActionEvent): void;
  count(query: ActionQuery, exceptKey?: string): number;
  sumRows(query: ActionQuery, exceptKey?: string): number;
  sumColumn(query: ActionQuery, column: string, exceptKey?: string): number;
  /** Optional. Adds a pending event under key that counts from now on. */
  reserve?(key: string, event: ActionEvent): ActionReservation;
  /** Optional. Keeps (true) or drops (false) every event reserved under key. Returns false when there was none. */
  settle?(key: string, keep: boolean): boolean;
}

/** Longest recent_actions window (30 days) plus margin. */
const KEEP_MS = 32 * 24 * 3_600_000;
/** A reservation nobody settles (a crashed request) stops counting after this. */
const PENDING_TTL_MS = 5 * 60_000;
/** Size that triggers pruning. Compaction keeps every event inside KEEP_MS; it never forgets one. */
const COMPACT_AT = 50_000;
const BUCKETS_MS = [60_000, 3_600_000, 24 * 3_600_000];

function matches(event: ActionEvent, query: ActionQuery, since: number): boolean {
  if (event.at < since) return false;
  if (event.operation !== query.operation) return false;
  if (query.sameTable && event.table !== query.table) return false;
  if (query.scope === "tenant") return event.tenant === query.tenant;
  if (query.scope === "actor") return event.actor === query.actor;
  if (query.scope === "task") return (event.task ?? null) === (query.task ?? null);
  if (query.scope === "principal") return (event.principal ?? null) === (query.principal ?? null);
  if (query.scope === "agent") return (event.agent ?? null) === (query.agent ?? null);
  return true;
}

/**
 * Merges events of the same operation, table, tenant and actor that fall in one
 * time bucket. The merged event takes the latest time of its bucket, so a window
 * can only over-count near its edge, never miss an event.
 */
function compact(events: ActionEvent[], bucketMs: number, keep: Set<ActionEvent>): ActionEvent[] {
  const out: ActionEvent[] = [];
  const merged = new Map<string, ActionEvent>();
  for (const event of events) {
    if (keep.has(event)) {
      out.push(event);
      continue;
    }
    const key = JSON.stringify([event.operation, event.table, event.tenant, event.actor, event.task ?? null, Math.floor(event.at / bucketMs)]);
    const into = merged.get(key);
    if (!into) {
      const copy = { ...event, sums: { ...event.sums }, count: event.count ?? 1 };
      merged.set(key, copy);
      out.push(copy);
      continue;
    }
    into.at = Math.max(into.at, event.at);
    into.rows += event.rows;
    into.count = (into.count ?? 1) + (event.count ?? 1);
    for (const [column, value] of Object.entries(event.sums)) into.sums[column] = (into.sums[column] ?? 0) + value;
  }
  return out;
}

export class MemoryActionWindowStore implements ActionWindowStore {
  private readonly events: ActionEvent[] = [];
  private readonly pending = new Map<string, { at: number; events: ActionEvent[] }>();
  private limit = COMPACT_AT;

  record(event: ActionEvent) {
    this.events.push({ ...event });
    this.prune();
  }

  reserve(key: string, event: ActionEvent): ActionReservation {
    this.expire();
    const held: ActionEvent = { ...event, sums: { ...event.sums } };
    this.events.push(held);
    const entry = this.pending.get(key) ?? { at: Date.now(), events: [] };
    entry.events.push(held);
    this.pending.set(key, entry);
    this.prune();
    return {
      set(rows: number, sums: Record<string, number>) {
        held.rows = rows;
        held.sums = { ...sums };
      },
      release: () => {
        const at = this.events.indexOf(held);
        if (at >= 0) this.events.splice(at, 1);
        const index = entry.events.indexOf(held);
        if (index >= 0) entry.events.splice(index, 1);
      },
    };
  }

  settle(key: string, keep: boolean): boolean {
    const entry = this.pending.get(key);
    if (!entry) return false;
    this.pending.delete(key);
    if (!keep) {
      const drop = new Set(entry.events);
      const rest = this.events.filter((event) => !drop.has(event));
      this.events.splice(0, this.events.length, ...rest);
    }
    return true;
  }

  count(query: ActionQuery, exceptKey?: string): number {
    return this.select(query, exceptKey).reduce((sum, event) => sum + (event.count ?? 1), 0);
  }

  sumRows(query: ActionQuery, exceptKey?: string): number {
    return this.select(query, exceptKey).reduce((sum, event) => sum + event.rows, 0);
  }

  sumColumn(query: ActionQuery, column: string, exceptKey?: string): number {
    return this.select(query, exceptKey).reduce((sum, event) => sum + (event.sums[column] ?? 0), 0);
  }

  private select(query: ActionQuery, exceptKey?: string): ActionEvent[] {
    this.expire();
    const since = Date.now() - query.windowSeconds * 1000;
    const held = exceptKey ? new Set(this.pending.get(exceptKey)?.events ?? []) : null;
    return this.events.filter((event) => matches(event, query, since) && !held?.has(event));
  }

  private expire() {
    const cutoff = Date.now() - PENDING_TTL_MS;
    for (const [key, entry] of this.pending) {
      if (entry.at < cutoff) this.settle(key, false);
    }
  }

  private prune() {
    if (this.events.length < this.limit) return;
    const cutoff = Date.now() - KEEP_MS;
    const held = new Set([...this.pending.values()].flatMap((entry) => entry.events));
    let kept = this.events.filter((event) => event.at >= cutoff || held.has(event));
    for (const bucket of BUCKETS_MS) {
      if (kept.length < COMPACT_AT / 2) break;
      kept = compact(kept, bucket, held);
    }
    this.events.splice(0, this.events.length, ...kept);
    this.limit = Math.max(COMPACT_AT, kept.length * 2);
  }
}
