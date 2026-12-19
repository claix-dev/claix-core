// recent_actions state. Core ships an in-memory store; a multi-replica deploy can
// plug SQLite, Postgres or Redis behind the same interface.
export type ActionScope = "global" | "tenant" | "actor";

export type ActionEvent = {
  at: number;
  operation: string;
  table: string | null;
  rows: number;
  sums: Record<string, number>;
  tenant: string | null;
  actor: string | null;
};

export type ActionQuery = {
  windowSeconds: number;
  sameTable: boolean;
  operation: string;
  table: string;
  scope: ActionScope;
  tenant?: string | null;
  actor?: string | null;
};

export interface ActionWindowStore {
  record(event: ActionEvent): void;
  count(query: ActionQuery): number;
  sumRows(query: ActionQuery): number;
  sumColumn(query: ActionQuery, column: string): number;
}

const KEEP_MS = 32 * 24 * 3_600_000;
const MAX_KEPT = 50_000;

function matches(event: ActionEvent, query: ActionQuery, since: number): boolean {
  if (event.at < since) return false;
  if (event.operation !== query.operation) return false;
  if (query.sameTable && event.table !== query.table) return false;
  if (query.scope === "tenant") return event.tenant === query.tenant;
  if (query.scope === "actor") return event.actor === query.actor;
  return true;
}

export class MemoryActionWindowStore implements ActionWindowStore {
  private readonly events: ActionEvent[] = [];

  record(event: ActionEvent) {
    this.events.push(event);
    this.prune();
  }

  count(query: ActionQuery): number {
    const since = Date.now() - query.windowSeconds * 1000;
    return this.events.filter((event) => matches(event, query, since)).length;
  }

  sumRows(query: ActionQuery): number {
    const since = Date.now() - query.windowSeconds * 1000;
    return this.events.filter((event) => matches(event, query, since)).reduce((sum, event) => sum + event.rows, 0);
  }

  sumColumn(query: ActionQuery, column: string): number {
    const since = Date.now() - query.windowSeconds * 1000;
    return this.events.filter((event) => matches(event, query, since)).reduce((sum, event) => sum + (event.sums[column] ?? 0), 0);
  }

  private prune() {
    if (this.events.length < MAX_KEPT) return;
    const cutoff = Date.now() - KEEP_MS;
    const keep = this.events.filter((event) => event.at >= cutoff).slice(-MAX_KEPT / 2);
    this.events.splice(0, this.events.length, ...keep);
  }
}
