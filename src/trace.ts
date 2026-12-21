// Local traces: one JSON object per line in CLAIX_DATA_DIR/traces.jsonl. Never SQL
// text, row payloads, prompts or keys. Writes are best effort and never fail a request.
import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readSync, statSync } from "node:fs";
import path from "node:path";
import { MemoryActionWindowStore, type ActionWindowStore } from "./guard/action-window.ts";

export type TraceEvent =
  | {
    kind: "guard.check";
    allowed: boolean;
    needs_approval: boolean;
    code: string;
    operation: string;
    table: string | null;
    affected_rows: number | null;
    rules_checked: number;
    latency_ms: number;
    tenant?: string | null;
    actor?: string | null;
    sums?: Record<string, number>;
    executed?: boolean;
    affected_row_count?: number;
  }
  | {
    kind: "rollback.apply";
    decision_id: string;
    id: string;
    table: string;
    rows: number;
    status: "applied";
  }
  | {
    kind: "retrieve";
    agent: string;
    status: "success" | "error";
    questions: number;
    /** Questions that got an answer; call limits count these. */
    answered: number;
    mode: "direct" | "model";
    routes: (string | null)[];
    latency_ms: number;
  }
  | { kind: "guard.author"; guard: string | null; operation: string; status: string; rules: number; latency_ms: number }
  | { kind: "data-map"; tables: number; status: string; latency_ms: number };

type Stamped = TraceEvent & { id: string; at: string };

const TAIL_BYTES = 8 * 1_048_576;
const KEEP_MS = 32 * 24 * 3_600_000;
const MAX_KEPT = 50_000;

export class Tracer {
  private file: string | null;
  readonly actions: ActionWindowStore;
  private readonly answered: { at: number; agent: string; count: number }[] = [];

  constructor(dataDir: string, enabled: boolean, private readonly log: (message: string) => void, actions?: ActionWindowStore) {
    this.actions = actions ?? new MemoryActionWindowStore();
    this.file = enabled ? path.join(dataDir, "traces.jsonl") : null;
    if (!this.file) return;
    try {
      mkdirSync(dataDir, { recursive: true });
      this.seed();
    } catch (error) {
      this.log(`traces disabled: cannot use ${dataDir} (${error instanceof Error ? error.message : "unknown"})`);
      this.file = null;
    }
  }

  /** Reloads recent allowed writes and answered questions so recent_actions and call limits survive a restart. */
  private seed() {
    if (!this.file || !existsSync(this.file)) return;
    const size = statSync(this.file).size;
    const start = Math.max(0, size - TAIL_BYTES);
    const buffer = Buffer.alloc(size - start);
    const fd = openSync(this.file, "r");
    try {
      readSync(fd, buffer, 0, buffer.length, start);
    } finally {
      closeSync(fd);
    }
    const lines = buffer.toString("utf8").split("\n");
    if (start > 0) lines.shift();
    const cutoff = Date.now() - KEEP_MS;
    for (const line of lines) {
      if (!line) continue;
      try {
        const event = JSON.parse(line) as Stamped;
        const at = Date.parse(event.at);
        if (!(at >= cutoff)) continue;
        this.remember(event, at);
      } catch {
        // A torn last line after a crash is expected.
      }
    }
  }

  private remember(event: TraceEvent, at: number) {
    if (event.kind === "guard.check" && event.allowed) {
      this.actions.record({
        at,
        operation: event.operation,
        table: event.table,
        rows: event.affected_rows ?? 0,
        sums: event.sums ?? {},
        tenant: event.tenant ?? null,
        actor: event.actor ?? null,
      });
    }
    if (event.kind === "retrieve" && event.answered > 0) this.answered.push({ at, agent: event.agent, count: event.answered });
  }

  write(event: TraceEvent, id = crypto.randomUUID()): string {
    const stamped: Stamped = { id, at: new Date().toISOString(), ...event };
    this.remember(event, Date.now());
    this.prune();
    if (this.file) {
      try {
        appendFileSync(this.file, JSON.stringify(stamped) + "\n");
      } catch (error) {
        this.log(`trace write failed: ${error instanceof Error ? error.message : "unknown"}`);
      }
    }
    return id;
  }

  /** Allowed writes of this operation in the window, for the recent_actions rule node. */
  recentAllowed(windowSeconds: number, sameTable: boolean, operation: string, table: string): number {
    return this.actions.count({ windowSeconds, sameTable, operation, table, scope: "global" });
  }

  /** Answered questions of an agent since a moment, for call_limit. */
  answeredSince(agent: string, since: number): number {
    return this.answered.reduce((sum, item) => item.agent === agent && item.at >= since ? sum + item.count : sum, 0);
  }

  private prune() {
    for (const list of [this.answered] as { at: number }[][]) {
      if (list.length < MAX_KEPT) continue;
      const cutoff = Date.now() - KEEP_MS;
      const keep = list.filter((item) => item.at >= cutoff).slice(-MAX_KEPT / 2);
      list.splice(0, list.length, ...keep);
    }
  }
}
