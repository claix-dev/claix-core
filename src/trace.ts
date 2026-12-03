// Local traces: one JSON object per line in CLAIX_DATA_DIR/traces.jsonl. Never SQL
// text, row payloads, prompts or keys. Writes are best effort and never fail a request.
import { appendFileSync, existsSync, mkdirSync, openSync, readSync, closeSync, statSync } from "node:fs";
import path from "node:path";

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
  }
  | {
    kind: "retrieve";
    agent: string;
    status: "success" | "error";
    questions: number;
    mode: "fixed" | "model";
    routes: (string | null)[];
    errors: number;
    latency_ms: number;
  }
  | { kind: "guard.author"; guard: string | null; operation: string; status: string; rules: number; latency_ms: number }
  | { kind: "data-map"; tables: number; status: string; latency_ms: number };

type Stamped = TraceEvent & { id: string; at: string };

const TAIL_BYTES = 4 * 1_048_576;
const RECENT_KEEP_MS = 7 * 24 * 3_600_000;

export class Tracer {
  private file: string | null;
  private readonly allowedWrites: { at: number; operation: string; table: string | null }[] = [];

  constructor(dataDir: string, enabled: boolean, private readonly log: (message: string) => void) {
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

  /** Reloads recent allowed writes so recent_actions survives a restart. */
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
    const cutoff = Date.now() - RECENT_KEEP_MS;
    for (const line of lines) {
      if (!line.includes("\"guard.check\"")) continue;
      try {
        const event = JSON.parse(line) as Stamped;
        if (event.kind !== "guard.check" || !event.allowed) continue;
        const at = Date.parse(event.at);
        if (at >= cutoff) this.allowedWrites.push({ at, operation: event.operation, table: event.table });
      } catch {
        // A torn last line after a crash is expected.
      }
    }
  }

  write(event: TraceEvent): string {
    const id = crypto.randomUUID();
    const stamped: Stamped = { id, at: new Date().toISOString(), ...event };
    if (event.kind === "guard.check" && event.allowed) {
      this.allowedWrites.push({ at: Date.now(), operation: event.operation, table: event.table });
      this.prune();
    }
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
    const since = Date.now() - windowSeconds * 1000;
    return this.allowedWrites.filter((item) => item.at >= since && item.operation === operation && (!sameTable || item.table === table)).length;
  }

  private prune() {
    if (this.allowedWrites.length < 10_000) return;
    const cutoff = Date.now() - RECENT_KEEP_MS;
    const keep = this.allowedWrites.filter((item) => item.at >= cutoff);
    this.allowedWrites.splice(0, this.allowedWrites.length, ...keep.slice(-10_000));
  }
}
