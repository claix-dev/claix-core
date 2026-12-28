// Local traces: one JSON object per line in CLAIX_DATA_DIR/traces.jsonl. Never SQL
// text, row payloads, prompts or keys. Writes are best effort and never fail a request.
import { closeSync, existsSync, mkdirSync, openSync, readSync, statSync } from "node:fs";
import { appendFile } from "node:fs/promises";
import path from "node:path";
import { MemoryActionWindowStore, type ActionWindowStore } from "./guard/action-window.ts";
import { apiKeyTraceFields } from "./auth/scope.ts";
import type { ApiKeyRole } from "./auth/keys.ts";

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
    task?: string | null;
    principal?: string | null;
    agent?: string | null;
    sums?: Record<string, number>;
    executed?: boolean;
    affected_row_count?: number;
    dry_run?: boolean;
    preview_rows?: number;
    preview_columns?: string[];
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
    principal?: string | null;
    agent_id?: string | null;
    status: "success" | "error";
    questions: number;
    /** Questions that got an answer; call limits count these. */
    answered: number;
    mode: "direct" | "model";
    routes: (string | null)[];
    latency_ms: number;
  }
  | { kind: "guard.author"; guard: string | null; operation: string; status: string; rules: number; latency_ms: number }
  | { kind: "data-map"; tables: number; status: string; latency_ms: number }
  | { kind: "config.author"; action: string; target: string; name: string; api_key_role?: ApiKeyRole; api_key_id?: string }
  | { kind: "auth.denied"; code: string; path: string; api_key_role?: ApiKeyRole; api_key_id?: string }
  | { kind: "approval.decide"; action: "approve" | "reject"; decision_id: string; api_key_role?: ApiKeyRole; api_key_id?: string };

type Stamped = TraceEvent & { id: string; at: string };

const SEED_CHUNK_BYTES = 8 * 1_048_576;
const MAX_LINE_BYTES = 16 * 1_048_576;
const KEEP_MS = 32 * 24 * 3_600_000;
const MAX_KEPT = 50_000;

export class Tracer {
  private file: string | null;
  private pending: Promise<void> = Promise.resolve();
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

  /**
   * Reloads recent allowed writes and answered questions so recent_actions and call
   * limits survive a restart. Reads the file backwards in chunks until it reaches
   * events older than the longest window, so no window loses events however large
   * the file grows.
   */
  private seed() {
    if (!this.file || !existsSync(this.file)) return;
    const cutoff = Date.now() - KEEP_MS;
    const fd = openSync(this.file, "r");
    try {
      let position = statSync(this.file).size;
      let carry = Buffer.alloc(0);
      while (position > 0) {
        const length = Math.min(SEED_CHUNK_BYTES, position);
        position -= length;
        const chunk = Buffer.alloc(length);
        readSync(fd, chunk, 0, length, position);
        let data = Buffer.concat([chunk, carry]);
        let head = Buffer.alloc(0);
        if (position > 0) {
          const newline = data.indexOf(10);
          if (newline < 0) {
            carry = data.length > MAX_LINE_BYTES ? Buffer.alloc(0) : data;
            continue;
          }
          head = data.subarray(0, newline);
          data = data.subarray(newline + 1);
        }
        carry = head.length > MAX_LINE_BYTES ? Buffer.alloc(0) : head;
        let older = false;
        for (const line of data.toString("utf8").split("\n")) {
          if (!line) continue;
          try {
            const event = JSON.parse(line) as Stamped;
            const at = Date.parse(event.at);
            if (!(at >= cutoff)) {
              older = true;
              continue;
            }
            this.remember(event, at);
          } catch {
            // A torn last line after a crash is expected.
          }
        }
        if (older) break;
      }
    } finally {
      closeSync(fd);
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
        task: event.task ?? null,
        principal: event.principal ?? null,
        agent: event.agent ?? null,
      });
    }
    if (event.kind === "retrieve" && event.answered > 0) this.answered.push({ at, agent: event.agent, count: event.answered });
  }

  write(event: TraceEvent, id = crypto.randomUUID()): string {
    const stamped: Stamped = { id, at: new Date().toISOString(), ...apiKeyTraceFields(), ...event };
    // A check that reserved its recent_actions slot under this decision id is
    // already counted: keep it when allowed, drop it otherwise, and do not count twice.
    const reserved = event.kind === "guard.check" && this.actions.settle?.(id, event.allowed === true && event.dry_run !== true) === true;
    if (!reserved) this.remember(event, Date.now());
    this.prune();
    if (this.file) {
      const file = this.file;
      const line = JSON.stringify(stamped) + "\n";
      this.pending = this.pending.then(() => appendFile(file, line)).catch((error) => {
        this.log(`trace write failed: ${error instanceof Error ? error.message : "unknown"}`);
      });
    }
    return id;
  }

  /** Wait until queued trace lines have been handed to the OS. */
  async flush(): Promise<void> {
    await this.pending;
  }

  /** Flush pending lines. Safe to call more than once. */
  async close(): Promise<void> {
    await this.flush();
    this.file = null;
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
