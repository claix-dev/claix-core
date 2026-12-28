// Optional OTLP/HTTP JSON exporter. Fire-and-forget, bounded queue, never on the SQL hot path.
import { AsyncLocalStorage } from "node:async_hooks";
import { randomBytes } from "node:crypto";
import { apiKeyTraceFields } from "../auth/scope.ts";

export type OtlpConfig = {
  endpoint: string | null;
  headers: Record<string, string>;
  includeSql: boolean;
};

export type OtlpSpan = {
  name: "claix.retrieve" | "claix.guard.check" | "claix.guard.execute" | "claix.rollback.apply" | "claix.rollback.task_apply";
  startMs: number;
  endMs: number;
  ok: boolean;
  attributes: Record<string, string | number | boolean | null | undefined>;
};

type Parent = { traceId: string; spanId: string; flags: string };

const parentStore = new AsyncLocalStorage<Parent | null>();
const QUEUE_MAX = 256;
const BATCH = 32;
const FLUSH_MS = 1_000;
const TIMEOUT_MS = 2_000;

let config: OtlpConfig = { endpoint: null, headers: {}, includeSql: false };
let queue: Record<string, unknown>[] = [];
let timer: ReturnType<typeof setTimeout> | null = null;
let flushing: Promise<void> = Promise.resolve();
let dropped = 0;

const TRACEPARENT = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;

export function parseTraceparent(raw: string | undefined): Parent | null {
  if (!raw) return null;
  const match = TRACEPARENT.exec(raw.trim().toLowerCase());
  if (!match) return null;
  if (/^0+$/.test(match[1]) || /^0+$/.test(match[2])) return null;
  return { traceId: match[1], spanId: match[2], flags: match[3] };
}

export function runWithTraceparent<T>(raw: string | undefined, work: () => T): T {
  return parentStore.run(parseTraceparent(raw), work);
}

export function configureOtlp(next: OtlpConfig): void {
  config = next;
}

export function otlpEnabled(): boolean {
  return Boolean(config.endpoint);
}

export function redactOtlpHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    out[key] = /auth|key|token|secret|password/i.test(key) ? "***" : value;
  }
  return out;
}

function tracesUrl(endpoint: string): string {
  const trimmed = endpoint.replace(/\/+$/, "");
  return /\/v1\/traces$/i.test(trimmed) ? trimmed : `${trimmed}/v1/traces`;
}

function hex(bytes: number): string {
  return randomBytes(bytes).toString("hex");
}

function attr(key: string, value: string | number | boolean) {
  if (typeof value === "boolean") return { key, value: { boolValue: value } };
  if (typeof value === "number") return { key, value: { doubleValue: value } };
  return { key, value: { stringValue: value } };
}

function nano(ms: number): string {
  return String(BigInt(Math.trunc(ms)) * 1_000_000n);
}

export function emitOtlpSpan(span: OtlpSpan): void {
  if (!config.endpoint) return;
  try {
    const parent = parentStore.getStore();
    const auth = apiKeyTraceFields();
    const attributes = Object.entries({
      ...(auth.api_key_id ? { "claix.api_key_id": auth.api_key_id } : {}),
      ...(auth.api_key_role ? { "claix.api_key_role": auth.api_key_role } : {}),
      ...span.attributes,
    })
      .filter(([, value]) => value !== undefined && value !== null && value !== "")
      .filter(([key]) => config.includeSql || (key !== "db.statement" && key !== "db.query.text"))
      .map(([key, value]) => attr(key, value as string | number | boolean));
    const record = {
      traceId: parent?.traceId ?? hex(16),
      spanId: hex(8),
      ...(parent ? { parentSpanId: parent.spanId } : {}),
      name: span.name,
      kind: 1,
      startTimeUnixNano: nano(span.startMs),
      endTimeUnixNano: nano(span.endMs),
      attributes,
      status: { code: span.ok ? 1 : 2 },
    };
    if (queue.length >= QUEUE_MAX) {
      queue.shift();
      dropped += 1;
    }
    queue.push(record);
    if (queue.length >= BATCH) void flushOtlp();
    else if (!timer) {
      timer = setTimeout(() => {
        timer = null;
        void flushOtlp();
      }, FLUSH_MS);
      timer.unref?.();
    }
  } catch {
    // Export must never fail a request.
  }
}

export async function flushOtlp(): Promise<void> {
  if (!config.endpoint || queue.length === 0) return flushing;
  const batch = queue;
  queue = [];
  const endpoint = tracesUrl(config.endpoint);
  const headers = { "content-type": "application/json", ...config.headers };
  flushing = flushing.then(async () => {
    try {
      await fetch(endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify({
          resourceSpans: [{
            resource: { attributes: [attr("service.name", "claix-core")] },
            scopeSpans: [{ scope: { name: "claix-core" }, spans: batch }],
          }],
        }),
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch {
      // Collector down, timeout or 500: drop the batch.
    }
  });
  return flushing;
}

export function otlpDropped(): number {
  return dropped;
}

export function resetOtlpForTests(): void {
  queue = [];
  dropped = 0;
  if (timer) clearTimeout(timer);
  timer = null;
}
