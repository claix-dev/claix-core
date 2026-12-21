// Deliver captured rollback SQL to a user-configured HTTPS endpoint.
// Modes mirror Cloud: local only, local + push, or push-only (fail-closed).
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { RollbackArtifact } from "./types.ts";

export type RollbackWebhookMode = "local" | "local_and_push" | "push_only";

export type RollbackWebhookConfig = {
  mode: RollbackWebhookMode;
  url: string | null;
  /** Inline secret, or empty to use secretEnv / CLAIX_ROLLBACK_WEBHOOK_SECRET. */
  secret: string | null;
  secretEnv: string;
};

export type RollbackWebhookEvent = {
  decisionId: string;
  artifact: RollbackArtifact;
  capturedAt: string;
  expiresAt: string;
  dialect: string;
  operation: string;
  table: string | null;
  statementHash?: string | null;
  expectedRowCount?: number | null;
  pksHash?: string | null;
  tenant?: string | null;
  actor?: string | null;
};

export type RollbackWebhookResult =
  | { ok: true; status: number }
  | {
    ok: false;
    reason: "unavailable" | "invalid_url" | "timeout" | "delivery_failed" | "missing_secret";
    status?: number;
    detail?: string;
  };

export const DEFAULT_WEBHOOK: RollbackWebhookConfig = {
  mode: "local",
  url: null,
  secret: null,
  secretEnv: "CLAIX_ROLLBACK_WEBHOOK_SECRET",
};

const EVENT = "guard.rollback.created";
const TIMEOUT_MS = 4_000;
const MAX_URL = 2048;

export function isRollbackWebhookMode(value: unknown): value is RollbackWebhookMode {
  return value === "local" || value === "local_and_push" || value === "push_only";
}

/** HTTPS preferred. http://localhost (and loopback) allowed for local n8n/Make. */
export function parseRollbackWebhookUrl(raw: unknown): string | null {
  if (typeof raw !== "string" || raw.length > MAX_URL) return null;
  const text = raw.trim();
  if (!text || /[\s\\\x00-\x1f\x7f]/.test(text)) return null;
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return null;
  }
  if (url.username || url.password || url.hash) return null;
  const host = url.hostname.toLowerCase();
  const loopback = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  if (url.protocol === "http:") {
    if (!loopback) return null;
  } else if (url.protocol !== "https:") {
    return null;
  }
  return url.href.length <= MAX_URL ? url.href : null;
}

export function resolveWebhookSecret(config: RollbackWebhookConfig, env: NodeJS.ProcessEnv = process.env): string | null {
  const inline = config.secret?.trim();
  if (inline) return inline;
  const fromEnv = env[config.secretEnv]?.trim();
  return fromEnv || null;
}

export function signRollbackWebhook(secret: string, timestamp: string, rawJson: string): string {
  return createHmac("sha256", secret).update(`${timestamp}.${rawJson}`, "utf8").digest("hex");
}

/** Receivers keep the idempotency keys they have accepted inside the tolerance window, so a captured request cannot be replayed. */
export class WebhookReplayGuard {
  private readonly seen = new Map<string, number>();
  constructor(private readonly windowMs = DEFAULT_TOLERANCE_SECONDS * 2 * 1000) {}

  /** True the first time a key is seen inside the window. */
  firstSeen(key: string, now = Date.now()): boolean {
    for (const [stored, at] of this.seen) if (at < now - this.windowMs) this.seen.delete(stored);
    if (this.seen.has(key)) return false;
    this.seen.set(key, now);
    return true;
  }
}

export const DEFAULT_TOLERANCE_SECONDS = 300;

export type VerifyWebhookOptions = {
  /** Clock in ms. Defaults to Date.now(). */
  now?: number;
  /** Accepted distance between the signed timestamp and now. Default 300 s. */
  toleranceSeconds?: number;
  /** The idempotency-key header of the request. With `replay`, a repeated key is rejected. */
  idempotencyKey?: string;
  replay?: WebhookReplayGuard;
};

export function verifyRollbackWebhook(
  secret: string,
  timestamp: string,
  rawJson: string,
  signatureHeader: string,
  options: VerifyWebhookOptions = {},
): boolean {
  const now = options.now ?? Date.now();
  const tolerance = (options.toleranceSeconds ?? DEFAULT_TOLERANCE_SECONDS) * 1000;
  const sent = Number(timestamp) * 1000;
  if (!Number.isFinite(sent) || Math.abs(now - sent) > tolerance) return false;
  const expected = `sha256=${signRollbackWebhook(secret, timestamp, rawJson)}`;
  const a = Buffer.from(expected);
  const b = Buffer.from(signatureHeader.trim());
  if (a.byteLength !== b.byteLength || !timingSafeEqual(a, b)) return false;
  if (options.replay && options.idempotencyKey !== undefined) return options.replay.firstSeen(options.idempotencyKey, now);
  return true;
}

export function newWebhookSecret(): string {
  return `claix_whsec_${randomBytes(24).toString("base64url")}`;
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function shouldStoreRollback(mode: RollbackWebhookMode): boolean {
  return mode === "local" || mode === "local_and_push";
}

export function shouldPushRollback(mode: RollbackWebhookMode, config: RollbackWebhookConfig): boolean {
  return (mode === "local_and_push" || mode === "push_only") && !!config.url;
}

/** One POST. Non-2xx and network errors do not acknowledge the artifact. */
export async function postRollbackWebhook(
  config: RollbackWebhookConfig,
  event: RollbackWebhookEvent,
  options: { fetch?: typeof fetch; now?: number; timeoutMs?: number; env?: NodeJS.ProcessEnv } = {},
): Promise<RollbackWebhookResult> {
  const url = parseRollbackWebhookUrl(config.url);
  if (!url) return { ok: false, reason: "invalid_url" };
  const secret = resolveWebhookSecret(config, options.env ?? process.env);
  if (!secret) return { ok: false, reason: "missing_secret" };
  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(event.decisionId)) {
    return { ok: false, reason: "unavailable" };
  }

  const mode = config.mode === "push_only" ? "push_only" : "local_and_push";
  const timestamp = String(Math.floor((options.now ?? Date.now()) / 1000));
  const rawJson = JSON.stringify({
    event: EVENT,
    decision_id: event.decisionId,
    log_id: event.decisionId,
    retention: mode,
    decision_committed: mode === "local_and_push",
    captured_at: event.capturedAt,
    expires_at: mode === "local_and_push" ? event.expiresAt : null,
    dialect: event.dialect,
    operation: event.operation,
    table: event.table,
    rollback_scope: event.artifact.scope,
    row_count: event.artifact.rowCount,
    sha256: sha256Hex(event.artifact.sql),
    rollback_sql: event.artifact.sql,
    statement_hash: event.statementHash ?? null,
    expected_row_count: event.expectedRowCount ?? event.artifact.rowCount,
    pks_hash: event.pksHash ?? null,
    tenant: event.tenant ?? null,
    actor: event.actor ?? null,
  });
  const signature = signRollbackWebhook(secret, timestamp, rawJson);
  const timeoutMs = options.timeoutMs ?? TIMEOUT_MS;
  const signal = AbortSignal.timeout(timeoutMs);
  try {
    const doFetch = options.fetch ?? globalThis.fetch.bind(globalThis);
    const response = await doFetch(url, {
      method: "POST",
      signal,
      // A redirect could send the signed rollback SQL somewhere parseRollbackWebhookUrl never approved.
      redirect: "manual",
      headers: {
        "content-type": "application/json",
        "user-agent": "Claix-Core-Guard",
        "x-claix-event": EVENT,
        "x-claix-timestamp": timestamp,
        "x-claix-signature": `sha256=${signature}`,
        "idempotency-key": `${EVENT}:${event.decisionId}`,
      },
      body: rawJson,
    });
    const status = Number(response.status);
    if (status >= 200 && status < 300 && response.type !== "opaqueredirect") return { ok: true, status };
    return { ok: false, reason: "delivery_failed", status };
  } catch (error) {
    const detail = error instanceof Error ? error.message.slice(0, 200) : "unknown";
    return { ok: false, reason: signal.aborted ? "timeout" : "delivery_failed", detail };
  }
}
