/** Parse rollback max_age: positive seconds or a strict duration (`30s`, `15m`, `2h`, `1d`). */

const DURATION = /^([1-9]\d*)(s|m|h|d)$/;

export function parseMaxAgeMs(value: unknown): { ok: true; ms: number } | { ok: false; message: string } {
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value <= 0 || value > 365 * 24 * 3600) {
      return { ok: false, message: "max_age must be a positive integer number of seconds (at most 365 days)." };
    }
    return { ok: true, ms: value * 1000 };
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (/^[1-9]\d*$/.test(trimmed)) return parseMaxAgeMs(Number(trimmed));
    const match = DURATION.exec(trimmed);
    if (!match) {
      return { ok: false, message: `max_age "${value}" is not a positive duration (use seconds or 30s, 15m, 2h, 1d).` };
    }
    const n = Number(match[1]);
    const unit = match[2];
    const ms = unit === "d" ? n * 86_400_000 : unit === "h" ? n * 3_600_000 : unit === "m" ? n * 60_000 : n * 1_000;
    if (ms > 365 * 86_400_000) return { ok: false, message: "max_age cannot exceed 365 days." };
    return { ok: true, ms };
  }
  return { ok: false, message: "max_age must be a positive integer (seconds) or a duration string." };
}

export function expiresAtFrom(createdAt: string, maxAgeMs: number | null | undefined, retentionDays: number): string {
  const start = Date.parse(createdAt);
  const ttl = maxAgeMs != null && maxAgeMs > 0 ? maxAgeMs : retentionDays * 86_400_000;
  return new Date(start + ttl).toISOString();
}

export function isExpired(expiresAt: string | null | undefined, now = Date.now()): boolean {
  if (!expiresAt) return false;
  const at = Date.parse(expiresAt);
  return Number.isFinite(at) && now > at;
}
