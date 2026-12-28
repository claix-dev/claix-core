// API key roles and constant-time lookup. Secrets never leave this module except
// as redacted ids. Runtime keys cannot author or approve; admin keys can do both.
import { createHash, timingSafeEqual } from "node:crypto";

export type ApiKeyRole = "runtime" | "admin";

export type ApiKeyRecord = {
  id: string;
  key: string;
  role: ApiKeyRole;
};

export type ResolvedApiKey = {
  id: string;
  role: ApiKeyRole;
};

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;

export function digestApiKey(value: string): Buffer {
  return createHash("sha256").update(value).digest();
}

/** Constant-time equality of two secrets, hashed first so length does not leak. */
export function apiKeysEqual(left: string, right: string): boolean {
  return timingSafeEqual(digestApiKey(left), digestApiKey(right));
}

export function isApiKeyRole(value: unknown): value is ApiKeyRole {
  return value === "runtime" || value === "admin";
}

export function isApiKeyId(value: unknown): value is string {
  return typeof value === "string" && ID_RE.test(value);
}

/**
 * Looks up a presented secret. Every configured digest is compared, so timing
 * does not reveal which key almost matched.
 */
export function resolveApiKey(keys: readonly ApiKeyRecord[], presented: string): ResolvedApiKey | null {
  const given = digestApiKey(presented);
  let matched: ResolvedApiKey | null = null;
  for (const item of keys) {
    const same = timingSafeEqual(given, digestApiKey(item.key));
    if (same && !matched) matched = { id: item.id, role: item.role };
  }
  return matched;
}

export function apiKeySecrets(keys: readonly ApiKeyRecord[]): string[] {
  return keys.map((item) => item.key).filter((key) => key.length >= 4);
}

export function hasAdminKey(keys: readonly ApiKeyRecord[]): boolean {
  return keys.some((item) => item.role === "admin");
}

export function runtimeAdminCollision(keys: readonly ApiKeyRecord[]): boolean {
  const runtime = keys.filter((item) => item.role === "runtime");
  const admin = keys.filter((item) => item.role === "admin");
  return runtime.some((left) => admin.some((right) => apiKeysEqual(left.key, right.key)));
}
