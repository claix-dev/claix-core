// Request-scoped API key identity. Traces and OTLP read this; the secret never enters it.
import { AsyncLocalStorage } from "node:async_hooks";
import type { ApiKeyRole, ResolvedApiKey } from "./keys.ts";

export type ApiKeyScope = ResolvedApiKey;

const store = new AsyncLocalStorage<ApiKeyScope>();

export function runWithApiKeyScope<T>(scope: ApiKeyScope, work: () => T): T {
  return store.run(scope, work);
}

export function currentApiKeyScope(): ApiKeyScope | undefined {
  return store.getStore();
}

export function currentApiKeyRole(): ApiKeyRole | null {
  return store.getStore()?.role ?? null;
}

export function apiKeyTraceFields(): { api_key_id?: string; api_key_role?: ApiKeyRole } {
  const scope = store.getStore();
  if (!scope) return {};
  return { api_key_id: scope.id, api_key_role: scope.role };
}
