// Request-scoped identity and RLS setup. Database sessions read this store so
// Retrieve, Guard and Rollback inherit the same transaction-local GUCs.
import { AsyncLocalStorage } from "node:async_hooks";
import type { IdentityContext } from "./identity.ts";
import { rlsBridgeSetupSql, type RlsBridgeConfig } from "./rls-bridge.ts";

export type RequestScope = {
  identity: IdentityContext;
  tenant: string | null;
  rlsBridge: RlsBridgeConfig | null;
};

const store = new AsyncLocalStorage<RequestScope>();

export function runWithRequestScope<T>(scope: RequestScope, work: () => T): T {
  return store.run(scope, work);
}

export function currentRequestScope(): RequestScope | undefined {
  return store.getStore();
}

export function currentRlsSetupSql(): string[] {
  const scope = store.getStore();
  if (!scope?.rlsBridge) return [];
  return rlsBridgeSetupSql(scope.rlsBridge, scope.identity, scope.tenant);
}

export function currentIdentity(): IdentityContext | null {
  return store.getStore()?.identity ?? null;
}

export function setRequestTenant(tenant: string | null): void {
  const scope = store.getStore();
  if (scope) scope.tenant = tenant;
}
