// Bind a request identity, refuse unsigned spoofing, and open the RLS request scope.
import type { CoreContext } from "./context.ts";
import { HttpError } from "./http.ts";
import {
  identitySecret,
  resolveIdentity,
  type IdentityContext,
} from "./identity.ts";
import { rlsBridgeNeedsPrincipal } from "./rls-bridge.ts";
import { currentRequestScope, runWithRequestScope } from "./request-scope.ts";

export type IdentityCall = {
  body?: Record<string, unknown>;
  principalHeader?: string;
  agentHeader?: string;
  tokenHeader?: string;
  envAgentId?: string;
  envPrincipalId?: string;
  principalId?: string | null;
  agentId?: string | null;
};

export function bindIdentity(ctx: CoreContext, call: IdentityCall = {}, options: { requirePrincipal?: boolean } = {}): IdentityContext {
  const body = { ...(call.body ?? {}) };
  if (call.principalId && body.principal_id === undefined) body.principal_id = call.principalId;
  if (call.agentId && body.agent_id === undefined) body.agent_id = call.agentId;
  const resolved = resolveIdentity({
    body,
    principalHeader: call.principalHeader,
    agentHeader: call.agentHeader,
    tokenHeader: call.tokenHeader,
    envAgentId: call.envAgentId,
    envPrincipalId: call.envPrincipalId,
    config: ctx.config.identity,
    secret: identitySecret(ctx.config.identity),
  });
  if (!resolved.ok) throw new HttpError(resolved.status, resolved.code, resolved.message);
  const engine = ctx.target?.settings.engine;
  if (ctx.config.rlsBridge && engine && engine !== "postgres") {
    throw new HttpError(400, "rls_bridge_unsupported_engine", "rls_bridge is supported on PostgreSQL only.");
  }
  const requirePrincipal = options.requirePrincipal ?? rlsBridgeNeedsPrincipal(ctx.config.rlsBridge);
  if (requirePrincipal && !resolved.identity.principalId) {
    throw new HttpError(403, "missing_principal_id", "rls_bridge requires principal_id before Claix opens the database.");
  }
  return resolved.identity;
}

export function withBoundIdentity<T>(
  ctx: CoreContext,
  identity: IdentityContext,
  tenant: string | null,
  work: () => T,
): T {
  return runWithRequestScope({ identity, tenant, rlsBridge: ctx.config.rlsBridge }, work);
}

export function ensureRollbackIdentity<T>(
  ctx: CoreContext,
  stored: { principal: string | null; agent: string | null; claims?: Record<string, string | number | boolean> },
  work: () => T,
): T {
  const current = currentRequestScope();
  if (current) {
    if (stored.principal && current.identity.principalId && stored.principal !== current.identity.principalId) {
      throw new HttpError(403, "rollback_principal_mismatch", "That rollback belongs to a different principal.");
    }
    if (ctx.config.rlsBridge && ctx.config.rlsBridge.requirePrincipal && !current.identity.principalId && !stored.principal) {
      throw new HttpError(403, "missing_principal_id", "rls_bridge requires principal_id. Pass --principal-id or x-claix-principal-id, or apply an artifact that recorded the original principal.");
    }
    if (!current.identity.principalId && stored.principal) {
      return runWithRequestScope({
        identity: {
          ...current.identity,
          principalId: stored.principal,
          agentId: current.identity.agentId ?? stored.agent,
          claims: Object.keys(current.identity.claims).length ? current.identity.claims : (stored.claims ?? {}),
        },
        tenant: current.tenant,
        rlsBridge: current.rlsBridge,
      }, work);
    }
    return work();
  }
  const identity = bindIdentity(ctx, {
    principalId: stored.principal,
    agentId: stored.agent,
    body: stored.claims && Object.keys(stored.claims).length ? { claims: stored.claims } : undefined,
  }, { requirePrincipal: Boolean(ctx.config.rlsBridge?.requirePrincipal) });
  return withBoundIdentity(ctx, identity, identity.tenant, work);
}

export function identityFromHttp(header: (name: string) => string | undefined, body?: Record<string, unknown>): IdentityCall {
  return {
    body,
    principalHeader: header("x-claix-principal-id"),
    agentHeader: header("x-claix-agent-id"),
    tokenHeader: header("x-claix-identity-token"),
  };
}
