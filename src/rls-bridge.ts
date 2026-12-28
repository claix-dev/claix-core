// PostgreSQL RLS bridge. GUCs are transaction-local (set_config is_local=true) and
// names are allowlisted so a caller cannot rewrite search_path or timeouts.
import type { IdentityContext } from "./identity.ts";

export const GUC_NAME = /^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)+$/;
export const ROLE_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;

const FORBIDDEN_GUC = new Set([
  "search_path",
  "role",
  "session_authorization",
  "statement_timeout",
  "lock_timeout",
  "transaction_read_only",
  "work_mem",
  "dynamic_library_path",
  "default_transaction_read_only",
  "idle_in_transaction_session_timeout",
]);

export type RlsBridgeSource =
  | "tenant"
  | "principal_id"
  | "agent_id"
  | `claims.${string}`;

export type RlsBridgeConfig = {
  preset: "supabase" | null;
  setLocal: Record<string, RlsBridgeSource>;
  localRole: string | null;
  rlsRole: string;
  requirePrincipal: boolean;
};

export type RlsBridgeIssue = { code: "forbidden_guc_name" | "invalid_rls_bridge"; message: string };

export function forbiddenGucName(name: string): boolean {
  const folded = name.trim().toLowerCase();
  if (!GUC_NAME.test(folded)) return true;
  if (FORBIDDEN_GUC.has(folded)) return true;
  if (folded.startsWith("log_") || folded.includes("timeout") || folded.startsWith("statement_") || folded.startsWith("lock_")) return true;
  return false;
}

export function parseSetLocalSource(raw: unknown): RlsBridgeSource | null {
  if (raw === "tenant" || raw === "principal_id" || raw === "agent_id") return raw;
  if (typeof raw === "string" && raw.startsWith("claims.") && CLAIM_SOURCE.test(raw)) return raw as RlsBridgeSource;
  return null;
}

const CLAIM_SOURCE = /^claims\.[A-Za-z_][A-Za-z0-9_]{0,62}$/;

function sqlLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

function quoteIdent(name: string): string {
  return `"${name.replace(/"/g, '""')}"`;
}

function sourceValue(source: RlsBridgeSource, identity: IdentityContext, tenant: string | null): string | null {
  if (source === "tenant") return tenant;
  if (source === "principal_id") return identity.principalId;
  if (source === "agent_id") return identity.agentId;
  const key = source.slice("claims.".length);
  const value = identity.claims[key];
  return value === undefined ? null : String(value);
}

export function rlsBridgeSetupSql(
  bridge: RlsBridgeConfig | null,
  identity: IdentityContext,
  tenant: string | null,
): string[] {
  if (!bridge) return [];
  const pairs: [string, string][] = [];
  if (bridge.preset === "supabase") {
    const role = bridge.rlsRole || "authenticated";
    const claims = {
      sub: identity.principalId,
      role,
      tenant_id: tenant,
      agent_id: identity.agentId,
      ...identity.claims,
    };
    pairs.push(["request.jwt.claims", JSON.stringify(claims)]);
    pairs.push(["request.jwt.claim.sub", identity.principalId ?? ""]);
    pairs.push(["request.jwt.claim.role", role]);
  }
  for (const [name, source] of Object.entries(bridge.setLocal)) {
    if (forbiddenGucName(name)) {
      throw new Error(`forbidden_guc_name: ${name}`);
    }
    pairs.push([name, sourceValue(source, identity, tenant) ?? ""]);
  }
  const statements = pairs.map(([name, value]) => `select set_config(${sqlLiteral(name)}, ${sqlLiteral(value)}, true)`);
  if (bridge.localRole) statements.push(`set local role ${quoteIdent(bridge.localRole)}`);
  return statements;
}

export function rlsBridgeNeedsPrincipal(bridge: RlsBridgeConfig | null): boolean {
  return Boolean(bridge && bridge.requirePrincipal);
}
