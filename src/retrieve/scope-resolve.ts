// Resolve the runtime row scope for a retrieve call (static / dynamic / null).

import type { AgentConfig } from "../config/agents.ts";
import { compileScopeDocument, type CompiledScope } from "./scope-rewrite.ts";
import {
  bindScopeTemplate,
  parseTenantVars,
  scopeLooksLikeTemplate,
  type TenantVars,
} from "./tenant-bind.ts";

export type TenantConfInput = unknown | undefined | "invalid" | "missing";
export type TenantVarsInput = TenantVars | undefined | "invalid" | "missing";

export type RuntimeScopeResult =
  | CompiledScope
  | null
  | "invalid"
  | "missing_tenant"
  | "tenant_not_allowed"
  | "missing_var";

export function parseTenantConfValue(raw: unknown | undefined, present: boolean): TenantConfInput {
  if (!present) return undefined;
  if (raw === null) return "missing";
  const compiled = compileScopeDocument(raw);
  if (compiled === "invalid") return "invalid";
  if (compiled === null) return "missing";
  return raw;
}

export function parseTenantVarsValue(raw: unknown | undefined, present: boolean): TenantVarsInput {
  if (!present) return undefined;
  const parsed = parseTenantVars(raw);
  if (parsed === "invalid" || parsed === "missing") return parsed;
  return parsed;
}

export function resolveRuntimeScope(
  agent: AgentConfig,
  tenantConf: TenantConfInput,
  tenantVars: TenantVarsInput,
): RuntimeScopeResult {
  const mode = agent.scopeMode;
  const confPresent = tenantConf !== undefined;
  const varsPresent = tenantVars !== undefined;

  if (mode !== "dynamic" && (confPresent || varsPresent)) {
    return "tenant_not_allowed";
  }

  if (mode === "dynamic") {
    if (tenantConf === "invalid" || tenantVars === "invalid") return "invalid";
    if (tenantConf && tenantConf !== "missing") {
      return compileScopeDocument(tenantConf);
    }
    if (agent.scopeTemplate != null && scopeLooksLikeTemplate(agent.scopeTemplate)) {
      if (tenantVars === undefined || tenantVars === "missing") return "missing_tenant";
      const bound = bindScopeTemplate(agent.scopeTemplate, tenantVars);
      if (bound === "missing_var") return "missing_var";
      if (bound === "invalid") return "invalid";
      return compileScopeDocument(bound);
    }
    if (tenantConf === undefined || tenantConf === "missing") return "missing_tenant";
    return "invalid";
  }

  if (mode === "static") return agent.scope;
  return null;
}
