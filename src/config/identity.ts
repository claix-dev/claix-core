// Optional claix/identity.yaml and claix/rls_bridge.yaml.
import { DEFAULT_IDENTITY_CONFIG, type IdentityConfig } from "../identity.ts";
import {
  forbiddenGucName,
  parseSetLocalSource,
  ROLE_NAME,
  type RlsBridgeConfig,
  type RlsBridgeSource,
} from "../rls-bridge.ts";
import { type ConfigIssue, isRecord, readRootDocument } from "./files.ts";

export function loadIdentityConfig(dir: string, issues: ConfigIssue[]): IdentityConfig {
  const doc = readRootDocument(dir, "identity", issues);
  if (!doc) return { ...DEFAULT_IDENTITY_CONFIG };
  if (!isRecord(doc.data)) {
    issues.push({ file: doc.file, message: "identity.yaml must be an object." });
    return { ...DEFAULT_IDENTITY_CONFIG };
  }
  const raw = isRecord(doc.data.identity) ? doc.data.identity : doc.data;
  const requireSignature = raw.require_signature === true;
  const hmacSecretEnv = typeof raw.hmac_secret_env === "string" && raw.hmac_secret_env.trim()
    ? raw.hmac_secret_env.trim()
    : DEFAULT_IDENTITY_CONFIG.hmacSecretEnv;
  if (!/^[A-Z][A-Z0-9_]{1,62}$/.test(hmacSecretEnv)) {
    issues.push({ file: doc.file, message: "hmac_secret_env must be an environment variable name." });
  }
  return { requireSignature, hmacSecretEnv };
}

export function loadRlsBridge(dir: string, issues: ConfigIssue[]): RlsBridgeConfig | null {
  const dedicated = readRootDocument(dir, "rls_bridge", issues);
  const identityDoc = dedicated ? null : readRootDocument(dir, "identity", issues);
  const source = dedicated ?? (identityDoc && isRecord(identityDoc.data) && identityDoc.data.rls_bridge !== undefined
    ? { file: identityDoc.file, data: identityDoc.data.rls_bridge }
    : null);
  if (!source) return null;
  if (!isRecord(source.data)) {
    issues.push({ file: source.file, message: "rls_bridge must be an object." });
    return null;
  }
  const raw = source.data;
  const preset = raw.preset === undefined || raw.preset === null ? null : raw.preset === "supabase" ? "supabase" : "invalid";
  if (preset === "invalid") {
    issues.push({ file: source.file, message: "rls_bridge.preset must be supabase when set." });
    return null;
  }
  const setLocal: Record<string, RlsBridgeSource> = {};
  if (raw.set_local !== undefined) {
    if (!isRecord(raw.set_local)) {
      issues.push({ file: source.file, message: "rls_bridge.set_local must be a map of GUC name to source." });
      return null;
    }
    for (const [name, value] of Object.entries(raw.set_local)) {
      if (forbiddenGucName(name)) {
        issues.push({ file: source.file, message: `forbidden_guc_name: ${name}` });
        continue;
      }
      const parsed = parseSetLocalSource(value);
      if (!parsed) {
        issues.push({ file: source.file, message: `rls_bridge.set_local.${name} must be tenant, principal_id, agent_id or claims.<key>.` });
        continue;
      }
      setLocal[name] = parsed;
    }
  }
  let localRole: string | null = null;
  if (raw.local_role !== undefined && raw.local_role !== null) {
    if (typeof raw.local_role !== "string" || !ROLE_NAME.test(raw.local_role)) {
      issues.push({ file: source.file, message: "rls_bridge.local_role must be a simple identifier." });
    } else {
      localRole = raw.local_role;
    }
  }
  const rlsRole = typeof raw.rls_role === "string" && ROLE_NAME.test(raw.rls_role) ? raw.rls_role : "authenticated";
  const requirePrincipal = raw.require_principal !== false;
  if (!preset && Object.keys(setLocal).length === 0 && !localRole) {
    issues.push({ file: source.file, message: "rls_bridge needs preset, set_local or local_role." });
    return null;
  }
  return { preset, setLocal, localRole, rlsRole, requirePrincipal };
}
