// Loads named API keys from CLAIX_API_KEYS JSON and claix/api-keys.yaml.
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import YAML from "yaml";
import { isApiKeyId, isApiKeyRole, type ApiKeyRecord } from "./keys.ts";

function parseKeyList(raw: unknown, source: string, issues: string[]): ApiKeyRecord[] {
  const list = Array.isArray(raw)
    ? raw
    : raw && typeof raw === "object" && Array.isArray((raw as { keys?: unknown }).keys)
      ? (raw as { keys: unknown[] }).keys
      : null;
  if (!list) {
    issues.push(`${source} must be a JSON/YAML array of { id, key, role } or an object with a keys array.`);
    return [];
  }
  const out: ApiKeyRecord[] = [];
  const seen = new Set<string>();
  for (const [index, item] of list.entries()) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      issues.push(`${source}[${index}] must be an object with id, key and role.`);
      continue;
    }
    const row = item as Record<string, unknown>;
    const id = typeof row.id === "string" ? row.id.trim() : "";
    const key = typeof row.key === "string" ? row.key.trim() : "";
    const role = row.role;
    if (!isApiKeyId(id)) issues.push(`${source}[${index}].id must be 1-63 letters, digits, dots, underscores or dashes.`);
    if (key.length < 16) issues.push(`${source}[${index}].key must be at least 16 characters.`);
    if (!isApiKeyRole(role)) issues.push(`${source}[${index}].role must be "runtime" or "admin".`);
    if (!isApiKeyId(id) || key.length < 16 || !isApiKeyRole(role)) continue;
    if (seen.has(id)) {
      issues.push(`${source} repeats id "${id}".`);
      continue;
    }
    seen.add(id);
    out.push({ id, key, role });
  }
  return out;
}

export function loadNamedApiKeys(source: Record<string, string | undefined>, configDir: string, issues: string[]): ApiKeyRecord[] {
  const out: ApiKeyRecord[] = [];
  const json = source.CLAIX_API_KEYS?.trim();
  if (json) {
    try {
      out.push(...parseKeyList(JSON.parse(json), "CLAIX_API_KEYS", issues));
    } catch {
      issues.push("CLAIX_API_KEYS must be valid JSON.");
    }
  }
  for (const name of ["api-keys.yaml", "api-keys.yml", "api-keys.json"]) {
    const file = path.join(configDir, name);
    if (!existsSync(file)) continue;
    try {
      const text = readFileSync(file, "utf8");
      const parsed = name.endsWith(".json") ? JSON.parse(text) : YAML.parse(text);
      out.push(...parseKeyList(parsed, name, issues));
    } catch {
      issues.push(`${name} cannot be parsed.`);
    }
    break;
  }
  return out;
}
