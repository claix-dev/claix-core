// Reads the YAML/JSON documents under CLAIX_CONFIG_DIR. A file is live as soon as it
// is valid: there is no draft or publish step, and Git is the version history.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import YAML from "yaml";

export const NAME_RE = /^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$/;
const EXTENSIONS = new Set([".yaml", ".yml", ".json"]);
const MAX_FILE_BYTES = 1_048_576;

export type ConfigIssue = { file: string; message: string };

export type ConfigDocument = { name: string; file: string; data: unknown };

/** Every document in one config subdirectory, by name. Parse errors become issues, not exceptions. */
export function readDocuments(configDir: string, kind: string, issues: ConfigIssue[]): ConfigDocument[] {
  const dir = path.join(configDir, kind);
  if (!existsSync(dir)) return [];
  const out: ConfigDocument[] = [];
  const seen = new Map<string, string>();
  for (const entry of readdirSync(dir).sort()) {
    const ext = path.extname(entry).toLowerCase();
    if (!EXTENSIONS.has(ext) || entry.startsWith(".")) continue;
    const file = path.join(kind, entry);
    const full = path.join(dir, entry);
    if (!statSync(full).isFile()) continue;
    const name = entry.slice(0, -ext.length);
    if (!NAME_RE.test(name)) {
      issues.push({ file, message: "File name must be 3-40 characters of lowercase letters, digits and dashes (it is the id used in URLs)." });
      continue;
    }
    if (seen.has(name)) {
      issues.push({ file, message: `Duplicate name: ${seen.get(name)} already defines "${name}".` });
      continue;
    }
    seen.set(name, file);
    if (statSync(full).size > MAX_FILE_BYTES) {
      issues.push({ file, message: "File is larger than 1 MB." });
      continue;
    }
    const text = readFileSync(full, "utf8");
    try {
      const data = ext === ".json" ? JSON.parse(text) : YAML.parse(text, { maxAliasCount: 50 });
      out.push({ name, file, data });
    } catch (error) {
      issues.push({ file, message: `Cannot parse: ${error instanceof Error ? error.message.split("\n")[0] : "invalid syntax"}` });
    }
  }
  return out;
}

/** A single optional document at the root of the config directory, e.g. data-map.yaml. */
export function readRootDocument(configDir: string, base: string, issues: ConfigIssue[]): ConfigDocument | null {
  for (const ext of [".yaml", ".yml", ".json"]) {
    const full = path.join(configDir, base + ext);
    if (!existsSync(full)) continue;
    const text = readFileSync(full, "utf8");
    try {
      return { name: base, file: base + ext, data: ext === ".json" ? JSON.parse(text) : YAML.parse(text) };
    } catch (error) {
      issues.push({ file: base + ext, message: `Cannot parse: ${error instanceof Error ? error.message.split("\n")[0] : "invalid syntax"}` });
      return null;
    }
  }
  return null;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
