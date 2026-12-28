// Admin authoring of routes and guards. YAML is validated with the same loaders
// as `claix validate`, written atomically, then the in-memory config is reloaded.
import { existsSync, readFileSync, rmSync } from "node:fs";
import path from "node:path";
import YAML from "yaml";
import { ConfigError, loadConfig } from "../config/index.ts";
import { NAME_RE, type ConfigIssue } from "../config/files.ts";
import { loadGuards } from "../config/guards.ts";
import { loadRoutes } from "../config/routes.ts";
import { writeConfigFile } from "../config/write.ts";
import type { CoreContext } from "../context.ts";
import { HttpError } from "../http.ts";
import { currentApiKeyScope } from "./scope.ts";

const MAX_YAML_BYTES = 1_048_576;

export type AuthoringKind = "routes" | "guards";

function kindDir(kind: AuthoringKind): string {
  return kind;
}

function existingFile(ctx: CoreContext, kind: AuthoringKind, name: string): string | null {
  const found = kind === "routes"
    ? ctx.config.routes.find((item) => item.name === name)
    : ctx.config.guards.find((item) => item.name === name);
  return found?.file ?? null;
}

function parseDocument(raw: unknown): { yaml: string; data: unknown } {
  if (typeof raw === "string") {
    if (Buffer.byteLength(raw, "utf8") > MAX_YAML_BYTES) throw new HttpError(413, "body_too_large", "The YAML is larger than 1 MB.");
    try {
      return { yaml: raw.endsWith("\n") ? raw : `${raw}\n`, data: YAML.parse(raw, { maxAliasCount: 50 }) };
    } catch (error) {
      throw new HttpError(400, "invalid_yaml", `Cannot parse YAML: ${error instanceof Error ? error.message.split("\n")[0] : "invalid syntax"}.`);
    }
  }
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const yaml = `${YAML.stringify(raw, { lineWidth: 0 })}`;
    return { yaml: yaml.endsWith("\n") ? yaml : `${yaml}\n`, data: raw };
  }
  throw new HttpError(400, "invalid_document", "Send a YAML string or a JSON object for the route or guard.");
}

function documentFromBody(body: Record<string, unknown>): { yaml: string; data: unknown } {
  if (typeof body.yaml === "string") return parseDocument(body.yaml);
  if (body.document !== undefined) return parseDocument(body.document);
  const { name: _name, ...rest } = body;
  if (Object.keys(rest).length === 0) throw new HttpError(400, "missing_document", "Send \"yaml\" or the route/guard document.");
  return parseDocument(rest);
}

function assertName(name: string): void {
  if (!NAME_RE.test(name)) throw new HttpError(400, "invalid_name", "Name must be 3-40 lowercase letters, digits and dashes.");
}

function validateShape(kind: AuthoringKind, name: string, file: string, data: unknown, defaultSchema: string): void {
  const issues: ConfigIssue[] = [];
  if (kind === "routes") loadRoutes([{ name, file, data }], issues, defaultSchema);
  else loadGuards([{ name, file, data }], issues, defaultSchema);
  if (issues.length) {
    throw new HttpError(400, "invalid_config", issues.map((issue) => issue.message).join("; "), { issues });
  }
}

async function validateLive(ctx: CoreContext, kind: AuthoringKind, name: string): Promise<void> {
  if (!ctx.target) return;
  if (kind === "routes") {
    const { validateRoutes } = await import("../retrieve/validate.ts");
    const route = ctx.config.routes.find((item) => item.name === name);
    if (!route) return;
    const reports = await validateRoutes(ctx.target, [route]);
    const failed = reports.filter((item) => !item.ok);
    if (failed.length) throw new HttpError(400, "invalid_config", failed.flatMap((item) => item.issues).join("; "));
    return;
  }
  const { validateGuards } = await import("../guard/validate.ts");
  const guard = ctx.config.guards.find((item) => item.name === name);
  if (!guard) return;
  const reports = await validateGuards(ctx.target, [guard]);
  const failed = reports.filter((item) => !item.ok);
  if (failed.length) throw new HttpError(400, "invalid_config", failed.flatMap((item) => item.issues).join("; "));
}

function reloadOrRestore(ctx: CoreContext, relative: string, previous: string | null): void {
  try {
    ctx.config = loadConfig(ctx.config.dir, ctx.config.defaultSchema);
  } catch (error) {
    const full = path.join(ctx.config.dir, relative);
    if (previous === null) rmSync(full, { force: true });
    else writeConfigFile(ctx.config.dir, relative, previous);
    try {
      ctx.config = loadConfig(ctx.config.dir, ctx.config.defaultSchema);
    } catch {
      // Keep the last good in-memory config.
    }
    throw new HttpError(400, "invalid_config", `The config folder no longer loads: ${error instanceof ConfigError ? error.message.slice(0, 300) : "unknown error"}.`);
  }
}

function audit(ctx: CoreContext, action: string, kind: AuthoringKind, name: string): void {
  const auth = currentApiKeyScope();
  ctx.tracer.write({
    kind: "config.author",
    action,
    target: kind,
    name,
    api_key_role: auth?.role ?? "admin",
    ...(auth?.id ? { api_key_id: auth.id } : {}),
  });
}

export function listAuthoring(ctx: CoreContext, kind: AuthoringKind) {
  if (kind === "routes") {
    return {
      routes: ctx.config.routes.map((route) => ({
        name: route.name,
        file: route.file,
        kind: route.kind,
        tables: route.tables.map((table) => table.name),
      })),
    };
  }
  return {
    guards: ctx.config.guards.map((guard) => ({
      name: guard.name,
      file: guard.file,
      operation: guard.operation,
      enabled: guard.enabled,
      rules: guard.rules.length,
    })),
  };
}

export function showAuthoring(ctx: CoreContext, kind: AuthoringKind, name: string) {
  assertName(name);
  const relative = existingFile(ctx, kind, name);
  if (!relative) throw new HttpError(404, "not_found", `No ${kind === "routes" ? "route" : "guard"} named "${name}".`);
  const yaml = readFileSync(path.join(ctx.config.dir, relative), "utf8");
  return { name, file: relative, yaml };
}

export async function upsertAuthoring(ctx: CoreContext, kind: AuthoringKind, name: string, body: Record<string, unknown>) {
  assertName(name);
  const parsed = documentFromBody(body);
  const previousFile = existingFile(ctx, kind, name);
  const relative = previousFile ?? path.join(kindDir(kind), `${name}.yaml`);
  validateShape(kind, name, relative, parsed.data, ctx.config.defaultSchema);
  const full = path.join(ctx.config.dir, relative);
  const previous = existsSync(full) ? readFileSync(full, "utf8") : null;
  const written = writeConfigFile(ctx.config.dir, relative, parsed.yaml);
  if (!written.saved) throw new HttpError(500, "config_write_failed", written.reason);
  reloadOrRestore(ctx, relative, previous);
  try {
    await validateLive(ctx, kind, name);
  } catch (error) {
    const restore = previous === null ? null : previous;
    if (restore === null) rmSync(full, { force: true });
    else writeConfigFile(ctx.config.dir, relative, restore);
    try {
      ctx.config = loadConfig(ctx.config.dir, ctx.config.defaultSchema);
    } catch {
      // Keep last good config.
    }
    throw error;
  }
  audit(ctx, previousFile ? "update" : "create", kind, name);
  return { ok: true, name, file: relative.replaceAll("\\", "/"), saved: true };
}

export async function deleteAuthoring(ctx: CoreContext, kind: AuthoringKind, name: string) {
  assertName(name);
  const relative = existingFile(ctx, kind, name);
  if (!relative) throw new HttpError(404, "not_found", `No ${kind === "routes" ? "route" : "guard"} named "${name}".`);
  const full = path.join(ctx.config.dir, relative);
  const previous = readFileSync(full, "utf8");
  rmSync(full, { force: true });
  reloadOrRestore(ctx, relative, previous);
  audit(ctx, "delete", kind, name);
  return { ok: true, name, deleted: true };
}
