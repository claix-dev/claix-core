import { existsSync, statSync } from "node:fs";
import type { CoreEnv } from "../env.ts";
import { DEFAULT_ROLLBACK, loadRollbackDefaults } from "../guard/rollback/config.ts";
import type { RollbackDefaults } from "../guard/rollback/store.ts";
import { type AgentConfig, loadAgents } from "./agents.ts";
import { type ConfigIssue, readDocuments } from "./files.ts";
import { type GuardConfig, loadGuards } from "./guards.ts";
import { loadRoutes, type RouteConfig } from "./routes.ts";
import { loadIdentityConfig, loadRlsBridge } from "./identity.ts";
import { loadTelemetryConfig } from "./telemetry.ts";
import type { OtlpConfig } from "../telemetry/otlp.ts";
import type { IdentityConfig } from "../identity.ts";
import type { RlsBridgeConfig } from "../rls-bridge.ts";
import { loadTenantTemplate } from "./tenant.ts";

export type CoreConfig = {
  dir: string;
  exists: boolean;
  /** Schema that unqualified table names resolve to. */
  defaultSchema: string;
  routes: RouteConfig[];
  agents: AgentConfig[];
  guards: GuardConfig[];
  rollback: RollbackDefaults;
  /** Optional Guard tenant template from tenant.yaml. */
  tenantTemplate: unknown | null;
  identity: IdentityConfig;
  rlsBridge: RlsBridgeConfig | null;
  telemetry: OtlpConfig;
};

export class ConfigError extends Error {
  constructor(readonly issues: ConfigIssue[]) {
    super(issues.map((issue) => `${issue.file}: ${issue.message}`).join("\n"));
  }
}

/** Unqualified table names. Defaults are `public`, the database name, `dbo`, and `main`. `CLAIX_DB_SCHEMA` overrides any of them. */
export function defaultSchemaFor(db: CoreEnv["db"]): string {
  return db?.schema ?? "public";
}

function partitionColumns(document: unknown): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  if (!document || typeof document !== "object" || Array.isArray(document)) return out;
  const rules = (document as { rules?: unknown }).rules;
  if (!Array.isArray(rules)) return out;
  for (const rule of rules) {
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) continue;
    const tables = (rule as { tables?: unknown }).tables;
    const anyOf = (rule as { any_of?: unknown }).any_of;
    if (!Array.isArray(tables) || !Array.isArray(anyOf)) continue;
    const columns = new Set<string>();
    for (const condition of anyOf) {
      if (!condition || typeof condition !== "object" || Array.isArray(condition)) continue;
      for (const column of Object.keys(condition as Record<string, unknown>)) columns.add(column.toLowerCase());
    }
    for (const table of tables) {
      if (typeof table !== "string") continue;
      const key = table.toLowerCase();
      const current = out.get(key) ?? new Set<string>();
      for (const column of columns) current.add(column);
      out.set(key, current);
    }
  }
  return out;
}

function validateMasksAgainstScope(routes: RouteConfig[], agents: AgentConfig[], issues: ConfigIssue[]) {
  const byName = new Map(routes.map((route) => [route.name, route]));
  for (const agent of agents) {
    const parts = partitionColumns(agent.scope ?? agent.scopeTemplate);
    if (parts.size === 0) continue;
    for (const assigned of agent.routes) {
      const route = byName.get(assigned.name) ?? assigned;
      for (const table of route.tables) {
        const scoped = parts.get(table.name.toLowerCase()) ?? parts.get(table.name.split(".").pop()!.toLowerCase());
        if (!scoped) continue;
        for (const column of table.columns) {
          if (column.mask && scoped.has(column.name.toLowerCase())) {
            issues.push({
              file: route.file,
              message: `mask ${column.mask} on ${table.name}.${column.name} is refused: that column partitions agent "${agent.name}" and must stay unmasked for isolation.`,
            });
          }
        }
      }
    }
  }
}

/** Loads and validates every config file. Throws ConfigError listing every problem at once. */
export function loadConfig(dir: string, defaultSchema = "public"): CoreConfig {
  const issues: ConfigIssue[] = [];
  const exists = existsSync(dir) && statSync(dir).isDirectory();
  if (!exists) {
    return { dir, exists, defaultSchema, routes: [], agents: [], guards: [], rollback: { ...DEFAULT_ROLLBACK }, tenantTemplate: null, identity: { requireSignature: false, hmacSecretEnv: "CLAIX_IDENTITY_SECRET" }, rlsBridge: null, telemetry: loadTelemetryConfig(dir, issues) };
  }
  const routeDocs = readDocuments(dir, "routes", issues);
  const routes = loadRoutes(routeDocs, issues, defaultSchema);
  const agents = loadAgents(readDocuments(dir, "agents", issues), routes, new Set(routeDocs.map((doc) => doc.name)), issues, defaultSchema);
  const guards = loadGuards(readDocuments(dir, "guards", issues), issues, defaultSchema);
  const rollback = loadRollbackDefaults(dir, issues);
  const tenantTemplate = loadTenantTemplate(dir, issues);
  const identity = loadIdentityConfig(dir, issues);
  const rlsBridge = loadRlsBridge(dir, issues);
  const telemetry = loadTelemetryConfig(dir, issues);
  validateMasksAgainstScope(routes, agents, issues);
  if (issues.length > 0) throw new ConfigError(issues);
  return { dir, exists, defaultSchema, routes, agents, guards, rollback, tenantTemplate, identity, rlsBridge, telemetry };
}
