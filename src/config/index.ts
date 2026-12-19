import { existsSync, statSync } from "node:fs";
import type { CoreEnv } from "../env.ts";
import { DEFAULT_ROLLBACK, loadRollbackDefaults } from "../guard/rollback/config.ts";
import type { RollbackDefaults } from "../guard/rollback/store.ts";
import { type AgentConfig, loadAgents } from "./agents.ts";
import { type ConfigIssue, readDocuments } from "./files.ts";
import { type GuardConfig, loadGuards } from "./guards.ts";
import { loadRoutes, type RouteConfig } from "./routes.ts";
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

/** Loads and validates every config file. Throws ConfigError listing every problem at once. */
export function loadConfig(dir: string, defaultSchema = "public"): CoreConfig {
  const issues: ConfigIssue[] = [];
  const exists = existsSync(dir) && statSync(dir).isDirectory();
  if (!exists) {
    return { dir, exists, defaultSchema, routes: [], agents: [], guards: [], rollback: { ...DEFAULT_ROLLBACK }, tenantTemplate: null };
  }
  const routeDocs = readDocuments(dir, "routes", issues);
  const routes = loadRoutes(routeDocs, issues, defaultSchema);
  const agents = loadAgents(readDocuments(dir, "agents", issues), routes, new Set(routeDocs.map((doc) => doc.name)), issues, defaultSchema);
  const guards = loadGuards(readDocuments(dir, "guards", issues), issues, defaultSchema);
  const rollback = loadRollbackDefaults(dir, issues);
  const tenantTemplate = loadTenantTemplate(dir, issues);
  if (issues.length > 0) throw new ConfigError(issues);
  return { dir, exists, defaultSchema, routes, agents, guards, rollback, tenantTemplate };
}
