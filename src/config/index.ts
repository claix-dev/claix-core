import { existsSync, statSync } from "node:fs";
import type { CoreEnv } from "../env.ts";
import { type AgentConfig, loadAgents } from "./agents.ts";
import { type ConfigIssue, readDocuments } from "./files.ts";
import { type GuardConfig, loadGuards } from "./guards.ts";
import { loadRoutes, type RouteConfig } from "./routes.ts";

export type CoreConfig = {
  dir: string;
  exists: boolean;
  /** Schema that unqualified table names resolve to. */
  defaultSchema: string;
  routes: RouteConfig[];
  agents: AgentConfig[];
  guards: GuardConfig[];
};

export class ConfigError extends Error {
  constructor(readonly issues: ConfigIssue[]) {
    super(issues.map((issue) => `${issue.file}: ${issue.message}`).join("\n"));
  }
}

/** `public` on PostgreSQL, `dbo` on SQL Server, `main` on SQLite. On MySQL/MariaDB a schema is the database. */
export function defaultSchemaFor(db: CoreEnv["db"]): string {
  if (!db || db.engine === "postgres") return "public";
  if (db.engine === "sqlserver") return "dbo";
  if (db.engine === "sqlite") return "main";
  return db.database;
}

/** Loads and validates every config file. Throws ConfigError listing every problem at once. */
export function loadConfig(dir: string, defaultSchema = "public"): CoreConfig {
  const issues: ConfigIssue[] = [];
  const exists = existsSync(dir) && statSync(dir).isDirectory();
  if (!exists) return { dir, exists, defaultSchema, routes: [], agents: [], guards: [] };
  const routeDocs = readDocuments(dir, "routes", issues);
  const routes = loadRoutes(routeDocs, issues, defaultSchema);
  const agents = loadAgents(readDocuments(dir, "agents", issues), routes, new Set(routeDocs.map((doc) => doc.name)), issues, defaultSchema);
  const guards = loadGuards(readDocuments(dir, "guards", issues), issues, defaultSchema);
  if (issues.length > 0) throw new ConfigError(issues);
  return { dir, exists, defaultSchema, routes, agents, guards };
}
