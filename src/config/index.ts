import { existsSync, statSync } from "node:fs";
import type { CoreEnv } from "../env.ts";
import { type ConfigIssue, readDocuments } from "./files.ts";
import { type GuardConfig, loadGuards } from "./guards.ts";

export type CoreConfig = {
  dir: string;
  exists: boolean;
  /** Schema that unqualified table names resolve to. */
  defaultSchema: string;
  guards: GuardConfig[];
};

export class ConfigError extends Error {
  constructor(readonly issues: ConfigIssue[]) {
    super(issues.map((issue) => `${issue.file}: ${issue.message}`).join("\n"));
  }
}

/** `public` on PostgreSQL; on MySQL/MariaDB a schema is a database, so the configured one. */
export function defaultSchemaFor(db: CoreEnv["db"]): string {
  return db && db.engine !== "postgres" ? db.database : "public";
}

/** Loads and validates every config file. Throws ConfigError listing every problem at once. */
export function loadConfig(dir: string, defaultSchema = "public"): CoreConfig {
  const issues: ConfigIssue[] = [];
  const exists = existsSync(dir) && statSync(dir).isDirectory();
  const guards = exists ? loadGuards(readDocuments(dir, "guards", issues), issues, defaultSchema) : [];
  if (issues.length > 0) throw new ConfigError(issues);
  return { dir, exists, defaultSchema, guards };
}
