// Core side of `claix init --introspect`: READ ONLY session, then optional disk writes.
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { Target } from "./db/target.ts";
import { withMysql, withPostgres, withSqliteReader, withSqlServer } from "./db/target.ts";
import { runIntrospect } from "./introspect/engine.ts";
import type { IntrospectOptions, IntrospectQuery, IntrospectReport } from "./introspect/types.ts";

const STATEMENT_TIMEOUT_MS = 5_000;
const BUDGET_MS = 60_000;

async function withIntrospectQuery<T>(target: Target, work: (query: IntrospectQuery) => Promise<T>): Promise<T> {
  const engine = target.settings.engine;
  if (engine === "postgres") {
    return withPostgres(target, {
      application: "claix-introspect",
      statementTimeoutMs: STATEMENT_TIMEOUT_MS,
      budgetMs: BUDGET_MS,
      setup: ["set local lock_timeout = 2000"],
    }, (query) => work(async (sql, params = []) => ({ rows: await query(sql, params) })));
  }
  if (engine === "mysql" || engine === "mariadb") {
    return withMysql(target, { statementTimeoutMs: STATEMENT_TIMEOUT_MS, budgetMs: BUDGET_MS, setup: [] },
      (conn) => work(async (sql, params = []) => ({ rows: (await conn.query(sql, params))[0] })));
  }
  if (engine === "sqlserver") {
    return withSqlServer(target, BUDGET_MS, (conn) => work(async (sql) => ({ rows: (await conn.query(sql))[0] })));
  }
  return withSqliteReader(target, { statementMs: STATEMENT_TIMEOUT_MS, budgetMs: BUDGET_MS },
    (conn) => work(async (sql, params = []) => ({ rows: (await conn.query(sql, params, "internal"))[0] })));
}

export async function runIntrospectOnTarget(target: Target, options: IntrospectOptions = {}): Promise<IntrospectReport> {
  return withIntrospectQuery(target, (query) => runIntrospect({ dialect: target.settings.engine, query, options }));
}

export type WriteResult = { written: string[]; skipped: string[] };

/** Writes generated files. Existing files are left untouched unless force is set. */
export function writeIntrospectFiles(cwd: string, report: IntrospectReport, force: boolean): WriteResult {
  const written: string[] = [];
  const skipped: string[] = [];
  for (const file of report.files) {
    const full = path.join(cwd, file.path);
    if (existsSync(full) && !force) {
      skipped.push(file.path);
      continue;
    }
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, file.content);
    written.push(file.path);
  }
  return { written, skipped };
}

export function formatIntrospectReport(report: IntrospectReport, write?: WriteResult, dryRun = false): string {
  const lines = [
    `introspect ${report.connection.dialect} ${report.connection.database}`,
    `inspected tables: ${report.summary.inspected_tables}`,
    `skipped system tables: ${report.summary.skipped_system_tables}`,
    `skipped sensitive tables: ${report.summary.skipped_sensitive_tables}`,
    `excluded sensitive columns: ${report.summary.excluded_sensitive_columns}`,
    `routes: ${report.summary.generated_routes}`,
    `guards: ${report.summary.generated_guards}`,
  ];
  if (report.recommended_tenant_column) lines.push(`tenant column: ${report.recommended_tenant_column}`);
  for (const warning of report.warnings) lines.push(`warning ${warning.code}${warning.target ? ` ${warning.target}` : ""}: ${warning.message}`);
  const files = dryRun ? report.files.map((file) => file.path) : write?.written ?? [];
  lines.push(dryRun ? "dry run, no files written:" : "written:");
  for (const file of files) lines.push(`  ${file}`);
  for (const file of write?.skipped ?? []) lines.push(`skipped existing ${file} (pass --force to overwrite)`);
  lines.push("Next: claix validate && claix doctor");
  return `${lines.join("\n")}\n`;
}
