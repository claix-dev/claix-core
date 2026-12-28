// Core side of `claix doctor`: opens one READ ONLY session with a short statement
// timeout, runs the pure engine, and provides the SQLite file check.
import { accessSync, constants } from "node:fs";
import path from "node:path";
import type { Target } from "../db/target.ts";
import { withMysql, withPostgres, withSqliteReader, withSqlServer } from "../db/target.ts";
import { readServerFacts, runDoctor } from "./engine.ts";
import type { DoctorInput, DoctorPolicies, DoctorQuery, DoctorReport, SqliteFileCheck } from "./types.ts";

const STATEMENT_TIMEOUT_MS = 5_000;
const BUDGET_MS = 60_000;

/** Runs `work` with a READ ONLY query function on the configured database. */
export async function withDoctorQuery<T>(target: Target, work: (query: DoctorQuery) => Promise<T>): Promise<T> {
  const engine = target.settings.engine;
  if (engine === "postgres") {
    return withPostgres(target, {
      application: "claix-doctor",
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
    // The SQL Server driver binds no parameters for doctor queries; the dialect inlines escaped literals.
    return withSqlServer(target, BUDGET_MS, (conn) => work(async (sql) => ({ rows: (await conn.query(sql))[0] })));
  }
  return withSqliteReader(target, { statementMs: STATEMENT_TIMEOUT_MS, budgetMs: BUDGET_MS },
    (conn) => work(async (sql, params = []) => ({ rows: (await conn.query(sql, params, "internal"))[0] })));
}

function writable(target: string): boolean {
  try {
    accessSync(target, constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

export function sqliteFileCheckFor(rawPath: string): SqliteFileCheck {
  return () => {
    const memory = rawPath === ":memory:" || rawPath.includes("mode=memory");
    const file = rawPath.startsWith("file:") ? rawPath.slice(5).split("?")[0] : rawPath;
    return {
      path: rawPath,
      memory,
      readOnlyUri: /[?&]mode=ro(&|$)/.test(rawPath),
      fileWritable: memory || writable(file),
      directoryWritable: memory || writable(path.dirname(path.resolve(file))),
    };
  };
}

export async function runDoctorOnTarget(
  target: Target,
  policies: DoctorPolicies,
  options: { strict?: boolean; rlsBridge?: { localRole: string | null } | null; ddlTarget?: Target | null } = {},
): Promise<DoctorReport> {
  const settings = target.settings;
  let ddlRole: DoctorInput["ddlRole"];
  if (options.ddlTarget) {
    const ddl = options.ddlTarget;
    const facts = await withDoctorQuery(ddl, (query) => readServerFacts({
      dialect: ddl.settings.engine,
      query,
      defaultSchema: ddl.settings.schema,
    }));
    ddlRole = {
      ddl: facts.ddl,
      database: facts.connection.database,
      superuser: facts.superuser,
      bypassRls: facts.bypassRls,
    };
  }
  const input: Omit<DoctorInput, "query"> = {
    dialect: settings.engine,
    policies,
    defaultSchema: settings.schema,
    strict: options.strict,
    rlsBridge: options.rlsBridge ?? null,
    ddlRole,
    ...(settings.engine === "sqlite" ? { sqliteFileCheck: sqliteFileCheckFor(settings.path) } : {}),
  };
  return withDoctorQuery(target, (query) => runDoctor({ ...input, query }));
}
