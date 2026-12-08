// POST /check-sql: is this proposed statement (a write, DDL, grant or routine) allowed by the configured guards?
// Deterministic. No model is called, even when USER_LLM_KEY is set. Claix never
// executes the statement; it only reads the rows the statement would touch.
import { activeRules } from "../config/guards.ts";
import type { CoreContext } from "../context.ts";
import { HttpError } from "../http.ts";
import { check, type Decision } from "./check.ts";
import { dialectOf, explainDbError, withGuardSession } from "./session.ts";

const MAX_SQL_CHARS = 200_000;
const MAX_PARAMS = 5_000;
export const CHECK_MAX_BODY_BYTES = 1_048_576;

export type CheckRequest = { sql: string; params: unknown[] };

export function parseCheckRequest(raw: Record<string, unknown>): CheckRequest {
  const sql = typeof raw.sql === "string" ? raw.sql : "";
  if (!sql.trim()) throw new HttpError(400, "missing_sql", "Missing \"sql\": the statement the agent wants to run.");
  if (sql.length > MAX_SQL_CHARS) throw new HttpError(413, "sql_too_large", `The SQL is longer than ${MAX_SQL_CHARS} characters.`);
  if (raw.params !== undefined && raw.params !== null && !Array.isArray(raw.params)) {
    throw new HttpError(400, "invalid_params", "\"params\" must be an array.");
  }
  const params = (raw.params as unknown[] | undefined | null) ?? [];
  if (params.length > MAX_PARAMS) throw new HttpError(413, "too_many_params", `At most ${MAX_PARAMS} parameters.`);
  return { sql, params };
}

export type CheckResponse = {
  allowed: boolean;
  needs_approval: boolean;
  verdict: "allow" | "deny" | "needs_approval";
  decision_id: string;
  code: string;
  reason: string;
  operation: string;
  table: string | null;
  affected_rows: number | null;
  violations: Decision["violations"];
  rules_checked: number;
  latency_ms: number;
};

export async function checkSql(ctx: CoreContext, request: CheckRequest): Promise<CheckResponse> {
  const started = Date.now();
  const rules = activeRules(ctx.config.guards);
  const target = ctx.target;
  const dialect = target ? dialectOf(target.settings.engine) : "postgres";
  let result: Decision;
  try {
    result = await check({
      dialect,
      sql: request.sql,
      params: request.params,
      rules,
      unmatched: ctx.env.guardUnmatched,
      sessionSchema: dialect === "mysql"
        ? (target?.settings.engine === "mysql" || target?.settings.engine === "mariadb" ? target.settings.database : "")
        : dialect === "sqlserver" ? "dbo"
        : dialect === "sqlite" ? "main"
        : "public",
      now: new Date(started).toISOString(),
      open: (work) => {
        if (!target) throw new HttpError(503, "database_not_configured", ctx.env.dbIssues.join(" "));
        return withGuardSession(target, work);
      },
      recent: async (windowSeconds, sameTable, operation, table) => ctx.tracer.recentAllowed(windowSeconds, sameTable, operation, table),
    });
  } catch (error) {
    const detail = error instanceof HttpError ? error.message : explainDbError(error);
    ctx.log.warn("guard.check_failed", { detail: detail.slice(0, 300) });
    const reason = `Guard could not complete the check, so it denies the write. ${detail}`.slice(0, 500);
    result = {
      allowed: false,
      needsApproval: false,
      code: "check_failed",
      reason,
      operation: "unknown",
      table: null,
      rowCount: null,
      violations: [{ guard_id: null, guard_name: null, rule_id: null, rule_title: null, code: "check_failed", message: reason }],
      rulesChecked: 0,
    };
  }
  const latency = Date.now() - started;
  const decisionId = ctx.tracer.write({
    kind: "guard.check",
    allowed: result.allowed,
    needs_approval: result.needsApproval,
    code: result.code,
    operation: result.operation,
    table: result.table,
    affected_rows: result.rowCount,
    rules_checked: result.rulesChecked,
    latency_ms: latency,
  });
  ctx.log.info("guard.decided", { allowed: result.allowed, code: result.code, operation: result.operation, table: result.table, ms: latency });
  return {
    allowed: result.allowed,
    needs_approval: result.needsApproval,
    verdict: result.needsApproval ? "needs_approval" : result.allowed ? "allow" : "deny",
    decision_id: decisionId,
    code: result.code,
    reason: result.reason,
    operation: result.operation,
    table: result.table,
    affected_rows: result.rowCount,
    violations: result.violations,
    rules_checked: result.rulesChecked,
    latency_ms: latency,
  };
}
