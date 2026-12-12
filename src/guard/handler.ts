// POST /check-sql: is this proposed statement (a write, DDL, grant or routine) allowed by the configured guards?
// Deterministic. No model is called, even when USER_LLM_KEY is set. Claix never
// executes the statement; it only reads the rows the statement would touch.
import { randomUUID } from "node:crypto";
import { activeRules } from "../config/guards.ts";
import type { CoreContext } from "../context.ts";
import { HttpError } from "../http.ts";
import { check, type Decision } from "./check.ts";
import {
  maybeAutoPrune,
  resolveRollbackRoot,
  saveRollback,
} from "./rollback/store.ts";
import {
  postRollbackWebhook,
  shouldPushRollback,
  shouldStoreRollback,
} from "./rollback/webhook.ts";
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
  rollback?: {
    status: "ready" | "plan_disabled";
    id?: string;
    path?: string;
    scope?: string;
    rows?: number;
    bytes?: number;
    stored?: boolean;
    pushed?: boolean;
  };
};

function denyRollback(result: Decision, code: string, reason: string): Decision {
  return {
    ...result,
    allowed: false,
    needsApproval: false,
    code,
    reason,
    rollback: undefined,
    violations: [{
      guard_id: null,
      guard_name: null,
      rule_id: null,
      rule_title: null,
      code,
      message: reason,
    }],
  };
}

export async function checkSql(ctx: CoreContext, request: CheckRequest): Promise<CheckResponse> {
  const started = Date.now();
  const decisionId = randomUUID();
  const rules = activeRules(ctx.config.guards);
  const target = ctx.target;
  const dialect = target ? dialectOf(target.settings.engine) : "postgres";
  const rollbackCfg = ctx.config.rollback;
  const rollbackRoot = resolveRollbackRoot(ctx.env.dataDir, rollbackCfg.dir);
  maybeAutoPrune(rollbackRoot, rollbackCfg);

  let result: Decision;
  try {
    result = await check({
      dialect,
      sql: request.sql,
      params: request.params,
      rules,
      unmatched: ctx.env.guardUnmatched,
      sessionSchema: target?.settings.schema
        ?? (dialect === "sqlserver" ? "dbo" : dialect === "sqlite" ? "main" : dialect === "mysql" ? "" : "public"),
      now: new Date(started).toISOString(),
      open: (work) => {
        if (!target) throw new HttpError(503, "database_not_configured", ctx.env.dbIssues.join(" "));
        return withGuardSession(target, work);
      },
      recent: async (windowSeconds, sameTable, operation, table) => ctx.tracer.recentAllowed(windowSeconds, sameTable, operation, table),
      rollback: { decisionId, defaults: rollbackCfg },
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

  let rollbackMeta: CheckResponse["rollback"];
  if (result.rollback?.status === "plan_disabled") {
    rollbackMeta = { status: "plan_disabled" };
  } else if (result.rollback?.status === "ready" && result.allowed) {
    const prepared = result.rollback;
    const artifact = prepared.artifact;
    const mode = rollbackCfg.webhook.mode;
    let pushed = false;

    if (shouldPushRollback(mode, rollbackCfg.webhook)) {
      const delivery = await postRollbackWebhook(rollbackCfg.webhook, {
        decisionId,
        artifact,
        capturedAt: prepared.capturedAt,
        expiresAt: prepared.expiresAt,
        dialect,
        operation: result.operation,
        table: result.table,
      });
      if (!delivery.ok) {
        ctx.log.warn("guard.rollback_webhook_failed", {
          reason: delivery.reason,
          status: delivery.status,
          detail: delivery.detail?.slice(0, 200),
        });
        if (mode === "push_only") {
          result = denyRollback(
            result,
            "rollback_webhook_failed",
            `Guard could not deliver rollback SQL to the webhook (${delivery.reason}), so it denies the write.`,
          );
        }
      } else {
        pushed = true;
      }
    }

    if (result.allowed && shouldStoreRollback(mode)) {
      try {
        const record = saveRollback({
          root: rollbackRoot,
          decisionId,
          capturedAt: prepared.capturedAt,
          operation: result.operation,
          table: result.table,
          dialect,
          artifact,
        });
        rollbackMeta = {
          status: "ready",
          id: record.id,
          path: record.relativePath,
          scope: record.scope,
          rows: record.rowCount,
          bytes: record.bytes,
          stored: true,
          pushed,
        };
      } catch (error) {
        const detail = error instanceof Error ? error.message : "unknown";
        ctx.log.warn("guard.rollback_save_failed", { detail: detail.slice(0, 300) });
        result = denyRollback(
          result,
          "rollback_capture_failed",
          `Guard captured rollback SQL but could not save it, so it denies the write. ${detail}`.slice(0, 500),
        );
      }
    } else if (result.allowed && pushed) {
      rollbackMeta = {
        status: "ready",
        scope: artifact.scope,
        rows: artifact.rowCount,
        bytes: Buffer.byteLength(artifact.sql, "utf8"),
        stored: false,
        pushed: true,
      };
    }
  }

  const latency = Date.now() - started;
  ctx.tracer.write({
    kind: "guard.check",
    allowed: result.allowed,
    needs_approval: result.needsApproval,
    code: result.code,
    operation: result.operation,
    table: result.table,
    affected_rows: result.rowCount,
    rules_checked: result.rulesChecked,
    latency_ms: latency,
  }, decisionId);
  ctx.log.info("guard.decided", {
    allowed: result.allowed,
    code: result.code,
    operation: result.operation,
    table: result.table,
    ms: latency,
    rollback_pushed: rollbackMeta?.pushed === true,
  });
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
    ...(rollbackMeta ? { rollback: rollbackMeta } : {}),
  };
}
