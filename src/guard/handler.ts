// POST /check-sql: is this proposed statement (a write, DDL, grant or routine) allowed by the configured guards?
// Deterministic. No model is called, even when USER_LLM_KEY is set. Preflight is
// always READ ONLY. When a covering guard sets execute_on_allow, an allow verdict
// then runs the approved DML in a separate write transaction.
import { randomUUID } from "node:crypto";
import { activeRules } from "../config/guards.ts";
import type { CoreContext } from "../context.ts";
import { HttpError } from "../http.ts";
import { captureRollbackIfNeeded, check, type Decision } from "./check.ts";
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
import { hashStatement, type ApprovalSnapshot } from "./approval.ts";
import { stampArtifact } from "./rollback/meta.ts";
import { dialectOf, explainDbError, withGuardSession } from "./session.ts";
import { executeApprovedWrite, executeOnAllowFor } from "./execute.ts";
import { markRollbackExecution } from "./rollback/store.ts";
import { resolveGuardTenant, type GuardTenantInput } from "./tenant.ts";

const MAX_SQL_CHARS = 200_000;
const MAX_PARAMS = 5_000;
export const CHECK_MAX_BODY_BYTES = 1_048_576;

export type CheckRequest = { sql: string; params: unknown[]; decisionId: string | null };

export type GuardCallContext = {
  tenant?: GuardTenantInput;
  actorId?: string | null;
};

export function parseCheckRequest(raw: Record<string, unknown>): CheckRequest {
  const sql = typeof raw.sql === "string" ? raw.sql : "";
  if (!sql.trim()) throw new HttpError(400, "missing_sql", "Missing \"sql\": the statement the agent wants to run.");
  if (sql.length > MAX_SQL_CHARS) throw new HttpError(413, "sql_too_large", `The SQL is longer than ${MAX_SQL_CHARS} characters.`);
  if (raw.params !== undefined && raw.params !== null && !Array.isArray(raw.params)) {
    throw new HttpError(400, "invalid_params", "\"params\" must be an array.");
  }
  const params = (raw.params as unknown[] | undefined | null) ?? [];
  if (params.length > MAX_PARAMS) throw new HttpError(413, "too_many_params", `At most ${MAX_PARAMS} parameters.`);
  const decisionId = typeof raw.decision_id === "string" && raw.decision_id.trim() ? raw.decision_id.trim() : null;
  return { sql, params, decisionId };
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
  expected_row_count?: number | null;
  actual_row_count?: number | null;
  executed: boolean;
  affected_row_count?: number;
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

export async function checkSql(ctx: CoreContext, request: CheckRequest, call: GuardCallContext = {}): Promise<CheckResponse> {
  const started = Date.now();
  const decisionId = randomUUID();
  const rules = activeRules(ctx.config.guards);
  const target = ctx.target;
  const dialect = target ? dialectOf(target.settings.engine) : "postgres";
  const tenant = resolveGuardTenant(ctx.config.tenantTemplate, call.tenant);
  if (!tenant.ok) {
    return {
      allowed: false,
      needs_approval: false,
      verdict: "deny",
      decision_id: decisionId,
      code: tenant.code,
      reason: tenant.reason,
      operation: "unknown",
      table: null,
      affected_rows: null,
      executed: false,
      violations: [{ guard_id: null, guard_name: null, rule_id: null, rule_title: null, code: tenant.code, message: tenant.reason }],
      rules_checked: 0,
      latency_ms: Date.now() - started,
    };
  }
  const rollbackCfg = ctx.config.rollback;
  const rollbackRoot = resolveRollbackRoot(ctx.env.dataDir, rollbackCfg.dir);
  maybeAutoPrune(rollbackRoot, rollbackCfg);

  let claimed: ApprovalSnapshot | null = null;
  if (request.decisionId) {
    claimed = ctx.approvals.take(request.decisionId);
    if (!claimed) {
      const reason = "That decision_id is unknown, expired, or already redeemed. Ask for a new approval.";
      return {
        allowed: false,
        needs_approval: false,
        verdict: "deny",
        decision_id: decisionId,
        code: "approval_unknown",
        reason,
        operation: "unknown",
        table: null,
        affected_rows: null,
        executed: false,
        violations: [{ guard_id: null, guard_name: null, rule_id: null, rule_title: null, code: "approval_unknown", message: reason }],
        rules_checked: 0,
        latency_ms: Date.now() - started,
      };
    }
  }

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
      tenant: tenant.scope,
      actions: ctx.tracer.actions,
      actorId: call.actorId ?? null,
      tenantKey: tenant.tenantKey,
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

  if (claimed) {
    const snapshot = claimed;
    if (snapshot.statementHash !== hashStatement(request.sql, request.params)) {
      result = denyRollback(result, "approval_state_drift", "The statement or parameters changed since the approval was requested.");
    } else if (result.allowed || result.needsApproval) {
      const rowCount = result.rowCount ?? 0;
      const pksHash = result.pksHash ?? null;
      if (rowCount !== snapshot.rowCount || pksHash !== snapshot.pksHash) {
        result = denyRollback(result, "approval_state_drift", "The rows this write would touch changed since the approval was requested.");
      } else {
        result = {
          ...result,
          allowed: true,
          needsApproval: false,
          code: "allowed",
          reason: "The approved write still matches the rows that were reviewed.",
          violations: [],
        };
      }
    }
  } else if (result.needsApproval) {
    ctx.approvals.save(decisionId, {
      statementHash: hashStatement(request.sql, request.params),
      rowCount: result.rowCount ?? 0,
      pksHash: result.pksHash ?? null,
      createdAt: Date.now(),
    });
  }

  if (claimed && result.allowed && !result.rollback) {
    try {
      result = await captureRollbackIfNeeded({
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
        tenant: tenant.scope,
        actions: ctx.tracer.actions,
        actorId: call.actorId ?? null,
        tenantKey: tenant.tenantKey,
      }, result);
    } catch (error) {
      const detail = error instanceof HttpError ? error.message : explainDbError(error);
      result = denyRollback(
        result,
        "rollback_capture_failed",
        `Guard could not prepare rollback SQL, so it denies the write. ${detail}`.slice(0, 500),
      );
    }
  }

  const statementHash = hashStatement(request.sql, request.params);
  let rollbackMeta: CheckResponse["rollback"];
  if (result.rollback?.status === "plan_disabled") {
    rollbackMeta = { status: "plan_disabled" };
  } else if (result.rollback?.status === "ready" && result.allowed) {
    const prepared = result.rollback;
    const artifact = stampArtifact(prepared.artifact, {
      statementHash,
      expectedRowCount: result.rowCount ?? prepared.artifact.rowCount,
      pksHash: result.pksHash ?? null,
      tenant: tenant.tenantKey,
      actor: call.actorId ?? null,
      scope: prepared.artifact.scope,
    });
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
        statementHash,
        expectedRowCount: result.rowCount ?? artifact.rowCount,
        pksHash: result.pksHash ?? null,
        tenant: tenant.tenantKey,
        actor: call.actorId ?? null,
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
          statementHash,
          expectedRowCount: result.rowCount ?? artifact.rowCount,
          pksHash: result.pksHash ?? null,
          tenant: tenant.tenantKey,
          actor: call.actorId ?? null,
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

  let executed = false;
  let affectedRowCount: number | undefined;
  let actualRowCount: number | undefined;
  if (result.allowed && target && executeOnAllowFor(rules, dialect, result.operation, result.table)) {
    const outcome = await executeApprovedWrite(target, {
      sql: request.sql,
      params: request.params,
      expected: result.rowCount ?? 0,
      dialect,
    });
    if (outcome.ok) {
      executed = true;
      affectedRowCount = outcome.affected;
      if (rollbackMeta?.stored) markRollbackExecution(rollbackRoot, decisionId, "executed");
    } else {
      actualRowCount = outcome.actual_row_count;
      result = denyRollback(result, outcome.code, outcome.reason);
      if (rollbackMeta?.stored) markRollbackExecution(rollbackRoot, decisionId, "not_applied");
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
    tenant: tenant.tenantKey,
    actor: call.actorId ?? null,
    sums: result.actionSums,
    executed,
    ...(affectedRowCount !== undefined ? { affected_row_count: affectedRowCount } : {}),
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
    ...(result.allowed || result.code === "execution_row_count_mismatch" ? { expected_row_count: result.rowCount ?? 0 } : {}),
    ...(actualRowCount !== undefined ? { actual_row_count: actualRowCount } : {}),
    executed,
    ...(executed && affectedRowCount !== undefined ? { affected_row_count: affectedRowCount } : {}),
    violations: result.violations,
    rules_checked: result.rulesChecked,
    latency_ms: latency,
    ...(rollbackMeta ? { rollback: rollbackMeta } : {}),
    ...(result.cascadeTables?.length ? { cascade_tables: result.cascadeTables } : {}),
  };
}
