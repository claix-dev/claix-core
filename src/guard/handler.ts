// POST /check-sql: is this proposed statement (a write, DDL, grant or routine) allowed by the configured guards?
// Deterministic. No model is called, even when USER_LLM_KEY is set. Preflight is
// always READ ONLY. When a covering guard sets execute_on_allow, an allow verdict
// then runs the approved DML in a separate write transaction. Managed DDL with
// execute_on_allow runs on resolveDdlTarget() after the READ ONLY preflight.
import { randomUUID } from "node:crypto";
import { activeRules } from "../config/guards.ts";
import type { CoreContext } from "../context.ts";
import type { DbSettings } from "../env.ts";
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
import { guardRevision, hashStatement, type ApprovalRecord } from "./approval.ts";
import { stampArtifact } from "./rollback/meta.ts";
import { describeDbError, dialectOf, withGuardSession } from "./session.ts";
import { executeApprovedWrite, executeOnAllowFor } from "./execute.ts";
import { executeApprovedDdl } from "./execute-ddl.ts";
import { isManagedDdl } from "./statements.ts";
import { invalidateCatalogTarget } from "../catalog/cache.ts";
import { sealCatalogWitness } from "./rollback/store.ts";
import { captureByteLimit } from "./rollback/types.ts";
import { markRollbackExecution, recordTaskWrite } from "./rollback/store.ts";
import { parseTaskId, resolveGuardTenant, tenantColumns, type GuardTenantInput } from "./tenant.ts";
import { collectPolicyUses, type PolicyUse } from "./ddl-policy.ts";
import type { CompiledScope } from "../retrieve/scope-rewrite.ts";
import { previewTraceMeta, retrieveMasksFor } from "./preview.ts";
import { lookupPreview, rememberPreview } from "./preview-bind.ts";
import { diffWitness, formatWitnessDrift } from "./witness.ts";
import type { MaskPreset } from "../retrieve/mask.ts";
import { bindIdentity, withBoundIdentity, type IdentityCall } from "../identity-bind.ts";
import { setRequestTenant } from "../request-scope.ts";
import type { IdentityContext } from "../identity.ts";
import { emitOtlpSpan } from "../telemetry/otlp.ts";

const MAX_SQL_CHARS = 200_000;
const MAX_PARAMS = 5_000;
export const CHECK_MAX_BODY_BYTES = 1_048_576;

function managedPolicyUses(ctx: CoreContext, scope: CompiledScope | null, schema: string): PolicyUse[] {
  const tenantCols: { routeId: string; schema: string; table: string; column: string }[] = [];
  if (scope) {
    for (const route of ctx.config.routes) {
      for (const table of route.tables) {
        const qualified = table.name.includes(".") ? table.name : `${schema}.${table.name}`;
        const dot = qualified.indexOf(".");
        const tableSchema = qualified.slice(0, dot);
        const tableName = qualified.slice(dot + 1);
        for (const column of tenantColumns(scope, tableSchema, tableName)) {
          tenantCols.push({ routeId: route.name, schema: tableSchema, table: tableName, column });
        }
      }
    }
  }
  return collectPolicyUses({
    defaultSchema: schema,
    routes: ctx.config.routes.map((route) => ({
      name: route.name,
      tables: route.tables.map((table) => ({ name: table.name, columns: table.columns.map((column) => column.name) })),
    })),
    guards: ctx.config.guards.filter((guard) => guard.enabled).map((guard) => ({
      name: guard.name,
      rules: guard.rules.map((stored) => ({
        applies_to: stored.rule.applies_to,
        deny_when: stored.rule.deny_when,
        needs_approval_when: stored.rule.needs_approval_when,
      })),
    })),
    tenantColumns: tenantCols,
  });
}

export type CheckRequest = {
  sql: string;
  params: unknown[];
  decisionId: string | null;
  dryRun?: boolean;
  expectedWitness?: string | null;
  previewId?: string | null;
  taskId?: string | null;
};

export type GuardCallContext = {
  tenant?: GuardTenantInput;
  actorId?: string | null;
  taskId?: string | null;
  identity?: IdentityCall;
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
  if (raw.dry_run !== undefined && raw.dry_run !== null && typeof raw.dry_run !== "boolean") {
    throw new HttpError(400, "invalid_dry_run", "\"dry_run\" must be a boolean.");
  }
  const dryRun = raw.dry_run === true;
  if (dryRun && decisionId) {
    throw new HttpError(400, "dry_run_decision_conflict", "dry_run cannot be combined with decision_id. Preview the write, or redeem the approval, not both.");
  }
  if (raw.expected_witness !== undefined && raw.expected_witness !== null) {
    if (typeof raw.expected_witness !== "string" || !/^sha256:[0-9a-f]{64}$/.test(raw.expected_witness.trim())) {
      throw new HttpError(400, "invalid_expected_witness", "\"expected_witness\" must be a sha256: hex digest.");
    }
  }
  const expectedWitness = typeof raw.expected_witness === "string" ? raw.expected_witness.trim() : null;
  const previewId = typeof raw.preview_id === "string" && raw.preview_id.trim() ? raw.preview_id.trim() : null;
  let taskId: string | null = null;
  if (raw.task_id !== undefined && raw.task_id !== null) {
    if (typeof raw.task_id !== "string") throw new HttpError(400, "invalid_task_id", "\"task_id\" must be a string.");
    const parsed = parseTaskId(raw.task_id);
    if (parsed === "invalid") throw new HttpError(400, "invalid_task_id", "\"task_id\" is not a valid task id.");
    taskId = parsed;
  }
  return { sql, params, decisionId, dryRun, expectedWitness, previewId, taskId };
}

export type CheckResponse = {
  allowed: boolean;
  needs_approval: boolean;
  verdict: "allow" | "deny" | "needs_approval";
  decision_id: string | null;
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
  /** Present on needs_approval: a person must approve decision_id before the agent can redeem it. */
  approval?: { status: "pending"; expires_in_seconds: number };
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
  plan_summary?: { scan_type: string; index_used: string | null; estimated_rows: number | null; total_cost: number | null };
  dry_run?: boolean;
  changes_preview?: import("./preview.ts").ChangesPreview;
  state_witness?: string | null;
  post_state_witness?: string | null;
  rollback_fidelity?: "full" | "schema_only";
  rollback_id?: string;
  task_id?: string | null;
  non_transactional_ddl?: boolean;
  warnings?: string[];
  preview_id?: string | null;
  witness_drift?: { pk: string; column: string }[];
};

const APPROVAL_MESSAGES = {
  approval_unknown: "That decision_id is unknown, expired, or already redeemed. Ask for a new approval.",
  approval_pending: "That decision_id is still waiting for a person to approve it. An operator approves it with POST /approvals/:id/approve; the agent cannot.",
  approval_rejected: "A person rejected that decision_id. Do not run the write.",
  approval_task_reverted: "That task was already rolled back. Ask for a new approval.",
} as const;

function ruleIdsOf(result: Decision): string[] {
  return [...new Set(result.violations.map((violation) => violation.rule_id).filter((id): id is string => typeof id === "string"))].sort();
}

function retrieveMaskMap(ctx: CoreContext): Record<string, Record<string, MaskPreset>> {
  const tables = new Set<string>();
  for (const route of ctx.config.routes) {
    for (const table of route.tables) tables.add(table.name);
  }
  const out: Record<string, Record<string, MaskPreset>> = {};
  for (const table of tables) {
    const masks = retrieveMasksFor(ctx.config.routes, table);
    if (Object.keys(masks).length === 0) continue;
    out[table.toLowerCase()] = masks;
    const bare = table.split(".").pop();
    if (bare) out[bare.toLowerCase()] = { ...(out[bare.toLowerCase()] ?? {}), ...masks };
  }
  return out;
}

function targetKeyOf(settings: DbSettings): string {
  return settings.engine === "sqlite"
    ? `sqlite:${settings.path}`
    : `${settings.engine}:${settings.host}:${settings.port}/${settings.database}@${settings.user}`;
}

function safeJson(value: unknown): string {
  try {
    return JSON.stringify(value) ?? "null";
  } catch {
    return "null";
  }
}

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
  const identity = bindIdentity(ctx, call.identity);
  return withBoundIdentity(ctx, identity, null, () => checkSqlBound(ctx, request, call, identity));
}

async function checkSqlBound(ctx: CoreContext, request: CheckRequest, call: GuardCallContext, identity: IdentityContext): Promise<CheckResponse> {
  const started = Date.now();
  const decisionId = randomUUID();
  const dryRun = request.dryRun === true;
  const rules = activeRules(ctx.config.guards);
  const target = ctx.target;
  const dialect = target ? dialectOf(target.settings.engine) : "postgres";
  const tenant = resolveGuardTenant(ctx.config.tenantTemplate, call.tenant, { requireTenant: ctx.env.requireTenant });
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
  setRequestTenant(identity.tenant ?? tenant.tenantKey);
  const rollbackCfg = ctx.config.rollback;
  const rollbackRoot = resolveRollbackRoot(ctx.env.dataDir, rollbackCfg.dir);
  maybeAutoPrune(rollbackRoot, rollbackCfg);

  const revision = guardRevision(rules);
  const earlyDeny = (code: string, reason: string): CheckResponse => ({
    allowed: false,
    needs_approval: false,
    verdict: "deny",
    decision_id: decisionId,
    code,
    reason,
    operation: "unknown",
    table: null,
    affected_rows: null,
    executed: false,
    violations: [{ guard_id: null, guard_name: null, rule_id: null, rule_title: null, code, message: reason }],
    rules_checked: 0,
    latency_ms: Date.now() - started,
  });

  let approvalMeta: CheckResponse["approval"];
  let claimed: ApprovalRecord | null = null;
  if (request.decisionId) {
    // The agent cannot approve its own write: the record has to be moved to
    // `approved` by the operator (POST /approvals/:id/approve, CLAIX_ADMIN_KEY)
    // and then it can be redeemed once, by the same tenant and actor, under the
    // same guard revision.
    const found = ctx.approvals.lookupForRedeem(request.decisionId);
    if (!found.ok) return earlyDeny(found.code, APPROVAL_MESSAGES[found.code]);
    const record = found.record;
    if (record.tenantKey !== tenant.tenantKey) return earlyDeny("approval_tenant_mismatch", "That approval was granted to a different tenant.");
    if ((record.actorId ?? null) !== (call.actorId ?? null)) return earlyDeny("approval_actor_mismatch", "That approval was granted to a different actor.");
    if (record.principalId && record.principalId !== (identity.principalId ?? null)) {
      return earlyDeny("approval_principal_mismatch", "That approval was granted to a different principal.");
    }
    if (record.taskId) {
      const { resolveRollbackRoot, taskHasApplied } = await import("./rollback/store.ts");
      const root = resolveRollbackRoot(ctx.env.dataDir, ctx.config.rollback.dir);
      if (taskHasApplied(root, record.taskId, record.tenantKey)) {
        return earlyDeny("approval_task_reverted", "That task was already rolled back. Ask for a new approval.");
      }
    }
    if (record.revision !== revision) return earlyDeny("approval_revision_changed", "The guards changed since the approval was requested. Ask for a new approval.");
    claimed = ctx.approvals.redeem(request.decisionId);
    if (!claimed) return earlyDeny("approval_unknown", APPROVAL_MESSAGES.approval_unknown);
  }

  let result: Decision | undefined;
  let traced = false;
  try {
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
      taskId: call.taskId ?? request.taskId ?? null,
      principalId: identity.principalId,
      agentId: identity.agentId,
      identityClaims: identity.claims,
      targetKey: target ? targetKeyOf(target.settings) : undefined,
      retrieveMasks: retrieveMaskMap(ctx),
      skipRollbackCapture: !dryRun && !!target && rules.some((rule) => rule.executeOnAllow === true),
      policyUses: managedPolicyUses(
        ctx,
        tenant.scope,
        target?.settings.schema
          ?? (dialect === "sqlserver" ? "dbo" : dialect === "sqlite" ? "main" : dialect === "mysql" ? "" : "public"),
      ),
      rlsBridge: Boolean(ctx.config.rlsBridge),
      catalog: ctx.ddlTarget ? {
        engine: ctx.ddlTarget.settings.engine,
        principalId: identity.principalId,
        primaryDatabase: target?.settings.engine === "sqlite" ? "main" : target?.settings.database ?? "",
        database: ctx.ddlTarget.settings.engine === "sqlite" ? "main" : ctx.ddlTarget.settings.database,
        requireSharedCatalog: Boolean(
          target
          && target.settings.engine !== "sqlite"
          && ctx.ddlTarget.settings.engine !== "sqlite"
          && (target.settings.host !== ctx.ddlTarget.settings.host || target.settings.port !== ctx.ddlTarget.settings.port),
        ),
        identityCache: ctx.ddlIdentityCache,
        identityCacheKey: target && target.settings.engine !== "sqlite" && ctx.ddlTarget.settings.engine !== "sqlite"
          ? `${target.settings.host}:${target.settings.port}/${target.settings.database}|${ctx.ddlTarget.settings.host}:${ctx.ddlTarget.settings.port}/${ctx.ddlTarget.settings.database}`
          : "",
        openPrimary: target ? (work) => withGuardSession(target, async (session) => {
          if (!session.catalogRead) throw new Error("catalog");
          return work((sql, params = []) => session.catalogRead!(sql, params));
        }) : undefined,
        open: (work) => withGuardSession(ctx.ddlTarget!, async (session) => {
          if (!session.catalogRead) throw new Error("catalog");
          return work((sql, params = []) => session.catalogRead!(sql, params));
        }, { skipRls: true }),
      } : undefined,
    });
  } catch (error) {
    // Raw database text can carry data from any table the statement reads
    // (a subquery can surface a value in a cast error). It goes to the server
    // log under the decision id; the caller only gets a fixed message.
    const detail = error instanceof HttpError ? error.message : describeDbError(error).detail;
    ctx.log.warn("guard.check_failed", { decision_id: decisionId, detail: detail.slice(0, 300) });
    const reason = error instanceof HttpError
      ? `Guard could not complete the check, so it denies the write. ${error.message}`.slice(0, 500)
      : "Guard could not complete the check, so it denies the write. The database rejected the statement or the check; the detail is in the server log.";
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
  if (!result) throw new Error("Guard produced no decision.");

  if (claimed) {
    const snapshot = claimed;
    if (snapshot.statementHash !== hashStatement(request.sql, request.params)) {
      result = denyRollback(result, "approval_state_drift", "The statement or parameters changed since the approval was requested.");
    } else if (result.allowed || result.needsApproval) {
      const rowCount = result.rowCount ?? 0;
      const pksHash = result.pksHash ?? null;
      const ruleIds = ruleIdsOf(result);
      if (rowCount !== snapshot.rowCount || pksHash !== snapshot.pksHash) {
        result = denyRollback(result, "approval_state_drift", "The rows this write would touch changed since the approval was requested.");
      } else if ((snapshot.stateWitness ?? null) && (result.stateWitness ?? null) !== snapshot.stateWitness) {
        if (result.catalogWitness) {
          result = denyRollback(result, "schema_state_drift", "The catalog changed since the approval was requested.");
        } else {
          const detail = snapshot.witness && result.witness ? formatWitnessDrift(diffWitness(snapshot.witness, result.witness)) : "the scoped state witness no longer matches";
          result = denyRollback(result, "approval_state_drift", `The rows this write would touch changed since the approval was requested (${detail}).`);
        }
      } else if (result.needsApproval && ruleIds.join("\n") !== snapshot.ruleIds.join("\n")) {
        result = denyRollback(result, "approval_state_drift", "A different rule asks for approval now than when the approval was requested.");
      } else if (pksHash === null && rowCount > 0 && result.operation !== "insert") {
        result = denyRollback(result, "approval_unverifiable", "Guard cannot pin the affected rows (no primary key, or too many rows), so an approval cannot be bound to them.");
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
  } else if (result.needsApproval && !dryRun) {
    const queued = ctx.approvals.create(decisionId, {
      statementHash: hashStatement(request.sql, request.params),
      rowCount: result.rowCount ?? 0,
      pksHash: result.pksHash ?? null,
      createdAt: Date.now(),
      tenantKey: tenant.tenantKey,
      actorId: call.actorId ?? null,
      principalId: identity.principalId,
      agentId: identity.agentId,
      revision,
      ruleIds: ruleIdsOf(result),
      operation: result.operation,
      table: result.table,
      reason: result.reason,
      sql: request.sql,
      params: safeJson(request.params),
      preview: result.changesPreview ?? null,
      stateWitness: result.stateWitness ?? null,
      witness: result.witness ?? null,
      taskId: call.taskId ?? request.taskId ?? null,
    });
    if (!queued) {
      result = denyRollback(result, "approval_queue_full", "Too many approvals are waiting for a person. Ask the operator to review them, then retry.");
    } else {
      approvalMeta = { status: "pending", expires_in_seconds: 3600 };
    }
  }

  const executeTarget = isManagedDdl(result.operation) ? (ctx.ddlTarget ?? target) : target;
  const executeAfterCheck = !dryRun && result.allowed && !!executeTarget && executeOnAllowFor(rules, dialect, result.operation, result.table);
  if (result.allowed && !result.rollback && !dryRun && !executeAfterCheck) {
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
        taskId: call.taskId ?? request.taskId ?? null,
        principalId: identity.principalId,
        agentId: identity.agentId,
        identityClaims: identity.claims,
      }, result);
    } catch (error) {
      const detail = error instanceof HttpError ? error.message : describeDbError(error).detail;
      ctx.log.warn("guard.rollback_capture_failed", { decision_id: decisionId, detail: detail.slice(0, 300) });
      result = denyRollback(
        result,
        "rollback_capture_failed",
        `Guard could not prepare rollback SQL, so it denies the write.${error instanceof HttpError ? ` ${error.message}` : " The detail is in the server log."}`.slice(0, 500),
      );
    }
  }

  const statementHash = hashStatement(request.sql, request.params);
  let expectedWitness = request.expectedWitness ?? null;
  if (request.previewId) {
    const preview = lookupPreview(request.previewId);
    if (!preview || preview.statementHash !== statementHash) {
      result = denyRollback(result, "preview_state_drift", "That preview_id is unknown, expired, or bound to a different statement.");
    } else {
      expectedWitness = preview.witness.hash;
    }
  }
  if (expectedWitness && (result.allowed || result.needsApproval) && (result.stateWitness ?? null) !== expectedWitness) {
    if (result.catalogWitness) {
      result = denyRollback(result, "schema_state_drift", "The catalog changed since the witness was issued.");
    } else {
      const preview = request.previewId ? lookupPreview(request.previewId) : null;
      const detail = preview && result.witness ? formatWitnessDrift(diffWitness(preview.witness, result.witness)) : "the scoped state witness no longer matches";
      result = denyRollback(result, "preview_state_drift", `The previewed rows changed before this call (${detail}).`);
    }
  }
  const willExecute = !dryRun && result.allowed && !!executeTarget && executeOnAllowFor(rules, dialect, result.operation, result.table);
  let rollbackMeta: CheckResponse["rollback"];
  if (dryRun) {
    rollbackMeta = undefined;
  } else if (result.rollback?.status === "plan_disabled") {
    rollbackMeta = { status: "plan_disabled" };
  } else if (!willExecute && result.rollback?.status === "ready" && result.allowed) {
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
        const record = await saveRollback({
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
          tenantId: prepared.artifact.tenantId ?? null,
          actor: call.actorId ?? null,
          principal: identity.principalId,
          agent: identity.agentId,
          claims: identity.claims,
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
        ctx.log.warn("guard.rollback_save_failed", { decision_id: decisionId, detail: detail.slice(0, 300) });
        result = denyRollback(
          result,
          "rollback_capture_failed",
          "Guard captured rollback SQL but could not save it, so it denies the write. The detail is in the server log.",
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
  let postStateWitness: string | null = null;
  let rollbackFidelity: "full" | "schema_only" | undefined;
  if (willExecute && executeTarget && result && isManagedDdl(result.operation)) {
    const decided = result;
    const lockTimeoutMs = Math.min(...rules.filter((rule) => rule.operation === decided.operation && rule.lockTimeoutMs).map((rule) => rule.lockTimeoutMs as number), 3000);
    const allowLossy = rules.filter((rule) => rule.operation === decided.operation).every((rule) => rule.allowLossy === true)
      && rules.some((rule) => rule.operation === decided.operation && rule.allowLossy === true);
    const rollbackOn = Boolean(decided.rollback?.status === "ready" || rules.some((rule) => rule.operation === decided.operation && rule.rollbackMaxRows !== undefined));
    const outcome = await executeApprovedDdl(executeTarget, {
      sql: request.sql,
      dialect,
      engine: executeTarget.settings.engine,
      defaultSchema: executeTarget.settings.schema
        ?? (dialect === "sqlserver" ? "dbo" : dialect === "sqlite" ? "main" : dialect === "mysql" ? "" : "public"),
      principalId: identity.principalId,
      expectedWitness: expectedWitness ?? result.stateWitness ?? null,
      lockTimeoutMs: Number.isFinite(lockTimeoutMs) ? lockTimeoutMs : 3000,
      rollback: rollbackOn && rollbackCfg.enabled,
      allowLossy,
      maxCaptureBytes: captureByteLimit(rollbackCfg.maxCaptureBytes),
      persist: async (artifact, capturedAt) => {
        const stamped = stampArtifact(artifact, {
          statementHash,
          expectedRowCount: artifact.rowCount,
          pksHash: null,
          tenant: tenant.tenantKey,
          actor: call.actorId ?? null,
          scope: artifact.scope,
        });
        const record = await saveRollback({
          root: rollbackRoot,
          decisionId,
          capturedAt,
          operation: decided.operation,
          table: decided.table,
          dialect,
          artifact: stamped,
          statementHash,
          expectedRowCount: stamped.rowCount,
          tenant: tenant.tenantKey,
          tenantId: stamped.tenantId ?? null,
          actor: call.actorId ?? null,
          principal: identity.principalId,
          agent: identity.agentId,
          claims: identity.claims,
        });
        rollbackMeta = {
          status: "ready",
          id: record.id,
          path: record.relativePath,
          scope: record.scope,
          rows: record.rowCount,
          bytes: record.bytes,
          stored: true,
          pushed: false,
        };
        if (executeTarget.settings.engine === "mysql" || executeTarget.settings.engine === "mariadb") {
          markRollbackExecution(rollbackRoot, decisionId, "pending");
        }
      },
    });
    if (outcome.ok) {
      executed = true;
      postStateWitness = outcome.postCatalogWitness;
      rollbackFidelity = outcome.rollbackFidelity;
      if (rollbackMeta?.stored) {
        if (outcome.postCatalogWitness) sealCatalogWitness(rollbackRoot, decisionId, outcome.postCatalogWitness);
        markRollbackExecution(rollbackRoot, decisionId, "executed");
      }
      invalidateCatalogTarget(executeTarget);
      if (target && target !== executeTarget) invalidateCatalogTarget(target);
    } else {
      ctx.log.warn("guard.execute_failed", { decision_id: decisionId, code: outcome.code, detail: outcome.detail?.slice(0, 300) });
      result = denyRollback(result, outcome.code, outcome.reason);
      if (rollbackMeta?.stored && outcome.applied === false) markRollbackExecution(rollbackRoot, decisionId, "not_applied");
    }
  } else if (willExecute && target) {
    const writeTarget = target;
    const outcome = await executeApprovedWrite(writeTarget, {
      sql: request.sql,
      params: request.params,
      expected: result.rowCount ?? 0,
      dialect,
      expectedWitness,
      persist: async (again) => {
        if (again.rollback?.status !== "ready") return;
        const prepared = again.rollback;
        const artifact = stampArtifact(prepared.artifact, {
          statementHash,
          expectedRowCount: again.rowCount ?? prepared.artifact.rowCount,
          pksHash: again.pksHash ?? null,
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
            operation: again.operation,
            table: again.table,
            statementHash,
            expectedRowCount: again.rowCount ?? artifact.rowCount,
            pksHash: again.pksHash ?? null,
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
              throw new Error("rollback_webhook_failed");
            }
          } else {
            pushed = true;
          }
        }
        if (shouldStoreRollback(mode)) {
          let record;
          try {
            record = await saveRollback({
              root: rollbackRoot,
              decisionId,
              capturedAt: prepared.capturedAt,
              operation: again.operation,
              table: again.table,
              dialect,
              artifact,
              statementHash,
              expectedRowCount: again.rowCount ?? artifact.rowCount,
              pksHash: again.pksHash ?? null,
              tenant: tenant.tenantKey,
              tenantId: prepared.artifact.tenantId ?? null,
              actor: call.actorId ?? null,
              principal: identity.principalId,
              agent: identity.agentId,
              claims: identity.claims,
            });
          } catch (error) {
            const detail = error instanceof Error ? error.message : "unknown";
            ctx.log.warn("guard.rollback_save_failed", { decision_id: decisionId, detail: detail.slice(0, 300) });
            throw new Error("rollback_capture_failed");
          }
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
        } else if (pushed) {
          rollbackMeta = {
            status: "ready",
            scope: artifact.scope,
            rows: artifact.rowCount,
            bytes: Buffer.byteLength(artifact.sql, "utf8"),
            stored: false,
            pushed: true,
          };
        }
      },
      // The write transaction re-runs this decision on the CAS rows first.
      verify: {
        input: {
          dialect,
          sql: request.sql,
          params: request.params,
          rules,
          unmatched: ctx.env.guardUnmatched,
          sessionSchema: writeTarget.settings.schema,
          now: new Date(started).toISOString(),
          open: (work) => withGuardSession(writeTarget, work),
          recent: async (windowSeconds, sameTable, operation, table) => ctx.tracer.recentAllowed(windowSeconds, sameTable, operation, table),
          rollback: { decisionId, defaults: rollbackCfg },
          tenant: tenant.scope,
          policyUses: managedPolicyUses(ctx, tenant.scope, writeTarget.settings.schema),
          actions: ctx.tracer.actions,
          decisionId,
          actorId: call.actorId ?? null,
          tenantKey: tenant.tenantKey,
          taskId: call.taskId ?? request.taskId ?? null,
          principalId: identity.principalId,
          agentId: identity.agentId,
          identityClaims: identity.claims,
        },
        decision: result,
        approvedRuleIds: claimed ? claimed.ruleIds : null,
      },
    });
    if (outcome.ok) {
      executed = true;
      affectedRowCount = outcome.affected;
      if (rollbackMeta?.stored) markRollbackExecution(rollbackRoot, decisionId, "executed");
    } else {
      // The detail can carry row values; it stays in the server log.
      ctx.log.warn("guard.execute_failed", { decision_id: decisionId, code: outcome.code, detail: outcome.detail?.slice(0, 300) });
      actualRowCount = outcome.actual_row_count;
      result = denyRollback(result, outcome.code, outcome.reason);
      // outcome_unknown: COMMIT may have landed, so the rollback stays usable.
      if (rollbackMeta?.stored && outcome.applied === false) markRollbackExecution(rollbackRoot, decisionId, "not_applied");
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
    task: call.taskId ?? request.taskId ?? null,
    principal: identity.principalId,
    agent: identity.agentId,
    sums: result.actionSums,
    executed,
    ...(affectedRowCount !== undefined ? { affected_row_count: affectedRowCount } : {}),
    ...(dryRun ? { dry_run: true } : {}),
    ...previewTraceMeta(result.changesPreview),
  }, decisionId);
  emitOtlpSpan({
    name: executed ? "claix.guard.execute" : "claix.guard.check",
    startMs: started,
    endMs: Date.now(),
    ok: result.allowed || result.needsApproval,
    attributes: {
      "db.system": target?.settings.engine ?? dialect,
      "claix.operation": result.operation,
      "claix.verdict": result.allowed ? "allow" : result.needsApproval ? "needs_approval" : "deny",
      "claix.code": result.code,
      "claix.task_id": call.taskId ?? request.taskId ?? null,
      "claix.tenant": tenant.tenantKey,
      "claix.principal_id": identity.principalId,
      "claix.agent_id": identity.agentId,
      "claix.expected_rows": result.rowCount,
      "claix.executed": executed,
      "claix.rollback_id": rollbackMeta?.id ?? null,
    },
  });
  traced = true;
  ctx.log.info("guard.decided", {
    allowed: result.allowed,
    code: result.code,
    operation: result.operation,
    table: result.table,
    ms: latency,
    rollback_pushed: rollbackMeta?.pushed === true,
  });
  const taskId = call.taskId ?? request.taskId ?? null;
  if (taskId && !dryRun && result.allowed && !(result.needsApproval && !executed)) {
    const applicable = executed && rollbackMeta?.stored === true;
    if (applicable || executed || (!executeAfterCheck && result.allowed)) {
      if (!(willExecute && !executed)) {
        recordTaskWrite(rollbackRoot, {
          taskId,
          decisionId,
          targetKey: target ? targetKeyOf(target.settings) : null,
          tenantKey: tenant.tenantKey,
          operation: result.operation,
          tableName: result.table,
          kind: applicable ? "artifact" : "gap",
          reason: applicable ? null : executed ? "executed_without_rollback" : "check_only_allow",
        });
      }
    }
  }
  return {
    allowed: result.allowed,
    needs_approval: result.needsApproval,
    verdict: result.needsApproval ? "needs_approval" : result.allowed ? "allow" : "deny",
    decision_id: dryRun && result.needsApproval ? null : decisionId,
    code: result.code,
    reason: result.reason,
    operation: result.operation,
    table: result.table,
    affected_rows: result.rowCount,
    ...(result.allowed || result.needsApproval || result.code === "execution_row_count_mismatch" ? { expected_row_count: result.rowCount ?? 0 } : {}),
    ...(actualRowCount !== undefined ? { actual_row_count: actualRowCount } : {}),
    executed,
    ...(executed && affectedRowCount !== undefined ? { affected_row_count: affectedRowCount } : {}),
    violations: result.violations,
    rules_checked: result.rulesChecked,
    latency_ms: latency,
    ...(rollbackMeta ? { rollback: rollbackMeta } : {}),
    ...(approvalMeta && result.needsApproval ? { approval: approvalMeta } : {}),
    ...(result.cascadeTables?.length ? { cascade_tables: result.cascadeTables } : {}),
    ...(result.planSummary ? { plan_summary: result.planSummary } : {}),
    ...(dryRun ? { dry_run: true } : {}),
    ...(result.changesPreview ? { changes_preview: result.changesPreview } : {}),
    ...(result.stateWitness ? { state_witness: result.stateWitness } : {}),
    ...(postStateWitness ? { post_state_witness: postStateWitness } : {}),
    ...(rollbackFidelity ? { rollback_fidelity: rollbackFidelity } : {}),
    ...(rollbackMeta?.id ? { rollback_id: rollbackMeta.id } : {}),
    ...(taskId ? { task_id: taskId } : {}),
    ...(result.nonTransactionalDdl ? { non_transactional_ddl: true } : {}),
    ...(result.warnings?.length ? { warnings: result.warnings } : {}),
    ...(dryRun && result.witness && result.stateWitness ? { preview_id: rememberPreview(statementHash, result.witness) } : {}),
  };
  } finally {
    // A reservation that never reached tracer.write would otherwise occupy the
    // sliding window until PENDING_TTL. settle is a no-op once write() kept or dropped it.
    if (!traced) ctx.tracer.actions.settle?.(decisionId, result?.allowed === true);
  }
}
