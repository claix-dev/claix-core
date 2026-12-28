// Safe rollback metadata and READ ONLY verify, shared by HTTP and the CLI.
import type { CoreContext } from "../../context.ts";
import { withGuardSession } from "../session.ts";
import { ensureRollbackIdentity } from "../../identity-bind.ts";
import { isDbPermissionError, DB_PERMISSION_DENIED } from "../execute.ts";
import {
  AmbiguousRollbackId,
  findRollback,
  maybeAutoPrune,
  readRollbackSql,
  resolveRollbackRoot,
  ROLLBACK_ID_PATTERN,
  type RollbackRecord,
} from "./store.ts";
import { isExpired } from "./age.ts";
import { probeInvariants, type FailedInvariant } from "./invariants.ts";
import { verifyRollbackPlan, type RollbackVerifyResult } from "./verify.ts";
import { isSchemaRollback, verifySchemaRollback } from "./schema.ts";

export type RollbackPublicStatus = "captured" | "not_applied" | "applied";

export type RollbackShowOk = {
  ok: true;
  id: string;
  decision_id: string;
  status: RollbackPublicStatus;
  table: string;
  operation: string;
  row_count: number;
  expected_row_count: number | null;
  created_at: string;
  expires_at: string | null;
  expired: boolean;
  applied_at: string | null;
  sql_available: boolean;
  sql: string | null;
  scope: string;
  rollback_fidelity: "full" | "schema_only" | null;
  pre_catalog_witness: string | null;
  post_catalog_witness: string | null;
  non_transactional_ddl: boolean;
  catalog_probes: unknown;
  affected_objects: unknown;
  relaxed_not_null_for_lossy_restore: boolean;
};

export type RollbackVerifyOk = {
  ok: true;
  id: string;
  decision_id: string;
  status: RollbackVerifyResult["status"] | "not_applied" | "applied" | "expired" | "invariant_drifted";
  drifted: (string | null)[][] | string[];
  rows: number;
  table: string;
  scope: string;
  code?: string;
  can_revert?: boolean;
  failed_invariants?: FailedInvariant[];
  rollback_fidelity?: "full" | "schema_only" | null;
  relaxed_not_null_for_lossy_restore?: boolean;
  warning?: string;
};

export type RollbackInspectFail = {
  ok: false;
  status: number;
  code: string;
  message: string;
  drifted?: string[];
};

function parseJson(raw: string | null): unknown {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return null;
  }
}

export function rollbackPublicStatus(record: RollbackRecord): RollbackPublicStatus {
  if (record.appliedAt) return "applied";
  if (record.executionStatus === "not_applied") return "not_applied";
  return "captured";
}

function lookup(ctx: CoreContext, rawId: string): { root: string; record: RollbackRecord } | RollbackInspectFail {
  const id = rawId.trim();
  if (!ROLLBACK_ID_PATTERN.test(id)) {
    return { ok: false, status: 400, code: "invalid_rollback_id", message: "A rollback id is the decision_id (UUID) or its 8-character short id." };
  }
  const root = resolveRollbackRoot(ctx.env.dataDir, ctx.config.rollback.dir);
  maybeAutoPrune(root, ctx.config.rollback);
  try {
    const record = findRollback(root, id, { prefix: false });
    if (!record) return { ok: false, status: 404, code: "rollback_not_found", message: `No rollback matches "${id}".` };
    if (record.integrity !== "ok") {
      return {
        ok: false,
        status: 409,
        code: "rollback_integrity_failed",
        message: record.integrity === "missing"
          ? "This rollback was stored without an integrity code."
          : "The stored rollback failed its integrity check.",
      };
    }
    return { root, record };
  } catch (error) {
    if (error instanceof AmbiguousRollbackId) {
      return { ok: false, status: 409, code: "ambiguous_rollback_id", message: `"${id}" matches more than one rollback. Use the full decision_id.` };
    }
    throw error;
  }
}

function oneLine(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).replace(/\s+/g, " ").slice(0, 300);
}

/** Metadata of a stored rollback. Inverse SQL is included when the archive is intact; connection secrets never are. */
export async function showRollback(ctx: CoreContext, rawId: string): Promise<RollbackShowOk | RollbackInspectFail> {
  const found = lookup(ctx, rawId);
  if ("ok" in found) return found;
  const { root, record } = found;
  let sql: string | null = null;
  if (record.integrity === "ok") {
    try {
      sql = await readRollbackSql(root, record);
    } catch {
      sql = null;
    }
  }
  return {
    ok: true,
    id: record.id,
    decision_id: record.decisionId,
    status: rollbackPublicStatus(record),
    table: record.tableName,
    operation: record.operation,
    row_count: record.rowCount,
    expected_row_count: record.expectedRowCount,
    created_at: record.createdAt,
    expires_at: record.expiresAt,
    expired: rollbackPublicStatus(record) === "captured" && isExpired(record.expiresAt),
    applied_at: record.appliedAt,
    sql_available: sql !== null,
    sql,
    scope: record.scope,
    rollback_fidelity: record.rollbackFidelity,
    pre_catalog_witness: record.preCatalogWitness,
    post_catalog_witness: record.postCatalogWitness,
    non_transactional_ddl: record.nonTransactionalDdl,
    catalog_probes: parseJson(record.catalogProbesJson),
    affected_objects: parseJson(record.affectedObjectsJson),
    relaxed_not_null_for_lossy_restore: record.relaxedNotNullForLossyRestore,
  };
}

/** Live READ ONLY verify. Same diagnosis as `claix rollback verify`. */
export async function verifyStoredRollback(ctx: CoreContext, rawId: string, options: { allowLossy?: boolean } = {}): Promise<RollbackVerifyOk | RollbackInspectFail> {
  const found = lookup(ctx, rawId);
  if ("ok" in found) return found;
  const { record } = found;
  return ensureRollbackIdentity(ctx, { principal: record.principal, agent: record.agent, claims: record.claims }, () => verifyStoredRollbackBound(ctx, record, options));
}

async function verifyStoredRollbackBound(ctx: CoreContext, record: import("./store.ts").RollbackRecord, options: { allowLossy?: boolean } = {}): Promise<RollbackVerifyOk | RollbackInspectFail> {
  if (isSchemaRollback(record)) {
    const schema = await verifySchemaRollback(ctx, record, options);
    if (!schema.ok) return schema;
    return {
      ok: true,
      id: schema.id,
      decision_id: schema.decision_id,
      status: schema.status,
      drifted: schema.drifted,
      rows: schema.rows,
      table: schema.table,
      scope: schema.scope,
      rollback_fidelity: schema.rollback_fidelity,
      relaxed_not_null_for_lossy_restore: schema.relaxed_not_null_for_lossy_restore,
      ...(schema.code ? { code: schema.code } : {}),
      ...(schema.can_revert !== undefined ? { can_revert: schema.can_revert } : {}),
      ...(schema.warning ? { warning: schema.warning } : {}),
    };
  }
  if (record.appliedAt) {
    return {
      ok: true,
      id: record.id,
      decision_id: record.decisionId,
      status: "applied",
      drifted: [],
      rows: record.rowCount,
      table: record.tableName,
      scope: record.scope,
    };
  }
  if (record.executionStatus === "not_applied") {
    return {
      ok: true,
      id: record.id,
      decision_id: record.decisionId,
      status: "not_applied",
      drifted: [],
      rows: record.rowCount,
      table: record.tableName,
      scope: record.scope,
    };
  }
  if (!record.probes) {
    return { ok: false, status: 400, code: "rollback_no_probes", message: `Rollback "${record.decisionId}" has no stored row probes to verify.` };
  }
  if (isExpired(record.expiresAt)) {
    return {
      ok: true,
      id: record.id,
      decision_id: record.decisionId,
      status: "expired",
      drifted: [],
      rows: record.rowCount,
      table: record.tableName,
      scope: record.scope,
      code: "rollback_expired",
      can_revert: false,
    };
  }
  if (!ctx.target) {
    return { ok: false, status: 503, code: "database_not_configured", message: ctx.env.dbIssues.join(" ") };
  }
  try {
    const result = await withGuardSession(ctx.target, async (session) => {
      const verified = await verifyRollbackPlan(session, record.probes!);
      if (verified.status !== "ready_to_revert" || !record.invariants?.length) return { verified, invariants: null };
      const invariants = await probeInvariants({
        session,
        plan: record.probes!,
        invariants: record.invariants,
        tenantId: record.tenantId,
      });
      return { verified, invariants };
    });
    if (result.invariants && !result.invariants.ok) {
      if (result.invariants.error) {
        return { ok: false, status: 500, code: "rollback_verify_failed", message: "Core could not read the live invariant probes." };
      }
      return {
        ok: true,
        id: record.id,
        decision_id: record.decisionId,
        status: "invariant_drifted",
        drifted: result.invariants.drifted,
        rows: result.verified.rows,
        table: record.tableName,
        scope: record.scope,
        code: "rollback_invariant_drifted",
        can_revert: false,
        failed_invariants: result.invariants.failed,
      };
    }
    return {
      ok: true,
      id: record.id,
      decision_id: record.decisionId,
      status: result.verified.status,
      drifted: result.verified.drifted,
      rows: result.verified.rows,
      table: record.tableName,
      scope: record.scope,
      can_revert: result.verified.status === "ready_to_revert",
    };
  } catch (error) {
    ctx.log.warn("rollback.verify_failed", { decision_id: record.decisionId, detail: oneLine(error) });
    if (isDbPermissionError(error)) {
      return { ok: false, status: 403, code: "db_permission_denied", message: DB_PERMISSION_DENIED };
    }
    return { ok: false, status: 500, code: "rollback_verify_failed", message: "Core could not read the live rows to verify the rollback." };
  }
}
