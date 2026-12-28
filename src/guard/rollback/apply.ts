// Apply a stored DML rollback after a READ ONLY verify. Structural scripts
// without probes stay copy/paste only.
import type { CoreContext } from "../../context.ts";
import { HttpError } from "../../http.ts";
import {
  type Target,
  withMysqlWrite,
  withPostgresApply,
  withSqliteWrite,
  withSqlServerWrite,
} from "../../db/target.ts";
import { dialectOf, withGuardSession } from "../session.ts";
import { isDbPermissionError, DB_PERMISSION_DENIED } from "../execute.ts";
import {
  AmbiguousRollbackId,
  claimRollbackApply,
  findRollback,
  markRollbackApplied,
  maybeAutoPrune,
  readRollbackSql,
  resolveRollbackRoot,
  ROLLBACK_ID_PATTERN,
  unclaimRollbackApply,
  type RollbackRecord,
} from "./store.ts";
import { applyMysqlRollback, mysqlPlanFromProbes } from "./mysql.ts";
import { RollbackApplyRefused, type RollbackVerifyPlan } from "./types.ts";
import { isExpired } from "./age.ts";
import { probeInvariants } from "./invariants.ts";
import { sessionSettingsFor } from "../../db/session-settings.ts";
import { currentRlsSetupSql } from "../../request-scope.ts";
import { ensureRollbackIdentity } from "../../identity-bind.ts";
import { emitOtlpSpan } from "../../telemetry/otlp.ts";
import { verifyRollbackPlan } from "./verify.ts";
import { isStructural } from "../statements.ts";
import { applySchemaRollback, isSchemaRollback, schemaArtifactSealed } from "./schema.ts";
import { splitApplyScript, splitInvariants } from "./apply-txn.ts";
import { mysqlSession, pgSession, sqliteSession, sqlServerSession, type Session } from "../session.ts";
import { pgParam } from "../../db/params.ts";

export type ApplyOk = {
  ok: true;
  decision_id: string;
  id: string;
  status: "applied";
  rows: number;
  scope?: string;
  rollback_fidelity?: "full" | "schema_only" | null;
  relaxed_not_null_for_lossy_restore?: boolean;
};

export type ApplyFail = {
  ok: false;
  status: number;
  code: string;
  message: string;
  drifted?: (string | null)[][] | string[];
  failed_invariants?: { name: string; pk: string }[];
  /** Raw database detail for server-side logs. Never send it to API callers. */
  detail?: string;
};

export type ApplyOptions = {
  requireAllowApply?: boolean;
  /** Accept a unique id prefix. Defaults to true only for the CLI (requireAllowApply: false). */
  allowPrefix?: boolean;
  /** When given, the record's tenant key must match. */
  tenant?: string | null;
  /** When given, the record's actor must match. */
  actor?: string | null;
  /** Schema rollback: allow inverse that discards rows written after the DDL. */
  allowLossy?: boolean;
};

// Each statement of the PostgreSQL script ends well inside the 15 s apply
// budget, so the server has finished (committed or rolled back) by the time
// a budget timeout is reported.
const PG_LOCK_TIMEOUT_MS = 1_500;
const PG_STATEMENT_TIMEOUT_MS = 4_000;
const SETTLE_MS = PG_LOCK_TIMEOUT_MS + PG_STATEMENT_TIMEOUT_MS + 5_000;

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Bounds every statement of the stored script inside its own transaction. */
export function postgresApplyScript(sql: string, setup: string[] = []): string {
  const marker = "\nBEGIN;\n";
  const at = sql.indexOf(marker);
  if (at < 0) {
    throw new RollbackApplyRefused("rollback_integrity_failed", "The stored PostgreSQL script has no transaction block.");
  }
  const head = sql.slice(0, at + marker.length);
  const local = setup.map((statement) => statement.endsWith(";") ? statement : `${statement};`).join("\n");
  return `${head}SET LOCAL lock_timeout = ${PG_LOCK_TIMEOUT_MS};\nSET LOCAL statement_timeout = ${PG_STATEMENT_TIMEOUT_MS};\n${
    local ? `${local}\n` : ""
  }${sql.slice(at + marker.length)}`;
}

type Attempt = { pgPid: number | null };

class InvariantDrifted extends RollbackApplyRefused {
  constructor(readonly drifted: string[], readonly failed: { name: string; pk: string }[]) {
    super("rollback_invariant_drifted", "A rollback invariant no longer holds.");
  }
}

async function assertInvariants(session: Session, record: RollbackRecord, which: "parent" | "sibling"): Promise<void> {
  if (!record.invariants?.length || !record.probes) return;
  const split = splitInvariants(record.invariants, record.probes.schema, record.probes.table);
  const list = which === "parent" ? split.parent : split.sibling;
  if (!list.length) return;
  const result = await probeInvariants({
    session,
    plan: record.probes,
    invariants: list,
    tenantId: record.tenantId,
  });
  if (!result.ok) {
    if (result.error) throw new RollbackApplyRefused("rollback_verify_failed", "Core could not read the live invariant probes.", 500);
    throw new InvariantDrifted(result.drifted, result.failed);
  }
}

async function runApplyScript(ctx: CoreContext, record: RollbackRecord, sql: string, attempt: Attempt): Promise<void> {
  const target = ctx.target;
  if (!target) throw new HttpError(503, "database_not_configured", ctx.env.dbIssues.join(" "));
  const dialect = record.dialect || dialectOf(target.settings.engine);
  const hasInvariants = !!record.invariants?.length;
  if (dialect === "postgres") {
    const script = postgresApplyScript(sql, [
      ...sessionSettingsFor("postgres", {
        schema: record.probes?.schema || target.settings.schema,
        scope: "local",
      }),
      ...currentRlsSetupSql(),
    ]);
    await withPostgresApply(target, async (client) => {
      const rows = await client.unsafe("SELECT pg_catalog.pg_backend_pid() AS pid") as Record<string, unknown>[];
      const pid = Number(rows?.[0]?.pid);
      attempt.pgPid = Number.isSafeInteger(pid) && pid > 0 ? pid : null;
      try {
        if (!hasInvariants) {
          await client.unsafe(script);
          return;
        }
        const parts = splitApplyScript("postgres", script);
        const session = pgSession(async (text, params) => {
          const result = await client.unsafe(text, params.map((value, i) => pgParam(value, i)));
          return Array.isArray(result) ? result as Record<string, unknown>[] : [];
        });
        await client.unsafe(parts.prelude);
        const schema = record.probes?.schema || "public";
        await client.unsafe(`SET LOCAL search_path = ${schema === "public" ? "public" : `"${schema.replaceAll('"', '""')}"`}, pg_temp`);
        await assertInvariants(session, record, "parent");
        await client.unsafe(parts.body);
        await client.unsafe(`SET LOCAL search_path = ${schema === "public" ? "public" : `"${schema.replaceAll('"', '""')}"`}, pg_temp`);
        await assertInvariants(session, record, "sibling");
        await client.unsafe(parts.finale);
      } catch (error) {
        await client.unsafe("ROLLBACK").catch(() => {});
        throw error;
      }
    });
    return;
  }
  if (dialect === "mysql") {
    const plan = mysqlPlanFromProbes(record.probes!);
    if (plan.rows.length !== record.rowCount) {
      throw new RollbackApplyRefused("rollback_integrity_failed", "The stored MySQL rollback plan does not match its record.");
    }
    await withMysqlWrite(target, async (conn) => {
      const session = mysqlSession(conn, target.settings.engine === "mysql" || target.settings.engine === "mariadb" ? target.settings.database : "");
      await applyMysqlRollback(conn, plan, hasInvariants ? {
        beforeDml: () => assertInvariants(session, record, "parent"),
        afterDml: () => assertInvariants(session, record, "sibling"),
      } : undefined);
    });
    return;
  }
  if (dialect === "sqlserver") {
    await withSqlServerWrite(target, async (conn) => {
      try {
        if (!hasInvariants) {
          await conn.exec(sql);
          return;
        }
        const parts = splitApplyScript("sqlserver", sql);
        const session = sqlServerSession(conn);
        if (parts.prelude.trim()) await conn.exec(parts.prelude);
        await assertInvariants(session, record, "parent");
        await conn.exec(parts.body);
        await assertInvariants(session, record, "sibling");
        await conn.exec(parts.finale);
      } catch (error) {
        await conn.query("IF @@TRANCOUNT <> 0 ROLLBACK TRANSACTION;").catch(() => {});
        throw error;
      }
    });
    return;
  }
  await withSqliteWrite(target, async (conn) => {
    try {
      if (!hasInvariants) {
        conn.exec(sql);
        return;
      }
      const parts = splitApplyScript("sqlite", sql);
      const session = sqliteSession(conn, target.settings.schema);
      conn.exec(parts.prelude);
      await assertInvariants(session, record, "parent");
      conn.exec(parts.body);
      await assertInvariants(session, record, "sibling");
      conn.exec(parts.finale);
    } catch (error) {
      try {
        conn.exec("ROLLBACK");
      } catch {
        // The script may already have rolled back.
      }
      throw error;
    }
  });
}

function errorCode(error: unknown): string {
  const code = (error as { code?: unknown })?.code;
  return typeof code === "string" ? code : "";
}

/** A SQL error returned by the server: the transaction it ran in did not commit. */
function serverRejected(error: unknown): boolean {
  if (error instanceof RollbackApplyRefused) return true;
  if (/^[0-9A-Z]{5}$/.test(errorCode(error))) return true;
  return typeof (error as { errno?: unknown })?.errno === "number" &&
    typeof (error as { sqlState?: unknown })?.sqlState === "string";
}

function busy(error: unknown): boolean {
  const code = errorCode(error);
  const errno = (error as { errno?: unknown })?.errno;
  return code === "55P03" || code === "57014" || errno === 1205 || errno === 3024 || errno === 1969;
}

/**
 * After a client-side failure (budget, lost connection) the PostgreSQL backend
 * may still be running the script. Cancel it and wait until it holds no
 * transaction, so the re-probe sees the final state. False if it never settles.
 */
async function settlePostgres(target: Target, pid: number): Promise<boolean> {
  const deadline = Date.now() + SETTLE_MS;
  let cancelled = false;
  while (Date.now() < deadline) {
    const running = await withGuardSession(target, async (session) => {
      const read = session.rollbackRead!.bind(session);
      if (!cancelled) {
        await read("SELECT pg_catalog.pg_cancel_backend($1::pg_catalog.int4) AS cancelled", [pid]);
        cancelled = true;
      }
      const rows = await read(
        `SELECT 1 AS running FROM pg_catalog.pg_stat_activity
         WHERE pid = $1::pg_catalog.int4 AND application_name = 'claix-guard-apply' AND state IS DISTINCT FROM 'idle'`,
        [pid],
      );
      return rows.length > 0;
    }).catch(() => true);
    if (!running) return true;
    await sleep(500);
  }
  return false;
}

/** True when every captured row now holds its before-image. */
async function restored(target: Target, probes: RollbackVerifyPlan): Promise<boolean | null> {
  try {
    const result = await withGuardSession(target, (session) => verifyRollbackPlan(session, probes));
    return result.status === "write_not_applied";
  } catch {
    return null;
  }
}

const oneLine = (error: unknown) =>
  error instanceof Error ? error.message.replace(/\s+/g, " ").slice(0, 300) : "unknown";

export async function applyRollback(
  ctx: CoreContext,
  rawId: string,
  options: ApplyOptions = {},
): Promise<ApplyOk | ApplyFail> {
  if (options.requireAllowApply !== false && !ctx.config.rollback.allowApply) {
    return {
      ok: false,
      status: 403,
      code: "rollback_apply_disabled",
      message: "Rollback apply is disabled. Set allow_apply: true in claix/rollback.yaml.",
    };
  }
  const id = rawId.trim();
  if (!ROLLBACK_ID_PATTERN.test(id)) {
    return {
      ok: false,
      status: 400,
      code: "invalid_rollback_id",
      message: "A rollback id is the decision_id (UUID) or its 8-character short id.",
    };
  }
  const allowPrefix = options.allowPrefix ?? options.requireAllowApply === false;
  const root = resolveRollbackRoot(ctx.env.dataDir, ctx.config.rollback.dir);
  maybeAutoPrune(root, ctx.config.rollback);
  let found: RollbackRecord | null;
  try {
    found = findRollback(root, id, { prefix: allowPrefix });
  } catch (error) {
    if (error instanceof AmbiguousRollbackId) {
      return { ok: false, status: 409, code: "ambiguous_rollback_id", message: `"${id}" matches more than one rollback. Use the full decision_id.` };
    }
    throw error;
  }
  if (!found) {
    return { ok: false, status: 404, code: "rollback_not_found", message: `No rollback matches "${id}".` };
  }
  const record = found;
  return ensureRollbackIdentity(ctx, { principal: record.principal, agent: record.agent, claims: record.claims }, () => applyRollbackBound(ctx, record, options));
}

async function applyRollbackBound(
  ctx: CoreContext,
  record: RollbackRecord,
  options: ApplyOptions,
): Promise<ApplyOk | ApplyFail> {
  const root = resolveRollbackRoot(ctx.env.dataDir, ctx.config.rollback.dir);
  if (record.integrity !== "ok") {
    return {
      ok: false,
      status: 409,
      code: "rollback_integrity_failed",
      message: record.integrity === "missing"
        ? "This rollback was stored without an integrity code, so it is not applied automatically. Review and run its script manually."
        : "The stored rollback failed its integrity check, so it was not applied.",
    };
  }
  if (options.tenant !== undefined && (options.tenant ?? null) !== record.tenant) {
    return { ok: false, status: 403, code: "rollback_tenant_mismatch", message: "That rollback belongs to a different tenant." };
  }
  if (options.actor !== undefined && (options.actor ?? null) !== record.actor) {
    return { ok: false, status: 403, code: "rollback_actor_mismatch", message: "That rollback belongs to a different actor." };
  }
  if (record.appliedAt) {
    return {
      ok: false,
      status: 409,
      code: "rollback_already_applied",
      message: "That rollback was already applied.",
    };
  }
  if (isSchemaRollback(record) || isStructural(record.operation)) {
    if (!schemaArtifactSealed(record)) {
      return {
        ok: false,
        status: 409,
        code: "rollback_preimage_unverified",
        message: "Core did not execute and seal this schema change, so the artifact stays advisory.",
      };
    }
    if (isExpired(record.expiresAt)) {
      return {
        ok: false,
        status: 409,
        code: "rollback_expired",
        message: "That rollback is past its retention period and is no longer applied automatically.",
      };
    }
    return await applySchemaRollback(ctx, record, { allowLossy: options.allowLossy === true });
  }
  if (record.executionStatus === "not_applied") {
    return {
      ok: false,
      status: 409,
      code: "rollback_write_not_applied",
      message: "Core rolled back the original write, so there is nothing to undo.",
    };
  }
  if (isExpired(record.expiresAt)) {
    return {
      ok: false,
      status: 409,
      code: "rollback_expired",
      message: "That rollback is past its retention period and is no longer applied automatically.",
    };
  }
  if (!record.probes || record.scope !== "rows") {
    return {
      ok: false,
      status: 400,
      code: "rollback_apply_unsupported_scope",
      message: "Automatic apply is limited to DML rollbacks that have stored row probes.",
    };
  }
  const target = ctx.target;
  if (!target) {
    return { ok: false, status: 503, code: "database_not_configured", message: ctx.env.dbIssues.join(" ") };
  }
  const probes = record.probes;
  let verified: Awaited<ReturnType<typeof verifyRollbackPlan>>;
  let invariantFail: Awaited<ReturnType<typeof probeInvariants>> | null = null;
  try {
    const checked = await withGuardSession(target, async (session) => {
      const verifiedPlan = await verifyRollbackPlan(session, probes);
      if (verifiedPlan.status !== "ready_to_revert" || !record.invariants?.length) {
        return { verifiedPlan, invariants: null };
      }
      const invariants = await probeInvariants({
        session,
        plan: probes,
        invariants: record.invariants,
        tenantId: record.tenantId,
      });
      return { verifiedPlan, invariants };
    });
    verified = checked.verifiedPlan;
    invariantFail = checked.invariants;
  } catch (error) {
    ctx.log.warn("rollback.verify_failed", { decision_id: record.decisionId, detail: oneLine(error) });
    if (isDbPermissionError(error)) {
      return { ok: false, status: 403, code: "db_permission_denied", message: DB_PERMISSION_DENIED };
    }
    return {
      ok: false,
      status: 500,
      code: "rollback_verify_failed",
      message: "Core could not read the live rows to verify the rollback.",
      detail: oneLine(error),
    };
  }
  if (verified.status !== "ready_to_revert") {
    // A concurrent apply may have restored the rows after this request read the record.
    const latest = findRollback(root, record.decisionId, { prefix: false });
    if (latest?.appliedAt) {
      return {
        ok: false,
        status: 409,
        code: "rollback_already_applied",
        message: "That rollback was already applied.",
      };
    }
    if (latest?.executionStatus === "applying") {
      return {
        ok: false,
        status: 409,
        code: "rollback_apply_in_progress",
        message: "That rollback is already being applied.",
      };
    }
  }
  if (verified.status === "drifted") {
    return {
      ok: false,
      status: 409,
      code: "rollback_drifted",
      message: "The live rows no longer match the captured post-image.",
      drifted: verified.drifted,
    };
  }
  if (verified.status === "write_not_applied") {
    return {
      ok: false,
      status: 409,
      code: "rollback_write_not_applied",
      message: "The original write is not present, so the rollback was not applied.",
    };
  }
  if (invariantFail && !invariantFail.ok) {
    if (invariantFail.error) {
      return {
        ok: false,
        status: 500,
        code: "rollback_verify_failed",
        message: "Core could not read the live invariant probes.",
        detail: invariantFail.error,
      };
    }
    return {
      ok: false,
      status: 409,
      code: "rollback_invariant_drifted",
      message: "A rollback invariant no longer holds on a sibling table.",
      drifted: invariantFail.drifted,
      failed_invariants: invariantFail.failed,
    };
  }
  if (!record.preimageVerified) {
    return {
      ok: false,
      status: 409,
      code: "rollback_preimage_unverified",
      message:
        "Core did not execute the original write itself, so the captured before-image was never locked and re-checked against it. " +
        "Review the stored script (claix rollback show <id>) and run it manually if it is still correct.",
    };
  }
  if (!claimRollbackApply(root, record.decisionId)) {
    const latest = findRollback(root, record.decisionId, { prefix: false });
    if (latest && isExpired(latest.expiresAt)) {
      return {
        ok: false,
        status: 409,
        code: "rollback_expired",
        message: "That rollback is past its retention period and is no longer applied automatically.",
      };
    }
    if (latest?.executionStatus === "applying" && !latest.appliedAt) {
      return {
        ok: false,
        status: 409,
        code: "rollback_apply_in_progress",
        message: "That rollback is already being applied.",
      };
    }
    return {
      ok: false,
      status: 409,
      code: "rollback_already_applied",
      message: "That rollback was already applied or is being applied.",
    };
  }
  if (isExpired(record.expiresAt)) {
    unclaimRollbackApply(root, record.decisionId);
    return {
      ok: false,
      status: 409,
      code: "rollback_expired",
      message: "That rollback is past its retention period and is no longer applied automatically.",
    };
  }
  if (record.invariants?.length) {
    try {
      const again = await withGuardSession(target, (session) => probeInvariants({
        session,
        plan: probes,
        invariants: record.invariants!,
        tenantId: record.tenantId,
      }));
      if (!again.ok) {
        unclaimRollbackApply(root, record.decisionId);
        if (again.error) {
          return {
            ok: false,
            status: 500,
            code: "rollback_verify_failed",
            message: "Core could not read the live invariant probes.",
            detail: again.error,
          };
        }
        return {
          ok: false,
          status: 409,
          code: "rollback_invariant_drifted",
          message: "A rollback invariant no longer holds on a sibling table.",
          drifted: again.drifted,
          failed_invariants: again.failed,
        };
      }
    } catch (error) {
      unclaimRollbackApply(root, record.decisionId);
      ctx.log.warn("rollback.verify_failed", { decision_id: record.decisionId, detail: oneLine(error) });
      if (isDbPermissionError(error)) {
        return { ok: false, status: 403, code: "db_permission_denied", message: DB_PERMISSION_DENIED };
      }
      return {
        ok: false,
        status: 500,
        code: "rollback_verify_failed",
        message: "Core could not read the live invariant probes.",
        detail: oneLine(error),
      };
    }
  }
  const applied = (): ApplyOk => {
    markRollbackApplied(root, record.decisionId, new Date().toISOString());
    ctx.tracer.write({
      kind: "rollback.apply",
      decision_id: record.decisionId,
      id: record.id,
      table: record.tableName,
      rows: record.rowCount,
      status: "applied",
    });
    emitOtlpSpan({
      name: "claix.rollback.apply",
      startMs: Date.now(),
      endMs: Date.now(),
      ok: true,
      attributes: {
        "db.system": record.dialect,
        "claix.operation": "rollback.apply",
        "claix.verdict": "applied",
        "claix.principal_id": record.principal,
        "claix.agent_id": record.agent,
        "claix.expected_rows": record.rowCount,
        "claix.rollback_id": record.id,
        "claix.task_id": record.taskId,
        "claix.tenant": record.tenant,
      },
    });
    return { ok: true, decision_id: record.decisionId, id: record.id, status: "applied", rows: record.rowCount };
  };
  if (record.rowCount === 0 && probes.rows.length === 0) return applied();
  const attempt: Attempt = { pgPid: null };
  try {
    const sql = await readRollbackSql(root, record);
    await runApplyScript(ctx, record, sql, attempt);
    return applied();
  } catch (error) {
    const detail = oneLine(error);
    ctx.log.warn("rollback.apply_failed", { decision_id: record.decisionId, detail });
    if (error instanceof InvariantDrifted) {
      unclaimRollbackApply(root, record.decisionId);
      return {
        ok: false,
        status: 409,
        code: "rollback_invariant_drifted",
        message: "A rollback invariant no longer holds on a sibling table.",
        drifted: error.drifted,
        failed_invariants: error.failed,
      };
    }
    if (error instanceof RollbackApplyRefused) {
      unclaimRollbackApply(root, record.decisionId);
      return { ok: false, status: error.status, code: error.code, message: error.message };
    }
    if (isDbPermissionError(error)) {
      unclaimRollbackApply(root, record.decisionId);
      return { ok: false, status: 403, code: "db_permission_denied", message: DB_PERMISSION_DENIED };
    }
    if (!serverRejected(error)) {
      // The transaction may have committed after the client gave up. Never
      // report a failure until the final state is known.
      const settled = record.dialect === "postgres" && attempt.pgPid !== null
        ? await settlePostgres(target, attempt.pgPid)
        : (await sleep(500), true);
      const outcome = settled ? await restored(target, probes) : null;
      if (outcome === true) return applied();
      if (outcome === null) {
        return {
          ok: false,
          status: 500,
          code: "rollback_apply_outcome_unknown",
          message: "The apply did not finish in time and its outcome could not be confirmed. Run claix rollback verify before retrying.",
          detail,
        };
      }
    }
    unclaimRollbackApply(root, record.decisionId);
    if (busy(error)) {
      return {
        ok: false,
        status: 503,
        code: "rollback_apply_busy",
        message: "The table was locked by another transaction. Nothing was changed; retry later.",
        detail,
      };
    }
    return {
      ok: false,
      status: 500,
      code: "rollback_apply_failed",
      message: "The rollback script failed and was rolled back. Nothing was changed.",
      detail,
    };
  }
}
