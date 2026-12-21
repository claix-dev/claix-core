// Apply a stored DML rollback after a READ ONLY verify. Structural scripts
// without probes stay copy/paste only.
import type { CoreContext } from "../../context.ts";
import { HttpError } from "../../http.ts";
import {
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
  unclaimRollbackApply,
  type RollbackRecord,
} from "./store.ts";
import { verifyRollbackPlan } from "./verify.ts";
import { isStructural } from "../statements.ts";

export type ApplyOk = {
  ok: true;
  decision_id: string;
  id: string;
  status: "applied";
  rows: number;
};

export type ApplyFail = {
  ok: false;
  status: number;
  code: string;
  message: string;
  drifted?: (string | null)[][];
};

/** Inverse CAS DML from a stored MySQL/MariaDB script. The procedure stays in the .sql.gz for manual runs. */
export function mysqlCasStatements(sql: string): { setup: string[]; dml: string[] } {
  const cleaned = sql
    .replace(/^\s*--.*$/gm, "")
    .replace(/^\s*DELIMITER\s+.*$/gim, "")
    .replace(/\$\$/g, "")
    .trim();
  const setup: string[] = [];
  const setMode = /SET SESSION sql_mode\s*=\s*'[^']*'\s*;/i.exec(cleaned);
  const setChecks = /SET SESSION foreign_key_checks\s*=\s*1,\s*SESSION unique_checks\s*=\s*1\s*;/i.exec(cleaned);
  if (setMode) setup.push(setMode[0].replace(/;$/, ""));
  if (setChecks) setup.push(setChecks[0].replace(/;$/, ""));
  const body = /CREATE PROCEDURE[\s\S]*\nBEGIN\n([\s\S]*)\n  COMMIT;\nEND(?=\s*;?\s*CALL\b)/i.exec(cleaned);
  if (!body) throw new Error("The MySQL rollback script is not a supported procedure block.");
  const dml: string[] = [];
  const pattern = /(?:^|\n)\s*((?:INSERT INTO|UPDATE|DELETE FROM)\b[\s\S]*?;)/gi;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(body[1]))) dml.push(match[1].replace(/;$/, "").trim());
  if (dml.length === 0) throw new Error("The MySQL rollback script has no inverse DML.");
  return { setup, dml };
}

async function runApplyScript(ctx: CoreContext, record: RollbackRecord, sql: string): Promise<void> {
  const target = ctx.target;
  if (!target) throw new HttpError(503, "database_not_configured", ctx.env.dbIssues.join(" "));
  const dialect = record.dialect || dialectOf(target.settings.engine);
  if (dialect === "postgres") {
    await withPostgresApply(target, async (client) => {
      try {
        await client.unsafe(sql);
      } catch (error) {
        await client.unsafe("ROLLBACK").catch(() => {});
        throw error;
      }
    });
    return;
  }
  if (dialect === "mysql") {
    const { setup, dml } = mysqlCasStatements(sql);
    await withMysqlWrite(target, async (conn) => {
      for (const statement of setup) await conn.query(statement);
      await conn.beginTransaction();
      try {
        for (const statement of dml) {
          const affected = await conn.write(statement);
          if (affected !== 1) {
            throw new Error(`Claix rollback: expected exactly one affected row, got ${affected}.`);
          }
        }
        await conn.commit();
      } catch (error) {
        await conn.rollback().catch(() => {});
        throw error;
      }
    });
    return;
  }
  if (dialect === "sqlserver") {
    await withSqlServerWrite(target, async (conn) => {
      try {
        await conn.exec(sql);
      } catch (error) {
        await conn.query("IF @@TRANCOUNT <> 0 ROLLBACK TRANSACTION;").catch(() => {});
        throw error;
      }
    });
    return;
  }
  await withSqliteWrite(target, async (conn) => {
    try {
      conn.exec(sql);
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

export async function applyRollback(
  ctx: CoreContext,
  id: string,
  options: { requireAllowApply?: boolean } = {},
): Promise<ApplyOk | ApplyFail> {
  if (options.requireAllowApply !== false && !ctx.config.rollback.allowApply) {
    return {
      ok: false,
      status: 403,
      code: "rollback_apply_disabled",
      message: "Rollback apply is disabled. Set allow_apply: true in claix/rollback.yaml.",
    };
  }
  const root = resolveRollbackRoot(ctx.env.dataDir, ctx.config.rollback.dir);
  maybeAutoPrune(root, ctx.config.rollback);
  let record: RollbackRecord | null;
  try {
    record = findRollback(root, id);
  } catch (error) {
    if (error instanceof AmbiguousRollbackId) {
      return { ok: false, status: 409, code: "ambiguous_rollback_id", message: `"${id}" matches more than one rollback.` };
    }
    throw error;
  }
  if (!record) {
    return { ok: false, status: 404, code: "rollback_not_found", message: `No rollback matches "${id}".` };
  }
  if (record.appliedAt) {
    return {
      ok: false,
      status: 409,
      code: "rollback_already_applied",
      message: "That rollback was already applied.",
    };
  }
  if (!record.probes || isStructural(record.operation) || record.scope !== "rows") {
    return {
      ok: false,
      status: 400,
      code: "rollback_apply_unsupported_scope",
      message: "Automatic apply is limited to DML rollbacks that have stored row probes.",
    };
  }
  if (!ctx.target) {
    return { ok: false, status: 503, code: "database_not_configured", message: ctx.env.dbIssues.join(" ") };
  }
  const verified = await withGuardSession(ctx.target, (session) => verifyRollbackPlan(session, record!.probes!));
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
  if (!claimRollbackApply(root, record.decisionId)) {
    return {
      ok: false,
      status: 409,
      code: "rollback_already_applied",
      message: "That rollback was already applied.",
    };
  }
  try {
    const sql = readRollbackSql(root, record);
    await runApplyScript(ctx, record, sql);
    const appliedAt = new Date().toISOString();
    markRollbackApplied(root, record.decisionId, appliedAt);
    ctx.tracer.write({
      kind: "rollback.apply",
      decision_id: record.decisionId,
      id: record.id,
      table: record.tableName,
      rows: record.rowCount,
      status: "applied",
    });
    return { ok: true, decision_id: record.decisionId, id: record.id, status: "applied", rows: record.rowCount };
  } catch (error) {
    unclaimRollbackApply(root, record.decisionId);
    if (isDbPermissionError(error)) {
      return { ok: false, status: 403, code: "db_permission_denied", message: DB_PERMISSION_DENIED };
    }
    const detail = error instanceof Error ? error.message.replace(/\s+/g, " ").slice(0, 180) : "unknown";
    return {
      ok: false,
      status: 500,
      code: "rollback_apply_failed",
      message: `The rollback script could not be applied. ${detail}`.slice(0, 400),
    };
  }
}
