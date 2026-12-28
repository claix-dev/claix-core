// Session-level undo: verify and apply every executed write of one task_id
// in reverse order, inside one all-or-nothing transaction.
import type { CoreContext } from "../../context.ts";
import { HttpError } from "../../http.ts";
import {
  withMysqlWrite,
  withPostgresWrite,
  withSqliteWrite,
  withSqlServerWrite,
} from "../../db/target.ts";
import { dialectOf, mysqlSession, pgSession, sqliteSession, sqlServerSession, withGuardSession, type Session } from "../session.ts";
import { isDbPermissionError, DB_PERMISSION_DENIED } from "../execute.ts";
import { pgParam } from "../../db/params.ts";
import { sessionSettingsFor } from "../../db/session-settings.ts";
import { currentRlsSetupSql } from "../../request-scope.ts";
import { ensureRollbackIdentity } from "../../identity-bind.ts";
import { emitOtlpSpan } from "../../telemetry/otlp.ts";
import { isExpired } from "./age.ts";
import { postgresApplyScript } from "./apply.ts";
import { splitApplyScript, splitInvariants } from "./apply-txn.ts";
import { bindInvariantSql, probeInvariants, invariantTables, type RollbackInvariant } from "./invariants.ts";
import { applyMysqlRollback, mysqlInverseSql, mysqlPlanFromProbes } from "./mysql.ts";
import { imagesEqual, sqliteDisplayKey } from "./probes.ts";
import {
  claimTaskRollback,
  findRollback,
  listTaskRollbacks,
  listTaskTenants,
  listTaskWrites,
  markTaskRollbackApplied,
  readRollbackSql,
  resolveRollbackRoot,
  unclaimTaskRollback,
  type RollbackRecord,
  type TaskWriteRecord,
} from "./store.ts";
import { RollbackApplyRefused, type RollbackProbeRow, type RollbackVerifyPlan } from "./types.ts";
import type { Dialect } from "../types.ts";
import { readRollbackRow } from "./verify.ts";

export type TaskRollbackOptions = {
  allowPartial?: boolean;
  requireAllowApply?: boolean;
  /** When true, list and apply only this tenant_key (null = unscoped writes). */
  tenantScoped?: boolean;
  tenantKey?: string | null;
};

type DeferredInvariant = {
  task_seq: number;
  rollback_id: string;
  name: string;
  status: "deferred_to_apply";
};

type StepFail = {
  task_seq: number;
  rollback_id: string;
  table: string;
  code: string;
  drifted_pks?: (string | null)[][];
  column?: string;
  pk?: (string | null)[];
};

type VirtualRow = { present: boolean; cells: Record<string, string | null> };

function rollbackRoot(ctx: CoreContext): string {
  return resolveRollbackRoot(ctx.env.dataDir, ctx.config.rollback.dir);
}

function targetKeyOf(ctx: CoreContext): string | null {
  const settings = ctx.target?.settings;
  if (!settings) return null;
  return settings.engine === "sqlite"
    ? `sqlite:${settings.path}`
    : `${settings.engine}:${settings.host}:${settings.port}/${settings.database}@${settings.user}`;
}

function rowKey(plan: RollbackVerifyPlan, row: RollbackProbeRow): string {
  return `${plan.schema}\0${plan.table}\0${row.key.map((part) => part ?? "NULL").join("\0")}`;
}

function casNames(plan: RollbackVerifyPlan): string[] {
  if (!plan.casColumns?.length) return plan.columns;
  return plan.casColumns.filter((name) => plan.columns.some((col) => col === name || col.toLowerCase() === name.toLowerCase()));
}

function cellsOf(plan: RollbackVerifyPlan, image: (string | null)[] | null): Record<string, string | null> {
  const cells: Record<string, string | null> = {};
  if (!image) return cells;
  plan.columns.forEach((name, index) => {
    cells[name.toLowerCase()] = image[index] ?? null;
  });
  return cells;
}

function project(plan: RollbackVerifyPlan, cells: Record<string, string | null>, image: (string | null)[] | null): { live: (string | null)[]; expected: (string | null)[] } | null {
  if (!image) return null;
  const names = casNames(plan);
  return {
    live: names.map((name) => cells[name.toLowerCase()] ?? null),
    expected: names.map((name) => {
      const index = plan.columns.findIndex((col) => col === name || col.toLowerCase() === name.toLowerCase());
      return index < 0 ? null : image[index] ?? null;
    }),
  };
}

function mergeCells(current: Record<string, string | null>, plan: RollbackVerifyPlan, image: (string | null)[] | null): Record<string, string | null> {
  return { ...current, ...cellsOf(plan, image) };
}

function displayPk(row: RollbackProbeRow): (string | null)[] {
  return row.displayKey?.length === row.key.length ? row.displayKey : row.key;
}

function decodedPk(plan: RollbackVerifyPlan, row: RollbackProbeRow): unknown {
  const raw = row.displayKey?.[0] ?? row.key[0] ?? null;
  if (raw == null) return null;
  let text = raw;
  if (!row.displayKey && plan.dialect === "sqlite") text = sqliteDisplayKey(raw) ?? raw;
  if (!row.displayKey && plan.dialect === "postgres" && /^(?:[0-9a-f]{2})+$/i.test(raw)) {
    text = Buffer.from(raw, "hex").toString("utf8");
  }
  if (/^-?(0|[1-9]\d{0,18})$/.test(text)) {
    const n = Number(text);
    if (Number.isSafeInteger(n)) return n;
  }
  return text;
}

function coverageGap(writes: TaskWriteRecord[], allowPartial: boolean): { ok: true } | { ok: false; status: number; code: string; message: string; failed_step: StepFail } {
  if (allowPartial) return { ok: true };
  const gap = writes.find((write) => write.kind === "gap");
  if (!gap) return { ok: true };
  return {
    ok: false,
    status: 409,
    code: "task_rollback_incomplete_coverage",
    message: `Task write ${gap.taskSeq} (${gap.operation ?? "write"} on ${gap.tableName ?? "unknown"}) has no applicable rollback artifact.`,
    failed_step: {
      task_seq: gap.taskSeq,
      rollback_id: gap.decisionId,
      table: gap.tableName ?? "",
      code: "task_rollback_incomplete_coverage",
    },
  };
}

function loadTask(ctx: CoreContext, taskId: string, allowPartial: boolean, options: TaskRollbackOptions = {}) {
  const root = rollbackRoot(ctx);
  let tenantKey = options.tenantKey ?? null;
  if (!options.tenantScoped) {
    const tenants = listTaskTenants(root, taskId);
    if (tenants.length > 1) {
      return { ok: false as const, status: 409, code: "task_rollback_ambiguous_tenant", message: `Task "${taskId}" has writes from more than one tenant. Send the tenant headers used by the original checks.` };
    }
    if (tenants.length === 1) tenantKey = tenants[0];
  }
  const scoped = options.tenantScoped || listTaskTenants(root, taskId).length === 1;
  const writes = scoped ? listTaskWrites(root, taskId, tenantKey) : listTaskWrites(root, taskId);
  const records = scoped ? listTaskRollbacks(root, taskId, tenantKey) : listTaskRollbacks(root, taskId);
  if (writes.length === 0 && records.length === 0) {
    return { ok: false as const, status: 404, code: "task_rollback_not_found", message: `No rollback task matches "${taskId}".` };
  }
  const maxSteps = ctx.config.rollback.maxTaskSteps ?? 100;
  if (writes.length > maxSteps) {
    return { ok: false as const, status: 409, code: "task_rollback_too_many_steps", message: `Task "${taskId}" has ${writes.length} writes; max_task_steps is ${maxSteps}.` };
  }
  const targets = [...new Set(writes.map((write) => write.targetKey).filter((value): value is string => !!value))];
  if (targets.length > 1) {
    return { ok: false as const, status: 409, code: "task_rollback_multiple_targets", message: "This task wrote to more than one database target." };
  }
  const gap = coverageGap(writes, allowPartial);
  if (!gap.ok) return gap;
  const executed = records.filter((record) => record.executionStatus === "executed" || record.executionStatus === "applying" || record.appliedAt);
  const order = lifoOrder(executed);
  if (!order.ok) return order;
  return { ok: true as const, root, writes, records, executed, target: targets[0] ?? targetKeyOf(ctx), tenantKey };
}

function lifoOrder(executed: RollbackRecord[]) {
  const pending = executed.filter((record) => !record.appliedAt);
  const applied = executed.filter((record) => record.appliedAt);
  if (!pending.length || !applied.length) return { ok: true as const };
  const maxPending = Math.max(...pending.map((record) => record.taskSeq ?? 0));
  const broken = applied.find((record) => (record.taskSeq ?? 0) < maxPending);
  if (!broken) return { ok: true as const };
  return {
    ok: false as const,
    status: 409,
    code: "task_rollback_out_of_order_applied",
    message: `Step ${broken.taskSeq} was applied while a later step is still executed. Undo the remaining suffix in LIFO order, or apply the missing later steps first.`,
    failed_step: stepOf(broken, "task_rollback_out_of_order_applied"),
  };
}

function pkChanged(plan: RollbackVerifyPlan, row: RollbackProbeRow): boolean {
  if (!row.before || !row.after) return false;
  return plan.pk.some((name) => {
    const index = plan.columns.findIndex((col) => col === name || col.toLowerCase() === name.toLowerCase());
    return index >= 0 && row.before![index] !== row.after![index];
  });
}

function skippedSteps(writes: TaskWriteRecord[]) {
  return writes.filter((write) => write.kind === "gap").map((write) => ({
    task_seq: write.taskSeq,
    rollback_id: write.decisionId,
    table: write.tableName,
    operation: write.operation,
    reason: write.reason ?? "no_rollback_artifact",
  }));
}

function tableColumnsUnion(steps: RollbackRecord[], schema: string, table: string): string[] {
  const names: string[] = [];
  const seen = new Set<string>();
  for (const step of steps) {
    const plan = step.probes;
    if (!plan || plan.schema !== schema || plan.table !== table) continue;
    for (const name of plan.columns) {
      const key = name.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      names.push(name);
    }
  }
  return names;
}

async function foldVerify(session: Session, steps: RollbackRecord[]): Promise<{ ok: true; deferred: DeferredInvariant[] } | { ok: false; code: string; message: string; failed_step: StepFail }> {
  const virtual = new Map<string, VirtualRow>();
  const deferred: DeferredInvariant[] = [];
  const ordered = [...steps].sort((a, b) => (b.taskSeq ?? 0) - (a.taskSeq ?? 0));
  for (const record of ordered) {
    const plan = record.probes;
    if (!plan) {
      return {
        ok: false,
        code: "rollback_apply_unsupported_scope",
        message: `Step ${record.taskSeq} has no row probes.`,
        failed_step: { task_seq: record.taskSeq ?? 0, rollback_id: record.decisionId, table: record.tableName, code: "rollback_apply_unsupported_scope" },
      };
    }
    for (const row of plan.rows) {
      if (pkChanged(plan, row)) {
        return {
          ok: false,
          code: "task_rollback_pk_changed",
          message: `Step ${record.taskSeq} changed a primary key. Task undo fails closed on primary-key mutation.`,
          failed_step: { task_seq: record.taskSeq ?? 0, rollback_id: record.decisionId, table: record.tableName, code: "task_rollback_pk_changed", pk: displayPk(row) },
        };
      }
      const key = rowKey(plan, row);
      if (!virtual.has(key)) {
        const wide = { ...plan, columns: tableColumnsUnion(ordered, plan.schema, plan.table), casColumns: undefined };
        const live = await readRollbackRow(session, wide, row);
        virtual.set(key, { present: live != null, cells: cellsOf(wide, live) });
      }
      const current = virtual.get(key)!;
      const after = project(plan, current.cells, row.after);
      if (row.after && !row.before) {
        if (!current.present || !after || !imagesEqual(after.live, after.expected)) {
          return drift(record, row, after?.live ?? null, after?.expected ?? null);
        }
        virtual.set(key, { present: false, cells: {} });
        continue;
      }
      if (row.before && !row.after) {
        if (current.present) return drift(record, row, project(plan, current.cells, row.before)?.live ?? null, null);
        virtual.set(key, { present: true, cells: cellsOf(plan, row.before) });
        continue;
      }
      if (!current.present || !after || !imagesEqual(after.live, after.expected)) {
        return drift(record, row, after?.live ?? null, after?.expected ?? null);
      }
      virtual.set(key, { present: true, cells: mergeCells(current.cells, plan, row.before) });
    }
    if (record.invariants?.length) {
      const laterInserts = ordered.filter((item) => (item.taskSeq ?? 0) > (record.taskSeq ?? 0) && item.operation === "insert");
      const checked = await probeTaskInvariants(session, record, laterInserts);
      if (!checked.ok) {
        return {
          ok: false,
          code: checked.code,
          message: checked.message,
          failed_step: {
            task_seq: record.taskSeq ?? 0,
            rollback_id: record.decisionId,
            table: record.tableName,
            code: checked.code,
          },
        };
      }
      deferred.push(...checked.deferred);
    }
  }
  return { ok: true, deferred };
}

function drift(record: RollbackRecord, row: RollbackProbeRow, live: (string | null)[] | null, expected: (string | null)[] | null) {
  return {
    ok: false as const,
    code: "intra_task_state_drift",
    message: `Step ${record.taskSeq} no longer matches the chained post-image.`,
    failed_step: {
      task_seq: record.taskSeq ?? 0,
      rollback_id: record.decisionId,
      table: record.tableName,
      code: "rollback_drifted",
      drifted_pks: [displayPk(row)],
      pk: displayPk(row),
      column: live && expected ? String(live.findIndex((cell, i) => cell !== expected[i])) : undefined,
    },
  };
}

async function probeTaskInvariants(session: Session, record: RollbackRecord, laterInserts: RollbackRecord[]) {
  const plan = record.probes!;
  const split = splitInvariants(record.invariants ?? [], plan.schema, plan.table);
  const deferred: DeferredInvariant[] = [];
  for (const which of [split.parent, split.sibling]) {
    if (!which.length) continue;
    const result = await probeInvariants({ session, plan, invariants: which, tenantId: record.tenantId });
    if (result.ok) continue;
    if (result.error) return { ok: false as const, code: "rollback_verify_failed", message: "Core could not read the live invariant probes.", deferred };
    if (which === split.sibling && laterInserts.length && which.every((item) => item.expect === "empty")) {
      const explained = await siblingExplainedByLaterInserts(session, plan, which, laterInserts, record.tenantId);
      if (explained) {
        for (const item of which) {
          deferred.push({
            task_seq: record.taskSeq ?? 0,
            rollback_id: record.decisionId,
            name: item.name,
            status: "deferred_to_apply",
          });
        }
        continue;
      }
    }
    return { ok: false as const, code: "rollback_invariant_drifted", message: "A rollback invariant no longer holds on a sibling table.", deferred };
  }
  return { ok: true as const, deferred };
}

async function siblingExplainedByLaterInserts(
  session: Session,
  plan: RollbackVerifyPlan,
  invariants: RollbackInvariant[],
  laterInserts: RollbackRecord[],
  tenantId: string | null,
): Promise<boolean> {
  const read = session.planRead?.bind(session) ?? session.rollbackRead?.bind(session);
  if (!read) return false;
  for (const invariant of invariants) {
    const tables = invariantTables(invariant.sql).map((name) => name.toLowerCase());
    const related = laterInserts.filter((item) => tables.some((name) => name === item.probes?.table.toLowerCase() || name.endsWith(`.${item.probes?.table.toLowerCase()}`)));
    if (!related.length) return false;
    let laterLive = 0;
    for (const item of related) {
      for (const row of item.probes?.rows ?? []) {
        if (await readRollbackRow(session, item.probes!, row)) laterLive += 1;
      }
    }
    const countSql = invariant.sql.replace(/^\s*select\s+1\b/i, "select count(*) as n");
    if (countSql === invariant.sql) return false;
    for (const row of plan.rows) {
      const values: unknown[] = [];
      const names = [...invariant.sql.matchAll(/:([A-Za-z_][A-Za-z0-9_]*)/g)].map((match) => match[1]);
      for (const name of names) {
        if (name.toLowerCase() === "tenant_id") values.push(tenantId);
        else values.push(decodedPk(plan, row));
      }
      const bound = bindInvariantSql(plan.dialect as Dialect, countSql, values);
      const rows = await read(bound.sql, bound.params);
      const live = Number(rows[0]?.n ?? rows[0]?.N ?? 0);
      if (live > laterLive) return false;
    }
  }
  return true;
}

export async function showTaskRollback(ctx: CoreContext, taskId: string, options: { sql?: boolean } & TaskRollbackOptions = {}) {
  const loaded = loadTask(ctx, taskId, true, options);
  if (!loaded.ok) return loaded;
  const steps = [...loaded.executed].sort((a, b) => (b.taskSeq ?? 0) - (a.taskSeq ?? 0));
  const pending = steps.filter((step) => !step.appliedAt);
  const complete = !loaded.writes.some((write) => write.kind === "gap");
  const status = steps.length && steps.every((step) => step.appliedAt) ? "applied" : "executed";
  let sql: string | null = null;
  if (options.sql) sql = await combinedTaskSql(loaded.root, pending);
  return {
    ok: true as const,
    task_id: taskId,
    status,
    complete_coverage: complete,
    target: loaded.target,
    steps: steps.map((step) => ({
      task_seq: step.taskSeq,
      rollback_id: step.decisionId,
      id: step.id,
      table: step.tableName,
      operation: step.operation,
      status: step.appliedAt ? "applied" : step.executionStatus,
    })),
    ...(sql ? { sql } : {}),
  };
}

function sqliteIdent(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

function sqliteLiteral(cell: string | null): string {
  if (cell == null) return "NULL";
  if (cell.startsWith("i:") || cell.startsWith("r:")) return cell.slice(2);
  const text = sqliteDisplayKey(cell) ?? cell;
  return `'${text.replaceAll("'", "''")}'`;
}

function decodePg(cell: string | null): string | null {
  if (cell == null) return null;
  if (/^(?:[0-9a-f]{2})*$/i.test(cell) && cell.length % 2 === 0) return Buffer.from(cell, "hex").toString("utf8");
  return cell;
}

function sqlLiteral(cell: string | null): string {
  if (cell == null) return "NULL";
  return `'${cell.replaceAll("'", "''")}'`;
}

function inverseFromProbes(plan: RollbackVerifyPlan, ident: (name: string) => string, value: (cell: string | null) => string, qualify: string): string {
  const pkWhere = (row: RollbackProbeRow) => plan.pk.map((name) => {
    const index = plan.columns.findIndex((col) => col === name || col.toLowerCase() === name.toLowerCase());
    const image = row.after ?? row.before;
    return `${ident(name)} IS NOT DISTINCT FROM ${value(image?.[index] ?? null)}`;
  }).join(" AND ");
  return plan.rows.map((row) => {
    if (row.after && !row.before) return `DELETE FROM ${qualify} WHERE ${pkWhere(row)};`;
    if (row.before && !row.after) {
      return `INSERT INTO ${qualify} (${plan.columns.map(ident).join(", ")}) VALUES (${row.before.map(value).join(", ")});`;
    }
    const sets = plan.columns.flatMap((name, i) => row.before && row.after && row.before[i] !== row.after[i] ? [`${ident(name)} = ${value(row.before[i])}`] : []);
    return `UPDATE ${qualify} SET ${sets.join(", ") || `${ident(plan.pk[0])} = ${ident(plan.pk[0])}`} WHERE ${pkWhere(row)};`;
  }).join("\n");
}

function sqliteInverseSql(plan: RollbackVerifyPlan): string {
  return inverseFromProbes(plan, sqliteIdent, sqliteLiteral, `${sqliteIdent(plan.schema)}.${sqliteIdent(plan.table)}`);
}

function postgresInverseSql(plan: RollbackVerifyPlan): string {
  const ident = (name: string) => `"${name.replaceAll('"', '""')}"`;
  return inverseFromProbes(plan, ident, (cell) => sqlLiteral(decodePg(cell)), `${ident(plan.schema)}.${ident(plan.table)}`);
}

function sqlServerInverseSql(plan: RollbackVerifyPlan): string {
  const ident = (name: string) => `[${name.replaceAll("]", "]]")}]`;
  return inverseFromProbes(
    { ...plan, rows: plan.rows.map((row) => ({ ...row, before: row.before?.map((cell, i) => plan.pk.includes(plan.columns[i]) ? (row.displayKey?.[plan.pk.indexOf(plan.columns[i])] ?? cell) : cell) ?? null, after: row.after })) },
    ident,
    sqlLiteral,
    `${ident(plan.schema)}.${ident(plan.table)}`,
  ).replaceAll(" IS NOT DISTINCT FROM ", " = ");
}

function stripTxnMarkers(sql: string): string {
  return sql
    .replace(/^\s*(BEGIN(?:\s+IMMEDIATE|\s+TRANSACTION)?|START TRANSACTION(?:\s+READ WRITE)?)\s*;\s*$/gim, "")
    .replace(/^\s*(COMMIT(?:\s+TRANSACTION)?)\s*;\s*$/gim, "")
    .replace(/^\s*SET XACT_ABORT ON\s*;\s*$/gim, "")
    .replace(/^\s*SET LOCAL\b.*$/gim, "");
}

async function combinedTaskSql(root: string, steps: RollbackRecord[]): Promise<string> {
  if (!steps.length) return "";
  const dialect = steps[0].dialect;
  const bodies: string[] = [];
  for (const step of steps) {
    if (dialect === "mysql" || dialect === "mariadb") {
      if (!step.probes) throw new HttpError(409, "rollback_apply_unsupported_scope", `Step ${step.taskSeq} has no row probes.`);
      bodies.push(`-- task_seq ${step.taskSeq} ${step.decisionId}\n${mysqlInverseSql(mysqlPlanFromProbes(step.probes))}`);
      continue;
    }
    if (!step.probes) throw new HttpError(409, "rollback_apply_unsupported_scope", `Step ${step.taskSeq} has no row probes.`);
    if (dialect === "sqlite") {
      bodies.push(`-- task_seq ${step.taskSeq} ${step.decisionId}\n${sqliteInverseSql(step.probes)}`);
      continue;
    }
    if (dialect === "postgres") {
      bodies.push(`-- task_seq ${step.taskSeq} ${step.decisionId}\n${postgresInverseSql(step.probes)}`);
      continue;
    }
    if (dialect === "sqlserver") {
      bodies.push(`-- task_seq ${step.taskSeq} ${step.decisionId}\n${sqlServerInverseSql(step.probes)}`);
      continue;
    }
    const sql = await readRollbackSql(root, step);
    const parts = splitApplyScript(dialect as "postgres" | "mysql" | "sqlite" | "sqlserver", sql);
    bodies.push(`-- task_seq ${step.taskSeq} ${step.decisionId}\n${stripTxnMarkers(parts.body).trim()}`);
  }
  if (dialect === "postgres") return `BEGIN;\n${bodies.join("\n")}\nCOMMIT;\n`;
  if (dialect === "sqlite") return `BEGIN IMMEDIATE;\n${bodies.join("\n")}\nCOMMIT;\n`;
  if (dialect === "sqlserver") return `SET XACT_ABORT ON;\nBEGIN TRANSACTION;\n${bodies.join("\n")}\nCOMMIT TRANSACTION;\n`;
  return `START TRANSACTION;\n${bodies.join("\n")}\nCOMMIT;\n`;
}

export async function verifyTaskRollback(ctx: CoreContext, taskId: string, options: TaskRollbackOptions = {}) {
  const loaded = loadTask(ctx, taskId, options.allowPartial === true, options);
  if (!loaded.ok) return loaded;
  const seed = loaded.executed[0];
  return ensureRollbackIdentity(ctx, { principal: seed?.principal ?? null, agent: seed?.agent ?? null, claims: seed?.claims }, () => verifyTaskRollbackBound(ctx, taskId, options, loaded));
}

async function verifyTaskRollbackBound(ctx: CoreContext, taskId: string, options: TaskRollbackOptions, loaded: Extract<ReturnType<typeof loadTask>, { ok: true }>) {
  const pending = loaded.executed.filter((record) => !record.appliedAt);
  if (loaded.executed.length && pending.length === 0) {
    return { ok: false as const, status: 409, code: "task_rollback_already_applied", message: "Every step of this task was already applied." };
  }
  for (const record of pending) {
    if (isExpired(record.expiresAt)) {
      return { ok: false as const, status: 409, code: "task_rollback_expired", message: `Step ${record.taskSeq} is past its retention period.`, failed_step: stepOf(record, "task_rollback_expired") };
    }
    if ((options.requireAllowApply ?? true) && !ctx.config.rollback.allowApply) {
      return { ok: false as const, status: 403, code: "rollback_apply_disabled", message: `Step ${record.taskSeq} cannot be applied because rollback.allow_apply is false.`, failed_step: stepOf(record, "rollback_apply_disabled") };
    }
    if (record.integrity !== "ok" || !record.preimageVerified || !record.probes) {
      return { ok: false as const, status: 409, code: "rollback_preimage_unverified", message: `Step ${record.taskSeq} is not an applicable executed rollback.`, failed_step: stepOf(record, "rollback_preimage_unverified") };
    }
  }
  if (!ctx.target) throw new HttpError(503, "database_not_configured", ctx.env.dbIssues.join(" "));
  try {
    const folded = await withGuardSession(ctx.target, (session) => foldVerify(session, pending));
    if (!folded.ok) {
      return { ok: false as const, status: 409, code: folded.code === "intra_task_state_drift" ? "rollback_drifted" : folded.code, message: folded.message, failed_step: folded.failed_step };
    }
    return {
      ok: true as const,
      task_id: taskId,
      status: "ready_to_revert",
      steps: pending.length,
      ...(folded.deferred.length ? { deferred_invariants: folded.deferred } : {}),
      ...(options.allowPartial && loaded.writes.some((write) => write.kind === "gap")
        ? { partial: true, skipped_steps: skippedSteps(loaded.writes) }
        : {}),
    };
  } catch (error) {
    if (isDbPermissionError(error)) return { ok: false as const, status: 403, code: "db_permission_denied", message: DB_PERMISSION_DENIED };
    return { ok: false as const, status: 500, code: "rollback_verify_failed", message: "Core could not read the live rows to verify the task rollback." };
  }
}

function stepOf(record: RollbackRecord, code: string): StepFail {
  return { task_seq: record.taskSeq ?? 0, rollback_id: record.decisionId, table: record.tableName, code };
}

export async function applyTaskRollback(ctx: CoreContext, taskId: string, options: TaskRollbackOptions = {}) {
  if ((options.requireAllowApply ?? true) && !ctx.config.rollback.allowApply) {
    return { ok: false as const, status: 403, code: "rollback_apply_disabled", message: "rollback.allow_apply is false." };
  }
  const verified = await verifyTaskRollback(ctx, taskId, options);
  if (!verified.ok) return verified;
  const loaded = loadTask(ctx, taskId, options.allowPartial === true, options);
  if (!loaded.ok) return loaded;
  const seed = loaded.executed[0];
  return ensureRollbackIdentity(ctx, { principal: seed?.principal ?? null, agent: seed?.agent ?? null, claims: seed?.claims }, () => applyTaskRollbackBound(ctx, taskId, options, loaded));
}

async function applyTaskRollbackBound(ctx: CoreContext, taskId: string, options: TaskRollbackOptions, loaded: Extract<ReturnType<typeof loadTask>, { ok: true }>) {
  const pending = loaded.executed.filter((record) => !record.appliedAt).sort((a, b) => (b.taskSeq ?? 0) - (a.taskSeq ?? 0));
  const ids = pending.map((record) => record.decisionId);
  if (!claimTaskRollback(loaded.root, ids)) {
    return { ok: false as const, status: 409, code: "rollback_apply_in_progress", message: "Another apply already claimed one or more steps of this task." };
  }
  try {
    await runTaskApply(ctx, loaded.root, pending);
    markTaskRollbackApplied(loaded.root, ids, new Date().toISOString());
    emitOtlpSpan({
      name: "claix.rollback.task_apply",
      startMs: Date.now(),
      endMs: Date.now(),
      ok: true,
      attributes: {
        "claix.operation": "rollback.task_apply",
        "claix.verdict": "applied",
        "claix.task_id": taskId,
        "claix.principal_id": pending[0]?.principal ?? null,
        "claix.agent_id": pending[0]?.agent ?? null,
      },
    });
    const skipped = skippedSteps(loaded.writes);
    return {
      ok: true as const,
      task_id: taskId,
      status: "applied" as const,
      steps: pending.length,
      ...(options.allowPartial && skipped.length ? { partial: true, skipped_steps: skipped } : {}),
    };
  } catch (error) {
    unclaimTaskRollback(loaded.root, ids);
    const failed = error instanceof TaskStepError ? error.step : stepOf(pending[0], "rollback_apply_failed");
    return {
      ok: false as const,
      status: 409,
      code: failed.code,
      message: error instanceof Error ? error.message : "The task rollback failed and was rolled back.",
      failed_step: failed,
    };
  }
}

class TaskStepError extends Error {
  constructor(readonly step: StepFail, message: string) {
    super(message);
  }
}

async function runTaskApply(ctx: CoreContext, root: string, steps: RollbackRecord[]) {
  const target = ctx.target;
  if (!target) throw new HttpError(503, "database_not_configured", ctx.env.dbIssues.join(" "));
  const dialect = dialectOf(target.settings.engine);
  let current: RollbackRecord | undefined;
  if (dialect === "postgres") {
    await withPostgresWrite(target, async (run) => {
      await run("begin isolation level read committed");
      try {
        for (const step of steps) {
          current = step;
          await applyPostgresStep(run, root, step);
        }
        await run("commit");
      } catch (error) {
        await run("rollback").catch(() => {});
        throw error;
      }
    });
    return;
  }
  if (dialect === "mysql") {
    await withMysqlWrite(target, async (conn) => {
      await conn.query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED");
      await conn.query("START TRANSACTION READ WRITE");
      try {
        const session = mysqlSession(conn, target.settings.engine === "mysql" || target.settings.engine === "mariadb" ? target.settings.database : "");
        for (const step of steps) {
          current = step;
          await assertStepInvariants(session, step, "parent");
          const plan = mysqlPlanFromProbes(step.probes!);
          await applyMysqlRollback(conn, plan, {
            nested: true,
            afterDml: () => assertStepInvariants(session, step, "sibling"),
          });
        }
        await conn.commit();
      } catch (error) {
        await conn.rollback().catch(() => {});
        throw wrapStep(current ? [current] : steps, error);
      }
    });
    return;
  }
  if (dialect === "sqlserver") {
    await withSqlServerWrite(target, async (conn) => {
      await conn.query("SET XACT_ABORT ON; BEGIN TRANSACTION;");
      try {
        const session = sqlServerSession(conn);
        for (const step of steps) {
          current = step;
          const sql = await readRollbackSql(root, step);
          const parts = splitApplyScript("sqlserver", sql);
          await assertStepInvariants(session, step, "parent");
          if (parts.body.trim()) await conn.exec(parts.body);
          await assertStepInvariants(session, step, "sibling");
        }
        await conn.query("COMMIT TRANSACTION;");
      } catch (error) {
        await conn.query("IF @@TRANCOUNT <> 0 ROLLBACK TRANSACTION;").catch(() => {});
        throw wrapStep(current ? [current] : steps, error);
      }
    });
    return;
  }
  await withSqliteWrite(target, async (conn) => {
    conn.exec("BEGIN IMMEDIATE");
    try {
      const session = sqliteSession(conn, target.settings.schema);
      for (const step of steps) {
        current = step;
        const sql = await readRollbackSql(root, step);
        const parts = splitApplyScript("sqlite", sql);
        await assertStepInvariants(session, step, "parent");
        if (parts.body.trim()) conn.exec(parts.body);
        await assertStepInvariants(session, step, "sibling");
      }
      conn.exec("COMMIT");
    } catch (error) {
      try { conn.exec("ROLLBACK"); } catch { /* already closed */ }
      throw wrapStep(current ? [current] : steps, error);
    }
  });
}

async function applyPostgresStep(run: (sql: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[]; count: number }>, root: string, step: RollbackRecord) {
  const sql = await readRollbackSql(root, step);
  const script = postgresApplyScript(sql, [
    ...sessionSettingsFor("postgres", { schema: step.probes?.schema, scope: "local" }),
    ...currentRlsSetupSql(),
  ]);
  const parts = splitApplyScript("postgres", script);
  const session = pgSession(async (text, params) => (await run(text, params.map((value, i) => pgParam(value, i)))).rows);
  try {
    await assertStepInvariants(session, step, "parent");
    if (parts.body.trim()) await run(parts.body);
    const schema = step.probes?.schema || "public";
    await run(`SET LOCAL search_path = ${schema === "public" ? "public" : `"${schema.replaceAll('"', '""')}"`}, pg_temp`);
    await assertStepInvariants(session, step, "sibling");
  } catch (error) {
    throw wrapStep([step], error);
  }
}

async function assertStepInvariants(session: Session, record: RollbackRecord, which: "parent" | "sibling") {
  if (!record.invariants?.length || !record.probes) return;
  const split = splitInvariants(record.invariants, record.probes.schema, record.probes.table);
  const list = which === "parent" ? split.parent : split.sibling;
  if (!list.length) return;
  const result = await probeInvariants({ session, plan: record.probes, invariants: list, tenantId: record.tenantId });
  if (!result.ok) {
    throw new TaskStepError(stepOf(record, result.error ? "rollback_verify_failed" : "rollback_invariant_drifted"), "A rollback invariant no longer holds.");
  }
}

function wrapStep(steps: RollbackRecord[], error: unknown): TaskStepError {
  if (error instanceof TaskStepError) return error;
  const step = steps[0];
  const code = error instanceof RollbackApplyRefused ? error.code : "rollback_apply_failed";
  return new TaskStepError(stepOf(step, code), error instanceof Error ? error.message : "The task rollback failed and was rolled back.");
}

export { findRollback };
