// The decision. Pure orchestration over a read-only session: classify the SQL, find
// the rules that watch its table and operation, re-check them against the live
// catalog, build the affected rows, compile every rule and read one result row.
// No model is involved anywhere. Any doubt ends in a denial with its reason.
import { createHash, randomUUID } from "node:crypto";
import { checkPolicyRule, type Expr, type GuardOperation, type PolicyRule, type PolicySchema, referencedTables, type SchemaColumn } from "./policy.ts";
import { actionCovered, type DmlOperation, type StatementOperation, type StructuralOperation } from "./statements.ts";
import { checkQuery, type CompileCtx, type CompiledRule, compileRule, Unsupported } from "./compile.ts";
import { analyzeMysql, buildMysqlBatchConflictQuery, buildMysqlConflictRows, buildMysqlRows, type MysqlPlan, type UniqueKey } from "./mysql.ts";
import { analyzePg, buildPgConflictRows, buildPgRows, type PgPlan } from "./pg.ts";
import { prepareRollback } from "./rollback/prepare.ts";
import type { RollbackDefaults } from "./rollback/store.ts";
import type { RollbackPreparation } from "./rollback/types.ts";
import { analyzeSqlServer } from "./sqlserver.ts";
import { analyzeSqlite } from "./sqlite.ts";
import type { Session } from "./session.ts";
import { hashPks, hashStatement, readPksHash } from "./approval.ts";
import { readSideEffects, readUniqueKeys, riskyFkAction, triggerEventsOf } from "./side-effects.ts";
import { denyTenantMismatch, tenantColumns } from "./tenant.ts";
import { type Analysis, Denied, type Dialect, type LiveTable, type RowSet, type TableName } from "./types.ts";
import type { CompiledScope } from "../retrieve/scope-rewrite.ts";
import type { ActionReservation, ActionScope, ActionWindowStore } from "./action-window.ts";
import { inspectPlanGuard } from "./plan/inspect.ts";
import { mergePlanGuards, planGuardActive } from "./plan/types.ts";
import { buildChangesPreview, mergePreview } from "./preview.ts";
import { readProjectedRows, scopedWitnessColumns, whereColumnsOf, witnessFromRows, witnessModeOf } from "./witness.ts";
import { ddlForbiddenStatement, evaluateManagedDdl, managedDdlNeedsRlsCatalog, nonTransactionalDdl, rlsPoliciesFromRows, securityPolicyImpact, type PolicyUse, type RlsPolicyRef } from "./ddl-policy.ts";
import { attachCatalogWitness } from "./ddl/preflight.ts";

type Structural = Extract<Analysis, { kind: "structural" }>;
type Dml = Extract<Analysis, { kind: "dml" }>;

export type StoredRule = {
  guardId: string;
  guardName: string;
  revision: number;
  operation: GuardOperation;
  id: string;
  rule: PolicyRule;
  /** Set when the guard has rollback enabled; absolute row cap before min with global defaults. */
  rollbackMaxRows?: number;
  rollbackScope?: "strict" | "rows_only";
  /** Guard allow_lossy: accept a schema_lossy structural inverse. */
  allowLossy?: boolean;
  /** When true, an allow verdict may execute the approved DML or managed DDL. */
  executeOnAllow?: boolean;
  /** Metadata lock wait for managed DDL. Default 3000 ms. */
  lockTimeoutMs?: number;
  /** Guard opted in to a schema change that weakens an active security policy. */
  allowSecurityPolicyMutation?: boolean;
  planGuard?: import("./plan/types.ts").PlanGuardConfig;
  rollbackMaxAgeMs?: number | null;
  rollbackInvariants?: import("./rollback/invariants.ts").RollbackInvariant[];
  rollbackAllowTriggers?: boolean;
  rollbackAllowCascade?: boolean;
  preview?: import("./preview.ts").PreviewConfig;
  /** scoped (default) hashes PK + policy/WHERE/SET columns. full_row hashes every stored column. */
  stateWitness?: import("./witness.ts").WitnessMode;
};

export type Violation = {
  guard_id: string | null;
  guard_name: string | null;
  rule_id: string | null;
  rule_title: string | null;
  code: string;
  message: string;
};

export type Decision = {
  allowed: boolean;
  needsApproval: boolean;
  code: string;
  reason: string;
  operation: StatementOperation | "unknown";
  table: string | null;
  rowCount: number | null;
  violations: Violation[];
  rulesChecked: number;
  rollback?: RollbackPreparation;
  cascadeTables?: string[];
  pksHash?: string | null;
  actionSums?: Record<string, number>;
  /** needs_approval: every rule that asked for the approval (or could not be evaluated). */
  approvalRuleIds?: string[];
  /** recent_actions counts observed by the first check, reused by the write recheck. */
  recentCounts?: Record<string, number>;
  planSummary?: import("./plan/types.ts").PlanSummary | null;
  changesPreview?: import("./preview.ts").ChangesPreview | null;
  /** sha256:... of the scoped (or full_row) state witness. */
  stateWitness?: string | null;
  witness?: import("./witness.ts").StateWitness | null;
  /** True when stateWitness is a CatalogWitness, so a mismatch is schema_state_drift. */
  catalogWitness?: boolean;
  nonTransactionalDdl?: boolean;
  warnings?: string[];
};

export type CheckInput = {
  dialect: Dialect;
  sql: string;
  params: unknown[];
  rules: StoredRule[];
  /** Schema the check session resolves unqualified names to: "public" in PostgreSQL, the connection database in MySQL. */
  sessionSchema: string;
  /** allow: pass when no guard file watches this table. deny: treat as a denial (fail-closed). */
  unmatched: "allow" | "deny";
  now: string;
  open: <T>(work: (session: Session) => Promise<T>) => Promise<T>;
  recent: (windowSeconds: number, sameTable: boolean, operation: GuardOperation, table: string, scope?: ActionScope) => Promise<number>;
  actions?: ActionWindowStore;
  actorId?: string | null;
  tenantKey?: string | null;
  taskId?: string | null;
  principalId?: string | null;
  agentId?: string | null;
  identityClaims?: Record<string, string | number | boolean>;
  /** When set, allowed writes capture reverse SQL under the given decision id. */
  rollback?: { decisionId: string; defaults: RollbackDefaults };
  /**
   * Id the caller later writes the guard.check trace under. The check reserves its
   * recent_actions slot under it and the trace keeps or drops it. Falls back to
   * rollback.decisionId. Without either, the slot is released when check returns.
   */
  decisionId?: string;
  /**
   * The write-transaction recheck. This decision already holds its recent_actions
   * reservation, so the window is read without that slot and is not reserved again.
   */
  windowHeld?: boolean;
  /** When set, recent_actions uses these counts instead of reading the live window. */
  frozenRecent?: Map<string, number>;
  /** Identifies the database, so cached catalog facts are not shared across targets. */
  targetKey?: string;
  /** Compiled tenant scope from x-claix-tenant-conf / x-claix-tenant-vars. Null means no tenant filter. */
  tenant?: CompiledScope | null;
  /** Retrieve masks keyed by table, applied to changes_preview. */
  retrieveMasks?: Record<string, Record<string, import("../retrieve/mask.ts").MaskPreset>>;
  /** execute_on_allow captures rollback inside the write transaction, not on the outer preflight. */
  skipRollbackCapture?: boolean;
  /** Retrieve routes, tenant columns and other Guard predicates a managed schema change must not break. */
  policyUses?: PolicyUse[];
  /**
   * PostgreSQL pg_policies already read for this check.
   * Undefined means the fence reads them when a managed schema change needs the catalog.
   * An array, including empty, skips that read.
   */
  rlsPolicies?: RlsPolicyRef[];
  /** When set, RLS weakening is denied even if the guard is check-only. */
  rlsBridge?: boolean;
  /** READ ONLY catalog session on the DDL target. Absent in unit checks that do not open a database. */
  catalog?: {
    engine: "postgres" | "mysql" | "mariadb" | "sqlserver" | "sqlite";
    principalId: string | null;
    primaryDatabase: string;
    database?: string;
    /** When host or port differ, compare a live catalog identity from the primary DSN too. */
    requireSharedCatalog?: boolean;
    identityCache?: Map<string, string>;
    identityCacheKey?: string;
    openPrimary?: <T>(work: (query: (sql: string, params?: unknown[]) => Promise<Record<string, unknown>[]>) => Promise<T>) => Promise<T>;
    open: <T>(work: (query: (sql: string, params?: unknown[]) => Promise<Record<string, unknown>[]>) => Promise<T>) => Promise<T>;
  };
};

const NO_GUARDS_DENY = "No guard is configured. Guard denies the statement: only what a permission allows can pass.";

function noGuards(_input: CheckInput, extra: Partial<Decision> = {}): Decision {
  return decision(false, "no_guards", NO_GUARDS_DENY, { ...extra, violations: [statementViolation("no_guards", NO_GUARDS_DENY)] });
}

const NOT_PERMITTED = "This write does not match any active permission. Guard only lets through what a rule allows; everything else is denied.";

const decision = (allowed: boolean, code: string, reason: string, extra: Partial<Decision> = {}): Decision => ({
  allowed,
  needsApproval: false,
  code,
  reason,
  operation: "unknown",
  table: null,
  rowCount: null,
  violations: [],
  rulesChecked: 0,
  ...extra,
});

const statementViolation = (code: string, message: string): Violation => ({ guard_id: null, guard_name: null, rule_id: null, rule_title: null, code, message });

const ruleViolation = (rule: StoredRule, code: string, message: string): Violation => ({
  guard_id: rule.guardId,
  guard_name: rule.guardName,
  rule_id: rule.id,
  rule_title: rule.rule.title,
  code,
  message,
});

/** Fail-closed capture: when a matching guard has rollback on, a capture error denies the write. */
async function attachRollback(
  input: CheckInput,
  result: Decision,
  matching: StoredRule[],
  analysis: Dml | Structural,
  session?: Session,
  table?: LiveTable,
): Promise<Decision> {
  const limits = matching.flatMap((rule) => rule.rollbackMaxRows === undefined ? [] : [rule.rollbackMaxRows]);
  if (!result.allowed || !input.rollback || limits.length === 0) return result;
  if (input.skipRollbackCapture && analysis.kind === "dml") return result;
  if (!input.rollback.defaults.enabled) return { ...result, rollback: { status: "plan_disabled" } };
  const maxRows = Math.min(input.rollback.defaults.maxRows, ...limits);
  const rollbackRules = matching.filter((rule) => rule.rollbackMaxRows !== undefined);
  const rowsOnly = rollbackRules.length > 0 && rollbackRules.every((rule) => rule.rollbackScope === "rows_only");
  const allowLossy = rollbackRules.length > 0 && rollbackRules.every((rule) => rule.allowLossy === true);
  const ages = rollbackRules.flatMap((rule) => rule.rollbackMaxAgeMs ? [rule.rollbackMaxAgeMs] : []);
  const maxAgeMs = ages.length ? Math.min(...ages) : null;
  const invariants = rollbackRules.flatMap((rule) => rule.rollbackInvariants ?? []);
  try {
    const rollback = await prepareRollback({
      dialect: input.dialect,
      sql: input.sql,
      params: input.params,
      analysis,
      decisionId: input.rollback.decisionId,
      maxRows,
      retentionDays: input.rollback.defaults.retentionDays,
      session,
      table,
      open: input.open,
      rowsOnly,
      allowLossy,
      maxAgeMs,
      invariants: invariants.length ? invariants : undefined,
      tenantId: tenantIdOf(input.tenant),
      casColumns: table && analysis.kind === "dml" ? scopedWitnessColumns(matching, table, analysis, input.dialect, input.tenant ? tenantColumns(input.tenant, table.schema, table.name) : [], witnessModeOf(matching)) : undefined,
      ignoreColumns: input.rollback?.defaults.ignoreColumns,
      maxCaptureBytes: input.rollback.defaults.maxCaptureBytes,
      catalog: analysis.kind === "structural" && input.catalog
        ? {
          engine: input.catalog.engine,
          principalId: input.catalog.principalId,
          defaultSchema: input.sessionSchema,
          open: input.catalog.open,
        }
        : undefined,
    });
    return { ...result, rollback };
  } catch (error) {
    if (!(error instanceof Denied)) throw error;
    return decision(false, error.code, error.reason, {
      operation: result.operation,
      table: result.table,
      rowCount: result.rowCount,
      rulesChecked: result.rulesChecked,
      violations: [statementViolation(error.code, error.reason)],
    });
  }
}

function split(qualified: string): TableName {
  const dot = qualified.indexOf(".");
  return dot < 0 ? { schema: null, name: qualified } : { schema: qualified.slice(0, dot), name: qualified.slice(dot + 1) };
}

function visit(expr: unknown, fn: (node: Record<string, unknown>) => void) {
  if (Array.isArray(expr)) expr.forEach((item) => visit(item, fn));
  else if (expr && typeof expr === "object") {
    fn(expr as Record<string, unknown>);
    Object.values(expr).forEach((item) => visit(item, fn));
  }
}

/** Target columns a rule reads through new/old, changed or written. */
function targetColumns(expr: Expr, out: Set<string>) {
  visit(expr, (node) => {
    if ((node.op === "col" || node.op === "changed" || node.op === "written") && typeof node.column === "string") out.add(node.column);
  });
}

function ruleUsesIdentity(rule: StoredRule): boolean {
  let found = false;
  visit(rule.rule.deny_when, (node) => {
    if (node.op === "identity") found = true;
  });
  if (rule.rule.needs_approval_when) {
    visit(rule.rule.needs_approval_when, (node) => {
      if (node.op === "identity") found = true;
    });
  }
  return found;
}

function orAll(exprs: Expr[]): Expr {
  if (exprs.length === 1) return exprs[0];
  if (exprs.length <= 20) return { op: "or", args: exprs };
  const mid = Math.ceil(exprs.length / 2);
  return { op: "or", args: [orAll(exprs.slice(0, mid)), orAll(exprs.slice(mid))] };
}

type RecentKey = {
  window: number;
  same: boolean;
  scope: ActionScope;
  maxRows?: number;
  maxSum?: { column: string; mode: "new" | "abs_delta"; limit: number };
};

function recentKeys(expr: Expr): RecentKey[] {
  const keys: RecentKey[] = [];
  visit(expr, (node) => {
    if (node.op !== "recent_actions") return;
    const scope = node.scope === "tenant" || node.scope === "actor" || node.scope === "task" || node.scope === "principal" || node.scope === "agent" ? node.scope : "global";
    const maxSum = node.max_sum && typeof node.max_sum === "object"
      ? node.max_sum as RecentKey["maxSum"]
      : undefined;
    keys.push({
      window: Number(node.window_seconds),
      same: node.same_table === true,
      scope,
      maxRows: typeof node.max_rows === "number" ? node.max_rows : undefined,
      maxSum,
    });
  });
  return keys;
}

function recentId(key: RecentKey) {
  return `${key.window}:${key.same}:${key.scope}`;
}

function collectRecent(rules: StoredRule[]): RecentKey[] {
  const keys: RecentKey[] = [];
  for (const rule of rules) {
    keys.push(...recentKeys(rule.rule.deny_when));
    if (rule.rule.needs_approval_when) keys.push(...recentKeys(rule.rule.needs_approval_when));
  }
  return keys;
}

type Window = { recent: Map<string, number>; reservation: ActionReservation | null };

/**
 * Reads the recent_actions counts and, with an action store, reserves this write's
 * slot with no await in between: a concurrent check already counts it.
 */
async function openWindow(
  input: CheckInput,
  keys: RecentKey[],
  operation: DmlOperation,
  table: string,
  reserveKey: string,
): Promise<Window | Decision> {
  for (const key of keys) {
    if (key.scope === "actor" && !input.actorId) {
      const reason = "A rule scopes recent_actions to the actor, but x-claix-actor-id is missing. Guard denies the write.";
      return decision(false, "missing_actor", reason, { operation, table, violations: [statementViolation("missing_actor", reason)] });
    }
    if (key.scope === "tenant" && !input.tenantKey) {
      const reason = "A rule scopes recent_actions to the tenant, but tenant headers are missing. Guard denies the write.";
      return decision(false, "missing_tenant", reason, { operation, table, violations: [statementViolation("missing_tenant", reason)] });
    }
    if (key.scope === "task" && !input.taskId) {
      const reason = "A rule scopes recent_actions to the task, but task_id is missing. Guard denies the write.";
      return decision(false, "missing_task_id", reason, { operation, table, violations: [statementViolation("missing_task_id", reason)] });
    }
    if (key.scope === "principal" && !input.principalId) {
      const reason = "A rule scopes recent_actions to the principal, but principal_id is missing. Guard denies the write.";
      return decision(false, "missing_principal_id", reason, { operation, table, violations: [statementViolation("missing_principal_id", reason)] });
    }
    if (key.scope === "agent" && !input.agentId) {
      const reason = "A rule scopes recent_actions to the agent, but agent_id is missing. Guard denies the write.";
      return decision(false, "missing_agent_id", reason, { operation, table, violations: [statementViolation("missing_agent_id", reason)] });
    }
  }
  const recent = new Map<string, number>();
  if (input.frozenRecent) return { recent: input.frozenRecent, reservation: null };
  const actions = input.actions;
  if (actions) {
    for (const key of keys) {
      const id = recentId(key);
      if (recent.has(id)) continue;
      recent.set(id, actions.count({
        windowSeconds: key.window,
        sameTable: key.same,
        operation,
        table,
        scope: key.scope,
        tenant: input.tenantKey,
        actor: input.actorId,
        task: input.taskId,
        principal: input.principalId,
        agent: input.agentId,
      }, input.windowHeld ? reserveKey : undefined));
    }
    if (input.windowHeld) return { recent, reservation: null };
    // Reserved even without limits here: once a decision id holds any reservation the
    // trace stops recording it, and windows on other tables may still count this write.
    const reservation = actions.reserve
      ? actions.reserve(reserveKey, {
        at: Date.now(),
        operation,
        table,
        rows: 0,
        sums: {},
        tenant: input.tenantKey ?? null,
        actor: input.actorId ?? null,
        task: input.taskId ?? null,
        principal: input.principalId ?? null,
        agent: input.agentId ?? null,
      })
      : null;
    return { recent, reservation };
  }
  for (const key of keys) {
    const id = recentId(key);
    if (recent.has(id)) continue;
    recent.set(id, await input.recent(key.window, key.same, operation, table, key.scope));
  }
  return { recent, reservation: null };
}

async function batchSum(
  session: Session,
  dialect: Dialect,
  rows: RowSet,
  column: string,
  mode: "new" | "abs_delta",
  operation: GuardOperation,
): Promise<number | null> {
  const i = rows.index.get(column);
  if (i === undefined) return null;
  if (rows.unknown.has(column)) return null;
  const expr = mode === "abs_delta" && operation !== "insert" && rows.hasOld
    ? `ABS(n_${i} - o_${i})`
    : `ABS(n_${i})`;
  const cte = dialect === "postgres" ? `__claix_rows AS MATERIALIZED` : `__claix_rows AS`;
  const result = await session.run(`WITH ${cte} (${rows.sql}) SELECT COALESCE(SUM(${expr}), 0) AS total FROM __claix_rows`, rows.params);
  return Number(result.total ?? 0);
}

async function enforceCaps(
  input: CheckInput,
  session: Session,
  dialect: Dialect,
  rows: RowSet,
  keys: RecentKey[],
  operation: GuardOperation,
  table: string,
  rowCount: number,
  reservation: ActionReservation | null,
): Promise<{ denial: Decision | null; sums: Record<string, number> }> {
  const sums: Record<string, number> = {};
  const current = new Map<string, number | null>();
  for (const key of keys) {
    if (!key.maxSum) continue;
    const id = `${key.maxSum.column}:${key.maxSum.mode}`;
    if (!current.has(id)) current.set(id, await batchSum(session, dialect, rows, key.maxSum.column, key.maxSum.mode, operation));
  }
  // No await from here on: the totals are read and this write's share is set in one step.
  // The store holds this write's own reservation, so used already includes rowCount once set;
  // until set() it carries 0 rows and no sums, which is what the comparison below adds.
  for (const key of keys) {
    const query = {
      windowSeconds: key.window,
      sameTable: key.same,
      operation,
      table,
      scope: key.scope,
      tenant: input.tenantKey,
      actor: input.actorId,
      task: input.taskId,
      principal: input.principalId,
      agent: input.agentId,
    };
    if (key.maxRows !== undefined) {
      const used = input.actions ? input.actions.sumRows(query, input.windowHeld ? input.decisionId ?? input.rollback?.decisionId : undefined) : 0;
      if (used + rowCount > key.maxRows) {
        const reason = `This write would exceed max_rows ${key.maxRows} in the last ${key.window} seconds.`;
        return { denial: decision(false, "recent_rows_exceeded", reason, { operation, table, rowCount, violations: [statementViolation("recent_rows_exceeded", reason)] }), sums };
      }
    }
    if (key.maxSum) {
      const value = current.get(`${key.maxSum.column}:${key.maxSum.mode}`) ?? null;
      if (value === null) {
        const reason = `Guard cannot compute max_sum on ${key.maxSum.column} before the write runs.`;
        return { denial: decision(false, "recent_sum_unverified", reason, { operation, table, rowCount, violations: [statementViolation("recent_sum_unverified", reason)] }), sums };
      }
      sums[key.maxSum.column] = value;
      const used = input.actions ? input.actions.sumColumn(query, key.maxSum.column, input.windowHeld ? input.decisionId ?? input.rollback?.decisionId : undefined) : 0;
      if (used + value > key.maxSum.limit) {
        const reason = `This write would exceed max_sum ${key.maxSum.limit} on ${key.maxSum.column} in the last ${key.window} seconds.`;
        return { denial: decision(false, "recent_sum_exceeded", reason, { operation, table, rowCount, violations: [statementViolation("recent_sum_exceeded", reason)] }), sums };
      }
    }
  }
  reservation?.set(rowCount, sums);
  return { denial: null, sums };
}

const STALE = (issues: { code: string }[]) =>
  `The rule no longer fits the current schema (${issues.slice(0, 3).map((issue) => issue.code).join(", ")}). Review it or author it again.`;

/** Splits rules into those that still fit the live schema and rule_stale violations. */
function fitRules(rules: StoredRule[], operation: GuardOperation, schema: PolicySchema, table: string): { usable: StoredRule[]; stale: Violation[] } {
  const usable: StoredRule[] = [];
  const stale: Violation[] = [];
  for (const rule of rules) {
    const scoped = { ...rule.rule, applies_to: rule.rule.applies_to.includes("*") ? ["*"] : [table] };
    const { issues } = checkPolicyRule(scoped, operation, schema);
    if (issues.length > 0) stale.push(ruleViolation(rule, "rule_stale", STALE(issues)));
    else usable.push(rule);
  }
  return { usable, stale };
}

/** Target columns the row set must carry for these rules, the primary key and the tenant scope. */
function neededColumns(rules: StoredRule[], live: LiveTable, tenant: CompiledScope | null | undefined, written: string[] = []): string[] {
  const needed = new Set<string>();
  rules.forEach((rule) => {
    targetColumns(rule.rule.deny_when, needed);
    if (rule.rule.needs_approval_when) targetColumns(rule.rule.needs_approval_when, needed);
  });
  collectRecent(rules).forEach((key) => {
    if (key.maxSum) needed.add(key.maxSum.column);
  });
  live.columns.filter((col) => col.isPrimaryKey).forEach((col) => needed.add(col.name));
  if (tenant) tenantColumns(tenant, live.schema, live.name).forEach((name) => {
    const liveCol = live.columns.find((col) => col.name === name || col.name.toLowerCase() === name.toLowerCase());
    if (liveCol) needed.add(liveCol.name);
  });
  // Written columns must be read live: a cached catalog can still list a column
  // that ALTER TABLE removed, and the preflight SELECT then fails closed.
  for (const name of written) {
    const liveCol = live.columns.find((col) => col.name === name || col.name.toLowerCase() === name.toLowerCase());
    if (liveCol) needed.add(liveCol.name);
  }
  return [...needed];
}

function writtenColumns(dialect: Dialect, plan: unknown): string[] {
  if (dialect === "postgres") {
    const pg = plan as PgPlan;
    if (pg.kind === "update") return [...pg.sets.keys()];
    if (pg.kind === "insert") return pg.cols ?? [];
    return [];
  }
  const mysql = plan as MysqlPlan;
  if (mysql.kind === "update") return mysql.sets.map((item) => item.column);
  if (mysql.kind === "insert") return mysql.cols ?? [];
  return [];
}

function writtenOf(dialect: Dialect, plan: unknown): string[] {
  if (dialect === "sqlite" || dialect === "sqlserver") return writtenColumns("mysql", plan);
  return writtenColumns(dialect, plan);
}

function tenantIdOf(scope: CheckInput["tenant"]): string | null {
  if (!scope) return null;
  const fallback: string[] = [];
  for (const conjunctions of scope.tables.values()) {
    for (const conjunction of conjunctions) {
      for (const predicate of conjunction) {
        if (predicate.values.length !== 1) continue;
        const value = String(predicate.values[0]);
        if (predicate.column.toLowerCase() === "tenant_id") return value;
        fallback.push(value);
      }
    }
  }
  return fallback.length === 1 ? fallback[0] : null;
}

type Outcome = { total: number; violations: Violation[]; approvals: Violation[] };

/**
 * Compiles and evaluates one row set against its rules in a single query. total is
 * the uncapped number of candidate rows: an allow rule covers the write only when it
 * holds on every one of them, whichever the database picks under a LIMIT.
 */
async function evaluate(
  session: Session,
  ctx: CompileCtx,
  live: LiveTable,
  rules: StoredRule[],
  allowlist: boolean,
  requireAllow: boolean,
): Promise<Outcome> {
  const violations: Violation[] = [];
  const approvals: Violation[] = [];
  const compiled: { rule: StoredRule; out: CompiledRule; kind: "deny" | "approval" | "allow" }[] = [];
  const allowRules = rules.filter((rule) => rule.rule.effect === "allow");
  const denyRules = rules.filter((rule) => rule.rule.effect !== "allow");
  for (const rule of denyRules) {
    try {
      compiled.push({ rule, kind: "deny", out: compileRule(rule.rule, ctx, live) });
    } catch (error) {
      if (!(error instanceof Unsupported)) throw error;
      violations.push(ruleViolation(rule, "rule_unsupported", error.reason));
    }
  }
  const cover = allowRules.length > 0 ? orAll(allowRules.map((rule) => rule.rule.deny_when)) : null;
  if (cover && allowRules[0]) {
    try {
      compiled.push({ rule: allowRules[0], kind: "allow", out: compileRule({ ...allowRules[0].rule, deny_when: cover, on_unknown: "deny" }, ctx, live) });
    } catch (error) {
      if (!(error instanceof Unsupported)) throw error;
      violations.push(ruleViolation(allowRules[0], "rule_unsupported", error.reason));
    }
  }
  // One compiled condition per approval rule, so the decision names every rule that asked.
  const approvalRules = (allowlist ? allowRules : rules).filter((rule) => rule.rule.needs_approval_when && rule.rule.needs_approval_message);
  for (const rule of approvalRules) {
    const when = rule.rule.needs_approval_when as Expr;
    const expr: Expr = allowlist && cover ? { op: "and", args: [cover, when] } : when;
    try {
      compiled.push({ rule, kind: "approval", out: compileRule({ ...rule.rule, deny_when: expr }, ctx, live) });
    } catch (error) {
      if (!(error instanceof Unsupported)) throw error;
      approvals.push(ruleViolation(rule, "needs_approval", error.reason));
    }
  }

  const result = await session.run(checkQuery(ctx.dialect, ctx.rows, compiled.map((item) => item.out)), ctx.rows.params);
  const n = (key: string) => Number(result[key] ?? 0);
  const total = n("row_count");
  if (ctx.rows.repeats && n("repeats") > 0) {
    violations.unshift(statementViolation(
      "ambiguous_update_join",
      "The UPDATE ... FROM joins one row of the table to several rows of another: PostgreSQL would pick one at random and Guard cannot know which.",
    ));
  }
  compiled.forEach(({ rule, kind }, i) => {
    const message = kind === "approval" ? (rule.rule.needs_approval_message ?? "") : rule.rule.deny_message;
    if (kind === "allow") {
      const covered = n(`hit_${i}`) === total && n(`unk_${i}`) === 0 && n(`omit_${i}`) === 0;
      if (total > 0 && !covered) {
        const reason = n(`omit_${i}`) > 0
          ? "A column a permission needs is missing, so Guard cannot prove the write is allowed and denies it."
          : NOT_PERMITTED;
        violations.push(statementViolation("not_permitted", reason));
      } else if (total === 0 && allowRules.some(ruleUsesIdentity)) {
        violations.push(statementViolation(
          "not_permitted",
          "Guard cannot prove an identity permission when no matching rows are visible.",
        ));
      }
      return;
    }
    if (kind === "deny") {
      if (n(`hit_${i}`) > 0) violations.push(ruleViolation(rule, "rule_denied", message));
      else if (n(`omit_${i}`) > 0) {
        violations.push(ruleViolation(rule, "omitted_column", `${message} The statement does not send a column this rule needs (or uses DEFAULT), so Guard cannot check it.`));
      } else if (n(`unk_${i}`) > 0 && rule.rule.on_unknown === "deny") {
        violations.push(ruleViolation(rule, "rule_unknown", `${message} With the current data the rule cannot be decided (there are NULL values) and it is set to deny in that case.`));
      }
      return;
    }
    if (n(`hit_${i}`) > 0) approvals.push(ruleViolation(rule, "needs_approval", message));
    else if (n(`omit_${i}`) > 0 || n(`unk_${i}`) > 0) {
      approvals.push(ruleViolation(rule, "needs_approval", `${message} A value this approval needs is missing, so the write waits for a person.`));
    }
  });
  if (requireAllow && allowRules.length === 0 && violations.length === 0 && total > 0) {
    violations.push(statementViolation("not_permitted", NOT_PERMITTED));
  }
  return { total, violations, approvals };
}

/** Approval binding for a capped write: every candidate row plus the cap. */
async function cappedPksHash(session: Session, dialect: Dialect, live: LiveTable, rows: RowSet, operation: DmlOperation): Promise<string | null> {
  const hash = await readPksHash(session, dialect, live, { ...rows, cap: null }, operation);
  if (hash === null || rows.cap === null) return hash;
  return createHash("sha256").update(`${hash}:limit ${rows.cap}`).digest("hex");
}

function decideStructural(
  analysis: Structural,
  input: CheckInput,
  watches: (rule: StoredRule, operation: GuardOperation, target: TableName) => boolean,
  norm: (value: string) => string,
): Decision {
  const { rules, sessionSchema } = input;
  const operation: StructuralOperation = analysis.operation;
  const first = analysis.targets[0];
  const table = !first
    ? null
    : analysis.scope === "schema"
    ? first.name
    : first.schema
    ? `${first.schema}.${first.name}`
    : first.name;
  if (rules.length === 0) return noGuards(input, { operation, table });

  // An unqualified name resolves through the agent connection's search path, which
  // Guard does not see. A deny rule on that name in any schema applies; an allow
  // rule covers it only in the configured schema.
  const hits = (rule: StoredRule, target: TableName, anySchema = false) => {
    if (rule.rule.applies_to.includes("*")) return true;
    return rule.rule.applies_to.some((name) => {
      const dot = name.indexOf(".");
      const schema = dot < 0 ? "" : name.slice(0, dot);
      const bare = dot < 0 ? name : name.slice(dot + 1);
      if (norm(bare) !== norm(target.name)) return false;
      if (target.schema === null) return anySchema || norm(schema) === norm(sessionSchema);
      return norm(schema) === norm(target.schema);
    });
  };
  const scoped = (rule: StoredRule, anySchema: boolean) => {
    if (analysis.scope !== "table" || analysis.targets.length === 0) return rule.rule.applies_to.includes("*");
    return analysis.targets.some((target) => hits(rule, target, anySchema));
  };
  const ofAction = (action: string, effect: "allow" | "deny") => rules.filter((rule) =>
    rule.operation === operation &&
    (effect === "allow" ? rule.rule.effect === "allow" : rule.rule.effect !== "allow") &&
    actionCovered(rule.rule.actions, operation, action) &&
    scoped(rule, effect === "deny")
  );
  for (const action of analysis.actions) {
    const denied = ofAction(action, "deny")[0];
    if (denied) {
      return decision(false, "rule_denied", denied.rule.deny_message, {
        operation,
        table,
        violations: ofAction(action, "deny").map((rule) => ruleViolation(rule, "rule_denied", rule.rule.deny_message)),
      });
    }
  }
  const covered = (action: string) => {
    const allows = ofAction(action, "allow");
    if (analysis.scope !== "table" || analysis.targets.length === 0) return allows.some((rule) => rule.rule.applies_to.includes("*"));
    return analysis.targets.every((target) => allows.some((rule) => hits(rule, target)));
  };
  const uncovered = analysis.actions.filter((action) => !covered(action));
  if (uncovered.length > 0) {
    if (operation === "truncate" && uncovered.includes("truncate")) {
      const hit = rules.find((rule) => rule.operation === "delete" && analysis.targets.some((target) => watches(rule, "delete", target)));
      if (hit) {
        const reason = "TRUNCATE deletes every row without going through this table's DELETE rules.";
        return decision(false, "truncate_guarded", reason, { operation: "truncate", table, violations: [ruleViolation(hit, "truncate_guarded", reason)] });
      }
    }
    const reason = `No active permission covers ${operation} (${uncovered.join(", ")}). Guard denies this statement unless a rule allows it.`;
    return decision(false, "not_permitted", reason, { operation, table, violations: [statementViolation("not_permitted", reason)] });
  }
  let pending: StoredRule | null = null;
  for (const action of analysis.actions) {
    const allows = ofAction(action, "allow");
    const plain = allows.filter((rule) => !rule.rule.needs_approval_when);
    const plainCovers = analysis.scope !== "table" || analysis.targets.length === 0
      ? plain.some((rule) => rule.rule.applies_to.includes("*"))
      : analysis.targets.every((target) => plain.some((rule) => hits(rule, target)));
    if (plainCovers) continue;
    pending = allows.find((rule) => rule.rule.needs_approval_when && rule.rule.needs_approval_message) ?? pending;
  }
  if (pending) {
    const rule = pending;
    const message = rule.rule.needs_approval_message ?? rule.rule.deny_message;
    return decision(false, "needs_approval", message, {
      operation,
      table,
      needsApproval: true,
      violations: [ruleViolation(rule, "needs_approval", message)],
    });
  }
  return decision(true, "allowed", "This statement matches an active permission.", { operation, table, rulesChecked: rules.filter((rule) => rule.operation === operation).length });
}

const PG_POLICIES_SQL = "select schemaname, tablename, policyname, qual, with_check from pg_catalog.pg_policies where schemaname = $1 and tablename = $2";
const PG_POLICIES_SCHEMA_SQL = "select schemaname, tablename, policyname, qual, with_check from pg_catalog.pg_policies where schemaname = $1";

/**
 * Managed schema changes are fenced here and still not executed.
 * Check-only structural allows (no execute_on_allow) keep the previous verdict.
 */
async function fenceManagedDdl(
  input: CheckInput,
  analysis: Structural,
  regular: Decision,
  matching: StoredRule[],
): Promise<Decision | null> {
  if (!regular.allowed && !regular.needsApproval) return null;
  const managed = matching.some((rule) => rule.executeOnAllow);
  const advisoryRls = input.rlsBridge === true;
  const deny = (code: string, reason: string): Decision => decision(false, code, reason, {
    operation: analysis.operation,
    table: regular.table,
    violations: [statementViolation(code, reason)],
  });
  const forbidden = ddlForbiddenStatement(input.sql);
  if (forbidden) return deny(forbidden.code, forbidden.reason);
  const definer = /\b(?:security\s+definer|sql\s+security\s+definer|execute\s+as|definer\s*=)/i.test(input.sql);
  if (!managed && !advisoryRls && !definer) return null;
  let rls = input.rlsPolicies;
  if (rls === undefined && input.dialect === "postgres" && managedDdlNeedsRlsCatalog(input.sql, analysis)) {
    try {
      const read = input.catalog?.open ?? (async (work) => input.open(async (session) => {
        if (!session.planRead) throw new Error("pg_policies");
        return work((sql, params = []) => session.planRead!(sql, params));
      }));
      rls = await read(async (query) => {
        const rows: Record<string, unknown>[] = [];
        if (analysis.targets.length === 0) {
          rows.push(...await query(PG_POLICIES_SCHEMA_SQL, [input.sessionSchema]));
        } else {
          for (const target of analysis.targets) {
            const schema = target.schema ?? input.sessionSchema;
            rows.push(...await query(PG_POLICIES_SQL, [schema, target.name]));
          }
        }
        return rlsPoliciesFromRows(rows);
      });
    } catch {
      return deny("ddl_policy_unverified", "Guard could not read pg_policies, so this schema change is denied.");
    }
  }
  const allowMutation = matching.some((rule) => rule.allowSecurityPolicyMutation);
  const impact = securityPolicyImpact({
    sql: input.sql,
    analysis,
    defaultSchema: input.sessionSchema,
    uses: input.policyUses ?? [],
    rls: rls ?? [],
    selfGuardIds: matching.map((rule) => rule.guardId),
  });
  if (impact && !allowMutation) return deny(impact.code, impact.reason);
  if (impact && allowMutation) {
    regular.warnings = [...(regular.warnings ?? []), impact.reason];
  }
  if (managed) {
    const hit = evaluateManagedDdl({
      sql: input.sql,
      analysis,
      defaultSchema: input.sessionSchema,
      uses: input.policyUses ?? [],
      rls: rls ?? [],
      selfGuardIds: matching.filter((rule) => rule.executeOnAllow).map((rule) => rule.guardId),
      allowMutation,
    });
    if (hit) return deny(hit.code, hit.reason);
  }
  return null;
}

export async function check(input: CheckInput): Promise<Decision> {
  const shared = input.decisionId ?? input.rollback?.decisionId ?? null;
  const key = shared ?? `check:${randomUUID()}`;
  try {
    const result = await decide(input, key);
    // A hard denial never runs; without a shared id nobody settles the slot later.
    // A write-transaction recheck already holds the slot from the first check.
    if (!input.windowHeld && (!shared || (!result.allowed && !result.needsApproval))) input.actions?.settle?.(key, false);
    return result;
  } catch (error) {
    if (!input.windowHeld) input.actions?.settle?.(key, false);
    throw error;
  }
}

async function decide(input: CheckInput, reserveKey: string): Promise<Decision> {
  const { dialect, rules } = input;
  const allowlist = rules.some((rule) => rule.rule.effect === "allow");
  const notPermitted = (extra: Partial<Decision> = {}): Decision => decision(false, "not_permitted", NOT_PERMITTED, {
    violations: [statementViolation("not_permitted", NOT_PERMITTED)],
    ...extra,
  });
  const norm = (value: string) => dialect === "postgres" ? value : value.toLowerCase();
  const watches = (rule: StoredRule, operation: GuardOperation, target: TableName) =>
    rule.operation === operation && (rule.rule.applies_to.includes("*") || rule.rule.applies_to.some((name) => {
      const table = split(name);
      return norm(table.name) === norm(target.name) && (target.schema === null || norm(table.schema ?? "") === norm(target.schema));
    }));

  let analysis: Analysis;
  try {
    analysis = dialect === "postgres"
      ? await analyzePg(input.sql, input.params)
      : dialect === "mysql"
        ? analyzeMysql(input.sql, input.params)
        : dialect === "sqlite"
          ? analyzeSqlite(input.sql, input.params)
          : analyzeSqlServer(input.sql, input.params);
  } catch (error) {
    if (!(error instanceof Denied)) throw error;
    if (rules.length === 0) return noGuards(input);
    return decision(false, error.code, error.reason, { violations: [statementViolation(error.code, error.reason)] });
  }

  if (analysis.kind === "read") return decision(true, "read_only", "This is a read. Guard only limits writes.");
  if (analysis.kind === "session") return decision(true, "session_statement", "This is a session or transaction statement.");
  if (analysis.kind === "lock") {
    if (rules.length === 0) return noGuards(input, { operation: "session_system" });
    const reason = `This statement changes the session or the server (${analysis.action}). Guard always denies it while any guard is configured: no permission can let it through.`;
    return decision(false, "session_system", reason, { operation: "session_system", violations: [statementViolation("session_system", reason)] });
  }
  if (analysis.kind === "other") {
    if (rules.length === 0) return noGuards(input);
    const reason = `Guard cannot check ${analysis.statement} and guards are configured, so it denies it.`;
    return decision(false, "unsupported_statement", reason, { violations: [statementViolation("unsupported_statement", reason)] });
  }
  if (analysis.kind === "structural") {
    const regular = decideStructural(analysis, input, watches, norm);
    const matching = rules.filter((rule) =>
      rule.operation === analysis.operation &&
      analysis.actions.some((action) => actionCovered(rule.rule.actions, analysis.operation, action)) &&
      (rule.rule.applies_to.includes("*") || (analysis.scope === "table" && analysis.targets.some((target) =>
        watches(rule, analysis.operation, { ...target, schema: target.schema ?? input.sessionSchema }))))
    );
    const fenced = await fenceManagedDdl(input, analysis, regular, matching);
    if (fenced) return fenced;
    const witnessed = await attachCatalogWitness(input, analysis, regular);
    if (witnessed && !witnessed.allowed && !witnessed.needsApproval) return witnessed;
    const decided = witnessed ?? regular;
    if (nonTransactionalDdl(input.sql)) decided.nonTransactionalDdl = true;
    return await attachRollback(input, decided, matching, analysis);
  }

  const { operation, target } = analysis;
  if (analysis.conflictUpdate) {
    const upsertDenied = rules.find((rule) =>
      rule.operation === "merge_replace" && rule.rule.effect !== "allow" &&
      actionCovered(rule.rule.actions, "merge_replace", "upsert_update") && watches(rule, "merge_replace", target)
    );
    if (upsertDenied) {
      return decision(false, "rule_denied", upsertDenied.rule.deny_message, {
        operation: "insert",
        table: target.schema ? `${target.schema}.${target.name}` : target.name,
        violations: [ruleViolation(upsertDenied, "rule_denied", upsertDenied.rule.deny_message)],
      });
    }
    const upsertAllows = rules.filter((rule) =>
      rule.operation === "merge_replace" && rule.rule.effect === "allow" && actionCovered(rule.rule.actions, "merge_replace", "upsert_update")
    );
    if (upsertAllows.length > 0 && !upsertAllows.some((rule) => watches(rule, "merge_replace", target))) {
      return notPermitted({ operation: "insert", table: target.schema ? `${target.schema}.${target.name}` : target.name });
    }
  }
  const replacePermit = analysis.replace && rules.some((rule) =>
    rule.operation === "merge_replace" && rule.rule.effect === "allow" &&
    actionCovered(rule.rule.actions, "merge_replace", "replace") && watches(rule, "merge_replace", target)
  );
  const candidates = rules.filter((rule) => watches(rule, operation, target) || (replacePermit && rule.operation === "insert" && watches(rule, "insert", target)));
  const updateOnConflict = analysis.conflictUpdate ? rules.filter((rule) => watches(rule, "update", target)) : [];
  const crossOps = analysis.replace ? rules.filter((rule) => watches(rule, "delete", target)) : [];
  if (analysis.replace && !replacePermit && (candidates.length === 0 || crossOps.length === 0)) {
    const reason = "REPLACE / INSERT OR REPLACE deletes a colliding row. Guard denies it unless the table has INSERT and DELETE permissions, or an explicit replace permission.";
    return decision(false, "replace_write_denied", reason, {
      operation: "insert",
      table: target.schema ? `${target.schema}.${target.name}` : target.name,
      violations: [statementViolation("replace_write_denied", reason)],
    });
  }
  const upsertRollback = analysis.conflictUpdate
    ? rules.filter((rule) =>
      watches(rule, "merge_replace", target) && actionCovered(rule.rule.actions, "merge_replace", "upsert_update")
    )
    : [];
  const written = target.schema ? `${target.schema}.${target.name}` : target.name;
  if (analysis.conflictUpdate && updateOnConflict.length === 0) {
    const reason = "ON CONFLICT DO UPDATE / ON DUPLICATE KEY UPDATE needs an UPDATE permission on this table. Guard denies the upsert.";
    return decision(false, "on_conflict_update_denied", reason, {
      operation: "insert",
      table: written,
      violations: [statementViolation("on_conflict_update_denied", reason)],
    });
  }
  if (candidates.length === 0 && crossOps.length === 0) {
    if (rules.length === 0) return noGuards(input, { operation, table: written });
    return notPermitted({ operation, table: written });
  }

  return await input.open(async (session) => {
    const referenced = new Set<string>();
    for (const rule of [...candidates, ...crossOps, ...updateOnConflict]) {
      referencedTables(rule.rule.deny_when).forEach((name) => referenced.add(name));
      if (rule.rule.needs_approval_when) referencedTables(rule.rule.needs_approval_when).forEach((name) => referenced.add(name));
    }
    const qualified = [...(target.schema ? [target] : []), ...[...referenced].map(split)];
    const live = await session.catalog(qualified, [...new Set([...(target.schema ? [] : [target.name]), ...analysis.refs])]);

    // The agent's session may resolve an unqualified name through another search_path or
    // default database. A name that exists in one schema only is either that table or an
    // error there, so it reads the same here as long as this session resolves it too.
    for (const ref of analysis.refs) {
      const homes = live.filter((table) => norm(table.name) === norm(ref)).map((table) => table.schema);
      if (homes.length > 1) {
        const reason = `The statement reads ${ref} without a schema and it exists in several (${homes.join(", ")}). Write schema.${ref} so Guard checks the same table the agent will read.`;
        return decision(false, "ambiguous_table", reason, { operation, table: written, violations: [statementViolation("ambiguous_table", reason)] });
      }
      if (homes.length === 1 && norm(homes[0]) !== norm(input.sessionSchema)) {
        const reason = `The statement reads ${ref} without a schema and it lives in ${homes[0]}. Write ${homes[0]}.${ref}.`;
        return decision(false, "unqualified_table", reason, { operation, table: written, violations: [statementViolation("unqualified_table", reason)] });
      }
    }

    const matches = live.filter((table) =>
      norm(table.name) === norm(target.name) && (target.schema === null || norm(table.schema) === norm(target.schema))
    );
    if (matches.length === 0) {
      const reason = `Guard cannot find table ${written} and there are guards that could watch it.`;
      return decision(false, "table_not_found", reason, { operation, table: written, violations: [statementViolation("table_not_found", reason)] });
    }
    if (matches.length > 1) {
      const reason = `${target.name} exists in several schemas (${matches.map((m) => m.schema).join(", ")}). Write schema.table so Guard knows which one.`;
      return decision(false, "ambiguous_table", reason, { operation, table: written, violations: [statementViolation("ambiguous_table", reason)] });
    }
    const liveTarget = matches[0];
    const table = `${liveTarget.schema}.${liveTarget.name}`;
    const applies = (rule: StoredRule) => rule.rule.applies_to.includes("*") || rule.rule.applies_to.some((name) => norm(name) === norm(table));
    const active = candidates.filter(applies);
    const cross = crossOps.filter(applies);
    const extra = { operation, table };

    if (active.length === 0 && !replacePermit) {
      return notPermitted(extra);
    }
    if (liveTarget.kind !== "table") {
      const reason = `${table} is a view or a foreign table. Guard only checks writes to tables.`;
      return decision(false, "not_a_table", reason, { ...extra, violations: [statementViolation("not_a_table", reason)] });
    }

    const effects = await readSideEffects(session, dialect, liveTarget.schema, liveTarget.name, input.targetKey);
    const covering = [...candidates, ...updateOnConflict, ...crossOps].filter(applies);
    const rollbackOn = covering.some((rule) => rule.rollbackMaxRows !== undefined);
    const writtenCols = writtenOf(dialect, analysis.plan).map((name) => name.toLowerCase());
    const triggerEvents = triggerEventsOf(effects);
    const triggerHits = (event: string) => triggerEvents.filter((item) => item.events.includes(event)).map((item) => item.name);
    if (rollbackOn) {
      const allowTriggers = covering.some((rule) => rule.rule.allow_triggers === true || rule.rollbackAllowTriggers === true);
      const hits = [
        ...triggerHits(operation),
        ...(operation === "insert" ? triggerHits("delete") : []),
      ];
      const uniqueHits = [...new Set(hits)];
      if (uniqueHits.length > 0 && !allowTriggers) {
        const reason = `${table} has an active ${operation.toUpperCase()} trigger (${uniqueHits.slice(0, 3).join(", ")}). Rollback cannot restore trigger side effects.`;
        return decision(false, "rollback_unsafe_trigger", reason, { ...extra, violations: [statementViolation("rollback_unsafe_trigger", reason)] });
      }
      const allowCascade = covering.some((rule) => rule.rule.allow_cascade === true || rule.rollbackAllowCascade === true);
      const risky = effects.cascade.filter((fk) => {
        if (operation === "delete" || analysis.replace === true || operation === "insert") return riskyFkAction(fk.on_delete);
        if (operation === "update" || analysis.conflictUpdate === true) {
          if (!riskyFkAction(fk.on_update)) return false;
          const referenced = (fk.referenced ?? []).map((name) => name.toLowerCase());
          if (referenced.length === 0) return true;
          return writtenCols.some((column) => referenced.includes(column));
        }
        return false;
      });
      if (risky.length > 0 && !allowCascade) {
        const detail = risky.map((fk) => `${fk.schema}.${fk.table}${fk.constraint ? ` (${fk.constraint} ON ${operation === "update" ? "UPDATE" : "DELETE"} ${fk.on_update && operation === "update" ? fk.on_update : fk.on_delete})` : ""}`).slice(0, 4);
        const cascadeTables = risky.map((fk) => `${fk.schema}.${fk.table}`);
        const reason = `${table} has inbound foreign keys that ${operation === "update" ? "update" : "delete"} related rows (${detail.join(", ")}). Rollback cannot restore those child rows.`;
        return decision(false, "rollback_unsafe_cascade", reason, {
          ...extra,
          cascadeTables,
          violations: [statementViolation("rollback_unsafe_cascade", reason)],
        });
      }
    } else {
      if (effects.triggers.length > 0 && !covering.some((rule) => rule.rule.allow_triggers === true)) {
        const reason = `${table} has user triggers or rewrite rules (${effects.triggers.slice(0, 3).join(", ")}). Guard denies the write unless a rule sets allow_triggers: true.`;
        return decision(false, "untracked_write_trigger", reason, { ...extra, violations: [statementViolation("untracked_write_trigger", reason)] });
      }
      // REPLACE deletes the colliding row; an upsert that hits a row updates it.
      const fkDelete = operation === "delete" || analysis.replace === true;
      const fkUpdate = operation === "update" || analysis.conflictUpdate === true;
      if (fkDelete || fkUpdate) {
        const risky = effects.cascade.filter((fk) => (fkDelete && riskyFkAction(fk.on_delete)) || (fkUpdate && riskyFkAction(fk.on_update)));
        if (risky.length > 0 && !covering.some((rule) => rule.rule.allow_cascade === true)) {
          const cascadeTables = risky.map((fk) => `${fk.schema}.${fk.table}`);
          const reason = `${table} has inbound foreign keys that ${fkDelete && fkUpdate ? "delete or update" : fkDelete ? "delete" : "update"} related rows (${cascadeTables.slice(0, 4).join(", ")}). Guard denies the write unless a rule sets allow_cascade: true.`;
          return decision(false, "untracked_fk_cascade", reason, {
            ...extra,
            cascadeTables,
            violations: [statementViolation("untracked_fk_cascade", reason)],
          });
        }
      }
    }

    const tables = new Map<string, LiveTable>([[table, liveTarget]]);
    for (const name of referenced) {
      const ref = split(name);
      const found = live.find((item) => norm(item.schema) === norm(ref.schema ?? "") && norm(item.name) === norm(ref.name));
      if (found) tables.set(name, found);
    }
    const schema: PolicySchema = new Map();
    for (const [name, item] of tables) {
      schema.set(name, new Map(item.columns.map((col): [string, SchemaColumn] => [col.name, { name: col.name, type: col.type, nullable: true, isPrimaryKey: col.isPrimaryKey }])));
    }

    const main = fitRules(active, operation, schema, table);
    const stale: Violation[] = [...main.stale];
    const found: Violation[] = [];
    const approvals: Violation[] = [];
    const deny = (code: string, reason: string, more: Violation[] = []) =>
      decision(false, code, reason, { ...extra, violations: [statementViolation(code, reason), ...more] });

    // MySQL and SQLite resolve ON DUPLICATE KEY / ON CONFLICT / REPLACE against every
    // unique key, not just the primary key. Read them all, or deny.
    let uniqueKeys: UniqueKey[] | undefined;
    const engine = dialect === "sqlserver" || dialect === "sqlite" ? dialect : "mysql";
    if (dialect !== "postgres" && (analysis.conflictUpdate || analysis.replace)) {
      const code = analysis.conflictUpdate ? "on_conflict_update_unverified" : "replace_write_denied";
      const read = await readUniqueKeys(session, dialect, liveTarget);
      if (read.opaque) return deny(code, `${read.opaque} Guard cannot tell which existing row this statement would hit, so it denies it.`);
      uniqueKeys = read.keys;
      try {
        const batch = buildMysqlBatchConflictQuery(analysis.plan as MysqlPlan, liveTarget, input.params, engine, uniqueKeys);
        if (batch) {
          const clash = await session.run(batch.sql, batch.params);
          if (Number(clash.n ?? 0) > 0) {
            return deny(code, "Two VALUES rows of this statement share a unique key, so one collides with a row the same statement writes. Send them as separate statements.");
          }
        }
      } catch (error) {
        if (!(error instanceof Denied)) throw error;
        return deny(code, error.reason);
      }
    }

    let rows: RowSet;
    try {
      const needed = neededColumns(main.usable, liveTarget, input.tenant, writtenOf(dialect, analysis.plan));
      for (const name of whereColumnsOf(dialect, analysis, liveTarget)) {
        if (!needed.includes(name)) needed.push(name);
      }
      for (const name of scopedWitnessColumns(main.usable, liveTarget, analysis, dialect, input.tenant ? tenantColumns(input.tenant, liveTarget.schema, liveTarget.name) : [], witnessModeOf(main.usable))) {
        if (!needed.includes(name)) needed.push(name);
      }
      rows = dialect === "postgres"
        ? await buildPgRows(analysis.plan as PgPlan, liveTarget, needed, input.params)
        : buildMysqlRows(analysis.plan as MysqlPlan, liveTarget, needed, input.params, engine);
    } catch (error) {
      if (!(error instanceof Denied)) throw error;
      return deny(error.code, error.reason, stale);
    }
    if (input.tenant) {
      const mismatch = await denyTenantMismatch(session, dialect, liveTarget, rows, operation, input.tenant);
      if (mismatch) return deny(mismatch.code, mismatch.reason);
    }

    const mainKeys = collectRecent(main.usable);
    const mainWindow = await openWindow(input, mainKeys, operation, table, reserveKey);
    if (!("recent" in mainWindow)) return mainWindow;
    const mainOutcome = await evaluate(
      session,
      { dialect, operation, rows, tables, now: input.now, recent: mainWindow.recent, identity: { principalId: input.principalId ?? null, agentId: input.agentId ?? null, claims: input.identityClaims ?? {} } },
      liveTarget,
      main.usable,
      allowlist,
      allowlist && !(analysis.replace && replacePermit),
    );
    found.push(...mainOutcome.violations);
    approvals.push(...mainOutcome.approvals);
    const rowCount = rows.cap === null ? mainOutcome.total : Math.min(mainOutcome.total, rows.cap);
    const caps = await enforceCaps(input, session, dialect, rows, mainKeys, operation, table, rowCount, mainWindow.reservation);
    if (caps.denial) return caps.denial;
    const actionSums = { ...caps.sums };

    /** The rows an upsert updates or a REPLACE deletes, checked as that operation. */
    const sideBranch = async (
      branchOperation: "update" | "delete",
      branchRules: StoredRule[],
      build: (needed: string[]) => Promise<RowSet>,
      denyCode: string,
      requireAllow: boolean,
    ): Promise<Decision | null> => {
      const fit = fitRules(branchRules, branchOperation, schema, table);
      stale.push(...fit.stale);
      let branchRows: RowSet;
      try {
        branchRows = await build(neededColumns(fit.usable, liveTarget, input.tenant, writtenOf(dialect, analysis.plan)));
      } catch (error) {
        if (!(error instanceof Denied)) throw error;
        return deny(denyCode === "" ? error.code : denyCode, error.reason);
      }
      if (input.tenant) {
        const mismatch = await denyTenantMismatch(session, dialect, liveTarget, branchRows, branchOperation, input.tenant);
        if (mismatch) return deny(mismatch.code, mismatch.reason);
      }
      const keys = collectRecent(fit.usable);
      const window = await openWindow(input, keys, branchOperation, table, reserveKey);
      if (!("recent" in window)) return window;
      const outcome = await evaluate(
        session,
        { dialect, operation: branchOperation, rows: branchRows, tables, now: input.now, recent: window.recent, identity: { principalId: input.principalId ?? null, agentId: input.agentId ?? null, claims: input.identityClaims ?? {} } },
        liveTarget,
        fit.usable,
        allowlist,
        requireAllow,
      );
      found.push(...outcome.violations);
      approvals.push(...outcome.approvals);
      const count = branchRows.cap === null ? outcome.total : Math.min(outcome.total, branchRows.cap);
      const branchCaps = await enforceCaps(input, session, dialect, branchRows, keys, branchOperation, table, count, window.reservation);
      if (branchCaps.denial) return branchCaps.denial;
      if (count === 0) window.reservation?.release();
      for (const [column, value] of Object.entries(branchCaps.sums)) actionSums[column] = (actionSums[column] ?? 0) + value;
      return null;
    };

    if (analysis.conflictUpdate) {
      const updateActive = updateOnConflict.filter(applies);
      if (updateActive.length === 0) {
        return deny("on_conflict_update_denied", "ON CONFLICT DO UPDATE / ON DUPLICATE KEY UPDATE needs an UPDATE permission on this table. Guard denies the upsert.");
      }
      // A table without any unique key cannot conflict: the upsert is a plain insert.
      if (uniqueKeys === undefined || uniqueKeys.length > 0) {
        const denial = await sideBranch(
          "update",
          updateActive,
          async (needed) => dialect === "postgres"
            ? await buildPgConflictRows(analysis.plan as PgPlan, liveTarget, needed, input.params)
            : buildMysqlConflictRows(analysis.plan as MysqlPlan, liveTarget, needed, input.params, engine, uniqueKeys),
          "",
          allowlist,
        );
        if (denial) return denial;
      }
    }
    if (analysis.replace) {
      const cross = crossOps.filter(applies);
      if (!replacePermit && cross.length === 0) {
        return deny("replace_write_denied", "REPLACE / INSERT OR REPLACE deletes a colliding row. Guard denies it unless the table has INSERT and DELETE permissions, or an explicit replace permission.");
      }
      if (uniqueKeys !== undefined && uniqueKeys.length > 0) {
        const plan = analysis.plan as MysqlPlan;
        const denial = await sideBranch(
          "delete",
          cross,
          async (needed) => buildMysqlConflictRows({ ...plan, conflictSets: [] }, liveTarget, needed, input.params, engine, uniqueKeys),
          "replace_write_denied",
          allowlist && !replacePermit,
        );
        if (denial) return denial;
      }
    }

    const coveringExecute = covering.some((rule) => rule.executeOnAllow);
    if (coveringExecute && liveTarget.columns.every((col) => !col.isPrimaryKey)) {
      return deny("execute_on_allow_requires_pk", "execute_on_allow needs a primary key so the write can be pinned to the rows Guard checked.");
    }
    const ambiguous = found.filter((item) => item.code === "ambiguous_update_join");
    const violations = [...ambiguous, ...stale, ...found.filter((item) => item.code !== "ambiguous_update_join")];
    // Deny paths skip the witness/PK materialization: the verdict is already closed.
    if (violations.length > 0) {
      return decision(false, violations[0].code, violations[0].message, {
        ...extra,
        rowCount,
        pksHash: null,
        actionSums,
        violations,
        rulesChecked: active.length,
        recentCounts: Object.fromEntries(mainWindow.recent),
      });
    }
    let pksHash: string | null = null;
    let witness: import("./witness.ts").StateWitness | null = null;
    let projected: Record<string, unknown>[] | null = null;
    try {
      const fetched = await readProjectedRows(session, rows);
      projected = fetched;
      if (fetched) {
        if (rows.cap === null) {
          const pks = liveTarget.columns.filter((col) => col.isPrimaryKey);
          const prefix = operation === "insert" ? "n" : "o";
          const indexes: number[] = [];
          let pkOk = pks.length > 0 && (prefix === "n" ? rows.hasNew : rows.hasOld);
          for (const col of pks) {
            const i = rows.index.get(col.name);
            if (i === undefined || rows.unknown.has(col.name)) pkOk = false;
            else indexes.push(i);
          }
          if (pkOk) {
            const lines = fetched.map((row) => indexes.map((i) => String(row[`${prefix}_${i}`] ?? row[`${prefix}_${i}`.toUpperCase()] ?? "")).join("\t"));
            pksHash = lines.some((line) => line.split("\t").some((cell) => cell === "")) ? null : hashPks(lines);
          }
        } else {
          pksHash = await cappedPksHash(session, dialect, liveTarget, rows, operation);
        }
        witness = witnessFromRows({
          dialect,
          live: liveTarget,
          analysis,
          rows,
          rules: main.usable,
          fetched,
          tenantColumns: input.tenant ? tenantColumns(input.tenant, liveTarget.schema, liveTarget.name) : [],
          mode: witnessModeOf(main.usable),
          statement: hashStatement(input.sql, input.params),
          tenant: input.tenantKey ?? null,
          principal: input.principalId ?? null,
        });
      } else {
        pksHash = await cappedPksHash(session, dialect, liveTarget, rows, operation);
      }
    } catch {
      witness = null;
    }
    if (coveringExecute && !witness) {
      return deny("execute_on_allow_requires_pk", "execute_on_allow needs a readable primary-key witness so the write can be pinned to the rows Guard checked.");
    }
    const checked: Partial<Decision> & {
      rowCount: number;
      pksHash: string | null;
      actionSums: Record<string, number>;
      violations: Violation[];
      rulesChecked: number;
      recentCounts: Record<string, number>;
    } = {
      ...extra,
      rowCount,
      pksHash,
      actionSums,
      violations,
      rulesChecked: active.length,
      recentCounts: Object.fromEntries(mainWindow.recent),
      stateWitness: witness?.hash ?? null,
      witness,
    };
    const mergedPlan = mergePlanGuards(covering.flatMap((rule) => rule.planGuard ? [rule.planGuard] : []));
    if (planGuardActive(mergedPlan)) {
      const verdict = await inspectPlanGuard({
        session,
        dialect,
        sql: input.sql,
        operation,
        table: liveTarget,
        rows,
        written: writtenOf(dialect, analysis.plan),
        guard: mergedPlan,
        targetKey: input.targetKey,
      });
      if (verdict.summary) checked.planSummary = verdict.summary;
      if (verdict.deny) {
        return decision(false, verdict.deny.code, verdict.deny.reason, {
          ...checked,
          violations: [statementViolation(verdict.deny.code, verdict.deny.reason)],
        });
      }
    }
    if (approvals.length > 0) {
      const approvalRuleIds = [...new Set(approvals.flatMap((item) => item.rule_id === null ? [] : [item.rule_id]))];
      const pending = decision(false, "needs_approval", approvals[0].message, { ...checked, needsApproval: true, violations: approvals, approvalRuleIds });
      return await attachPreview(input, pending, session, liveTarget, analysis, covering, rows, projected);
    }
    const allowed = decision(
      true,
      "allowed",
      allowlist ? "This write matches an active permission." : "No rule forbids this operation.",
      checked,
    );
    const rollbackRules = [...active, ...upsertRollback.filter(applies)].filter((rule) => rule.rollbackMaxRows !== undefined);
    const captured = await attachRollback(input, allowed, rollbackRules, analysis, session, liveTarget);
    return await attachPreview(input, captured, session, liveTarget, analysis, covering, rows, projected);
  });
}

async function attachPreview(
  input: CheckInput,
  result: Decision,
  session: Session,
  live: LiveTable,
  analysis: Dml,
  covering: StoredRule[],
  rows: RowSet,
  records?: Record<string, unknown>[] | null,
): Promise<Decision> {
  if (!result.allowed && !result.needsApproval) return result;
  if (result.operation !== "insert" && result.operation !== "update" && result.operation !== "delete") return result;
  // The write-transaction recheck only needs the verdict, row count and pre-image.
  if (input.windowHeld) return result;
  const config = mergePreview(covering.map((rule) => rule.preview));
  if (!config.enabled) return result;
  const tableKey = `${live.schema}.${live.name}`.toLowerCase();
  const retrieveMasks = input.retrieveMasks?.[tableKey]
    ?? input.retrieveMasks?.[live.name.toLowerCase()]
    ?? {};
  try {
    const preview = await buildChangesPreview({
      session,
      dialect: input.dialect,
      live,
      table: result.table ?? `${live.schema}.${live.name}`,
      operation: result.operation,
      plan: analysis.plan,
      params: input.params,
      written: writtenOf(input.dialect, analysis.plan),
      totalRows: result.rowCount ?? 0,
      config,
      retrieveMasks,
      rows,
      records: records ?? undefined,
    });
    return preview ? { ...result, changesPreview: preview } : result;
  } catch {
    return result;
  }
}

function requireRollbackArtifact(input: CheckInput, matching: StoredRule[], result: Decision): Decision {
  if (!result.allowed || !input.rollback) return result;
  if (!matching.some((rule) => rule.rollbackMaxRows !== undefined)) return result;
  if (!input.rollback.defaults.enabled) return result.rollback ? result : { ...result, rollback: { status: "plan_disabled" } };
  if (result.rollback?.status === "ready") return result;
  return decision(false, "rollback_capture_failed", "Guard requires a rollback artifact for this write and none was captured, so it denies the write.", {
    operation: result.operation,
    table: result.table,
    rowCount: result.rowCount,
    rulesChecked: result.rulesChecked,
    violations: [statementViolation("rollback_capture_failed", "Guard requires a rollback artifact for this write and none was captured, so it denies the write.")],
  });
}

/** After an approval redeem promotes needs_approval to allow, capture rollback on that fresh preflight. */
export async function captureRollbackIfNeeded(input: CheckInput, result: Decision): Promise<Decision> {
  if (!result.allowed || result.rollback || !input.rollback) return result;
  const { dialect, rules } = input;
  const norm = (value: string) => dialect === "postgres" ? value : value.toLowerCase();
  const watches = (rule: StoredRule, operation: GuardOperation, target: TableName) =>
    rule.operation === operation && (rule.rule.applies_to.includes("*") || rule.rule.applies_to.some((name) => {
      const table = split(name);
      return norm(table.name) === norm(target.name) && (target.schema === null || norm(table.schema ?? "") === norm(target.schema));
    }));

  let analysis: Analysis;
  try {
    analysis = dialect === "postgres"
      ? await analyzePg(input.sql, input.params)
      : dialect === "mysql"
        ? analyzeMysql(input.sql, input.params)
        : dialect === "sqlite"
          ? analyzeSqlite(input.sql, input.params)
          : analyzeSqlServer(input.sql, input.params);
  } catch (error) {
    if (!(error instanceof Denied)) throw error;
    return decision(false, error.code, error.reason, {
      operation: result.operation,
      table: result.table,
      rowCount: result.rowCount,
      rulesChecked: result.rulesChecked,
      violations: [statementViolation(error.code, error.reason)],
    });
  }

  if (analysis.kind === "structural") {
    const matching = rules.filter((rule) =>
      rule.operation === analysis.operation &&
      analysis.actions.some((action) => actionCovered(rule.rule.actions, analysis.operation, action)) &&
      (rule.rule.applies_to.includes("*") || (analysis.scope === "table" && analysis.targets.some((target) =>
        watches(rule, analysis.operation, { ...target, schema: target.schema ?? input.sessionSchema }))))
    );
    return requireRollbackArtifact(input, matching, await attachRollback(input, result, matching, analysis));
  }
  if (analysis.kind !== "dml") return result;

  return await input.open(async (session) => {
    const target = analysis.target;
    const live = await session.catalog(
      target.schema ? [{ schema: target.schema, name: target.name }] : [],
      target.schema ? [] : [target.name],
    );
    const liveTarget = live.find((item) =>
      norm(item.name) === norm(target.name) && (target.schema === null || norm(item.schema) === norm(target.schema))
    );
    if (!liveTarget) {
      return decision(false, "rollback_capture_failed", "Guard could not reopen the target table for rollback capture.", {
        operation: result.operation,
        table: result.table,
        rowCount: result.rowCount,
        rulesChecked: result.rulesChecked,
        violations: [statementViolation("rollback_capture_failed", "Guard could not reopen the target table for rollback capture.")],
      });
    }
    const liveName = { schema: liveTarget.schema, name: liveTarget.name };
    const matching = rules.filter((rule) =>
      watches(rule, analysis.operation, liveName) ||
      (analysis.conflictUpdate === true && watches(rule, "merge_replace", liveName))
    );
    return requireRollbackArtifact(input, matching, await attachRollback(input, result, matching, analysis, session, liveTarget));
  });
}
