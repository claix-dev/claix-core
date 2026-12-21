// The decision. Pure orchestration over a read-only session: classify the SQL, find
// the rules that watch its table and operation, re-check them against the live
// catalog, build the affected rows, compile every rule and read one result row.
// No model is involved anywhere. Any doubt ends in a denial with its reason.
import { checkPolicyRule, type Expr, type GuardOperation, type PolicyRule, type PolicySchema, referencedTables, type SchemaColumn } from "./policy.ts";
import { actionCovered, type StatementOperation, type StructuralOperation } from "./statements.ts";
import { checkQuery, type CompileCtx, type CompiledRule, compileRule, Unsupported } from "./compile.ts";
import { analyzeMysql, buildMysqlConflictRows, buildMysqlRows, type MysqlPlan } from "./mysql.ts";
import { analyzePg, buildPgConflictRows, buildPgRows, type PgPlan } from "./pg.ts";
import { prepareRollback } from "./rollback/prepare.ts";
import type { RollbackDefaults } from "./rollback/store.ts";
import type { RollbackPreparation } from "./rollback/types.ts";
import { analyzeSqlServer } from "./sqlserver.ts";
import { analyzeSqlite } from "./sqlite.ts";
import type { Session } from "./session.ts";
import { readPksHash } from "./approval.ts";
import { readSideEffects, riskyFkAction } from "./side-effects.ts";
import { denyTenantMismatch, tenantColumns } from "./tenant.ts";
import { type Analysis, Denied, type Dialect, type LiveTable, type RowSet, type TableName } from "./types.ts";
import type { CompiledScope } from "../retrieve/scope-rewrite.ts";
import type { ActionScope, ActionWindowStore } from "./action-window.ts";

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
  /** When true, an allow verdict may execute the approved DML. */
  executeOnAllow?: boolean;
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
  /** When set, allowed writes capture reverse SQL under the given decision id. */
  rollback?: { decisionId: string; defaults: RollbackDefaults };
  /** Compiled tenant scope from x-claix-tenant-conf / x-claix-tenant-vars. Null means no tenant filter. */
  tenant?: CompiledScope | null;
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
  if (!input.rollback.defaults.enabled) return { ...result, rollback: { status: "plan_disabled" } };
  const maxRows = Math.min(input.rollback.defaults.maxRows, ...limits);
  const rollbackRules = matching.filter((rule) => rule.rollbackMaxRows !== undefined);
  const rowsOnly = rollbackRules.length > 0 && rollbackRules.every((rule) => rule.rollbackScope === "rows_only");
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
    const scope = node.scope === "tenant" || node.scope === "actor" ? node.scope : "global";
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

async function loadRecent(input: CheckInput, keys: RecentKey[], operation: GuardOperation, table: string): Promise<Map<string, number> | Decision> {
  for (const key of keys) {
    if (key.scope === "actor" && !input.actorId) {
      const reason = "A rule scopes recent_actions to the actor, but x-claix-actor-id is missing. Guard denies the write.";
      return decision(false, "missing_actor", reason, { operation, table, violations: [statementViolation("missing_actor", reason)] });
    }
    if (key.scope === "tenant" && !input.tenantKey) {
      const reason = "A rule scopes recent_actions to the tenant, but tenant headers are missing. Guard denies the write.";
      return decision(false, "missing_tenant", reason, { operation, table, violations: [statementViolation("missing_tenant", reason)] });
    }
  }
  const recent = new Map<string, number>();
  for (const key of keys) {
    const id = recentId(key);
    if (recent.has(id)) continue;
    if (input.actions) {
      recent.set(id, input.actions.count({
        windowSeconds: key.window,
        sameTable: key.same,
        operation,
        table,
        scope: key.scope,
        tenant: input.tenantKey,
        actor: input.actorId,
      }));
    } else {
      recent.set(id, await input.recent(key.window, key.same, operation, table, key.scope));
    }
  }
  return recent;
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
): Promise<{ denial: Decision | null; sums: Record<string, number> }> {
  const sums: Record<string, number> = {};
  for (const key of keys) {
    const query = {
      windowSeconds: key.window,
      sameTable: key.same,
      operation,
      table,
      scope: key.scope,
      tenant: input.tenantKey,
      actor: input.actorId,
    };
    if (key.maxRows !== undefined) {
      const used = input.actions ? input.actions.sumRows(query) : 0;
      if (used + rowCount > key.maxRows) {
        const reason = `This write would exceed max_rows ${key.maxRows} in the last ${key.window} seconds.`;
        return { denial: decision(false, "recent_rows_exceeded", reason, { operation, table, rowCount, violations: [statementViolation("recent_rows_exceeded", reason)] }), sums };
      }
    }
    if (key.maxSum) {
      const current = await batchSum(session, dialect, rows, key.maxSum.column, key.maxSum.mode, operation);
      if (current === null) {
        const reason = `Guard cannot compute max_sum on ${key.maxSum.column} before the write runs.`;
        return { denial: decision(false, "recent_sum_unverified", reason, { operation, table, rowCount, violations: [statementViolation("recent_sum_unverified", reason)] }), sums };
      }
      sums[key.maxSum.column] = current;
      const used = input.actions ? input.actions.sumColumn(query, key.maxSum.column) : 0;
      if (used + current > key.maxSum.limit) {
        const reason = `This write would exceed max_sum ${key.maxSum.limit} on ${key.maxSum.column} in the last ${key.window} seconds.`;
        return { denial: decision(false, "recent_sum_exceeded", reason, { operation, table, rowCount, violations: [statementViolation("recent_sum_exceeded", reason)] }), sums };
      }
    }
  }
  return { denial: null, sums };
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

  const hits = (rule: StoredRule, target: TableName) => {
    if (rule.rule.applies_to.includes("*")) return true;
    return rule.rule.applies_to.some((name) => {
      const dot = name.indexOf(".");
      const schema = dot < 0 ? "" : name.slice(0, dot);
      const bare = dot < 0 ? name : name.slice(dot + 1);
      if (norm(bare) !== norm(target.name)) return false;
      if (target.schema === null) return norm(schema) === norm(sessionSchema);
      return norm(schema) === norm(target.schema);
    });
  };
  const scoped = (rule: StoredRule) => {
    if (analysis.scope !== "table" || analysis.targets.length === 0) return rule.rule.applies_to.includes("*");
    return analysis.targets.some((target) => hits(rule, target));
  };
  const ofAction = (action: string, effect: "allow" | "deny") => rules.filter((rule) =>
    rule.operation === operation &&
    (effect === "allow" ? rule.rule.effect === "allow" : rule.rule.effect !== "allow") &&
    actionCovered(rule.rule.actions, operation, action) &&
    scoped(rule)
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

export async function check(input: CheckInput): Promise<Decision> {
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
    return await attachRollback(input, regular, matching, analysis);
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

    const effects = await readSideEffects(session, dialect, liveTarget.schema, liveTarget.name);
    const covering = [...candidates, ...updateOnConflict].filter((rule) =>
      rule.rule.applies_to.includes("*") || rule.rule.applies_to.some((name) => norm(name) === norm(`${liveTarget.schema}.${liveTarget.name}`))
    );
    if (effects.triggers.length > 0 && !covering.some((rule) => rule.rule.allow_triggers === true)) {
      const reason = `${table} has user triggers (${effects.triggers.slice(0, 3).join(", ")}). Guard denies the write unless a rule sets allow_triggers: true.`;
      return decision(false, "untracked_write_trigger", reason, { ...extra, violations: [statementViolation("untracked_write_trigger", reason)] });
    }
    if (operation === "delete" || operation === "update") {
      const risky = effects.cascade.filter((fk) => riskyFkAction(operation === "delete" ? fk.on_delete : fk.on_update));
      if (risky.length > 0 && !covering.some((rule) => rule.rule.allow_cascade === true)) {
        const cascadeTables = risky.map((fk) => `${fk.schema}.${fk.table}`);
        const reason = `${table} has inbound foreign keys that ${operation === "delete" ? "delete" : "update"} related rows (${cascadeTables.slice(0, 4).join(", ")}). Guard denies the write unless a rule sets allow_cascade: true.`;
        return decision(false, "untracked_fk_cascade", reason, {
          ...extra,
          cascadeTables,
          violations: [statementViolation("untracked_fk_cascade", reason)],
        });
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

    const violations: Violation[] = [];
    const usable: StoredRule[] = [];
    for (const rule of active) {
      const scoped = { ...rule.rule, applies_to: rule.rule.applies_to.includes("*") ? ["*"] : [table] };
      const { issues } = checkPolicyRule(scoped, operation, schema);
      if (issues.length > 0) {
        violations.push(ruleViolation(rule, "rule_stale", `The rule no longer fits the current schema (${issues.slice(0, 3).map((issue) => issue.code).join(", ")}). Review it or author it again.`));
      } else usable.push(rule);
    }

    const needed = new Set<string>();
    usable.forEach((rule) => {
      targetColumns(rule.rule.deny_when, needed);
      if (rule.rule.needs_approval_when) targetColumns(rule.rule.needs_approval_when, needed);
    });
    collectRecent(usable).forEach((key) => {
      if (key.maxSum) needed.add(key.maxSum.column);
    });
    liveTarget.columns.filter((col) => col.isPrimaryKey).forEach((col) => needed.add(col.name));
    if (input.tenant) tenantColumns(input.tenant, liveTarget.schema, liveTarget.name).forEach((name) => {
      const liveCol = liveTarget.columns.find((col) => col.name === name || col.name.toLowerCase() === name.toLowerCase());
      if (liveCol) needed.add(liveCol.name);
    });
    let rows: RowSet;
    try {
      rows = dialect === "postgres"
        ? await buildPgRows(analysis.plan as PgPlan, liveTarget, [...needed], input.params)
        : buildMysqlRows(analysis.plan as MysqlPlan, liveTarget, [...needed], input.params, dialect === "sqlserver" || dialect === "sqlite" ? dialect : "mysql");
    } catch (error) {
      if (!(error instanceof Denied)) throw error;
      return decision(false, error.code, error.reason, { ...extra, violations: [statementViolation(error.code, error.reason), ...violations] });
    }

    if (input.tenant) {
      const mismatch = await denyTenantMismatch(session, dialect, liveTarget, rows, operation, input.tenant);
      if (mismatch) {
        return decision(false, mismatch.code, mismatch.reason, { ...extra, violations: [statementViolation(mismatch.code, mismatch.reason)] });
      }
    }

    const recentKeysUsed = collectRecent(usable);
    const recentLoaded = await loadRecent(input, recentKeysUsed, operation, table);
    if (!(recentLoaded instanceof Map)) return recentLoaded;
    const recent = recentLoaded;
    const ctx: CompileCtx = { dialect, operation, rows, tables, now: input.now, recent };
    const compiled: { rule: StoredRule; out: CompiledRule; kind: "deny" | "approval" | "allow" }[] = [];
    const approvalBlocked: Violation[] = [];
    const allowRules = usable.filter((rule) => rule.rule.effect === "allow");
    const denyRules = usable.filter((rule) => rule.rule.effect !== "allow");
    for (const rule of denyRules) {
      try {
        compiled.push({ rule, kind: "deny", out: compileRule(rule.rule, ctx, liveTarget) });
      } catch (error) {
        if (!(error instanceof Unsupported)) throw error;
        violations.push(ruleViolation(rule, "rule_unsupported", error.reason));
      }
    }
    const cover = allowRules.length > 0 ? orAll(allowRules.map((rule) => rule.rule.deny_when)) : null;
    if (cover && allowRules[0]) {
      try {
        compiled.push({
          rule: allowRules[0],
          kind: "allow",
          out: compileRule({ ...allowRules[0].rule, deny_when: cover, on_unknown: "deny" }, ctx, liveTarget),
        });
      } catch (error) {
        if (!(error instanceof Unsupported)) throw error;
        violations.push(ruleViolation(allowRules[0], "rule_unsupported", error.reason));
      }
    }
    const approvalRules = (allowlist ? allowRules : usable).filter((rule) => rule.rule.needs_approval_when && rule.rule.needs_approval_message);
    const approvalExpr = approvalRules.length === 0
      ? null
      : allowlist && cover
      ? { op: "and" as const, args: [cover, orAll(approvalRules.map((rule) => rule.rule.needs_approval_when as Expr))] }
      : orAll(approvalRules.map((rule) => rule.rule.needs_approval_when as Expr));
    if (approvalExpr && approvalRules[0]) {
      try {
        compiled.push({
          rule: approvalRules[0],
          kind: "approval",
          out: compileRule({ ...approvalRules[0].rule, deny_when: approvalExpr }, ctx, liveTarget),
        });
      } catch (error) {
        if (!(error instanceof Unsupported)) throw error;
        approvalBlocked.push(ruleViolation(approvalRules[0], "needs_approval", error.reason));
      }
    }

    let rowCount: number | null = null;
    if (compiled.length > 0) {
      const result = await session.run(checkQuery(dialect, rows, compiled.map((item) => item.out)), rows.params);
      const n = (key: string) => Number(result[key] ?? 0);
      rowCount = rows.cap === null ? n("row_count") : Math.min(n("row_count"), rows.cap);
      const counted = rowCount ?? 0;
      if (rows.repeats && n("repeats") > 0) {
        violations.unshift(statementViolation(
          "ambiguous_update_join",
          "The UPDATE ... FROM joins one row of the table to several rows of another: PostgreSQL would pick one at random and Guard cannot know which.",
        ));
      }
      compiled.forEach(({ rule, kind }, i) => {
        const message = kind === "approval" ? (rule.rule.needs_approval_message ?? "") : rule.rule.deny_message;
        if (kind === "allow") {
          const covered = n(`hit_${i}`) === counted && n(`unk_${i}`) === 0 && n(`omit_${i}`) === 0;
          if (counted > 0 && !covered) {
            const reason = n(`omit_${i}`) > 0
              ? "A column a permission needs is missing, so Guard cannot prove the write is allowed and denies it."
              : NOT_PERMITTED;
            violations.push(statementViolation("not_permitted", reason));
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
        if (n(`hit_${i}`) > 0) {
          approvalBlocked.push(ruleViolation(rule, "needs_approval", message));
        } else if (!allowlist && (n(`omit_${i}`) > 0 || n(`unk_${i}`) > 0)) {
          approvalBlocked.push(ruleViolation(
            rule,
            "needs_approval",
            `${message} A value this approval needs is missing, so the write waits for a person.`,
          ));
        }
      });
      if (allowlist && allowRules.length === 0 && violations.length === 0 && counted > 0) {
        violations.push(statementViolation("not_permitted", NOT_PERMITTED));
      }
    }
    if (rowCount === null) {
      const counted = await session.run(checkQuery(dialect, rows, []), rows.params);
      rowCount = rows.cap === null ? Number(counted.row_count ?? 0) : Math.min(Number(counted.row_count ?? 0), rows.cap);
    }
    const caps = await enforceCaps(input, session, dialect, rows, recentKeysUsed, operation, table, rowCount ?? 0);
    if (caps.denial) return caps.denial;

    const pksHash = await readPksHash(session, dialect, liveTarget, rows, operation);
    const checked = { ...extra, rowCount, pksHash, actionSums: caps.sums, violations, rulesChecked: active.length };
    if (violations.length > 0) return decision(false, violations[0].code, violations[0].message, checked);
    if (approvalBlocked.length > 0 && !analysis.conflictUpdate) {
      return decision(false, "needs_approval", approvalBlocked[0].message, {
        ...checked,
        needsApproval: true,
        violations: approvalBlocked,
      });
    }
    const allowed = decision(
      true,
      "allowed",
      allowlist ? "This write matches an active permission." : "No rule forbids this operation.",
      checked,
    );
    if (analysis.conflictUpdate) {
      const updateActive = updateOnConflict.filter(applies);
      if (updateActive.length === 0) {
        const reason = "ON CONFLICT DO UPDATE / ON DUPLICATE KEY UPDATE needs an UPDATE permission on this table. Guard denies the upsert.";
        return decision(false, "on_conflict_update_denied", reason, {
          ...extra,
          violations: [statementViolation("on_conflict_update_denied", reason)],
        });
      }
      let conflictRows: RowSet;
      try {
        const updateNeeded = new Set<string>();
        updateActive.forEach((rule) => {
          targetColumns(rule.rule.deny_when, updateNeeded);
          if (rule.rule.needs_approval_when) targetColumns(rule.rule.needs_approval_when, updateNeeded);
        });
        liveTarget.columns.filter((col) => col.isPrimaryKey).forEach((col) => updateNeeded.add(col.name));
        if (input.tenant) tenantColumns(input.tenant, liveTarget.schema, liveTarget.name).forEach((name) => {
          const liveCol = liveTarget.columns.find((col) => col.name === name || col.name.toLowerCase() === name.toLowerCase());
          if (liveCol) updateNeeded.add(liveCol.name);
        });
        conflictRows = dialect === "postgres"
          ? await buildPgConflictRows(analysis.plan as PgPlan, liveTarget, [...updateNeeded], input.params)
          : buildMysqlConflictRows(
            analysis.plan as MysqlPlan,
            liveTarget,
            [...updateNeeded],
            input.params,
            dialect === "sqlserver" || dialect === "sqlite" ? dialect : "mysql",
          );
      } catch (error) {
        if (!(error instanceof Denied)) throw error;
        return decision(false, error.code, error.reason, { ...extra, violations: [statementViolation(error.code, error.reason)] });
      }
      if (input.tenant) {
        const mismatch = await denyTenantMismatch(session, dialect, liveTarget, conflictRows, "update", input.tenant);
        if (mismatch) {
          return decision(false, mismatch.code, mismatch.reason, { ...extra, violations: [statementViolation(mismatch.code, mismatch.reason)] });
        }
      }
      const updateRecentLoaded = await loadRecent(input, collectRecent(updateActive), "update", table);
      if (!(updateRecentLoaded instanceof Map)) return updateRecentLoaded;
      const updateRecent = updateRecentLoaded;
      const updateCtx: CompileCtx = { dialect, operation: "update", rows: conflictRows, tables, now: input.now, recent: updateRecent };
      const updateCompiled: { rule: StoredRule; out: CompiledRule; kind: "deny" | "approval" | "allow" }[] = [];
      const updateApproval: Violation[] = [];
      const updateAllows = updateActive.filter((rule) => rule.rule.effect === "allow");
      const updateDenies = updateActive.filter((rule) => rule.rule.effect !== "allow");
      for (const rule of updateDenies) {
        try {
          updateCompiled.push({ rule, kind: "deny", out: compileRule(rule.rule, updateCtx, liveTarget) });
        } catch (error) {
          if (!(error instanceof Unsupported)) throw error;
          violations.push(ruleViolation(rule, "rule_unsupported", error.reason));
        }
      }
      const updateCover = updateAllows.length > 0 ? orAll(updateAllows.map((rule) => rule.rule.deny_when)) : null;
      if (updateCover && updateAllows[0]) {
        try {
          updateCompiled.push({
            rule: updateAllows[0],
            kind: "allow",
            out: compileRule({ ...updateAllows[0].rule, deny_when: updateCover, on_unknown: "deny" }, updateCtx, liveTarget),
          });
        } catch (error) {
          if (!(error instanceof Unsupported)) throw error;
          violations.push(ruleViolation(updateAllows[0], "rule_unsupported", error.reason));
        }
      }
      const updateApprovalRules = (allowlist ? updateAllows : updateActive).filter((rule) => rule.rule.needs_approval_when && rule.rule.needs_approval_message);
      const updateApprovalExpr = updateApprovalRules.length === 0
        ? null
        : allowlist && updateCover
        ? { op: "and" as const, args: [updateCover, orAll(updateApprovalRules.map((rule) => rule.rule.needs_approval_when as Expr))] }
        : orAll(updateApprovalRules.map((rule) => rule.rule.needs_approval_when as Expr));
      if (updateApprovalExpr && updateApprovalRules[0]) {
        try {
          updateCompiled.push({
            rule: updateApprovalRules[0],
            kind: "approval",
            out: compileRule({ ...updateApprovalRules[0].rule, deny_when: updateApprovalExpr }, updateCtx, liveTarget),
          });
        } catch (error) {
          if (!(error instanceof Unsupported)) throw error;
          updateApproval.push(ruleViolation(updateApprovalRules[0], "needs_approval", error.reason));
        }
      }
      if (updateCompiled.length > 0) {
        const updateResult = await session.run(checkQuery(dialect, conflictRows, updateCompiled.map((item) => item.out)), conflictRows.params);
        const n = (key: string) => Number(updateResult[key] ?? 0);
        const conflictCount = conflictRows.cap === null ? n("row_count") : Math.min(n("row_count"), conflictRows.cap);
        updateCompiled.forEach(({ rule, kind }, i) => {
          const message = kind === "approval" ? (rule.rule.needs_approval_message ?? "") : rule.rule.deny_message;
          if (kind === "allow") {
            const covered = n(`hit_${i}`) === conflictCount && n(`unk_${i}`) === 0 && n(`omit_${i}`) === 0;
            if (conflictCount > 0 && !covered) violations.push(statementViolation("not_permitted", NOT_PERMITTED));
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
          if (n(`hit_${i}`) > 0) updateApproval.push(ruleViolation(rule, "needs_approval", message));
        });
        if (allowlist && updateAllows.length === 0 && violations.length === 0 && conflictCount > 0) {
          violations.push(statementViolation("not_permitted", NOT_PERMITTED));
        }
      }
      if (violations.length > 0) return decision(false, violations[0].code, violations[0].message, { ...checked, violations });
      if (approvalBlocked.length > 0 || updateApproval.length > 0) {
        const pending = [...approvalBlocked, ...updateApproval];
        return decision(false, "needs_approval", pending[0].message, {
          ...checked,
          needsApproval: true,
          violations: pending,
        });
      }
    }
    if (analysis.replace && cross.length > 0) {
      let deleteRows: RowSet;
      try {
        const plan = analysis.plan as MysqlPlan;
        deleteRows = buildMysqlConflictRows({ ...plan, conflictSets: plan.conflictSets ?? [] }, liveTarget, liveTarget.columns.filter((col) => col.isPrimaryKey).map((col) => col.name), input.params, dialect === "sqlite" ? "sqlite" : dialect === "sqlserver" ? "sqlserver" : "mysql");
      } catch (error) {
        if (!(error instanceof Denied)) throw error;
        return decision(false, "replace_write_denied", error.reason, { ...extra, violations: [statementViolation("replace_write_denied", error.reason)] });
      }
      const deleteResult = await session.run(checkQuery(dialect, deleteRows, []), deleteRows.params);
      const deleteCount = Number(deleteResult.row_count ?? 0);
      if (deleteCount > 0) {
        for (const rule of cross) {
          const compiled = compileRule(rule.rule, { dialect, operation: "delete", rows: deleteRows, tables, now: input.now, recent: new Map() }, liveTarget);
          const hit = await session.run(checkQuery(dialect, deleteRows, [compiled]), deleteRows.params);
          if (rule.rule.effect === "allow") {
            if (Number(hit.hit_0 ?? 0) !== deleteCount) {
              return decision(false, "not_permitted", NOT_PERMITTED, { ...extra, violations: [statementViolation("not_permitted", NOT_PERMITTED)] });
            }
          } else if (Number(hit.hit_0 ?? 0) > 0) {
            return decision(false, "rule_denied", rule.rule.deny_message, { ...extra, violations: [ruleViolation(rule, "rule_denied", rule.rule.deny_message)] });
          }
        }
      }
    }
    const rollbackRules = [...active, ...upsertRollback.filter(applies)].filter((rule) => rule.rollbackMaxRows !== undefined);
    return await attachRollback(input, allowed, rollbackRules, analysis, session, liveTarget);
  });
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
