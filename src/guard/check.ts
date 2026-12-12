// The decision. Pure orchestration over a read-only session: classify the SQL, find
// the rules that watch its table and operation, re-check them against the live
// catalog, build the affected rows, compile every rule and read one result row.
// No model is involved anywhere. Any doubt ends in a denial with its reason.
import { checkPolicyRule, type Expr, type GuardOperation, type PolicyRule, type PolicySchema, referencedTables, type SchemaColumn } from "./policy.ts";
import { actionCovered, type StatementOperation, type StructuralOperation } from "./statements.ts";
import { checkQuery, type CompileCtx, type CompiledRule, compileRule, Unsupported } from "./compile.ts";
import { analyzeMysql, buildMysqlRows, type MysqlPlan } from "./mysql.ts";
import { analyzePg, buildPgRows, type PgPlan } from "./pg.ts";
import { prepareRollback } from "./rollback/prepare.ts";
import type { RollbackDefaults } from "./rollback/store.ts";
import type { RollbackPreparation } from "./rollback/types.ts";
import { analyzeSqlServer } from "./sqlserver.ts";
import { analyzeSqlite } from "./sqlite.ts";
import type { Session } from "./session.ts";
import { type Analysis, Denied, type Dialect, type LiveTable, type RowSet, type TableName } from "./types.ts";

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
  recent: (windowSeconds: number, sameTable: boolean, operation: GuardOperation, table: string) => Promise<number>;
  /** When set, allowed writes capture reverse SQL under the given decision id. */
  rollback?: { decisionId: string; defaults: RollbackDefaults };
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

function recentKeys(expr: Expr): { window: number; same: boolean }[] {
  const keys: { window: number; same: boolean }[] = [];
  visit(expr, (node) => {
    if (node.op === "recent_actions") keys.push({ window: Number(node.window_seconds), same: node.same_table === true });
  });
  return keys;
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
  const candidates = rules.filter((rule) => watches(rule, operation, target));
  const crossOps = (analysis.conflictUpdate ? rules.filter((rule) => watches(rule, "update", target)) : [])
    .concat(analysis.replace ? rules.filter((rule) => watches(rule, "delete", target)) : []);
  const upsertRollback = analysis.conflictUpdate
    ? rules.filter((rule) =>
      watches(rule, "merge_replace", target) && actionCovered(rule.rule.actions, "merge_replace", "upsert_update")
    )
    : [];
  const written = target.schema ? `${target.schema}.${target.name}` : target.name;
  if (candidates.length === 0 && crossOps.length === 0) {
    if (rules.length === 0) return noGuards(input, { operation, table: written });
    return notPermitted({ operation, table: written });
  }

  return await input.open(async (session) => {
    const referenced = new Set<string>();
    for (const rule of [...candidates, ...crossOps]) {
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

    if (cross.length > 0) {
      const code = analysis.conflictUpdate ? "upsert_update" : "replace_deletes";
      const reason = analysis.conflictUpdate
        ? "The INSERT updates rows when it hits a key (ON CONFLICT / ON DUPLICATE KEY UPDATE) and this table has UPDATE rules. Split the INSERT from the UPDATE."
        : "REPLACE deletes the row that hits the key and this table has DELETE rules. Use INSERT or UPDATE.";
      return decision(false, code, reason, { ...extra, violations: cross.map((rule) => ruleViolation(rule, code, reason)) });
    }
    if (active.length === 0) {
      return notPermitted(extra);
    }
    if (liveTarget.kind !== "table") {
      const reason = `${table} is a view or a foreign table. Guard only checks writes to tables.`;
      return decision(false, "not_a_table", reason, { ...extra, violations: [statementViolation("not_a_table", reason)] });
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
    let rows: RowSet;
    try {
      rows = dialect === "postgres"
        ? await buildPgRows(analysis.plan as PgPlan, liveTarget, [...needed], input.params)
        : buildMysqlRows(analysis.plan as MysqlPlan, liveTarget, [...needed], input.params, dialect === "sqlserver" || dialect === "sqlite" ? dialect : "mysql");
    } catch (error) {
      if (!(error instanceof Denied)) throw error;
      return decision(false, error.code, error.reason, { ...extra, violations: [statementViolation(error.code, error.reason), ...violations] });
    }

    const recent = new Map<string, number>();
    for (const rule of usable) {
      const keys = recentKeys(rule.rule.deny_when);
      if (rule.rule.needs_approval_when) keys.push(...recentKeys(rule.rule.needs_approval_when));
      for (const key of keys) {
        const id = `${key.window}:${key.same}`;
        if (!recent.has(id)) recent.set(id, await input.recent(key.window, key.same, operation, table));
      }
    }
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

    const checked = { ...extra, rowCount, violations, rulesChecked: active.length };
    if (violations.length > 0) return decision(false, violations[0].code, violations[0].message, checked);
    if (approvalBlocked.length > 0) {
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
    const rollbackRules = [...active, ...upsertRollback.filter(applies)].filter((rule) => rule.rollbackMaxRows !== undefined);
    return await attachRollback(input, allowed, rollbackRules, analysis, session, liveTarget);
  });
}
