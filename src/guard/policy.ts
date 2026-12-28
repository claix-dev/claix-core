import { z } from "zod";
import { resolveRuleConditionFields } from "./rule-fields.ts";
import {
  EXAMPLE_RE,
  type GuardOperation,
  GUARD_OPERATIONS,
  isDml,
  isStructural,
  knownAction,
  type StructuralOperation,
} from "./statements.ts";

export { EXAMPLE_RE, GUARD_OPERATIONS, isDml, isStructural, type GuardOperation, type StructuralOperation };

export type ColumnType = "string" | "int" | "boolean" | "timestamp" | "array" | "numeric" | "json";
export type SchemaColumn = { name: string; type: ColumnType; nullable: boolean; isPrimaryKey: boolean };
/** Qualified table name ("schema.table") to its columns. */
export type PolicySchema = Map<string, Map<string, SchemaColumn>>;

export type ValueType = "number" | "text" | "boolean" | "timestamp" | "json" | "array";
export type LitType = "number" | "text" | "boolean" | "timestamp";
export type RowRef = "new" | "old";

export type Lit = { op: "lit"; type: LitType; value: string | boolean };
export type Source = { table: string; alias: string; where: Expr | null };
export type FnName =
  | "lower" | "upper" | "trim" | "length"
  | "abs" | "round" | "floor" | "ceil"
  | "coalesce"
  | "now" | "year" | "month" | "day" | "hour" | "minute" | "dow"
  | "seconds_between" | "add_seconds";

export type Expr =
  | Lit
  | { op: "col"; row: RowRef; column: string }
  | { op: "ref"; alias: string; column: string }
  | { op: "and" | "or"; args: Expr[] }
  | { op: "not"; arg: Expr }
  | { op: "eq" | "ne" | "lt" | "lte" | "gt" | "gte"; left: Expr; right: Expr }
  | { op: "in" | "not_in"; arg: Expr; values: Lit[] }
  | { op: "is_null" | "is_not_null"; arg: Expr }
  | { op: "like" | "not_like"; arg: Expr; pattern: string; case_insensitive: boolean }
  | { op: "add" | "sub" | "mul" | "div"; left: Expr; right: Expr }
  | { op: "fn"; name: FnName; args: Expr[] }
  | { op: "json_get"; arg: Expr; path: string[]; as: "text" | "number" | "boolean" }
  | { op: "array_contains"; arg: Expr; value: Lit }
  | { op: "changed"; column: string }
  | { op: "written"; column: string }
  | { op: "exists" | "not_exists" | "count"; from: Source }
  | { op: "agg"; fn: "sum" | "min" | "max" | "avg"; from: Source; arg: Expr }
  | { op: "row_count" }
  | { op: "batch"; fn: "count" | "sum" | "min" | "max" | "avg"; arg: Expr | null }
  | {
    op: "recent_actions";
    window_seconds: number;
    same_table: boolean;
    scope?: "global" | "tenant" | "actor" | "task" | "principal" | "agent";
    max_rows?: number;
    max_sum?: { column: string; mode: "new" | "abs_delta"; limit: number };
  }
  | { op: "where_pins"; columns: string[]; mode: "all" | "any" }
  | { op: "identity"; field: string };

export type PolicyRule = {
  title: string;
  explanation: string;
  applies_to: string[];
  deny_when: Expr;
  /** allow: the expression is true when the row is permitted, and anything it does not cover is denied. deny: legacy prohibition. */
  effect?: "allow" | "deny";
  on_unknown: "deny" | "allow";
  deny_message: string;
  needs_approval_when?: Expr | null;
  needs_approval_message?: string | null;
  examples: { denied: string[]; allowed: string[] };
  source_text: string | null;
  /**
   * Structural rules only. Null covers every standard action of the operation
   * and none of the explicit ones (RLS off, CASCADE, GRANT ALL, SECURITY DEFINER, DO).
   */
  actions?: string[] | null;
  /** DML only. Lets a DELETE/UPDATE proceed when inbound FKs would CASCADE / SET NULL / SET DEFAULT. */
  allow_cascade?: boolean;
  /** DML only. Lets a write proceed when the table has user triggers. */
  allow_triggers?: boolean;
};

export type RuleIssue = { path: string; code: string };

export const ROLLBACK_SIDE_EFFECTS = "rollback_incompatible_with_side_effects";

export type RollbackScopeMode = "strict" | "rows_only";

/** Rollback restores only the parent row image. Side-effect opt-in needs an explicit rows_only scope. */
export function rollbackSideEffectIssue(
  rollback: boolean,
  scope: RollbackScopeMode,
  rule: { allow_cascade?: boolean; allow_triggers?: boolean },
): string | null {
  if (!rollback || scope === "rows_only") return null;
  if (rule.allow_cascade === true || rule.allow_triggers === true) {
    return `${ROLLBACK_SIDE_EFFECTS}: rollback restores only the parent table rows. Disable rollback on this guard, or set rollback_scope: "rows_only" to capture the parent rows alone.`;
  }
  return null;
}

export const LIMITS = { nodes: 300, depth: 16, subqueries: 3, args: 20, values: 500, text: 500, pattern: 200 };

const DECIMAL_RE = /^-?(0|[1-9]\d{0,29})(\.\d{1,12})?$/;
const TIMESTAMP_RE = /^(\d{4})-(\d{2})-(\d{2})T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$/;
const ALIAS_RE = /^[a-z][a-z0-9_]{0,15}$/;
const COMPARE_OPS = new Set(["eq", "ne", "lt", "lte", "gt", "gte"]);
const ORDERED_OPS = new Set(["lt", "lte", "gt", "gte"]);
const ARITH_OPS = new Set(["add", "sub", "mul", "div"]);

export function validTimestamp(value: string) {
  const match = TIMESTAMP_RE.exec(value);
  if (!match || Number.isNaN(Date.parse(value))) return false;
  const [year, month, day] = [Number(match[1]), Number(match[2]), Number(match[3])];
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

export function validDecimal(value: string) {
  return DECIMAL_RE.test(value) && value !== "-0";
}

export function columnValueType(type: ColumnType): ValueType {
  switch (type) {
    case "int":
    case "numeric":
      return "number";
    case "string":
      return "text";
    default:
      return type;
  }
}

/** Rows the statement exposes to deny_when for each operation. Structural statements have none. */
export function rowsFor(operation: GuardOperation): RowRef[] {
  if (operation === "insert") return ["new"];
  if (operation === "delete") return ["old"];
  if (operation === "update") return ["new", "old"];
  return [];
}

type Scope = Map<string, string>;

type Ctx = {
  operation: GuardOperation;
  schema: PolicySchema;
  targets: string[] | null;
  issues: RuleIssue[];
  nodes: number;
  aliases: Set<string>;
};

type Inferred = { type: ValueType; rowLevel: boolean } | null;

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

function keysOk(node: Record<string, unknown>, allowed: string[], ctx: Ctx, path: string) {
  const extra = Object.keys(node).filter((key) => !allowed.includes(key));
  if (extra.length > 0) ctx.issues.push({ path, code: `unknown_keys:${extra.slice(0, 3).join(",")}` });
  return extra.length === 0;
}

function issue(ctx: Ctx, path: string, code: string): Inferred {
  ctx.issues.push({ path, code });
  return null;
}

function checkLit(raw: unknown, ctx: Ctx, path: string): Lit | null {
  if (!isObject(raw) || raw.op !== "lit") {
    issue(ctx, path, "literal_expected");
    return null;
  }
  if (!keysOk(raw, ["op", "type", "value"], ctx, path)) return null;
  const { type, value } = raw;
  if (type === "number" && typeof value === "string" && validDecimal(value)) return { op: "lit", type, value };
  if (type === "text" && typeof value === "string" && value.length <= LIMITS.text) return { op: "lit", type, value };
  if (type === "boolean" && typeof value === "boolean") return { op: "lit", type, value };
  if (type === "timestamp" && typeof value === "string" && validTimestamp(value)) return { op: "lit", type, value };
  issue(ctx, path, "invalid_literal");
  return null;
}

function targetColumn(ctx: Ctx, path: string, column: unknown): SchemaColumn | null {
  if (typeof column !== "string" || column.length === 0) {
    issue(ctx, path, "column_expected");
    return null;
  }
  if (!ctx.targets) {
    issue(ctx, path, "row_column_needs_specific_tables");
    return null;
  }
  let found: SchemaColumn | null = null;
  for (const table of ctx.targets) {
    const col = ctx.schema.get(table)?.get(column);
    if (!col) {
      issue(ctx, path, `unknown_column:${table}.${column}`);
      return null;
    }
    if (found && columnValueType(found.type) !== columnValueType(col.type)) {
      issue(ctx, path, "column_type_differs_across_tables");
      return null;
    }
    found = found ?? col;
  }
  return found;
}

function sameComparable(a: ValueType, b: ValueType) {
  return a === b && a !== "json" && a !== "array";
}

/**
 * Validates one expression node and returns its type. Every problem is pushed to ctx.issues with a
 * stable code and a JSON path, so the authoring agent can be told exactly what to fix.
 */
function infer(raw: unknown, ctx: Ctx, scope: Scope, path: string, depth: number, subDepth: number, inBatch: boolean): Inferred {
  ctx.nodes += 1;
  if (ctx.nodes > LIMITS.nodes) return issue(ctx, path, "expression_too_large");
  if (depth > LIMITS.depth) return issue(ctx, path, "expression_too_deep");
  if (!isObject(raw) || typeof raw.op !== "string") return issue(ctx, path, "node_expected");
  const node = raw;
  const op = node.op as string;
  const sub = (key: string, child: unknown, nextScope = scope, nextSub = subDepth, batch = inBatch) =>
    infer(child, ctx, nextScope, `${path}.${key}`, depth + 1, nextSub, batch);
  const rows = rowsFor(ctx.operation);

  switch (op) {
    case "lit": {
      const lit = checkLit(node, ctx, path);
      return lit ? { type: lit.type, rowLevel: false } : null;
    }
    case "col": {
      if (!keysOk(node, ["op", "row", "column"], ctx, path)) return null;
      if (node.row !== "new" && node.row !== "old") return issue(ctx, `${path}.row`, "row_must_be_new_or_old");
      if (!rows.includes(node.row)) return issue(ctx, `${path}.row`, `row_${node.row}_not_available_for_${ctx.operation}`);
      const col = targetColumn(ctx, `${path}.column`, node.column);
      return col ? { type: columnValueType(col.type), rowLevel: true } : null;
    }
    case "ref": {
      if (!keysOk(node, ["op", "alias", "column"], ctx, path)) return null;
      const table = typeof node.alias === "string" ? scope.get(node.alias) : undefined;
      if (!table) return issue(ctx, `${path}.alias`, "alias_not_in_scope");
      const col = typeof node.column === "string" ? ctx.schema.get(table)?.get(node.column) : undefined;
      if (!col) return issue(ctx, `${path}.column`, `unknown_column:${table}.${String(node.column)}`);
      return { type: columnValueType(col.type), rowLevel: false };
    }
    case "and":
    case "or": {
      if (!keysOk(node, ["op", "args"], ctx, path)) return null;
      if (!Array.isArray(node.args) || node.args.length < 2 || node.args.length > LIMITS.args) {
        return issue(ctx, `${path}.args`, "needs_2_to_20_args");
      }
      let ok = true;
      let rowLevel = false;
      node.args.forEach((arg, i) => {
        const t = sub(`args.${i}`, arg);
        if (!t) ok = false;
        else if (t.type !== "boolean") {
          issue(ctx, `${path}.args.${i}`, "boolean_expected");
          ok = false;
        } else rowLevel ||= t.rowLevel;
      });
      return ok ? { type: "boolean", rowLevel } : null;
    }
    case "not": {
      if (!keysOk(node, ["op", "arg"], ctx, path)) return null;
      const t = sub("arg", node.arg);
      if (!t) return null;
      if (t.type !== "boolean") return issue(ctx, `${path}.arg`, "boolean_expected");
      return { type: "boolean", rowLevel: t.rowLevel };
    }
    case "in":
    case "not_in": {
      if (!keysOk(node, ["op", "arg", "values"], ctx, path)) return null;
      const t = sub("arg", node.arg);
      if (!Array.isArray(node.values) || node.values.length < 1 || node.values.length > LIMITS.values) {
        return issue(ctx, `${path}.values`, "needs_1_to_500_values");
      }
      const lits = node.values.map((v, i) => checkLit(v, ctx, `${path}.values.${i}`));
      if (!t || lits.some((lit) => !lit)) return null;
      if (!lits.every((lit) => lit!.type === t.type)) return issue(ctx, `${path}.values`, `values_must_be_${t.type}`);
      if (new Set(lits.map((lit) => String(lit!.value))).size !== lits.length) return issue(ctx, `${path}.values`, "duplicate_values");
      return { type: "boolean", rowLevel: t.rowLevel };
    }
    case "is_null":
    case "is_not_null": {
      if (!keysOk(node, ["op", "arg"], ctx, path)) return null;
      const t = sub("arg", node.arg);
      return t ? { type: "boolean", rowLevel: t.rowLevel } : null;
    }
    case "like":
    case "not_like": {
      if (!keysOk(node, ["op", "arg", "pattern", "case_insensitive"], ctx, path)) return null;
      const t = sub("arg", node.arg);
      if (typeof node.pattern !== "string" || node.pattern.length === 0 || node.pattern.length > LIMITS.pattern) {
        return issue(ctx, `${path}.pattern`, "pattern_1_to_200_chars");
      }
      if (typeof node.case_insensitive !== "boolean") return issue(ctx, `${path}.case_insensitive`, "boolean_expected");
      if (!t) return null;
      if (t.type !== "text") return issue(ctx, `${path}.arg`, "text_expected");
      return { type: "boolean", rowLevel: t.rowLevel };
    }
    case "fn":
      return inferFn(node, ctx, path, sub);
    case "json_get": {
      if (!keysOk(node, ["op", "arg", "path", "as"], ctx, path)) return null;
      const t = sub("arg", node.arg);
      if (!Array.isArray(node.path) || node.path.length < 1 || node.path.length > 8 ||
        !node.path.every((key) => typeof key === "string" && key.length > 0 && key.length <= 64)) {
        return issue(ctx, `${path}.path`, "path_1_to_8_keys");
      }
      if (node.as !== "text" && node.as !== "number" && node.as !== "boolean") return issue(ctx, `${path}.as`, "as_text_number_or_boolean");
      if (!t) return null;
      if (t.type !== "json") return issue(ctx, `${path}.arg`, "json_expected");
      return { type: node.as, rowLevel: t.rowLevel };
    }
    case "array_contains": {
      if (!keysOk(node, ["op", "arg", "value"], ctx, path)) return null;
      const t = sub("arg", node.arg);
      const lit = checkLit(node.value, ctx, `${path}.value`);
      if (!t || !lit) return null;
      if (t.type !== "array") return issue(ctx, `${path}.arg`, "array_expected");
      return { type: "boolean", rowLevel: t.rowLevel };
    }
    case "changed":
    case "written": {
      if (!keysOk(node, ["op", "column"], ctx, path)) return null;
      if (op === "changed" && ctx.operation !== "update") return issue(ctx, path, "changed_only_for_update");
      if (op === "written" && ctx.operation === "delete") return issue(ctx, path, "written_not_for_delete");
      const col = targetColumn(ctx, `${path}.column`, node.column);
      return col ? { type: "boolean", rowLevel: true } : null;
    }
    case "exists":
    case "not_exists":
    case "count":
    case "agg": {
      const allowed = op === "agg" ? ["op", "fn", "from", "arg"] : ["op", "from"];
      if (!keysOk(node, allowed, ctx, path)) return null;
      if (subDepth >= LIMITS.subqueries) return issue(ctx, path, "subqueries_too_deep");
      if (inBatch) return issue(ctx, path, "subquery_not_allowed_in_batch");
      const from = node.from;
      if (!isObject(from)) return issue(ctx, `${path}.from`, "source_expected");
      if (!keysOk(from, ["table", "alias", "where"], ctx, `${path}.from`)) return null;
      if (typeof from.table !== "string" || !ctx.schema.has(from.table)) {
        return issue(ctx, `${path}.from.table`, `unknown_table:${String(from.table)}`);
      }
      if (typeof from.alias !== "string" || !ALIAS_RE.test(from.alias) || from.alias === "new" || from.alias === "old") {
        return issue(ctx, `${path}.from.alias`, "alias_must_match_[a-z][a-z0-9_]{0,15}");
      }
      if (ctx.aliases.has(from.alias)) return issue(ctx, `${path}.from.alias`, "alias_already_used");
      ctx.aliases.add(from.alias);
      const inner = new Map(scope).set(from.alias, from.table);
      let rowLevel = false;
      if (from.where !== null && from.where !== undefined) {
        const w = sub("from.where", from.where, inner, subDepth + 1);
        if (!w) return null;
        if (w.type !== "boolean") return issue(ctx, `${path}.from.where`, "boolean_expected");
        rowLevel = w.rowLevel;
      }
      if (op === "agg") {
        if (!["sum", "min", "max", "avg"].includes(node.fn as string)) return issue(ctx, `${path}.fn`, "fn_sum_min_max_avg");
        const a = sub("arg", node.arg, inner, subDepth + 1);
        if (!a) return null;
        const numeric = a.type === "number";
        if (!numeric && !((node.fn === "min" || node.fn === "max") && a.type === "timestamp")) {
          return issue(ctx, `${path}.arg`, "number_expected");
        }
        return { type: a.type, rowLevel: rowLevel || a.rowLevel };
      }
      return { type: op === "count" ? "number" : "boolean", rowLevel };
    }
    case "row_count": {
      if (!keysOk(node, ["op"], ctx, path)) return null;
      return { type: "number", rowLevel: false };
    }
    case "batch": {
      if (!keysOk(node, ["op", "fn", "arg"], ctx, path)) return null;
      if (inBatch) return issue(ctx, path, "nested_batch");
      if (scope.size > 0) return issue(ctx, path, "batch_not_allowed_in_subquery");
      if (!["count", "sum", "min", "max", "avg"].includes(node.fn as string)) return issue(ctx, `${path}.fn`, "fn_count_sum_min_max_avg");
      if (node.fn === "count") {
        if (node.arg === null || node.arg === undefined) return { type: "number", rowLevel: false };
        const c = sub("arg", node.arg, scope, subDepth, true);
        if (!c) return null;
        if (c.type !== "boolean") return issue(ctx, `${path}.arg`, "count_arg_must_be_boolean_filter");
        return { type: "number", rowLevel: false };
      }
      const a = sub("arg", node.arg, scope, subDepth, true);
      if (!a) return null;
      if (a.type !== "number" && !((node.fn === "min" || node.fn === "max") && a.type === "timestamp")) {
        return issue(ctx, `${path}.arg`, "number_expected");
      }
      return { type: a.type, rowLevel: false };
    }
    case "recent_actions": {
      if (!keysOk(node, ["op", "window_seconds", "same_table", "scope", "max_rows", "max_sum"], ctx, path)) return null;
      const w = node.window_seconds;
      if (typeof w !== "number" || !Number.isInteger(w) || w < 1 || w > 2_592_000) {
        return issue(ctx, `${path}.window_seconds`, "integer_1_to_2592000");
      }
      if (typeof node.same_table !== "boolean") return issue(ctx, `${path}.same_table`, "boolean_expected");
      if (node.scope !== undefined && node.scope !== "global" && node.scope !== "tenant" && node.scope !== "actor" && node.scope !== "task" && node.scope !== "principal" && node.scope !== "agent") {
        return issue(ctx, `${path}.scope`, "scope_global_tenant_actor_task_principal_or_agent");
      }
      if (node.max_rows !== undefined && (typeof node.max_rows !== "number" || !Number.isInteger(node.max_rows) || node.max_rows < 0)) {
        return issue(ctx, `${path}.max_rows`, "integer_0_or_more");
      }
      if (node.max_sum !== undefined) {
        if (!isObject(node.max_sum) || !keysOk(node.max_sum, ["column", "mode", "limit"], ctx, `${path}.max_sum`)) return null;
        if (!targetColumn(ctx, `${path}.max_sum.column`, node.max_sum.column)) return null;
        if (node.max_sum.mode !== "new" && node.max_sum.mode !== "abs_delta") {
          return issue(ctx, `${path}.max_sum.mode`, "mode_new_or_abs_delta");
        }
        if (typeof node.max_sum.limit !== "number" || !Number.isFinite(node.max_sum.limit) || node.max_sum.limit < 0) {
          return issue(ctx, `${path}.max_sum.limit`, "number_0_or_more");
        }
      }
      return { type: "number", rowLevel: false };
    }
    case "identity": {
      if (!keysOk(node, ["op", "field"], ctx, path)) return null;
      if (typeof node.field !== "string" || !/^(principal_id|agent_id|claims\.[A-Za-z_][A-Za-z0-9_]{0,62})$/.test(node.field)) {
        return issue(ctx, `${path}.field`, "identity_field_principal_agent_or_claims");
      }
      const claim = node.field.startsWith("claims.");
      return { type: claim ? "text" : "text", rowLevel: false };
    }
    case "where_pins": {
      if (!keysOk(node, ["op", "columns", "mode"], ctx, path)) return null;
      if (ctx.operation === "insert") return issue(ctx, path, "where_pins_not_for_insert");
      if (node.mode !== "all" && node.mode !== "any") return issue(ctx, `${path}.mode`, "mode_all_or_any");
      if (!Array.isArray(node.columns) || node.columns.length < 1 || node.columns.length > 20 ||
        new Set(node.columns).size !== node.columns.length) {
        return issue(ctx, `${path}.columns`, "needs_1_to_20_distinct_columns");
      }
      let ok = true;
      node.columns.forEach((column, i) => {
        if (!targetColumn(ctx, `${path}.columns.${i}`, column)) ok = false;
      });
      return ok ? { type: "boolean", rowLevel: false } : null;
    }
    default: {
      if (COMPARE_OPS.has(op) || ARITH_OPS.has(op)) {
        if (!keysOk(node, ["op", "left", "right"], ctx, path)) return null;
        const l = sub("left", node.left);
        const r = sub("right", node.right);
        if (!l || !r) return null;
        const rowLevel = l.rowLevel || r.rowLevel;
        if (ARITH_OPS.has(op)) {
          if (l.type !== "number" || r.type !== "number") return issue(ctx, path, "arithmetic_needs_numbers");
          return { type: "number", rowLevel };
        }
        if (!sameComparable(l.type, r.type)) return issue(ctx, path, `cannot_compare_${l.type}_with_${r.type}`);
        if (ORDERED_OPS.has(op) && l.type !== "number" && l.type !== "timestamp") {
          return issue(ctx, path, "ordering_needs_number_or_timestamp");
        }
        return { type: "boolean", rowLevel };
      }
      return issue(ctx, `${path}.op`, `unknown_op:${op.slice(0, 32)}`);
    }
  }
}

const FN_SIGNATURES: Record<FnName, { args: ValueType[] | "variadic"; optional?: number; returns: ValueType | "same" }> = {
  lower: { args: ["text"], returns: "text" },
  upper: { args: ["text"], returns: "text" },
  trim: { args: ["text"], returns: "text" },
  length: { args: ["text"], returns: "number" },
  abs: { args: ["number"], returns: "number" },
  round: { args: ["number", "number"], optional: 1, returns: "number" },
  floor: { args: ["number"], returns: "number" },
  ceil: { args: ["number"], returns: "number" },
  coalesce: { args: "variadic", returns: "same" },
  now: { args: [], returns: "timestamp" },
  year: { args: ["timestamp"], returns: "number" },
  month: { args: ["timestamp"], returns: "number" },
  day: { args: ["timestamp"], returns: "number" },
  hour: { args: ["timestamp"], returns: "number" },
  minute: { args: ["timestamp"], returns: "number" },
  dow: { args: ["timestamp"], returns: "number" },
  seconds_between: { args: ["timestamp", "timestamp"], returns: "number" },
  add_seconds: { args: ["timestamp", "number"], returns: "timestamp" },
};

export const FN_NAMES = Object.keys(FN_SIGNATURES) as FnName[];

function inferFn(
  node: Record<string, unknown>,
  ctx: Ctx,
  path: string,
  sub: (key: string, child: unknown) => Inferred,
): Inferred {
  if (!keysOk(node, ["op", "name", "args"], ctx, path)) return null;
  const name = node.name as FnName;
  const sig = FN_SIGNATURES[name];
  if (!sig) return issue(ctx, `${path}.name`, `unknown_fn:${String(node.name).slice(0, 32)}`);
  const args = Array.isArray(node.args) ? node.args : null;
  if (!args) return issue(ctx, `${path}.args`, "args_expected");
  const types = args.map((arg, i) => sub(`args.${i}`, arg));
  if (types.some((t) => !t)) return null;
  const rowLevel = types.some((t) => t!.rowLevel);
  if (sig.args === "variadic") {
    if (args.length < 2 || args.length > 10) return issue(ctx, `${path}.args`, "coalesce_needs_2_to_10_args");
    const first = types[0]!.type;
    if (!types.every((t) => t!.type === first)) return issue(ctx, `${path}.args`, "coalesce_args_same_type");
    return { type: first, rowLevel };
  }
  const min = sig.args.length - (sig.optional ?? 0);
  if (args.length < min || args.length > sig.args.length) return issue(ctx, `${path}.args`, `${name}_takes_${min}_to_${sig.args.length}_args`);
  for (let i = 0; i < args.length; i += 1) {
    if (types[i]!.type !== sig.args[i]) return issue(ctx, `${path}.args.${i}`, `${sig.args[i]}_expected`);
  }
  if (name === "round" && args.length === 2) {
    const digits = args[1] as Record<string, unknown>;
    if (digits.op !== "lit" || typeof digits.value !== "string" || !/^(0|[1-9]|1[0-2])$/.test(digits.value)) {
      return issue(ctx, `${path}.args.1`, "round_digits_literal_0_to_12");
    }
  }
  return { type: sig.returns as ValueType, rowLevel };
}

function isTrueLit(value: unknown): boolean {
  return isObject(value) && value.op === "lit" && value.type === "boolean" && value.value === true;
}

function exampleIssues(sql: string, operation: GuardOperation, path: string, issues: RuleIssue[]) {
  if (!EXAMPLE_RE[operation].test(sql)) issues.push({ path, code: `example_must_be_${operation}` });
  const body = sql.trim().replace(/;\s*$/, "");
  if (body.includes(";")) issues.push({ path, code: "example_single_statement" });
}

const envelopeSchema = z.object({
  title: z.string().trim().min(1).max(120),
  explanation: z.string().trim().min(1).max(1000),
  applies_to: z.array(z.string().min(1).max(129)).min(1).max(50),
  deny_when: z.unknown(),
  actions: z.array(z.string().trim().min(1).max(40)).max(20).nullable().optional(),
  effect: z.enum(["allow", "deny"]).optional(),
  on_unknown: z.enum(["deny", "allow"]),
  deny_message: z.string().trim().min(1).max(300),
  needs_approval_when: z.unknown().nullable().optional(),
  needs_approval_message: z.string().trim().min(1).max(300).nullable().optional(),
  examples: z.object({
    denied: z.array(z.string().trim().min(1).max(4000)).max(3).optional().default([]),
    allowed: z.array(z.string().trim().min(1).max(4000)).max(3).optional().default([]),
  }).strict().optional().default({ denied: [], allowed: [] }),
  source_text: z.string().max(1000).nullable().optional().default(null),
  allow_cascade: z.boolean().optional(),
  allow_triggers: z.boolean().optional(),
}).strict();

/** A rule written from the dashboard is a permission: deny_when is true when the row is allowed. */
export function asPermission<T extends PolicyRule>(rule: T): T {
  return { ...rule, effect: "allow", on_unknown: "deny" };
}

/**
 * Parses and checks a proposed rule against the operation and the connected schema.
 * The rule is only usable when issues is empty.
 */

export function checkPolicyRule(raw: unknown, operation: GuardOperation, schema: PolicySchema): { rule: PolicyRule | null; issues: RuleIssue[] } {
  let envelopeInput: unknown = raw;
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const row = raw as Record<string, unknown>;
    const condition = resolveRuleConditionFields({
      deny_when: row.deny_when,
      allow_when: row.allow_when,
      when: row.when,
      effect: row.effect as "allow" | "deny" | undefined,
    }, isStructural(operation));
    if (!condition.ok) {
      return { rule: null, issues: [{ path: "condition", code: condition.message }] };
    }
    const { deny_when: _d, allow_when: _a, when: _w, ...rest } = row;
    envelopeInput = { ...rest, deny_when: condition.deny_when, effect: condition.effect };
  }
  const parsed = envelopeSchema.safeParse(envelopeInput);
  if (!parsed.success) {
    return {
      rule: null,
      issues: parsed.error.issues.slice(0, 12).map((item) => ({ path: item.path.join(".") || "rule", code: item.message })),
    };
  }
  const envelope = parsed.data;
  const issues: RuleIssue[] = [];
  let targets: string[] | null = null;
  if (envelope.applies_to.length === 1 && envelope.applies_to[0] === "*") targets = null;
  else {
    if (new Set(envelope.applies_to).size !== envelope.applies_to.length) issues.push({ path: "applies_to", code: "duplicate_tables" });
    envelope.applies_to.forEach((table, i) => {
      if (table === "*") issues.push({ path: `applies_to.${i}`, code: "star_must_be_alone" });
      else if (!schema.has(table)) issues.push({ path: `applies_to.${i}`, code: `unknown_table:${table}` });
    });
    targets = envelope.applies_to;
  }
  const approvalInput = envelope.needs_approval_when ?? null;
  const approvalMessage = envelope.needs_approval_message ?? null;
  if ((approvalInput === null) !== (approvalMessage === null)) {
    issues.push({ path: "needs_approval_when", code: "needs_approval_incomplete" });
  }
  const structural = isStructural(operation);
  let actions: string[] | null = null;
  if (!structural) {
    if (envelope.actions && envelope.actions.length > 0) issues.push({ path: "actions", code: "actions_only_for_structural" });
  } else {
    if (envelope.allow_cascade !== undefined) issues.push({ path: "allow_cascade", code: "allow_cascade_only_for_dml" });
    if (envelope.allow_triggers !== undefined) issues.push({ path: "allow_triggers", code: "allow_triggers_only_for_dml" });
    actions = envelope.actions?.map((action) => action.toLowerCase()) ?? null;
    if (actions && actions.length === 0) issues.push({ path: "actions", code: "empty_actions" });
    if (actions && new Set(actions).size !== actions.length) issues.push({ path: "actions", code: "duplicate_actions" });
    actions?.forEach((action, i) => {
      if (!knownAction(operation as StructuralOperation, action)) issues.push({ path: `actions.${i}`, code: `unknown_action:${action}` });
    });
    if (!isTrueLit(envelope.deny_when)) issues.push({ path: "deny_when", code: "structural_permission_is_action_list" });
    if (approvalInput !== null && !isTrueLit(approvalInput)) issues.push({ path: "needs_approval_when", code: "structural_approval_is_true" });
  }
  if (issues.length === 0 && !structural) {
    const ctx: Ctx = { operation, schema, targets, issues, nodes: 0, aliases: new Set() };
    const t = infer(envelope.deny_when, ctx, new Map(), "deny_when", 0, 0, false);
    if (t && t.type !== "boolean") issues.push({ path: "deny_when", code: "boolean_expected" });
    if (approvalInput !== null) {
      const approval = infer(approvalInput, ctx, new Map(), "needs_approval_when", 0, 0, false);
      if (approval && approval.type !== "boolean") issues.push({ path: "needs_approval_when", code: "boolean_expected" });
    }
  }
  envelope.examples.denied.forEach((sql, i) => exampleIssues(sql, operation, `examples.denied.${i}`, issues));
  envelope.examples.allowed.forEach((sql, i) => exampleIssues(sql, operation, `examples.allowed.${i}`, issues));
  if (issues.length > 0) return { rule: null, issues };
  return {
    rule: {
      ...envelope,
      deny_when: envelope.deny_when as Expr,
      effect: envelope.effect ?? "deny",
      actions,
      needs_approval_when: (approvalInput as Expr | null) ?? null,
      needs_approval_message: approvalMessage,
      source_text: envelope.source_text ?? null,
    },
    issues,
  };
}

/** Tables a rule reads besides its targets, in first-use order. */
export function referencedTables(expr: Expr, out: string[] = []): string[] {
  const visit = (value: unknown) => {
    if (Array.isArray(value)) value.forEach(visit);
    else if (isObject(value)) {
      if (isObject(value.from) && typeof value.from.table === "string" && !out.includes(value.from.table)) {
        out.push(value.from.table);
      }
      Object.values(value).forEach(visit);
    }
  };
  visit(expr);
  return out;
}

function quote(value: string) {
  return `'${value.replace(/'/g, "''")}'`;
}

export function formatLit(lit: Lit) {
  if (lit.type === "text") return quote(String(lit.value));
  if (lit.type === "timestamp") return `TIMESTAMP ${quote(String(lit.value))}`;
  if (lit.type === "boolean") return lit.value ? "TRUE" : "FALSE";
  return String(lit.value);
}

const SYMBOLS: Record<string, string> = { eq: "=", ne: "<>", lt: "<", lte: "<=", gt: ">", gte: ">=", add: "+", sub: "-", mul: "*", div: "/" };

/** Renders an expression as readable SQL-like text. Display only; the checker never parses it. */
export function formatExpr(expr: Expr, parent = ""): string {
  const wrap = (text: string, needs: boolean) => (needs ? `(${text})` : text);
  const source = (from: Source) => `${from.table} ${from.alias}${from.where ? ` WHERE ${formatExpr(from.where)}` : ""}`;
  switch (expr.op) {
    case "lit":
      return formatLit(expr);
    case "col":
      return `${expr.row}.${expr.column}`;
    case "ref":
      return `${expr.alias}.${expr.column}`;
    case "and":
    case "or":
      return wrap(expr.args.map((arg) => formatExpr(arg, expr.op)).join(` ${expr.op.toUpperCase()} `), parent !== "" && parent !== expr.op);
    case "not":
      return `NOT ${formatExpr(expr.arg, "not")}`;
    case "in":
    case "not_in":
      return `${formatExpr(expr.arg, "cmp")} ${expr.op === "in" ? "IN" : "NOT IN"} (${expr.values.map(formatLit).join(", ")})`;
    case "is_null":
      return `${formatExpr(expr.arg, "cmp")} IS NULL`;
    case "is_not_null":
      return `${formatExpr(expr.arg, "cmp")} IS NOT NULL`;
    case "like":
    case "not_like":
      return `${formatExpr(expr.arg, "cmp")} ${expr.op === "like" ? "" : "NOT "}${expr.case_insensitive ? "ILIKE" : "LIKE"} ${quote(expr.pattern)}`;
    case "fn":
      return `${expr.name}(${expr.args.map((arg) => formatExpr(arg)).join(", ")})`;
    case "json_get":
      return `${formatExpr(expr.arg, "cmp")}->${expr.path.map(quote).join("->")}::${expr.as}`;
    case "array_contains":
      return `${formatLit(expr.value)} = ANY(${formatExpr(expr.arg)})`;
    case "changed":
      return `changed(${expr.column})`;
    case "written":
      return `written(${expr.column})`;
    case "exists":
      return `EXISTS(${source(expr.from)})`;
    case "not_exists":
      return `NOT EXISTS(${source(expr.from)})`;
    case "count":
      return `COUNT(${source(expr.from)})`;
    case "agg":
      return `${expr.fn.toUpperCase()}(${formatExpr(expr.arg)} FROM ${source(expr.from)})`;
    case "row_count":
      return "affected_rows";
    case "batch":
      return expr.fn === "count"
        ? `batch_count(${expr.arg ? formatExpr(expr.arg) : "*"})`
        : `batch_${expr.fn}(${expr.arg ? formatExpr(expr.arg) : ""})`;
    case "recent_actions":
      return `recent_actions(${expr.window_seconds}s${expr.same_table ? ", same table" : ""}${expr.scope && expr.scope !== "global" ? `, ${expr.scope}` : ""})`;
    case "where_pins":
      return `where_pins(${expr.mode}: ${expr.columns.join(", ")})`;
    case "identity":
      return `identity.${expr.field}`;
    default:
      if ("left" in expr) {
        const arith = ARITH_OPS.has(expr.op);
        return wrap(`${formatExpr(expr.left, arith ? "arith" : "cmp")} ${SYMBOLS[expr.op]} ${formatExpr(expr.right, arith ? "arith" : "cmp")}`, arith && parent === "arith");
      }
      return "?";
  }
}
