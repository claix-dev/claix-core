// guards/<name>.yaml -> StoredRule[]. Boot checks the shape of every rule; the full
// type check against the live catalog runs on each POST /check-sql, on hosted deployments.
import { z } from "zod";
import type { StoredRule } from "../guard/check.ts";
import { GUARD_OPERATIONS, rollbackSideEffectIssue, type GuardOperation, type PolicyRule, type RollbackScopeMode } from "../guard/policy.ts";
import { resolveRuleConditionFields, TRUE_LIT } from "../guard/rule-fields.ts";
import { ACTIONS, DEFAULT_DDL_LOCK_TIMEOUT_MS, isDml, isManagedDdl, isStructural, knownAction, type StructuralOperation } from "../guard/statements.ts";
import { type ConfigDocument, type ConfigIssue, isRecord } from "./files.ts";
import { DEFAULT_FULL_SCAN_MIN_ROWS, type PlanGuardConfig } from "../guard/plan/types.ts";
import { parseMaxAgeMs } from "../guard/rollback/age.ts";
import { parseInvariant, type RollbackInvariant } from "../guard/rollback/invariants.ts";
import { parsePreviewConfig, type PreviewConfig } from "../guard/preview.ts";

export const MAX_RULES_PER_GUARD = 20;

export type GuardConfig = {
  name: string;
  file: string;
  description: string;
  operation: GuardOperation;
  enabled: boolean;
  /** When true, allowed checks capture reverse SQL (subject to rollback.yaml defaults). */
  rollbackEnabled: boolean;
  /** Optional per-guard row cap; defaults come from rollback.yaml / built-in defaults. */
  rollbackMaxRows: number | null;
  rollbackScope: RollbackScopeMode;
  /** When true, an allow verdict may run the approved statement. DML executes now; schema DDL is fenced and not executed yet. */
  executeOnAllow: boolean;
  /** Schema guards: accept a rollback that cannot restore rows. Default false. */
  allowLossyRollback: boolean;
  /** Schema guards: lock wait in milliseconds. Stored now; the engine applies it later. */
  lockTimeoutMs: number;
  /** When true, a schema change may weaken an active Retrieve, Guard or RLS policy. Default false. */
  allowSecurityPolicyMutation: boolean;
  planGuard?: PlanGuardConfig;
  rollbackMaxAgeMs: number | null;
  rollbackInvariants: RollbackInvariant[];
  rollbackAllowTriggers: boolean;
  rollbackAllowCascade: boolean;
  preview: PreviewConfig;
  rules: StoredRule[];
};

export type GuardRollbackOptions = {
  enabled: boolean;
  maxAgeMs: number | null;
  invariants: RollbackInvariant[];
  allowTriggers: boolean;
  allowCascade: boolean;
};

const planGuardSchema = z.object({
  block_full_table_scan: z.boolean().optional(),
  full_scan_min_rows: z.number().int().min(0).max(1_000_000_000).optional(),
  max_estimated_rows: z.number().int().min(1).max(1_000_000_000).optional(),
  max_plan_cost: z.number().positive().max(1_000_000_000).optional(),
  require_fk_indexes: z.boolean().optional(),
}).strict();

const ruleSchema = z.object({
  id: z.string().trim().regex(/^[a-z0-9][a-z0-9_-]{0,39}$/).optional(),
  title: z.string().trim().min(1).max(120),
  explanation: z.string().trim().min(1).max(1000).optional(),
  applies_to: z.union([z.string().min(1).max(129), z.array(z.string().min(1).max(129)).min(1).max(50)]),
  deny_when: z.record(z.string(), z.unknown()).optional(),
  allow_when: z.record(z.string(), z.unknown()).optional(),
  when: z.record(z.string(), z.unknown()).optional(),
  actions: z.array(z.string().trim().min(1).max(40)).max(20).nullable().optional(),
  effect: z.enum(["allow", "deny"]).optional(),
  on_unknown: z.enum(["deny", "allow"]).optional(),
  deny_message: z.string().trim().min(1).max(300).optional(),
  needs_approval_when: z.record(z.string(), z.unknown()).nullable().optional(),
  needs_approval_message: z.string().trim().min(1).max(300).nullable().optional(),
  examples: z.object({
    denied: z.array(z.string().trim().min(1).max(4000)).max(3).optional(),
    allowed: z.array(z.string().trim().min(1).max(4000)).max(3).optional(),
  }).strict().optional(),
  source_text: z.string().max(1000).nullable().optional(),
  enabled: z.boolean().optional(),
  allow_cascade: z.boolean().optional(),
  allow_triggers: z.boolean().optional(),
}).strict();

const guardSchema = z.object({
  description: z.string().max(600).optional(),
  operation: z.enum(GUARD_OPERATIONS),
  /** Informational, on hosted deployments. Each rule's applies_to decides what it watches. */
  tables: z.array(z.string().min(1).max(129)).max(50).optional(),
  enabled: z.boolean().optional(),
  /** Capture reverse SQL for allowed checks of this guard. Alias: rollback_enabled. Boolean or object. */
  rollback: z.union([z.boolean(), z.object({
    enabled: z.boolean().optional(),
    max_age: z.union([z.number(), z.string()]).optional(),
    invariants: z.array(z.unknown()).max(20).optional(),
    allow_triggers: z.boolean().optional(),
    allow_cascade: z.boolean().optional(),
  }).strict()]).optional(),
  rollback_enabled: z.boolean().optional(),
  rollback_max_rows: z.number().int().min(1).max(25_000).optional(),
  rollback_max_age: z.union([z.number(), z.string()]).optional(),
  rollback_invariants: z.array(z.unknown()).max(20).optional(),
  rollback_allow_triggers: z.boolean().optional(),
  rollback_allow_cascade: z.boolean().optional(),
  rollback_scope: z.enum(["strict", "rows_only"]).optional(),
  /** Accept a structural rollback that cannot restore data (TRUNCATE, DROP TABLE). Default false. */
  allow_lossy: z.boolean().optional(),
  /** Managed schema rollback may keep only the schema. Default false. Schema guards only. */
  allow_lossy_rollback: z.boolean().optional(),
  /** Lock wait for a managed schema change, in milliseconds. Default 3000. Range 100–60000. */
  lock_timeout_ms: z.number().int().min(100).max(60_000).optional(),
  /** Allow a schema change that weakens an active security policy. Default false. */
  allow_security_policy_mutation: z.boolean().optional(),
  /** Run the approved statement after allow. Default false. DML and schema DDL. */
  execute_on_allow: z.boolean().optional(),
  state_witness: z.enum(["scoped", "full_row"]).optional(),
  plan_guard: planGuardSchema.optional(),
  preview: z.unknown().optional(),
  prompt: z.string().max(2000).optional(),
  needs_approval_prompt: z.string().max(2000).nullable().optional(),
  rules: z.array(z.unknown()).max(MAX_RULES_PER_GUARD),
}).strict();

function zodIssue(error: z.ZodError): string {
  return error.issues.slice(0, 4).map((item) => `${item.path.join(".") || "document"}: ${item.message}`).join("; ");
}

const qualify = (name: string, schema: string) => name === "*" || name.includes(".") ? name : `${schema}.${name}`;

/** Unqualified table names in `from.table` resolve to the default schema, like applies_to. */
function qualifyExpr(node: unknown, schema: string): unknown {
  if (Array.isArray(node)) return node.map((item) => qualifyExpr(item, schema));
  if (!isRecord(node)) return node;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(node)) {
    out[key] = key === "from" && isRecord(value) && typeof value.table === "string"
      ? { ...(qualifyExpr(value, schema) as Record<string, unknown>), table: qualify(value.table, schema) }
      : qualifyExpr(value, schema);
  }
  return out;
}

/**
 * Fills the fields a hand-written rule may omit, so the stored rule has the full PolicyRule shape.
 * defaultSchema is `public` on PostgreSQL and the database name on MySQL/MariaDB.
 */
export function completeRule(
  raw: Omit<z.infer<typeof ruleSchema>, "deny_when"> & { deny_when: unknown; effect: "allow" | "deny" },
  defaultSchema: string,
): PolicyRule {
  const approval = raw.needs_approval_when ? qualifyExpr(raw.needs_approval_when, defaultSchema) : null;
  return {
    actions: raw.actions?.map((action) => action.toLowerCase()) ?? null,
    title: raw.title,
    explanation: raw.explanation ?? raw.title,
    applies_to: (Array.isArray(raw.applies_to) ? raw.applies_to : [raw.applies_to]).map((name) => qualify(name, defaultSchema)),
    deny_when: qualifyExpr(raw.deny_when, defaultSchema) as PolicyRule["deny_when"],
    effect: raw.effect,
    on_unknown: raw.on_unknown ?? "deny",
    deny_message: raw.deny_message ?? raw.title,
    needs_approval_when: approval as PolicyRule["needs_approval_when"],
    needs_approval_message: raw.needs_approval_message ?? null,
    examples: { denied: raw.examples?.denied ?? [], allowed: raw.examples?.allowed ?? [] },
    source_text: raw.source_text ?? null,
    allow_cascade: raw.allow_cascade === true,
    allow_triggers: raw.allow_triggers === true,
  };
}

const isTrueLit = (value: unknown) => isRecord(value) && value.op === "lit" && value.type === "boolean" && value.value === true;

/** Structural rules have no row values: the permission is applies_to plus actions. */
function structuralIssue(
  operation: StructuralOperation,
  actions: string[] | null | undefined,
  condition: unknown,
  raw: { needs_approval_when?: unknown },
): string | null {
  if (!isTrueLit(condition)) return `${operation} statements have no row values. Omit allow_when / deny_when, or set it to { op: lit, type: boolean, value: true }.`;
  if (raw.needs_approval_when != null && !isTrueLit(raw.needs_approval_when)) {
    return `needs_approval_when on ${operation} must be omitted (needs_approval_message alone is enough) or { op: lit, type: boolean, value: true }.`;
  }
  if (actions == null) return null;
  const list = actions.map((action) => action.toLowerCase());
  if (list.length === 0) return "actions must list at least one action, or be omitted to cover the standard set.";
  if (new Set(list).size !== list.length) return "actions repeats an action.";
  const unknown = list.find((action) => !knownAction(operation, action));
  if (unknown) {
    const set = ACTIONS[operation];
    return `unknown ${operation} action "${unknown}". Standard: ${set.standard.join(", ") || "none"}. Explicit: ${set.explicit.join(", ") || "none"}.`;
  }
  return null;
}

export function loadGuards(documents: ConfigDocument[], issues: ConfigIssue[], defaultSchema: string): GuardConfig[] {
  const guards: GuardConfig[] = [];
  for (const doc of documents) {
    const parsed = guardSchema.safeParse(doc.data);
    if (!parsed.success) {
      issues.push({ file: doc.file, message: zodIssue(parsed.error) });
      continue;
    }
    const enabled = parsed.data.enabled !== false;
    const rollbackObject = parsed.data.rollback && typeof parsed.data.rollback === "object" ? parsed.data.rollback : null;
    const rollbackFlag = typeof parsed.data.rollback === "boolean" ? parsed.data.rollback : rollbackObject?.enabled;
    if (rollbackFlag !== undefined && parsed.data.rollback_enabled !== undefined && rollbackFlag !== parsed.data.rollback_enabled) {
      issues.push({ file: doc.file, message: "rollback and rollback_enabled disagree." });
      continue;
    }
    const rollbackEnabled = rollbackFlag ?? parsed.data.rollback_enabled ?? false;
    const rollbackMaxRows = parsed.data.rollback_max_rows ?? null;
    const rollbackScope: RollbackScopeMode = parsed.data.rollback_scope ?? "strict";
    let rollbackMaxAgeMs: number | null = null;
    const maxAgeRaw = rollbackObject?.max_age ?? parsed.data.rollback_max_age;
    if (rollbackObject?.max_age !== undefined && parsed.data.rollback_max_age !== undefined && rollbackObject.max_age !== parsed.data.rollback_max_age) {
      issues.push({ file: doc.file, message: "rollback.max_age and rollback_max_age disagree." });
      continue;
    }
    if (maxAgeRaw !== undefined) {
      if (!rollbackEnabled) {
        issues.push({ file: doc.file, message: "max_age requires rollback to be enabled." });
        continue;
      }
      const parsedAge = parseMaxAgeMs(maxAgeRaw);
      if (!parsedAge.ok) {
        issues.push({ file: doc.file, message: parsedAge.message });
        continue;
      }
      rollbackMaxAgeMs = parsedAge.ms;
    }
    const invariantRaw = rollbackObject?.invariants ?? parsed.data.rollback_invariants ?? [];
    if (rollbackObject?.invariants && parsed.data.rollback_invariants) {
      issues.push({ file: doc.file, message: "rollback.invariants and rollback_invariants disagree." });
      continue;
    }
    const rollbackInvariants: RollbackInvariant[] = [];
    const invariantNames = new Set<string>();
    let invariantBroken = false;
    invariantRaw.forEach((item, index) => {
      const parsedInvariant = parseInvariant(item, index);
      if (!parsedInvariant.ok) {
        issues.push({ file: doc.file, message: parsedInvariant.message });
        invariantBroken = true;
        return;
      }
      if (invariantNames.has(parsedInvariant.value.name)) {
        issues.push({ file: doc.file, message: `duplicate invariant name "${parsedInvariant.value.name}".` });
        invariantBroken = true;
        return;
      }
      invariantNames.add(parsedInvariant.value.name);
      rollbackInvariants.push(parsedInvariant.value);
    });
    if (invariantBroken) continue;
    if (rollbackInvariants.length > 0 && !rollbackEnabled) {
      issues.push({ file: doc.file, message: "invariants require rollback to be enabled." });
      continue;
    }
    if ((rollbackInvariants.length > 0 || rollbackMaxAgeMs != null) && !isDml(parsed.data.operation)) {
      issues.push({ file: doc.file, message: "rollback max_age and invariants are only valid on insert, update, or delete guards." });
      continue;
    }
    const rollbackAllowTriggers = rollbackObject?.allow_triggers === true || parsed.data.rollback_allow_triggers === true;
    const rollbackAllowCascade = rollbackObject?.allow_cascade === true || parsed.data.rollback_allow_cascade === true;
    if ((rollbackAllowTriggers || rollbackAllowCascade) && !rollbackEnabled) {
      issues.push({ file: doc.file, message: "rollback allow_triggers / allow_cascade require rollback to be enabled." });
      continue;
    }
    if ((rollbackAllowTriggers || rollbackAllowCascade) && rollbackScope !== "rows_only") {
      issues.push({ file: doc.file, message: "rollback allow_triggers / allow_cascade restore only the parent rows. Set rollback_scope: rows_only." });
      continue;
    }
    const executeOnAllow = parsed.data.execute_on_allow === true;
    const planGuard = parsed.data.plan_guard
      ? {
        block_full_table_scan: parsed.data.plan_guard.block_full_table_scan === true,
        full_scan_min_rows: parsed.data.plan_guard.full_scan_min_rows ?? DEFAULT_FULL_SCAN_MIN_ROWS,
        max_estimated_rows: parsed.data.plan_guard.max_estimated_rows ?? null,
        max_plan_cost: parsed.data.plan_guard.max_plan_cost ?? null,
        require_fk_indexes: parsed.data.plan_guard.require_fk_indexes === true,
      }
      : undefined;
    if (planGuard && !isDml(parsed.data.operation)) {
      issues.push({ file: doc.file, message: "plan_guard is only valid on insert, update, or delete guards." });
      continue;
    }
    const previewParsed = parsePreviewConfig(parsed.data.preview);
    if (!previewParsed.ok) {
      issues.push({ file: doc.file, message: previewParsed.message });
      continue;
    }
    if (parsed.data.preview !== undefined && !isDml(parsed.data.operation)) {
      issues.push({ file: doc.file, message: "preview is only valid on insert, update, or delete guards." });
      continue;
    }
    const preview = previewParsed.value;
    if (executeOnAllow && !isDml(parsed.data.operation) && !isManagedDdl(parsed.data.operation)) {
      issues.push({
        file: doc.file,
        message: "execute_on_allow: true is only valid on insert, update, delete, create, alter, drop, truncate, rls_policy, routine, or grant_revoke guards (execute_on_allow_unsupported_operation).",
      });
      continue;
    }
    const schemaGuard = isManagedDdl(parsed.data.operation);
    if (!schemaGuard && parsed.data.allow_lossy_rollback !== undefined) {
      issues.push({ file: doc.file, message: "allow_lossy_rollback is only valid on managed schema guards." });
      continue;
    }
    if (!schemaGuard && parsed.data.lock_timeout_ms !== undefined) {
      issues.push({ file: doc.file, message: "lock_timeout_ms is only valid on managed schema guards." });
      continue;
    }
    const policyMutationOps = new Set(["alter", "drop", "rls_policy", "grant_revoke", "routine"]);
    if (parsed.data.allow_security_policy_mutation !== undefined && !policyMutationOps.has(parsed.data.operation)) {
      issues.push({ file: doc.file, message: "allow_security_policy_mutation is only valid on alter, drop, rls_policy, grant_revoke, or routine guards." });
      continue;
    }
    const allowSecurityPolicyMutation = policyMutationOps.has(parsed.data.operation) && parsed.data.allow_security_policy_mutation === true;
    if (
      parsed.data.allow_lossy !== undefined
      && parsed.data.allow_lossy_rollback !== undefined
      && parsed.data.allow_lossy !== parsed.data.allow_lossy_rollback
    ) {
      issues.push({ file: doc.file, message: "allow_lossy and allow_lossy_rollback must match." });
      continue;
    }
    const allowLossyRollback = schemaGuard && (parsed.data.allow_lossy_rollback ?? parsed.data.allow_lossy) === true;
    const lockTimeoutMs = parsed.data.lock_timeout_ms ?? DEFAULT_DDL_LOCK_TIMEOUT_MS;
    const rules: StoredRule[] = [];
    const ids = new Set<string>();
    let broken = false;
    parsed.data.rules.forEach((item, index) => {
      if (!isRecord(item)) {
        issues.push({ file: doc.file, message: `rules[${index}] must be an object.` });
        broken = true;
        return;
      }
      const rule = ruleSchema.safeParse(item);
      if (!rule.success) {
        issues.push({ file: doc.file, message: `rules[${index}]: ${zodIssue(rule.error)}` });
        broken = true;
        return;
      }
      if (rule.data.enabled === false) return;
      const operation = parsed.data.operation;
      const structural = isStructural(operation);
      const condition = resolveRuleConditionFields(rule.data, structural);
      if (!condition.ok) {
        issues.push({ file: doc.file, message: `rules[${index}]: ${condition.message}` });
        broken = true;
        return;
      }
      const shape = structural ? structuralIssue(operation, rule.data.actions, condition.deny_when, rule.data) : rule.data.actions?.length
        ? "actions only apply to structural operations (truncate, alter, drop, create, rls_policy, grant_revoke, merge_replace, routine)."
        : null;
      if (shape) {
        issues.push({ file: doc.file, message: `rules[${index}]: ${shape}` });
        broken = true;
        return;
      }
      if (structural && rule.data.needs_approval_message && rule.data.needs_approval_when == null) {
        rule.data.needs_approval_when = { ...TRUE_LIT };
      }
      const id = rule.data.id ?? String(index + 1);
      if (ids.has(id)) {
        issues.push({ file: doc.file, message: `rules[${index}]: duplicate rule id "${id}".` });
        broken = true;
        return;
      }
      ids.add(id);
      if ((rule.data.needs_approval_when == null) !== (rule.data.needs_approval_message == null)) {
        issues.push({ file: doc.file, message: `rules[${index}]: needs_approval_when and needs_approval_message go together.` });
        broken = true;
        return;
      }
      const storedRule = completeRule({ ...rule.data, deny_when: condition.deny_when, effect: condition.effect }, defaultSchema);
      const sideEffects = rollbackSideEffectIssue(rollbackEnabled, rollbackScope, storedRule);
      if (sideEffects) {
        issues.push({ file: doc.file, message: `rules[${index}]: ${sideEffects}` });
        broken = true;
        return;
      }
      rules.push({
        guardId: doc.name,
        guardName: doc.name,
        revision: 1,
        operation: parsed.data.operation,
        id: `${doc.name}#${id}`,
        // Placeholder 25_000 is the schema max; prepareRollback mins this with rollback.yaml max_rows.
        rollbackMaxRows: rollbackEnabled ? (rollbackMaxRows ?? 25_000) : undefined,
        rollbackScope: rollbackEnabled ? rollbackScope : undefined,
        allowLossy: rollbackEnabled && (parsed.data.allow_lossy === true || allowLossyRollback) ? true : undefined,
        executeOnAllow: executeOnAllow || undefined,
        lockTimeoutMs: schemaGuard ? lockTimeoutMs : undefined,
        allowSecurityPolicyMutation: allowSecurityPolicyMutation || undefined,
        stateWitness: parsed.data.state_witness ?? "scoped",
        planGuard,
        rollbackMaxAgeMs: rollbackEnabled ? rollbackMaxAgeMs : undefined,
        rollbackInvariants: rollbackEnabled && rollbackInvariants.length ? rollbackInvariants : undefined,
        rollbackAllowTriggers: rollbackEnabled && rollbackAllowTriggers ? true : undefined,
        rollbackAllowCascade: rollbackEnabled && rollbackAllowCascade ? true : undefined,
        preview,
        rule: storedRule,
      });
    });
    if (broken) continue;
    if (enabled && rules.length === 0) {
      issues.push({ file: doc.file, message: "An enabled guard needs at least one enabled rule (guard_needs_rules). Add a rule or set enabled: false." });
      continue;
    }
    guards.push({
      name: doc.name,
      file: doc.file,
      description: parsed.data.description ?? "",
      operation: parsed.data.operation,
      enabled,
      rollbackEnabled,
      rollbackMaxRows,
      rollbackScope,
      executeOnAllow,
      allowLossyRollback,
      lockTimeoutMs,
      allowSecurityPolicyMutation,
      planGuard,
      rollbackMaxAgeMs,
      rollbackInvariants,
      rollbackAllowTriggers,
      rollbackAllowCascade,
      preview,
      rules,
    });
  }
  return guards;
}

/** Rules of every enabled guard, in file order, for check(). */
export function activeRules(guards: GuardConfig[]): StoredRule[] {
  return guards.filter((guard) => guard.enabled).flatMap((guard) => guard.rules);
}
