// Statement kinds Claix Guard can configure, plus the session lock that is never
// a permission. `standard` actions are what a rule with actions = null covers.
// `explicit` actions are named on the rule or they stay denied: a broad ALTER
// allow does not turn RLS off, and a broad GRANT allow does not open public.

export const DML_OPERATIONS = ["insert", "update", "delete"] as const;
export const STRUCTURAL_OPERATIONS = [
  "truncate",
  "alter",
  "drop",
  "create",
  "rls_policy",
  "grant_revoke",
  "merge_replace",
  "routine",
] as const;
export const LOCK_OPERATION = "session_system" as const;

export const GUARD_OPERATIONS = [...DML_OPERATIONS, ...STRUCTURAL_OPERATIONS] as const;
export const STATEMENT_OPERATIONS = [...GUARD_OPERATIONS, LOCK_OPERATION] as const;

export type DmlOperation = (typeof DML_OPERATIONS)[number];
export type StructuralOperation = (typeof STRUCTURAL_OPERATIONS)[number];
export type GuardOperation = (typeof GUARD_OPERATIONS)[number];
export type StatementOperation = (typeof STATEMENT_OPERATIONS)[number];

export function isDml(operation: string): operation is DmlOperation {
  return (DML_OPERATIONS as readonly string[]).includes(operation);
}

export function isStructural(operation: string): operation is StructuralOperation {
  return (STRUCTURAL_OPERATIONS as readonly string[]).includes(operation);
}

/**
 * Schema changes a managed guard may name. `rename` is an `alter` action.
 * `merge_replace` stays outside this set.
 */
export const MANAGED_DDL_OPERATIONS = ["create", "alter", "drop", "truncate", "rls_policy", "routine", "grant_revoke"] as const;
export type ManagedDdlOperation = (typeof MANAGED_DDL_OPERATIONS)[number];

export function isManagedDdl(operation: string): operation is ManagedDdlOperation {
  return (MANAGED_DDL_OPERATIONS as readonly string[]).includes(operation);
}

/** Stored when a schema guard omits `lock_timeout_ms`. Applied to the engine in a later step. */
export const DEFAULT_DDL_LOCK_TIMEOUT_MS = 3000;
export const MIN_DDL_LOCK_TIMEOUT_MS = 100;
export const MAX_DDL_LOCK_TIMEOUT_MS = 60_000;

export const ACTIONS: Record<StructuralOperation, { standard: readonly string[]; explicit: readonly string[] }> = {
  truncate: { standard: ["truncate"], explicit: ["cascade"] },
  alter: {
    standard: [
      "add_column",
      "add_constraint",
      "set_default",
      "drop_column",
      "alter_column_type",
      "drop_constraint",
      "drop_default",
      "rename",
      "enable_rls",
      "force_rls",
    ],
    explicit: ["disable_rls", "no_force_rls", "cascade", "other"],
  },
  drop: {
    standard: ["table", "schema", "database", "view", "index", "type"],
    explicit: ["cascade", "other"],
  },
  create: {
    standard: ["table", "index", "view", "schema", "type", "sequence"],
    explicit: ["database", "other"],
  },
  rls_policy: { standard: ["create", "alter", "drop"], explicit: [] },
  grant_revoke: {
    standard: ["grant", "revoke", "create_role", "alter_role", "drop_role", "create_user", "alter_user", "drop_user"],
    explicit: ["grant_all", "grant_public", "superuser", "bypassrls"],
  },
  merge_replace: { standard: ["merge", "replace", "upsert_update"], explicit: [] },
  routine: {
    standard: [
      "call",
      "create_function",
      "alter_function",
      "drop_function",
      "create_procedure",
      "alter_procedure",
      "drop_procedure",
      "create_trigger",
      "alter_trigger",
      "drop_trigger",
      "security_definer",
    ],
    explicit: ["do", "cascade", "other"],
  },
};

export function knownAction(operation: StructuralOperation, action: string): boolean {
  const set = ACTIONS[operation];
  return set.standard.includes(action) || set.explicit.includes(action);
}

/** Null actions cover the standard set only. Sabotage and camouflage must be listed. */
export function actionCovered(
  ruleActions: readonly string[] | null | undefined,
  operation: StructuralOperation,
  action: string,
): boolean {
  if (ruleActions && ruleActions.length > 0) return ruleActions.includes(action);
  return ACTIONS[operation].standard.includes(action);
}

export const EXAMPLE_RE: Record<GuardOperation, RegExp> = {
  insert: /^\s*insert\b/i,
  update: /^\s*update\b/i,
  delete: /^\s*delete\b/i,
  truncate: /^\s*truncate\b/i,
  alter: /^\s*alter\s+(table|view)\b/i,
  drop: /^\s*drop\s+(table|schema|database|view|index|type)\b/i,
  create: /^\s*create\s+(unique\s+|or\s+replace\s+|temp(orary)?\s+|materialized\s+)*(table|index|view|schema|type|sequence)\b/i,
  rls_policy: /^\s*(create|alter|drop)\s+policy\b/i,
  grant_revoke: /^\s*(grant\b|revoke\b|(create|alter|drop)\s+(role|user)\b)/i,
  merge_replace: /^\s*(merge\s+into|replace\s+into)\b/i,
  routine: /^\s*(do\b|call\b|(create|alter|drop)\s+(or\s+replace\s+)?(function|procedure|trigger)\b)/i,
};
