// YAML-facing names for rule conditions. The engine always evaluates PolicyRule.deny_when.
export type RuleConditionInput = {
  deny_when?: unknown;
  allow_when?: unknown;
  when?: unknown;
  effect?: "allow" | "deny";
};

export type ResolvedRuleCondition =
  | { ok: true; deny_when: unknown; effect: "allow" | "deny" }
  | { ok: false; message: string };

export const TRUE_LIT = { op: "lit", type: "boolean", value: true } as const;

/**
 * Maps allow_when / when (permissions) or deny_when (prohibitions) to the internal field.
 * Structural operations have no row values: the condition may be omitted and is always true.
 */
export function resolveRuleConditionFields(input: RuleConditionInput, structural = false): ResolvedRuleCondition {
  const hasDeny = input.deny_when !== undefined;
  const hasAllow = input.allow_when !== undefined;
  const hasWhen = input.when !== undefined;
  const set = [hasDeny, hasAllow, hasWhen].filter(Boolean).length;
  if (set === 0) {
    if (structural) return { ok: true, deny_when: TRUE_LIT, effect: input.effect ?? "allow" };
    return { ok: false, message: "Each rule needs exactly one condition: deny_when (prohibition), or allow_when / when (permission)." };
  }
  if (set > 1) {
    return { ok: false, message: "Use only one of deny_when, allow_when, or when on a rule." };
  }
  if (hasAllow || hasWhen) {
    if (input.effect === "deny") {
      return { ok: false, message: "allow_when and when are for permissions (effect: allow). Use deny_when with effect: deny for prohibitions." };
    }
    return { ok: true, deny_when: hasAllow ? input.allow_when : input.when, effect: input.effect ?? "allow" };
  }
  return { ok: true, deny_when: input.deny_when, effect: input.effect ?? "deny" };
}