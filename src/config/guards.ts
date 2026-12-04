// guards/<name>.yaml -> StoredRule[]. Boot checks the shape of every rule; the full
// type check against the live catalog runs on each POST /check-sql, on hosted deployments.
import { z } from "zod";
import type { StoredRule } from "../guard/check.ts";
import { GUARD_OPERATIONS, type GuardOperation, type PolicyRule } from "../guard/policy.ts";
import { type ConfigDocument, type ConfigIssue, isRecord } from "./files.ts";

export const MAX_RULES_PER_GUARD = 20;

export type GuardConfig = {
  name: string;
  file: string;
  description: string;
  operation: GuardOperation;
  enabled: boolean;
  rules: StoredRule[];
};

const ruleSchema = z.object({
  id: z.string().trim().regex(/^[a-z0-9][a-z0-9_-]{0,39}$/).optional(),
  title: z.string().trim().min(1).max(120),
  explanation: z.string().trim().min(1).max(1000).optional(),
  applies_to: z.union([z.string().min(1).max(129), z.array(z.string().min(1).max(129)).min(1).max(50)]),
  deny_when: z.record(z.string(), z.unknown()),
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
}).strict();

const guardSchema = z.object({
  description: z.string().max(600).optional(),
  operation: z.enum(GUARD_OPERATIONS),
  /** Informational, on hosted deployments. Each rule's applies_to decides what it watches. */
  tables: z.array(z.string().min(1).max(129)).max(50).optional(),
  enabled: z.boolean().optional(),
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
export function completeRule(raw: z.infer<typeof ruleSchema>, defaultSchema: string): PolicyRule {
  const approval = raw.needs_approval_when ? qualifyExpr(raw.needs_approval_when, defaultSchema) : null;
  return {
    title: raw.title,
    explanation: raw.explanation ?? raw.title,
    applies_to: (Array.isArray(raw.applies_to) ? raw.applies_to : [raw.applies_to]).map((name) => qualify(name, defaultSchema)),
    deny_when: qualifyExpr(raw.deny_when, defaultSchema) as PolicyRule["deny_when"],
    effect: raw.effect ?? "deny",
    on_unknown: raw.on_unknown ?? "deny",
    deny_message: raw.deny_message ?? raw.title,
    needs_approval_when: approval as PolicyRule["needs_approval_when"],
    needs_approval_message: raw.needs_approval_message ?? null,
    examples: { denied: raw.examples?.denied ?? [], allowed: raw.examples?.allowed ?? [] },
    source_text: raw.source_text ?? null,
  };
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
      rules.push({
        guardId: doc.name,
        guardName: doc.name,
        revision: 1,
        operation: parsed.data.operation,
        id: `${doc.name}#${id}`,
        rule: completeRule(rule.data, defaultSchema),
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
      rules,
    });
  }
  return guards;
}

/** Rules of every enabled guard, in file order, for check(). */
export function activeRules(guards: GuardConfig[]): StoredRule[] {
  return guards.filter((guard) => guard.enabled).flatMap((guard) => guard.rules);
}
