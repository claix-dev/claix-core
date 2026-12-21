// `claix validate`: type-check every guard rule against the live catalog, the same
// check POST /check-sql runs, so a stale rule is found before an agent hits it.
import type { GuardConfig } from "../config/guards.ts";
import type { Target } from "../db/target.ts";
import { describeTables } from "../retrieve/run.ts";
import { checkPolicyRule, rollbackSideEffectIssue, type PolicySchema, referencedTables, type SchemaColumn } from "./policy.ts";
import { withGuardSession } from "./session.ts";
import type { TableName } from "./types.ts";

export type RuleReport = { guard: string; rule: string; ok: boolean; issues: string[] };

function split(qualified: string): TableName {
  const dot = qualified.indexOf(".");
  return dot < 0 ? { schema: null, name: qualified } : { schema: qualified.slice(0, dot), name: qualified.slice(dot + 1) };
}

export async function validateGuards(target: Target, guards: GuardConfig[]): Promise<RuleReport[]> {
  const names = new Set<string>();
  for (const guard of guards) {
    for (const stored of guard.rules) {
      stored.rule.applies_to.filter((name) => name !== "*").forEach((name) => names.add(name));
      referencedTables(stored.rule.deny_when).forEach((name) => names.add(name));
      if (stored.rule.needs_approval_when) referencedTables(stored.rule.needs_approval_when).forEach((name) => names.add(name));
    }
  }
  const qualified = [...names].map(split);
  const live = names.size === 0
    ? []
    : target.settings.engine === "sqlserver" || target.settings.engine === "sqlite"
      ? await describeTables(target, qualified)
      : await withGuardSession(target, (session) => session.catalog(qualified, []));
  const schema: PolicySchema = new Map(live.map((table) => [
    `${table.schema}.${table.name}`,
    new Map(table.columns.map((col): [string, SchemaColumn] => [col.name, { name: col.name, type: col.type, nullable: true, isPrimaryKey: col.isPrimaryKey }])),
  ]));
  const reports: RuleReport[] = [];
  for (const guard of guards) {
    for (const stored of guard.rules) {
      if (stored.rule.applies_to.includes("*")) {
        reports.push({ guard: guard.name, rule: stored.id, ok: true, issues: ["applies_to \"*\" is checked against the written table at check time."] });
        continue;
      }
      const { issues: all } = checkPolicyRule(stored.rule, guard.operation, schema);
      // A create permission names tables that do not exist yet.
      const issues = guard.operation === "create" ? all.filter((issue) => !issue.code.startsWith("unknown_table:")) : all;
      const sideEffects = rollbackSideEffectIssue(guard.rollbackEnabled, guard.rollbackScope, stored.rule);
      if (sideEffects) issues.push({ path: "rollback_scope", code: sideEffects });
      if (guard.executeOnAllow && guard.operation !== "insert" && guard.operation !== "update" && guard.operation !== "delete") {
        issues.push({ path: "execute_on_allow", code: "execute_on_allow_unsupported_operation" });
      }
      reports.push({ guard: guard.name, rule: stored.id, ok: issues.length === 0, issues: issues.map((issue) => `${issue.path}: ${issue.code}`) });
    }
  }
  return reports;
}
