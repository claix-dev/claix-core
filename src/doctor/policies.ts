// Turns the loaded Core config into the portable DoctorPolicies. Type-only imports:
// nothing here reads a file.
import type { DoctorGuardPolicy, DoctorPolicies } from "./types.ts";

/** Every column a rule expression reads. `written` and `new.col` are write references; `old.col`, `changed` and filters are reads. */
export function expressionColumns(expr: unknown, out = { read: new Set<string>(), written: new Set<string>() }) {
  const visit = (value: unknown) => {
    if (Array.isArray(value)) return value.forEach(visit);
    if (!value || typeof value !== "object") return;
    const node = value as Record<string, unknown>;
    if (typeof node.column === "string") {
      out.read.add(node.column);
      if (node.op === "written" || (node.op === "col" && node.row === "new")) out.written.add(node.column);
    }
    if (Array.isArray(node.columns)) for (const column of node.columns) if (typeof column === "string") out.read.add(column);
    const maxSum = node.max_sum as Record<string, unknown> | undefined;
    if (maxSum && typeof maxSum.column === "string") out.read.add(maxSum.column);
    for (const [name, child] of Object.entries(node)) if (name !== "from" || child) visit(child);
  };
  visit(expr);
  return out;
}

/** The parts of a loaded guard the doctor reads (structurally, Core's GuardConfig). */
export type LoadedGuard = {
  name: string;
  operation: string;
  enabled: boolean;
  executeOnAllow: boolean;
  rollbackEnabled: boolean;
  rules: { rule: { applies_to: string[]; deny_when: unknown; needs_approval_when?: unknown; effect?: "allow" | "deny" } }[];
};

export type LoadedRoute = { name: string; tables: { name: string; columns: { name: string }[] }[] };

/** Columns per table: `col` / `written` / `changed` belong to the target, `ref` to its `from` alias. */
function ruleReads(expr: unknown, target: Set<string>, reads: Map<string, Set<string>>, written: Set<string>) {
  const visit = (value: unknown) => {
    if (Array.isArray(value)) return value.forEach(visit);
    if (!value || typeof value !== "object") return;
    const node = value as Record<string, unknown>;
    if (node.op === "col" && typeof node.column === "string") {
      target.add(node.column);
      if (node.row === "new") written.add(node.column);
    }
    if ((node.op === "written" || node.op === "changed") && typeof node.column === "string") {
      target.add(node.column);
      if (node.op === "written") written.add(node.column);
    }
    if (Array.isArray(node.columns)) for (const column of node.columns) if (typeof column === "string") target.add(column);
    const maxSum = node.max_sum as Record<string, unknown> | undefined;
    if (maxSum && typeof maxSum.column === "string") target.add(maxSum.column);
    const from = node.from as Record<string, unknown> | undefined;
    if (from && typeof from.table === "string") {
      const alias = typeof from.alias === "string" ? from.alias : "";
      const columns = reads.get(from.table) ?? new Set<string>();
      reads.set(from.table, columns);
      const inner = (item: unknown) => {
        if (Array.isArray(item)) return item.forEach(inner);
        if (!item || typeof item !== "object") return;
        const sub = item as Record<string, unknown>;
        if (sub.op === "ref" && sub.alias === alias && typeof sub.column === "string") columns.add(sub.column);
        if (sub.op === "col" && typeof sub.column === "string") target.add(sub.column);
        Object.values(sub).forEach(inner);
      };
      inner(from.where);
      if (node.arg) inner(node.arg);
      return;
    }
    Object.values(node).forEach(visit);
  };
  visit(expr);
}

function guardPolicy(guard: LoadedGuard): DoctorGuardPolicy {
  const tables = new Set<string>();
  const read = new Set<string>();
  const reads = new Map<string, Set<string>>();
  const writtenPerRule: Set<string>[] = [];
  for (const stored of guard.rules) {
    stored.rule.applies_to.forEach((name) => tables.add(name));
    const written = new Set<string>();
    ruleReads(stored.rule.deny_when, read, reads, written);
    if (stored.rule.needs_approval_when) ruleReads(stored.rule.needs_approval_when, read, reads, written);
    writtenPerRule.push(written);
  }
  // Write columns are `written` and `new.col`. `old.col`, `changed` and WHERE filters
  // only read, so they need SELECT. Column-level UPDATE on the referenced write
  // columns is enough for execute_on_allow: the engine itself blocks other columns.
  // Rollback of an UPDATE still asks for table-level UPDATE, because restore writes
  // the captured row back.
  const writtenColumns = [...new Set(writtenPerRule.flatMap((set) => [...set]))];
  return {
    id: guard.name,
    operation: guard.operation,
    tables: [...tables],
    columns: [...read],
    reads: [...reads].map(([name, columns]) => ({ name, columns: [...columns] })),
    writtenColumns,
    suggestedUpdateColumns: writtenColumns,
    executeOnAllow: guard.executeOnAllow,
    rollback: guard.rollbackEnabled,
  };
}

export function doctorPolicies(config: {
  routes: LoadedRoute[];
  guards: LoadedGuard[];
  rollback: { allowApply: boolean };
}): DoctorPolicies {
  return {
    retrieveRoutes: config.routes.map((route) => ({
      id: route.name,
      tables: route.tables.map((table) => ({ name: table.name, columns: table.columns.map((column) => column.name) })),
    })),
    guards: config.guards.filter((guard) => guard.enabled).map(guardPolicy),
    rollback: { allowApply: config.rollback.allowApply },
  };
}
