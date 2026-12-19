// Out-of-band tenant scope for Guard DML. Same headers as Retrieve. The checker
// stays read-only: it only counts rows the statement would touch that fall outside
// the session tenant.
import { compileScopeDocument, type CompiledScope, type ScopeConjunction, type ScopeLiteral } from "../retrieve/scope-rewrite.ts";
import {
  bindScopeTemplate,
  parseTenantVars,
  scopeLooksLikeTemplate,
  type TenantVars,
} from "../retrieve/tenant-bind.ts";
import type { Dialect, LiveTable, RowSet } from "./types.ts";
import { ROWS } from "./types.ts";
import type { Session } from "./session.ts";

export type GuardTenantInput = {
  conf?: unknown;
  confPresent?: boolean;
  vars?: unknown;
  varsPresent?: boolean;
};

export type TenantResolve =
  | { ok: true; scope: CompiledScope | null; tenantKey: string | null }
  | { ok: false; code: string; reason: string };

const quoteText = (value: string) => `'${value.replace(/'/g, "''")}'`;

export function tenantKeyOf(vars: TenantVars | undefined, conf: unknown): string | null {
  if (vars && Object.keys(vars).length > 0) {
    return JSON.stringify(Object.keys(vars).sort().map((key) => [key, vars[key]]));
  }
  if (conf !== undefined) return JSON.stringify(conf);
  return null;
}

export function resolveGuardTenant(template: unknown | null, input: GuardTenantInput | undefined): TenantResolve {
  const confPresent = Boolean(input?.confPresent);
  const varsPresent = Boolean(input?.varsPresent);
  if (!confPresent && !varsPresent) return { ok: true, scope: null, tenantKey: null };

  if (confPresent) {
    if (input?.conf == null) return { ok: false, code: "missing_tenant", reason: "Header x-claix-tenant-conf is empty. Guard denies the write." };
    const compiled = compileScopeDocument(input.conf);
    if (compiled === "invalid" || compiled === null) {
      return { ok: false, code: "invalid_tenant_conf", reason: "Header x-claix-tenant-conf is not a valid tenant scope. Guard denies the write." };
    }
    return { ok: true, scope: compiled, tenantKey: tenantKeyOf(undefined, input.conf) };
  }

  const parsed = parseTenantVars(input?.vars);
  if (parsed === "invalid" || parsed === "missing") {
    return { ok: false, code: "invalid_tenant_vars", reason: "Header x-claix-tenant-vars is not a valid tenant variable map. Guard denies the write." };
  }
  if (template == null) {
    return { ok: false, code: "missing_tenant_template", reason: "x-claix-tenant-vars was sent but claix/tenant.yaml has no scope template. Guard denies the write." };
  }
  if (!scopeLooksLikeTemplate(template)) {
    const compiled = compileScopeDocument(template);
    if (compiled === "invalid" || compiled === null) {
      return { ok: false, code: "invalid_tenant_conf", reason: "claix/tenant.yaml is not a valid tenant scope. Guard denies the write." };
    }
    return { ok: true, scope: compiled, tenantKey: tenantKeyOf(parsed, undefined) };
  }
  const bound = bindScopeTemplate(template, parsed);
  if (bound === "missing_var") return { ok: false, code: "missing_var", reason: "A tenant variable required by claix/tenant.yaml is missing. Guard denies the write." };
  if (bound === "invalid") return { ok: false, code: "invalid_tenant_vars", reason: "Tenant variables could not bind claix/tenant.yaml. Guard denies the write." };
  const compiled = compileScopeDocument(bound);
  if (compiled === "invalid" || compiled === null) {
    return { ok: false, code: "invalid_tenant_conf", reason: "Bound tenant scope is not valid. Guard denies the write." };
  }
  return { ok: true, scope: compiled, tenantKey: tenantKeyOf(parsed, undefined) };
}

export function scopeForTable(scope: CompiledScope, schema: string, table: string): readonly ScopeConjunction[] | null {
  const qualified = `${schema}.${table}`.toLowerCase();
  return scope.tables.get(qualified) ?? scope.tables.get(table.toLowerCase()) ?? null;
}

export function tenantColumns(scope: CompiledScope, schema: string, table: string): string[] {
  const groups = scopeForTable(scope, schema, table);
  if (!groups) return [];
  const names = new Set<string>();
  for (const group of groups) for (const pred of group) names.add(pred.column);
  return [...names];
}

function liveName(live: LiveTable, column: string): string | null {
  const hit = live.columns.find((col) => col.name === column || col.name.toLowerCase() === column.toLowerCase());
  return hit?.name ?? null;
}

function literalSql(dialect: Dialect, value: ScopeLiteral): string {
  if (typeof value === "number") {
    if (dialect === "postgres") return `${quoteText(String(value))}::numeric`;
    return String(value);
  }
  return dialect === "postgres" ? `${quoteText(value)}::text` : quoteText(value);
}

function matchSql(dialect: Dialect, rows: RowSet, prefix: "n" | "o", column: string, values: readonly ScopeLiteral[]): string {
  const i = rows.index.get(column);
  if (i === undefined) return dialect === "sqlserver" ? "(1=0)" : "FALSE";
  const ref = `${prefix}_${i}`;
  const list = values.map((value) => `${ref} = ${literalSql(dialect, value)}`).join(" OR ");
  const hit = values.length === 1 ? `${ref} = ${literalSql(dialect, values[0])}` : `(${list})`;
  if (!rows.unknown.has(column)) return hit;
  const known = dialect === "sqlserver" ? `u_${i} = 0` : `NOT u_${i}`;
  return `(${known} AND ${hit})`;
}

function groupSql(dialect: Dialect, rows: RowSet, live: LiveTable, prefix: "n" | "o", group: ScopeConjunction): string {
  const parts = group.map((pred) => {
    const name = liveName(live, pred.column);
    if (!name) return dialect === "sqlserver" ? "(1=0)" : "FALSE";
    return matchSql(dialect, rows, prefix, name, pred.values);
  });
  return parts.length === 1 ? parts[0] : `(${parts.join(" AND ")})`;
}

function dnfSql(dialect: Dialect, rows: RowSet, live: LiveTable, prefix: "n" | "o", groups: readonly ScopeConjunction[]): string {
  const parts = groups.map((group) => groupSql(dialect, rows, live, prefix, group));
  return parts.length === 1 ? parts[0] : `(${parts.join(" OR ")})`;
}

export async function denyTenantMismatch(
  session: Session,
  dialect: Dialect,
  live: LiveTable,
  rows: RowSet,
  operation: "insert" | "update" | "delete",
  scope: CompiledScope,
): Promise<{ code: string; reason: string } | null> {
  const groups = scopeForTable(scope, live.schema, live.name);
  if (!groups) {
    return {
      code: "tenant_table_denied",
      reason: `${live.schema}.${live.name} is not in the session tenant scope. Guard denies the write.`,
    };
  }
  for (const column of tenantColumns(scope, live.schema, live.name)) {
    if (!liveName(live, column)) {
      return { code: "tenant_unverified", reason: `Tenant column ${column} is missing on ${live.schema}.${live.name}. Guard denies the write.` };
    }
    const liveCol = liveName(live, column)!;
    if (!rows.index.has(liveCol)) {
      return { code: "tenant_unverified", reason: `Guard could not read tenant column ${liveCol} in preflight. The write is denied.` };
    }
  }

  const checks: string[] = [];
  if (operation === "delete" || operation === "update") {
    if (!rows.hasOld) return { code: "tenant_unverified", reason: "Guard cannot read the current tenant of the affected rows. The write is denied." };
    checks.push(dnfSql(dialect, rows, live, "o", groups));
  }
  if (operation === "insert" || operation === "update") {
    if (!rows.hasNew) return { code: "tenant_unverified", reason: "Guard cannot read the tenant values this write would store. The write is denied." };
    checks.push(dnfSql(dialect, rows, live, "n", groups));
  }
  const ok = checks.length === 1 ? checks[0] : `(${checks.join(" AND ")})`;
  const cte = dialect === "postgres" ? `${ROWS} AS MATERIALIZED` : `${ROWS} AS`;
  const bad = dialect === "sqlserver"
    ? `SUM(CASE WHEN ${ok} THEN 0 ELSE 1 END)`
    : `COALESCE(SUM(CASE WHEN ${ok} THEN 0 ELSE 1 END), 0)`;
  const result = await session.run(`WITH ${cte} (${rows.sql}) SELECT ${bad} AS bad FROM ${ROWS}`, rows.params);
  if (Number(result.bad ?? 0) > 0) {
    return {
      code: "tenant_mismatch",
      reason: "This write would touch or reassign rows that do not belong to the session tenant. Guard denies it.",
    };
  }
  return null;
}

export function parseActorId(raw: string | undefined): string | null | "invalid" {
  if (raw === undefined) return null;
  const value = raw.trim();
  if (!value) return null;
  if (value.length > 200 || value.includes("\0")) return "invalid";
  return value;
}
