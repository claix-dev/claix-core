// Out-of-band tenant scope for Guard DML. Same headers as Retrieve. The checker
// stays read-only: it only counts rows the statement would touch that fall outside
// the session tenant.
import { createHash } from "node:crypto";
import { compileScopeDocument, type CompiledScope, type ScopeConjunction, type ScopeLiteral } from "../retrieve/scope-rewrite.ts";
import {
  bindScopeTemplate,
  parseTenantVars,
  scopeLooksLikeTemplate,
} from "../retrieve/tenant-bind.ts";
import type { Dialect, LiveTable, RowSet } from "./types.ts";
import { ROWS } from "./types.ts";
import { exactText, literal } from "./compile.ts";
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

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value && typeof value === "object") {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

/**
 * A stable, opaque id for the tenant the check ran for. It is computed over the
 * canonical scope document (sorted keys, only what the scope really uses) and
 * hashed, so neither the raw tenant values (personal data) nor the key order or
 * extra variables of the caller reach traces.jsonl, the rollback index or the
 * webhook, and a caller cannot open a fresh recent_actions window by reshuffling.
 */
export function tenantKeyOf(scopeDocument: unknown): string | null {
  if (scopeDocument === undefined || scopeDocument === null) return null;
  return `t_${createHash("sha256").update(canonicalJson(scopeDocument)).digest("hex").slice(0, 32)}`;
}

export type GuardTenantPolicy = { requireTenant?: boolean };

export function resolveGuardTenant(template: unknown | null, input: GuardTenantInput | undefined, policy: GuardTenantPolicy = {}): TenantResolve {
  const confPresent = Boolean(input?.confPresent);
  const varsPresent = Boolean(input?.varsPresent);
  if (!confPresent && !varsPresent) {
    if (template != null && !scopeLooksLikeTemplate(template)) {
      const compiled = compileScopeDocument(template);
      if (compiled === "invalid" || compiled === null) {
        return { ok: false, code: "invalid_tenant_conf", reason: "claix/tenant.yaml is not a valid tenant scope. Guard denies the write." };
      }
      return { ok: true, scope: compiled, tenantKey: tenantKeyOf(template) };
    }
    if (template != null || policy.requireTenant) {
      return {
        ok: false,
        code: "missing_tenant",
        reason: "This Core serves tenants (claix/tenant.yaml exists or CLAIX_REQUIRE_TENANT is on): send x-claix-tenant-vars with every check. Guard denies the write.",
      };
    }
    return { ok: true, scope: null, tenantKey: null };
  }

  if (confPresent) {
    if (template != null) {
      return {
        ok: false,
        code: "tenant_conf_not_allowed",
        reason: "claix/tenant.yaml defines the tenant scope: send x-claix-tenant-vars, not a caller-written x-claix-tenant-conf. Guard denies the write.",
      };
    }
    if (input?.conf == null) return { ok: false, code: "missing_tenant", reason: "Header x-claix-tenant-conf is empty. Guard denies the write." };
    const compiled = compileScopeDocument(input.conf);
    if (compiled === "invalid" || compiled === null) {
      return { ok: false, code: "invalid_tenant_conf", reason: "Header x-claix-tenant-conf is not a valid tenant scope. Guard denies the write." };
    }
    return { ok: true, scope: compiled, tenantKey: tenantKeyOf(input.conf) };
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
    return { ok: true, scope: compiled, tenantKey: tenantKeyOf(template) };
  }
  const bound = bindScopeTemplate(template, parsed);
  if (bound === "missing_var") return { ok: false, code: "missing_var", reason: "A tenant variable required by claix/tenant.yaml is missing. Guard denies the write." };
  if (bound === "invalid") return { ok: false, code: "invalid_tenant_vars", reason: "Tenant variables could not bind claix/tenant.yaml. Guard denies the write." };
  const compiled = compileScopeDocument(bound);
  if (compiled === "invalid" || compiled === null) {
    return { ok: false, code: "invalid_tenant_conf", reason: "Bound tenant scope is not valid. Guard denies the write." };
  }
  // The key follows the BOUND scope, so variables the template does not use
  // (or a different key order) cannot open a new recent_actions window.
  return { ok: true, scope: compiled, tenantKey: tenantKeyOf(bound) };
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

const CANONICAL_NUMBER = /^-?\d+(\.\d+)?$/;

/**
 * One tenant value against the row's column, typed and exact: a text column
 * compares byte for byte (no case-insensitive collation, no implicit cast), a
 * numeric column only matches a canonical number.
 */
function equalsSql(dialect: Dialect, live: LiveTable, column: string, ref: string, value: ScopeLiteral): string {
  const never = dialect === "sqlserver" ? "(1=0)" : "FALSE";
  const type = live.columns.find((col) => col.name === column)?.type;
  if (type === "int" || type === "numeric") {
    const text = String(value);
    if (!CANONICAL_NUMBER.test(text)) return never;
    return `${ref} = ${literal(dialect, { op: "lit", type: "number", value: text })}`;
  }
  if (type !== "string") return never;
  const own = dialect === "postgres" ? `(${ref})::text` : ref;
  return `${exactText(dialect, own)} = ${exactText(dialect, literal(dialect, { op: "lit", type: "text", value: String(value) }))}`;
}

function matchSql(dialect: Dialect, rows: RowSet, live: LiveTable, prefix: "n" | "o", column: string, values: readonly ScopeLiteral[]): string {
  const i = rows.index.get(column);
  if (i === undefined) return dialect === "sqlserver" ? "(1=0)" : "FALSE";
  const ref = `${prefix}_${i}`;
  const list = values.map((value) => equalsSql(dialect, live, column, ref, value)).join(" OR ");
  const hit = values.length === 1 ? equalsSql(dialect, live, column, ref, values[0]) : `(${list})`;
  if (!rows.unknown.has(column)) return hit;
  const known = dialect === "sqlserver" ? `u_${i} = 0` : `NOT u_${i}`;
  return `(${known} AND ${hit})`;
}

function groupSql(dialect: Dialect, rows: RowSet, live: LiveTable, prefix: "n" | "o", group: ScopeConjunction): string {
  const parts = group.map((pred) => {
    const name = liveName(live, pred.column);
    if (!name) return dialect === "sqlserver" ? "(1=0)" : "FALSE";
    return matchSql(dialect, rows, live, prefix, name, pred.values);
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

/** Same shape as actor ids: optional, trimmed, fail-closed when malformed. */
export function parseTaskId(raw: string | undefined): string | null | "invalid" {
  if (raw === undefined) return null;
  const value = raw.trim();
  if (!value) return null;
  if (value.length > 200 || /[\u0000-\u001f\u007f]/.test(value)) return "invalid";
  return value;
}

/** Decode a path `task_id` and reject empty, oversized, or control-character values. */
export function parseTaskIdParam(raw: string | undefined): string | "invalid" {
  if (raw === undefined) return "invalid";
  let value = raw;
  if (/%[0-9A-Fa-f]{2}/.test(raw)) {
    try {
      value = decodeURIComponent(raw);
    } catch {
      return "invalid";
    }
  }
  const parsed = parseTaskId(value);
  return parsed && parsed !== "invalid" ? parsed : "invalid";
}
