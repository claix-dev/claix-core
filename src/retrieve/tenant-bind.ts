// Bind dynamic scope templates ($var) with tenant_vars, or accept full tenant_conf.

import { compileScopeDocument, type CompiledScope } from "./scope-rewrite.ts";

const PLACEHOLDER_RE = /^\$[A-Za-z_][A-Za-z0-9_]{0,62}$/;
const MAX_VARS = 64;
const MAX_VAR_NAME = 64;

export type TenantScalar = string | number;
export type TenantVars = Record<string, TenantScalar | TenantScalar[]>;

export function isPlaceholder(value: unknown): value is string {
  return typeof value === "string" && PLACEHOLDER_RE.test(value);
}

export function scopeLooksLikeTemplate(raw: unknown): boolean {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  const rules = (raw as { rules?: unknown }).rules;
  if (!Array.isArray(rules)) return false;
  for (const rule of rules) {
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) continue;
    const anyOf = (rule as { any_of?: unknown }).any_of;
    if (!Array.isArray(anyOf)) continue;
    for (const condition of anyOf) {
      if (!condition || typeof condition !== "object" || Array.isArray(condition)) continue;
      for (const value of Object.values(condition as Record<string, unknown>)) {
        if (isPlaceholder(value)) return true;
        if (Array.isArray(value) && value.some((item) => isPlaceholder(item))) return true;
      }
    }
  }
  return false;
}

export function parseTenantVars(raw: unknown): TenantVars | "invalid" | "missing" {
  if (raw == null) return "missing";
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return "invalid";
  const entries = Object.entries(raw as Record<string, unknown>);
  if (entries.length === 0) return "missing";
  if (entries.length > MAX_VARS) return "invalid";
  const out: TenantVars = {};
  for (const [key, value] of entries) {
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(key) || key.length > MAX_VAR_NAME) return "invalid";
    if (Array.isArray(value)) {
      if (value.length === 0 || value.length > 64) return "invalid";
      const scalars: TenantScalar[] = [];
      for (const item of value) {
        if (typeof item === "number" && Number.isFinite(item)) scalars.push(item);
        else if (typeof item === "string" && item.trim() && item.trim().length <= 200 && !item.includes("\0")) {
          scalars.push(item.trim());
        } else return "invalid";
      }
      out[key] = scalars.length === 1 ? scalars[0] : scalars;
      continue;
    }
    if (typeof value === "number" && Number.isFinite(value)) {
      out[key] = value;
      continue;
    }
    if (typeof value === "string" && value.trim() && value.trim().length <= 200 && !value.includes("\0")) {
      out[key] = value.trim();
      continue;
    }
    return "invalid";
  }
  return out;
}

function bindValue(
  raw: unknown,
  vars: TenantVars,
): TenantScalar | TenantScalar[] | "invalid" | "missing_var" {
  if (isPlaceholder(raw)) {
    const key = raw.slice(1);
    if (!Object.prototype.hasOwnProperty.call(vars, key)) return "missing_var";
    return vars[key];
  }
  if (Array.isArray(raw)) {
    if (raw.length === 1 && isPlaceholder(raw[0])) {
      return bindValue(raw[0], vars);
    }
    const scalars: TenantScalar[] = [];
    for (const item of raw) {
      if (isPlaceholder(item)) {
        const bound = bindValue(item, vars);
        if (bound === "invalid" || bound === "missing_var") return bound;
        if (Array.isArray(bound)) return "invalid";
        scalars.push(bound);
      } else if (typeof item === "number" && Number.isFinite(item)) {
        scalars.push(item);
      } else if (typeof item === "string" && item.trim() && !item.includes("\0")) {
        scalars.push(item.trim());
      } else {
        return "invalid";
      }
    }
    return scalars.length === 1 ? scalars[0] : scalars;
  }
  if (typeof raw === "number" && Number.isFinite(raw)) return raw;
  if (typeof raw === "string" && raw.trim() && !raw.includes("\0") && !raw.startsWith("$")) {
    return raw.trim();
  }
  return "invalid";
}

/** Expand $placeholders in a stored dynamic template using tenant_vars. */
export function bindScopeTemplate(
  template: unknown,
  vars: TenantVars,
): unknown | "invalid" | "missing_var" {
  if (!template || typeof template !== "object" || Array.isArray(template)) return "invalid";
  const rules = (template as { rules?: unknown }).rules;
  if (!Array.isArray(rules) || rules.length === 0) return "invalid";
  const outRules: unknown[] = [];
  for (const rule of rules) {
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) return "invalid";
    const tables = (rule as { tables?: unknown }).tables;
    const anyOf = (rule as { any_of?: unknown }).any_of;
    if (!Array.isArray(tables) || !Array.isArray(anyOf)) return "invalid";
    const boundAnyOf: Record<string, TenantScalar | TenantScalar[]>[] = [];
    for (const condition of anyOf) {
      if (!condition || typeof condition !== "object" || Array.isArray(condition)) return "invalid";
      const bound: Record<string, TenantScalar | TenantScalar[]> = {};
      for (const [column, raw] of Object.entries(condition as Record<string, unknown>)) {
        const value = bindValue(raw, vars);
        if (value === "invalid") return "invalid";
        if (value === "missing_var") return "missing_var";
        bound[column] = value;
      }
      boundAnyOf.push(bound);
    }
    outRules.push({ tables, any_of: boundAnyOf });
  }
  return { rules: outRules };
}

export function compileBoundScope(raw: unknown): CompiledScope | null | "invalid" {
  return compileScopeDocument(raw);
}
