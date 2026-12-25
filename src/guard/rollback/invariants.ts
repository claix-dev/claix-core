// READ ONLY cross-table rollback invariants. Pure SQL checks plus bound probes.
import type { Dialect } from "../types.ts";
import type { Session } from "../session.ts";
import { sqliteDisplayKey, sqlServerDisplayKeyFromRaw } from "./probes.ts";
import type { RollbackProbeRow, RollbackVerifyPlan } from "./types.ts";

export type RollbackInvariant = {
  name: string;
  sql: string;
  expect: "empty" | "exists";
};

export type FailedInvariant = { name: string; pk: string };

export type InvariantIssue = { path: string; message: string };

const NAME = /^[a-z][a-z0-9_]{0,62}$/;
const PLACEHOLDER = /:([A-Za-z_][A-Za-z0-9_]*)/g;
const BLOCKED = /\b(insert|update|delete|merge|drop|alter|create|truncate|grant|revoke|copy|call|do|execute|exec|into|outfile|dumpfile|load_file|sleep|pg_sleep|benchmark|waitfor|get_lock|release_lock)\b/i;
const LOCKING = /\bfor\s+(?:no\s+key\s+)?update\b|\bfor\s+(?:key\s+)?share\b|\block\s+in\s+share\s+mode\b|\b(?:updlock|xlock|holdlock|tablockx)\b|\bwith\s*\(\s*(?:updlock|xlock|holdlock|tablockx)\b/i;

/** End index after a Postgres dollar quote, or null when `$` is not a dollar quote. */
function skipDollarQuote(sql: string, start: number): number | null {
  if (sql[start] !== "$") return null;
  const open = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(start));
  if (!open) return null;
  const tag = open[0];
  const close = sql.indexOf(tag, start + tag.length);
  return close < 0 ? sql.length : close + tag.length;
}

/** Walk SQL so quoted literals, identifiers and dollar quotes are not treated as syntax. */
function unquotedChunks(sql: string): string[] {
  const chunks: string[] = [];
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    if (ch === "'" || ch === '"') {
      const quote = ch;
      i += 1;
      while (i < sql.length) {
        if (sql[i] === quote && sql[i + 1] === quote) {
          i += 2;
          continue;
        }
        if (sql[i] === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }
    const dollar = skipDollarQuote(sql, i);
    if (dollar !== null) {
      i = dollar;
      continue;
    }
    const start = i;
    while (i < sql.length && sql[i] !== "'" && sql[i] !== '"' && sql[i] !== "$") i += 1;
    if (i < sql.length && sql[i] === "$" && skipDollarQuote(sql, i) === null) {
      i += 1;
      while (i < sql.length && sql[i] !== "'" && sql[i] !== '"' && sql[i] !== "$") i += 1;
    }
    if (i > start) chunks.push(sql.slice(start, i));
  }
  return chunks;
}

function placeholderNames(sql: string): string[] {
  return unquotedChunks(sql).flatMap((chunk) => [...chunk.matchAll(PLACEHOLDER)].map((match) => match[1]));
}

function cteNames(sql: string): Set<string> {
  const names = new Set<string>();
  if (!/^\s*with\b/i.test(sql)) return names;
  const re = /(?:\bwith\b(?:\s+recursive)?|,)\s*(?:"([^"]+)"|`([^`]+)`|\[([^\]]+)\]|([A-Za-z_][\w$]*))\s+as\s*\(/gi;
  for (const match of unquotedChunks(sql).join(" ").matchAll(re)) {
    const name = (match[1] ?? match[2] ?? match[3] ?? match[4] ?? "").toLowerCase();
    if (name) names.add(name);
  }
  return names;
}

export function parseInvariant(raw: unknown, index: number): { ok: true; value: RollbackInvariant } | { ok: false; message: string } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, message: `invariants[${index}] must be an object with name and sql.` };
  }
  const item = raw as Record<string, unknown>;
  const name = typeof item.name === "string" ? item.name.trim() : "";
  if (!NAME.test(name)) return { ok: false, message: `invariants[${index}].name must be a lowercase identifier.` };
  const sql = typeof item.sql === "string" ? item.sql.trim() : "";
  const expect = item.expect === undefined ? "empty" : item.expect;
  if (expect !== "empty" && expect !== "exists") {
    return { ok: false, message: `invariants[${index}].expect must be "empty" or "exists".` };
  }
  const sqlIssue = invariantSqlIssue(sql);
  if (sqlIssue) return { ok: false, message: `invariants[${index}].sql: ${sqlIssue}` };
  return { ok: true, value: { name, sql, expect } };
}

export function invariantSqlIssue(sql: string): string | null {
  if (!sql) return "sql is required.";
  if (sql.length > 4000) return "sql is longer than 4000 characters.";
  if (sql.includes(";")) return "sql must be a single SELECT statement.";
  if (/--|\/\*|\*\/|#/.test(sql)) return "sql must not contain comments.";
  const head = sql.replace(/^\(+/, "").trim();
  if (!/^select\b/i.test(head) && !/^with\b/i.test(head)) return "sql must be a single SELECT.";
  const syntax = unquotedChunks(sql).join(" ");
  if (BLOCKED.test(syntax)) return "sql must be a read-only SELECT without writes, INTO, locks or sleep.";
  if (LOCKING.test(syntax)) return "sql must not lock rows.";
  if (/\bwith\b/i.test(syntax) && /\b(insert|update|delete)\b/i.test(syntax)) return "sql must not use a writable CTE.";
  if (/\$\d+|\?|@p\d+/i.test(syntax)) return "sql must use named placeholders (:pk, :pk_<col>, :tenant_id), not positional parameters.";
  const names = placeholderNames(sql).map((name) => name.toLowerCase());
  for (const name of names) {
    if (name === "pk" || name === "tenant_id" || name.startsWith("pk_")) continue;
    return `unknown placeholder :${name}.`;
  }
  return null;
}

export function invariantPlaceholderIssue(sql: string, pk: string[]): string | null {
  const names = placeholderNames(sql).map((name) => name.toLowerCase());
  if (names.includes("pk") && pk.length !== 1) {
    return ":pk is only valid when the target table has a single-column primary key; use :pk_<col> for a composite key.";
  }
  for (const name of names) {
    if (!name.startsWith("pk_") || name === "pk") continue;
    const column = name.slice(3);
    if (!pk.some((item) => item.toLowerCase() === column)) {
      return `:${name} does not match a primary-key column.`;
    }
  }
  return null;
}

/** Tables named after FROM / JOIN, for doctor SELECT checks. */
export function invariantTables(sql: string): string[] {
  const found: string[] = [];
  const seen = new Set<string>();
  const ctes = cteNames(sql);
  const re = /\b(?:from|join)\s+((?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$]*)(?:\s*\.\s*(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$]*))?)/gi;
  for (const match of sql.matchAll(re)) {
    const raw = match[1].replace(/\s+/g, "");
    const name = raw.replace(/["`\[\]]/g, "");
    const key = name.toLowerCase();
    if (!name || seen.has(key)) continue;
    if (!name.includes(".") && ctes.has(key)) continue;
    seen.add(key);
    found.push(name);
  }
  return found;
}

function decodePkPart(plan: RollbackVerifyPlan, row: RollbackProbeRow, index: number): string | null {
  if (row.displayKey?.length === row.key.length) return row.displayKey[index] ?? null;
  const raw = row.key[index] ?? null;
  if (raw == null) return null;
  if (plan.dialect === "sqlite") return sqliteDisplayKey(raw);
  if (plan.dialect === "sqlserver") {
    const base = plan.pkTypes?.[index];
    return base ? sqlServerDisplayKeyFromRaw(base, raw) : raw;
  }
  if (plan.dialect === "postgres" && /^(?:[0-9a-f]{2})*$/iu.test(raw)) {
    try {
      return Buffer.from(raw, "hex").toString("utf8");
    } catch {
      return raw;
    }
  }
  return raw;
}

function displayPk(plan: RollbackVerifyPlan, row: RollbackProbeRow): string {
  return plan.pk.map((_, index) => decodePkPart(plan, row, index) ?? "NULL").join(",");
}

function pkValue(plan: RollbackVerifyPlan, row: RollbackProbeRow, column: string): string | null {
  const index = plan.pk.findIndex((name) => name.toLowerCase() === column.toLowerCase());
  if (index < 0) return null;
  return decodePkPart(plan, row, index);
}

export function bindInvariantSql(dialect: Dialect, sql: string, values: unknown[]): { sql: string; params: unknown[] } {
  let index = 0;
  const params: unknown[] = [];
  const next = () => {
    const value = values[index++];
    params.push(value);
    if (dialect === "postgres") return `$${params.length}`;
    // SQL Server planRead binds `?` through sqlServerBound; `@pN` would not match.
    return "?";
  };
  let bound = "";
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    if (ch === "'" || ch === '"') {
      const quote = ch;
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === quote && sql[j + 1] === quote) {
          j += 2;
          continue;
        }
        if (sql[j] === quote) {
          j += 1;
          break;
        }
        j += 1;
      }
      bound += sql.slice(i, j);
      i = j;
      continue;
    }
    const dollar = skipDollarQuote(sql, i);
    if (dollar !== null) {
      bound += sql.slice(i, dollar);
      i = dollar;
      continue;
    }
    const start = i;
    while (i < sql.length && sql[i] !== "'" && sql[i] !== '"' && sql[i] !== "$") i += 1;
    if (i < sql.length && sql[i] === "$" && skipDollarQuote(sql, i) === null) {
      i += 1;
      while (i < sql.length && sql[i] !== "'" && sql[i] !== '"' && sql[i] !== "$") i += 1;
    }
    bound += sql.slice(start, i).replace(PLACEHOLDER, () => next());
  }
  return { sql: bound, params };
}

function wrapLimit(dialect: Dialect, sql: string): string {
  if (dialect === "sqlserver") {
    const trimmed = sql.trim();
    // SQL Server derived tables cannot carry unnamed columns such as `SELECT 1`.
    if (/^select\s+distinct\s+/i.test(trimmed)) return trimmed.replace(/^select\s+distinct\s+/i, "select distinct top (2) ");
    if (/^select\s+top\b/i.test(trimmed)) return trimmed;
    if (/^select\s+/i.test(trimmed)) return trimmed.replace(/^select\s+/i, "select top (2) ");
    return trimmed;
  }
  return `select * from (${sql}) as _inv limit 2`;
}

function bindValue(raw: string | null): unknown {
  if (raw == null) return null;
  if (/^-?(0|[1-9]\d{0,18})$/.test(raw)) {
    const n = Number(raw);
    if (Number.isSafeInteger(n)) return n;
  }
  return raw;
}

export async function probeInvariants(input: {
  session: Session;
  plan: RollbackVerifyPlan;
  invariants: RollbackInvariant[];
  tenantId: string | null;
}): Promise<{ ok: true } | { ok: false; drifted: string[]; failed: FailedInvariant[]; error?: string }> {
  const read = input.session.planRead?.bind(input.session) ?? input.session.rollbackRead?.bind(input.session);
  if (!read) return { ok: false, drifted: [], failed: [], error: "rollback_verify_failed" };
  const drifted: string[] = [];
  const failed: FailedInvariant[] = [];
  for (const row of input.plan.rows) {
    const pk = displayPk(input.plan, row);
    for (const invariant of input.invariants) {
      const names = placeholderNames(invariant.sql);
      const values: unknown[] = [];
      for (const name of names) {
        const folded = name.toLowerCase();
        if (folded === "tenant_id") {
          if (input.tenantId == null || input.tenantId === "") {
            return { ok: false, drifted: [], failed: [], error: "rollback_invariant_tenant_missing" };
          }
          values.push(bindValue(input.tenantId));
          continue;
        }
        if (folded === "pk") {
          if (input.plan.pk.length !== 1) {
            return { ok: false, drifted: [], failed: [], error: "rollback_invariant_pk" };
          }
          values.push(bindValue(pkValue(input.plan, row, input.plan.pk[0])));
          continue;
        }
        values.push(bindValue(pkValue(input.plan, row, folded.slice(3))));
      }
      const bound = bindInvariantSql(input.plan.dialect as Dialect, invariant.sql, values);
      let rows: Record<string, unknown>[];
      try {
        rows = await read(wrapLimit(input.plan.dialect as Dialect, bound.sql), bound.params);
      } catch (error) {
        return { ok: false, drifted: [], failed: [], error: error instanceof Error ? error.message : "invariant_query_failed" };
      }
      const hit = rows.length > 0;
      const pass = invariant.expect === "exists" ? hit : !hit;
      if (!pass) {
        failed.push({ name: invariant.name, pk });
        if (!drifted.includes(pk)) drifted.push(pk);
      }
    }
  }
  return failed.length ? { ok: false, drifted, failed } : { ok: true };
}
