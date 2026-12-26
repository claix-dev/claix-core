// UPDATE/DELETE whose WHERE (or USING/FROM/WITH that feeds it) calls a volatile
// function can pick a different row set on every evaluation. Guard denies those
// predicates in closed form. Deterministic functions and bound parameters stay allowed.
import { Denied } from "./types.ts";

const VOLATILE = new Set([
  "random",
  "rand",
  "newid",
  "newsequentialid",
  "gen_random_uuid",
  "uuid",
  "uuid_short",
  "uuid_generate_v1",
  "uuid_generate_v4",
  "clock_timestamp",
  "randomblob",
  "sys_guid",
]);

const REASON =
  "UPDATE and DELETE cannot use a volatile function in WHERE. Each evaluation can select different rows, so Guard denies the write.";

function deny(): never {
  throw new Denied("volatile_predicate_denied", REASON);
}

function isVolatileName(name: string): boolean {
  return VOLATILE.has(name.replace(/^.*\./, "").toLowerCase());
}

/** Scan a MySQL/MariaDB/SQLite/SQL Server WHERE fragment for volatile calls. */
export function denyVolatileMysqlWhere(tokens: { t: string; v: string; up: string }[], where: { s: number; e: number } | null): void {
  if (!where) return;
  for (let i = where.s; i < where.e; i += 1) {
    const tok = tokens[i];
    if ((tok.t === "word" || tok.t === "qident") && tokens[i + 1]?.t === "(" && isVolatileName(tok.up || tok.v)) deny();
  }
}

function pgName(funcname: unknown): string {
  if (!Array.isArray(funcname)) return "";
  const last = funcname.at(-1);
  if (last && typeof last === "object" && last !== null && "String" in last) {
    const body = (last as { String?: { sval?: unknown } }).String;
    return typeof body?.sval === "string" ? body.sval : "";
  }
  return "";
}

/** Walk a PostgreSQL AST fragment (WHERE, USING, FROM, WITH) for volatile calls. */
export function denyVolatilePgWhere(node: unknown): void {
  if (node == null) return;
  if (Array.isArray(node)) {
    for (const item of node) denyVolatilePgWhere(item);
    return;
  }
  if (typeof node !== "object") return;
  const record = node as Record<string, unknown>;
  const call = record.FuncCall;
  if (call && typeof call === "object") {
    const name = pgName((call as { funcname?: unknown }).funcname);
    if (name && isVolatileName(name)) deny();
  }
  for (const value of Object.values(record)) denyVolatilePgWhere(value);
}
