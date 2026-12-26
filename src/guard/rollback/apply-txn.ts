// Split a stored rollback script so invariants can run inside the same BEGIN/COMMIT.
import { invariantTables, type RollbackInvariant } from "./invariants.ts";
import type { Dialect } from "../types.ts";

export type ApplyTxnParts = {
  prelude: string;
  body: string;
  finale: string;
};

export function splitApplyScript(dialect: Dialect, sql: string): ApplyTxnParts {
  if (dialect === "postgres") {
    const begin = sql.indexOf("\nBEGIN;\n");
    const commit = sql.lastIndexOf("\nCOMMIT;");
    if (begin < 0 || commit < 0 || commit <= begin) {
      return { prelude: "", body: sql, finale: "" };
    }
    return {
      prelude: "BEGIN;",
      body: sql.slice(begin + "\nBEGIN;\n".length, commit),
      finale: "COMMIT;",
    };
  }
  if (dialect === "sqlite") {
    const begin = sql.indexOf("BEGIN IMMEDIATE;");
    const commit = sql.lastIndexOf("COMMIT;");
    if (begin < 0 || commit < 0) return { prelude: "", body: sql, finale: "" };
    return {
      prelude: "BEGIN IMMEDIATE;",
      body: sql.slice(begin + "BEGIN IMMEDIATE;".length, commit),
      finale: "COMMIT;",
    };
  }
  if (dialect === "sqlserver") {
    const begin = sql.indexOf("BEGIN TRANSACTION;");
    const commit = sql.lastIndexOf("COMMIT TRANSACTION;");
    if (begin < 0 || commit < 0) return { prelude: "", body: sql, finale: "" };
    const preludeEnd = sql.indexOf("BEGIN TRY;");
    return {
      prelude: `${preludeEnd >= 0 ? sql.slice(preludeEnd + "BEGIN TRY;".length, begin) : ""}BEGIN TRANSACTION;`,
      body: sql.slice(begin + "BEGIN TRANSACTION;".length, commit),
      finale: "COMMIT TRANSACTION;",
    };
  }
  return { prelude: "", body: sql, finale: "" };
}

export function splitInvariants(
  invariants: RollbackInvariant[],
  schema: string,
  table: string,
): { parent: RollbackInvariant[]; sibling: RollbackInvariant[] } {
  const parent: RollbackInvariant[] = [];
  const sibling: RollbackInvariant[] = [];
  const parentNames = new Set([table.toLowerCase(), `${schema}.${table}`.toLowerCase()]);
  for (const invariant of invariants) {
    const tables = invariantTables(invariant.sql).map((name) => name.toLowerCase());
    const touchesParent = tables.some((name) => parentNames.has(name) || name.endsWith(`.${table.toLowerCase()}`));
    (touchesParent ? parent : sibling).push(invariant);
  }
  return { parent, sibling };
}
