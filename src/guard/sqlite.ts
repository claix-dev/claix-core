// Classifies one SQLite statement with the same operations as MySQL and PostgreSQL.
// The file stays read-only, and the check itself only runs a SELECT.
import { analyzeMysql } from "./mysql.ts";
import { Denied, type Analysis } from "./types.ts";

function deny(code: string, reason: string): never {
  throw new Denied(code, reason);
}

function head(sql: string): string {
  const stripped = sql.trim().replace(/^\(+/, "").trim();
  const match = /^[A-Za-z_]+/.exec(stripped);
  return match ? match[0].toUpperCase() : "";
}

export function analyzeSqlite(sql: string, params: unknown[] = []): Analysis {
  const text = sql.trim().replace(/;+\s*$/u, "").trim();
  const first = head(text);
  if (["ATTACH", "DETACH", "VACUUM", "REINDEX", "PRAGMA"].includes(first) || /\bload_extension\s*\(/i.test(text)) {
    return { kind: "lock", action: first.toLowerCase() || "load_extension" };
  }
  if ((first === "SELECT" || first === "WITH") && /\binto\b/i.test(text)) {
    deny("select_into", "SELECT INTO creates a table. Guard denies it.");
  }
  return analyzeMysql(sql, params, "sqlite");
}
