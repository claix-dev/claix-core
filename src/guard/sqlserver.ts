// Classifies one T-SQL statement with the same operations as MySQL and PostgreSQL:
// INSERT, UPDATE, DELETE, and the structural permissions (truncate, alter, drop,
// create, policy, grant, merge/replace, routines). Reads stay reads. Session
// commands stay session. Anything that can leave the statement is denied.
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

const SESSION_SET = new Set([
  "NOCOUNT",
  "ANSI_NULLS",
  "ANSI_PADDING",
  "ANSI_WARNINGS",
  "ARITHABORT",
  "CONCAT_NULL_YIELDS_NULL",
  "QUOTED_IDENTIFIER",
  "DATEFORMAT",
  "LANGUAGE",
  "DATEFIRST",
  "TEXTSIZE",
  "LOCK_TIMEOUT",
  "DEADLOCK_PRIORITY",
  "XACT_ABORT",
  "IMPLICIT_TRANSACTIONS",
  "TRANSACTION",
  "NAMES",
  "CHARSET",
]);

export function analyzeSqlServer(sql: string, params: unknown[] = []): Analysis {
  const text = sql.trim().replace(/;+\s*$/u, "").trim();
  const first = head(text);
  if ((first === "SELECT" || first === "WITH") && /\b(into|openrowset|openquery|opendatasource)\b/i.test(text)) {
    deny("select_into", "That read can create a table or leave the server. Guard denies it.");
  }
  if (first === "BULK") return { kind: "lock", action: "bulk_insert" };
  if (first === "DBCC") return { kind: "lock", action: "dbcc" };
  if (first === "SET") {
    const second = head(text.replace(/^\s*set\s+/i, ""));
    if (SESSION_SET.has(second)) return { kind: "session" };
    if (["IDENTITY_INSERT", "ROWCOUNT", "CONTEXT_INFO"].includes(second)) return { kind: "lock", action: second.toLowerCase() };
  }
  return analyzeMysql(sql, params, "sqlserver");
}
