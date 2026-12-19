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
  if (/\b(openrowset|openquery|opendatasource|xp_cmdshell)\b/i.test(text)) {
    deny("external_access_denied", "OPENROWSET, OPENQUERY, OPENDATASOURCE and xp_cmdshell leave the checked database. Guard denies them.");
  }
  if (/\b[A-Za-z_][\w]*\.[A-Za-z_][\w]*\.[A-Za-z_][\w]*\.[A-Za-z_][\w]*\b/.test(text)) {
    deny("cross_database_denied", "SQL Server four-part linked-server names can leave this database. Guard denies them.");
  }
  if ((first === "SELECT" || first === "WITH") && /\binto\b/i.test(text)) {
    deny("select_into", "That read can create a table or leave the server. Guard denies it.");
  }
  if ((first === "SELECT" || first === "WITH") && /\btop\s+(\(\s*)?[^)]*\b(percent|ties)\b/i.test(text)) {
    deny("unsupported_sql", "TOP PERCENT and TOP WITH TIES are not deterministic enough for Guard.");
  }
  if (first === "BULK") return { kind: "lock", action: "bulk_insert" };
  if (first === "DBCC") return { kind: "lock", action: "dbcc" };
  if (first === "SET") {
    const second = head(text.replace(/^\s*set\s+/i, ""));
    if (SESSION_SET.has(second)) return { kind: "session" };
    if (["IDENTITY_INSERT", "ROWCOUNT", "CONTEXT_INFO"].includes(second)) return { kind: "lock", action: second.toLowerCase() };
  }
  const analysis = analyzeMysql(sql, params, "mssql");
  if ((first === "SELECT" || first === "WITH") && analysis.kind === "other" && /\btop\b/i.test(text) && !/\binto\b/i.test(text)) {
    return { kind: "read" };
  }
  return analysis;
}
