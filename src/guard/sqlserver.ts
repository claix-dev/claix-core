// Classifies one T-SQL statement with the same operations as MySQL and PostgreSQL:
// INSERT, UPDATE, DELETE, and the structural permissions (truncate, alter, drop,
// create, policy, grant, merge/replace, routines). Reads stay reads. Session
// commands stay session. Anything that can leave the statement is denied.
import { analyzeMysql, requireParamCount, tokenize } from "./mysql.ts";
import { Denied, type Analysis } from "./types.ts";

function deny(code: string, reason: string): never {
  throw new Denied(code, reason);
}

function head(sql: string): string {
  const stripped = sql.trim().replace(/^\(+/, "").trim();
  const match = /^[A-Za-z_]+/.exec(stripped);
  return match ? match[0].toUpperCase() : "";
}

const ISOLATION = ["READ COMMITTED", "READ UNCOMMITTED", "REPEATABLE READ", "SERIALIZABLE", "SNAPSHOT"];

/**
 * The SET forms that cannot change how a later statement parses or compares:
 * NOCOUNT, XACT_ABORT, LOCK_TIMEOUT, DEADLOCK_PRIORITY and the isolation level.
 * QUOTED_IDENTIFIER, ANSI_NULLS, DATEFORMAT, LANGUAGE and the rest are locked.
 */
function harmlessSet(sql: string, params: unknown[]): boolean {
  const toks = tokenize(sql, "mssql");
  while (toks.at(-1)?.t === ";") toks.pop();
  requireParamCount(toks.filter((tok) => tok.t === "param").length, params.length);
  const words = toks.slice(1).map((tok) => tok.t === "word" ? tok.up : tok.v);
  const text = words.join(" ");
  if (words[0] === "NOCOUNT" || words[0] === "XACT_ABORT") return words.length === 2 && (words[1] === "ON" || words[1] === "OFF");
  if (words[0] === "LOCK_TIMEOUT") return /^LOCK_TIMEOUT (- )?\d+$/.test(text);
  if (words[0] === "DEADLOCK_PRIORITY") return /^DEADLOCK_PRIORITY (LOW|NORMAL|HIGH|(- )?\d+)$/.test(text);
  return ISOLATION.some((level) => text === `TRANSACTION ISOLATION LEVEL ${level}`);
}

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
    if (harmlessSet(sql, params)) return { kind: "session" };
    if (["IDENTITY_INSERT", "ROWCOUNT", "CONTEXT_INFO"].includes(second)) return { kind: "lock", action: second.toLowerCase() };
    return { kind: "lock", action: "session_variable" };
  }
  const analysis = analyzeMysql(sql, params, "mssql");
  if ((first === "SELECT" || first === "WITH") && analysis.kind === "other" && /\btop\b/i.test(text) && !/\binto\b/i.test(text)) {
    return { kind: "read" };
  }
  return analysis;
}
