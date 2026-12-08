// Classifies one T-SQL statement for Guard. Reads are allowed. Anything that writes,
// changes the session, or cannot be proved is denied. There is no row planner:
// a wrong plan would approve a write.
import { Denied, type Analysis } from "./types.ts";

function deny(code: string, reason: string): never {
  throw new Denied(code, reason);
}

function head(sql: string): string {
  const stripped = sql.trim().replace(/^\(+/, "").trim();
  const match = /^[A-Za-z_]+/.exec(stripped);
  return match ? match[0].toUpperCase() : "SQL";
}

export function analyzeSqlServer(sql: string): Analysis {
  const text = sql.trim().replace(/;+\s*$/u, "").trim();
  if (!text) deny("empty_sql", "The SQL is empty.");
  if (text.includes(";")) deny("multiple_statements", "Send one statement per check.");
  if (text.includes("--") || text.includes("/*")) deny("comments", "Comments are not allowed in the statement.");
  const first = head(text);
  if (first === "SELECT" || first === "WITH") {
    if (/\binto\b/i.test(text)) deny("select_into", "SELECT INTO creates a table. Guard denies it.");
    if (/\b(exec|execute|openrowset|openquery|opendatasource|bulk)\b/i.test(text)) {
      deny("unsupported_statement", "This statement can leave the SELECT. Guard denies it.");
    }
    return { kind: "read" };
  }
  if (first === "SET" || first === "USE" || first === "DBCC") return { kind: "lock", action: first.toLowerCase() };
  return { kind: "other", statement: first };
}
