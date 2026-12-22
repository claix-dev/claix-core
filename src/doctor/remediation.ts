// Remediation SQL for `claix doctor`. Identifiers are always quoted for the dialect,
// and hardening (REVOKE) is only ever emitted as comments.
import type { DoctorDialect, Privilege } from "./types.ts";

export function quoteIdent(dialect: DoctorDialect, name: string): string {
  if (dialect === "mysql" || dialect === "mariadb") return `\`${name.replace(/`/g, "``")}\``;
  if (dialect === "sqlserver") return `[${name.replace(/]/g, "]]")}]`;
  return `"${name.replace(/"/g, '""')}"`;
}

/** MySQL string literal for the `'user'@'host'` parts of a grantee. */
function mysqlString(value: string): string {
  return `'${value.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
}

/** Splits `user@host` as CURRENT_USER() prints it. The host is everything after the last `@`. */
export function splitGrantee(currentUser: string): { user: string; host: string } {
  const at = currentUser.lastIndexOf("@");
  if (at < 0) return { user: currentUser, host: "%" };
  return { user: currentUser.slice(0, at), host: currentUser.slice(at + 1) };
}

export type Grantee = { dialect: DoctorDialect; user: string; grantee?: string };

function principal(who: Grantee): string {
  if (who.dialect === "mysql" || who.dialect === "mariadb") {
    const { user, host } = splitGrantee(who.grantee ?? who.user);
    return `${mysqlString(user)}@${mysqlString(host)}`;
  }
  return quoteIdent(who.dialect, who.user);
}

function qualified(dialect: DoctorDialect, schema: string, table: string): string {
  if (dialect === "sqlserver") return `OBJECT::${quoteIdent(dialect, schema)}.${quoteIdent(dialect, table)}`;
  if (dialect === "sqlite") return quoteIdent(dialect, table);
  return `${quoteIdent(dialect, schema)}.${quoteIdent(dialect, table)}`;
}

/**
 * One GRANT. `columns` narrows SELECT / INSERT / UPDATE; SQL Server cannot grant
 * INSERT per column, so INSERT there is always table-wide.
 */
export function grantSql(
  who: Grantee,
  privilege: Privilege,
  schema: string,
  table: string,
  columns: string[] = [],
): string {
  const dialect = who.dialect;
  const perColumn = columns.length > 0 && privilege !== "DELETE" && !(dialect === "sqlserver" && privilege === "INSERT");
  const list = perColumn ? ` (${[...new Set(columns)].map((column) => quoteIdent(dialect, column)).join(", ")})` : "";
  return `GRANT ${privilege}${list} ON ${qualified(dialect, schema, table)} TO ${principal(who)};`;
}

export function grantSchemaUsageSql(who: Grantee, schema: string): string {
  return `GRANT USAGE ON SCHEMA ${quoteIdent(who.dialect, schema)} TO ${principal(who)};`;
}

export function grantSequenceSql(who: Grantee, sequence: string): string {
  // sequence is `schema.name` as pg_get_serial_sequence returns it, already quoted by PostgreSQL.
  const dot = sequence.indexOf(".");
  const text = dot < 0
    ? quoteIdent("postgres", sequence.replace(/^"|"$/g, ""))
    : `${sequence.slice(0, dot)}.${sequence.slice(dot + 1)}`;
  return `GRANT USAGE, SELECT ON SEQUENCE ${text} TO ${principal(who)};`;
}

export function grantAlterSql(who: Grantee, schema: string, table: string): string {
  return `GRANT ALTER ON ${qualified(who.dialect, schema, table)} TO ${principal(who)};`;
}

export function revokeSql(who: Grantee, privilege: Privilege, schema: string, table: string): string {
  return `-- Optional hardening: REVOKE ${privilege} ON ${qualified(who.dialect, schema, table)} FROM ${principal(who)};`;
}

/** Deduplicated, GRANTs first (sorted), hardening comments last. */
export function orderRemediation(lines: Iterable<string>): string[] {
  const unique = [...new Set(lines)];
  const grants = unique.filter((line) => !line.startsWith("--")).sort();
  const comments = unique.filter((line) => line.startsWith("--")).sort();
  return [...grants, ...comments];
}
