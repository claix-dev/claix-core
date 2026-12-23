// Session settings that change how SQL text and values are read. Guard preflight,
// rollback capture/verify, the execute_on_allow write and rollback apply all run
// with the same list, so a statement means the same thing in every session.

export type SettingsEngine = "postgres" | "mysql" | "mariadb" | "sqlserver" | "sqlite";

export type SettingsOptions = {
  /** PostgreSQL search_path. Omitted: search_path is left alone. */
  schema?: string;
  /** PostgreSQL: "local" (default) emits SET LOCAL for use inside a transaction; "session" emits plain SET. */
  scope?: "local" | "session";
};

/**
 * MySQL/MariaDB sql_mode for every Guard session. No ANSI_QUOTES: "x" stays a string.
 * NO_AUTO_VALUE_ON_ZERO: an explicit 0 is written as 0, the value Guard checked.
 */
export const MYSQL_SQL_MODE = "STRICT_ALL_TABLES,NO_BACKSLASH_ESCAPES,NO_AUTO_VALUE_ON_ZERO";

function pgSchema(schema: string): string {
  return schema === "public" ? "public" : `"${schema.replace(/"/g, '""')}"`;
}

/**
 * SQL statements to run at the start of a session (or, for PostgreSQL with scope
 * "local", right after BEGIN). Timeouts are not part of this list: each session
 * sets its own.
 */
export function sessionSettingsFor(engine: SettingsEngine, options: SettingsOptions = {}): string[] {
  if (engine === "postgres") {
    const set = options.scope === "session" ? "set" : "set local";
    return [
      ...(options.schema !== undefined ? [`${set} search_path = ${pgSchema(options.schema)}`] : []),
      `${set} TimeZone = 'UTC'`,
      `${set} DateStyle = 'ISO, YMD'`,
      `${set} IntervalStyle = 'iso_8601'`,
      `${set} bytea_output = 'hex'`,
      `${set} extra_float_digits = 3`,
      `${set} standard_conforming_strings = on`,
    ];
  }
  if (engine === "mysql" || engine === "mariadb") {
    return [
      `set session sql_mode = '${MYSQL_SQL_MODE}'`,
      "set session time_zone = '+00:00'",
      "set session div_precision_increment = 30",
      "set names utf8mb4",
    ];
  }
  if (engine === "sqlserver") {
    // SET LANGUAGE resets DATEFORMAT and DATEFIRST, so it goes first.
    return [
      "SET LANGUAGE us_english",
      "SET DATEFORMAT ymd",
      "SET DATEFIRST 7",
      "SET ANSI_NULLS ON",
      "SET ANSI_PADDING ON",
      "SET ANSI_WARNINGS ON",
      "SET ARITHABORT ON",
      "SET CONCAT_NULL_YIELDS_NULL ON",
      "SET NUMERIC_ROUNDABORT OFF",
      "SET QUOTED_IDENTIFIER ON",
      "SET IMPLICIT_TRANSACTIONS OFF",
      "SET NOCOUNT OFF",
      // Default TEXTSIZE is 4096 bytes, which silently truncates nvarchar(max).
      "SET TEXTSIZE 2147483647",
    ];
  }
  return [];
}
