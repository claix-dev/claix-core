// Lexical profile per engine. Guard and Retrieve must not share MySQL string
// rules with SQLite or SQL Server: a backslash that ends a SQLite string would
// otherwise hide `OR 1=1` from the checker.
export type SqlDialect = "mysql" | "mariadb" | "sqlite" | "mssql";

export type DialectProfile = {
  dialect: SqlDialect;
  /**
   * A backslash inside a string means different things depending on the server
   * sql_mode (NO_BACKSLASH_ESCAPES), so the lexer denies it instead of guessing.
   */
  backslashEscapes: boolean;
  hashComments: boolean;
  dashCommentNeedsSpace: boolean;
  executableComments: boolean;
  doubleQuoteIdent: boolean;
  /** MySQL without ANSI_QUOTES (the default sql_mode) reads "x" as a string, not a name. */
  doubleQuoteString: boolean;
  backtickIdent: boolean;
  bracketIdent: boolean;
  nationalStrings: boolean;
  placeholders: "qmark" | "sqlite" | "mssql";
};

export function normalizeDialect(mode: string): SqlDialect {
  if (mode === "sqlite") return "sqlite";
  if (mode === "sqlserver" || mode === "mssql") return "mssql";
  if (mode === "mariadb") return "mariadb";
  return "mysql";
}

export function dialectProfile(mode: string): DialectProfile {
  const dialect = normalizeDialect(mode);
  if (dialect === "sqlite") {
    return {
      dialect,
      backslashEscapes: false,
      hashComments: false,
      dashCommentNeedsSpace: false,
      executableComments: false,
      doubleQuoteIdent: true,
      doubleQuoteString: false,
      backtickIdent: true,
      bracketIdent: true,
      nationalStrings: false,
      placeholders: "sqlite",
    };
  }
  if (dialect === "mssql") {
    return {
      dialect,
      backslashEscapes: false,
      hashComments: false,
      dashCommentNeedsSpace: false,
      executableComments: false,
      doubleQuoteIdent: true,
      doubleQuoteString: false,
      backtickIdent: false,
      bracketIdent: true,
      nationalStrings: true,
      placeholders: "mssql",
    };
  }
  return {
    dialect,
    backslashEscapes: true,
    hashComments: true,
    dashCommentNeedsSpace: true,
    executableComments: true,
    doubleQuoteIdent: false,
    doubleQuoteString: true,
    backtickIdent: true,
    bracketIdent: false,
    nationalStrings: false,
    placeholders: "qmark",
  };
}
