// Dialect front end for MySQL, MariaDB, SQLite and SQL Server. A strict tokenizer
// and parser for single-table INSERT, REPLACE, UPDATE and DELETE. Lexical rules
// follow an explicit dialect profile so SQLite and SQL Server never inherit MySQL
// string escapes. Value and WHERE expressions are handed back to the database
// verbatim, token by token, so the database evaluates them with its own semantics.
import { dialectProfile, normalizeDialect } from "./dialect.ts";
import { skipLineComment } from "../sql/line-comment.ts";
import type { StructuralOperation } from "./statements.ts";
import { type Analysis, Denied, type LiveColumn, type LiveTable, RESERVED_PREFIX, type RowSet, type TableName } from "./types.ts";
import { denyVolatileMysqlWhere } from "./volatile.ts";

export const MAX_MYSQL_INSERT_ROWS = 1000;
const MAX_NESTING = 200;

type TokType = "word" | "qident" | "str" | "num" | "param" | "op" | "(" | ")" | "," | "." | ";";
export type Tok = { t: TokType; v: string; up: string; tight: boolean; param: number };

type Frag = { s: number; e: number };
type Value = Frag | "default";

type MNode =
  | { k: "lit"; isNull: boolean }
  | { k: "param"; n: number }
  | { k: "col"; parts: string[] }
  | { k: "and" | "or"; args: MNode[] }
  | { k: "cmp"; op: string; l: MNode; r: MNode }
  | { k: "in"; not: boolean; arg: MNode; list: MNode[] | null }
  | { k: "other" };

export type MysqlPlan = {
  kind: "insert" | "update" | "delete";
  tokens: Tok[];
  alias: string | null;
  cols: string[] | null;
  rows: Value[][] | null;
  sets: { column: string; value: Value }[];
  where: Frag | null;
  order: Frag | null;
  orderCols: string[];
  /** False when an ORDER BY item is not a bare column, so the order may change between runs. */
  orderPlain?: boolean;
  limit: number | null;
  pins: string[];
  conflictSets?: { column: string; value: Value }[];
};

/** MySQL reserved words this parser relies on. Non-reserved keywords (VALUE, KEY, ROW...) stay valid column names. */
const RESERVED = new Set([
  "ALL", "AND", "AS", "ASC", "BETWEEN", "BINARY", "BY", "CASE", "COLLATE", "CROSS", "DEFAULT", "DELETE", "DESC",
  "DISTINCT", "DIV", "ELSE", "EXISTS", "FALSE", "FOR", "FROM", "GROUP", "HAVING", "IGNORE", "IN", "INNER",
  "INSERT", "INTERVAL", "INTO", "IS", "JOIN", "LEFT", "LIKE", "LIMIT", "LOCK", "MOD", "NATURAL", "NOT", "NULL",
  "ON", "OR", "ORDER", "OUTER", "PARTITION", "REGEXP", "REPLACE", "RIGHT", "RLIKE", "SELECT", "SET",
  "STRAIGHT_JOIN", "THEN", "TRUE", "UNION", "UPDATE", "USING", "VALUES", "WHEN", "WHERE", "WITH", "XOR",
]);

const UNITS = new Set([
  "MICROSECOND", "SECOND", "MINUTE", "HOUR", "DAY", "WEEK", "MONTH", "QUARTER", "YEAR", "SECOND_MICROSECOND",
  "MINUTE_MICROSECOND", "MINUTE_SECOND", "HOUR_MICROSECOND", "HOUR_SECOND", "HOUR_MINUTE", "DAY_MICROSECOND",
  "DAY_SECOND", "DAY_MINUTE", "DAY_HOUR", "YEAR_MONTH",
]);

const TIME_WORDS = new Set([
  "CURRENT_TIMESTAMP", "CURRENT_DATE", "CURRENT_TIME", "LOCALTIME", "LOCALTIMESTAMP", "UTC_TIMESTAMP",
  "UTC_DATE", "UTC_TIME",
]);

/** Functions that only compute a value. */
const FUNCTIONS = new Set([
  "ABS", "ADDDATE", "ADDTIME", "BIN_TO_UUID", "BIT_LENGTH", "CEIL", "CEILING", "CHAR_LENGTH", "CHARACTER_LENGTH",
  "COALESCE", "CONCAT", "CONCAT_WS", "CONVERT_TZ", "CURDATE", "CURRENT_DATE", "CURRENT_TIME",
  "CURRENT_TIMESTAMP", "CURTIME", "DATE", "DATE_ADD", "DATE_FORMAT", "DATE_SUB", "DATEDIFF", "DAY", "DAYNAME",
  "DAYOFMONTH", "DAYOFWEEK", "DAYOFYEAR", "ELT", "EXP", "FIELD", "FIND_IN_SET", "FLOOR", "FORMAT", "FROM_DAYS",
  "FROM_UNIXTIME", "GREATEST", "HEX", "HOUR", "IF", "IFNULL", "INSTR", "ISNULL", "JSON_ARRAY",
  "JSON_ARRAY_APPEND", "JSON_ARRAY_INSERT", "JSON_CONTAINS", "JSON_CONTAINS_PATH", "JSON_EXTRACT",
  "JSON_INSERT", "JSON_KEYS", "JSON_LENGTH", "JSON_MERGE_PATCH", "JSON_MERGE_PRESERVE", "JSON_OBJECT",
  "JSON_QUOTE", "JSON_REMOVE", "JSON_REPLACE", "JSON_SET", "JSON_TYPE", "JSON_UNQUOTE", "JSON_VALID",
  "LAST_DAY", "LCASE", "LEAST", "LEFT", "LENGTH", "LN", "LOCALTIME", "LOCALTIMESTAMP", "LOCATE", "LOG", "LOG10",
  "LOG2", "LOWER", "LPAD", "LTRIM", "MAKEDATE", "MAKETIME", "MD5", "MICROSECOND", "MINUTE", "MOD", "MONTH",
  "MONTHNAME", "NOW", "NULLIF", "PERIOD_ADD", "PERIOD_DIFF", "PI", "POW", "POWER", "QUARTER", "REPEAT",
  "REPLACE", "REVERSE", "RIGHT", "ROUND", "RPAD", "RTRIM", "SEC_TO_TIME", "SECOND", "SHA1", "SHA2", "SIGN",
  "SPACE", "SQRT", "STR_TO_DATE", "STRCMP", "SUBDATE", "SUBSTR", "SUBSTRING", "SUBSTRING_INDEX", "SUBTIME",
  "TIME", "TIME_FORMAT", "TIME_TO_SEC", "TIMEDIFF", "TIMESTAMP", "TIMESTAMPADD", "TIMESTAMPDIFF", "TO_DAYS",
  "TO_SECONDS", "TRIM", "TRUNCATE", "UCASE", "UNHEX", "UNIX_TIMESTAMP", "UPPER", "UTC_DATE", "UTC_TIME",
  "UTC_TIMESTAMP", "UUID", "UUID_TO_BIN", "WEEK", "WEEKDAY", "WEEKOFYEAR", "YEAR", "YEARWEEK",
]);

const AGGREGATES = new Set([
  "AVG", "BIT_AND", "BIT_OR", "BIT_XOR", "COUNT", "GROUP_CONCAT", "JSON_ARRAYAGG", "JSON_OBJECTAGG", "MAX", "MIN",
  "STD", "STDDEV", "STDDEV_POP", "STDDEV_SAMP", "SUM", "VAR_POP", "VAR_SAMP", "VARIANCE", "ROW_NUMBER", "RANK",
  "DENSE_RANK", "LAG", "LEAD", "FIRST_VALUE", "LAST_VALUE", "NTILE", "NTH_VALUE", "PERCENT_RANK", "CUME_DIST",
]);

/** Words a subquery may never contain: writes, locks, files, session side effects. */
const SUBQUERY_FORBIDDEN = new Set([
  "INTO", "FOR", "LOCK", "PROCEDURE", "OUTFILE", "DUMPFILE", "INSERT", "UPDATE", "DELETE", "CALL", "HANDLER",
  "LOAD", "DO", "SET", "SHARE",
]);

const CAST_TYPES = new Set([
  "SIGNED", "UNSIGNED", "INTEGER", "INT", "BIGINT", "SMALLINT", "TINYINT", "DECIMAL", "NUMERIC", "CHAR", "NCHAR",
  "VARCHAR", "NVARCHAR", "DATE", "DATETIME", "DATETIME2", "TIME", "JSON", "BINARY", "BIT", "BOOLEAN", "BOOL",
  "TEXT", "BLOB", "MONEY", "DOUBLE", "FLOAT", "REAL",
]);

const COMPARE = new Set(["=", "<=>", "<", ">", "<=", ">=", "<>", "!="]);

/** MySQL is the default. MariaDB shares the MySQL profile. SQLite and SQL Server do not. */
export type SqlMode = "mysql" | "mariadb" | "sqlserver" | "mssql" | "sqlite";

function deny(code: string, reason: string): never {
  throw new Denied(code, reason);
}

const isMssql = (mode: SqlMode) => normalizeDialect(mode) === "mssql";
const isMysqlish = (mode: SqlMode) => {
  const dialect = normalizeDialect(mode);
  return dialect === "mysql" || dialect === "mariadb";
};

function readQuoted(sql: string, i: number, quote: string, escape: string): { value: string; next: number } {
  let value = "";
  let at = i + 1;
  for (;;) {
    if (at >= sql.length) deny("parse_error", "There is an unterminated quoted name.");
    if (sql[at] === quote) {
      if (sql[at + 1] === escape) {
        value += quote;
        at += 2;
        continue;
      }
      return { value, next: at + 1 };
    }
    value += sql[at];
    at += 1;
  }
}

export function tokenize(sql: string, mode: SqlMode = "mysql"): Tok[] {
  const profile = dialectProfile(mode);
  const toks: Tok[] = [];
  let i = 0;
  let params = 0;
  let space = true;
  const push = (t: TokType, v: string, param = -1) => {
    toks.push({ t, v, up: t === "word" ? v.toUpperCase() : v, tight: !space, param });
    space = false;
  };
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1] ?? "";
    if (/\s/.test(ch)) {
      i += 1;
      space = true;
      continue;
    }
    if (profile.hashComments && ch === "#") {
      i = skipLineComment(sql, i);
      space = true;
      continue;
    }
    if (ch === "-" && next === "-") {
      const after = sql[i + 2];
      if (profile.dashCommentNeedsSpace && after !== undefined && !/[\s\x00-\x1f]/.test(after)) {
        deny("ambiguous_sql", "'--' without a space after it is not a comment in MySQL. Separate it or rewrite the expression.");
      }
      i = skipLineComment(sql, i);
      space = true;
      continue;
    }
    if (ch === "/" && next === "*") {
      const third = sql[i + 2];
      if (profile.executableComments && (third === "!" || (third === "M" && sql[i + 3] === "!"))) {
        deny("executable_comment_denied", "Executable comments /*! */ and /*M! */ are not allowed.");
      }
      if (third === "+") deny("ambiguous_sql", "Optimizer hints /*+ */ are not allowed.");
      let at = i + 2;
      let closed = false;
      while (at < sql.length) {
        if (sql[at] === "/" && sql[at + 1] === "*") {
          deny("ambiguous_sql", "Nested block comments are ambiguous and are not allowed.");
        }
        if (sql[at] === "*" && sql[at + 1] === "/") {
          i = at + 2;
          closed = true;
          break;
        }
        at += 1;
      }
      if (!closed) deny("parse_error", "Hay un comentario sin cerrar.");
      space = true;
      continue;
    }
    const national = profile.nationalStrings && (ch === "N" || ch === "n") && next === "'";
    if (ch === "'" || national || (ch === '"' && profile.doubleQuoteString)) {
      if (national) i += 1;
      const quote = sql[i];
      let value = "";
      i += 1;
      for (;;) {
        if (i >= sql.length) deny("parse_error", "There is an unterminated string.");
        const c = sql[i];
        if (profile.backslashEscapes && c === "\\") {
          deny("ambiguous_sql", "A backslash inside a string reads differently depending on the server sql_mode (NO_BACKSLASH_ESCAPES). Send that value as a ? parameter.");
        }
        if (c === quote) {
          if (sql[i + 1] === quote) {
            value += quote;
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        value += c;
        i += 1;
      }
      let after = i;
      while (after < sql.length && /\s/.test(sql[after])) after += 1;
      if (profile.doubleQuoteString && (sql[after] === "'" || sql[after] === '"')) {
        deny("ambiguous_sql", "Two adjacent strings are concatenated in MySQL. Join them into one.");
      }
      push("str", value);
      continue;
    }
    if (ch === '"') {
      if (!profile.doubleQuoteIdent) deny("ambiguous_sql", "Double quotes are not allowed.");
      const read = readQuoted(sql, i, '"', '"');
      if (!read.value) deny("parse_error", "There is an empty quoted name.");
      push("qident", read.value);
      i = read.next;
      continue;
    }
    if (ch === "`") {
      if (!profile.backtickIdent) deny("ambiguous_sql", "Backticks are not allowed.");
      const read = readQuoted(sql, i, "`", "`");
      if (!read.value) deny("parse_error", "There is an empty name in backticks.");
      push("qident", read.value);
      i = read.next;
      continue;
    }
    if (/[0-9]/.test(ch) || (ch === "." && /[0-9]/.test(next) && !["word", "qident", ")"].includes(toks.at(-1)?.t ?? "") )) {
      const match = /^(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?/.exec(sql.slice(i))!;
      const after = sql[i + match[0].length] ?? "";
      if (/[A-Za-z_$]/.test(after)) deny("ambiguous_sql", "A number glued to letters (0x.., 1abc) is not allowed.");
      push("num", match[0]);
      i += match[0].length;
      continue;
    }
    if (/[A-Za-z_$]/.test(ch)) {
      const match = /^[A-Za-z_$][A-Za-z0-9_$]*/.exec(sql.slice(i))!;
      const after = sql[i + match[0].length] ?? "";
      if (after === "'" || after === '"') deny("ambiguous_sql", "String prefixes (N'', X'', _utf8'') are not allowed.");
      if (after.charCodeAt(0) > 127) deny("ambiguous_sql", "Names without backticks may only use ASCII letters.");
      push("word", match[0]);
      i += match[0].length;
      continue;
    }
    if (ch === "?") {
      if (profile.placeholders === "mssql") deny("ambiguous_sql", "SQL Server parameters use @name, not ?.");
      push("param", "?", params);
      params += 1;
      i += 1;
      continue;
    }
    if ((profile.placeholders === "sqlite" && (ch === ":" || ch === "@" || ch === "$") && /[A-Za-z_]/.test(next))
      || (profile.placeholders === "mssql" && ch === "@" && /[A-Za-z_]/.test(next))) {
      const match = /^[@:$][A-Za-z_][A-Za-z0-9_]*/.exec(sql.slice(i))!;
      push("param", match[0], params);
      params += 1;
      i += match[0].length;
      continue;
    }
    const three = sql.slice(i, i + 3);
    const two = sql.slice(i, i + 2);
    if (three === "<=>") {
      push("op", three);
      i += 3;
      continue;
    }
    if (["<=", ">=", "<>", "!="].includes(two)) {
      push("op", two);
      i += 2;
      continue;
    }
    if (["||", "&&", "->", ":=", "<<", ">>"].includes(two)) deny("ambiguous_sql", `Operator ${two} is not allowed. Use OR, AND or explicit functions.`);
    if ("=<>+-*/%".includes(ch)) {
      push("op", ch);
      i += 1;
      continue;
    }
    if (ch === "(" || ch === ")" || ch === "," || ch === "." || ch === ";") {
      push(ch, ch);
      i += 1;
      continue;
    }
    if (ch === "[") {
      if (!profile.bracketIdent) deny("ambiguous_sql", `Character ${ch} is not allowed.`);
      const read = readQuoted(sql, i, "]", "]");
      if (!read.value) deny("parse_error", "There is an empty bracketed name.");
      push("qident", read.value);
      i = read.next;
      continue;
    }
    if (ch === "@") {
      const prev = toks.at(-1);
      const definer = toks.some((tok) => tok.t === "word" && tok.up === "DEFINER");
      if (definer && prev && (prev.t === "str" || prev.t === "word" || prev.t === "qident")) {
        push("op", "@");
        i += 1;
        continue;
      }
      deny("unsupported_sql", "@ and @@ variables depend on the session and cannot be checked.");
    }
    deny("ambiguous_sql", `Character ${ch} is not allowed.`);
  }
  for (const tok of toks) {
    if ((tok.t === "word" || tok.t === "qident") && tok.v.toLowerCase().startsWith(RESERVED_PREFIX)) {
      deny("reserved_name", `Names starting with ${RESERVED_PREFIX} are reserved.`);
    }
  }
  return toks;
}

/**
 * Placeholders as Guard's tokenizer sees them: never inside strings, quoted names
 * or comments. Whatever binds or inlines parameters for execution must find the
 * same number, or the statement it runs is not the one Guard checked.
 */
export function countPlaceholders(sql: string, mode: SqlMode = "mysql"): number {
  return tokenize(sql, mode).filter((tok) => tok.t === "param").length;
}

/** Denies unless the statement uses exactly as many placeholders as parameters were sent. */
export function requireParamCount(used: number, sent: number) {
  if (used > sent) deny("missing_param", `The SQL uses ${used} parameters and ${sent} were sent.`);
  if (used < sent) {
    deny("parameter_count_mismatch", `The SQL uses ${used} parameters but ${sent} were sent. Send exactly one value per placeholder (placeholders inside comments or strings do not count).`);
  }
}

class Parser {
  i = 0;
  /** Unqualified table names read inside subqueries. */
  readonly refs = new Set<string>();
  constructor(readonly toks: Tok[], readonly table: TableName, readonly alias: () => string | null, readonly mode: SqlMode = "mysql") {}

  peek(offset = 0): Tok | undefined {
    return this.toks[this.i + offset];
  }
  word(offset = 0): string {
    const tok = this.peek(offset);
    return tok?.t === "word" ? tok.up : "";
  }
  is(type: TokType, offset = 0) {
    return this.peek(offset)?.t === type;
  }
  eatWord(word: string) {
    if (this.word() === word) {
      this.i += 1;
      return true;
    }
    return false;
  }
  expectWord(word: string) {
    if (!this.eatWord(word)) deny("parse_error", `Se esperaba ${word}.`);
  }
  expect(type: TokType) {
    if (!this.is(type)) deny("parse_error", `Se esperaba "${type}".`);
    this.i += 1;
  }
  done() {
    return this.i >= this.toks.length;
  }

  ident(): string {
    const tok = this.peek();
    if (tok?.t === "qident" || (tok?.t === "word" && !RESERVED.has(tok.up))) {
      this.i += 1;
      return tok.v;
    }
    return deny("parse_error", "A table or column name is missing.");
  }

  name(): string[] {
    const parts = [this.ident()];
    while (this.is(".")) {
      this.i += 1;
      parts.push(this.ident());
    }
    if (parts.length > 3) deny("parse_error", "Hay un nombre con demasiadas partes.");
    return parts;
  }

  /** Column of the target table, or a refusal when the name points elsewhere. */
  column(parts: string[]): string {
    const alias = this.alias();
    const same = (a: string, b: string | null) => b !== null && a.toLowerCase() === b.toLowerCase();
    if (parts.length === 1) return parts[0];
    if (parts.length === 2 && (alias ? same(parts[0], alias) : same(parts[0], this.table.name))) return parts[1];
    if (parts.length === 3 && !alias && same(parts[1], this.table.name) && (this.table.schema === null || same(parts[0], this.table.schema))) return parts[2];
    return deny("foreign_reference", `${parts.join(".")} is not a column of the statement's table.`);
  }

  /** Skips a parenthesised subquery, checking every token inside. */
  subquery(): void {
    this.expect("(");
    let depth = 1;
    const inFrom: boolean[] = [];
    const inCall: boolean[] = [];
    const table = (at: number) => {
      const name = this.peek(at);
      if ((name?.t === "word" && !RESERVED.has(name.up)) || name?.t === "qident") {
        if (this.peek(at + 1)?.t !== ".") this.refs.add(name.v);
      }
    };
    while (depth > 0) {
      const tok = this.peek();
      if (!tok) deny("parse_error", "There is an unclosed parenthesis.");
      if (tok.t === ";") deny("multiple_statements", "Send one statement per check.");
      if (isMssql(this.mode) && tok.t === "word" && tok.up === "TOP") {
        this.i += 1;
        if (this.word() === "PERCENT" || (this.word() === "WITH" && this.word(1) === "TIES")) {
          deny("unsupported_sql", "TOP PERCENT and TOP WITH TIES are not deterministic enough for Guard.");
        }
        if (this.is("(")) {
          this.i += 1;
          if (this.word() === "PERCENT") deny("unsupported_sql", "TOP PERCENT and TOP WITH TIES are not deterministic enough for Guard.");
          let inner = 1;
          while (!this.done() && inner > 0) {
            if (this.is("(")) inner += 1;
            if (this.is(")")) inner -= 1;
            this.i += 1;
          }
        } else if (!this.done()) this.i += 1;
        if (this.word() === "PERCENT" || (this.word() === "WITH" && this.word(1) === "TIES")) {
          deny("unsupported_sql", "TOP PERCENT and TOP WITH TIES are not deterministic enough for Guard.");
        }
        continue;
      }
      if (tok.t === "(") {
        depth += 1;
        inCall[depth] = ["EXTRACT", "TRIM", "SUBSTRING", "SUBSTR", "POSITION"].includes(this.toks[this.i - 1]?.up ?? "");
      }
      if (tok.t === ")") {
        inFrom[depth] = false;
        depth -= 1;
      }
      if (tok.t === "word" && !inCall[depth] && (tok.up === "FROM" || tok.up === "JOIN" || tok.up === "STRAIGHT_JOIN")) {
        inFrom[depth] = true;
        table(1);
      } else if (tok.t === "word" && ["WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "UNION", "ON", "USING", "WINDOW", "SELECT"].includes(tok.up)) {
        inFrom[depth] = false;
      } else if (tok.t === "," && inFrom[depth]) table(1);
      if (tok.t === "word" && SUBQUERY_FORBIDDEN.has(tok.up)) deny("unsupported_sql", `${tok.up} is not allowed inside a subquery.`);
      const next = this.peek(1);
      if (next?.t === "(" && tok.t === "qident") deny("function_not_allowed", `Function ${tok.v} is not allowed.`);
      if (next?.t === "(" && tok.t === "word" && !RESERVED.has(tok.up) && !FUNCTIONS.has(tok.up) && !AGGREGATES.has(tok.up) && !TIME_WORDS.has(tok.up) && !["CAST", "CONVERT", "EXTRACT", "OVER", "LATERAL", "ANY", "SOME", "ROW", "END"].includes(tok.up)) {
        deny("function_not_allowed", `Function ${tok.v} is not allowed.`);
      }
      if (next?.t === "." && this.peek(2)?.t === "word" && this.peek(3)?.t === "(") deny("function_not_allowed", "Functions with a database in front are not allowed.");
      this.i += 1;
    }
  }

  depth = 0;

  /** Bounds recursion so deep nesting ends in a parse_error, not a stack overflow. */
  nest<T>(work: () => T): T {
    this.depth += 1;
    if (this.depth > MAX_NESTING) deny("parse_error", `The statement nests expressions more than ${MAX_NESTING} levels deep. Simplify it.`);
    try {
      return work();
    } finally {
      this.depth -= 1;
    }
  }

  expr(): MNode {
    return this.nest(() => this.or());
  }

  or(): MNode {
    const first = this.and();
    if (this.word() !== "OR") return first;
    const args = [first];
    while (this.eatWord("OR")) args.push(this.and());
    return { k: "or", args };
  }

  and(): MNode {
    const first = this.not();
    if (this.word() !== "AND") return first;
    const args = [first];
    while (this.eatWord("AND")) args.push(this.not());
    return { k: "and", args };
  }

  not(): MNode {
    if (this.word() !== "NOT") return this.predicate();
    this.i += 1;
    if (this.word() === "EXISTS") {
      this.primary();
      return { k: "other" };
    }
    if (!this.is("(")) deny("ambiguous_sql", "A leading NOT changes meaning under HIGH_NOT_PRECEDENCE. Write NOT (condition).");
    this.primary();
    if (this.startsPredicate() || this.isArith()) deny("ambiguous_sql", "Put everything the NOT negates in parentheses.");
    return { k: "other" };
  }

  isArith() {
    const tok = this.peek();
    return tok?.t === "op" && ["+", "-", "*", "/", "%"].includes(tok.v);
  }

  startsPredicate() {
    const tok = this.peek();
    if (tok?.t === "op" && COMPARE.has(tok.v)) return true;
    const word = this.word();
    if (["IS", "IN", "BETWEEN", "LIKE", "REGEXP", "RLIKE", "SOUNDS", "MEMBER"].includes(word)) return true;
    return word === "NOT" && ["IN", "BETWEEN", "LIKE", "REGEXP", "RLIKE"].includes(this.word(1));
  }

  predicate(): MNode {
    const left = this.add();
    if (!this.startsPredicate()) return left;
    let node: MNode = { k: "other" };
    const tok = this.peek()!;
    if (tok.t === "op") {
      this.i += 1;
      if (["ANY", "ALL", "SOME"].includes(this.word()) && this.is("(", 1)) {
        this.i += 1;
        this.subquery();
      } else {
        node = { k: "cmp", op: tok.v, l: left, r: this.add() };
      }
    } else if (this.eatWord("IS")) {
      this.eatWord("NOT");
      if (!["NULL", "TRUE", "FALSE", "UNKNOWN"].includes(this.word())) deny("parse_error", "IS can only test NULL, TRUE, FALSE or UNKNOWN.");
      this.i += 1;
    } else {
      const negated = this.eatWord("NOT");
      if (this.eatWord("IN")) {
        if (!this.is("(")) deny("parse_error", "IN needs a list in parentheses.");
        if (["SELECT", "WITH"].includes(this.word(1))) {
          this.subquery();
          node = { k: "in", not: negated, arg: left, list: null };
        } else {
          this.i += 1;
          const list = [this.expr()];
          while (this.is(",")) {
            this.i += 1;
            list.push(this.expr());
          }
          this.expect(")");
          node = { k: "in", not: negated, arg: left, list };
        }
      } else if (this.eatWord("BETWEEN")) {
        this.add();
        this.expectWord("AND");
        this.add();
      } else if (this.eatWord("LIKE")) {
        this.add();
        if (this.word() === "ESCAPE") deny("unsupported_sql", "LIKE ... ESCAPE is not supported.");
      } else if (this.eatWord("REGEXP") || this.eatWord("RLIKE")) {
        this.add();
      } else {
        deny("unsupported_sql", `${this.word() || "That operator"} is not supported.`);
      }
    }
    if (this.startsPredicate()) deny("ambiguous_sql", "Chained comparisons (a = b = c) are not allowed. Use parentheses and AND.");
    return node;
  }

  add(): MNode {
    let node = this.mul();
    while (this.is("op") && (this.peek()!.v === "+" || this.peek()!.v === "-")) {
      this.i += 1;
      this.mul();
      node = { k: "other" };
    }
    return node;
  }

  mul(): MNode {
    let node = this.unary();
    for (;;) {
      if (this.is("op") && ["*", "/", "%"].includes(this.peek()!.v)) {
        this.i += 1;
        this.unary();
        node = { k: "other" };
        continue;
      }
      if (["DIV", "MOD", "XOR"].includes(this.word())) deny("unsupported_sql", `${this.word()} is not allowed. Use / , % or functions.`);
      return node;
    }
  }

  unary(): MNode {
    if (this.is("op") && (this.peek()!.v === "-" || this.peek()!.v === "+")) {
      this.i += 1;
      this.nest(() => this.unary());
      return { k: "other" };
    }
    const node = this.primary();
    if (["COLLATE", "BINARY"].includes(this.word())) deny("unsupported_sql", `${this.word()} is not supported.`);
    return node;
  }

  args(): void {
    this.expect("(");
    if (this.is(")")) {
      this.i += 1;
      return;
    }
    if (this.word() === "DISTINCT" || this.is("op") && this.peek()!.v === "*") deny("unsupported_sql", "Aggregates may only appear inside a subquery.");
    this.expr();
    while (this.is(",")) {
      this.i += 1;
      this.expr();
    }
    this.expect(")");
  }

  castType(): void {
    const word = this.word();
    if (!CAST_TYPES.has(word)) deny("unsupported_sql", `CAST to ${word || "that type"} is not supported.`);
    this.i += 1;
    if ((word === "SIGNED" || word === "UNSIGNED") && ["INTEGER", "INT"].includes(this.word())) this.i += 1;
    if (word === "DOUBLE" && this.word() === "PRECISION") this.i += 1;
    if (this.is("(")) {
      this.i += 1;
      if (this.word() === "MAX") this.i += 1;
      else {
        this.expectNum();
        if (this.is(",")) {
          this.i += 1;
          this.expectNum();
        }
      }
      this.expect(")");
    }
  }

  expectNum() {
    if (!this.is("num") || !/^\d+$/.test(this.peek()!.v)) deny("parse_error", "An integer was expected.");
    this.i += 1;
  }

  primary(): MNode {
    const tok = this.peek();
    if (!tok) deny("parse_error", "The statement is incomplete.");
    if (tok.t === "num" || tok.t === "str") {
      this.i += 1;
      return { k: "lit", isNull: false };
    }
    if (tok.t === "param") {
      this.i += 1;
      return { k: "param", n: tok.param };
    }
    if (tok.t === "(") {
      if (["SELECT", "WITH"].includes(this.word(1))) {
        this.subquery();
        return { k: "other" };
      }
      this.i += 1;
      const node = this.expr();
      if (this.is(",")) deny("unsupported_sql", "Tuples (a, b) are not supported.");
      this.expect(")");
      return node;
    }
    if (tok.t === "qident") {
      const parts = this.name();
      if (this.is("(")) deny("function_not_allowed", "Functions in backticks are not allowed.");
      return { k: "col", parts: [this.column(parts)] };
    }
    if (tok.t !== "word") deny("parse_error", `Unexpected "${tok.v}".`);
    const word = tok.up;
    if (word === "NULL") {
      this.i += 1;
      return { k: "lit", isNull: true };
    }
    if (word === "TRUE" || word === "FALSE") {
      this.i += 1;
      return { k: "lit", isNull: false };
    }
    if (word === "EXISTS") {
      this.i += 1;
      if (!this.is("(") || !["SELECT", "WITH"].includes(this.word(1))) deny("parse_error", "EXISTS needs a subquery.");
      this.subquery();
      return { k: "other" };
    }
    if (word === "CASE") {
      this.i += 1;
      if (this.word() !== "WHEN") this.expr();
      let arms = 0;
      while (this.eatWord("WHEN")) {
        this.expr();
        this.expectWord("THEN");
        this.expr();
        arms += 1;
      }
      if (arms === 0) deny("parse_error", "CASE necesita al menos un WHEN.");
      if (this.eatWord("ELSE")) this.expr();
      this.expectWord("END");
      return { k: "other" };
    }
    if (word === "INTERVAL") {
      this.i += 1;
      this.add();
      if (!UNITS.has(this.word())) deny("parse_error", "INTERVAL needs a unit (DAY, HOUR, ...).");
      this.i += 1;
      return { k: "other" };
    }
    if (word === "CAST" && this.is("(", 1)) {
      this.i += 2;
      this.expr();
      this.expectWord("AS");
      this.castType();
      this.expect(")");
      return { k: "other" };
    }
    if (word === "CONVERT" && this.is("(", 1)) {
      this.i += 2;
      this.expr();
      if (this.word() === "USING") deny("unsupported_sql", "CONVERT ... USING is not supported.");
      this.expect(",");
      this.castType();
      this.expect(")");
      return { k: "other" };
    }
    if (word === "EXTRACT" && this.is("(", 1)) {
      this.i += 2;
      if (!UNITS.has(this.word())) deny("parse_error", "EXTRACT needs a unit.");
      this.i += 1;
      this.expectWord("FROM");
      this.expr();
      this.expect(")");
      return { k: "other" };
    }
    if ((word === "TIMESTAMPDIFF" || word === "TIMESTAMPADD") && this.is("(", 1)) {
      this.i += 2;
      if (!UNITS.has(this.word())) deny("parse_error", `${word} needs a unit.`);
      this.i += 1;
      this.expect(",");
      this.expr();
      this.expect(",");
      this.expr();
      this.expect(")");
      return { k: "other" };
    }
    if (TIME_WORDS.has(word) && !this.is("(", 1)) {
      this.i += 1;
      return { k: "other" };
    }
    if (this.is("(", 1)) {
      if (!FUNCTIONS.has(word)) {
        if (AGGREGATES.has(word)) deny("unsupported_sql", "Aggregates may only appear inside a subquery.");
        deny("function_not_allowed", `Function ${tok.v} is not allowed in a statement Guard checks.`);
      }
      if ((word === "TRIM" || word === "SUBSTRING" || word === "SUBSTR") && this.toks.slice(this.i, this.closing(this.i + 1)).some((t) => t.t === "word" && ["FROM", "FOR", "BOTH", "LEADING", "TRAILING"].includes(t.up))) {
        deny("unsupported_sql", `Use ${word}(text, ...) with commas; the FROM form is not supported.`);
      }
      this.i += 1;
      this.args();
      return { k: "other" };
    }
    if (RESERVED.has(word)) deny("parse_error", `Unexpected ${word}.`);
    const parts = this.name();
    if (this.is("(")) deny("function_not_allowed", "Functions with a database in front are not allowed.");
    return { k: "col", parts: [this.column(parts)] };
  }

  closing(open: number): number {
    let depth = 0;
    for (let j = open; j < this.toks.length; j += 1) {
      if (this.toks[j].t === "(") depth += 1;
      if (this.toks[j].t === ")") {
        depth -= 1;
        if (depth === 0) return j;
      }
    }
    return this.toks.length;
  }

  /** Expression or DEFAULT, as the right side of a SET or a VALUES cell. */
  value(): Value {
    if (this.word() === "DEFAULT" && !this.is("(", 1)) {
      this.i += 1;
      return "default";
    }
    const s = this.i;
    this.expr();
    return { s, e: this.i };
  }

  assignments(): { column: string; value: Value }[] {
    const list: { column: string; value: Value }[] = [];
    for (;;) {
      const column = this.column(this.name());
      if (!(this.is("op") && this.peek()!.v === "=")) deny("parse_error", "Expected = in the assignment.");
      this.i += 1;
      list.push({ column, value: this.value() });
      if (!this.is(",")) break;
      this.i += 1;
    }
    const seen = new Set<string>();
    for (const item of list) {
      const key = item.column.toLowerCase();
      if (seen.has(key)) deny("duplicate_column", `Se asigna ${item.column} dos veces.`);
      seen.add(key);
    }
    return list;
  }
}

function tableName(parts: string[]): TableName {
  return parts.length === 2 ? { schema: parts[0], name: parts[1] } : { schema: null, name: parts[0] };
}

function conjuncts(node: MNode, out: MNode[] = []): MNode[] {
  if (node.k === "and") node.args.forEach((arg) => conjuncts(arg, out));
  else out.push(node);
  return out;
}

function pinsOf(node: MNode | null, params: unknown[]): string[] {
  if (!node) return [];
  const constant = (n: MNode) => (n.k === "lit" && !n.isNull) || (n.k === "param" && params[n.n] !== null && params[n.n] !== undefined);
  const pins: string[] = [];
  for (const item of conjuncts(node)) {
    if (item.k === "cmp" && item.op === "=") {
      if (item.l.k === "col" && constant(item.r)) pins.push(item.l.parts[0]);
      if (item.r.k === "col" && constant(item.l)) pins.push(item.r.parts[0]);
    }
    if (item.k === "in" && !item.not && item.arg.k === "col" && item.list && item.list.length > 0 && item.list.every(constant)) {
      pins.push(item.arg.parts[0]);
    }
  }
  return pins;
}

function limitValue(p: Parser, params: unknown[]): number {
  const tok = p.peek();
  let raw: unknown = null;
  if (tok?.t === "num") raw = tok.v;
  else if (tok?.t === "param") raw = params[tok.param];
  const text = typeof raw === "number" ? String(raw) : typeof raw === "string" ? raw : "";
  if (!/^\d{1,9}$/.test(text)) deny("parse_error", "LIMIT needs an integer.");
  p.i += 1;
  return Number(text);
}

function identTok(tok?: Tok) {
  return tok?.t === "word" || tok?.t === "qident";
}

function wordAt(toks: Tok[], i: number) {
  return toks[i]?.t === "word" ? toks[i].up : "";
}

function readQual(toks: Tok[], i: number): { table: TableName; i: number } | null {
  if (!identTok(toks[i])) return null;
  let schema: string | null = null;
  let name = toks[i].v;
  let next = i + 1;
  if (toks[next]?.t === "." && identTok(toks[next + 1])) {
    schema = name;
    name = toks[next + 1].v;
    next += 2;
  }
  return { table: { schema, name }, i: next };
}

function skipIfExists(toks: Tok[], i: number) {
  if (wordAt(toks, i) !== "IF") return i;
  if (wordAt(toks, i + 1) === "NOT" && wordAt(toks, i + 2) === "EXISTS") return i + 3;
  if (wordAt(toks, i + 1) === "EXISTS") return i + 2;
  return i;
}

function hasWord(toks: Tok[], word: string) {
  return toks.some((tok) => tok.t === "word" && tok.up === word);
}

function struct(
  operation: StructuralOperation,
  actions: string[],
  targets: TableName[],
  scope: "table" | "schema" | "global",
): Analysis {
  const clean = targets.filter((target) => target.name);
  return {
    kind: "structural",
    operation,
    actions: [...new Set(actions.length ? actions : ["other"])],
    targets: clean,
    scope: scope === "table" && clean.length === 0 ? "global" : scope,
  };
}

const lockOf = (action: string): Analysis => ({ kind: "lock", action });

function alterTable(toks: Tok[], i: number): Analysis {
  const read = readQual(toks, skipIfExists(toks, i));
  const words = toks.slice(read?.i ?? i).filter((tok) => tok.t === "word").map((tok) => tok.up);
  const actions: string[] = [];
  for (let n = 0; n < words.length; n += 1) {
    const word = words[n];
    const next = words[n + 1] ?? "";
    if (word === "ADD" && ["CONSTRAINT", "PRIMARY", "UNIQUE", "FOREIGN", "CHECK", "INDEX", "KEY", "FULLTEXT", "SPATIAL"].includes(next)) actions.push("add_constraint");
    else if (word === "ADD" && next && next !== "ALGORITHM") actions.push("add_column");
    else if (word === "DROP" && next === "DEFAULT") actions.push("drop_default");
    else if (word === "DROP" && ["PRIMARY", "FOREIGN", "CONSTRAINT", "CHECK", "INDEX", "KEY"].includes(next)) actions.push("drop_constraint");
    else if (word === "DROP" && next) actions.push("drop_column");
    else if (word === "MODIFY") actions.push("alter_column_type");
    else if (word === "CHANGE") {
      actions.push("alter_column_type", "rename");
    } else if (word === "RENAME") actions.push("rename");
    else if (word === "SET" && next === "DEFAULT") actions.push("set_default");
    else if (["DISABLE", "ENABLE", "DISCARD", "IMPORT", "CONVERT", "FORCE"].includes(word)) actions.push("other");
  }
  if (hasWord(toks, "CASCADE")) actions.push("cascade");
  return struct("alter", actions, read ? [read.table] : [], "table");
}

function onTable(toks: Tok[], from: number): TableName | null {
  for (let i = from; i < toks.length; i += 1) {
    if (wordAt(toks, i) !== "ON") continue;
    const read = readQual(toks, i + 1);
    if (read) return read.table;
  }
  return null;
}

/**
 * SET statements that cannot change how later SQL is read or which rows it
 * touches. NAMES, CHARACTER SET, time_zone, sql_mode and the rest change how text,
 * dates or quotes are interpreted, so they stay locked.
 */
function harmlessMysqlSet(toks: Tok[]): boolean {
  const words = toks.slice(1).map((tok) => tok.t === "word" ? tok.up : tok.v);
  const same = (list: string[]) => words.length === list.length && list.every((word, i) => words[i] === word);
  if (words[0] === "AUTOCOMMIT") return same(["AUTOCOMMIT", "=", "0"]) || same(["AUTOCOMMIT", "=", "1"]);
  if (words[0] !== "TRANSACTION" || words[1] !== "ISOLATION" || words[2] !== "LEVEL") return false;
  return same(["TRANSACTION", "ISOLATION", "LEVEL", "READ", "COMMITTED"])
    || same(["TRANSACTION", "ISOLATION", "LEVEL", "READ", "UNCOMMITTED"])
    || same(["TRANSACTION", "ISOLATION", "LEVEL", "REPEATABLE", "READ"])
    || same(["TRANSACTION", "ISOLATION", "LEVEL", "SERIALIZABLE"]);
}

/** Statements that are not single-table INSERT, UPDATE or DELETE. Null lets the DML parser continue. */
function classifyMysql(toks: Tok[], mode: SqlMode): Analysis | null {
  const first = wordAt(toks, 0);
  if (first === "SELECT" || first === "WITH" || toks[0]?.t === "(") {
    for (let i = 0; i < toks.length - 1; i += 1) {
      if (wordAt(toks, i) === "INTO" && (wordAt(toks, i + 1) === "OUTFILE" || wordAt(toks, i + 1) === "DUMPFILE")) return lockOf("select_into_outfile");
    }
    return null;
  }
  if (first === "SET") {
    const second = wordAt(toks, 1);
    if (second === "ROLE") return lockOf("set_role");
    if (isMysqlish(mode) && harmlessMysqlSet(toks)) return { kind: "session" };
    return lockOf("session_variable");
  }
  if (["USE", "BEGIN", "START", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "SHOW", "DESCRIBE", "DESC"].includes(first)) return { kind: "session" };
  if (first === "LOCK") return lockOf("lock_table");
  if (first === "LOAD") return lockOf("load_data");
  if (first === "RENAME" && wordAt(toks, 1) === "TABLE") {
    const read = readQual(toks, 2);
    return struct("alter", ["rename"], read ? [read.table] : [], "table");
  }
  if (first === "TRUNCATE") {
    let i = wordAt(toks, 1) === "TABLE" ? 2 : 1;
    const targets: TableName[] = [];
    while (i < toks.length) {
      const read = readQual(toks, i);
      if (!read) break;
      targets.push(read.table);
      i = read.i;
      if (toks[i]?.t !== ",") break;
      i += 1;
    }
    return struct("truncate", hasWord(toks, "CASCADE") ? ["truncate", "cascade"] : ["truncate"], targets, "table");
  }
  if (first === "MERGE") {
    let i = 1;
    while (["LOW_PRIORITY", "DELAYED", "INTO"].includes(wordAt(toks, i))) i += 1;
    const read = readQual(toks, i);
    return struct("merge_replace", ["merge"], read ? [read.table] : [], "table");
  }
  if (first === "DO") return struct("routine", ["do"], [], "global");
  if (first === "CALL") return struct("routine", ["call"], [], "global");
  if ((first === "EXEC" || first === "EXECUTE") && isMssql(mode)) {
    if (wordAt(toks, 1) === "AS") return lockOf("execute_as");
    const name = wordAt(toks, 1);
    if (!name || name === "SP_EXECUTESQL" || name.startsWith("XP_")) return { kind: "other", statement: "EXEC" };
    if (name === "SP_RENAME") {
      const raw = toks[2]?.t === "str" ? toks[2].v.replace(/^N/i, "") : "";
      const parts = raw.split(".").filter(Boolean);
      const table = parts.length >= 3
        ? { schema: parts[0] ?? null, name: parts[1] ?? "" }
        : { schema: parts.length === 2 ? parts[0] ?? null : null, name: parts.at(-1) ?? "" };
      return struct("alter", ["rename"], table.name ? [table] : [], "table");
    }
    return struct("routine", ["call"], [], "global");
  }
  if (first === "GRANT" || first === "REVOKE") {
    const actions = [first === "GRANT" ? "grant" : "revoke"];
    if (hasWord(toks, "ALL")) actions.push("grant_all");
    if (first === "GRANT" && toks.some((tok) => tok.t === "word" && tok.up === "PUBLIC")) actions.push("grant_public");
    let target: TableName | null = null;
    for (let i = 0; i < toks.length; i += 1) {
      if (wordAt(toks, i) !== "ON") continue;
      let j = i + 1;
      if (["TABLE", "SCHEMA", "DATABASE"].includes(wordAt(toks, j))) j += 1;
      target = readQual(toks, j)?.table ?? null;
      break;
    }
    const schemaGrant = hasWord(toks, "SCHEMA") || hasWord(toks, "DATABASE");
    return struct("grant_revoke", actions, target ? [target] : [], schemaGrant || !target ? "global" : "table");
  }
  if (first !== "CREATE" && first !== "ALTER" && first !== "DROP") return null;

  let i = 1;
  while (["OR", "REPLACE", "TEMPORARY", "TEMP", "UNIQUE", "FULLTEXT", "SPATIAL", "ONLINE", "OFFLINE", "DEFINER", "CLUSTERED", "NONCLUSTERED", "COLUMNSTORE"].includes(wordAt(toks, i))) {
    if (wordAt(toks, i) === "DEFINER") {
      i += 1;
      if (toks[i]?.t === "op" && toks[i]?.v === "=") i += 1;
      if (toks[i]) i += 1;
      if (toks[i]?.t === "op" && toks[i]?.v === "@") {
        i += 1;
        if (toks[i]) i += 1;
      }
      continue;
    }
    i += wordAt(toks, i) === "OR" && ["REPLACE", "ALTER"].includes(wordAt(toks, i + 1)) ? 2 : 1;
  }
  const kind = wordAt(toks, i);
  const cascade = hasWord(toks, "CASCADE") ? ["cascade"] : [];
  const nameAt = skipIfExists(toks, i + 1);
  const security = (() => {
    for (let n = 0; n < toks.length - 2; n += 1) {
      if (wordAt(toks, n) === "SQL" && wordAt(toks, n + 1) === "SECURITY" && wordAt(toks, n + 2) === "DEFINER") return true;
      if (wordAt(toks, n) === "EXECUTE" && wordAt(toks, n + 1) === "AS") return true;
    }
    return hasWord(toks, "DEFINER");
  })();

  if (kind === "TABLE" && first === "ALTER") return alterTable(toks, nameAt);
  if (kind === "TABLE" && first === "CREATE") {
    const read = readQual(toks, nameAt);
    return struct("create", ["table"], read ? [read.table] : [], "table");
  }
  if (kind === "TABLE" && first === "DROP") {
    const targets: TableName[] = [];
    let j = nameAt;
    while (j < toks.length) {
      const read = readQual(toks, j);
      if (!read) break;
      targets.push(read.table);
      j = read.i;
      if (toks[j]?.t !== ",") break;
      j += 1;
    }
    return struct("drop", ["table", ...cascade], targets, "table");
  }
  if (kind === "INDEX" && first === "CREATE") {
    const rel = onTable(toks, nameAt);
    return struct("create", ["index"], rel ? [rel] : [], rel ? "table" : "global");
  }
  if (kind === "INDEX" && first === "DROP") {
    const rel = onTable(toks, nameAt);
    return struct("drop", ["index", ...cascade], rel ? [rel] : [], rel ? "table" : "schema");
  }
  if (kind === "VIEW") {
    const read = readQual(toks, nameAt);
    const op = first === "CREATE" ? "create" : "drop";
    if (first === "ALTER") return struct("alter", ["other"], read ? [read.table] : [], "table");
    return struct(op, [first === "CREATE" ? "view" : "view", ...cascade], read ? [read.table] : [], "table");
  }
  if (kind === "SEQUENCE" && first === "CREATE") {
    const read = readQual(toks, nameAt);
    return struct("create", ["sequence"], read ? [read.table] : [], "schema");
  }
  if (kind === "DATABASE" || kind === "SCHEMA") {
    if (first === "DROP") return struct("drop", ["database", ...cascade], [], "global");
    if (first === "CREATE") return struct("create", ["database"], [], "global");
    return struct("alter", ["other"], [], "global");
  }
  if (kind === "POLICY") {
    const action = first === "CREATE" ? "create" : first === "ALTER" ? "alter" : "drop";
    const rel = onTable(toks, nameAt);
    return struct("rls_policy", [action], rel ? [rel] : [], rel ? "table" : "global");
  }
  if (kind === "FUNCTION" || kind === "PROCEDURE" || kind === "TRIGGER") {
    const verb = first === "CREATE" ? "create" : first === "ALTER" ? "alter" : "drop";
    const noun = kind === "FUNCTION" ? "function" : kind === "PROCEDURE" ? "procedure" : "trigger";
    const actions = [`${verb}_${noun}`, ...cascade];
    if (security) actions.push("security_definer");
    const rel = kind === "TRIGGER" ? onTable(toks, nameAt) : null;
    return struct("routine", actions, rel ? [rel] : [], rel ? "table" : "global");
  }
  if (kind === "LOGIN" && isMssql(mode)) {
    const verb = first === "CREATE" ? "create" : first === "ALTER" ? "alter" : "drop";
    return struct("grant_revoke", [`${verb}_user`], [], "global");
  }
  if (kind === "USER" || kind === "ROLE") {
    const noun = kind === "USER" ? "user" : "role";
    const verb = first === "CREATE" ? "create" : first === "ALTER" ? "alter" : "drop";
    const actions = [`${verb}_${noun}`];
    if (hasWord(toks, "SUPER") || hasWord(toks, "SUPERUSER")) actions.push("superuser");
    return struct("grant_revoke", actions, [], "global");
  }
  if (kind === "EXTENSION") return lockOf("create_extension");
  if (first === "ALTER") return struct("alter", ["other"], [], "global");
  if (first === "DROP") return struct("drop", ["other", ...cascade], [], "global");
  return struct("create", ["other"], [], "global");
}

/** Reads one statement and classifies it. The mode defaults to MySQL so existing callers stay the same. */
export function analyzeMysql(sql: string, params: unknown[], mode: SqlMode = "mysql"): Analysis {
  const toks = tokenize(sql, mode);
  while (toks.at(-1)?.t === ";") toks.pop();
  if (toks.length === 0) deny("empty_sql", "The SQL is empty.");
  if (toks.some((tok) => tok.t === ";")) deny("multiple_statements", "Send one statement per check.");
  requireParamCount(toks.filter((tok) => tok.t === "param").length, params.length);

  const first = toks[0].t === "word" ? toks[0].up : "";
  const classified = classifyMysql(toks, mode);
  if (classified) return classified;
  if (first === "SELECT" || first === "WITH" || toks[0].t === "(") {
    try {
      const probe = new Parser([{ t: "(", v: "(", up: "(", tight: false, param: -1 }, ...toks, { t: ")", v: ")", up: ")", tight: true, param: -1 }], { schema: null, name: "" }, () => null, mode);
      probe.subquery();
      if (!probe.done()) return { kind: "other", statement: "SELECT" };
      return { kind: "read" };
    } catch {
      return { kind: "other", statement: "SELECT" };
    }
  }
  if (!["INSERT", "UPDATE", "DELETE", "REPLACE"].includes(first)) return { kind: "other", statement: first || "SQL" };

  let alias: string | null = null;
  const holder: { table: TableName } = { table: { schema: null, name: "" } };
  const p = new Parser(toks, holder.table, () => alias, mode);
  p.i = 1;
  const readTable = () => {
    const parts = p.name();
    if (isMssql(mode) && parts.length > 2) deny("cross_database_denied", "SQL Server three-part and four-part names can leave this database. Guard denies them.");
    if (parts.length > 2) deny("parse_error", "Write tables as database.table.");
    const table = tableName(parts);
    holder.table.schema = table.schema;
    holder.table.name = table.name;
    return table;
  };
  const readAlias = () => {
    if (p.eatWord("AS")) return p.ident();
    const tok = p.peek();
    if (tok?.t === "qident" || (tok?.t === "word" && !RESERVED.has(tok.up))) return p.ident();
    return null;
  };
  const multiTable = () => {
    if (p.is(",") || ["JOIN", "INNER", "LEFT", "RIGHT", "CROSS", "NATURAL", "STRAIGHT_JOIN", "USING"].includes(p.word())) {
      deny("multi_table_mutation_denied", "Guard checks statements on a single table. Multi-table UPDATE/DELETE is denied.");
    }
  };
  const tail = () => {
    const out: { where: Frag | null; whereNode: MNode | null; order: Frag | null; orderCols: string[]; orderPlain: boolean; limit: number | null } = {
      where: null,
      whereNode: null,
      order: null,
      orderCols: [],
      orderPlain: true,
      limit: null,
    };
    if (p.eatWord("WHERE")) {
      const s = p.i;
      out.whereNode = p.expr();
      out.where = { s, e: p.i };
    }
    if (p.eatWord("ORDER")) {
      p.expectWord("BY");
      const s = p.i;
      for (;;) {
        const node = p.expr();
        if (node.k === "col") out.orderCols.push(node.parts[0]);
        else out.orderPlain = false;
        if (p.word() === "ASC" || p.word() === "DESC") p.i += 1;
        if (!p.is(",")) break;
        p.i += 1;
      }
      out.order = { s, e: p.i };
    }
    if (p.eatWord("LIMIT")) out.limit = limitValue(p, params);
    return out;
  };
  const end = () => {
    if (p.word() === "RETURNING") {
      p.i += 1;
      p.expr();
      while (p.is(",")) {
        p.i += 1;
        p.expr();
      }
    }
    if (!p.done()) deny("parse_error", `Unexpected "${p.peek()!.v}" at this position.`);
  };

  const skipTop = () => {
    if (!isMssql(mode) || p.word() !== "TOP") return;
    p.i += 1;
    if (p.word() === "PERCENT" || (p.word() === "WITH" && p.word(1) === "TIES")) {
      deny("unsupported_sql", "TOP PERCENT and TOP WITH TIES are not deterministic enough for Guard.");
    }
    if (p.is("(")) {
      p.i += 1;
      if (p.word() === "PERCENT") deny("unsupported_sql", "TOP PERCENT and TOP WITH TIES are not deterministic enough for Guard.");
      let depth = 1;
      while (!p.done() && depth > 0) {
        if (p.is("(")) depth += 1;
        if (p.is(")")) depth -= 1;
        p.i += 1;
      }
    } else if (!p.done()) p.i += 1;
    if (p.eatWord("PERCENT") || (p.word() === "WITH" && p.word(1) === "TIES")) {
      deny("unsupported_sql", "TOP PERCENT and TOP WITH TIES are not deterministic enough for Guard.");
    }
  };
  const skipOutput = () => {
    if (!isMssql(mode) || !p.eatWord("OUTPUT")) return;
    while (!p.done() && !["WHERE", "ORDER", "OPTION"].includes(p.word())) {
      if (p.word() === "INTO") deny("output_into_denied", "OUTPUT ... INTO writes a second table. Guard denies it.");
      p.i += 1;
    }
  };

  if (first === "INSERT" || first === "REPLACE") {
    if (isMssql(mode) && first === "REPLACE") deny("unsupported_sql", "SQL Server has no REPLACE statement.");
    let replace = first === "REPLACE";
    while (["LOW_PRIORITY", "DELAYED", "HIGH_PRIORITY", "IGNORE"].includes(p.word())) p.i += 1;
    if (mode === "sqlite" && p.eatWord("OR")) {
      const action = p.word();
      if (action === "REPLACE") replace = true;
      else if (!["IGNORE", "ABORT", "FAIL", "ROLLBACK"].includes(action)) deny("parse_error", "INSERT OR needs REPLACE, IGNORE, ABORT, FAIL or ROLLBACK.");
      p.i += 1;
    }
    p.eatWord("INTO");
    const target = readTable();
    if (p.word() === "PARTITION") deny("unsupported_sql", "PARTITION is not supported.");
    let cols: string[] | null = null;
    if (p.is("(") && !["SELECT", "WITH"].includes(p.word(1))) {
      p.i += 1;
      cols = [];
      if (!p.is(")")) {
        cols.push(p.column(p.name()));
        while (p.is(",")) {
          p.i += 1;
          cols.push(p.column(p.name()));
        }
      }
      p.expect(")");
      if (new Set(cols.map((c) => c.toLowerCase())).size !== cols.length) deny("duplicate_column", "The INSERT repeats a column.");
    }
    let rows: Value[][] | null = null;
    if (p.eatWord("VALUES") || p.eatWord("VALUE")) {
      rows = [];
      for (;;) {
        p.eatWord("ROW");
        p.expect("(");
        const row: Value[] = [];
        if (!p.is(")")) {
          row.push(p.value());
          while (p.is(",")) {
            p.i += 1;
            row.push(p.value());
          }
        }
        p.expect(")");
        rows.push(row);
        if (rows.length > MAX_MYSQL_INSERT_ROWS) deny("too_many_rows", `Guard checks up to ${MAX_MYSQL_INSERT_ROWS} rows per INSERT on MySQL.`);
        if (!p.is(",")) break;
        p.i += 1;
      }
    } else if (p.eatWord("SET")) {
      if (cols) deny("parse_error", "INSERT ... SET no lleva lista de columnas.");
      const sets = p.assignments();
      cols = sets.map((item) => item.column);
      rows = [sets.map((item) => item.value)];
    } else {
      deny("insert_select", "INSERT ... SELECT is not supported on MySQL yet. Send the values with VALUES.");
    }
    let conflictAlias: string | null = null;
    if (p.word() === "AS" && isMysqlish(mode)) {
      p.i += 1;
      conflictAlias = p.ident();
    }
    let conflictUpdate = false;
    let conflictSets: { column: string; value: Value }[] = [];
    if ((first === "INSERT" || replace) && p.eatWord("ON")) {
      if (isMssql(mode)) deny("unsupported_sql", "SQL Server has no INSERT ... ON DUPLICATE KEY UPDATE.");
      if (mode === "sqlite") {
        p.expectWord("CONFLICT");
        if (p.is("(")) {
          p.i += 1;
          if (!p.is(")")) {
            p.column(p.name());
            while (p.is(",")) {
              p.i += 1;
              p.column(p.name());
            }
          }
          p.expect(")");
        }
        p.expectWord("DO");
        if (p.eatWord("NOTHING")) {
          conflictUpdate = false;
        } else {
          p.expectWord("UPDATE");
          p.expectWord("SET");
          conflictSets = p.assignments();
          if (p.eatWord("WHERE")) p.expr();
          conflictUpdate = true;
        }
      } else {
        p.expectWord("DUPLICATE");
        p.expectWord("KEY");
        p.expectWord("UPDATE");
        conflictSets = p.assignments();
        conflictUpdate = true;
      }
    }
    end();
    for (const row of rows) {
      if (cols && row.length > 0 && row.length !== cols.length) deny("insert_arity", "Each VALUES row must carry one value per listed column.");
    }
    const plan: MysqlPlan = { kind: "insert", tokens: toks, alias: conflictAlias, cols, rows, sets: [], where: null, order: null, orderCols: [], limit: null, pins: [], conflictSets };
    return { kind: "dml", operation: "insert", target, conflictUpdate, replace, plan, refs: [...p.refs] };
  }

  if (first === "UPDATE") {
    while (["LOW_PRIORITY", "IGNORE"].includes(p.word())) p.i += 1;
    skipTop();
    const target = readTable();
    if (p.word() === "PARTITION") deny("unsupported_sql", "PARTITION is not supported.");
    if (p.word() !== "SET") alias = readAlias();
    multiTable();
    p.expectWord("SET");
    const sets = p.assignments();
    for (let i = 1; i < sets.length; i += 1) {
      const earlier = new Set(sets.slice(0, i).map((item) => item.column.toLowerCase()));
      const value = sets[i].value;
      if (value === "default") continue;
      for (let j = value.s; j < value.e; j += 1) {
        const tok = toks[j];
        if ((tok.t === "word" || tok.t === "qident") && toks[j + 1]?.t !== "(" && earlier.has(tok.v.toLowerCase())) {
          deny("mysql_set_order", `MySQL applies SET left to right: ${sets[i].column} reads ${tok.v} after it changed. Move that assignment earlier or use the final value.`);
        }
      }
    }
    skipOutput();
    const rest = tail();
    end();
    const plan: MysqlPlan = {
      kind: "update",
      tokens: toks,
      alias,
      cols: null,
      rows: null,
      sets,
      where: rest.where,
      order: rest.order,
      orderCols: rest.orderCols,
      orderPlain: rest.orderPlain,
      limit: rest.limit,
      pins: pinsOf(rest.whereNode, params),
    };
    denyVolatileMysqlWhere(toks, rest.where);
    return { kind: "dml", operation: "update", target, conflictUpdate: false, replace: false, plan, refs: [...p.refs] };
  }

  while (["LOW_PRIORITY", "QUICK", "IGNORE"].includes(p.word())) p.i += 1;
  skipTop();
  if (p.word() === "FROM") p.i += 1;
  else if (!isMssql(mode)) deny("multi_table_mutation_denied", "Guard checks DELETE FROM table. The multi-table form is denied.");
  const target = readTable();
  if (p.word() === "PARTITION") deny("unsupported_sql", "PARTITION is not supported.");
  if (!["WHERE", "ORDER", "LIMIT", "RETURNING", "USING"].includes(p.word()) && !p.is(",") && !p.done()) alias = readAlias();
  multiTable();
  const rest = tail();
  end();
  const plan: MysqlPlan = {
    kind: "delete",
    tokens: toks,
    alias,
    cols: null,
    rows: null,
    sets: [],
    where: rest.where,
    order: rest.order,
    orderCols: rest.orderCols,
    orderPlain: rest.orderPlain,
    limit: rest.limit,
    pins: pinsOf(rest.whereNode, params),
  };
  denyVolatileMysqlWhere(toks, rest.where);
  return { kind: "dml", operation: "delete", target, conflictUpdate: false, replace: false, plan, refs: [...p.refs] };
}

export const quoteMysql = (name: string) => "`" + name.replace(/`/g, "``") + "`";

export type RowEngine = "mysql" | "sqlite" | "sqlserver";

function quoteIdentFor(engine: RowEngine, name: string): string {
  if (engine === "sqlserver") return `[${name.replace(/]/g, "]]")}]`;
  if (engine === "sqlite") return `"${name.replace(/"/g, '""')}"`;
  return quoteMysql(name);
}

function boolSql(engine: RowEngine, on: boolean): string {
  if (engine === "sqlserver") return on ? "CAST(1 AS bit)" : "CAST(0 AS bit)";
  return on ? "TRUE" : "FALSE";
}

function emit(toks: Tok[], frag: Frag, params: unknown[], out: unknown[], engine: RowEngine): string {
  let text = "";
  for (let j = frag.s; j < frag.e; j += 1) {
    const tok = toks[j];
    const prev = toks[j - 1];
    const glue = j === frag.s || tok.t === "." || tok.t === "," || tok.t === ")" || prev?.t === "." || prev?.t === "(" ||
      (tok.t === "(" && (prev?.t === "word" || prev?.t === "qident"));
    if (!glue) text += " ";
    switch (tok.t) {
      case "str":
        text += `'${tok.v.replace(/'/g, "''")}'`;
        break;
      case "qident":
        text += quoteIdentFor(engine, tok.v);
        break;
      case "param":
        text += "?";
        out.push(params[tok.param]);
        break;
      default:
        text += tok.v;
    }
  }
  return text;
}

function findColumn(live: LiveTable, name: string): LiveColumn {
  const col = live.columns.find((item) => item.name.toLowerCase() === name.toLowerCase());
  if (!col) throw new Denied("unknown_column", `Column ${name} does not exist in ${live.schema}.${live.name}.`);
  return col;
}

/** Builds the SELECT over the rows this statement would write, with only the columns the rules read. */
export function buildMysqlRows(plan: MysqlPlan, live: LiveTable, needed: string[], params: unknown[], engine: RowEngine = "mysql"): RowSet {
  const out: unknown[] = [];
  const cols = needed.map((name) => findColumn(live, name));
  const index = new Map(needed.map((name, i) => [name, i]));
  const cast = (text: string, col: LiveColumn) => col.cast ? `CAST((${text}) AS ${col.cast})` : `(${text})`;
  const physical = engine === "sqlite" ? "main" : live.schema;
  const table = `${quoteIdentFor(engine, physical)}.${quoteIdentFor(engine, live.name)}`;
  const ref = (name: string) => plan.alias ? `${quoteIdentFor(engine, plan.alias)}.${quoteIdentFor(engine, name)}` : `${table}.${quoteIdentFor(engine, name)}`;
  const marker = engine === "sqlserver" ? "1 AS __claix_x" : "TRUE AS __claix_x";
  const base = {
    params: out,
    index,
    hasNew: plan.kind !== "delete",
    hasOld: plan.kind !== "insert",
    setColumns: new Set<string>(),
    pins: new Set<string>(),
    cap: null as number | null,
    repeats: false,
  };

  if (plan.kind === "insert") {
    const order = plan.cols ? plan.cols.map((name) => findColumn(live, name).name) : live.columns.map((col) => col.name);
    for (const row of plan.rows!) {
      if (row.length > order.length) throw new Denied("insert_arity", "VALUES carries more values than the table has columns.");
    }
    const position = cols.map((col) => order.indexOf(col.name));
    const cells = plan.rows!.map((row) =>
      cols.map((col, i) => {
        const raw = position[i] >= 0 && position[i] < row.length ? row[position[i]] : null;
        if (raw === null || raw === "default") return { frag: null as Frag | null, unknown: true, written: false };
        return { frag: raw, unknown: col.generated, written: true };
      })
    );
    const unknown = new Set<string>();
    const written = new Map<string, "always" | "never" | "row">();
    cols.forEach((col, i) => {
      if (cells.some((row) => row[i].unknown)) unknown.add(col.name);
      const states = new Set(cells.map((row) => row[i].written));
      written.set(col.name, states.size > 1 ? "row" : states.has(true) ? "always" : "never");
    });
    const selects = cells.map((row) => {
      const items: string[] = [];
      cols.forEach((col, i) => {
        const cell = row[i];
        items.push(`${cell.frag && !cell.unknown ? cast(emit(plan.tokens, cell.frag, params, out, engine), col) : "NULL"} AS n_${i}`);
        if (unknown.has(col.name)) items.push(`${boolSql(engine, cell.unknown)} AS u_${i}`);
        if (written.get(col.name) === "row") items.push(`${boolSql(engine, cell.written)} AS w_${i}`);
      });
      if (items.length === 0) items.push(marker);
      return `SELECT ${items.join(", ")}`;
    });
    return { ...base, sql: selects.join(" UNION ALL "), unknown, written };
  }

  const items: string[] = [];
  const unknown = new Set<string>();
  const sets = new Map(plan.sets.map((item) => [findColumn(live, item.column).name, item.value]));
  cols.forEach((col, i) => {
    items.push(`${ref(col.name)} AS o_${i}`);
    if (plan.kind !== "update") return;
    const value = sets.get(col.name);
    if (value === "default" || (col.generated && sets.size > 0)) {
      items.push(`NULL AS n_${i}`, `${boolSql(engine, true)} AS u_${i}`);
      unknown.add(col.name);
    } else {
      items.push(`${value ? cast(emit(plan.tokens, value, params, out, engine), col) : ref(col.name)} AS n_${i}`);
    }
  });
  if (items.length === 0) items.push(marker);
  let sql = `SELECT ${items.join(", ")} FROM ${table}${plan.alias ? ` AS ${quoteIdentFor(engine, plan.alias)}` : ""}`;
  if (plan.where) sql += ` WHERE (${emit(plan.tokens, plan.where, params, out, engine)})`;
  let cap: number | null = null;
  if (plan.limit !== null) {
    const primary = live.columns.filter((col) => col.isPrimaryKey).map((col) => col.name.toLowerCase());
    const ordered = new Set(plan.orderCols.map((name) => name.toLowerCase()));
    const exact = plan.order !== null && plan.orderPlain !== false && primary.length > 0 && primary.every((name) => ordered.has(name));
    if (exact) {
      const order = emit(plan.tokens, plan.order!, params, out, engine);
      sql += engine === "sqlserver"
        ? ` ORDER BY ${order} OFFSET 0 ROWS FETCH NEXT ${plan.limit} ROWS ONLY`
        : ` ORDER BY ${order} LIMIT ${plan.limit}`;
    } else cap = plan.limit;
  }
  const pins = new Set<string>();
  for (const name of plan.pins) {
    const col = live.columns.find((item) => item.name.toLowerCase() === name.toLowerCase());
    if (col) pins.add(col.name);
  }
  return {
    ...base,
    sql,
    unknown,
    written: new Map(),
    setColumns: new Set(sets.keys()),
    pins,
    cap,
  };
}

/** A unique index or the primary key, with the text collation its comparisons use. */
export type UniqueKey = {
  name: string;
  columns: { name: string; charset: string | null; collation: string | null }[];
};

const SAFE_COLLATION = /^[A-Za-z0-9_]+$/;

function primaryKeyOf(live: LiveTable): UniqueKey[] {
  const columns = live.columns.filter((col) => col.isPrimaryKey).map((col) => ({ name: col.name, charset: null, collation: null }));
  return columns.length > 0 ? [{ name: "PRIMARY", columns }] : [];
}

/** Equality with the collation the unique index uses, so a case-insensitive key still finds its collision. */
function keyEquals(engine: RowEngine, left: string, right: string, col: UniqueKey["columns"][number]): string {
  for (const name of [col.charset, col.collation]) {
    if (name !== null && !SAFE_COLLATION.test(name)) throw new Denied("on_conflict_update_unverified", "A unique key uses a collation Guard cannot name safely.");
  }
  if (engine === "mysql" && col.charset && col.collation) {
    const side = (x: string) => `CONVERT(${x} USING ${col.charset}) COLLATE ${col.collation}`;
    return `${side(left)} = ${side(right)}`;
  }
  if (engine === "sqlite" && col.collation) return `${left} = ${right} COLLATE ${col.collation}`;
  return `${left} = ${right}`;
}

function keyMatch(engine: RowEngine, keys: UniqueKey[], left: string, right: string): string {
  const quote = (name: string) => quoteIdentFor(engine, name);
  return keys
    .map((key) => `(${key.columns.map((col) => keyEquals(engine, `${left}.${quote(col.name)}`, `${right}.${quote(col.name)}`, col)).join(" AND ")})`)
    .join(" OR ");
}

/**
 * The VALUES rows as one derived table. Every column of every unique key must be
 * written with an explicit value: a DEFAULT or an omitted key column could collide
 * with a row Guard never looks at.
 */
function conflictSource(plan: MysqlPlan, live: LiveTable, params: unknown[], out: unknown[], engine: RowEngine, keys: UniqueKey[], numbered: boolean): string {
  if (plan.kind !== "insert" || !plan.rows) {
    throw new Denied("on_conflict_update_unverified", "INSERT ... SELECT with a conflict clause cannot be verified in preflight.");
  }
  if (keys.length === 0) {
    throw new Denied("on_conflict_update_unverified", "The table has no primary key or unique key, so Guard cannot find the row the statement would collide with.");
  }
  const order = plan.cols ? plan.cols.map((name) => findColumn(live, name).name) : live.columns.map((col) => col.name);
  for (const key of keys) {
    for (const part of key.columns) {
      const at = order.findIndex((name) => name.toLowerCase() === part.name.toLowerCase());
      if (at < 0) {
        throw new Denied("on_conflict_update_unverified", `Unique key ${key.name} uses ${part.name}, which the INSERT does not list, so Guard cannot find the row it would collide with.`);
      }
      if (findColumn(live, part.name).generated || plan.rows.some((row) => at >= row.length || row[at] === "default")) {
        throw new Denied("on_conflict_update_unverified", `Unique key ${key.name} uses ${part.name} with a value the database picks, so Guard cannot find the row it would collide with.`);
      }
    }
  }
  const quote = (name: string) => quoteIdentFor(engine, name);
  return plan.rows.map((row, n) => {
    const cells = order.map((name, i) => {
      const col = findColumn(live, name);
      const raw = i < row.length ? row[i] : "default";
      const text = raw === "default" ? "NULL" : col.cast ? `CAST((${emit(plan.tokens, raw, params, out, engine)}) AS ${col.cast})` : `(${emit(plan.tokens, raw, params, out, engine)})`;
      return `${text} AS ${quote(col.name)}`;
    });
    if (numbered) cells.unshift(`${n} AS ${quote("__claix_i")}`);
    return `SELECT ${cells.join(", ")}`;
  }).join(" UNION ALL ");
}

const nameTok = (v: string): Tok => ({ t: "qident", v, up: v, tight: false, param: -1 });
const dotTok: Tok = { t: ".", v: ".", up: ".", tight: true, param: -1 };

/**
 * A conflict assignment re-pointed at the existing row, token by token: bare and
 * table-qualified target columns read the row that collides. Strings stay as written.
 */
function emitConflictValue(plan: MysqlPlan, frag: Frag, live: LiveTable, params: unknown[], out: unknown[], engine: RowEngine): string {
  const toks = plan.tokens;
  const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
  const ident = (tok?: Tok) => tok?.t === "word" || tok?.t === "qident";
  const old = (column: string): Tok[] => [nameTok("__claix_old"), dotTok, nameTok(findColumn(live, column).name)];
  const mapped: Tok[] = [];
  for (let j = frag.s; j < frag.e; j += 1) {
    const tok = toks[j];
    if (tok.t === "word" && (tok.up === "SELECT" || tok.up === "WITH")) {
      throw new Denied("on_conflict_update_unverified", "A subquery in the conflict assignment cannot be checked.");
    }
    if (ident(tok) && toks[j + 1]?.t === "." && j + 2 < frag.e && ident(toks[j + 2])) {
      const parts = [tok.v];
      let k = j;
      while (toks[k + 1]?.t === "." && k + 2 < frag.e && ident(toks[k + 2])) {
        parts.push(toks[k + 2].v);
        k += 2;
      }
      const owner = parts.slice(0, -1);
      const ours = (owner.length === 1 && same(owner[0], live.name)) ||
        (owner.length === 2 && same(owner[0], live.schema) && same(owner[1], live.name));
      if (!ours || toks[k + 1]?.t === "(") {
        throw new Denied("foreign_reference", `${parts.join(".")} is not a column of the statement's table.`);
      }
      mapped.push(...old(parts.at(-1)!));
      j = k;
      continue;
    }
    const bare = ident(tok) && toks[j - 1]?.t !== "." && toks[j + 1]?.t !== "(" && !(tok.t === "word" && RESERVED.has(tok.up));
    if (bare && live.columns.some((col) => same(col.name, tok.v))) {
      mapped.push(...old(tok.v));
      continue;
    }
    mapped.push(tok);
  }
  return emit(mapped, { s: 0, e: mapped.length }, params, out, engine);
}

/**
 * Existing rows an upsert or REPLACE would update or delete: every row that collides
 * on any unique key, not only the primary key. A superset is fine because rules run
 * on all of them. Defaults to the primary key when the caller has no index list.
 */
export function buildMysqlConflictRows(
  plan: MysqlPlan,
  live: LiveTable,
  needed: string[],
  params: unknown[],
  engine: RowEngine = "mysql",
  uniqueKeys?: UniqueKey[],
): RowSet {
  if (plan.kind !== "insert" || !plan.conflictSets) {
    throw new Denied("on_conflict_update_unverified", "This statement is not an ON DUPLICATE KEY UPDATE Guard can check.");
  }
  const keys = uniqueKeys ?? primaryKeyOf(live);
  const itemParams: unknown[] = [];
  const sourceParams: unknown[] = [];
  const source = conflictSource(plan, live, params, sourceParams, engine, keys, false);
  const cols = needed.map((name) => findColumn(live, name));
  const index = new Map(needed.map((name, i) => [name, i]));
  const quote = (name: string) => quoteIdentFor(engine, name);
  const physical = engine === "sqlite" ? "main" : live.schema;
  const table = `${quote(physical)}.${quote(live.name)}`;
  const sets = new Map(plan.conflictSets.map((item) => [findColumn(live, item.column).name, item.value]));
  const items: string[] = [];
  const unknown = new Set<string>();
  cols.forEach((col, i) => {
    items.push(`${quote("__claix_old")}.${quote(col.name)} AS o_${i}`);
    const assigned = sets.get(col.name);
    if (assigned === "default" || (col.generated && sets.size > 0)) {
      items.push(`NULL AS n_${i}`, `${boolSql(engine, true)} AS u_${i}`);
      unknown.add(col.name);
    } else if (assigned) {
      const text = emitConflictValue(plan, assigned, live, params, itemParams, engine);
      items.push(`${col.cast ? `CAST((${text}) AS ${col.cast})` : `(${text})`} AS n_${i}`);
    } else {
      items.push(`${quote("__claix_old")}.${quote(col.name)} AS n_${i}`);
    }
  });
  const join = keyMatch(engine, keys, quote("__claix_old"), quote("__claix_ex"));
  const sql = `SELECT ${items.join(", ")} FROM ${table} AS ${quote("__claix_old")} INNER JOIN (${source}) AS ${quote("__claix_ex")} ON ${join}`;
  return {
    sql,
    params: [...itemParams, ...sourceParams],
    index,
    hasNew: true,
    hasOld: true,
    unknown,
    written: new Map(),
    setColumns: new Set(sets.keys()),
    pins: new Set(),
    cap: null,
    repeats: false,
  };
}

/**
 * Counts pairs of VALUES rows that share a unique key. Such a row collides with one
 * the same statement just wrote, so no preflight row shows what ends up stored.
 * Null when there is only one row or no unique key.
 */
export function buildMysqlBatchConflictQuery(
  plan: MysqlPlan,
  live: LiveTable,
  params: unknown[],
  engine: RowEngine,
  keys: UniqueKey[],
): { sql: string; params: unknown[] } | null {
  if (plan.kind !== "insert" || !plan.rows || plan.rows.length < 2 || keys.length === 0) return null;
  const out: unknown[] = [];
  const source = conflictSource(plan, live, params, out, engine, keys, true);
  const quote = (name: string) => quoteIdentFor(engine, name);
  const [ex, a, b, i] = [quote("__claix_ex"), quote("__claix_a"), quote("__claix_b"), quote("__claix_i")];
  return {
    sql: `WITH ${ex} AS (${source}) SELECT COUNT(*) AS n FROM ${ex} AS ${a} INNER JOIN ${ex} AS ${b} ON ${a}.${i} < ${b}.${i} AND (${keyMatch(engine, keys, a, b)})`,
    params: out,
  };
}
