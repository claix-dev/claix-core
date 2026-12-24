// Structural check for a fixed-route template: one well-formed read, and that
// read is a SELECT (or WITH … SELECT). Strings, comments and casts are tokens,
// so the check does not depend on a leading-keyword regex.

import { skipLineComment } from "../sql/line-comment.ts";

export type FixedSqlParse =
  | { ok: true; placeholders: string[] }
  | { ok: false; message: string };

type Tok =
  | { k: "word"; v: string }
  | { k: "punct"; v: string }
  | { k: "lit" }
  | { k: "ph"; v: string; start: number; end: number };

const WRITE_VERBS = new Set([
  "insert",
  "update",
  "delete",
  "drop",
  "alter",
  "create",
  "truncate",
  "grant",
  "revoke",
  "merge",
  "copy",
  "call",
  "do",
  "vacuum",
  "execute",
  "prepare",
  "deallocate",
  "listen",
  "notify",
  "lock",
  "begin",
  "commit",
  "rollback",
  "savepoint",
  "set",
  "reset",
  "explain",
  "refresh",
  "reindex",
  "cluster",
  "analyze",
  "discard",
  "load",
  "checkpoint",
  "reassign",
  "attach",
  "detach",
  "perform",
  "declare",
  "fetch",
]);

const CLAUSE_END = new Set([
  "from",
  "where",
  "group",
  "having",
  "order",
  "limit",
  "offset",
  "fetch",
  "union",
  "intersect",
  "except",
  "join",
  "on",
  "using",
  "and",
  "or",
  "by",
  "as",
  "with",
  "window",
  "returning",
]);

function isWordChar(char: string): boolean {
  return /[A-Za-z0-9_]/.test(char);
}

function lex(sql: string): { ok: true; tokens: Tok[] } | { ok: false; message: string } {
  const tokens: Tok[] = [];
  const n = sql.length;
  let i = 0;

  const fail = (message: string) => ({ ok: false as const, message });

  while (i < n) {
    const char = sql[i];
    if (char === " " || char === "\n" || char === "\r" || char === "\t") {
      i += 1;
      continue;
    }
    if (char === "-" && sql[i + 1] === "-") {
      i = skipLineComment(sql, i);
      continue;
    }
    if (char === "/" && sql[i + 1] === "*") {
      const close = sql.indexOf("*/", i + 2);
      if (close < 0) return fail("SQL comment is not closed.");
      i = close + 2;
      continue;
    }
    if (char === "'") {
      i += 1;
      let closed = false;
      while (i < n) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          closed = true;
          i += 1;
          break;
        }
        i += 1;
      }
      if (!closed) return fail("SQL string is not closed.");
      tokens.push({ k: "lit" });
      continue;
    }
    if (char === "\"" || char === "`") {
      const quote = char;
      i += 1;
      let closed = false;
      while (i < n) {
        if (sql[i] === quote && sql[i + 1] === quote) {
          i += 2;
          continue;
        }
        if (sql[i] === quote) {
          closed = true;
          i += 1;
          break;
        }
        i += 1;
      }
      if (!closed) return fail("SQL identifier is not closed.");
      tokens.push({ k: "word", v: "ident" });
      continue;
    }
    if (char === "$") {
      const tag = sql.slice(i).match(/^\$([A-Za-z0-9_]*)\$/);
      if (!tag) return fail("SQL dollar quote is not closed.");
      const closer = `$${tag[1]}$`;
      const start = i + tag[0].length;
      const close = sql.indexOf(closer, start);
      if (close < 0) return fail("SQL dollar quote is not closed.");
      i = close + closer.length;
      tokens.push({ k: "lit" });
      continue;
    }
    if (char === ":" && sql[i + 1] !== ":" && sql[i - 1] !== ":" && /[A-Za-z]/.test(sql[i + 1] ?? "")) {
      const match = sql.slice(i + 1).match(/^[A-Za-z][A-Za-z0-9_]{0,63}/);
      if (!match) return fail("SQL placeholder is not a valid name.");
      tokens.push({ k: "ph", v: match[0].toLowerCase(), start: i, end: i + 1 + match[0].length });
      i += 1 + match[0].length;
      continue;
    }
    if (/[0-9]/.test(char) || (char === "." && /[0-9]/.test(sql[i + 1] ?? ""))) {
      i += 1;
      while (i < n && /[0-9A-Za-z_.]/.test(sql[i])) i += 1;
      tokens.push({ k: "lit" });
      continue;
    }
    if (/[A-Za-z_]/.test(char)) {
      let end = i + 1;
      while (end < n && isWordChar(sql[end])) end += 1;
      tokens.push({ k: "word", v: sql.slice(i, end).toLowerCase() });
      i = end;
      continue;
    }
    tokens.push({ k: "punct", v: char });
    i += 1;
  }

  return { ok: true, tokens };
}

function wordAt(tokens: Tok[], index: number): string | null {
  const token = tokens[index];
  return token?.k === "word" ? token.v : null;
}

function isValueStart(token: Tok | undefined): boolean {
  if (!token) return false;
  if (token.k === "lit" || token.k === "ph") return true;
  if (token.k === "punct") return token.v === "(" || token.v === "*" || token.v === "+" || token.v === "-";
  return token.k === "word";
}

export function parseFixedSelect(source: string): FixedSqlParse {
  const sql = source.trim();
  if (!sql) return { ok: false, message: "Fixed SQL is required." };

  const lexed = lex(sql);
  if (!lexed.ok) return lexed;

  const tokens = lexed.tokens;
  const trailing = tokens[tokens.length - 1];
  if (trailing && trailing.k === "punct" && trailing.v === ";") {
    tokens.pop();
  }
  if (tokens.length === 0) return { ok: false, message: "Fixed SQL must be a single SELECT statement." };
  if (tokens.some((token) => token.k === "punct" && token.v === ";")) {
    return { ok: false, message: "Fixed SQL must contain exactly one statement." };
  }

  const first = wordAt(tokens, 0);
  if (first !== "select" && first !== "with") {
    return { ok: false, message: "Fixed SQL must be a single SELECT statement." };
  }

  let depth = 0;
  let bracket = 0;
  let sawMainSelect = false;
  const placeholders: string[] = [];

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token.k === "ph") placeholders.push(token.v);
    if (token.k === "punct" && token.v === "(") depth += 1;
    if (token.k === "punct" && token.v === ")") {
      depth -= 1;
      if (depth < 0) return { ok: false, message: "SQL has a closing parenthesis without a matching opening one." };
    }
    if (token.k === "punct" && token.v === "[") bracket += 1;
    if (token.k === "punct" && token.v === "]") {
      bracket -= 1;
      if (bracket < 0) return { ok: false, message: "SQL has a closing bracket without a matching opening one." };
    }

    if (token.k !== "word") continue;
    const previous = tokens[index - 1];
    const statementStart = index === 0 || (previous !== undefined && previous.k === "punct" && previous.v === "(");
    if (statementStart && WRITE_VERBS.has(token.v)) {
      return { ok: false, message: "Fixed SQL must be a SELECT. Writes and other statements are not allowed." };
    }
    if (token.v === "select") {
      if (depth === 0) sawMainSelect = true;
      let cursor = index + 1;
      if (wordAt(tokens, cursor) === "distinct") cursor += 1;
      if (wordAt(tokens, cursor) === "all") cursor += 1;
      if (wordAt(tokens, cursor) === "on") {
        cursor += 1;
        const distinctOn = tokens[cursor];
        if (!(distinctOn && distinctOn.k === "punct" && distinctOn.v === "(")) {
          return { ok: false, message: "SELECT DISTINCT ON must be followed by a parenthesized list." };
        }
        let inner = 0;
        for (; cursor < tokens.length; cursor += 1) {
          const item = tokens[cursor];
          if (item.k === "punct" && item.v === "(") inner += 1;
          if (item.k === "punct" && item.v === ")") {
            inner -= 1;
            if (inner === 0) {
              cursor += 1;
              break;
            }
          }
        }
        if (inner !== 0) return { ok: false, message: "SQL has an unclosed parenthesis." };
      }
      const projected = tokens[cursor];
      const projectedWord = projected?.k === "word" ? projected.v : "";
      if (!isValueStart(projected) || (projectedWord !== "" && CLAUSE_END.has(projectedWord))) {
        return { ok: false, message: "SELECT is missing its column list." };
      }
    }
    if (depth === 0 && token.v === "into") {
      return { ok: false, message: "SELECT INTO is not allowed. Fixed SQL must only read." };
    }
    if (depth === 0 && token.v === "for") {
      const next = wordAt(tokens, index + 1);
      if (next === "update" || next === "share" || next === "no" || next === "key") {
        return { ok: false, message: "Row locking (FOR UPDATE / FOR SHARE) is not allowed." };
      }
    }
    if (token.k === "word" && token.v === "returning" && depth === 0) {
      return { ok: false, message: "RETURNING belongs to a write statement and is not allowed." };
    }
  }

  if (depth !== 0 || bracket !== 0) return { ok: false, message: "SQL has an unclosed parenthesis." };
  if (!sawMainSelect) return { ok: false, message: "WITH must end in a SELECT." };

  const last = tokens[tokens.length - 1];
  if (last.k === "word" && CLAUSE_END.has(last.v)) {
    return { ok: false, message: "SQL statement is incomplete." };
  }
  if (last.k === "punct" && "=<>!+-/%|&^,.:".includes(last.v)) {
    return { ok: false, message: "SQL statement is incomplete." };
  }

  for (let index = 0; index < tokens.length - 1; index += 1) {
    const token = tokens[index];
    const next = tokens[index + 1];
    if (token.k === "punct" && token.v === "," && next.k === "punct" && next.v === ",") {
      return { ok: false, message: "SQL has an empty item between commas." };
    }
    if (token.k === "punct" && token.v === "," && next.k === "word" && CLAUSE_END.has(next.v)) {
      return { ok: false, message: "SQL has a trailing comma." };
    }
    if (token.k === "punct" && token.v === "(" && next.k === "punct" && next.v === ")") {
      return { ok: false, message: "SQL has an empty pair of parentheses." };
    }
  }

  return { ok: true, placeholders: [...new Set(placeholders)] };
}

export type SqlEngine = "postgres" | "mysql" | "mariadb" | "sqlserver" | "sqlite";

/**
 * Value -> SQL literal. Retrieve sessions run with standard_conforming_strings on
 * (PostgreSQL) and NO_BACKSLASH_ESCAPES (MySQL), so doubling quotes is the whole escape.
 */
export function sqlLiteral(value: unknown): string | null {
  if (value === null) return "NULL";
  if (typeof value === "boolean") return value ? "TRUE" : "FALSE";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return null;
    return value < 0 ? `(${value})` : String(value);
  }
  if (typeof value === "string") {
    if (value.includes("\0") || value.length > 10_000) return null;
    return `'${value.replace(/'/g, "''")}'`;
  }
  return null;
}

export type BindResult = { ok: true; sql: string } | { ok: false; reason: string };

/**
 * Replaces each :name placeholder with a literal. Placeholders are found by the same
 * lexer as parseFixedSelect, so text inside strings, comments and casts is never touched.
 */
export function bindFixedSql(template: string, declared: string[], values: Record<string, unknown>): BindResult {
  const parsed = parseFixedSelect(template);
  if (!parsed.ok) return { ok: false, reason: parsed.message };
  const missing = declared.filter((name) => !Object.prototype.hasOwnProperty.call(values, name));
  if (missing.length > 0) return { ok: false, reason: `Missing values for: ${missing.join(", ")}.` };
  const unknown = Object.keys(values).filter((name) => !declared.includes(name));
  if (unknown.length > 0) return { ok: false, reason: `Unknown variables: ${unknown.join(", ")}. This route declares: ${declared.join(", ") || "none"}.` };
  const literals = new Map<string, string>();
  for (const name of declared) {
    const literal = sqlLiteral(values[name]);
    if (literal == null) return { ok: false, reason: `Variable "${name}" must be a string, number, boolean or null.` };
    literals.set(name, literal);
  }
  const lexed = lex(template.trim());
  if (!lexed.ok) return { ok: false, reason: lexed.message };
  const source = template.trim();
  let out = "";
  let cursor = 0;
  for (const token of lexed.tokens) {
    if (token.k !== "ph") continue;
    const literal = literals.get(token.v);
    if (literal === undefined) return { ok: false, reason: `The SQL uses :${token.v}, which the route does not declare.` };
    out += source.slice(cursor, token.start) + literal;
    cursor = token.end;
  }
  out += source.slice(cursor);
  return { ok: true, sql: out.replace(/;\s*$/, "").trim() };
}
