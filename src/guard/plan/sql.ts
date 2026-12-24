import type { Dialect } from "../types.ts";

export function quoteIdent(name: string, dialect: Dialect): string {
  if (dialect === "postgres" || dialect === "sqlite") return `"${name.replace(/"/g, '""')}"`;
  if (dialect === "sqlserver") return `[${name.replace(/]/g, "]]")}]`;
  return `\`${name.replace(/`/g, "``")}\``;
}

export function qualifyTable(schema: string, table: string, dialect: Dialect): string {
  if (dialect === "sqlite") return quoteIdent(table, dialect);
  return `${quoteIdent(schema, dialect)}.${quoteIdent(table, dialect)}`;
}

export type PredicateBranch = { sargable: string[] };

/** Predicate columns of an UPDATE/DELETE. Empty means no WHERE (full scan). Null means the predicate could not be read. */
export function predicateColumns(sql: string): string[] | null {
  const branches = predicateBranches(sql);
  if (branches == null) return null;
  const columns: string[] = [];
  const seen = new Set<string>();
  for (const branch of branches) {
    for (const name of branch.sargable) {
      const folded = name.toLowerCase();
      if (seen.has(folded)) continue;
      seen.add(folded);
      columns.push(name);
    }
  }
  return columns;
}

/** Top-level OR branches and the SARGable columns of each. Empty means no WHERE. */
export function predicateBranches(sql: string): PredicateBranch[] | null {
  const tokens = tokenize(sql);
  if (!tokens) return null;
  const where = tokens.findIndex((token) => token.kind === "word" && token.value === "where");
  if (where < 0) return [];
  const stop = new Set(["returning", "order", "limit", "offset", "fetch"]);
  const body: Token[] = [];
  for (let i = where + 1; i < tokens.length; i++) {
    const token = tokens[i];
    if (token.kind === "word" && stop.has(token.value)) break;
    body.push(token);
  }
  return splitOr(body).map((branch) => ({ sargable: sargableColumns(branch) }));
}

function splitOr(tokens: Token[]): Token[][] {
  const branches: Token[][] = [];
  let current: Token[] = [];
  let depth = 0;
  for (const token of tokens) {
    if (token.kind === "other" && token.value === "(") depth++;
    if (token.kind === "other" && token.value === ")") depth = Math.max(0, depth - 1);
    if (depth === 0 && token.kind === "word" && token.value === "or") {
      branches.push(current);
      current = [];
      continue;
    }
    current.push(token);
  }
  branches.push(current);
  return branches;
}

function sargableColumns(tokens: Token[]): string[] {
  const columns: string[] = [];
  const seen = new Set<string>();
  let depth = 0;
  let functionDepth = 0;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    const next = tokens[i + 1];
    if (token.kind === "other" && token.value === "(") {
      depth++;
      continue;
    }
    if (token.kind === "other" && token.value === ")") {
      depth = Math.max(0, depth - 1);
      if (functionDepth > 0 && depth < functionDepth) functionDepth = 0;
      continue;
    }
    if ((token.kind === "word" || token.kind === "ident") && next?.kind === "other" && next.value === "(") {
      if (!SQL_WORDS.has(token.value)) functionDepth = depth + 1;
      continue;
    }
    if (functionDepth > 0) continue;
    if (token.kind !== "ident" && token.kind !== "word") continue;
    if (next?.kind === "dot") continue;
    if (SQL_WORDS.has(token.value)) continue;
    if (!isSargableTail(tokens, i)) continue;
    const folded = token.raw.toLowerCase();
    if (seen.has(folded)) continue;
    seen.add(folded);
    columns.push(token.raw);
  }
  return columns;
}

function isSargableTail(tokens: Token[], index: number): boolean {
  const next = tokens[index + 1];
  if (!next) return false;
  if (next.kind === "other" && ["=", "<", ">"].includes(next.value)) return true;
  if (next.kind === "word" && ["in", "between", "is"].includes(next.value)) return true;
  if (next.kind === "word" && next.value === "like") {
    const pattern = tokens[index + 2];
    if (!pattern || pattern.kind !== "literal") return false;
    return !/^[%_]/.test(pattern.raw);
  }
  if (next.kind === "other" && next.value === "!" && tokens[index + 2]?.value === "=") return true;
  if (next.kind === "other" && (next.value === "<" || next.value === ">") && tokens[index + 2]?.value === "=") return true;
  return false;
}

const SQL_WORDS = new Set([
  "and", "or", "not", "in", "is", "null", "like", "between", "exists", "true", "false",
  "select", "from", "where", "join", "on", "as", "case", "when", "then", "else", "end",
]);

type Token = { kind: "word" | "ident" | "dot" | "other" | "literal"; value: string; raw: string };

function tokenize(sql: string): Token[] | null {
  const tokens: Token[] = [];
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "-" && sql[i + 1] === "-") {
      const end = sql.indexOf("\n", i + 2);
      i = end < 0 ? sql.length : end + 1;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      i++;
      let raw = "";
      while (i < sql.length) {
        if (sql[i] === quote && sql[i + 1] === quote) {
          raw += quote;
          i += 2;
          continue;
        }
        if (sql[i] === quote) {
          i++;
          break;
        }
        raw += sql[i];
        i++;
      }
      tokens.push({ kind: quote === "'" ? "literal" : "ident", value: raw.toLowerCase(), raw });
      continue;
    }
    if (ch === "[") {
      const end = sql.indexOf("]", i + 1);
      if (end < 0) return null;
      const raw = sql.slice(i + 1, end);
      tokens.push({ kind: "ident", value: raw.toLowerCase(), raw });
      i = end + 1;
      continue;
    }
    if (ch === ".") {
      tokens.push({ kind: "dot", value: ".", raw: "." });
      i++;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      i++;
      while (i < sql.length && /[A-Za-z0-9_$]/.test(sql[i])) i++;
      const raw = sql.slice(start, i);
      tokens.push({ kind: /^[A-Za-z]+$/.test(raw) ? "word" : "ident", value: raw.toLowerCase(), raw });
      continue;
    }
    tokens.push({ kind: "other", value: ch, raw: ch });
    i++;
  }
  return tokens;
}

export function prefixCovered(indexColumns: string[][], needed: string[]): boolean {
  if (needed.length === 0) return true;
  const want = needed.map((name) => name.toLowerCase());
  return indexColumns.some((columns) => {
    const have = columns.map((name) => name.toLowerCase());
    return want.every((name, index) => have[index] === name) || want.every((name) => have[0] === name);
  });
}

/** True when some index can start from a predicate column (leftmost prefix). */
export function indexPrefixCovers(indexes: string[][], needed: string[]): boolean {
  if (needed.length === 0) return false;
  const want = new Set(needed.map((name) => name.toLowerCase()));
  return indexes.some((columns) => columns.length > 0 && want.has(columns[0].toLowerCase()));
}

/** Every OR branch must have a SARGable column that is the leftmost key of some index. */
export function predicateCovered(indexes: string[][], branches: PredicateBranch[]): boolean {
  if (branches.length === 0) return false;
  return branches.every((branch) => branch.sargable.length > 0 && indexPrefixCovers(indexes, branch.sargable));
}

/** True when some index starts with the foreign-key columns, in key order. */
export function indexFkCovers(indexes: string[][], needed: string[]): boolean {
  if (needed.length === 0) return false;
  const want = needed.map((name) => name.toLowerCase());
  return indexes.some((columns) => {
    if (columns.length < want.length) return false;
    return want.every((name, index) => columns[index].toLowerCase() === name);
  });
}
