// Row-scope rewriter for Claix Retrieve.
//
// When an agent has a scope document, every base table of the SQL that will
// run is wrapped as:
//   (SELECT col_a, col_b FROM schema.table WHERE <rule>) AS alias
// any_of is DNF: keys in the same object are AND; objects in the list are OR.
// One value is equality. A list is IN. Literals are escaped (never raw concat).
// A table that is not in the document cannot be queried. The predicate sits
// inside the derived table, so an outer OR / tautology cannot drop it.
// Unscoped agents never call this module.

import { skipLineComment } from "../sql/line-comment.ts";
import { projectMaskedColumn, type MaskPreset } from "./mask.ts";

export type ScopeEngine = "postgresql" | "mysql" | "mariadb" | "sqlserver" | "sqlite";

export type ScopeLiteral = string | number;

export type ScopePredicate = {
  column: string;
  values: readonly ScopeLiteral[];
};

/** AND of column predicates (one any_of object). */
export type ScopeConjunction = readonly ScopePredicate[];

export type ScopeRewrite = {
  /** Lowercase schema.table -> OR of conjunctions (DNF). */
  tables: ReadonlyMap<string, readonly ScopeConjunction[]>;
};

export type CompiledScope = ScopeRewrite & {
  notice: string;
  note: string;
};

const COLUMN_RE = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;
const TABLE_RE = /^[A-Za-z_][A-Za-z0-9_]{0,62}(?:\.[A-Za-z_][A-Za-z0-9_]{0,62}){0,2}$/;
const MAX_RULES = 20;
const MAX_TABLES = 40;
const MAX_CONDITIONS = 20;
const MAX_KEYS_PER_CONDITION = 5;
const MAX_VALUES = 64;
const MAX_VALUE_LENGTH = 200;

type WordTok = {
  k: "word";
  v: string;
  quoted: boolean;
  start: number;
  end: number;
};

type PunctTok = {
  k: "punct";
  v: "." | "(" | ")" | ",";
  start: number;
  end: number;
};

type Tok = WordTok | PunctTok;

type Relation = {
  key: string;
  start: number;
  end: number;
  tableStart: number;
  tableEnd: number;
  aliasStart: number | null;
  aliasEnd: number | null;
};

type Failure = { ok: false; reason: string };
type RewriteResult = { ok: true; sql: string } | Failure;

const NOT_ALIAS = new Set([
  "where", "group", "having", "window", "order", "limit", "offset", "fetch",
  "union", "intersect", "except", "for", "join", "inner", "left", "right",
  "full", "cross", "natural", "outer", "straight_join", "on", "using",
  "select", "from", "as", "and", "or", "not", "null", "true", "false",
  "case", "when", "then", "else", "end", "asc", "desc", "nulls", "into",
  "returning", "lateral", "only",
]);

const END_CLAUSE = new Set([
  "where", "group", "having", "window", "order", "limit", "offset", "fetch",
  "union", "intersect", "except", "for",
]);

function fail(reason: string): Failure {
  return { ok: false, reason };
}

function word(tok: Tok | undefined): string | null {
  if (!tok || tok.k !== "word" || tok.quoted) return null;
  return tok.v.toLowerCase();
}

function isWord(tok: Tok | undefined): tok is WordTok {
  return !!tok && tok.k === "word";
}

function tableKey(schema: WordTok, table: WordTok): string {
  return `${schema.v}.${table.v}`.toLowerCase();
}

export function listBaseTables(
  sql: string,
  engine: ScopeEngine,
  defaultSchema?: string,
): { ok: true; tables: string[] } | { ok: false; reason: string } {
  const found = collectRelations(sql, engine, defaultSchema);
  if (!found.ok) return found;
  const tables: string[] = [];
  const seen = new Set<string>();
  for (const relation of found.relations) {
    if (seen.has(relation.key)) continue;
    seen.add(relation.key);
    tables.push(relation.key);
  }
  return { ok: true, tables };
}

/** null = not configured. "invalid" = the stored document cannot be trusted. */
export function compileScopeDocument(raw: unknown): CompiledScope | null | "invalid" {
  if (raw == null) return null;
  if (typeof raw !== "object" || Array.isArray(raw)) return "invalid";
  const rules = (raw as { rules?: unknown }).rules;
  if (!Array.isArray(rules)) return "invalid";
  if (rules.length === 0) return null;
  if (rules.length > MAX_RULES) return "invalid";

  const byTable = new Map<string, ScopeConjunction[]>();
  for (const rule of rules) {
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) return "invalid";
    const tables = (rule as { tables?: unknown }).tables;
    const anyOf = (rule as { any_of?: unknown }).any_of;
    if (!Array.isArray(tables) || tables.length === 0 || tables.length > MAX_TABLES) return "invalid";
    if (!Array.isArray(anyOf) || anyOf.length === 0 || anyOf.length > MAX_CONDITIONS) return "invalid";
    const names: string[] = [];
    for (const table of tables) {
      if (typeof table !== "string" || !TABLE_RE.test(table.trim())) return "invalid";
      const name = table.trim().toLowerCase();
      if (!names.includes(name)) names.push(name);
    }
    for (const condition of anyOf) {
      if (!condition || typeof condition !== "object" || Array.isArray(condition)) return "invalid";
      const entries = Object.entries(condition as Record<string, unknown>);
      if (entries.length < 1 || entries.length > MAX_KEYS_PER_CONDITION) return "invalid";
      const conjunction: ScopePredicate[] = [];
      const seenColumns = new Set<string>();
      for (const [column, rawValue] of entries) {
        if (!COLUMN_RE.test(column) || seenColumns.has(column)) return "invalid";
        seenColumns.add(column);
        const list = Array.isArray(rawValue) ? rawValue : [rawValue];
        if (list.length === 0 || list.length > MAX_VALUES) return "invalid";
        const scalars: ScopeLiteral[] = [];
        for (const item of list) {
          const scalar = scopeScalar(item);
          if (scalar == null) return "invalid";
          if (!scalars.some((current) => sameLiteral(current, scalar))) scalars.push(scalar);
        }
        if (scalars.length === 0) return "invalid";
        conjunction.push({ column, values: scalars });
      }
      conjunction.sort((left, right) => left.column.localeCompare(right.column));
      for (const name of names) {
        const list = byTable.get(name) ?? [];
        list.push(conjunction);
        byTable.set(name, list);
      }
    }
  }
  if (byTable.size === 0) return "invalid";

  const tables = new Map<string, ScopeConjunction[]>();
  const lines: string[] = [];
  for (const name of [...byTable.keys()].sort((left, right) => left.localeCompare(right))) {
    const conjunctions = byTable.get(name);
    if (!conjunctions || conjunctions.length === 0) return "invalid";
    if (!conjunctions.every((group) => group.length > 0 && group.every(predicateSafe))) {
      return "invalid";
    }
    tables.set(name, conjunctions);
    lines.push(`- ${name}: ${conjunctions.map(describeConjunction).join(" OR ")}`);
  }
  const note = `\n\nROW_SCOPE:\nOnly the listed tables can be queried. In each table a row must meet one of the conditions (OR). Several columns in the same condition combine with AND. A single value means equality and a list accepts any of its values. A table not listed here cannot be queried.\n${lines.join("\n")}`;
  return {
    tables,
    notice: "No rows match this agent's row scope. Only rows of the allowed tables that match its values are returned.",
    note: note.length <= 4000 ? note : `${note.slice(0, 4000)}\n[truncated]`,
  };
}

export function applyRowScope(
  sql: string,
  engine: ScopeEngine,
  scope: ScopeRewrite,
  defaultSchema?: string,
  columnsByTable?: ReadonlyMap<string, readonly string[]>,
  masksByTable?: ReadonlyMap<string, ReadonlyMap<string, MaskPreset>>,
): RewriteResult {
  const found = collectRelations(sql, engine, defaultSchema);
  if (!found.ok) return found;
  if (found.relations.length === 0) {
    return fail("Could not apply the row scope: the query reads no table.");
  }

  const counts = new Map<string, number>();
  for (const relation of found.relations) {
    counts.set(relation.key, (counts.get(relation.key) ?? 0) + 1);
    const conjunctions = scope.tables.get(relation.key);
    if (
      !conjunctions ||
      conjunctions.length === 0 ||
      !conjunctions.every((group) => group.length > 0 && group.every(predicateSafe))
    ) {
      return fail(
        `Could not apply the row scope: table ${relation.key} is not allowed.`,
      );
    }
  }

  const qualifiers = qualifierEdits(sql, found.tokens, found.relations, counts);
  if (!qualifiers.ok) return qualifiers;

  const edits: Edit[] = [...qualifiers.edits];
  for (const relation of found.relations) {
    const conjunctions = scope.tables.get(relation.key);
    if (!conjunctions || conjunctions.length === 0) {
      return fail(
        `Could not apply the row scope: table ${relation.key} is not allowed.`,
      );
    }
    const tableRef = sql.slice(relation.start, relation.tableEnd);
    const alias = relation.aliasStart != null
      ? sql.slice(relation.aliasStart, relation.aliasEnd ?? relation.aliasStart)
      : sql.slice(relation.tableStart, relation.tableEnd);
    const predicate = conjunctionsSql(conjunctions, engine);
    if (!predicate) {
      return fail("Could not apply the row scope: a value is not allowed.");
    }
    const selectList = projectColumnsSql(relation.key, columnsByTable, engine, masksByTable);
    if (!selectList) {
      return fail(
        `Could not apply the row scope: the route does not expose columns for ${relation.key}.`,
      );
    }
    edits.push({
      start: relation.start,
      end: relation.end,
      text: `(SELECT ${selectList} FROM ${tableRef} WHERE ${predicate}) AS ${alias}`,
    });
  }

  const rewritten = applyEdits(sql, edits);
  if (rewritten == null) {
    return fail("Could not apply the row scope: the query could not be rewritten.");
  }
  return { ok: true, sql: rewritten };
}

type Edit = { start: number; end: number; text: string };

function qualifierEdits(
  sql: string,
  tokens: Tok[],
  relations: Relation[],
  counts: Map<string, number>,
): { ok: true; edits: Edit[] } | Failure {
  const aliasByKey = new Map<string, string>();
  for (const relation of relations) {
    if ((counts.get(relation.key) ?? 0) !== 1) continue;
    const alias = relation.aliasStart != null
      ? sql.slice(relation.aliasStart, relation.aliasEnd ?? relation.aliasStart)
      : sql.slice(relation.tableStart, relation.tableEnd);
    aliasByKey.set(relation.key, alias);
  }

  const edits: Edit[] = [];
  for (let i = 0; i < tokens.length - 2; i++) {
    const schema = tokens[i];
    const dot = tokens[i + 1];
    const table = tokens[i + 2];
    if (!isWord(schema) || !isWord(table)) continue;
    if (!dot || dot.k !== "punct" || dot.v !== ".") continue;
    const dot2 = tokens[i + 3];
    const column = tokens[i + 4];
    const columnRef = !!dot2 && !!column &&
      dot2.k === "punct" && dot2.v === "." && isWord(column) &&
      glued(sql, schema.end, dot.start) &&
      glued(sql, dot.end, table.start) &&
      glued(sql, table.end, dot2.start) &&
      glued(sql, dot2.end, column.start);
    const starRef = isDottedStar(sql, table.end) &&
      glued(sql, schema.end, dot.start) &&
      glued(sql, dot.end, table.start);
    if (!columnRef && !starRef) continue;
    const key = tableKey(schema, table);
    const uses = counts.get(key) ?? 0;
    if (uses === 0) {
      return fail(`Could not apply the row scope: ${key} is not a recognized table.`);
    }
    if (uses > 1) {
      return fail(
        `Could not apply the row scope: ${key} appears twice and a schema.table.column reference is ambiguous.`,
      );
    }
    const alias = aliasByKey.get(key);
    if (!alias) {
      return fail(`Could not apply the row scope: there is no alias for ${key}.`);
    }
    edits.push({ start: schema.start, end: table.end, text: alias });
  }
  return { ok: true, edits };
}

function glued(sql: string, from: number, to: number): boolean {
  if (to < from) return false;
  for (let i = from; i < to; i++) {
    if (!/\s/.test(sql[i])) return false;
  }
  return true;
}

function isDottedStar(sql: string, tableEnd: number): boolean {
  let i = tableEnd;
  while (i < sql.length && /\s/.test(sql[i])) i++;
  if (sql[i] !== ".") return false;
  i++;
  while (i < sql.length && /\s/.test(sql[i])) i++;
  return sql[i] === "*";
}

function scopeScalar(value: unknown): ScopeLiteral | null {
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > MAX_VALUE_LENGTH || trimmed.includes("\0")) return null;
  return trimmed;
}

function sameLiteral(left: ScopeLiteral, right: ScopeLiteral): boolean {
  return left === right;
}

function describePredicate(predicate: ScopePredicate): string {
  const shown = predicate.values.map((value) => JSON.stringify(value));
  return shown.length === 1
    ? `${predicate.column} = ${shown[0]}`
    : `${predicate.column} is one of ${shown.join(", ")}`;
}

function describeConjunction(group: ScopeConjunction): string {
  const text = group.map(describePredicate).join(" AND ");
  return group.length > 1 ? `(${text})` : text;
}

function predicateSafe(predicate: ScopePredicate): boolean {
  return COLUMN_RE.test(predicate.column) &&
    predicate.values.length > 0 &&
    predicate.values.length <= MAX_VALUES &&
    predicate.values.every((value) => scopeScalar(value) != null && sameLiteral(scopeScalar(value) as ScopeLiteral, value));
}

function predicateSql(predicate: ScopePredicate, engine: ScopeEngine): string | null {
  const column = quoteIdent(predicate.column, engine);
  const literals: string[] = [];
  for (const value of predicate.values) {
    const literal = sqlLiteral(value, engine);
    if (!literal) return null;
    literals.push(literal);
  }
  return literals.length === 1
    ? `${column} = ${literals[0]}`
    : `${column} IN (${literals.join(", ")})`;
}

function conjunctionSql(group: ScopeConjunction, engine: ScopeEngine): string | null {
  const parts: string[] = [];
  for (const predicate of group) {
    const part = predicateSql(predicate, engine);
    if (!part) return null;
    parts.push(part);
  }
  if (parts.length === 0) return null;
  return parts.length === 1 ? parts[0] : `(${parts.join(" AND ")})`;
}

function conjunctionsSql(groups: readonly ScopeConjunction[], engine: ScopeEngine): string | null {
  const parts: string[] = [];
  for (const group of groups) {
    const part = conjunctionSql(group, engine);
    if (!part) return null;
    parts.push(part);
  }
  if (parts.length === 0) return null;
  return parts.length === 1 ? parts[0] : `(${parts.join(" OR ")})`;
}

function projectColumnsSql(
  tableKey: string,
  columnsByTable: ReadonlyMap<string, readonly string[]> | undefined,
  engine: ScopeEngine,
  masksByTable?: ReadonlyMap<string, ReadonlyMap<string, MaskPreset>>,
): string | null {
  if (!columnsByTable) return null;
  const columns = columnsByTable.get(tableKey);
  if (!columns || columns.length === 0) return null;
  const masks = masksByTable?.get(tableKey);
  const quoted: string[] = [];
  const seen = new Set<string>();
  for (const column of columns) {
    if (!COLUMN_RE.test(column) || seen.has(column.toLowerCase())) continue;
    seen.add(column.toLowerCase());
    quoted.push(projectMaskedColumn(column, masks?.get(column.toLowerCase()), engine));
  }
  return quoted.length > 0 ? quoted.join(", ") : null;
}

/** Wrap tables and project allowed columns, applying masks, without a tenant predicate. */
export function applyMaskProjection(
  sql: string,
  engine: ScopeEngine,
  defaultSchema: string | undefined,
  columnsByTable: ReadonlyMap<string, readonly string[]>,
  masksByTable: ReadonlyMap<string, ReadonlyMap<string, MaskPreset>>,
): RewriteResult {
  const found = collectRelations(sql, engine, defaultSchema);
  if (!found.ok) return found;
  if (found.relations.length === 0) {
    return fail("Could not apply column masks: the query reads no table.");
  }
  const counts = new Map<string, number>();
  for (const relation of found.relations) {
    counts.set(relation.key, (counts.get(relation.key) ?? 0) + 1);
    if (!columnsByTable.get(relation.key)?.length) {
      return fail(`Could not apply column masks: the route does not expose columns for ${relation.key}.`);
    }
  }
  const qualifiers = qualifierEdits(sql, found.tokens, found.relations, counts);
  if (!qualifiers.ok) return qualifiers;
  const edits: Edit[] = [...qualifiers.edits];
  for (const relation of found.relations) {
    const tableRef = sql.slice(relation.start, relation.tableEnd);
    const alias = relation.aliasStart != null
      ? sql.slice(relation.aliasStart, relation.aliasEnd ?? relation.aliasStart)
      : sql.slice(relation.tableStart, relation.tableEnd);
    const selectList = projectColumnsSql(relation.key, columnsByTable, engine, masksByTable);
    if (!selectList) {
      return fail(`Could not apply column masks: the route does not expose columns for ${relation.key}.`);
    }
    edits.push({
      start: relation.start,
      end: relation.end,
      text: `(SELECT ${selectList} FROM ${tableRef}) AS ${alias}`,
    });
  }
  const rewritten = applyEdits(sql, edits);
  if (rewritten == null) return fail("Could not apply column masks: the query could not be rewritten.");
  return { ok: true, sql: rewritten };
}

function quoteIdent(name: string, engine: ScopeEngine): string {
  if (!COLUMN_RE.test(name)) return '""';
  const ident = engine === "postgresql" ? name.toLowerCase() : name;
  if (engine === "postgresql" || engine === "sqlite") return `"${ident.replace(/"/g, '""')}"`;
  if (engine === "sqlserver") return `[${ident.replace(/]/g, "]]")}]`;
  return `\`${ident.replace(/`/g, "``")}\``;
}

function sqlLiteral(value: ScopeLiteral, engine: ScopeEngine): string | null {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return null;
    const text = Object.is(value, -0) ? "0" : String(value);
    return /^-?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(text) ? text : null;
  }
  if (!value || value.includes("\0")) return null;
  return sqlString(value, engine);
}

function sqlString(value: string, engine: ScopeEngine): string {
  if (engine === "mysql" || engine === "mariadb") return `'${value.replace(/\\/g, "\\\\").replace(/'/g, "''")}'`;
  return `'${value.replace(/'/g, "''")}'`;
}

function applyEdits(sql: string, edits: Edit[]): string | null {
  const ordered = [...edits].sort((left, right) => right.start - left.start || right.end - left.end);
  let out = sql;
  let limit = sql.length;
  for (const edit of ordered) {
    if (edit.start < 0 || edit.end < edit.start || edit.end > limit) return null;
    out = out.slice(0, edit.start) + edit.text + out.slice(edit.end);
    limit = edit.start;
  }
  return out;
}

/** A bare FROM item that is not a CTE is a table in the session's default schema. */
type Bare = { schema: string; ctes: Set<string> };

/** Names introduced by WITH: `with [recursive] a [(cols)] as [[not] materialized] (` and `, b as (`. */
function cteNames(tokens: Tok[]): Set<string> {
  const names = new Set<string>();
  for (let i = 0; i < tokens.length; i++) {
    const before = word(tokens[i - 1]);
    const comma = tokens[i - 1]?.k === "punct" && tokens[i - 1].v === ",";
    if (!isWord(tokens[i]) || !(before === "with" || before === "recursive" || comma)) continue;
    let cursor = i + 1;
    if (tokens[cursor]?.k === "punct" && tokens[cursor].v === "(") cursor = matchParen(tokens, cursor, tokens.length) + 1;
    if (cursor <= 0 || word(tokens[cursor]) !== "as") continue;
    cursor++;
    if (word(tokens[cursor]) === "not") cursor++;
    if (word(tokens[cursor]) === "materialized") cursor++;
    if (tokens[cursor]?.k === "punct" && tokens[cursor].v === "(") names.add((tokens[i] as WordTok).v.toLowerCase());
  }
  return names;
}

function collectRelations(
  sql: string,
  engine: ScopeEngine,
  defaultSchema?: string,
): { ok: true; tokens: Tok[]; relations: Relation[] } | Failure {
  const tokenized = tokenize(sql, engine);
  if (!tokenized.ok) return tokenized;
  const relations: Relation[] = [];
  const bare = defaultSchema ? { schema: defaultSchema.toLowerCase(), ctes: cteNames(tokenized.tokens) } : null;
  const error = walk(sql, tokenized.tokens, 0, tokenized.tokens.length, relations, bare);
  if (error) return fail(error);
  return { ok: true, tokens: tokenized.tokens, relations };
}

function walk(sql: string, tokens: Tok[], start: number, end: number, relations: Relation[], bare: Bare | null): string | null {
  let i = start;
  while (i < end) {
    const tok = tokens[i];
    if (tok.k === "punct" && tok.v === "(") {
      const close = matchParen(tokens, i, end);
      if (close < 0) return "Could not apply the row scope: there is an unclosed parenthesis.";
      const inner = walk(sql, tokens, i + 1, close, relations, bare);
      if (inner) return inner;
      i = close + 1;
      continue;
    }
    if (word(tok) === "from") {
      const next = readFrom(sql, tokens, i + 1, end, relations, bare);
      if (typeof next === "string") return next;
      i = next > i + 1 ? next : i + 1;
      continue;
    }
    i++;
  }
  return null;
}

function readFrom(
  sql: string,
  tokens: Tok[],
  start: number,
  end: number,
  relations: Relation[],
  bare: Bare | null,
): number | string {
  let i = start;
  let expect = true;
  let consumed = false;
  while (i < end) {
    const tok = tokens[i];
    if (tok.k === "punct" && tok.v === "(") {
      const close = matchParen(tokens, i, end);
      if (close < 0) return "Could not apply the row scope: there is an unclosed parenthesis.";
      const inner = walk(sql, tokens, i + 1, close, relations, bare);
      if (inner) return inner;
      if (expect) {
        const alias = readAlias(tokens, close + 1, end);
        if (typeof alias === "string") return alias;
        i = alias ? alias.index : close + 1;
        expect = false;
        consumed = true;
        continue;
      }
      i = close + 1;
      continue;
    }
    if (tok.k === "punct" && tok.v === ")") return i;
    if (tok.k === "punct" && tok.v === ",") {
      expect = true;
      i++;
      continue;
    }
    const joined = consumeJoin(tokens, i, end);
    if (joined > i) {
      i = joined;
      expect = true;
      continue;
    }
    if (expect) {
      if (word(tok) === "only") {
        return "Could not apply the row scope: FROM ONLY is not allowed.";
      }
      if (word(tok) === "lateral") {
        i++;
        continue;
      }
      if (isThreePartName(sql, tokens, i, end)) {
        // `EXTRACT(YEAR FROM schema.table.column)` ends at the closing paren.
        // A real FROM item of three parts is rejected so it cannot run unscoped.
        const next = tokens[i + 5] ?? tokens[end];
        const expression = !!next && next.k === "punct" && next.v === ")";
        if (expression && !consumed) return start;
        return "Could not apply the row scope: the table name has more than two parts.";
      }
      const named = schemaTable(sql, tokens, i, end);
      if (named) {
        const alias = readAlias(tokens, named.next, end);
        if (typeof alias === "string") return alias;
        relations.push({
          key: named.key,
          start: named.schema.start,
          end: alias ? alias.end : named.table.end,
          tableStart: named.table.start,
          tableEnd: named.table.end,
          aliasStart: alias ? alias.start : null,
          aliasEnd: alias ? alias.end : null,
        });
        i = alias ? alias.index : named.next;
        expect = false;
        consumed = true;
        continue;
      }
      if (isWord(tok) && !NOT_ALIAS.has(word(tok) ?? "")) {
        const skipped = skipPlainItem(sql, tokens, i, end, relations, bare);
        if (typeof skipped === "string") return skipped;
        i = skipped;
        expect = false;
        consumed = true;
        continue;
      }
      return start;
    }
    if (END_CLAUSE.has(word(tok) ?? "")) return i;
    i++;
  }
  return i;
}

function isThreePartName(sql: string, tokens: Tok[], index: number, end: number): boolean {
  const schema = tokens[index];
  const dot = tokens[index + 1];
  const table = tokens[index + 2];
  const dot2 = tokens[index + 3];
  const third = tokens[index + 4];
  return index + 4 < end &&
    isWord(schema) && isWord(table) && isWord(third) &&
    dot?.k === "punct" && dot.v === "." &&
    dot2?.k === "punct" && dot2.v === "." &&
    glued(sql, schema.end, dot.start) &&
    glued(sql, dot.end, table.start) &&
    glued(sql, table.end, dot2.start) &&
    glued(sql, dot2.end, third.start);
}

function schemaTable(
  sql: string,
  tokens: Tok[],
  index: number,
  end: number,
): { key: string; schema: WordTok; table: WordTok; next: number } | null {
  if (isThreePartName(sql, tokens, index, end)) return null;
  const schema = tokens[index];
  const dot = tokens[index + 1];
  const table = tokens[index + 2];
  if (!isWord(schema) || index + 2 >= end) return null;
  if (!dot || dot.k !== "punct" || dot.v !== "." || !isWord(table)) return null;
  if (!glued(sql, schema.end, dot.start) || !glued(sql, dot.end, table.start)) return null;
  return { key: tableKey(schema, table), schema, table, next: index + 3 };
}

function readAlias(
  tokens: Tok[],
  index: number,
  end: number,
): { index: number; start: number; end: number } | string | null {
  if (index >= end) return null;
  let cursor = index;
  if (word(tokens[cursor]) === "as") {
    cursor++;
    const alias = tokens[cursor];
    if (!isWord(alias) || cursor >= end) {
      return "Could not apply the row scope: the alias after AS is missing.";
    }
    return { index: cursor + 1, start: alias.start, end: alias.end };
  }
  const alias = tokens[cursor];
  if (!isWord(alias) || cursor >= end) return null;
  if (!alias.quoted && NOT_ALIAS.has(alias.v.toLowerCase())) return null;
  return { index: cursor + 1, start: alias.start, end: alias.end };
}

function skipPlainItem(
  sql: string,
  tokens: Tok[],
  index: number,
  end: number,
  relations: Relation[],
  bare: Bare | null,
): number | string {
  let cursor = index + 1;
  const item = tokens[index] as WordTok;
  const call = cursor < end && tokens[cursor].k === "punct" && tokens[cursor].v === "(";
  if (bare && !call && !bare.ctes.has(item.v.toLowerCase())) {
    const alias = readAlias(tokens, cursor, end);
    if (typeof alias === "string") return alias;
    relations.push({
      key: `${bare.schema}.${item.v}`.toLowerCase(),
      start: item.start,
      end: alias ? alias.end : item.end,
      tableStart: item.start,
      tableEnd: item.end,
      aliasStart: alias ? alias.start : null,
      aliasEnd: alias ? alias.end : null,
    });
    return alias ? alias.index : cursor;
  }
  if (call) {
    const close = matchParen(tokens, cursor, end);
    if (close < 0) return "Could not apply the row scope: there is an unclosed parenthesis.";
    const inner = walk(sql, tokens, cursor + 1, close, relations, bare);
    if (inner) return inner;
    cursor = close + 1;
  }
  const alias = readAlias(tokens, cursor, end);
  if (typeof alias === "string") return alias;
  return alias ? alias.index : cursor;
}

function consumeJoin(tokens: Tok[], index: number, end: number): number {
  const current = word(tokens[index]);
  if (!current || index >= end) return index;
  if (current === "join" || current === "straight_join") return index + 1;
  if (current === "cross" || current === "inner") {
    return word(tokens[index + 1]) === "join" ? index + 2 : index;
  }
  if (current === "left" || current === "right" || current === "full") {
    let cursor = index + 1;
    if (word(tokens[cursor]) === "outer") cursor++;
    return word(tokens[cursor]) === "join" ? cursor + 1 : index;
  }
  if (current === "natural") {
    let cursor = index + 1;
    const next = word(tokens[cursor]);
    if (next === "inner" || next === "left" || next === "right" || next === "full" || next === "cross") {
      cursor++;
      if (word(tokens[cursor]) === "outer") cursor++;
    }
    return word(tokens[cursor]) === "join" ? cursor + 1 : index;
  }
  return index;
}

function matchParen(tokens: Tok[], open: number, end: number): number {
  let depth = 0;
  for (let i = open; i < end; i++) {
    const tok = tokens[i];
    if (tok.k !== "punct") continue;
    if (tok.v === "(") depth++;
    else if (tok.v === ")") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function tokenize(
  sql: string,
  engine: ScopeEngine,
): { ok: true; tokens: Tok[] } | Failure {
  const tokens: Tok[] = [];
  let i = 0;
  const mysql = engine === "mysql" || engine === "mariadb";
  while (i < sql.length) {
    const ch = sql[i];
    if (ch === " " || ch === "\n" || ch === "\r" || ch === "\t" || ch === "\f") {
      i++;
      continue;
    }
    if (ch === "-" && sql[i + 1] === "-") {
      i = skipLineComment(sql, i);
      continue;
    }
    if (mysql && ch === "#") {
      i = skipLineComment(sql, i);
      continue;
    }
    if (ch === "/" && sql[i + 1] === "*") {
      const close = sql.indexOf("*/", i + 2);
      if (close < 0) return fail("Could not apply the row scope: there is an unclosed comment.");
      i = close + 2;
      continue;
    }
    if (ch === "'") {
      const next = skipStandardString(sql, i, mysql);
      if (next === -2) return fail("Could not apply the row scope: a backslash inside a string is not allowed.");
      if (next < 0) return fail("Could not apply the row scope: there is an unclosed string.");
      i = next;
      continue;
    }
    if (!mysql && (sql[i] === "E" || sql[i] === "e") && sql[i + 1] === "'") {
      const next = skipEscapeString(sql, i + 2);
      if (next < 0) return fail("Could not apply the row scope: there is an unclosed string.");
      i = next;
      continue;
    }
    if (ch === "$") {
      const next = skipDollarString(sql, i);
      if (next < 0) return fail("Could not apply the row scope: there is an unclosed dollar-quoted literal.");
      i = next;
      continue;
    }
    if (ch === '"') {
      const parsed = readQuoted(sql, i, '"');
      if (!parsed) return fail("Could not apply the row scope: there is an unclosed identifier.");
      tokens.push({ k: "word", v: parsed.value, quoted: true, start: i, end: parsed.next });
      i = parsed.next;
      continue;
    }
    if (ch === "`") {
      const parsed = readQuoted(sql, i, "`");
      if (!parsed) return fail("Could not apply the row scope: there is an unclosed identifier.");
      tokens.push({ k: "word", v: parsed.value, quoted: true, start: i, end: parsed.next });
      i = parsed.next;
      continue;
    }
    if (ch === "[") {
      const parsed = readBracket(sql, i);
      if (!parsed) return fail("Could not apply the row scope: there is an unclosed identifier.");
      tokens.push({ k: "word", v: parsed.value, quoted: true, start: i, end: parsed.next });
      i = parsed.next;
      continue;
    }
    if (/[0-9]/.test(ch) || (ch === "." && /[0-9]/.test(sql[i + 1] ?? ""))) {
      i++;
      while (i < sql.length && /[0-9.]/.test(sql[i])) i++;
      if (sql[i] === "e" || sql[i] === "E") {
        i++;
        if (sql[i] === "+" || sql[i] === "-") i++;
        while (i < sql.length && /[0-9]/.test(sql[i])) i++;
      }
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      i++;
      while (i < sql.length && /[A-Za-z0-9_$]/.test(sql[i])) i++;
      if (!mysql && (sql[start] === "E" || sql[start] === "e") && sql[i] === "'" && i === start + 1) {
        const next = skipEscapeString(sql, i + 1);
        if (next < 0) return fail("Could not apply the row scope: there is an unclosed string.");
        i = next;
        continue;
      }
      tokens.push({ k: "word", v: sql.slice(start, i), quoted: false, start, end: i });
      continue;
    }
    if (ch === "." || ch === "(" || ch === ")" || ch === ",") {
      tokens.push({ k: "punct", v: ch, start: i, end: i + 1 });
      i++;
      continue;
    }
    i++;
  }
  return { ok: true, tokens };
}

/** End of a '...' string, -1 when it is not closed, -2 for a MySQL backslash (its meaning depends on sql_mode). */
function skipStandardString(sql: string, start: number, mysql: boolean): number {
  let i = start + 1;
  while (i < sql.length) {
    if (mysql && sql[i] === "\\") return -2;
    if (sql[i] === "'" && sql[i + 1] === "'") {
      i += 2;
      continue;
    }
    if (sql[i] === "'") return i + 1;
    i++;
  }
  return -1;
}

function skipEscapeString(sql: string, start: number): number {
  let i = start;
  while (i < sql.length) {
    if (sql[i] === "\\" && i + 1 < sql.length) {
      i += 2;
      continue;
    }
    if (sql[i] === "'" && sql[i + 1] === "'") {
      i += 2;
      continue;
    }
    if (sql[i] === "'") return i + 1;
    i++;
  }
  return -1;
}

function skipDollarString(sql: string, start: number): number {
  const match = /^\$([A-Za-z0-9_]*)\$/.exec(sql.slice(start));
  if (!match) return -1;
  const closer = `$${match[1]}$`;
  const end = sql.indexOf(closer, start + closer.length);
  if (end < 0) return -1;
  return end + closer.length;
}

function readBracket(sql: string, start: number): { value: string; next: number } | null {
  let i = start + 1;
  let value = "";
  while (i < sql.length) {
    if (sql[i] === "]" && sql[i + 1] === "]") {
      value += "]";
      i += 2;
      continue;
    }
    if (sql[i] === "]") {
      if (!value) return null;
      return { value, next: i + 1 };
    }
    value += sql[i];
    i++;
  }
  return null;
}

function readQuoted(
  sql: string,
  start: number,
  quote: '"' | "`",
): { value: string; next: number } | null {
  let i = start + 1;
  let value = "";
  while (i < sql.length) {
    if (sql[i] === quote && sql[i + 1] === quote) {
      value += quote;
      i += 2;
      continue;
    }
    if (sql[i] === quote) {
      if (!value) return null;
      return { value, next: i + 1 };
    }
    value += sql[i];
    i++;
  }
  return null;
}
