// Deterministic SELECT allowlist. A query is accepted only when every base
// table and every column reference belongs to the chosen route. Anything that
// is not a single read is rejected before it can reach the user's database.

import { skipLineComment } from "../sql/line-comment.ts";

export type GuardTable = {
  name: string;
  columns: string[];
};

export type GuardRoute = {
  label: string;
  tables: GuardTable[];
};

export type GuardResult =
  | { ok: true; sql: string }
  | { ok: false; reason: string };

type Part = { v: string; quoted: boolean; key: string };

type Tok =
  | { t: "id"; v: string; quoted: boolean }
  | { t: "punct"; v: string }
  | { t: "str" }
  | { t: "num" }
  | { t: "star" };

type Binding = {
  keys: Set<string>;
  columns: ColumnSet;
};

type ColumnSet = {
  has: (name: string, quoted: boolean) => boolean;
};

const FORBIDDEN = new Set([
  "insert", "update", "delete", "drop", "alter", "create", "truncate",
  "grant", "revoke", "copy", "call", "execute", "vacuum", "merge", "lock",
  "into", "returning", "prepare", "deallocate", "listen", "notify",
  "unlisten", "load", "discard", "cluster", "reindex", "refresh", "comment",
  "security", "import", "export", "analyze", "perform", "do", "set", "reset",
  "show", "declare", "begin", "commit", "rollback", "savepoint", "explain",
  "checkpoint", "reassign", "attach", "detach", "copy",
]);

const FUNCTIONS = new Set([
  "count", "sum", "avg", "min", "max", "array_agg", "string_agg", "bool_and",
  "bool_or", "json_agg", "jsonb_agg", "json_object_agg", "jsonb_object_agg",
  "coalesce", "nullif", "greatest", "least", "lower", "upper", "trim", "btrim",
  "ltrim", "rtrim", "length", "char_length", "character_length", "substring",
  "substr", "replace", "split_part", "concat", "concat_ws", "abs", "round",
  "ceil", "ceiling", "floor", "trunc", "date_trunc", "date_part", "extract",
  "to_char", "to_date", "to_timestamp", "now", "current_date",
  "current_timestamp", "current_time", "localtimestamp", "localtime", "cast",
  "row_number", "rank", "dense_rank", "lag", "lead", "first_value",
  "last_value", "json_build_object", "jsonb_build_object", "json_build_array",
  "jsonb_build_array", "unnest", "position",
]);

const CLAUSE = new Set([
  "from", "where", "group", "having", "window", "order", "limit", "offset",
  "fetch", "union", "intersect", "except", "join", "on", "using", "inner",
  "left", "right", "full", "cross", "natural", "outer", "select", "with",
]);

const VALUE_WORDS = new Set([
  "true", "false", "null", "current_date", "current_timestamp", "current_time",
  "localtimestamp", "localtime",
]);

class GuardError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GuardError";
  }
}

function columnSet(names: string[]): ColumnSet {
  const exact = new Set(names);
  const lower = new Set(names.map((name) => name.toLowerCase()));
  return {
    has(name: string, quoted: boolean) {
      return quoted ? exact.has(name) : lower.has(name.toLowerCase());
    },
  };
}

function tokenize(input: string): Tok[] {
  const tokens: Tok[] = [];
  let i = 0;
  const s = input;

  while (i < s.length) {
    const ch = s[i];
    if (ch === " " || ch === "\n" || ch === "\r" || ch === "\t" || ch === "\f") {
      i++;
      continue;
    }
    if (ch === "-" && s[i + 1] === "-") {
      i = skipLineComment(s, i);
      continue;
    }
    if (ch === "/" && s[i + 1] === "*") {
      const end = s.indexOf("*/", i + 2);
      if (end < 0) throw new GuardError("There is an unclosed comment.");
      i = end + 2;
      continue;
    }
    if (ch === "'") {
      i++;
      while (i < s.length) {
        if (s[i] === "'" && s[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (s[i] === "'") {
          i++;
          break;
        }
        i++;
      }
      tokens.push({ t: "str" });
      continue;
    }
    if (ch === "$") {
      const match = /^\$([A-Za-z0-9_]*)\$/.exec(s.slice(i));
      if (!match) throw new GuardError("There is a dollar-quoted literal that cannot be validated.");
      const closer = `$${match[1]}$`;
      const end = s.indexOf(closer, i + closer.length);
      if (end < 0) throw new GuardError("There is an unclosed dollar-quoted literal.");
      i = end + closer.length;
      tokens.push({ t: "str" });
      continue;
    }
    if (ch === '"') {
      i++;
      let v = "";
      while (i < s.length) {
        if (s[i] === '"' && s[i + 1] === '"') {
          v += '"';
          i += 2;
          continue;
        }
        if (s[i] === '"') {
          i++;
          break;
        }
        v += s[i];
        i++;
      }
      if (!v) throw new GuardError("There is an empty quoted identifier.");
      tokens.push({ t: "id", v, quoted: true });
      continue;
    }
    if (/[0-9]/.test(ch) || (ch === "." && /[0-9]/.test(s[i + 1] ?? ""))) {
      let j = i + 1;
      while (j < s.length && /[0-9.]/.test(s[j])) j++;
      if (s[j] === "e" || s[j] === "E") {
        j++;
        if (s[j] === "+" || s[j] === "-") j++;
        while (j < s.length && /[0-9]/.test(s[j])) j++;
      }
      tokens.push({ t: "num" });
      i = j;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < s.length && /[A-Za-z0-9_$]/.test(s[j])) j++;
      const word = s.slice(i, j);
      if ((word === "E" || word === "e" || word === "U" || word === "u") && s[j] === "&") {
        throw new GuardError("Escape string literals are not allowed.");
      }
      if ((word === "E" || word === "e") && s[j] === "'") {
        i = j + 1;
        while (i < s.length) {
          if (s[i] === "\\" && i + 1 < s.length) {
            i += 2;
            continue;
          }
          if (s[i] === "'" && s[i + 1] === "'") {
            i += 2;
            continue;
          }
          if (s[i] === "'") {
            i++;
            break;
          }
          i++;
        }
        tokens.push({ t: "str" });
        continue;
      }
      tokens.push({ t: "id", v: word, quoted: false });
      i = j;
      continue;
    }

    const two = s.slice(i, i + 3);
    if (two === "->>") {
      tokens.push({ t: "punct", v: "->>" });
      i += 3;
      continue;
    }
    const pair = s.slice(i, i + 2);
    if (["->", "::", "||", "<=", ">=", "<>", "!="].includes(pair)) {
      tokens.push({ t: "punct", v: pair });
      i += 2;
      continue;
    }
    if (ch === "*") {
      tokens.push({ t: "star" });
      i++;
      continue;
    }
    if ("()[],.+-/%=<>^;".includes(ch)) {
      tokens.push({ t: "punct", v: ch });
      i++;
      continue;
    }
    throw new GuardError(`The query contains a character that is not allowed (${ch}).`);
  }

  return tokens;
}

class Parser {
  private i = 0;
  private baseCount = 0;
  private bucket: Part[][] | null = null;
  private allowAlias = false;
  private readonly scopes: Binding[][] = [];
  private readonly aliasScopes: Set<string>[] = [];
  private readonly cteStack: Map<string, ColumnSet>[] = [];

  private readonly toks: Tok[];
  private readonly label: string;
  private readonly allow: Map<string, ColumnSet>;

  constructor(toks: Tok[], label: string, allow: Map<string, ColumnSet>) {
    this.toks = toks;
    this.label = label;
    this.allow = allow;
  }

  parse(): void {
    this.precheck();
    this.parseQuery();
    if (this.peek()?.t === "punct" && this.peekPunct() === ";") this.i++;
    if (this.i < this.toks.length) {
      throw new GuardError("The query may contain only one SELECT.");
    }
    if (this.baseCount < 1) {
      throw new GuardError(`The query reads no table of route "${this.label}".`);
    }
  }

  private precheck() {
    for (let n = 0; n < this.toks.length; n++) {
      const tok = this.toks[n];
      if (tok.t !== "id" || tok.quoted) continue;
      const word = tok.v.toLowerCase();
      if (FORBIDDEN.has(word)) {
        throw new GuardError(`"${word.toUpperCase()}" is not allowed. Only a read-only SELECT is accepted.`);
      }
      if (word === "for") {
        const next = this.toks[n + 1];
        const follow = next?.t === "id" && !next.quoted ? next.v.toLowerCase() : "";
        if (follow === "update" || follow === "share" || follow === "key" || follow === "no") {
          throw new GuardError("FOR UPDATE and FOR SHARE are not allowed.");
        }
      }
    }
  }

  private parseQuery(): string[] {
    if (this.peekWord("with")) return this.parseWith();
    if (this.peekPunct() === "(") {
      this.eatPunct("(");
      const outputs = this.parseQuery();
      this.eatPunct(")");
      return outputs;
    }
    const outputs = this.parseSelect();
    if (this.peekWord("union") || this.peekWord("intersect") || this.peekWord("except")) {
      this.i++;
      if (this.peekWord("all") || this.peekWord("distinct")) this.i++;
      this.parseQuery();
    }
    return outputs;
  }

  private parseWith(): string[] {
    this.eatWord("with");
    if (this.peekWord("recursive")) this.i++;
    const local = new Map<string, ColumnSet>();
    this.cteStack.push(local);
    try {
      do {
        const name = this.eatIdent();
        let declared: string[] | null = null;
        if (this.peekPunct() === "(") declared = this.parseIdentList();
        this.eatWord("as");
        if (this.peekWord("not")) this.i++;
        if (this.peekWord("materialized")) this.i++;
        this.eatPunct("(");
        const outputs = this.parseQuery();
        this.eatPunct(")");
        const names = declared ?? outputs;
        local.set(name.key, columnSet(names));
      } while (this.eatPunctBool(","));
      return this.parseSelect();
    } finally {
      this.cteStack.pop();
    }
  }

  private parseSelect(): string[] {
    this.eatWord("select");
    if (this.peekWord("distinct")) {
      this.i++;
      if (this.peekWord("on")) {
        this.i++;
        this.eatPunct("(");
        this.parseExprList();
        this.eatPunct(")");
      }
    } else if (this.peekWord("all")) {
      this.i++;
    }

    const mine: Part[][] = [];
    const previous = this.bucket;
    this.bucket = mine;
    const outputs = this.parseSelectList();
    this.bucket = previous;

    const bindings: Binding[] = [];
    this.scopes.push(bindings);
    this.aliasScopes.push(new Set(outputs));
    try {
      if (this.peekWord("from")) this.parseFromInto(bindings);
      for (const parts of mine) this.resolve(parts, false);
      this.parseTail();
      return outputs;
    } finally {
      this.scopes.pop();
      this.aliasScopes.pop();
    }
  }

  private parseSelectList(): string[] {
    const outputs: string[] = [];
    do {
      const start = this.i;
      const hinted = this.peek()?.t === "id" ? this.peekIdentKey() : null;
      this.parseExpr();
      if (this.i === start) throw new GuardError("The SELECT list is empty.");
      let alias = this.optionalAlias();
      if (!alias && hinted && this.wasSingleIdent(start)) alias = hinted;
      outputs.push(alias ?? `col_${outputs.length + 1}`);
    } while (this.eatPunctBool(","));
    return outputs;
  }

  private wasSingleIdent(start: number): boolean {
    return this.i === start + 1 && this.toks[start]?.t === "id";
  }

  private peekIdentKey(): string | null {
    const tok = this.peek();
    if (!tok || tok.t !== "id") return null;
    return tok.quoted ? tok.v : tok.v.toLowerCase();
  }

  private parseTail() {
    const seen = new Set<string>();
    while (true) {
      const word = this.peekWordValue();
      if (!word || seen.has(word)) break;
      if (word === "where") {
        seen.add(word);
        this.i++;
        this.parseExpr();
      } else if (word === "group") {
        seen.add(word);
        this.i++;
        this.eatWord("by");
        this.parseExprList(true);
      } else if (word === "having") {
        seen.add(word);
        this.i++;
        const prev = this.allowAlias;
        this.allowAlias = true;
        this.parseExpr();
        this.allowAlias = prev;
      } else if (word === "window") {
        throw new GuardError("Define the window inside OVER (...), without a WINDOW clause.");
      } else if (word === "order") {
        seen.add(word);
        this.i++;
        this.eatWord("by");
        this.parseOrderList();
      } else if (word === "limit") {
        seen.add(word);
        this.i++;
        this.parseExpr();
      } else if (word === "offset") {
        seen.add(word);
        this.i++;
        this.parseExpr();
        if (this.peekWord("row") || this.peekWord("rows")) this.i++;
      } else if (word === "fetch") {
        seen.add(word);
        this.i++;
        if (this.peekWord("first") || this.peekWord("next")) this.i++;
        this.parseExpr();
        if (this.peekWord("row") || this.peekWord("rows")) this.i++;
        if (this.peekWord("only") || this.peekWord("with")) {
          if (this.peekWord("with")) {
            this.i++;
            this.eatWord("ties");
          } else this.i++;
        }
      } else break;
    }
  }

  private parseOrderList() {
    do {
      const prev = this.allowAlias;
      this.allowAlias = true;
      this.parseExpr();
      this.allowAlias = prev;
      if (this.peekWord("asc") || this.peekWord("desc")) this.i++;
      if (this.peekWord("nulls")) {
        this.i++;
        if (this.peekWord("first") || this.peekWord("last")) this.i++;
      }
    } while (this.eatPunctBool(","));
  }

  private parseFromInto(bindings: Binding[]) {
    this.eatWord("from");
    bindings.push(this.parseFromItem());
    while (true) {
      if (this.eatPunctBool(",")) {
        bindings.push(this.parseFromItem());
        continue;
      }
      if (!this.isJoinStart()) break;
      const cross = this.eatJoin();
      bindings.push(this.parseFromItem());
      if (this.peekWord("on")) {
        this.i++;
        this.parseExpr();
      } else if (this.peekWord("using")) {
        this.parseUsing(bindings);
      } else if (!cross) {
        throw new GuardError("Every JOIN needs ON or USING with route columns only.");
      }
    }
  }

  private isJoinStart(): boolean {
    const word = this.peekWordValue();
    return word === "join" || word === "inner" || word === "left" || word === "right" ||
      word === "full" || word === "cross" || word === "natural";
  }

  private eatJoin(): boolean {
    if (this.peekWord("natural")) {
      throw new GuardError("NATURAL JOIN is not allowed. Write the ON clause with route columns.");
    }
    let cross = false;
    if (this.peekWord("cross")) {
      cross = true;
      this.i++;
    } else if (
      this.peekWord("inner") || this.peekWord("left") || this.peekWord("right") || this.peekWord("full")
    ) {
      this.i++;
      if (this.peekWord("outer")) this.i++;
    }
    this.eatWord("join");
    return cross;
  }

  private parseUsing(bindings: Binding[]) {
    this.eatWord("using");
    this.eatPunct("(");
    do {
      const col = this.eatIdent();
      const holders = bindings.filter((binding) => binding.columns.has(col.key, col.quoted));
      if (holders.length < 2) {
        throw new GuardError(
          `USING (${col.key}) needs that column to be allowed in both tables of route "${this.label}".`,
        );
      }
    } while (this.eatPunctBool(","));
    this.eatPunct(")");
  }

  private parseFromItem(): Binding {
    if (this.peekWord("only")) {
      throw new GuardError("ONLY is not allowed. Name the route table as schema.table.");
    }
    if (this.peekWord("lateral")) this.i++;
    if (this.peekPunct() === "(") {
      this.eatPunct("(");
      const outputs = this.parseQuery();
      this.eatPunct(")");
      const alias = this.optionalAlias();
      if (!alias) throw new GuardError("A subquery in FROM needs an alias.");
      return { keys: new Set([alias]), columns: columnSet(outputs) };
    }

    const parts = this.readName();
    if (parts.length === 1) {
      const cte = this.findCte(parts[0].key);
      if (!cte) {
        throw new GuardError(
          `"${parts[0].v}" is not a table of route "${this.label}". Qualify it as schema.table.`,
        );
      }
      const alias = this.optionalAlias() ?? parts[0].key;
      return { keys: new Set([alias, parts[0].key]), columns: cte };
    }
    if (parts.length !== 2) {
      throw new GuardError("Write tables as schema.table, with the columns the route allows.");
    }
    const schema = parts[0].key;
    const table = parts[1].key;
    const exact = `${parts[0].quoted ? parts[0].v : schema}.${parts[1].quoted ? parts[1].v : table}`;
    const columns = this.allow.get(exact) ?? this.allow.get(exact.toLowerCase());
    if (!columns) {
      throw new GuardError(`Table "${exact}" is not in route "${this.label}".`);
    }
    this.baseCount++;
    const alias = this.optionalAlias() ?? table;
    return {
      keys: new Set([alias, table, exact.toLowerCase()]),
      columns,
    };
  }

  private findCte(name: string): ColumnSet | null {
    for (let n = this.cteStack.length - 1; n >= 0; n--) {
      const found = this.cteStack[n].get(name);
      if (found) return found;
    }
    return null;
  }

  private optionalAlias(): string | null {
    if (this.peekWord("as")) {
      this.i++;
      return this.eatIdent().key;
    }
    if (this.peek()?.t === "id" && !CLAUSE.has(this.peekWordValue() ?? "")) {
      return this.eatIdent().key;
    }
    return null;
  }

  private parseExprList(allowAlias = false) {
    const prev = this.allowAlias;
    this.allowAlias = allowAlias;
    do this.parseExpr();
    while (this.eatPunctBool(","));
    this.allowAlias = prev;
  }

  private parseExpr() {
    const start = this.i;
    this.parseOr();
    if (this.i === start) throw new GuardError("The query is incomplete.");
  }

  private parseOr() {
    this.parseAnd();
    while (this.eatWordBool("or")) this.parseAnd();
  }

  private parseAnd() {
    this.parseNot();
    while (this.eatWordBool("and")) this.parseNot();
  }

  private parseNot() {
    if (this.eatWordBool("not")) {
      this.parseNot();
      return;
    }
    this.parsePred();
  }

  private parsePred() {
    this.parseAdd();
    while (true) {
      const negated = this.peekWord("not") &&
        ["in", "like", "ilike", "between", "similar"].includes(this.wordAfter(1) ?? "");
      if (negated) this.i++;
      if (this.eatWordBool("between")) {
        this.parseAdd();
        this.eatWord("and");
        this.parseAdd();
        continue;
      }
      if (this.eatWordBool("like") || this.eatWordBool("ilike")) {
        this.parseAdd();
        if (this.eatWordBool("escape")) this.parseAdd();
        continue;
      }
      if (this.eatWordBool("similar")) {
        this.eatWord("to");
        this.parseAdd();
        continue;
      }
      if (this.eatWordBool("in")) {
        this.parseIn();
        continue;
      }
      if (this.eatWordBool("is")) {
        if (this.eatWordBool("not")) {
          /* optional */
        }
        if (this.eatWordBool("distinct")) {
          this.eatWord("from");
          this.parseAdd();
        } else if (
          this.peekWord("null") || this.peekWord("true") || this.peekWord("false") || this.peekWord("unknown")
        ) {
          this.i++;
        } else throw new GuardError("IS can only test NULL or a boolean.");
        continue;
      }
      const op = this.peekPunct();
      if (op && ["=", "<>", "!=", "<", ">", "<=", ">="].includes(op)) {
        this.i++;
        this.parseAdd();
        continue;
      }
      if (negated) throw new GuardError("NOT is in a position that cannot be validated.");
      break;
    }
  }

  private parseIn() {
    this.eatPunct("(");
    if (this.peekWord("select") || this.peekWord("with")) this.parseQuery();
    else this.parseExprList();
    this.eatPunct(")");
  }

  private parseAdd() {
    this.parseMul();
    while (this.peekPunct() === "+" || this.peekPunct() === "-" || this.peekPunct() === "||") {
      this.i++;
      this.parseMul();
    }
  }

  private parseMul() {
    this.parseUnary();
    while (this.peekPunct() === "*" || this.peek()?.t === "star" || this.peekPunct() === "/" || this.peekPunct() === "%") {
      this.i++;
      this.parseUnary();
    }
  }

  private parseUnary() {
    if (this.peekPunct() === "+" || this.peekPunct() === "-") {
      this.i++;
      this.parseUnary();
      return;
    }
    this.parsePrimary();
  }

  private parsePrimary() {
    if (this.peek()?.t === "str" || this.peek()?.t === "num") {
      this.i++;
      this.postfix();
      return;
    }
    if (this.peek()?.t === "star") {
      throw new GuardError(
        `SELECT * is not allowed in route "${this.label}". Name only allowed columns.`,
      );
    }
    if (this.peekPunct() === "(") {
      this.eatPunct("(");
      if (this.peekWord("select") || this.peekWord("with")) this.parseQuery();
      else this.parseExpr();
      this.eatPunct(")");
      this.postfix();
      return;
    }
    if (this.peek()?.t !== "id") throw new GuardError("The query has an expression that cannot be validated.");

    const word = this.peekWordValue() ?? "";
    if (word === "case") return this.parseCase();
    if (word === "exists") {
      this.i++;
      this.eatPunct("(");
      this.parseQuery();
      this.eatPunct(")");
      return;
    }
    if (word === "cast") return this.parseCast();
    if (word === "extract") return this.parseExtract();
    if (word === "interval" || word === "timestamp" || word === "timestamptz" || word === "date" || word === "time") {
      this.i++;
      if (this.peek()?.t === "str") this.i++;
      if (this.peekWord("with") || this.peekWord("without")) this.parseTimeZoneSuffix();
      this.postfix();
      return;
    }
    if (VALUE_WORDS.has(word)) {
      this.i++;
      this.postfix();
      return;
    }

    const parts = this.readName();
    if (this.peekPunct() === "(") {
      if (parts.length !== 1 || parts[0].quoted) {
        throw new GuardError("Only SQL functions from the allowed list may be called, without a schema.");
      }
      const fn = parts[0].key;
      if (!FUNCTIONS.has(fn)) {
        throw new GuardError(`Function "${fn}" is not allowed. Use only read functions from the list.`);
      }
      this.parseCall(fn);
      this.postfix();
      return;
    }
    this.note(parts);
    this.postfix();
  }

  private parseCall(fn: string) {
    this.eatPunct("(");
    if (this.peekPunct() === ")") {
      this.i++;
      this.parseFilterOver();
      return;
    }
    if (fn === "count" && this.peek()?.t === "star") {
      this.i++;
      this.eatPunct(")");
      this.parseFilterOver();
      return;
    }
    if (this.peekWord("distinct")) this.i++;
    if (fn === "substring" || fn === "trim" || fn === "position" || fn === "overlay") {
      this.parseSpecialCall(fn);
    } else {
      this.parseExprList();
    }
    this.eatPunct(")");
    this.parseFilterOver();
  }

  private parseSpecialCall(fn: string) {
    if (fn === "trim" && (this.peekWord("both") || this.peekWord("leading") || this.peekWord("trailing"))) {
      this.i++;
    }
    this.parseExpr();
    if (fn === "position") {
      this.eatWord("in");
      this.parseExpr();
      return;
    }
    if ((fn === "substring" || fn === "trim") && this.peekWord("from")) {
      this.i++;
      this.parseExpr();
      if (fn === "substring" && this.peekWord("for")) {
        this.i++;
        this.parseExpr();
      }
    }
  }

  private parseFilterOver() {
    if (this.peekWord("filter")) {
      this.i++;
      this.eatPunct("(");
      this.eatWord("where");
      this.parseExpr();
      this.eatPunct(")");
    }
    if (this.peekWord("over")) {
      this.i++;
      this.eatPunct("(");
      if (this.peekWord("partition")) {
        this.i++;
        this.eatWord("by");
        this.parseExprList();
      }
      if (this.peekWord("order")) {
        this.i++;
        this.eatWord("by");
        this.parseOrderList();
      }
      this.eatPunct(")");
    }
  }

  private parseCast() {
    this.eatWord("cast");
    this.eatPunct("(");
    this.parseExpr();
    this.eatWord("as");
    this.parseTypeName();
    this.eatPunct(")");
    this.postfix();
  }

  private parseExtract() {
    this.eatWord("extract");
    this.eatPunct("(");
    this.eatIdent();
    this.eatWord("from");
    this.parseExpr();
    this.eatPunct(")");
    this.postfix();
  }

  private parseCase() {
    this.eatWord("case");
    if (!this.peekWord("when")) this.parseExpr();
    let arms = 0;
    while (this.eatWordBool("when")) {
      this.parseExpr();
      this.eatWord("then");
      this.parseExpr();
      arms++;
    }
    if (arms === 0) throw new GuardError("CASE necesita al menos un WHEN.");
    if (this.eatWordBool("else")) this.parseExpr();
    this.eatWord("end");
    this.postfix();
  }

  private parseTypeName() {
    if (this.peek()?.t !== "id") throw new GuardError("The CAST data type is not valid.");
    this.i++;
    if (this.peekWord("varying") || this.peekWord("precision") || this.peekWord("zone")) this.i++;
    if (this.peekPunct() === "(") {
      let depth = 0;
      do {
        if (this.peekPunct() === "(") depth++;
        if (this.peekPunct() === ")") depth--;
        this.i++;
      } while (depth > 0 && this.i < this.toks.length);
    }
    while (this.peekPunct() === "[") {
      this.eatPunct("[");
      if (this.peek()?.t === "num") this.i++;
      this.eatPunct("]");
    }
    if (this.peekWord("with") || this.peekWord("without")) this.parseTimeZoneSuffix();
  }

  private parseTimeZoneSuffix() {
    this.i++;
    this.eatWord("time");
    this.eatWord("zone");
  }

  private postfix() {
    while (true) {
      if (this.peekPunct() === "::") {
        this.i++;
        this.parseTypeName();
        continue;
      }
      if (this.peekPunct() === "->" || this.peekPunct() === "->>") {
        this.i++;
        if (this.peek()?.t === "str") this.i++;
        else this.eatIdent();
        continue;
      }
      if (this.peekPunct() === "[") {
        this.eatPunct("[");
        this.parseExpr();
        this.eatPunct("]");
        continue;
      }
      if (this.peekWord("at") && this.wordAfter(1) === "time") {
        this.i++;
        this.eatWord("time");
        this.eatWord("zone");
        this.parseExpr();
        continue;
      }
      break;
    }
  }

  private note(parts: Part[]) {
    if (this.bucket) this.bucket.push(parts);
    else this.resolve(parts, this.allowAlias);
  }

  private resolve(parts: Part[], allowAlias: boolean) {
    if (parts.length === 1) {
      const part = parts[0];
      if (allowAlias && this.aliasScopes.some((scope) => scope.has(part.key))) return;
      for (let s = this.scopes.length - 1; s >= 0; s--) {
        const hits = this.scopes[s].filter((binding) => binding.columns.has(part.key, part.quoted));
        if (hits.length === 1) return;
        if (hits.length > 1) {
          throw new GuardError(
            `Column "${part.v}" is ambiguous in route "${this.label}". Qualify it with the table alias.`,
          );
        }
      }
      throw new GuardError(`Column "${part.v}" is not allowed in route "${this.label}".`);
    }

    if (parts.length === 2) {
      const binding = this.bindingByKey(parts[0]);
      if (!binding.columns.has(parts[1].key, parts[1].quoted)) {
        throw new GuardError(
          `Column "${parts[0].v}.${parts[1].v}" is not allowed in route "${this.label}".`,
        );
      }
      return;
    }

    if (parts.length === 3) {
      const key = `${parts[0].key}.${parts[1].key}`;
      const binding = this.bindingByKey({ v: key, quoted: false, key });
      if (!binding.columns.has(parts[2].key, parts[2].quoted)) {
        throw new GuardError(
          `Column "${parts[0].v}.${parts[1].v}.${parts[2].v}" is not allowed in route "${this.label}".`,
        );
      }
      return;
    }

    throw new GuardError("The column reference has more levels than allowed.");
  }

  private bindingByKey(part: Part): Binding {
    for (let s = this.scopes.length - 1; s >= 0; s--) {
      const hits = this.scopes[s].filter((binding) => binding.keys.has(part.key));
      if (hits.length === 1) return hits[0];
      if (hits.length > 1) {
        throw new GuardError(`Alias "${part.v}" is ambiguous. Use a different alias for each table.`);
      }
    }
    throw new GuardError(`"${part.v}" is not a table or alias of route "${this.label}".`);
  }

  private readName(): Part[] {
    const parts = [this.eatIdent()];
    while (this.peekPunct() === "." && this.toks[this.i + 1]?.t === "id") {
      this.i++;
      parts.push(this.eatIdent());
    }
    if (this.peekPunct() === "." && this.toks[this.i + 1]?.t === "star") {
      throw new GuardError(
        `table.* is not allowed in route "${this.label}". Name only allowed columns.`,
      );
    }
    return parts;
  }

  private parseIdentList(): string[] {
    this.eatPunct("(");
    const names: string[] = [];
    do names.push(this.eatIdent().key);
    while (this.eatPunctBool(","));
    this.eatPunct(")");
    return names;
  }

  private eatIdent(): Part {
    const tok = this.peek();
    if (!tok || tok.t !== "id") throw new GuardError("A table or column name is missing.");
    this.i++;
    const key = tok.quoted ? tok.v : tok.v.toLowerCase();
    return { v: tok.v, quoted: tok.quoted, key };
  }

  private peek(): Tok | undefined {
    return this.toks[this.i];
  }

  private peekPunct(): string | null {
    const tok = this.peek();
    return tok?.t === "punct" ? tok.v : null;
  }

  private peekWord(word: string): boolean {
    return this.peekWordValue() === word;
  }

  private peekWordValue(): string | null {
    const tok = this.peek();
    if (!tok || tok.t !== "id" || tok.quoted) return null;
    return tok.v.toLowerCase();
  }

  private wordAfter(offset: number): string | null {
    const tok = this.toks[this.i + offset];
    if (!tok || tok.t !== "id" || tok.quoted) return null;
    return tok.v.toLowerCase();
  }

  private eatWord(word: string) {
    if (!this.eatWordBool(word)) {
      throw new GuardError(`The query does not have the shape of a SELECT (expected ${word.toUpperCase()}).`);
    }
  }

  private eatWordBool(word: string): boolean {
    if (!this.peekWord(word)) return false;
    this.i++;
    return true;
  }

  private eatPunct(value: string) {
    if (!this.eatPunctBool(value)) {
      throw new GuardError("The query has unclosed parentheses or symbols.");
    }
  }

  private eatPunctBool(value: string): boolean {
    if (this.peekPunct() !== value) return false;
    this.i++;
    return true;
  }
}

export function validateRetrieveSql(sql: string, route: GuardRoute): GuardResult {
  const trimmed = sql.trim().replace(/;+\s*$/u, "").trim();
  if (!trimmed) return { ok: false, reason: "The SQL is empty." };
  if (trimmed.length > 8000) {
    return { ok: false, reason: "The SQL is longer than 8000 characters." };
  }

  const allow = new Map<string, ColumnSet>();
  for (const table of route.tables) {
    const name = table.name.trim();
    if (!name) continue;
    const columns = columnSet(table.columns);
    allow.set(name, columns);
    allow.set(name.toLowerCase(), columns);
  }

  try {
    const tokens = tokenize(trimmed);
    if (tokens.length === 0) return { ok: false, reason: "The SQL is empty." };
    new Parser(tokens, route.label || "unnamed", allow).parse();
    return { ok: true, sql: trimmed };
  } catch (error) {
    const reason = error instanceof Error
      ? error.message
      : "The query could not be validated.";
    return { ok: false, reason };
  }
}
