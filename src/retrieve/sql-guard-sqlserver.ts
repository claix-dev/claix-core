// Deterministic SELECT allowlist for SQL Server. Same contract as sql-guard.ts: a query
// is accepted only when every base table and every column reference belongs to the chosen
// route. Anything T-SQL could read differently from this tokenizer is rejected outright:
// comments, backslash escapes, double quotes, backticks, @variables, EXEC and OPENROWSET.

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
  "insert", "update", "delete", "drop", "alter", "create", "truncate", "grant", "revoke",
  "call", "execute", "exec", "lock", "unlock", "into", "outfile", "dumpfile", "prepare",
  "deallocate", "load", "handler", "rename", "optimize", "repair", "flush", "kill",
  "purge", "shutdown", "install", "uninstall", "set", "show", "explain", "describe",
  "declare", "begin", "commit", "rollback", "savepoint", "xa", "signal", "resignal",
  "procedure", "proc", "do", "merge", "bulk", "openrowset", "openquery", "opendatasource",
  "waitfor", "dbcc", "reconfigure", "backup", "restore", "use", "deny", "print",
  "raiserror", "throw", "go", "limit",
]);

const FUNCTIONS = new Set([
  "count", "sum", "avg", "min", "max", "string_agg",
  "coalesce", "nullif", "isnull", "greatest", "least",
  "lower", "upper", "trim", "ltrim", "rtrim", "len", "datalength", "substring", "replace",
  "concat", "concat_ws", "left", "right", "charindex", "reverse",
  "abs", "round", "ceiling", "floor", "power", "sqrt", "sign",
  "year", "month", "day", "datepart", "datename", "dateadd", "datediff", "eomonth",
  "getdate", "sysdatetime", "sysutcdatetime", "cast", "convert", "try_cast", "try_convert",
  "row_number", "rank", "dense_rank", "lag", "lead", "first_value", "last_value", "ntile",
  "json_value", "json_query",
]);

const UNIT_FIRST = new Set(["dateadd", "datediff", "datepart", "datename"]);

const INTERVAL_UNITS = new Set([
  "year", "yy", "yyyy", "quarter", "qq", "q", "month", "mm", "m", "dayofyear", "dy", "y",
  "day", "dd", "d", "week", "wk", "ww", "weekday", "dw", "hour", "hh", "minute", "mi", "n",
  "second", "ss", "s", "millisecond", "ms", "microsecond", "mcs", "nanosecond", "ns",
]);

const CLAUSE = new Set([
  "from", "where", "group", "having", "window", "order", "limit", "offset",
  "union", "intersect", "except", "join", "on", "using", "inner", "left", "right",
  "cross", "natural", "outer", "select", "with", "straight_join",
]);

const VALUE_WORDS = new Set([
  "true", "false", "null", "current_date", "current_timestamp", "current_time",
]);

class GuardError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GuardError";
  }
}

function columnSet(names: string[]): ColumnSet {
  const lower = new Set(names.map((name) => name.toLowerCase()));
  return {
    // MySQL column names are case-insensitive, quoted or not.
    has(name: string) {
      return lower.has(name.toLowerCase());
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
    if ((ch === "-" && s[i + 1] === "-") || ch === "#" || (ch === "/" && s[i + 1] === "*")) {
      throw new GuardError("Comments are not allowed in the query. Remove them.");
    }
    if (ch === "\\") {
      throw new GuardError("Backslashes are not allowed in the query.");
    }
    if (ch === '"') {
      throw new GuardError("Use single quotes for text and brackets ([name]) for names. Double quotes are not allowed.");
    }
    if ((ch === "N" || ch === "n") && s[i + 1] === "'") {
      i++;
    }
    if (s[i] === "'") {
      i++;
      let closed = false;
      while (i < s.length) {
        if (s[i] === "\\") throw new GuardError("Backslashes are not allowed inside text.");
        if (s[i] === "'" && s[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (s[i] === "'") {
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) throw new GuardError("There is an unclosed string.");
      tokens.push({ t: "str" });
      continue;
    }
    if (ch === "[") {
      i++;
      let v = "";
      let closed = false;
      while (i < s.length) {
        if (s[i] === "]" && s[i + 1] === "]") {
          v += "]";
          i += 2;
          continue;
        }
        if (s[i] === "]") {
          i++;
          closed = true;
          break;
        }
        v += s[i];
        i++;
      }
      if (!closed) throw new GuardError("There is an unclosed bracketed name.");
      if (!v) throw new GuardError("There is an empty bracketed name.");
      tokens.push({ t: "id", v, quoted: true });
      continue;
    }
    if (ch === "`") {
      throw new GuardError("Use brackets ([name]) for names. Backticks are not allowed.");
    }
    if (/[0-9]/.test(ch) || (ch === "." && /[0-9]/.test(s[i + 1] ?? ""))) {
      let j = i + 1;
      while (j < s.length && /[0-9.]/.test(s[j])) j++;
      if (s[j] === "e" || s[j] === "E") {
        j++;
        if (s[j] === "+" || s[j] === "-") j++;
        while (j < s.length && /[0-9]/.test(s[j])) j++;
      }
      if (/[A-Za-z_$]/.test(s[j] ?? "")) {
        throw new GuardError("A number is stuck to letters (for example 0x...). Use decimal numbers.");
      }
      tokens.push({ t: "num" });
      i = j;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < s.length && /[A-Za-z0-9_$]/.test(s[j])) j++;
      const word = s.slice(i, j);
    if (s[j] === "'") {
      if ((word === "N" || word === "n") && j === i + 1) {
        i = j;
        continue;
      }
      throw new GuardError("Prefixed text (X'...', _utf8'...') is not allowed. N'...' is.");
    }
      tokens.push({ t: "id", v: word, quoted: false });
      i = j;
      continue;
    }

    const three = s.slice(i, i + 3);
    if (three === "->>" || three === "<=>") {
      tokens.push({ t: "punct", v: three });
      i += 3;
      continue;
    }
    const pair = s.slice(i, i + 2);
    if (pair === "||" || pair === "&&") {
      throw new GuardError("Use OR and AND instead of || and &&. Use CONCAT() to join text.");
    }
    if (pair === "::") {
      throw new GuardError("SQL Server has no ::. Use CAST(value AS type) or CONVERT(type, value).");
    }
    if (pair === ":=") {
      throw new GuardError("Assignments are not allowed.");
    }
    if (["->", "<=", ">=", "<>", "!="].includes(pair)) {
      tokens.push({ t: "punct", v: pair });
      i += 2;
      continue;
    }
    if (ch === "*") {
      tokens.push({ t: "star" });
      i++;
      continue;
    }
    if ("(),.+-/%=<>;".includes(ch)) {
      tokens.push({ t: "punct", v: ch });
      i++;
      continue;
    }
    if (ch === "@") {
      throw new GuardError("Variables (@ and @@) are not allowed.");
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
      throw new GuardError("The query can contain only one SELECT.");
    }
    if (this.baseCount < 1) {
      throw new GuardError(`The query does not read any table of the route "${this.label}".`);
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
        if (follow === "update" || follow === "share") {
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
    if (this.peekWord("distinct") || this.peekWord("all")) this.i++;
    if (this.peekWord("top")) {
      this.i++;
      if (this.peekPunct() === "(") {
        this.eatPunct("(");
        this.parseExpr();
        this.eatPunct(")");
      } else {
        this.parseExpr();
      }
      if (this.peekWord("percent")) this.i++;
      if (this.peekWord("with")) {
        this.i++;
        this.eatWord("ties");
      }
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
      this.parseExpr();
      if (this.i === start) throw new GuardError("The SELECT list is empty.");
      const implicit = this.dottedNameEnd(start, this.i);
      const alias = this.optionalAlias() ?? implicit;
      outputs.push(alias ?? `col_${outputs.length + 1}`);
    } while (this.eatPunctBool(","));
    return outputs;
  }

  /** For `col`, `t.col` or `db.t.col` MySQL names the output column `col`. */
  private dottedNameEnd(start: number, end: number): string | null {
    if ((end - start) % 2 === 0) return null;
    for (let n = start; n < end; n++) {
      const tok = this.toks[n];
      const even = (n - start) % 2 === 0;
      if (even ? tok?.t !== "id" : !(tok?.t === "punct" && tok.v === ".")) return null;
    }
    const last = this.toks[end - 1] as { v: string };
    return last.v.toLowerCase();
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
        if (this.peekWord("with")) {
          this.i++;
          this.eatWord("rollup");
        }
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
      } else if (word === "offset") {
        seen.add(word);
        this.i++;
        this.parseExpr();
        this.eatWord("rows");
        if (this.peekWord("fetch")) {
          this.i++;
          if (this.peekWord("next") || this.peekWord("first")) this.i++;
          this.parseExpr();
          this.eatWord("rows");
          this.eatWord("only");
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
        throw new GuardError("SQL Server has no NULLS FIRST/LAST. Order by CASE WHEN column IS NULL THEN 1 ELSE 0 END.");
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
        throw new GuardError("Every JOIN needs ON or USING, and only with columns from the route.");
      }
    }
  }

  private isJoinStart(): boolean {
    const word = this.peekWordValue();
    return word === "join" || word === "inner" || word === "left" || word === "right" ||
      word === "cross" || word === "natural" || word === "straight_join";
  }

  private eatJoin(): boolean {
    if (this.peekWord("natural")) {
      throw new GuardError("NATURAL JOIN is not allowed. Write the ON with columns from the route.");
    }
    if (this.peekWord("straight_join")) {
      this.i++;
      return false;
    }
    let cross = false;
    if (this.peekWord("cross")) {
      cross = true;
      this.i++;
    } else if (this.peekWord("inner") || this.peekWord("left") || this.peekWord("right")) {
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
          `USING (${col.key}) requires that column to be allowed on both tables of the route "${this.label}".`,
        );
      }
    } while (this.eatPunctBool(","));
    this.eatPunct(")");
  }

  private parseFromItem(): Binding {
    if (this.peekWord("lateral")) this.i++;
    if (this.peekPunct() === "(") {
      this.eatPunct("(");
      const outputs = this.parseQuery();
      this.eatPunct(")");
      const alias = this.optionalAlias();
      if (!alias) throw new GuardError("The subquery in FROM needs an alias.");
      return { keys: new Set([alias]), columns: columnSet(outputs) };
    }

    const parts = this.readName();
    if (parts.length === 1) {
      const cte = this.findCte(parts[0].key);
      if (!cte) {
        throw new GuardError(
          `"${parts[0].v}" is not a table of the route "${this.label}". Qualify the table as schema.table.`,
        );
      }
      const alias = this.optionalAlias() ?? parts[0].key;
      return { keys: new Set([alias, parts[0].key]), columns: cte };
    }
    if (parts.length !== 2) {
      throw new GuardError("Write tables as schema.table, using the columns the route allows.");
    }
    const exact = `${parts[0].v}.${parts[1].v}`;
    const columns = this.allow.get(exact) ?? this.allow.get(exact.toLowerCase());
    if (!columns) {
      throw new GuardError(`La tabla "${exact}" is not on the route "${this.label}".`);
    }
    this.baseCount++;
    const table = parts[1].key;
    const alias = this.optionalAlias() ?? table;
    if (this.peekWord("use") || this.peekWord("force") || this.peekWord("ignore") || this.peekWord("partition")) {
      throw new GuardError("Index hints and PARTITION are not allowed.");
    }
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
    while (this.eatWordBool("or") || this.eatWordBool("xor")) this.parseAnd();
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
        ["in", "like", "between", "regexp", "rlike"].includes(this.wordAfter(1) ?? "");
      if (negated) this.i++;
      if (this.eatWordBool("between")) {
        this.parseAdd();
        this.eatWord("and");
        this.parseAdd();
        continue;
      }
      if (this.eatWordBool("like")) {
        this.parseAdd();
        if (this.eatWordBool("escape")) this.parseAdd();
        continue;
      }
      if (this.eatWordBool("regexp") || this.eatWordBool("rlike")) {
        this.parseAdd();
        continue;
      }
      if (this.peekWord("ilike") || this.peekWord("similar")) {
        throw new GuardError("SQL Server has no ILIKE. Use LOWER(column) LIKE LOWER('%text%').");
      }
      if (this.eatWordBool("in")) {
        this.parseIn();
        continue;
      }
      if (this.eatWordBool("is")) {
        if (this.eatWordBool("not")) {
          /* optional */
        }
        if (
          this.peekWord("null") || this.peekWord("true") || this.peekWord("false") || this.peekWord("unknown")
        ) {
          this.i++;
        } else throw new GuardError("IS can only test NULL or a boolean.");
        continue;
      }
      const op = this.peekPunct();
      if (op && ["=", "<>", "!=", "<", ">", "<=", ">=", "<=>"].includes(op)) {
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
    while (this.peekPunct() === "+" || this.peekPunct() === "-") {
      this.i++;
      this.parseMul();
    }
  }

  private parseMul() {
    this.parseUnary();
    while (
      this.peek()?.t === "star" || this.peekPunct() === "/" || this.peekPunct() === "%" ||
      this.peekWord("div") || this.peekWord("mod")
    ) {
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
        `SELECT * is not allowed on the route "${this.label}". Name only columns the route allows.`,
      );
    }
    if (this.peekPunct() === "(") {
      this.eatPunct("(");
      if (this.peekWord("select") || this.peekWord("with")) this.parseQuery();
      else this.parseExprList();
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
    if (word === "interval") return this.parseInterval();
    if (word === "timestamp" || word === "date" || word === "time") {
      if (this.toks[this.i + 1]?.t === "str") {
        this.i += 2;
        this.postfix();
        return;
      }
    }
    const after = this.toks[this.i + 1];
    if (VALUE_WORDS.has(word) && !(after?.t === "punct" && after.v === "(")) {
      this.i++;
      this.postfix();
      return;
    }

    const parts = this.readName();
    if (this.peekPunct() === "(") {
      if (parts.length !== 1 || parts[0].quoted) {
        throw new GuardError("Only SQL functions from the allowed list can be called, with no database prefix.");
      }
      const fn = parts[0].key;
      if (!FUNCTIONS.has(fn)) {
        throw new GuardError(`La función "${fn}" is not allowed. Use only read functions from the list.`);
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
      this.parseOver();
      return;
    }
    if (fn === "count" && this.peek()?.t === "star") {
      this.i++;
      this.eatPunct(")");
      this.parseOver();
      return;
    }
    if (this.peekWord("distinct")) this.i++;
    if (fn === "convert" || fn === "try_convert") {
      this.parseTypeName();
      this.eatPunct(",");
      this.parseExpr();
      if (this.eatPunctBool(",")) this.parseExpr();
    } else if (fn === "substring" || fn === "trim" || fn === "position") {
      this.parseSpecialCall(fn);
    } else if (UNIT_FIRST.has(fn)) {
      this.eatUnit();
      this.eatPunct(",");
      this.parseExprList();
    } else if (fn === "group_concat") {
      this.parseExprList();
      if (this.peekWord("order")) {
        this.i++;
        this.eatWord("by");
        this.parseOrderList();
      }
      if (this.eatWordBool("separator")) {
        if (this.peek()?.t !== "str") throw new GuardError("SEPARATOR needs text in single quotes.");
        this.i++;
      }
    } else {
      this.parseExprList();
    }
    this.eatPunct(")");
    if (fn === "string_agg" && this.peekWord("within")) {
      this.i++;
      this.eatWord("group");
      this.eatPunct("(");
      this.eatWord("order");
      this.eatWord("by");
      this.parseOrderList();
      this.eatPunct(")");
    }
    this.parseOver();
  }

  private parseSpecialCall(fn: string) {
    if (fn === "trim" && (this.peekWord("both") || this.peekWord("leading") || this.peekWord("trailing"))) {
      this.i++;
      if (this.peekWord("from")) {
        this.i++;
        this.parseExpr();
        return;
      }
    }
    if (fn === "position") {
      this.parseAdd();
      this.eatWord("in");
      this.parseAdd();
      return;
    }
    this.parseExpr();
    if ((fn === "substring" || fn === "trim") && this.peekWord("from")) {
      this.i++;
      this.parseExpr();
      if (fn === "substring" && this.peekWord("for")) {
        this.i++;
        this.parseExpr();
      }
      return;
    }
    while (this.eatPunctBool(",")) this.parseExpr();
  }

  private parseOver() {
    if (this.peekWord("filter")) {
      throw new GuardError("SQL Server has no FILTER (WHERE ...). Use SUM(CASE WHEN ... THEN 1 ELSE 0 END).");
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

  private parseInterval() {
    this.eatWord("interval");
    this.parseAdd();
    this.eatUnit();
    this.postfix();
  }

  private eatUnit() {
    const unit = this.peekWordValue();
    if (!unit || !INTERVAL_UNITS.has(unit)) {
      throw new GuardError("A valid date part is missing (DAY, MONTH, YEAR, HOUR, ...).");
    }
    this.i++;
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
    this.eatUnit();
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
    if (arms === 0) throw new GuardError("CASE needs at least one WHEN.");
    if (this.eatWordBool("else")) this.parseExpr();
    this.eatWord("end");
    this.postfix();
  }

  private parseTypeName() {
    const type = this.peekWordValue();
    const allowed = new Set([
      "char", "varchar", "nchar", "nvarchar", "binary", "varbinary",
      "date", "datetime", "datetime2", "smalldatetime", "datetimeoffset", "time",
      "decimal", "numeric", "float", "real", "bit", "int", "bigint", "smallint", "tinyint",
    ]);
    if (!type || !allowed.has(type)) {
      throw new GuardError("That CAST type is not valid in SQL Server. Use NVARCHAR, INT, DECIMAL, DATE, DATETIME2, or BIT.");
    }
    this.i++;
    if ((type === "signed" || type === "unsigned") && (this.peekWord("integer") || this.peekWord("int"))) this.i++;
    if (this.peekPunct() === "(") {
      this.eatPunct("(");
      if (this.peek()?.t !== "num") throw new GuardError("The CAST type size is not valid.");
      this.i++;
      if (this.eatPunctBool(",")) {
        if (this.peek()?.t !== "num") throw new GuardError("The CAST type size is not valid.");
        this.i++;
      }
      this.eatPunct(")");
    }
  }

  private postfix() {
    while (true) {
      if (this.peekPunct() === "->" || this.peekPunct() === "->>") {
        throw new GuardError("SQL Server has no ->. Use JSON_VALUE(column, '$.field').");
      }
      if (this.peekWord("collate")) {
        this.i++;
        this.eatIdent();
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
            `La columna "${part.v}" is ambiguous on the route "${this.label}". Qualify it with the table alias.`,
          );
        }
      }
      throw new GuardError(`La columna "${part.v}" is not allowed on the route "${this.label}".`);
    }

    if (parts.length === 2) {
      const binding = this.bindingByKey(parts[0]);
      if (!binding.columns.has(parts[1].key, parts[1].quoted)) {
        throw new GuardError(
          `La columna "${parts[0].v}.${parts[1].v}" is not allowed on the route "${this.label}".`,
        );
      }
      return;
    }

    if (parts.length === 3) {
      const key = `${parts[0].v}.${parts[1].v}`.toLowerCase();
      const binding = this.bindingByKey({ v: key, quoted: false, key });
      if (!binding.columns.has(parts[2].key, parts[2].quoted)) {
        throw new GuardError(
          `La columna "${parts[0].v}.${parts[1].v}.${parts[2].v}" is not allowed on the route "${this.label}".`,
        );
      }
      return;
    }

    throw new GuardError("The column reference has more parts than are allowed.");
  }

  private bindingByKey(part: Part): Binding {
    for (let s = this.scopes.length - 1; s >= 0; s--) {
      const hits = this.scopes[s].filter((binding) => binding.keys.has(part.key));
      if (hits.length === 1) return hits[0];
      if (hits.length > 1) {
        throw new GuardError(`El alias "${part.v}" is ambiguous. Use a distinct alias for each table.`);
      }
    }
    throw new GuardError(`"${part.v}" is not a table or an alias of the route "${this.label}".`);
  }

  private readName(): Part[] {
    const parts = [this.eatIdent()];
    while (this.peekPunct() === "." && this.toks[this.i + 1]?.t === "id") {
      this.i++;
      parts.push(this.eatIdent());
    }
    if (this.peekPunct() === "." && this.toks[this.i + 1]?.t === "star") {
      throw new GuardError(
        `tabla.* is not allowed on the route "${this.label}". Name only columns the route allows.`,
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

  /** Aliases and table names are compared case-insensitively; table lookups use the raw text. */
  private eatIdent(): Part {
    const tok = this.peek();
    if (!tok || tok.t !== "id") throw new GuardError("A table or column name is missing.");
    this.i++;
    return { v: tok.v, quoted: tok.quoted, key: tok.v.toLowerCase() };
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
      throw new GuardError(`The query is not a SELECT (expected ${word.toUpperCase()}).`);
    }
  }

  private eatWordBool(word: string): boolean {
    if (!this.peekWord(word)) return false;
    this.i++;
    return true;
  }

  private eatPunct(value: string) {
    if (!this.eatPunctBool(value)) {
      throw new GuardError("The query has an unclosed parenthesis or operator.");
    }
  }

  private eatPunctBool(value: string): boolean {
    if (this.peekPunct() !== value) return false;
    this.i++;
    return true;
  }
}

export function validateSqlServerRetrieveSql(sql: string, route: GuardRoute): GuardResult {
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
    new Parser(tokens, route.label || "sin nombre", allow).parse();
    return { ok: true, sql: trimmed };
  } catch (error) {
    const reason = error instanceof Error
      ? error.message
      : "The query could not be validated.";
    return { ok: false, reason };
  }
}
