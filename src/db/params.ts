// Agent parameters, one serializer for every place a value reaches the database:
// Guard preflight, the execute_on_allow write, rollback capture and the SQLite
// binder. The value a rule was checked against is the value that gets written.
//
//   null / undefined      NULL
//   boolean               PG bool, MySQL 1/0, SQLite 1/0 integer, SQL Server bit
//   safe integer, bigint  integer (bigint outside the engine range is rejected)
//   other finite number   PG/MySQL as given, SQLite REAL, SQL Server decimal(38,s) or float
//   NaN, ±Infinity        rejected
//   integer > 2^53        rejected as a number (send it as a string or bigint)
//   string                text
//   Date                  UTC text (PG ISO 8601 with Z); invalid dates rejected
//   Buffer / Uint8Array   bytes (PG \x hex text)
//   array                 PG array literal, MySQL one placeholder per element; rejected elsewhere
//   plain object          JSON text on PG and MySQL; rejected on SQLite and SQL Server
//   anything else         rejected

import { skipLineComment } from "../sql/line-comment.ts";

export type ParamEngine = "postgres" | "mysql" | "sqlite" | "sqlserver";

export class ParamError extends Error {
  readonly code = "bad_params";
  constructor(message: string) {
    super(message);
    this.name = "ParamError";
  }
}

const INT64_MIN = -(2n ** 63n);
const INT64_MAX = 2n ** 63n - 1n;
const INT32_MIN = -(2n ** 31n);
const INT32_MAX = 2n ** 31n - 1n;

type Plain =
  | { kind: "null" }
  | { kind: "bool"; value: boolean }
  | { kind: "int"; value: bigint; fromNumber: boolean }
  | { kind: "real"; value: number; text: string }
  | { kind: "text"; value: string }
  | { kind: "bytes"; value: Uint8Array }
  | { kind: "time"; value: Date }
  | { kind: "list"; value: unknown[] }
  | { kind: "json"; value: string };

function isPlainObject(value: object): boolean {
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function classify(value: unknown, at: number): Plain {
  if (value === null || value === undefined) return { kind: "null" };
  if (typeof value === "boolean") return { kind: "bool", value };
  if (typeof value === "string") return { kind: "text", value };
  if (typeof value === "bigint") return { kind: "int", value, fromNumber: false };
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new ParamError(`Parameter ${at + 1} is NaN or Infinity. Send a finite number or null.`);
    if (Number.isInteger(value)) {
      if (!Number.isSafeInteger(value)) {
        throw new ParamError(`Parameter ${at + 1} is an integer beyond 2^53 and cannot be sent exactly as a JSON number. Send it as a string.`);
      }
      return { kind: "int", value: BigInt(value), fromNumber: true };
    }
    return { kind: "real", value, text: String(value) };
  }
  if (value instanceof Date) {
    const time = value.getTime();
    if (!Number.isFinite(time) || value.getUTCFullYear() < 1 || value.getUTCFullYear() > 9999) {
      throw new ParamError(`Parameter ${at + 1} is an invalid date.`);
    }
    return { kind: "time", value };
  }
  if (value instanceof Uint8Array) return { kind: "bytes", value };
  if (Array.isArray(value)) return { kind: "list", value };
  if (typeof value === "object" && isPlainObject(value)) {
    let text: string | undefined;
    try {
      text = JSON.stringify(value);
    } catch {
      text = undefined;
    }
    if (typeof text !== "string") throw new ParamError(`Parameter ${at + 1} is an object that cannot be written as JSON.`);
    return { kind: "json", value: text };
  }
  throw new ParamError(`Parameter ${at + 1} has an unsupported type (${typeof value}).`);
}

/** `YYYY-MM-DD HH:MM:SS.mmm` in UTC. Every Guard session runs with a UTC time zone. */
function utcText(date: Date): string {
  return date.toISOString().replace("T", " ").replace("Z", "");
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("hex");
}

function rejectKind(plain: Plain, engine: string, at: number): never {
  const what = plain.kind === "list" ? "an array" : plain.kind === "json" ? "an object" : plain.kind;
  throw new ParamError(`Parameter ${at + 1} is ${what}; ${engine} parameters must be scalars (text, number, boolean, null).`);
}

/** PostgreSQL: text sent with an unknown type, so the server infers it from where it is used. */
export function pgParam(value: unknown, at = 0): string | boolean | null {
  const plain = classify(value, at);
  switch (plain.kind) {
    case "null":
      return null;
    case "bool":
      return plain.value;
    case "int":
      return plain.value.toString();
    case "real":
      return plain.text;
    case "text":
    case "json":
      return plain.value;
    case "bytes":
      return `\\x${hex(plain.value)}`;
    case "time":
      return plain.value.toISOString();
    case "list":
      return pgArrayLiteral(plain.value, at);
  }
}

function pgArrayLiteral(items: unknown[], at: number): string {
  const element = (item: unknown): string => {
    if (Array.isArray(item)) return pgArrayLiteral(item, at);
    const text = pgParam(item, at);
    if (text === null) return "NULL";
    const raw = typeof text === "boolean" ? String(text) : text;
    return `"${raw.replace(/[\\"]/g, (ch) => `\\${ch}`)}"`;
  };
  return `{${items.map(element).join(",")}}`;
}

export type MysqlScalar = string | number | Buffer | null;

/** MySQL / MariaDB: a value mysql2 binds through a server-side prepared statement. Arrays expand to one placeholder per element. */
export function mysqlParam(value: unknown, at = 0): MysqlScalar | MysqlScalar[] {
  const plain = classify(value, at);
  if (plain.kind === "list") {
    return plain.value.map((item) => {
      if (Array.isArray(item)) throw new ParamError(`Parameter ${at + 1} nests arrays; MySQL lists must be flat.`);
      return mysqlParam(item, at) as MysqlScalar;
    });
  }
  switch (plain.kind) {
    case "null":
      return null;
    case "bool":
      return plain.value ? 1 : 0;
    case "int":
      return plain.fromNumber ? Number(plain.value) : plain.value.toString();
    case "real":
      return plain.value;
    case "text":
    case "json":
      return plain.value;
    case "bytes":
      return Buffer.from(plain.value);
    case "time":
      return utcText(plain.value);
  }
}

/** SQLite: integers bind as INTEGER (a JS number would bind as REAL), other numbers as REAL. */
export function sqliteParam(value: unknown, at = 0): string | number | bigint | Uint8Array | null {
  const plain = classify(value, at);
  switch (plain.kind) {
    case "null":
      return null;
    case "bool":
      return plain.value ? 1n : 0n;
    case "int":
      if (plain.value < INT64_MIN || plain.value > INT64_MAX) throw new ParamError(`Parameter ${at + 1} does not fit a 64-bit integer.`);
      return plain.value;
    case "real":
      return plain.value;
    case "text":
      return plain.value;
    case "bytes":
      return new Uint8Array(plain.value);
    case "time":
      return utcText(plain.value);
    default:
      return rejectKind(plain, "SQLite", at);
  }
}

export type SqlServerParam = { type: string; literal: string };

const nstr = (text: string) => `N'${text.replace(/'/g, "''")}'`;

/** SQL Server: a typed sp_executesql parameter. null stays a bare NULL in the statement. */
export function sqlServerParam(value: unknown, at = 0): SqlServerParam | null {
  const plain = classify(value, at);
  switch (plain.kind) {
    case "null":
      return null;
    case "bool":
      return { type: "bit", literal: plain.value ? "1" : "0" };
    case "int": {
      const n = plain.value;
      if (n >= INT32_MIN && n <= INT32_MAX) return { type: "int", literal: n.toString() };
      if (n >= INT64_MIN && n <= INT64_MAX) return { type: "bigint", literal: n.toString() };
      const digits = n.toString().replace("-", "");
      if (digits.length <= 38) return { type: "decimal(38,0)", literal: n.toString() };
      throw new ParamError(`Parameter ${at + 1} has more than 38 digits.`);
    }
    case "real": {
      const plainDecimal = /^-?(\d+)\.(\d+)$/.exec(plain.text);
      if (plainDecimal && plainDecimal[1].length + plainDecimal[2].length <= 38) {
        return { type: `decimal(38,${plainDecimal[2].length})`, literal: plain.text };
      }
      return { type: "float", literal: /e/i.test(plain.text) ? plain.text : `${plain.text}E0` };
    }
    case "text":
      return { type: "nvarchar(max)", literal: nstr(plain.value) };
    case "bytes":
      return { type: "varbinary(max)", literal: `0x${hex(plain.value)}` };
    case "time":
      return { type: "datetime2(3)", literal: nstr(plain.value.toISOString().replace("Z", "")) };
    default:
      return rejectKind(plain, "SQL Server", at);
  }
}

/** One serializer per engine. Used by preflight, execute and the SQLite binder alike. */
export function serializeParam(engine: ParamEngine, value: unknown, at = 0): unknown {
  if (engine === "postgres") return pgParam(value, at);
  if (engine === "mysql") return mysqlParam(value, at);
  if (engine === "sqlite") return sqliteParam(value, at);
  return sqlServerParam(value, at);
}

// ---------------------------------------------------------------------------
// Placeholder scanning. Mirrors the Guard tokenizer: a placeholder inside a
// string, a quoted name or a comment is not a placeholder.

export type PlaceholderStyle =
  /** `?` only (Guard-built SQL, MySQL). */
  | "qmark"
  /** SQLite agent SQL: `?`, `:name`, `@name`. `$name` and `?NNN` are rejected. */
  | "sqlite"
  /** SQL Server agent SQL: `@name`. `?`, `@@x` and names glued to `@`/`#`/`$` are rejected. */
  | "mssql";

export type ScanOptions = {
  /** MySQL lexical rules: `#` and `-- ` comments, backticks, executable comments rejected. */
  mysql?: boolean;
  /** "reject" fails on any comment. Execution paths use it so nothing in the text hides from Guard. */
  comments?: "skip" | "reject";
  /** Reject `;` outside literals (one statement only). */
  single?: boolean;
};

/** `sql === parts[0] + marks[0] + parts[1] + ... + parts[n]`. */
export type Scan = { parts: string[]; marks: string[] };

export function scanPlaceholders(sql: string, style: PlaceholderStyle, options: ScanOptions = {}): Scan {
  const parts: string[] = [];
  const marks: string[] = [];
  const mysql = options.mysql === true;
  const reject = options.comments === "reject";
  let start = 0;
  let i = 0;
  const mark = (length: number) => {
    parts.push(sql.slice(start, i));
    marks.push(sql.slice(i, i + length));
    i += length;
    start = i;
  };
  const quoted = (close: string, escapes: boolean) => {
    i += 1;
    for (;;) {
      if (i >= sql.length) throw new ParamError("The SQL has an unterminated string or quoted name.");
      const c = sql[i];
      if (escapes && c === "\\" && sql[i + 1] === close) {
        throw new ParamError("A backslash before a quote reads differently depending on the session; send that value as a parameter.");
      }
      if (c === close) {
        if (sql[i + 1] === close) {
          i += 2;
          continue;
        }
        i += 1;
        return;
      }
      i += 1;
    }
  };
  const comment = () => {
    if (reject) throw new ParamError("Comments are not allowed in a statement Claix executes.");
  };
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1] ?? "";
    if (ch === "'" || ch === '"') {
      quoted(ch, mysql);
      continue;
    }
    if (ch === "`" && style !== "mssql") {
      quoted("`", false);
      continue;
    }
    if (ch === "[" && !mysql) {
      quoted("]", false);
      continue;
    }
    if (mysql && ch === "#") {
      comment();
      i = skipLineComment(sql, i);
      continue;
    }
    if (ch === "-" && next === "-" && (!mysql || i + 2 >= sql.length || /[\s\x00-\x1f]/.test(sql[i + 2]))) {
      comment();
      i = skipLineComment(sql, i);
      continue;
    }
    if (ch === "/" && next === "*") {
      comment();
      const third = sql[i + 2] ?? "";
      if (mysql && (third === "!" || third === "+" || (third === "M" && sql[i + 3] === "!"))) {
        throw new ParamError("Executable comments and optimizer hints are not allowed.");
      }
      let at = i + 2;
      for (;;) {
        if (at >= sql.length) throw new ParamError("The SQL has an unterminated comment.");
        if (sql[at] === "/" && sql[at + 1] === "*") throw new ParamError("Nested block comments are not allowed.");
        if (sql[at] === "*" && sql[at + 1] === "/") break;
        at += 1;
      }
      i = at + 2;
      continue;
    }
    if (ch === ";" && options.single) throw new ParamError("Send one statement.");
    if (/[A-Za-z_]/.test(ch) || (ch === "$" && style !== "sqlite")) {
      const word = /^[A-Za-z0-9_$]+/.exec(sql.slice(i))![0];
      i += word.length;
      if (style === "mssql" && /^[@#$]/.test(sql[i] ?? "")) throw new ParamError("A name glued to @, # or $ is ambiguous.");
      continue;
    }
    if (/[0-9]/.test(ch)) {
      i += /^[0-9A-Za-z_.]+/.exec(sql.slice(i))![0].length;
      continue;
    }
    if (ch === "?") {
      if (style === "mssql") throw new ParamError("SQL Server parameters use @name, not ?.");
      if (/[0-9]/.test(next)) throw new ParamError("Numbered ?NNN parameters are not supported.");
      mark(1);
      continue;
    }
    if (style === "sqlite" && (ch === ":" || ch === "@") && /[A-Za-z_]/.test(next)) {
      mark(/^[:@][A-Za-z_][A-Za-z0-9_]*/.exec(sql.slice(i))![0].length);
      continue;
    }
    if (style === "sqlite" && ch === "$") throw new ParamError("$name parameters are not supported; use :name, @name or ?.");
    if (style === "mssql" && ch === "@") {
      const found = /^@[A-Za-z_][A-Za-z0-9_]*/.exec(sql.slice(i));
      if (!found) throw new ParamError("@@ variables and a bare @ are not allowed.");
      const after = sql[i + found[0].length] ?? "";
      if (/[@#$]/.test(after)) throw new ParamError("A parameter name glued to @, # or $ is ambiguous.");
      mark(found[0].length);
      continue;
    }
    i += 1;
  }
  parts.push(sql.slice(start));
  return { parts, marks };
}

function requireCount(scan: Scan, params: unknown[]) {
  if (scan.marks.length !== params.length) {
    throw new ParamError(`The SQL has ${scan.marks.length} placeholders and ${params.length} parameters were sent. Send exactly one value per placeholder.`);
  }
}

/** Positional `?` SQL for SQLite: every placeholder occurrence becomes its own `?`, as Guard counts them. */
export function sqliteBound(sql: string, params: unknown[], style: "qmark" | "sqlite", options: ScanOptions = {}) {
  const scan = scanPlaceholders(sql, style, options);
  requireCount(scan, params);
  return {
    sql: scan.parts.reduce((out, part, i) => out + (i === 0 ? "" : "?") + part, ""),
    params: params.map((value, i) => sqliteParam(value, i)),
  };
}

/**
 * SQL Server text with typed parameters. Values never enter the statement text:
 * they go to sp_executesql as separately declared, typed arguments.
 */
export function sqlServerBound(sql: string, params: unknown[], style: "qmark" | "mssql", options: ScanOptions = {}): string {
  const parts = sqlServerParts(sql, params, style, options);
  if (parts.declarations.length === 0) return parts.statement;
  return sqlServerExec(parts);
}

export type SqlServerParts = { statement: string; declarations: string[]; values: string[] };

/** The statement with each placeholder renamed to @__claix_pN, plus its typed declarations and argument literals. */
export function sqlServerParts(sql: string, params: unknown[], style: "qmark" | "mssql", options: ScanOptions = {}): SqlServerParts {
  const scan = scanPlaceholders(sql, style, options);
  requireCount(scan, params);
  let statement = scan.parts[0];
  const declarations: string[] = [];
  const values: string[] = [];
  params.forEach((value, i) => {
    const typed = sqlServerParam(value, i);
    if (typed === null) statement += " NULL ";
    else {
      const name = `@__claix_p${i}`;
      statement += name;
      declarations.push(`${name} ${typed.type}`);
      values.push(`${name} = ${typed.literal}`);
    }
    statement += scan.parts[i + 1];
  });
  return { statement, declarations, values };
}

export function sqlServerExec(parts: SqlServerParts): string {
  if (parts.declarations.length === 0) return `EXEC sp_executesql ${nstr(parts.statement)}`;
  return `EXEC sp_executesql ${nstr(parts.statement)}, ${nstr(parts.declarations.join(", "))}, ${parts.values.join(", ")}`;
}
