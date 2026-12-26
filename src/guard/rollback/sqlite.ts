import { type MysqlPlan, type Tok, tokenize } from "../mysql.ts";
import type { Analysis, LiveTable } from "../types.ts";
import { addCaptureBytes, captureByteLimit, failRollback, MAX_CAPTURE_BYTES, MAX_SQL_BYTES, payloadTooLarge, type RollbackArtifact } from "./types.ts";

type Dml = Extract<Analysis, { kind: "dml" }>;
type Read = (sql: string, params: unknown[]) => Promise<Record<string, unknown>[]>;
type Affinity = "integer" | "numeric" | "real" | "text" | "blob";
type Column = { name: string; declared: string; affinity: Affinity; pk: number };
type Cell =
  | { kind: "null" }
  | { kind: "integer" | "text" | "blob"; value: string }
  | { kind: "real"; value: number };
type Capture = {
  operation: MysqlPlan["kind"];
  table: string;
  schema: string;
  columns: Column[];
  pk: { column: number; collation: string }[];
  written: number[];
  rows: { before: Cell[]; after: Cell[] }[];
  cas?: number[];
};

const ident = (name: string) => `"${name.replaceAll('"', '""')}"`;
const string = (x: string) => `'${x.replaceAll("'", "''")}'`;
const lower = (x: string) => x.replace(/[A-Z]/g, (c) => c.toLowerCase());
const encoder = new TextEncoder();
const collations = new Set(["binary", "nocase", "rtrim"]);
const ambiguous = (): never =>
  failRollback("rollback_ambiguous_dml", "Cannot determine an exact reversible image of this SQLite write.");
const requirePk = (): never =>
  failRollback("rollback_requires_pk", "SQLite rollback requires a declared, explicit, non-null primary key.");
const rowLimit = (): never =>
  failRollback("rollback_row_limit", "The write exceeds the configured rollback row limit.");
const captureLimit = (): never => payloadTooLarge();

// Exact, ordered main-schema snapshot, including index definitions and root pages.
// Checking all of main detects new inbound FKs, including from unrelated tables.
const schemaImage = `(
  SELECT json_group_array(json_array(type, name, tbl_name, rootpage, sql))
  FROM (SELECT type, name, tbl_name, rootpage, sql FROM main.sqlite_schema
    ORDER BY type COLLATE BINARY, name COLLATE BINARY, tbl_name COLLATE BINARY)
)`;
const utf8 = "(SELECT encoding FROM pragma_encoding()) = 'UTF-8'";

function affinity(declared: string, strict: boolean): Affinity {
  if (strict && declared === "ANY") return "blob";
  if (declared.includes("INT")) return "integer";
  if (/CHAR|CLOB|TEXT/u.test(declared)) return "text";
  if (declared === "" || declared.includes("BLOB")) return "blob";
  if (/REAL|FLOA|DOUB/u.test(declared)) return "real";
  return "numeric";
}

function ordinaryDefinition(sql: string): boolean {
  // CHECK and expression/partial indexes can run application-defined functions.
  // Conflict algorithms can silently skip rows or delete more than we captured.
  const tokens = (sql.match(/--[^\n\r\u0085\u2028\u2029]*|\/\*[\s\S]*?\*\/|'(?:''|[^'])*'|"(?:""|[^"])*"|`(?:``|[^`])*`|\[[^\]]*\]|[A-Za-z_][A-Za-z_0-9$]*|[^\s]/gu) ?? [])
    .filter((token) => !token.startsWith("--") && !token.startsWith("/*"));
  return tokens.every((token, i) => {
    const word = lower(token);
    if (["check", "conflict", "autoincrement"].includes(word)) return false;
    return word !== "collate" || collations.has(lower((tokens[i + 1] ?? "").replace(/^['"`\[]|['"`\]]$/gu, "")));
  });
}

async function catalog(read: Read, table: string, operation: Capture["operation"], rowsOnly = false, cap = MAX_CAPTURE_BYTES) {
  if (lower(table).startsWith("sqlite_")) ambiguous();
  const [info] = await read(
    `SELECT p.wr, p.strict, s.sql, ${utf8} AS utf8
     FROM pragma_table_list(?) p JOIN main.sqlite_schema s ON s.name = p.name COLLATE BINARY
     WHERE p.schema = 'main' AND p.type = 'table' AND s.type = 'table'`, [table],
  );
  if (!info || Number(info.utf8) !== 1 || typeof info.sql !== "string" || !ordinaryDefinition(info.sql)) ambiguous();
  const strict = Number(info.strict) === 1;
  const raw = await read(`SELECT name, type, pk, hidden FROM pragma_table_xinfo(?, 'main') ORDER BY cid`, [table]);
  // Bound SQL expression depth and require full logical row images.
  if (!raw.length || raw.length > 128 || raw.some((c) => Number(c.hidden) !== 0 || typeof c.name !== "string")) ambiguous();
  const columns = raw.map(({ name, type, pk }): Column => {
    const declared = String(type).toUpperCase();
    return { name: String(name), declared, affinity: affinity(declared, strict), pk: Number(pk) };
  });
  const pk = columns.flatMap((c, i) => c.pk > 0 ? [{ column: i, collation: "binary" }] : [])
    .sort((a, b) => columns[a.column].pk - columns[b.column].pk);
  if (!pk.length) requirePk();
  const [unsafe] = await read(
    `WITH ordinary AS MATERIALIZED (
       SELECT name FROM pragma_table_list() WHERE schema = 'main' AND type IN ('table', 'shadow')
     )
     SELECT 1 AS unsafe FROM main.sqlite_schema WHERE type = 'trigger' AND tbl_name = ? COLLATE NOCASE
     UNION ALL
     SELECT 1 FROM ordinary AS s CROSS JOIN pragma_foreign_key_list(s.name, 'main') AS f
       WHERE s.name = ? COLLATE NOCASE OR f."table" = ? COLLATE NOCASE
     LIMIT 1`, [table, table, table],
  );
  if (unsafe && !rowsOnly) ambiguous();
  const indexes = await read(`SELECT name, origin, partial FROM pragma_index_list(?, 'main')`, [table]);
  let pkIndex = false;
  for (const index of indexes) {
    if (Number(index.partial) !== 0 || typeof index.name !== "string") ambiguous();
    const parts = await read(
      `SELECT cid, name, coll FROM pragma_index_xinfo(?, 'main') WHERE key = 1 ORDER BY seqno`, [index.name],
    );
    if (!parts.length || parts.some(({ cid, coll }) => Number(cid) < 0 || !collations.has(lower(String(coll))))) ambiguous();
    if (index.origin !== "pk") continue;
    if (pkIndex || parts.length !== pk.length) ambiguous();
    pkIndex = true;
    parts.forEach((part, i) => {
      if (part.name !== columns[pk[i].column].name) ambiguous();
      pk[i].collation = lower(String(part.coll));
    });
  }
  const rowidPk = !pkIndex && Number(info.wr) === 0 && pk.length === 1 && columns[pk[0].column].declared === "INTEGER";
  if (!pkIndex && !rowidPk) ambiguous();
  // An unrelated implicit rowid is observable, and an inverse INSERT would infer a new one.
  if (operation === "delete" && !rowidPk && Number(info.wr) !== 1) ambiguous();
  const [{ image } = {}] = await read(`SELECT ${schemaImage} AS image`, []);
  if (typeof image !== "string") return ambiguous();
  if (encoder.encode(image).length > cap) captureLimit();
  return { columns, pk, strict, rowidPk, schema: image };
}

const keywords = new Set(["NULL", "TRUE", "FALSE", "IS", "NOT", "AND", "OR", "IN", "BETWEEN"]);
const safeOperators = new Set(["=", "<", ">", "<=", ">=", "<>", "!=", "+", "-", "*", "/", "%"]);
const isName = (t: Tok | undefined) => t?.t === "word" || t?.t === "qident";

function originalTokensMatch(sql: string, plan: MysqlPlan): boolean {
  // Unlike the common lexer, SQLite doesn't treat '#' as a comment or every
  // Unicode whitespace character as a separator outside quotes/comments.
  if (sql.includes("\0")) return false;
  for (const [part] of sql.matchAll(/--[^\n\r\u0085\u2028\u2029]*|\/\*[\s\S]*?\*\/|'(?:''|[^'])*'|"(?:""|[^"])*"|`(?:``|[^`])*`|[#]|[^\S \t\r\n\f]/gu)) {
    if (/^(?:#|[^\S \t\r\n\f])$/u.test(part)) return false;
  }
  // Do not accept statement separators hidden by the shared routine parser.
  const original = tokenize(sql, "sqlite");
  while (original.at(-1)?.t === ";") original.pop();
  return original.length === plan.tokens.length && original.every((token, i) =>
    token.t !== ";" && token.t === plan.tokens[i].t && token.v === plan.tokens[i].v && token.param === plan.tokens[i].param
  );
}

function projection(
  plan: MysqlPlan, dml: Dml, table: string, columns: Column[], params: unknown[], maxRows: number,
) {
  const toks = plan.tokens;
  let i = 0;
  const take = (type: Tok["t"], value?: string) => {
    const tok = toks[i++];
    if (tok?.t !== type || (value !== undefined && tok.up !== value)) return ambiguous();
    return tok;
  };
  const name = (): string => {
    const tok = toks[i++];
    return isName(tok) ? tok.v : ambiguous();
  };
  const column = (x: string) => {
    const idx = columns.findIndex((c) => lower(c.name) === lower(x));
    return idx < 0 ? ambiguous() : idx;
  };
  const target = () => {
    if (dml.target.schema !== null) {
      if (lower(name()) !== "main") ambiguous();
      take(".");
    }
    if (lower(name()) !== lower(table)) ambiguous();
  };
  const bindings: unknown[] = [];
  const bind = (value: unknown) => `\0${bindings.push(value) - 1}\0`;
  function expr(frag: MysqlPlan["sets"][number]["value"], from: boolean): string {
    if (frag === "default" || frag.s !== i || frag.e <= i) return ambiguous();
    const pieces: string[] = [];
    for (; i < frag.e; i++) {
      const t = toks[i];
      if (t.t === "param") {
        const x = params[t.param];
        if (!(x === null || typeof x === "string" || typeof x === "boolean" ||
          (typeof x === "number" && Number.isFinite(x)) ||
          (typeof x === "bigint" && BigInt.asIntN(64, x) === x) || x instanceof Uint8Array)) ambiguous();
        pieces.push(bind(typeof x === "boolean" ? Number(x) : x));
      } else if (t.t === "str") {
        pieces.push(bind(t.v));
      } else if (t.t === "num" || (t.t === "op" && safeOperators.has(t.v)) || ["(", ")", ","].includes(t.t)) {
        pieces.push(t.v);
      } else if (t.t === "word" && keywords.has(t.up) && toks[i + 1]?.t !== "." && toks[i - 1]?.t !== ".") {
        if (!from && !["NULL", "TRUE", "FALSE"].includes(t.up)) ambiguous();
        pieces.push(t.up);
      } else if (from && isName(t)) {
        const names = [t.v];
        while (toks[i + 1]?.t === "." && i + 2 < frag.e && isName(toks[i + 2])) {
          i += 2;
          names.push(toks[i].v);
        }
        const source = plan.alias ?? table;
        if (names.length > 3 || (names.length >= 2 && lower(names.at(-2)!) !== lower(source)) ||
          (names.length === 3 && (plan.alias !== null || lower(names[0]) !== "main")) ||
          toks[i + 1]?.t === "(" || (t.t === "word" && /^current_(?:date|time|timestamp)$/i.test(t.v))) ambiguous();
        pieces.push(`${ident(source)}.${ident(columns[column(names.at(-1)!)].name)}`);
      } else ambiguous();
    }
    return pieces.join(" ");
  }

  const written: number[] = [];
  const before = columns.map((_, n) => `o_${n}`);
  const after = columns.map((_, n) => `n_${n}`);
  const fields = [...(plan.kind === "insert" ? [] : before), ...(plan.kind === "delete" ? [] : after)];
  let sql: string;
  if (plan.kind === "insert") {
    take("word", "INSERT");
    take("word", "INTO");
    target();
    if (!plan.cols) return requirePk();
    take("(");
    const order = plan.cols.map((_, idx) => {
      if (idx > 0) take(",");
      return column(name());
    });
    take(")");
    if (columns.some((c, n) => c.pk && !order.includes(n))) requirePk();
    if (order.length !== columns.length || new Set(order).size !== columns.length || !plan.rows?.length) return ambiguous();
    take("word", "VALUES");
    if (plan.rows.length > maxRows) rowLimit();
    const rows = plan.rows.map((row, idx) => {
      if (idx > 0) take(",");
      take("(");
      if (row.length !== columns.length) ambiguous();
      const values = row.map((value, j) => {
        if (j > 0) take(",");
        return expr(value, false);
      });
      take(")");
      return `(${columns.map((_, n) => values[order.indexOf(n)]).join(", ")})`;
    });
    sql = `VALUES ${rows.join(", ")}`;
    written.push(...order);
  } else {
    take("word", plan.kind === "update" ? "UPDATE" : "DELETE");
    if (plan.kind === "delete") take("word", "FROM");
    target();
    if (plan.alias !== null) {
      take("word", "AS");
      if (name() !== plan.alias) ambiguous();
    }
    const source = ident(plan.alias ?? table);
    const old = columns.map((c) => `${source}.${ident(c.name)}`);
    const values: string[] = [];
    if (plan.kind === "update") {
      take("word", "SET");
      plan.sets.forEach(({ value }, j) => {
        if (j > 0) take(",");
        const idx = column(name());
        if (columns[idx].pk || written.includes(idx)) ambiguous();
        take("op", "=");
        written.push(idx);
        values[idx] = expr(value, true);
      });
    }
    let where = "";
    if (plan.where) {
      take("word", "WHERE");
      where = ` WHERE (${expr(plan.where, true)})`;
    }
    const valuesAfter = plan.kind === "update" ? old.map((x, n) => values[n] ?? x) : [];
    sql = `SELECT ${[...old, ...valuesAfter].join(", ")} FROM main.${ident(table)} AS ${source}${where} LIMIT ${maxRows + 1}`;
  }
  if (i !== toks.length) ambiguous(); // modifiers, RETURNING, LIMIT, conflict clauses, etc.
  // Original fragment order can differ from projection column order.
  const bound: unknown[] = [];
  sql = sql.replace(/\0(\d+)\0/gu, (_, offset) => {
    bound.push(bindings[Number(offset)]);
    return "?";
  });
  return { sql, fields, bound, written };
}

function prediction(x: string, c: Column): string {
  const kind = `typeof(${x})`;
  const integer = `CAST(${x} AS INTEGER)`;
  switch (c.affinity) {
    case "integer":
    case "numeric":
      return `CASE WHEN ${kind} = 'real' AND ${integer} = +${x}
        AND ${integer} > -9223372036854775808 AND ${integer} < 9223372036854775807 THEN ${integer} ELSE ${x} END`;
    case "real":
      return `CASE WHEN ${kind} = 'integer' THEN CAST(${x} AS REAL) WHEN ${kind} = 'real' AND +${x} = 0 THEN 0.0 ELSE ${x} END`;
    case "text":
      return `CASE WHEN ${kind} IN ('integer','real') THEN CAST(${x} AS TEXT) ELSE ${x} END`;
    default:
      return x;
  }
}

function allowedPrediction(raw: string, after: string, c: Column, strict: boolean, rowidPk: boolean): string {
  if (rowidPk && c.pk) return `typeof(${after}) = 'integer'`;
  if (strict && c.declared !== "ANY") return `typeof(${after}) IN ('null', '${c.affinity}')`;
  if (["integer", "numeric", "real"].includes(c.affinity)) return `typeof(${raw}) <> 'text'`;
  return "1";
}

function readCell(row: Record<string, unknown>, f: string): Cell {
  const kind = row[`type_${f}`];
  const value = row[f];
  if (kind === "null" && value === null) return { kind };
  if (kind === "real" && typeof value === "number" && Number.isFinite(value)) return { kind, value };
  if (typeof value === "string" &&
    ((kind === "integer" && /^-?(?:0|[1-9]\d*)$/u.test(value)) ||
      ((kind === "blob" || kind === "text") && /^(?:[0-9A-F]{2})*$/u.test(value)))) return { kind, value };
  return ambiguous();
}

const keyPredicate = (pk: Capture["pk"], col: (i: number) => string, value: (i: number) => string) =>
  pk.map(({ column, collation }) => `${col(column)} COLLATE ${ident(collation)} = ${value(column)}`).join(" AND ");

/** Reads the uploaded snapshot only; this deliberately never executes the original DML. */
export async function captureSqlite(
  session: { rollbackRead?: Read }, dml: Dml, sql: string, params: unknown[], table: LiveTable, maxRows: number, rowsOnly = false, maxCaptureBytes?: number,
): Promise<Capture> {
  const cap = captureByteLimit(maxCaptureBytes);
  const read = session.rollbackRead?.bind(session);
  if (!read || lower(table.schema) !== "main" || table.kind !== "table" ||
    dml.conflictUpdate || dml.replace ||
    !Number.isSafeInteger(maxRows) || maxRows < 1) return ambiguous();
  const plan = dml.plan as MysqlPlan;
  if (!Array.isArray(plan?.tokens) || plan.kind !== dml.operation || plan.order || plan.limit !== null ||
    !originalTokensMatch(sql, plan)) return ambiguous();
  const meta = await catalog(read, table.name, plan.kind, rowsOnly, cap);
  const { columns, pk, schema, strict, rowidPk } = meta;
  const query = projection(plan, dml, table.name, columns, params, maxRows);
  const changing = new Set(query.written.map((n) => `n_${n}`));
  const adjusted = query.fields.map((f) =>
    changing.has(f) ? prediction(f, columns[Number(f.slice(2))]) : f
  );
  const validated = query.fields.flatMap((f, n) => {
    if (!changing.has(f)) return [];
    const c = columns[Number(f.slice(2))];
    return [allowedPrediction(f, `(${adjusted[n]})`, c, strict, rowidPk)];
  });
  const key = plan.kind === "insert" ? "n" : "o";
  const duplicates = `EXISTS (SELECT 1 FROM normalized GROUP BY ${
    pk.map(({ column, collation }) => `${key}_${column} COLLATE ${ident(collation)}`).join(", ")
  } HAVING count(*) > 1)`;
  const occupied = plan.kind === "insert"
    ? `EXISTS (SELECT 1 FROM main.${ident(table.name)} AS t WHERE ${
      keyPredicate(pk, (n) => `t.${ident(columns[n].name)}`, (n) => `normalized.n_${n}`)
    })`
    : "0";
  const bytes = query.fields.map((f) => `CASE WHEN typeof(${f}) IN ('blob','text') THEN 2 * length(CAST(${f} AS BLOB)) ELSE 32 END`);
  const output = query.fields.flatMap((f) => [
    `typeof(${f}) AS type_${f}`,
    `CASE WHEN row_total <= ${maxRows} AND total_size <= ${cap} THEN CASE typeof(${f})
       WHEN 'integer' THEN CAST(${f} AS TEXT)
       WHEN 'text' THEN hex(CAST(${f} AS BLOB)) WHEN 'blob' THEN hex(${f})
       WHEN 'real' THEN ${f} END END AS ${f}`,
  ]);
  const result = await read(
    `WITH raw(${query.fields.join(", ")}) AS MATERIALIZED (${query.sql}),
     normalized(${query.fields.join(", ")}, valid) AS MATERIALIZED (
       SELECT ${adjusted.join(", ")}, ${validated.length ? validated.join(" AND ") : "1"} FROM raw
     ),
     bounded AS (
       SELECT *, count(*) OVER () AS row_total, sum(${bytes.join(" + ")}) OVER () AS total_size,
         ${duplicates} AS duplicates, ${occupied} AS occupied
       FROM normalized
     )
     SELECT valid, duplicates, occupied, total_size, ${output.join(", ")} FROM bounded`, query.bound,
  );
  if (result.length > maxRows) rowLimit();
  if (result.some((row) => Number(row.total_size) > cap)) captureLimit();
  if (result[0]) addCaptureBytes(0, Number(result[0].total_size) || 0, cap);
  const rows = result.map((row) => {
    const before = plan.kind === "insert" ? [] : columns.map((_, n) => readCell(row, `o_${n}`));
    const after = plan.kind === "delete" ? [] : columns.map((_, n) => readCell(row, `n_${n}`));
    if (pk.some(({ column }) => (plan.kind === "insert" ? after : before)[column].kind === "null")) requirePk();
    if (Number(row.valid) !== 1 || Number(row.occupied) !== 0 || Number(row.duplicates) !== 0) ambiguous();
    // Outside REAL-affinity columns SQLite can preserve negative real zero.
    // Core SQL equality/formatting cannot distinguish the two signs.
    if ([before, after].some((cells) => cells.some((cell, n) =>
      cell.kind === "real" && cell.value === 0 && columns[n].affinity !== "real"
    ))) ambiguous();
    return { before, after };
  });
  return { operation: plan.kind, table: table.name, schema, columns, pk, rows, written: query.written };
}

// Emit a finite IEEE-754 value exactly using powers of two. Re-parsing a
// decimal rendering of a JS number is not exact on all SQLite versions.
function realLiteral(value: number): string {
  if (value === 0) return Object.is(value, -0) ? "-0.0" : "0.0";
  const bits = new DataView(new ArrayBuffer(8));
  bits.setFloat64(0, value);
  const raw = bits.getBigUint64(0);
  const e = Number((raw >> 52n) & 2047n);
  const m = (raw & ((1n << 52n) - 1n)) | (e === 0 ? 0n : 1n << 52n);
  let exponent = Math.max(e, 1) - 1075;
  const terms = [`CAST(${value < 0 ? "-" : ""}${m} AS REAL)`];
  while (exponent !== 0) {
    const n = Math.min(Math.abs(exponent), 62);
    const power = 1n << BigInt(n);
    terms.push(exponent > 0 ? `${power}` : `(1.0 / ${power})`);
    exponent += exponent > 0 ? -n : n;
  }
  return `(${terms.join(" * ")})`;
}

function literal(cell: Cell): string {
  switch (cell.kind) {
    case "null": return "NULL";
    case "integer": return cell.value;
    case "text": return `CAST(X'${cell.value}' AS TEXT)`;
    case "blob": return `X'${cell.value}'`;
    case "real": return realLiteral(cell.value);
  }
}

function exact(col: string, cell: Cell): string {
  if (cell.kind === "null") return `${col} IS NULL`;
  const left = cell.kind === "text" || cell.kind === "blob" ? `CAST(${col} AS BLOB)` : `+${col}`;
  const right = cell.kind === "text" || cell.kind === "blob" ? `X'${cell.value}'` : literal(cell);
  return `(typeof(${col}) = '${cell.kind}' AND ${left} = ${right})`;
}

/** Run as one script on a dedicated connection, stopping on the first SQL error. */
export function emitSqliteRollbackSql(c: Capture, decisionId: string, capturedAt: string, sql: string): RollbackArtifact {
  const comment = (x: string) => x.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ");
  const header = [
    "-- CLAIX SURGICAL ROLLBACK SCRIPT",
    `-- Decision ID: ${comment(decisionId)}`,
    `-- Captured At: ${comment(capturedAt)}`,
    "-- Dialect: sqlite",
    `-- Operation: ${c.operation.toUpperCase()} on ${comment(c.table)}`,
    `-- Scope: rows (${c.rows.length} rows)`,
    `-- Original SQL: ${comment(sql.slice(0, 200))}`,
    "-- Run standalone on a dedicated connection, stopping on the first SQL error.",
    "-- Use only after the original write committed with the same parameter values and storage classes.",
    "-- Capture used an uploaded snapshot, not the live file. Verify that it matched the live pre-images",
    "-- immediately before the original write, and that the write affected exactly the captured rows.",
    "-- A post-image mismatch fails without changing data. A match does not prove execution or freshness:",
    "-- overwrites and deletes can hide stale pre-images, and intervening writes can leave identical values.",
    "-- The exact main schema, including other tables and index root pages, must match.",
  ].join("\n");
  if (!c.rows.length) return { scope: "rows", rowCount: 0, sql: `${header}\n-- Nothing to undo in the uploaded snapshot.\n` };
  const gate = `__claix_rollback_${crypto.randomUUID().replaceAll("-", "")}`;
  const table = ident(c.table);
  const main = `main.${table}`;
  const cols = c.columns.map((x) => ident(x.name));
  const assert = (ok: string, reason: string) =>
    `SELECT CASE WHEN (${ok}) THEN 1 ELSE RAISE(ROLLBACK, 'Claix rollback: ${reason}') END;`;
  const guard = (row: Cell[], exists: boolean) => {
    const key = keyPredicate(c.pk, (n) => cols[n], (n) => literal(row[n]));
    const check = exists
      ? `(SELECT count(*) = 1 AND sum(CASE WHEN ${
        row.flatMap((x, n) => !c.cas?.length || c.cas.includes(n) ? [exact(cols[n], x)] : []).join(" AND ")
      } THEN 1 ELSE 0 END) = 1 FROM ${main} WHERE ${key})`
      : `NOT EXISTS (SELECT 1 FROM ${main} WHERE ${key})`;
    return { key, check };
  };
  const pre: string[] = [assert(
    `${utf8} AND ${schemaImage} = ${string(c.schema)} COLLATE BINARY
     AND NOT EXISTS (SELECT 1 FROM temp.sqlite_schema WHERE
       (type IN ('table','view') AND name = ${string(c.table)} COLLATE NOCASE)
       OR (type = 'trigger' AND tbl_name = ${string(c.table)} COLLATE NOCASE))`,
    "target schema or namespace changed",
  )];
  const inverse: string[] = [];
  for (const row of c.rows) {
    const post = guard(c.operation === "delete" ? row.before : row.after, c.operation !== "delete");
    const restored = guard(c.operation === "insert" ? row.after : row.before, c.operation !== "insert");
    pre.push(assert(post.check, "post-image or row count changed"));
    // SQLite disallows qualified DML in trigger bodies. The checks above
    // pin name resolution to main and disallow interfering TEMP objects.
    if (c.operation === "delete") {
      inverse.push(`INSERT OR ABORT INTO ${table} (${cols.join(", ")}) VALUES (${row.before.map(literal).join(", ")});`);
    } else if (c.operation === "insert") {
      inverse.push(`DELETE FROM ${table} WHERE ${post.key};`);
    } else {
      inverse.push(`UPDATE OR ABORT ${table} SET ${
        c.written.map((n) => `${cols[n]} = ${literal(row.before[n])}`).join(", ")
      } WHERE ${post.key};`);
    }
    inverse.push(assert("changes() = 1", "expected exactly one changed row"), assert(restored.check, "inverse did not restore the expected state"));
  }
  // All inverse DML is inside one VM statement, even for runners that continue
  // after errors. A constraint failure aborts that statement; a failed guard
  // rolls back the transaction. No dangling unguarded DML follows it.
  const script = `${header}
BEGIN IMMEDIATE;
CREATE TEMP TABLE ${gate}(run INTEGER);
CREATE TEMP TRIGGER ${gate}_apply BEFORE INSERT ON temp.${gate}
BEGIN
${[...pre, ...inverse].join("\n")}
END;
INSERT OR ABORT INTO temp.${gate} VALUES (1);
DROP TABLE temp.${gate};
COMMIT;
`;
  if (encoder.encode(script).length > MAX_SQL_BYTES) {
    failRollback("rollback_payload_too_large", "The rollback script exceeds max_capture_bytes.");
  }
  return { sql: script, scope: "rows", rowCount: c.rows.length };
}
