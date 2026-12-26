import type { Session } from "../session.ts";
import type { Analysis, LiveTable } from "../types.ts";
import { addCaptureBytes, captureByteLimit, type Cell, failRollback, MAX_CAPTURE_BYTES, MAX_SQL_BYTES, payloadTooLarge, type RollbackArtifact } from "./types.ts";

type Dml = Extract<Analysis, { kind: "dml" }>;
type Operation = "insert" | "update" | "delete";
type Obj = Record<string, unknown>;
type Token = {
  kind: "word" | "ident" | "string" | "number" | "binary" | "param" | "symbol";
  text: string;
};
type Literal = {
  kind: "string" | "number" | "binary" | "null";
  sql: string;
  value: string;
};
type Assignment = Literal | { kind: "arithmetic"; sql: string };
type Column = {
  name: string;
  base: string;
  type: string;
  width: number;
  pk: number;
  nullable: boolean;
  computed: boolean;
  identity: boolean;
  collation?: string;
};
type Frame = { value: Cell; raw: Cell };
type Image = { before: Frame[]; after: Frame[] };
type Target = {
  schema: string;
  name: string;
  signature: string;
  columns: Column[];
  cas?: number[];
};

const ambiguous = () =>
  failRollback(
    "rollback_ambiguous_dml",
    "Guard cannot uniquely verify the values, rows, or side effects of this SQL Server write.",
  );
const noKey = () =>
  failRollback(
    "rollback_requires_pk",
    "SQL Server rollback needs an explicit, verifiable, unchanged primary key.",
  );
const tooMany = () =>
  failRollback(
    "rollback_row_limit",
    "The write exceeds the configured rollback row limit.",
  );
const invalidCapture = () =>
  failRollback(
    "rollback_capture_failed",
    "Guard could not verify the exact SQL Server row representation.",
  );

const quote = (name: string) => `[${name.replaceAll("]", "]]")}]`;
const unicode = (text: string) => `N'${text.replaceAll("'", "''")}'`;
const qualified = ({ schema, name }: { schema: string; name: string }) => `${quote(schema)}.${quote(name)}`;
// Both rollbackRead's SELECT gate and the TDS `?` binder scan quoted strings;
// they don't skip punctuation in bracket identifiers.
const safeName = (name: string) => name.length > 0 && name.length <= 128 && !/['";?\p{Cc}\p{Cf}]/u.test(name);
const integers = new Set(["tinyint", "smallint", "int", "bigint"]);
const decimal = new Set(["decimal", "numeric"]);
const strings = new Set(["char", "varchar", "nchar", "nvarchar"]);
const binaries = new Set(["binary", "varbinary"]);
const temporal = new Set([
  "date",
  "datetime",
  "smalldatetime",
  "datetime2",
  "datetimeoffset",
  "time",
]);
const numbers = new Set([
  ...integers,
  ...decimal,
  "real",
  "float",
  "money",
  "smallmoney",
  "bit",
]);
const asciiName = /^[A-Za-z0-9_]+$/u;
const hexBytes = /^(?:[0-9a-f]{2})*$/iu;

function lex(sql: string): Token[] {
  const out: Token[] = [];
  // Match a closed allowlist, including delimiters. Comments, variables,
  // quoted identifiers whose meaning depends on session SET options, and any
  // non-whitelisted shape never contribute SQL to a capture read.
  const token =
    /[ \t\r\n]+|(?:[Nn])?'(?:[^']|'')*'|\[(?:[^\]]|\]\])*\]|0[xX][0-9a-fA-F]*|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?|@[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_$]*|<>|!=|<=|>=|[?().,;=<>+*/%\-]/gyu;
  while (token.lastIndex < sql.length) {
    const m = token.exec(sql);
    if (!m) ambiguous();
    const text = m![0];
    if (/^[ \t\r\n]/u.test(text)) continue;
    if (
      out.length >= 50_000 ||
      /^(--|\/\*)/u.test(sql.slice(m!.index, m!.index + 2))
    ) ambiguous();
    const kind = /^(?:[Nn])?'/u.test(text)
      ? "string"
      : text.startsWith("[")
      ? "ident"
      : /^0[xX]/u.test(text)
      ? "binary"
      : /^(?:\d|\.\d)/u.test(text)
      ? "number"
      : /^[A-Za-z_]/u.test(text)
      ? "word"
      : text === "?" || text.startsWith("@")
      ? "param"
      : "symbol";
    out.push({ kind, text });
  }
  return out;
}

class Parser {
  private at = 0;
  private bound = 0;
  constructor(
    private readonly tokens: Token[],
    private readonly params: unknown[] = [],
  ) {}
  peek() {
    return this.tokens[this.at];
  }
  take(text: string): boolean {
    const t = this.peek();
    if (
      !t || (t.kind !== "word" && t.kind !== "symbol") ||
      t.text.toUpperCase() !== text
    ) return false;
    this.at++;
    return true;
  }
  need(text: string) {
    if (!this.take(text)) ambiguous();
  }
  name(): string {
    const t = this.peek();
    if (!t || (t.kind !== "word" && t.kind !== "ident")) return ambiguous();
    this.at++;
    const name = t.kind === "ident" ? t.text.slice(1, -1).replaceAll("]]", "]") : t.text;
    if (!safeName(name)) ambiguous();
    return name;
  }
  end(allowSemicolon = true) {
    if (allowSemicolon) this.take(";");
    if (this.peek() || this.bound !== this.params.length) ambiguous();
  }
  literal(): Literal {
    if (this.take("NULL")) return { kind: "null", sql: "NULL", value: "" };
    const minus = this.take("-");
    const t = this.peek();
    if (!t || (minus && t.kind !== "number")) return ambiguous();
    this.at++;
    if (t.kind === "param") {
      if (this.bound >= this.params.length) return ambiguous();
      const v = this.params[this.bound++];
      if (v === null) return { kind: "null", sql: "?", value: "" };
      if (
        typeof v === "string" || typeof v === "bigint" ||
        typeof v === "boolean" ||
        (typeof v === "number" && Number.isFinite(v) &&
          (!Number.isInteger(v) || Number.isSafeInteger(v)))
      ) {
        // SQL Server's TDS client binds all API values as NVARCHAR(MAX).
        return {
          kind: "string",
          sql: "?",
          value: typeof v === "boolean" ? (v ? "1" : "0") : String(v),
        };
      }
    }
    if (t.kind === "string") {
      return {
        kind: "string",
        sql: t.text,
        value: t.text.slice(t.text.indexOf("'") + 1, -1).replaceAll("''", "'"),
      };
    }
    if (t.kind === "number") {
      const sql = (minus ? "-" : "") + t.text;
      return { kind: "number", sql, value: sql };
    }
    if (t.kind === "binary" && t.text.length % 2 === 0) {
      return { kind: "binary", sql: t.text, value: t.text.slice(2) };
    }
    return ambiguous();
  }
}

function start(p: Parser, dml: Dml, table: LiveTable): Operation {
  const operation = p.take("INSERT")
    ? "insert"
    : p.take("UPDATE")
    ? "update"
    : p.take("DELETE")
    ? "delete"
    : ambiguous();
  if (
    dml.operation !== operation || dml.replace || dml.conflictUpdate ||
    dml.refs.length || table.kind !== "table"
  ) ambiguous();
  if (operation === "insert") p.take("INTO");
  if (operation === "delete") p.need("FROM");
  // Guard already resolved the live table. Accept the same unqualified name
  // agents send (`orders`) and a schema-qualified name (`dbo.orders`). Compare
  // exact names so a different default schema cannot silently retarget.
  const first = p.name();
  if (p.take(".")) {
    if (first !== table.schema || p.name() !== table.name) ambiguous();
  } else if (first !== table.name) {
    ambiguous();
  }
  if (!safeName(table.schema) || !safeName(table.name)) ambiguous();
  return operation;
}

function validLiteral(c: Column, lit: Literal) {
  const { kind, value } = lit;
  if (kind === "null") {
    if (lit.sql === "?" && binaries.has(c.base)) ambiguous();
    return;
  }
  const base = c.base;
  if (strings.has(base) && kind === "string") return;
  if (binaries.has(base) && kind === "binary") return;
  if (numbers.has(base)) {
    if (kind === "number") return;
    if (
      kind === "string" && /^[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/u.test(value)
    ) return;
  }
  if (
    base === "uniqueidentifier" && kind === "string" &&
    /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/iu.test(value)
  ) return;
  if (kind === "string" && temporal.has(base)) {
    const isoDate = /^\d{8}$/u;
    const isoTime = /^\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?$/u;
    const isoStamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?$/u;
    const isoOffset = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})$/u;
    if (
      (base === "date" && isoDate.test(value)) ||
      (base === "time" && isoTime.test(value)) ||
      (base === "datetimeoffset" && isoOffset.test(value)) ||
      (["datetime", "datetime2", "smalldatetime"].includes(base) &&
        isoStamp.test(value))
    ) return;
  }
  ambiguous();
}

function parseWrite(
  p: Parser,
  operation: Operation,
  target: Target,
  maxRows: number,
) {
  const cols = target.columns.filter((c) => !c.computed);
  const get = (name: string) => cols.findIndex((c) => c.name === name);
  const index = () => {
    const i = get(p.name());
    if (i < 0) ambiguous();
    return i;
  };
  const written: number[] = [];
  const values: string[][] = [];
  const sets = new Map<number, Assignment>();
  const condition = (depth = 0): string => {
    if (depth > 32) return ambiguous();
    const primary = () => {
      if (p.take("(")) {
        const inner = condition(depth + 1);
        p.need(")");
        return `(${inner})`;
      }
      const c = cols[index()];
      const ref = `t.${quote(c.name)}`;
      if (p.take("IS")) {
        const not = p.take("NOT");
        p.need("NULL");
        return `${ref} IS ${not ? "NOT " : ""}NULL`;
      }
      const op = ["=", "<>", "!=", "<", ">", "<=", ">="].find((o) => p.take(o));
      if (!op) return ambiguous();
      const lit = p.literal();
      if (lit.kind === "null") ambiguous();
      validLiteral(c, lit);
      return `${ref} ${op} ${lit.sql}`;
    };
    let sql = primary();
    while (true) {
      const op = p.take("AND") ? "AND" : p.take("OR") ? "OR" : null;
      if (!op) return sql;
      sql += ` ${op} ${primary()}`;
    }
  };
  if (operation === "insert") {
    if (cols.some((c) => c.pk && c.identity)) noKey();
    if (cols.some((c) => c.identity)) ambiguous();
    p.need("(");
    do {
      const i = index();
      if (written.includes(i)) ambiguous();
      written.push(i);
    } while (p.take(","));
    p.need(")");
    if (cols.some((c, i) => c.pk && !written.includes(i))) noKey();
    if (written.length !== cols.length) ambiguous(); // Defaults, omitted columns and generated keys are opaque.
    p.need("VALUES");
    do {
      if (values.length >= Math.min(maxRows, 1000)) tooMany();
      p.need("(");
      const row = written.map((i, j) => {
        if (j) p.need(",");
        const lit = p.literal();
        validLiteral(cols[i], lit);
        return lit.sql;
      });
      p.need(")");
      values.push(row);
    } while (p.take(","));
  } else if (operation === "update") {
    p.need("SET");
    do {
      const i = index();
      const c = cols[i];
      if (c.pk) noKey();
      if (c.identity || sets.has(i)) ambiguous();
      p.need("=");
      const next = p.peek();
      if (
        next?.kind === "ident" ||
        (next?.kind === "word" && next.text.toUpperCase() !== "NULL")
      ) {
        const from = cols[index()];
        const op = p.take("+") ? "+" : p.take("-") ? "-" : null;
        if (!op || !integers.has(from.base) || !integers.has(c.base)) {
          ambiguous();
        }
        const lit = p.literal();
        if (
          lit.kind !== "number" || !/^\d{1,10}$/u.test(lit.value) ||
          Number(lit.value) > 2_147_483_647
        ) ambiguous();
        sets.set(i, {
          kind: "arithmetic",
          sql: `t.${quote(from.name)} ${op} ${lit.sql}`,
        });
      } else {
        const lit = p.literal();
        validLiteral(c, lit);
        sets.set(i, lit);
      }
    } while (p.take(","));
    written.push(...sets.keys());
  }
  const where = operation !== "insert" && p.take("WHERE") ? `WHERE ${condition()}` : "";
  p.end();
  return { cols, written, values, sets, where };
}

// Keep metadata visibility and non-table effects in the same predicate used by
// preflight and the inverse. SELECT is enough to see a table the login can
// already read; explicit metadata denials can obscure otherwise invisible effects.
function catalog(schema: string, name: string, rowsOnly = false): string {
  const sideEffects = rowsOnly ? "" : `
  AND OBJECTPROPERTY(t.object_id, 'TableHasForeignRef') = 0
  AND NOT EXISTS (SELECT 1 FROM sys.triggers AS tr WHERE tr.parent_id = t.object_id AND tr.is_disabled = 0)
  AND NOT EXISTS (SELECT 1 FROM sys.foreign_keys AS fk WHERE fk.referenced_object_id = t.object_id)`;
  return `SELECT m.doc, CONVERT(varchar(64), HASHBYTES('SHA2_256', m.doc), 2) AS signature
FROM sys.tables AS t
JOIN sys.schemas AS s ON s.schema_id = t.schema_id
CROSS APPLY (SELECT (SELECT extra.* FROM sys.tables AS extra WHERE extra.object_id = t.object_id
  FOR JSON PATH, WITHOUT_ARRAY_WRAPPER) AS doc) AS features
CROSS APPLY (SELECT (
  SELECT CONVERT(nvarchar(128), SERVERPROPERTY('ServerName')) AS server_name,
    CONVERT(nvarchar(128), SERVERPROPERTY('ProductVersion')) AS server_version,
    DB_NAME() AS database_name, DB_ID() AS database_id,
    CONVERT(nvarchar(128), DATABASEPROPERTYEX(DB_NAME(), 'Collation')) AS database_collation,
    t.object_id, t.create_date, t.modify_date, s.name AS [schema], t.name,
    JSON_QUERY((SELECT c.column_id, c.name, ty.name AS base, c.max_length AS width,
      c.precision, c.scale, c.collation_name AS collation, c.is_nullable AS nullable,
      c.is_ansi_padded AS padded, c.is_identity AS [identity], c.is_computed AS computed,
      cc.definition, cc.is_persisted, COLUMNPROPERTY(c.object_id, c.name, 'IsDeterministic') AS deterministic,
      CONVERT(nvarchar(128), id.seed_value) AS seed,
      CONVERT(nvarchar(128), id.increment_value) AS increment_value, id.is_not_for_replication,
      c.default_object_id, COALESCE(pk.key_ordinal, 0) AS pk
      FROM sys.columns AS c
      JOIN sys.types AS ty ON ty.user_type_id = c.user_type_id
      LEFT JOIN sys.computed_columns AS cc ON cc.object_id = c.object_id AND cc.column_id = c.column_id
      LEFT JOIN sys.identity_columns AS id ON id.object_id = c.object_id AND id.column_id = c.column_id
      OUTER APPLY (SELECT i.key_ordinal FROM sys.indexes AS ix JOIN sys.index_columns AS i
        ON i.object_id = ix.object_id AND i.index_id = ix.index_id
        WHERE ix.object_id = c.object_id AND ix.is_primary_key = 1 AND i.column_id = c.column_id
          AND i.key_ordinal > 0) AS pk
      WHERE c.object_id = t.object_id
      ORDER BY c.column_id FOR JSON PATH, INCLUDE_NULL_VALUES)) AS [columns],
    JSON_QUERY((SELECT ix.index_id, ix.name, ix.type, ix.is_unique, ix.is_primary_key,
      ix.is_unique_constraint, ix.filter_definition, ix.is_disabled,
      JSON_QUERY((SELECT i.column_id, i.key_ordinal, i.is_descending_key, i.is_included_column
        FROM sys.index_columns AS i WHERE i.object_id = ix.object_id AND i.index_id = ix.index_id
        ORDER BY i.index_column_id FOR JSON PATH, INCLUDE_NULL_VALUES)) AS [columns]
      FROM sys.indexes AS ix WHERE ix.object_id = t.object_id ORDER BY ix.index_id
      FOR JSON PATH, INCLUDE_NULL_VALUES)) AS indexes
  FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER
) AS doc) AS m
WHERE s.name = ${schema} AND t.name = ${name}
  AND s.name NOT IN (N'sys', N'INFORMATION_SCHEMA', N'guest')
  AND (
    HAS_PERMS_BY_NAME(QUOTENAME(s.name) + N'.' + QUOTENAME(t.name), 'OBJECT', 'VIEW DEFINITION') = 1
    OR HAS_PERMS_BY_NAME(QUOTENAME(s.name) + N'.' + QUOTENAME(t.name), 'OBJECT', 'SELECT') = 1
    OR HAS_PERMS_BY_NAME(QUOTENAME(s.name) + N'.' + QUOTENAME(t.name), 'OBJECT', 'CONTROL') = 1
  )
  AND NOT EXISTS (SELECT 1 FROM sys.database_permissions AS dp JOIN sys.user_token AS u
    ON u.principal_id = dp.grantee_principal_id WHERE dp.state = 'D'
      AND dp.permission_name IN ('VIEW DEFINITION', 'VIEW SECURITY DEFINITION', 'SELECT', 'CONTROL'))
  AND t.is_ms_shipped = 0 AND t.is_memory_optimized = 0 AND t.temporal_type = 0
  AND t.is_filetable = 0 AND t.is_external = 0 AND t.is_remote_data_archive_enabled = 0
  AND t.is_tracked_by_cdc = 0 AND t.is_replicated = 0 AND t.is_merge_published = 0
  AND t.is_sync_tran_subscribed = 0 AND t.has_replication_filter = 0
  AND COALESCE(JSON_VALUE(features.doc, '$.ledger_type'), '0') = '0'
  AND COALESCE(JSON_VALUE(features.doc, '$.is_node'), 'false') = 'false'
  AND COALESCE(JSON_VALUE(features.doc, '$.is_edge'), 'false') = 'false'
  AND COALESCE(JSON_VALUE(features.doc, '$.data_retention_period'), '-1') = '-1'
  ${sideEffects}
  AND NOT EXISTS (SELECT 1 FROM sys.check_constraints AS ck WHERE ck.parent_object_id = t.object_id)
  AND NOT EXISTS (SELECT 1 FROM sys.fulltext_indexes AS fi WHERE fi.object_id = t.object_id)
  AND NOT EXISTS (SELECT 1 FROM sys.change_tracking_tables AS ct WHERE ct.object_id = t.object_id)
  AND NOT EXISTS (SELECT 1 FROM sys.security_predicates AS p WHERE p.target_object_id = t.object_id)
  AND NOT EXISTS (SELECT 1 FROM sys.views AS v JOIN sys.indexes AS vi ON vi.object_id = v.object_id AND vi.index_id > 0)
  AND NOT EXISTS (SELECT 1 FROM sys.indexes AS ix WHERE ix.object_id = t.object_id
    AND (ix.type NOT IN (0, 1, 2) OR ix.ignore_dup_key = 1 OR ix.is_disabled = 1))
  AND NOT EXISTS (SELECT 1 FROM sys.columns AS c WHERE c.object_id = t.object_id
    AND (c.user_type_id <> c.system_type_id OR c.generated_always_type <> 0 OR c.is_hidden = 1
      OR c.is_filestream = 1 OR c.is_column_set = 1 OR c.is_masked = 1 OR c.encryption_type IS NOT NULL
      OR c.rule_object_id <> 0))`;
}

function native(c: Obj): string {
  const { base, width, precision, scale, collation } = c;
  if (typeof base !== "string" || !Number.isInteger(width)) return ambiguous();
  if (strings.has(base) || binaries.has(base)) {
    if (
      strings.has(base) &&
      (typeof collation !== "string" || !asciiName.test(collation))
    ) ambiguous();
    if (Number(width) > 0 && ["char", "varchar", "binary", "varbinary"].includes(base) && c.padded !== true) {
      ambiguous();
    }
    const utf16 = base.startsWith("n");
    const n = Number(width) / (utf16 ? 2 : 1);
    if (width === -1 && ["varchar", "nvarchar", "varbinary"].includes(base)) {
      return `${base}(max)`;
    }
    if (!Number.isInteger(n) || n < 1 || n > (utf16 ? 4000 : 8000)) {
      return ambiguous();
    }
    return `${base}(${n})`;
  }
  if (decimal.has(base)) {
    if (
      !Number.isInteger(precision) || !Number.isInteger(scale) ||
      Number(precision) < 1 ||
      Number(precision) > 38 || Number(scale) < 0 ||
      Number(scale) > Number(precision)
    ) ambiguous();
    return `${base}(${precision},${scale})`;
  }
  if (["datetime2", "datetimeoffset", "time"].includes(base)) {
    if (!Number.isInteger(scale) || Number(scale) < 0 || Number(scale) > 7) {
      ambiguous();
    }
    return `${base}(${scale})`;
  }
  if (base === "float") {
    if (precision !== 24 && precision !== 53) return ambiguous();
    return `float(${precision})`;
  }
  if (numbers.has(base) || temporal.has(base) || base === "uniqueidentifier") {
    return base;
  }
  return ambiguous(); // rowversion, SQL_VARIANT, LOBs, XML, spatial, UDTs, etc.
}

// Computed columns are regenerated, never written or read into an image.
// Only pure arithmetic over stored native columns and literals is allowed.
function verifyComputed(expr: unknown, cols: Column[]) {
  if (typeof expr !== "string" || !expr || expr.length > 8192) {
    return ambiguous();
  }
  const p = new Parser(lex(expr));
  const term = (depth: number) => {
    if (depth > 32) ambiguous();
    if (p.take("(")) {
      sum(depth + 1);
      p.need(")");
    } else if (p.peek()?.kind === "ident" || p.peek()?.kind === "word") {
      const name = p.name();
      if (
        !cols.some((c) => !c.computed && c.name === name && numbers.has(c.base))
      ) ambiguous();
    } else if (p.literal().kind !== "number") ambiguous();
  };
  const product = (depth: number) => {
    term(depth);
    while (p.take("*") || p.take("/") || p.take("%")) term(depth);
  };
  const sum = (depth: number) => {
    product(depth);
    while (p.take("+") || p.take("-")) product(depth);
  };
  sum(0);
  p.end(false);
}

function targetMetadata(row: Obj | undefined, table: LiveTable, cap = MAX_CAPTURE_BYTES): Target {
  if (
    !row || typeof row.doc !== "string" || row.doc.length > cap ||
    typeof row.signature !== "string" || !/^[0-9a-f]{64}$/iu.test(row.signature)
  ) return ambiguous();
  const doc = JSON.parse(row.doc) as Obj;
  if (
    !doc || doc.schema !== table.schema || doc.name !== table.name ||
    !Array.isArray(doc.columns) || !doc.columns.length ||
    doc.columns.length > 128
  ) return ambiguous();
  const names = new Set<string>();
  const columns = (doc.columns as Obj[]).map((c): Column => {
    if (
      !c || typeof c.name !== "string" || !safeName(c.name) ||
      names.has(c.name) ||
      typeof c.computed !== "boolean" || typeof c.identity !== "boolean" ||
      typeof c.nullable !== "boolean" ||
      !Number.isSafeInteger(c.pk) || Number(c.pk) < 0 ||
      c.is_not_for_replication === true
    ) return ambiguous();
    names.add(c.name);
    return {
      name: c.name,
      base: String(c.base),
      type: native(c),
      width: Number(c.width),
      pk: Number(c.pk),
      computed: c.computed,
      identity: c.identity,
      nullable: c.nullable,
      collation: typeof c.collation === "string" ? c.collation : undefined,
    };
  });
  const keys = columns.filter((c) => c.pk).sort((a, b) => a.pk - b.pk);
  if (
    !keys.length ||
    keys.some((c, i) => c.computed || c.nullable || c.pk !== i + 1)
  ) noKey();
  for (let i = 0; i < columns.length; i++) {
    const c = columns[i];
    if (c.computed) {
      if (doc.columns[i].deterministic !== 1) ambiguous();
      verifyComputed(doc.columns[i].definition, columns);
    }
    if (
      c.identity &&
      (c.computed || c.nullable || typeof doc.columns[i].seed !== "string" ||
        typeof doc.columns[i].increment_value !== "string" ||
        (!integers.has(c.base) &&
          !(decimal.has(c.base) && doc.columns[i].scale === 0)))
    ) ambiguous();
  }
  return {
    schema: table.schema,
    name: table.name,
    signature: row.signature,
    columns,
  };
}

const raw = (expr: string) => `CONVERT(varbinary(max), ${expr})`;
const storage = (c: Column, expr: string) => {
  const collate = strings.has(c.base) ? ` COLLATE ${c.collation}` : "";
  return `CONVERT(${c.type}, (${expr})${collate})${collate}`;
};
const rawCarrier = (c: Column) => c.base === "nchar" || c.base === "nvarchar" || binaries.has(c.base);
// ISO style 126 preserves a datetimeoffset's original offset; 127 emits UTC.
const style = (c: Column) =>
  c.base === "float" || c.base === "real"
    ? 3
    : c.base === "money" || c.base === "smallmoney"
    ? 2
    : c.base === "date"
    ? 112
    : temporal.has(c.base)
    ? 126
    : undefined;
const carrier = (c: Column, expr: string) =>
  rawCarrier(c) ? raw(expr) : raw(
    `CONVERT(nvarchar(max), ${expr}${style(c) === undefined ? "" : `, ${style(c)}`})`,
  );
function restore(c: Column, bytes: string) {
  if (binaries.has(c.base)) return `CONVERT(${c.type}, ${bytes})`;
  const expr = `CONVERT(nvarchar(max), ${bytes})`;
  if (strings.has(c.base)) return storage(c, expr);
  const format = temporal.has(c.base) && c.base !== "datetimeoffset" && c.base !== "time" ? `, ${style(c)}` : "";
  return `CONVERT(${c.type}, ${expr}${format})`;
}
const same = (a: string, b: string) => `DATALENGTH(${a}) = DATALENGTH(${b}) AND ${a} = ${b}`;

function snapshotSql(
  target: Target,
  operation: Operation,
  plan: ReturnType<typeof parseWrite>,
  maxRows: number,
  cap = MAX_CAPTURE_BYTES,
): string {
  const { cols, written, values, sets, where } = plan;
  const table = qualified(target);
  const key = cols.flatMap((c, i) => c.pk ? [i] : []);
  const insert = operation === "insert";
  const del = operation === "delete";
  const old = insert ? [] : cols.map((c, i) => `t.${quote(c.name)} AS o_${i}`);
  const newInputs = insert ? written.map((i) => `v_${i}`) : [...sets].map(([i, value]) => `${value.sql} AS v_${i}`);
  const source = insert
    ? `SELECT ${newInputs.join(", ")} FROM (VALUES ${values.map((row) => `(${row.join(", ")})`).join(", ")})
      AS src (${written.map((i) => `v_${i}`).join(", ")})`
    : `SELECT TOP (${maxRows + 1}) ${
      [...old, ...newInputs].join(", ")
    } FROM ${table} AS t ${where}`;
  const columns = [
    ...(insert ? [] : cols.map((c, i) => ({ c, field: `o_${i}` }))),
    ...(del ? [] : cols.map((c, i) => ({ c, field: `n_${i}` }))),
  ];
  const nullOnly = new Set(
    insert
      ? written.filter((_, j) => values.every((row) => row[j] === "NULL"))
      : [...sets].filter(([, value]) => value.sql === "NULL").map(([i]) => i),
  );
  const put = del
    ? []
    : cols.map((c, i) =>
      `${
        nullOnly.has(i) ? `CONVERT(${c.type}, NULL)` : written.includes(i) ? storage(c, `src.v_${i}`) : `src.o_${i}`
      } AS n_${i}`
    );
  const invalid = written.flatMap((i) => {
    const c = cols[i];
    const input = `src.v_${i}`;
    const checks: string[] = c.nullable ? [] : [`${input} IS NULL`];
    // CAST can silently truncate when an INSERT/UPDATE assignment would fail.
    // Require the unpadded input to fit before modeling the destination.
    const wide = strings.has(c.base) ? `${c.base.startsWith("n") ? "nvarchar" : "varchar"}(max)` : null;
    if (wide && c.width >= 0 && !nullOnly.has(i)) {
      checks.push(
        `DATALENGTH(CONVERT(${wide}, ${input} COLLATE ${c.collation})) > ${c.width}`,
      );
    } else if (binaries.has(c.base) && c.width >= 0) {
      checks.push(`DATALENGTH(${input}) > ${c.width}`);
    }
    return checks;
  });
  const collision = insert
    ? `CASE WHEN COUNT_BIG(*) OVER (PARTITION BY ${key.map((i) => `r.n_${i}`).join(", ")}) <> 1
      OR EXISTS (SELECT 1 FROM ${table} AS existing WHERE ${
      key.map((i) => `existing.${quote(cols[i].name)} = r.n_${i}`).join(" AND ")
    })
      THEN 1 ELSE 0 END`
    : "0";
  const frames = columns.flatMap(({ c, field }) => {
    const expr = `r.${field}`;
    return [`${raw(expr)} AS b_${field}`, `${carrier(c, expr)} AS v_${field}`];
  });
  const wireFields = columns.flatMap((
    { field },
  ) => [`b_${field}`, `v_${field}`]);
  // Bound the bytes before TDS encodes any LOBs. Comparing lengths in addition
  // to varbinary equality distinguishes trailing zero bytes.
  const len = wireFields.map((f) => `COALESCE(DATALENGTH(b.${f}), CONVERT(bigint, 0))`).join(" + ");
  const roundTrips = columns.map(({ field }) => `(b.b_${field} IS NOT NULL AND COALESCE(ok.f_${field}, 0) = 0)`);
  return `SELECT q.row_total, q.byte_total, q.occupied, q.invalid, q.lossy,
    ${
    wireFields.map((f) =>
      `CASE WHEN q.row_total <= ${maxRows} AND q.byte_total <= ${cap}
      THEN CONVERT(varchar(max), q.${f}, 1) END AS ${f}`
    ).join(",\n    ")
  }
FROM (
  SELECT b.*, COUNT_BIG(*) OVER () AS row_total, SUM(${len}) OVER () AS byte_total,
    CASE WHEN ${roundTrips.join(" OR ")} THEN 1 ELSE 0 END AS lossy
  FROM (
    SELECT ${frames.join(",\n      ")}, ${collision} AS occupied, r.invalid
    FROM (
      SELECT ${
    [
      ...old.map((_, i) => `src.o_${i}`),
      ...put,
      invalid.length ? `CASE WHEN ${invalid.join(" OR ")} THEN 1 ELSE 0 END AS invalid` : "0 AS invalid",
    ].join(",\n        ")
  }
      FROM (${source}) AS src
    ) AS r
  ) AS b
  CROSS APPLY (SELECT ${
    columns.map(({ c, field }) => {
      const roundtrip = raw(restore(c, `b.v_${field}`));
      return `CASE WHEN ${same(`b.b_${field}`, roundtrip)} THEN 1 ELSE 0 END AS f_${field}`;
    }).join(",\n    ")
  }) AS ok
) AS q`;
}

function captureImages(
  rows: Obj[],
  operation: Operation,
  cols: Column[],
  maxRows: number,
  cap = MAX_CAPTURE_BYTES,
): Image[] {
  if (
    rows.length > maxRows || rows.some((r) => Number(r.row_total) > maxRows)
  ) tooMany();
  const seen = new Set<string>();
  const cell = (r: Obj, f: string): Cell => {
    const v = r[f];
    if (v === null) return v;
    // Style 1 preserves an explicit 0x prefix even for a zero-byte value, so
    // empty values don't rely on the TDS client's zero-length PLP handling.
    if (
      typeof v === "string" && v.startsWith("0x") && hexBytes.test(v.slice(2))
    ) return v.slice(2).toLowerCase();
    return invalidCapture();
  };
  let bytes = 0;
  const frame = (r: Obj, f: string): Frame => {
    const raw = cell(r, `b_${f}`);
    const value = cell(r, `v_${f}`);
    if ((raw === null) !== (value === null)) invalidCapture();
    bytes = addCaptureBytes(bytes, ((raw?.length ?? 0) + (value?.length ?? 0)) / 2, cap);
    return { raw, value };
  };
  return rows.map((r) => {
    if (
      Number(r.row_total) !== rows.length || r.byte_total == null ||
      !Number.isSafeInteger(Number(r.byte_total)) || Number(r.byte_total) < 0 ||
      Number(r.byte_total) > cap || r.lossy !== 0
    ) {
      if (Number(r.byte_total) > cap) payloadTooLarge();
      invalidCapture();
    }
    if (r.occupied !== 0 || r.invalid !== 0) ambiguous();
    const before = operation === "insert" ? [] : cols.map((_, i) => frame(r, `o_${i}`));
    const after = operation === "delete" ? [] : cols.map((_, i) => frame(r, `n_${i}`));
    const keys = cols.flatMap((c, i) => c.pk ? [(operation === "insert" ? after : before)[i].raw] : []);
    if (keys.includes(null)) noKey();
    const key = JSON.stringify(keys);
    if (seen.has(key)) ambiguous();
    seen.add(key);
    return { key, before, after };
  }).sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
}

function emit(
  target: Target,
  operation: Operation,
  cols: Column[],
  written: number[],
  rows: Image[],
  decisionId: string,
  capturedAt: string,
  original: string,
  rowsOnly = false,
): RollbackArtifact {
  const table = qualified(target);
  const col = (i: number) => quote(cols[i].name);
  const bytes = (hex: Cell) => hex === null ? "NULL" : `0x${hex}`;
  const typed = (i: number, x: Frame) => restore(cols[i], bytes(x.value));
  const keys = cols.flatMap((c, i) => c.pk ? [i] : []);
  const matchKey = (image: Frame[]) => keys.map((i) => `${col(i)} = ${typed(i, image[i])}`).join(" AND ");
  const cas = (target as { cas?: number[] }).cas;
  const match = (image: Frame[]) =>
    [
      matchKey(image),
      ...image.flatMap((f, i) => !cas?.length || cas.includes(i) ? [f.raw === null ? `${col(i)} IS NULL` : same(raw(col(i)), bytes(f.raw))] : []),
    ].join(" AND ");
  const identity = operation === "delete" ? cols.findIndex((c) => c.identity) : -1;
  const identityChecks = identity < 0 ? [] : rows.map(({ before }) => {
    const v = before[identity];
    if (v.value === null) return invalidCapture();
    return `IF @claix_identity_current < ${
      typed(identity, v)
    } THROW 51000, 'Claix rollback: identity counter would advance', 1;`;
  });
  const scope = `-- Scope: rows (${rows.length} rows)`;
  const comment = (text: string) => text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ");
  const header = [
    "-- CLAIX SURGICAL ROLLBACK SCRIPT",
    "-- Dialect: sqlserver",
    `-- Decision ID: ${comment(decisionId)}`,
    `-- Captured At: ${comment(capturedAt)}`,
    `-- Operation: ${operation.toUpperCase()} on ${comment(table)}`,
    scope,
    `-- Original SQL: ${comment(original.slice(0, 200))}`,
    "-- Review carefully. Use only after the original statement committed.",
    "-- This is a preflight snapshot, not proof the statement executed.",
  ].join("\n");
  if (!rows.length) {
    return {
      sql: `${header}\n-- No rows captured.\n`,
      scope: "rows",
      rowCount: 0,
    };
  }
  const effects = rows.flatMap(({ before, after }) => {
    const check = "IF @@ROWCOUNT <> 1 THROW 51000, 'Claix rollback: expected exactly one matching row', 1;";
    if (operation === "insert") {
      return [`DELETE FROM ${table} WHERE ${match(after)};`, check];
    }
    const statement = operation === "delete"
      ? `IF EXISTS (SELECT 1 FROM ${table} WHERE ${
        matchKey(before)
      }) THROW 51000, 'Claix rollback: primary key already exists', 1;
INSERT INTO ${table} (${cols.map((_, i) => col(i)).join(", ")}) VALUES (${
        before.map((f, i) => typed(i, f)).join(", ")
      });`
      : `UPDATE ${table} SET ${written.map((i) => `${col(i)} = ${typed(i, before[i])}`).join(", ")} WHERE ${
        match(after)
      };`;
    return [
      statement,
      check,
      `IF NOT EXISTS (SELECT 1 FROM ${table} WHERE ${match(before)})
  THROW 51000, 'Claix rollback: restored image does not match', 1;`,
    ];
  });
  const changes = effects.join("\n");
  const checkIdentity = identity < 0 ? "" : `
DECLARE @claix_identity_current decimal(38,0);
SELECT @claix_identity_current = CONVERT(decimal(38,0), last_value)
FROM sys.identity_columns WHERE object_id = OBJECT_ID(${unicode(table)}, 'U');
IF @claix_identity_current IS NULL THROW 51000, 'Claix rollback: identity counter unavailable', 1;
${identityChecks.join("\n")}`;
  // A SET inside sp_executesql reverts when that batch returns, so
  // IDENTITY_INSERT must be switched on in the same batch as the INSERTs.
  const writes = identity < 0
    ? changes
    : `SET IDENTITY_INSERT ${table} ON;\n${changes}\nSET IDENTITY_INSERT ${table} OFF;`;
  const schemaGuard = `IF NOT EXISTS (SELECT 1 FROM (
${catalog(unicode(target.schema), unicode(target.name), rowsOnly)}
) AS m WHERE m.signature = '${target.signature}')
  THROW 51000, 'Claix rollback: target table or schema changed', 1;`;
  // Compile the actual writes only after the guard. Lower-level compilation
  // errors (dropped table, renamed column, etc.) are catchable by the outer TRY.
  const sql = `${header}
IF @@TRANCOUNT <> 0
BEGIN
  RAISERROR ('Claix rollback must be run without an existing transaction', 16, 1);
  RETURN;
END;
SET IMPLICIT_TRANSACTIONS OFF;
SET XACT_ABORT ON;
SET ANSI_NULLS ON;
SET ANSI_PADDING ON;
SET ANSI_WARNINGS ON;
SET ARITHABORT ON;
SET CONCAT_NULL_YIELDS_NULL ON;
SET QUOTED_IDENTIFIER ON;
SET NUMERIC_ROUNDABORT OFF;
BEGIN TRY
  BEGIN TRANSACTION;
  ${schemaGuard}
  ${schemaGuard}
  ${identity < 0 ? "" : checkIdentity}
  EXEC sys.sp_executesql ${unicode(writes)};
  COMMIT TRANSACTION;
END TRY
BEGIN CATCH
  IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
  THROW;
END CATCH;
`;
  if (new TextEncoder().encode(sql).length > MAX_SQL_BYTES) payloadTooLarge();
  return { sql, scope: "rows", rowCount: rows.length };
}

/** Read-only preflight for a single verified T-SQL write. Never submit the inverse to rollbackRead. */
export async function prepareSqlServerRollback(
  session: Pick<Session, "rollbackRead">,
  dml: Dml,
  sql: string,
  params: unknown[],
  table: LiveTable,
  maxRows: number,
  decisionId: string,
  capturedAt: string,
  rowsOnly = false,
  casColumns: string[] = [],
  ignoreColumns: string[] = [],
  operationHint: "insert" | "update" | "delete" = "update",
  maxCaptureBytes?: number,
): Promise<RollbackArtifact> {
  const cap = captureByteLimit(maxCaptureBytes);
  if (
    !session.rollbackRead || !Number.isSafeInteger(maxRows) || maxRows < 1 ||
    maxRows > 25_000 ||
    sql.length > 200_000 || params.length > 2000
  ) return ambiguous();
  const p = new Parser(lex(sql), params);
  const operation = start(p, dml, table);
  const meta = catalog("?", "?", rowsOnly);
  const args = [table.schema, table.name];
  const first = await session.rollbackRead(meta, args);
  if (first.length !== 1) return ambiguous();
  const target = targetMetadata(first[0], table, cap);
  const plan = parseWrite(p, operation, target, maxRows);
  const rows = await session.rollbackRead(
    snapshotSql(target, operation, plan, maxRows, cap),
    params,
  );
  // A second metadata read closes over capture-time DDL that would otherwise
  // produce an inverse combining two different layouts.
  const last = await session.rollbackRead(meta, args);
  if (
    last.length !== 1 || last[0].signature !== target.signature ||
    last[0].doc !== first[0].doc
  ) return ambiguous();
  const images = captureImages(rows, operation, plan.cols, maxRows, cap);
  if (operation === "insert" && images.length !== plan.values.length) {
    return invalidCapture();
  }
  const ignore = new Set(ignoreColumns.map((name) => name.toLowerCase()));
  const wanted = operation === "update"
    ? (casColumns.length ? casColumns : plan.cols.map((col) => col.name))
    : plan.cols.map((col) => col.name).filter((name) => !ignore.has(name.toLowerCase()));
  const cas = wanted.flatMap((name) => {
    const index = plan.cols.findIndex((col) => col.name === name || col.name.toLowerCase() === name.toLowerCase());
    return index < 0 ? [] : [index];
  });
  const artifact = emit(
    { ...target, cas },
    operation,
    plan.cols,
    plan.written,
    images,
    decisionId,
    capturedAt,
    sql,
    rowsOnly,
  );
  const { probesFromSqlServer } = await import("./probes.ts");
  return {
    ...artifact,
    scope: rowsOnly ? "rows_only" : artifact.scope,
    probes: probesFromSqlServer({
      schema: target.schema,
      table: target.name,
      columns: plan.cols,
      operation,
      rows: images,
    }),
  };
}
