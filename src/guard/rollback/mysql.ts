import type { MysqlConnection } from "../../db/mysql.ts";
import {
  MAX_MYSQL_INSERT_ROWS,
  quoteMysql,
  type Tok,
  tokenize,
} from "../mysql.ts";
import type { Session } from "../session.ts";
import type { Analysis, LiveTable } from "../types.ts";
import {
  type Cell,
  failRollback,
  addCaptureBytes,
  captureByteLimit,
  MAX_CAPTURE_BYTES,
  MAX_SQL_BYTES,
  payloadTooLarge,
  type MysqlApplyColumn,
  type MysqlApplyMeta,
  RollbackApplyRefused,
  type RollbackArtifact,
  type RollbackVerifyPlan,
} from "./types.ts";

type Dml = Extract<Analysis, { kind: "dml" }>;
type Server = "mysql" | "mariadb";
type RecordRow = Record<string, unknown>;
type Column =
  & {
    name: string;
    pk: boolean;
    nullable: boolean;
    auto: boolean;
    fingerprint: string;
    /** ON UPDATE CURRENT_TIMESTAMP: the server rewrites it on every changing UPDATE. */
    onUpdate: boolean;
  }
  & (
    | { kind: "integer"; min: bigint; max: bigint }
    | { kind: "text"; chars: number; bytes: number }
    | { kind: "decimal"; precision: number; scale: number }
    | { kind: "temporal"; fsp: number }
  );
type Image = Cell[];
type Change = { before: Image | null; after: Image | null; keys: string[] };
type Assignments = Map<number, Cell>;
type Plan =
  | { operation: "insert"; rows: Image[]; duplicate: Assignments | null }
  | {
    operation: "update" | "delete";
    keys: string[][];
    assignments: Assignments;
  };

/** Everything the inverse needs: the manual procedure and the automatic apply share it. */
export type MysqlRollbackPlan = {
  server: Server;
  schema: string;
  table: string;
  tableId: string;
  columns: MysqlApplyColumn[];
  pk: number[];
  upsert: boolean;
  rowsOnly: boolean;
  rows: Change[];
  cas?: number[];
};

export type MysqlRollbackCapture = Omit<MysqlRollbackPlan, "columns" | "rowsOnly"> & {
  columns: Column[];
  operation: Plan["operation"];
  rowsOnly?: boolean;
};

const namePattern = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const hexPattern = /^(?:[0-9A-F]{2})*$/;
const decimalPattern = /^-?[0-9]{1,20}$/;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Session of the manual script and of the automatic apply. Same time_zone as the capture session. */
export const MYSQL_ROLLBACK_SESSION = [
  "SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_BACKSLASH_ESCAPES,NO_AUTO_VALUE_ON_ZERO'",
  "SET SESSION time_zone = '+00:00'",
  "SET SESSION div_precision_increment = 30",
  "SET SESSION foreign_key_checks = 1, SESSION unique_checks = 1",
] as const;

function ambiguous(): never {
  return failRollback(
    "rollback_ambiguous_dml",
    "Guard cannot unambiguously check this MySQL write for rollback.",
  );
}
function requiresPk(): never {
  return failRollback(
    "rollback_requires_pk",
    "MySQL rollback needs every column of an explicit integer primary key.",
  );
}
function rowLimit(): never {
  return failRollback(
    "rollback_row_limit",
    "The write exceeds the configured row limit for rollback.",
  );
}
function unverified(): never {
  return failRollback(
    "rollback_capture_failed",
    "Guard could not verify the MySQL rollback capture.",
  );
}
function unverifiedMetadata(): never {
  return failRollback(
    "rollback_ambiguous_dml",
    "Guard could not confirm the InnoDB table has no triggers or inbound foreign keys.",
  );
}
function onUpdateColumn(): never {
  return failRollback(
    "rollback_ambiguous_dml",
    "The table has an ON UPDATE CURRENT_TIMESTAMP column the statement does not assign, so the server would rewrite it.",
  );
}

const hexBytes = Array.from(
  { length: 256 },
  (_, i) => i.toString(16).padStart(2, "0").toUpperCase(),
);
function hex(text: string): string {
  let encoded = "";
  for (const byte of encoder.encode(text)) encoded += hexBytes[byte];
  return encoded;
}
function unhex(text: string): string {
  const bytes = new Uint8Array(text.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(text.slice(i * 2, i * 2 + 2), 16);
  }
  return decoder.decode(bytes);
}
const textSql = (text: string) => `CONVERT(X'${hex(text)}' USING utf8mb4)`;
const binary = (expr: string) => `CAST(${expr} AS BINARY)`;
const exactName = (column: string, value: string) =>
  `${binary(column)} = ${binary(value)}`;
const qualified = (schema: string, name: string) =>
  `${quoteMysql(schema)}.${quoteMysql(name)}`;

function integer(value: unknown): string | null {
  const text = typeof value === "number" && Number.isSafeInteger(value) ||
      typeof value === "bigint" ||
      typeof value === "string"
    ? String(value)
    : "";
  return decimalPattern.test(text) ? text : null;
}

function flag(value: unknown): boolean {
  if ([true, 1, 1n, "1"].includes(value as never)) return true;
  if ([false, 0, 0n, "0"].includes(value as never)) return false;
  return unverified();
}

function engine(version: unknown, comment: unknown): Server {
  if (typeof version !== "string" || typeof comment !== "string") {
    return ambiguous();
  }
  if (/^(?:10\.(?:[6-9]|[1-9]\d)|11\.\d+)\.\d+-MariaDB\b/i.test(version)) {
    return "mariadb";
  }
  if (
    /^8\.(?:0|4)\.\d+\b/.test(version) &&
    /^MySQL (?:Community|Enterprise) Server\b/i.test(comment)
  ) return "mysql";
  return ambiguous();
}

const relation = (alias: string, s: string, t: string) =>
  `${exactName(`${alias}.TABLE_SCHEMA`, s)} AND ${
    exactName(`${alias}.TABLE_NAME`, t)
  }`;

function tableIdQuery(server: Server, dictName: string): string {
  const dictionary = server === "mysql" ? "INNODB_TABLES" : "INNODB_SYS_TABLES";
  return `(SELECT CAST(x.TABLE_ID AS CHAR) FROM information_schema.${dictionary} x WHERE ${
    exactName("x.NAME", dictName)
  })`;
}

function competingUnique(s: string, t: string): string {
  return `EXISTS (SELECT 1 FROM information_schema.STATISTICS i
    WHERE ${
    relation("i", s, t)
  } AND i.NON_UNIQUE = 0 AND i.INDEX_NAME <> 'PRIMARY')`;
}

const currentGrantee =
  `CONCAT(QUOTE(SUBSTRING_INDEX(CURRENT_USER(), '@', 1)), '@', QUOTE(SUBSTRING_INDEX(CURRENT_USER(), '@', -1)))`;
const globalGrant = (priv: "TRIGGER" | "PROCESS") =>
  `EXISTS (SELECT 1 FROM information_schema.USER_PRIVILEGES g
    WHERE ${
    exactName("g.GRANTEE", currentGrantee)
  } AND g.PRIVILEGE_TYPE = '${priv}')`;

// INFORMATION_SCHEMA.TRIGGERS silently filters rows without TRIGGER. An empty
// result is only evidence after proving direct privileges. Do not rely on role
// inheritance, wildcard schema grants, or a potentially partially revoked grant.
function canSeeTriggers(server: Server, s: string, t: string): string {
  const global = server === "mysql" ? "@@GLOBAL.partial_revokes = 0 AND " : "";
  return `(
    CURRENT_USER() REGEXP '^[A-Za-z0-9_]+@[A-Za-z0-9_.:%-]+$' AND (
      EXISTS (SELECT 1 FROM information_schema.TABLE_PRIVILEGES g
        WHERE ${relation("g", s, t)} AND ${
    exactName("g.GRANTEE", currentGrantee)
  } AND g.PRIVILEGE_TYPE = 'TRIGGER')
      OR (${global}${globalGrant("TRIGGER")})
    )
  )`;
}

// InnoDB FK dictionary: reject inbound FKs (other tables → this). Outbound
// child→parent FKs are allowed; restore DML keeps foreign_key_checks on.
function unsafeTable(
  server: Server,
  s: string,
  t: string,
  dict: string,
): string {
  const foreign = server === "mysql" ? "INNODB_FOREIGN" : "INNODB_SYS_FOREIGN";
  return `(
    NOT EXISTS (SELECT 1 FROM information_schema.TABLES t
      WHERE ${
    relation("t", s, t)
  } AND t.TABLE_TYPE = 'BASE TABLE' AND t.ENGINE = 'InnoDB')
    OR NOT ${canSeeTriggers(server, s, t)}
    OR EXISTS (SELECT 1 FROM information_schema.TRIGGERS g
      WHERE ${exactName("g.EVENT_OBJECT_SCHEMA", s)} AND ${
    exactName("g.EVENT_OBJECT_TABLE", t)
  })
    OR EXISTS (SELECT 1 FROM information_schema.${foreign} f
      WHERE LOWER(f.REF_NAME) = LOWER(${dict}))
  )`;
}

// Hash each column independently; GROUP_CONCAT can silently truncate a table signature.
const fingerprint =
  `SHA2(JSON_ARRAY(c.COLUMN_NAME, c.ORDINAL_POSITION, c.DATA_TYPE, c.COLUMN_TYPE,
  c.IS_NULLABLE, c.COLUMN_KEY, c.EXTRA, c.COLUMN_DEFAULT, c.CHARACTER_SET_NAME, c.COLLATION_NAME,
  c.CHARACTER_MAXIMUM_LENGTH, c.CHARACTER_OCTET_LENGTH), 256)`;

const intSizes: Record<string, number> = {
  tinyint: 8,
  smallint: 16,
  mediumint: 24,
  int: 32,
  bigint: 64,
};
const textTypes = new Set([
  "varchar",
  "tinytext",
  "text",
  "mediumtext",
  "longtext",
]);

// MySQL: "DEFAULT_GENERATED", "[DEFAULT_GENERATED ]on update CURRENT_TIMESTAMP[(n)]".
// MariaDB: "" for a DEFAULT-only column, "on update current_timestamp([n])".
const extraPattern =
  /^(?:auto_increment|(DEFAULT_GENERATED)?\s*(on update current_timestamp(?:\([0-6]?\))?)?)$/i;

function column(row: RecordRow): Column {
  const { name, datatype, coltype, nullable, charset, extra, keytype, fp } =
    row;
  const extraMatch = typeof extra === "string"
    ? extraPattern.exec(extra.trim())
    : null;
  if (
    typeof name !== "string" || !namePattern.test(name) ||
    typeof datatype !== "string" || typeof coltype !== "string" ||
    !extraMatch ||
    (nullable !== "YES" && nullable !== "NO") ||
    typeof keytype !== "string" || typeof fp !== "string" ||
    !/^[0-9a-f]{64}$/.test(fp)
  ) ambiguous();
  const onUpdate = extraMatch[2] !== undefined;
  const common = {
    name,
    nullable: nullable === "YES",
    pk: flag(row.is_pk),
    auto: /^auto_increment$/i.test(String(extra).trim()),
    fingerprint: fp,
    onUpdate,
  };
  if (
    onUpdate && datatype !== "timestamp" && datatype !== "datetime"
  ) ambiguous();
  if (
    Object.hasOwn(intSizes, datatype) &&
    new RegExp(`^${datatype}(?:\\([0-9]{1,3}\\))?(?: unsigned)?$`).test(
      coltype,
    ) && charset === null
  ) {
    const unsigned = coltype.endsWith(" unsigned");
    const magnitude = 1n << BigInt(intSizes[datatype] - (unsigned ? 0 : 1));
    return {
      ...common,
      kind: "integer",
      min: unsigned ? 0n : -magnitude,
      max: magnitude - 1n,
    };
  }
  if (
    (datatype === "decimal" || datatype === "numeric") && charset === null &&
    !common.auto
  ) {
    const match = /^(?:decimal|numeric)\(([0-9]{1,2}),([0-9]{1,2})\)$/.exec(
      coltype,
    );
    if (match) {
      const precision = Number(match[1]);
      const scale = Number(match[2]);
      if (precision >= 1 && precision <= 65 && scale >= 0 && scale <= 30 && scale <= precision) {
        return { ...common, kind: "decimal", precision, scale };
      }
    }
  }
  if (
    (datatype === "timestamp" || datatype === "datetime") && charset === null &&
    !common.auto
  ) {
    const match = /^(?:timestamp|datetime)(?:\(([0-6])\))?$/.exec(coltype);
    const fsp = Number(match?.[1] ?? 0);
    const declared = row.fsp_limit;
    if (
      match &&
      (declared === null || declared === undefined || Number(declared) === fsp)
    ) {
      return { ...common, kind: "temporal", fsp };
    }
  }
  if (textTypes.has(datatype) && charset === "utf8mb4" && !common.auto) {
    const chars = Number(integer(row.char_limit));
    const bytes = Number(integer(row.byte_limit));
    if (
      chars > 0 && bytes > 0 && Number.isSafeInteger(chars) &&
      Number.isSafeInteger(bytes)
    ) {
      return { ...common, kind: "text", chars, bytes };
    }
  }
  return ambiguous();
}

const decimalValue = /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?$/;
const temporalValue =
  /^(([0-9]{4})-([0-9]{2})-([0-9]{2}) [0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,6}))?$/;

/**
 * The text MySQL returns for CAST(column AS BINARY): DECIMAL keeps exactly
 * `scale` digits, DATETIME/TIMESTAMP exactly `fsp`. A predicted post-image must
 * use the same text, or the compare-and-set reads it as drift. A value the
 * server would round or overflow is not predictable, so it is rejected.
 */
export function decimalText(
  col: { precision: number; scale: number },
  value: unknown,
): string | null {
  const text = typeof value === "number" && Number.isFinite(value)
    ? String(value)
    : typeof value === "string"
    ? value.trim()
    : null;
  if (text === null || text.length > 80) return null;
  const match = decimalValue.exec(text);
  if (!match) return null;
  const [, sign, whole, frac = ""] = match;
  // DECIMAL(p,p) has no integer digits, but MySQL still prints a leading "0".
  if ((whole === "0" ? 0 : whole.length) > col.precision - col.scale) return null;
  if (frac.replace(/0+$/, "").length > col.scale) return null;
  const fraction = frac.padEnd(col.scale, "0").slice(0, col.scale);
  const zero = /^0*$/.test(whole + fraction);
  return `${sign && !zero ? "-" : ""}${whole}${col.scale > 0 ? `.${fraction}` : ""}`;
}

export function temporalText(col: { fsp: number }, value: unknown): string | null {
  if (typeof value !== "string") return null;
  const match = temporalValue.exec(value);
  if (!match) return null;
  // Zero dates convert to NULL or warn depending on sql_mode.
  if (match[2] === "0000" || match[3] === "00" || match[4] === "00") return null;
  const frac = match[5] ?? "";
  if (frac.replace(/0+$/, "").length > col.fsp) return null;
  return col.fsp > 0
    ? `${match[1]}.${frac.padEnd(col.fsp, "0").slice(0, col.fsp)}`
    : match[1];
}

function valueFor(col: Column, value: unknown, cap = MAX_CAPTURE_BYTES): Cell {
  if (value === null && col.nullable) return null;
  if (col.kind === "integer") {
    const exact = integer(value);
    if (exact === null) return ambiguous();
    const num = BigInt(exact);
    if (num < col.min || num > col.max || (col.auto && num <= 0n)) {
      return ambiguous();
    }
    return hex(String(num));
  }
  if (col.kind === "decimal") {
    const text = decimalText(col, value);
    return text === null ? ambiguous() : hex(text);
  }
  if (col.kind === "temporal") {
    const text = temporalText(col, value);
    return text === null ? ambiguous() : hex(text);
  }
  if (
    typeof value !== "string" || /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value) ||
    value.length > cap ||
    [...value].length > col.chars || encoder.encode(value).length > col.bytes
  ) return ambiguous();
  return hex(value);
}

// A deliberately separate, smaller grammar than policy evaluation. Only a
// single canonical DML form with scalar literals/binds and explicit key tuples
// can reach the capture SELECT. No original expression is copied into SQL.
function readPlan(
  sql: string,
  params: unknown[],
  dml: Dml,
  columns: Column[],
  pk: number[],
  maxRows: number,
  cap = MAX_CAPTURE_BYTES,
): Plan {
  // Comments and nonstandard line terminators can tokenize differently under
  // different client encodings. Values containing them can still be bound.
  if (
    sql.includes("\0") || /--|#|\/\*|\r(?!\n)|[\u0085\u2028\u2029]/.test(sql)
  ) return ambiguous();
  const tokens = tokenize(sql);
  if (tokens.at(-1)?.t === ";") tokens.pop();
  if (tokens.filter((t) => t.t === "param").length !== params.length) {
    ambiguous();
  }
  let at = 0;
  let boundBytes = 0;
  const word = (w: string) => {
    const tok = tokens[at];
    if (tok?.t !== "word" || tok.up !== w) return false;
    at++;
    return true;
  };
  const punct = (type: Tok["t"], value?: string) => {
    const tok = tokens[at];
    if (tok?.t !== type || (value !== undefined && tok.v !== value)) {
      return false;
    }
    at++;
    return true;
  };
  const check = (condition: boolean) => {
    if (!condition) ambiguous();
  };
  const ident = () => {
    const tok = tokens[at++];
    if (
      !(tok?.t === "word" || tok?.t === "qident") || !namePattern.test(tok.v)
    ) return ambiguous();
    return tok.v;
  };
  const target = () => {
    const first = ident();
    if (punct(".")) {
      check(first === dml.target.schema && ident() === dml.target.name);
    } else check(dml.target.schema === null && first === dml.target.name);
  };
  const idx = () => {
    const name = ident().toLowerCase();
    const i = columns.findIndex((c) => c.name.toLowerCase() === name);
    if (i < 0) return ambiguous();
    return i;
  };
  const readValue = (i: number) => {
    const negative = punct("op", "-");
    const tok = tokens[at++];
    let raw: unknown;
    if (
      tok?.t === "num" &&
      (columns[i].kind === "integer" || columns[i].kind === "decimal")
    ) {
      raw = `${negative ? "-" : ""}${tok.v}`;
    } else if (!negative && tok?.t === "str") raw = tok.v;
    else if (!negative && tok?.t === "param") raw = params[tok.param];
    else if (!negative && tok?.t === "word" && tok.up === "NULL") raw = null;
    else if (
      !negative && tok?.t === "word" && tok.up === "DEFAULT" && columns[i].pk
    ) return requiresPk();
    else return ambiguous();
    if (raw === null && columns[i].pk) return requiresPk();
    const cell = valueFor(columns[i], raw, cap);
    boundBytes += (cell?.length ?? 0) / 2;
    if (boundBytes > cap) payloadTooLarge();
    return cell;
  };
  const list = <T>(item: () => T): T[] => {
    check(punct("("));
    const values = [item()];
    while (punct(",")) values.push(item());
    check(punct(")"));
    return values;
  };
  const assignments = (): Assignments => {
    const result: Assignments = new Map();
    do {
      const i = idx();
      check(
        !columns[i].pk && !columns[i].auto && !result.has(i) &&
          punct("op", "="),
      );
      result.set(i, readValue(i));
    } while (punct(","));
    return result;
  };
  if (word("INSERT")) {
    check(dml.operation === "insert" && !dml.replace && word("INTO"));
    target();
    if (tokens[at]?.t !== "(") return requiresPk();
    const indexes = list(idx);
    if (!pk.every((i) => indexes.includes(i))) return requiresPk();
    check(
      new Set(indexes).size === columns.length &&
        indexes.length === columns.length && word("VALUES"),
    );
    const rows: Image[] = [];
    do {
      if (rows.length === maxRows) rowLimit();
      let n = 0;
      const values = list(() => {
        if (n >= indexes.length) return ambiguous();
        return readValue(indexes[n++]);
      });
      check(values.length === columns.length);
      const image: Image = [];
      indexes.forEach((i, j) => {
        image[i] = values[j];
      });
      rows.push(image);
    } while (punct(","));
    let duplicate: Assignments | null = null;
    if (word("ON")) {
      check(word("DUPLICATE") && word("KEY") && word("UPDATE"));
      duplicate = assignments();
    }
    check(dml.conflictUpdate === (duplicate !== null) && at === tokens.length);
    return { operation: "insert", rows, duplicate };
  }
  const operation = word("UPDATE")
    ? "update"
    : word("DELETE") && word("FROM")
    ? "delete"
    : ambiguous();
  check(operation === dml.operation);
  target();
  const sets = operation === "update"
    ? (check(word("SET")), assignments())
    : new Map<number, Cell>();
  if (!word("WHERE")) return requiresPk();
  const equality = new Map<number, string>();
  do {
    const i = idx();
    if (!pk.includes(i) || equality.has(i)) return requiresPk();
    const keyValue = () => {
      const literalNumber = tokens[at]?.t === "num" ||
        tokens[at]?.t === "op" && tokens[at].v === "-";
      const key = unhex(readValue(i) ?? requiresPk());
      // MySQL can compare an integer to a string/double through DOUBLE. Above
      // the safe-integer range that can match *more* rows than this exact key.
      if (!literalNumber && !Number.isSafeInteger(Number(key))) {
        return ambiguous();
      }
      return key;
    };
    if (equality.size === 0 && pk.length === 1 && word("IN")) {
      let n = 0;
      const keys = list(() => {
        if (++n > maxRows) rowLimit();
        return [keyValue()];
      });
      check(at === tokens.length);
      return { operation, keys, assignments: sets };
    }
    check(punct("op", "="));
    equality.set(i, keyValue());
  } while (word("AND"));
  if (pk.length !== equality.size) return requiresPk();
  check(at === tokens.length);
  return {
    operation,
    keys: [pk.map((i) => equality.get(i)!)],
    assignments: sets,
  };
}

const matchingKeys = (
  columns: { name: string }[],
  pk: number[],
  value: (i: number) => string,
) =>
  pk.map((i, j) =>
    `${quoteMysql(columns[i].name)} = CAST(${value(j)} AS DECIMAL(20,0))`
  ).join(" AND ");

function imageKeys(image: Image, pk: number[]): string[] {
  return pk.map((i) => unhex(image[i] ?? requiresPk()));
}

/** Only this read-only session may prepare the before-image. No runtime DML or locks. */
export async function captureMysql(
  session: Pick<Session, "rollbackRead">,
  dml: Dml,
  sql: string,
  params: unknown[],
  table: LiveTable,
  maxRows: number,
  rowsOnly = false,
  maxCaptureBytes?: number,
): Promise<MysqlRollbackCapture> {
  const cap = captureByteLimit(maxCaptureBytes);
  const read = session.rollbackRead?.bind(session);
  if (
    !read || table.kind !== "table" || !namePattern.test(table.schema) ||
    !namePattern.test(table.name) ||
    /^(mysql|information_schema|sys|performance_schema)$/i.test(table.schema) ||
    dml.refs.length || table.name !== dml.target.name ||
    (dml.target.schema !== null && table.schema !== dml.target.schema)
  ) return ambiguous();
  if (!Number.isSafeInteger(maxRows) || maxRows < 1) return rowLimit();
  maxRows = Math.min(maxRows, MAX_MYSQL_INSERT_ROWS);
  const [identity] = await read(
    "SELECT VERSION() AS version, @@version_comment AS version_comment, DATABASE() AS db, @@session.time_zone AS tz",
    [],
  );
  const server = engine(identity?.version, identity?.version_comment);
  if (dml.target.schema === null && identity.db !== table.schema) {
    return ambiguous();
  }
  // TIMESTAMP text depends on the session time zone; the inverse runs under '+00:00'.
  if (identity.tz !== "+00:00") return unverified();
  const target = qualified(table.schema, table.name);
  const [authority] = await read(
    `SELECT ${canSeeTriggers(server, "n.s", "n.t")} AS visible_triggers, ${
      globalGrant("PROCESS")
    } AS visible_fks
     FROM (SELECT ? AS s, ? AS t) n`,
    [table.schema, table.name],
  );
  if (
    !authority || !flag(authority.visible_triggers) ||
    !flag(authority.visible_fks)
  ) return unverifiedMetadata();
  // Open the target without reading any row, taking the normal metadata lock
  // inside the caller's READ ONLY transaction for the catalog and data reads.
  await read(`SELECT 1 FROM ${target} LIMIT 0`, []);
  const metadata = await read(
    `SELECT c.COLUMN_NAME AS name, c.DATA_TYPE AS datatype, c.COLUMN_TYPE AS coltype, c.IS_NULLABLE AS nullable,
      c.CHARACTER_SET_NAME AS charset, c.EXTRA AS extra, c.COLUMN_KEY AS keytype, c.CHARACTER_MAXIMUM_LENGTH AS char_limit,
      c.CHARACTER_OCTET_LENGTH AS byte_limit, c.DATETIME_PRECISION AS fsp_limit, ${fingerprint} AS fp,
      EXISTS (SELECT 1 FROM information_schema.STATISTICS i WHERE ${
      relation("i", "n.s", "n.t")
    }
        AND i.INDEX_NAME = 'PRIMARY' AND ${
      exactName("i.COLUMN_NAME", "c.COLUMN_NAME")
    }) AS is_pk,
      ${tableIdQuery(server, "n.dict_name")} AS table_id, ${
      unsafeTable(server, "n.s", "n.t", "n.dict_name")
    } AS unsafe_table,
      ${competingUnique("n.s", "n.t")} AS competing_unique
     FROM (SELECT ? AS s, ? AS t, ? AS dict_name) n
     JOIN information_schema.COLUMNS c ON ${relation("c", "n.s", "n.t")}
     ORDER BY c.ORDINAL_POSITION LIMIT 257`,
    [table.schema, table.name, `${table.schema}/${table.name}`],
  );
  const tableId = metadata[0]?.table_id;
  if (
    metadata.length === 0 || metadata.length > 256 ||
    typeof tableId !== "string" || !/^[1-9]\d{0,19}$/.test(tableId) ||
    (!rowsOnly && metadata.some((m) => flag(m.unsafe_table)))
  ) {
    return unverifiedMetadata();
  }
  if (rowsOnly) {
    const [engine] = await read(
      `SELECT 1 AS ok FROM information_schema.TABLES t
       WHERE ${relation("t", "?", "?")} AND t.TABLE_TYPE = 'BASE TABLE' AND t.ENGINE = 'InnoDB'`,
      [table.schema, table.name],
    );
    if (!engine) return unverifiedMetadata();
  }
  const columns = metadata.map(column);
  const pk = columns.flatMap((c, i) => c.pk ? [i] : []);
  if (
    pk.length === 0 ||
    pk.some((i) => columns[i].kind !== "integer" || columns[i].nullable)
  ) return requiresPk();
  const plan = readPlan(sql, params, dml, columns, pk, maxRows, cap);
  const upsert = plan.operation === "insert" && plan.duplicate !== null;
  if (upsert && metadata.some((m) => flag(m.competing_unique))) {
    return ambiguous();
  }
  // The server rewrites ON UPDATE columns on any changing UPDATE unless the
  // statement assigns them, so the post-image would not be predictable.
  const rewrites = plan.operation === "update"
    ? plan.assignments
    : plan.operation === "insert"
    ? plan.duplicate
    : null;
  if (
    rewrites && columns.some((c, i) => c.onUpdate && !rewrites.has(i))
  ) return onUpdateColumn();
  const keys = plan.operation === "insert"
    ? plan.rows.map((r) => imageKeys(r, pk))
    : plan.keys;
  const requested = new Set(keys.map((key) => JSON.stringify(key)));
  if (requested.size !== keys.length) return ambiguous();
  const fields = columns.map((c, i) => ({
    name: quoteMysql(c.name),
    alias: `c_${i}`,
  }));
  const encoded = fields.map(({ name, alias }) =>
    `HEX(${binary(name)}) AS ${alias}`
  );
  const sizes = fields.map(({ name }) =>
    `COALESCE(OCTET_LENGTH(${binary(name)}), 0)`
  );
  const where = keys.map(() => `(${matchingKeys(columns, pk, () => "?")})`)
    .join(" OR ");
  const captured = await read(
    `SELECT total_bytes > ${cap} AS too_large, ${
      fields.map(({ alias }) =>
        `CASE WHEN total_bytes <= ${cap} THEN ${alias} END AS ${alias}`
      ).join(", ")
    } FROM (
      SELECT ${encoded.join(", ")}, SUM(${
      sizes.join(" + ")
    }) OVER () AS total_bytes
      FROM (SELECT ${
      fields.map(({ name }) => name).join(", ")
    } FROM ${target} FORCE INDEX (PRIMARY)
            WHERE ${where} LIMIT ${maxRows + 1}) bounded
    ) sized`,
    keys.flat(),
  );
  if (captured.length > maxRows) return rowLimit();
  const images = new Map<string, Image>();
  let bytes = 0;
  for (const row of captured) {
    if (flag(row.too_large)) payloadTooLarge();
    const image = fields.map(({ alias }, i) => {
      const cell = row[alias];
      if (cell === null && columns[i].nullable) return null;
      if (
        typeof cell !== "string" || cell.length > cap * 2 ||
        !hexPattern.test(cell) ||
        valueFor(columns[i], unhex(cell), cap) !== cell
      ) return unverified();
      bytes += cell.length / 2;
      if (bytes > cap) payloadTooLarge();
      return cell;
    });
    const key = JSON.stringify(imageKeys(image, pk));
    if (!requested.has(key) || images.has(key)) return unverified();
    images.set(key, image);
  }
  const rows: Change[] = [];
  keys.forEach((key, index) => {
    const before = images.get(JSON.stringify(key)) ?? null;
    const changed = (image: Image, values: Assignments) =>
      image.map((c, i) => values.has(i) ? values.get(i)! : c);
    if (
      plan.operation === "insert" && before !== null && plan.duplicate === null
    ) return ambiguous();
    const after = plan.operation === "insert"
      ? before !== null ? changed(before, plan.duplicate!) : plan.rows[index]
      : plan.operation === "update" && before !== null
      ? changed(before, plan.assignments)
      : null;
    if (JSON.stringify(before) === JSON.stringify(after)) return;
    after?.forEach((cell) => {
      bytes += (cell?.length ?? 0) / 2;
    });
    if (bytes > cap) payloadTooLarge();
    rows.push({ before, after, keys: key });
  });
  return {
    server,
    schema: table.schema,
    table: table.name,
    tableId,
    columns,
    pk,
    operation: plan.operation,
    upsert,
    rows,
    rowsOnly,
  };
}

function applyColumn(col: Column): MysqlApplyColumn {
  const common = { name: col.name, fingerprint: col.fingerprint, onUpdate: col.onUpdate };
  if (col.kind === "decimal") {
    return { ...common, kind: "decimal", precision: col.precision, scale: col.scale };
  }
  if (col.kind === "temporal") return { ...common, kind: "temporal", fsp: col.fsp };
  return { ...common, kind: col.kind };
}

/** Stored next to the row probes; the automatic apply rebuilds its checks from it. */
export function mysqlApplyMeta(c: MysqlRollbackCapture): MysqlApplyMeta {
  return {
    server: c.server,
    tableId: c.tableId,
    upsert: c.upsert,
    rowsOnly: c.rowsOnly === true,
    columns: c.columns.map(applyColumn),
  };
}

function toPlan(c: MysqlRollbackCapture): MysqlRollbackPlan {
  return {
    server: c.server,
    schema: c.schema,
    table: c.table,
    tableId: c.tableId,
    columns: c.columns.map(applyColumn),
    pk: c.pk,
    upsert: c.upsert,
    rowsOnly: c.rowsOnly === true,
    rows: c.rows,
    cas: c.cas,
  };
}

function corrupt(): never {
  throw new RollbackApplyRefused(
    "rollback_integrity_failed",
    "The stored MySQL rollback plan is not valid, so it was not applied.",
  );
}

/** Rebuilds the inverse from stored probes. Every value is re-validated before it can reach SQL. */
export function mysqlPlanFromProbes(probes: RollbackVerifyPlan): MysqlRollbackPlan {
  const meta = probes.mysql;
  if (
    probes.dialect !== "mysql" || !meta ||
    (meta.server !== "mysql" && meta.server !== "mariadb") ||
    !namePattern.test(probes.schema) || !namePattern.test(probes.table) ||
    typeof meta.tableId !== "string" || !/^[1-9]\d{0,19}$/.test(meta.tableId) ||
    !Array.isArray(meta.columns) || meta.columns.length === 0 ||
    meta.columns.length > 256 ||
    meta.columns.length !== probes.columns.length
  ) return corrupt();
  const columns = meta.columns.map((col, i): MysqlApplyColumn => {
    if (
      !col || typeof col.name !== "string" || !namePattern.test(col.name) ||
      col.name !== probes.columns[i] ||
      typeof col.fingerprint !== "string" || !/^[0-9a-f]{64}$/.test(col.fingerprint)
    ) return corrupt();
    const common = { name: col.name, fingerprint: col.fingerprint, onUpdate: col.onUpdate === true };
    if (col.kind === "integer" || col.kind === "text") return { ...common, kind: col.kind };
    if (
      col.kind === "decimal" && Number.isInteger(col.precision) && Number.isInteger(col.scale) &&
      col.precision >= 1 && col.precision <= 65 && col.scale >= 0 && col.scale <= 30 &&
      col.scale <= col.precision
    ) return { ...common, kind: "decimal", precision: col.precision, scale: col.scale };
    if (col.kind === "temporal" && Number.isInteger(col.fsp) && col.fsp >= 0 && col.fsp <= 6) {
      return { ...common, kind: "temporal", fsp: col.fsp };
    }
    return corrupt();
  });
  const pk = probes.pk.map((name) => columns.findIndex((c) => c.name === name));
  if (
    pk.length === 0 || pk.some((i) => i < 0 || columns[i].kind !== "integer") ||
    new Set(pk).size !== pk.length
  ) return corrupt();
  const image = (cells: unknown): Image | null => {
    if (cells === null) return null;
    if (!Array.isArray(cells) || cells.length !== columns.length) return corrupt();
    return cells.map((cell, i) => {
      if (cell === null) return null;
      if (typeof cell !== "string" || !hexPattern.test(cell)) return corrupt();
      if (columns[i].kind === "integer" && !decimalPattern.test(unhex(cell))) return corrupt();
      return cell;
    });
  };
  const rows = probes.rows.map((row): Change => {
    const before = image(row.before);
    const after = image(row.after);
    if (
      !Array.isArray(row.key) || row.key.length !== pk.length ||
      row.key.some((k) => typeof k !== "string" || !decimalPattern.test(k)) ||
      (before === null && after === null)
    ) return corrupt();
    const keys = row.key as string[];
    for (const img of [before, after]) {
      if (img && pk.some((i, j) => img[i] === null || unhex(img[i]!) !== keys[j])) return corrupt();
    }
    return { before, after, keys };
  });
  return {
    server: meta.server,
    schema: probes.schema,
    table: probes.table,
    tableId: meta.tableId,
    columns,
    pk,
    upsert: meta.upsert === true,
    rowsOnly: meta.rowsOnly === true,
    rows,
    cas: probes.casColumns?.flatMap((name) => {
      const index = columns.findIndex((col) => col.name === name);
      return index < 0 ? [] : [index];
    }),
  };
}

type Step =
  | { kind: "row"; row: Change; image: Image | null; phase: "pre" | "post" }
  | { kind: "meta" }
  | { kind: "dml"; sql: string };

const reasons = {
  pre: "post-image no longer matches",
  post: "inverse write did not restore the before-image",
  meta: "target metadata changed or is not visible",
  dml: "expected exactly one affected row",
} as const;

function sqlValue(col: MysqlApplyColumn, cell: Cell): string {
  if (cell === null) return "NULL";
  if (col.kind === "integer") return `CAST(${unhex(cell)} AS DECIMAL(20,0))`;
  if (col.kind === "decimal") {
    return `CAST(CONVERT(X'${cell}' USING utf8mb4) AS DECIMAL(${col.precision},${col.scale}))`;
  }
  // CAST has no TIMESTAMP target. DATETIME(fsp) keeps the fractional seconds and,
  // under time_zone '+00:00' (as captured), stores the same TIMESTAMP instant.
  if (col.kind === "temporal") {
    return `CAST(CONVERT(X'${cell}' USING utf8mb4) AS DATETIME${col.fsp > 0 ? `(${col.fsp})` : ""})`;
  }
  return `CONVERT(X'${cell}' USING utf8mb4)`;
}

function rollbackSteps(p: MysqlRollbackPlan): Step[] {
  if (!p.rows.length) return [];
  const target = qualified(p.schema, p.table);
  const names = p.columns.map((col) => quoteMysql(col.name));
  const where = (r: Change) => matchingKeys(p.columns, p.pk, (j) => r.keys[j]);
  const casIdx = p.cas?.length ? p.cas : p.columns.map((_, i) => i);
  const exactImage = (image: Image) =>
    casIdx.map((i) =>
      `(${binary(names[i])} <=> ${image[i] === null ? "NULL" : `X'${image[i]}'`})`
    ).join(" AND ");
  const dml = (r: Change): string => {
    if (!r.before) return `DELETE FROM ${target} WHERE ${where(r)} AND ${exactImage(r.after!)}`;
    if (!r.after) {
      return `INSERT INTO ${target} (${names.join(", ")}) VALUES (${
        r.before.map((cell, i) => sqlValue(p.columns[i], cell)).join(", ")
      })`;
    }
    const after = r.after;
    // Restore only columns the original write changed. Noise timestamps stay as the app left them.
    return `UPDATE ${target} SET ${
      r.before.flatMap((cell, i) =>
        cell === after[i] ? [] : [`${names[i]} = ${sqlValue(p.columns[i], cell)}`]
      ).join(", ")
    } WHERE ${where(r)} AND ${exactImage(after)}`;
  };
  // Take the table's metadata lock with the first locking read, then recheck
  // the schema and lock every expected row/gap before any DML.
  return [
    { kind: "row", row: p.rows[0], image: p.rows[0].after, phase: "pre" },
    { kind: "meta" },
    ...p.rows.slice(1).map((row): Step => ({ kind: "row", row, image: row.after, phase: "pre" })),
    ...p.rows.flatMap((row): Step[] => [
      { kind: "dml", sql: dml(row) },
      { kind: "row", row, image: row.before, phase: "post" },
    ]),
  ];
}

function metaCondition(p: MysqlRollbackPlan): string {
  const s = textSql(p.schema);
  const t = textSql(p.table);
  const dict = textSql(`${p.schema}/${p.table}`);
  return `${p.rowsOnly
      ? `NOT EXISTS (SELECT 1 FROM information_schema.TABLES t WHERE ${relation("t", s, t)} AND t.TABLE_TYPE = 'BASE TABLE' AND t.ENGINE = 'InnoDB')`
      : unsafeTable(p.server, s, t, dict)}
      OR NOT (${tableIdQuery(p.server, dict)} <=> '${p.tableId}')
      OR (SELECT COUNT(*) FROM information_schema.COLUMNS c WHERE ${
      relation("c", s, t)
    }) <> ${p.columns.length}
      OR (SELECT COUNT(*) FROM information_schema.COLUMNS c WHERE ${
      relation("c", s, t)
    }
           AND ${fingerprint} IN (${
      p.columns.map((col) => `'${col.fingerprint}'`).join(", ")
    })) <> ${p.columns.length}
      ${p.upsert ? `OR ${competingUnique(s, t)}` : ""}`;
}

function rowSelect(p: MysqlRollbackPlan, r: Change): string {
  const cols = p.columns.map((col, i) => `HEX(${binary(quoteMysql(col.name))}) AS c_${i}`);
  return `SELECT ${cols.join(", ")} FROM ${qualified(p.schema, p.table)} FORCE INDEX (PRIMARY) WHERE ${
    matchingKeys(p.columns, p.pk, (j) => r.keys[j])
  } FOR UPDATE`;
}

const safeComment = (text: string) => text.replace(/[^A-Za-z0-9\-_.:TZ]/g, "?");

export function emitMysqlRollbackSql(
  capture: MysqlRollbackCapture,
  decisionId: string,
  capturedAt: string,
  _sql: string,
): RollbackArtifact {
  const c = toPlan(capture);
  const target = qualified(c.schema, c.table);
  const header = [
    "-- CLAIX SURGICAL ROLLBACK SCRIPT",
    `-- Decision ID: ${safeComment(decisionId)}`,
    `-- Captured At: ${safeComment(capturedAt)}`,
    `-- Dialect: ${c.server}; scope: ${c.rows.length} rows on ${target}`,
    "-- Use only after the original statement committed. A preflight snapshot is not proof of execution.",
    "-- Run the entire script in a fresh mysql/mariadb CLI session with stop-on-error (no --force).",
    "-- The invoker needs routine privileges, authoritative metadata access and the inverse DML privileges.",
    "-- Row rollback does not rewind AUTO_INCREMENT. If CALL fails, drop the generated procedure after review.",
  ].join("\n");
  if (!c.rows.length) {
    return {
      sql: `${header}\n-- No changed rows captured.\n`,
      scope: "rows",
      rowCount: 0,
    };
  }
  const routine = qualified(
    c.schema,
    `_claix_rb_${crypto.randomUUID().replaceAll("-", "")}`,
  );
  const names = c.columns.map((col) => quoteMysql(col.name));
  const where = (r: Change) => matchingKeys(c.columns, c.pk, (j) => r.keys[j]);
  const casIdx = c.cas?.length ? c.cas : c.columns.map((_, i) => i);
  const exactImage = (image: Image) =>
    casIdx.map((i) =>
      `(${binary(names[i])} <=> ${image[i] === null ? "NULL" : `X'${image[i]}'`})`
    ).join(" AND ");
  const diagnostics = (reason: string) =>
    `SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Claix rollback: ${reason}';`;
  const verify = (r: Change, image: Image | null, reason: string) => [
    "  SET claix_seen = 0;",
    "  BEGIN",
    "    DECLARE CONTINUE HANDLER FOR NOT FOUND SET claix_seen = 0;",
    `    SELECT ${
      image === null ? "1" : `CASE WHEN ${exactImage(image)} THEN 1 ELSE 2 END`
    } INTO claix_seen`,
    `    FROM ${target} FORCE INDEX (PRIMARY) WHERE ${where(r)} FOR UPDATE;`,
    "  END;",
    `  IF claix_seen <> ${image === null ? 0 : 1} THEN ${
      diagnostics(reason)
    } END IF;`,
  ];
  const lines = [
    "  DECLARE claix_seen BIGINT DEFAULT 0;",
    "  DECLARE claix_affected BIGINT DEFAULT 0;",
    "  DECLARE EXIT HANDLER FOR SQLEXCEPTION, SQLWARNING, NOT FOUND",
    "  BEGIN ROLLBACK; RESIGNAL; END;",
    "  SET TRANSACTION ISOLATION LEVEL REPEATABLE READ;",
    "  START TRANSACTION READ WRITE;",
  ];
  for (const step of rollbackSteps(c)) {
    if (step.kind === "row") lines.push(...verify(step.row, step.image, reasons[step.phase]));
    else if (step.kind === "meta") {
      lines.push(`  IF ${metaCondition(c)}
    THEN ${diagnostics(reasons.meta)} END IF;`);
    } else {
      lines.push(
        `  ${step.sql};`,
        "  GET DIAGNOSTICS claix_affected = ROW_COUNT;",
        `  IF claix_affected <> 1 THEN ${diagnostics(reasons.dml)} END IF;`,
      );
    }
  }
  const sql = `${header}
${MYSQL_ROLLBACK_SESSION.map((statement) => `${statement};`).join("\n")}
DELIMITER $$
CREATE PROCEDURE ${routine}()
SQL SECURITY INVOKER
MODIFIES SQL DATA
BEGIN
${lines.join("\n")}
  COMMIT;
END$$
DELIMITER ;
CALL ${routine}();
DROP PROCEDURE ${routine};
`;
  if (encoder.encode(sql).length > MAX_SQL_BYTES) payloadTooLarge();
  return { sql, scope: "rows", rowCount: c.rows.length };
}

const sameImage = (row: RecordRow | undefined, image: Image | null, width: number, cas?: number[]) => {
  if (image === null) return row === undefined;
  if (row === undefined) return false;
  const indexes = cas?.length ? cas : Array.from({ length: width }, (_, i) => i);
  for (const i of indexes) {
    const live = row[`c_${i}`];
    const cell = live === null || live === undefined ? null : String(live).toUpperCase();
    if (cell !== image[i]) return false;
  }
  return true;
};

/**
 * Runs the same checked block as the stored procedure, as plain statements in
 * one transaction (no CREATE ROUTINE needed): metadata checks, locking
 * pre-verify, the inverse DML, and a post-verify compared here. Any mismatch
 * rolls back.
 */
/** Inverse DML of one stored MySQL/MariaDB plan, without START TRANSACTION or COMMIT. */
export function mysqlInverseSql(plan: MysqlRollbackPlan): string {
  return rollbackSteps(plan)
    .filter((step): step is { kind: "dml"; sql: string } => step.kind === "dml")
    .map((step) => `${step.sql};`)
    .join("\n");
}

export async function applyMysqlRollback(
  conn: Pick<MysqlConnection, "query" | "write" | "rollback" | "commit">,
  plan: MysqlRollbackPlan,
  hooks?: { beforeDml?: () => Promise<void>; afterDml?: () => Promise<void>; nested?: boolean },
): Promise<number> {
  const steps = rollbackSteps(plan);
  if (!steps.length) return 0;
  for (const statement of MYSQL_ROLLBACK_SESSION) await conn.query(statement);
  if (!hooks?.nested) {
    await conn.query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED");
    await conn.query("START TRANSACTION READ WRITE");
  }
  try {
    let ranDml = false;
    for (const step of steps) {
      if (step.kind === "row") {
        const [rows] = await conn.query(rowSelect(plan, step.row));
        if (rows.length > 1 || !sameImage(rows[0], step.image, plan.columns.length, plan.cas)) {
          throw step.phase === "pre"
            ? new RollbackApplyRefused("rollback_drifted", "The live rows no longer match the captured post-image.")
            : new RollbackApplyRefused(
              "rollback_restore_mismatch",
              "The inverse write did not restore the exact before-image, so it was rolled back.",
            );
        }
      } else if (step.kind === "meta") {
        const [rows] = await conn.query(`SELECT (${metaCondition(plan)}) AS changed`);
        if (rows.length !== 1 || ![0, 0n, "0", false].includes(rows[0].changed as never)) {
          throw new RollbackApplyRefused(
            "rollback_target_changed",
            "The table changed since the capture (triggers, foreign keys, columns or identity), or its metadata is not visible.",
          );
        }
      } else {
        if (!ranDml && hooks?.beforeDml) await hooks.beforeDml();
        ranDml = true;
        const affected = await conn.write(step.sql);
        if (affected !== 1) {
          throw new RollbackApplyRefused("rollback_drifted", "The inverse write did not match exactly one row.");
        }
      }
    }
    if (hooks?.afterDml) await hooks.afterDml();
    if (!hooks?.nested) await conn.commit();
  } catch (error) {
    if (!hooks?.nested) await conn.rollback().catch(() => {});
    throw error;
  }
  return plan.rows.length;
}
