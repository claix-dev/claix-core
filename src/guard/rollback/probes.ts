import type { RollbackCapture, RollbackProbeRow, RollbackVerifyPlan } from "./types.ts";
import { mysqlApplyMeta, type MysqlRollbackCapture } from "./mysql.ts";

type SqliteCell =
  | { kind: "null" }
  | { kind: "integer" | "text" | "blob"; value: string }
  | { kind: "real"; value: number };

type SqliteCapture = {
  table: string;
  columns: { name: string }[];
  pk: { column: number }[];
  rows: { before: SqliteCell[]; after: SqliteCell[] }[];
  operation: "insert" | "update" | "delete";
};

type SqlServerFrame = { value: string | null; raw: string | null };
type SqlServerCapture = {
  schema: string;
  table: string;
  columns: { name: string; pk: number; base: string }[];
  operation: "insert" | "update" | "delete";
  rows: { before: SqlServerFrame[]; after: SqlServerFrame[] }[];
};

const sqlServerBinaryPk = new Set(["binary", "varbinary", "timestamp", "rowversion"]);

/** Decode a captured SQL Server PK carrier into the value operators see in other engines. */
export function sqlServerDisplayKey(base: string, frame: SqlServerFrame | undefined): string | null {
  if (!frame || frame.raw == null) return null;
  if (frame.value == null) return sqlServerDisplayKeyFromRaw(base, frame.raw);
  if (sqlServerBinaryPk.has(base)) return `0x${frame.value}`;
  try {
    return Buffer.from(frame.value, "hex").toString("utf16le");
  } catch {
    return sqlServerDisplayKeyFromRaw(base, frame.raw);
  }
}

export function sqlServerDisplayKeyFromRaw(base: string, hex: string): string | null {
  if (!/^(?:[0-9a-f]{2})+$/iu.test(hex)) return hex;
  const buf = Buffer.from(hex, "hex");
  if (base === "tinyint" && buf.length === 1) return String(buf[0]);
  if (base === "smallint" && buf.length === 2) return String(buf.readInt16BE());
  if (base === "int" && buf.length === 4) return String(buf.readInt32BE());
  if (base === "bigint" && buf.length === 8) return buf.readBigInt64BE().toString();
  if (base === "bit" && buf.length >= 1) return buf[buf.length - 1] ? "1" : "0";
  if (base === "nchar" || base === "nvarchar" || base === "sysname") return buf.toString("utf16le");
  if (sqlServerBinaryPk.has(base)) return `0x${hex}`;
  return hex;
}

export const sqliteCell = (cell: SqliteCell): string | null => {
  if (cell.kind === "null") return null;
  if (cell.kind === "real") return `r:${cell.value}`;
  return `${cell.kind[0]}:${cell.value}`;
};

/** Public SQLite PK: drop the affinity prefix (`i:101` → `101`) used by CAS lookup. */
export function sqliteDisplayKey(key: string | null): string | null {
  if (key == null) return null;
  if (key.startsWith("i:") || key.startsWith("r:")) return key.slice(2);
  if (key.startsWith("t:") || key.startsWith("b:")) {
    const hex = key.slice(2);
    if (!/^(?:[0-9A-F]{2})*$/i.test(hex)) return hex;
    try {
      return Buffer.from(hex, "hex").toString("utf8");
    } catch {
      return hex;
    }
  }
  return key;
}

function present(cells: unknown[]): boolean {
  return cells.length > 0;
}

export function probesFromPg(capture: RollbackCapture): RollbackVerifyPlan {
  const columns = capture.columns.map((column) => column.name);
  const pk = capture.pk.map((i) => columns[i]);
  const rows: RollbackProbeRow[] = capture.rows.map((row) => {
    const image = present(row.after) ? row.after : row.before;
    return {
      key: capture.pk.map((i) => image[i] ?? null),
      before: present(row.before) ? row.before : null,
      after: present(row.after) ? row.after : null,
    };
  });
  const pkTypes = capture.pk.map((i) => capture.columns[i].pgType);
  return { dialect: "postgres", schema: capture.schema, table: capture.table, columns, pk, rows, pkTypes };
}

export function probesFromMysql(capture: MysqlRollbackCapture): RollbackVerifyPlan {
  const columns = capture.columns.map((column) => column.name);
  const pk = capture.pk.map((i) => columns[i]);
  const rows: RollbackProbeRow[] = capture.rows.map((row) => ({
    key: row.keys,
    before: row.before,
    after: row.after,
  }));
  return {
    dialect: "mysql",
    schema: capture.schema,
    table: capture.table,
    columns,
    pk,
    rows,
    mysql: mysqlApplyMeta(capture),
  };
}

export function probesFromSqlite(capture: SqliteCapture): RollbackVerifyPlan {
  const columns = capture.columns.map((column) => column.name);
  const pk = capture.pk.map((item) => columns[item.column]);
  const rows: RollbackProbeRow[] = capture.rows.map((row) => {
    const image = capture.operation === "insert" ? row.after : row.before;
    return {
      key: capture.pk.map((item) => sqliteCell(image[item.column])),
      before: capture.operation === "insert" ? null : row.before.map(sqliteCell),
      after: capture.operation === "delete" ? null : row.after.map(sqliteCell),
    };
  });
  return { dialect: "sqlite", schema: "main", table: capture.table, columns, pk, rows };
}

export function probesFromSqlServer(capture: SqlServerCapture): RollbackVerifyPlan {
  const columns = capture.columns.map((column) => column.name);
  const pkIdx = capture.columns.flatMap((column, i) => column.pk ? [i] : []);
  const pk = pkIdx.map((i) => columns[i]);
  const rows: RollbackProbeRow[] = capture.rows.map((row) => {
    const image = capture.operation === "insert" ? row.after : row.before;
    return {
      key: pkIdx.map((i) => image[i]?.raw ?? null),
      displayKey: pkIdx.map((i) => sqlServerDisplayKey(capture.columns[i].base, image[i])),
      before: capture.operation === "insert" ? null : row.before.map((frame) => frame.raw),
      after: capture.operation === "delete" ? null : row.after.map((frame) => frame.raw),
    };
  });
  const pkTypes = pkIdx.map((i) => capture.columns[i].base);
  return { dialect: "sqlserver", schema: capture.schema, table: capture.table, columns, pk, rows, pkTypes };
}

export function imagesEqual(left: (string | null)[] | null, right: (string | null)[] | null): boolean {
  if (left === null || right === null) return left === right;
  return left.length === right.length && left.every((cell, i) => cell === right[i]);
}
