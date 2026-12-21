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
  columns: { name: string; pk: number }[];
  operation: "insert" | "update" | "delete";
  rows: { before: SqlServerFrame[]; after: SqlServerFrame[] }[];
};

export const sqliteCell = (cell: SqliteCell): string | null => {
  if (cell.kind === "null") return null;
  if (cell.kind === "real") return `r:${cell.value}`;
  return `${cell.kind[0]}:${cell.value}`;
};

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
      before: capture.operation === "insert" ? null : row.before.map((frame) => frame.raw),
      after: capture.operation === "delete" ? null : row.after.map((frame) => frame.raw),
    };
  });
  return { dialect: "sqlserver", schema: capture.schema, table: capture.table, columns, pk, rows };
}

export function imagesEqual(left: (string | null)[] | null, right: (string | null)[] | null): boolean {
  if (left === null || right === null) return left === right;
  return left.length === right.length && left.every((cell, i) => cell === right[i]);
}
