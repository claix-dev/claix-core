// READ ONLY diagnosis of a stored rollback: compare live rows to the captured
// pre-image and post-image probes. Never executes the inverse SQL.
import type { Session } from "../session.ts";
import { withPgRollbackFormat } from "./emit-sql.ts";
import { imagesEqual, sqliteCell, sqliteDisplayKey, sqlServerDisplayKeyFromRaw } from "./probes.ts";
import type { RollbackProbeRow, RollbackVerifyPlan } from "./types.ts";

const pgTypePattern = /^pg_catalog\."[a-z0-9_]+"(?:\[\])?$/;

export type RollbackVerifyStatus = "ready_to_revert" | "write_not_applied" | "drifted";

export type RollbackVerifyResult = {
  status: RollbackVerifyStatus;
  drifted: (string | null)[][];
  rows: number;
};

const pgIdent = (name: string) => `"${name.replaceAll('"', '""')}"`;
const mysqlIdent = (name: string) => `\`${name.replaceAll("`", "``")}\``;
const sqliteIdent = (name: string) => `"${name.replaceAll('"', '""')}"`;
const sqlServerIdent = (name: string) => `[${name.replaceAll("]", "]]")}]`;

function asText(value: unknown): string | null {
  if (value == null) return null;
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(value)) return value.toString("utf8");
  if (value instanceof Uint8Array) return Buffer.from(value).toString("utf8");
  return String(value);
}

function formatKey(key: (string | null)[]): string {
  return key.map((part) => part ?? "NULL").join(",");
}

export function formatRollbackVerify(result: { status: string; drifted: (string | null)[][] | string[] }): string {
  if (result.status === "drifted" || result.status === "invariant_drifted") {
    const keys = result.drifted.map((item) => Array.isArray(item) ? formatKey(item) : String(item)).join("; ") || "(none)";
    return `${result.status}\n${keys}\n`;
  }
  return `${result.status}\n`;
}

function verifyColumns(plan: RollbackVerifyPlan): string[] {
  if (!plan.casColumns?.length) return plan.columns;
  return plan.casColumns.filter((name) => plan.columns.some((col) => col === name || col.toLowerCase() === name.toLowerCase()));
}

export async function readRollbackRow(
  session: Session,
  plan: RollbackVerifyPlan,
  row: RollbackProbeRow,
): Promise<(string | null)[] | null> {
  if (plan.dialect === "postgres" && session.rollbackRead) {
    return await withPgRollbackFormat(session.rollbackRead.bind(session), () => readCurrent(session, plan, row));
  }
  return await readCurrent(session, plan, row);
}

async function readCurrent(
  session: Session,
  plan: RollbackVerifyPlan,
  row: RollbackProbeRow,
): Promise<(string | null)[] | null> {
  const read = session.rollbackRead?.bind(session);
  if (!read) throw new Error("Guard needs a read-only session to verify rollback rows.");
  const dialect = plan.dialect;
  const columns = verifyColumns(plan);
  if (dialect === "postgres") {
    const table = `${pgIdent(plan.schema)}.${pgIdent(plan.table)}`;
    const cols = columns.map((name, i) =>
      `pg_catalog.encode(pg_catalog.convert_to(${pgIdent(name)}::pg_catalog.text, 'UTF8'), 'hex') AS c_${i}`
    );
    const types = plan.pkTypes?.length === plan.pk.length && plan.pkTypes.every((t) => pgTypePattern.test(t))
      ? plan.pkTypes
      : null;
    // The typed equality lets the planner use the primary key index; the hex
    // comparison keeps the match exact.
    const where = plan.pk.map((name, i) => {
      const exact = `pg_catalog.encode(pg_catalog.convert_to(${pgIdent(name)}::pg_catalog.text, 'UTF8'), 'hex') IS NOT DISTINCT FROM $${i + 1}`;
      return types
        ? `${pgIdent(name)} = pg_catalog.convert_from(pg_catalog.decode($${i + 1}, 'hex'), 'UTF8')::${types[i]} AND ${exact}`
        : exact;
    }).join(" AND ");
    const rows = await read(`SELECT ${cols.join(", ")} FROM ${table} WHERE ${where}`, row.key);
    if (rows.length === 0) return null;
    if (rows.length !== 1) throw new Error("rollback verify found more than one row for a primary key");
    return columns.map((_, i) => asText(rows[0][`c_${i}`])?.toLowerCase() ?? null);
  }
  if (dialect === "mysql") {
    const table = `${mysqlIdent(plan.schema)}.${mysqlIdent(plan.table)}`;
    const cols = columns.map((name, i) => `HEX(CAST(${mysqlIdent(name)} AS BINARY)) AS c_${i}`);
    const where = plan.pk.map((name) => `${mysqlIdent(name)} = CAST(? AS DECIMAL(20,0))`).join(" AND ");
    if (row.key.some((key) => typeof key !== "string" || !/^-?[0-9]{1,20}$/.test(key))) {
      throw new Error("rollback verify primary key is not a captured MySQL integer");
    }
    const rows = await read(`SELECT ${cols.join(", ")} FROM ${table} WHERE ${where}`, row.key);
    if (rows.length === 0) return null;
    if (rows.length !== 1) throw new Error("rollback verify found more than one row for a primary key");
    return columns.map((_, i) => {
      const cell = asText(rows[0][`c_${i}`]);
      return cell === null ? null : cell.toUpperCase();
    });
  }
  if (dialect === "sqlite") {
    const table = `main.${sqliteIdent(plan.table)}`;
    const cols = columns.flatMap((name, i) => {
      const col = sqliteIdent(name);
      return [
        `typeof(${col}) AS t_${i}`,
        `CASE typeof(${col})
           WHEN 'integer' THEN CAST(${col} AS TEXT)
           WHEN 'text' THEN hex(CAST(${col} AS BLOB))
           WHEN 'blob' THEN hex(${col})
           WHEN 'real' THEN ${col}
         END AS c_${i}`,
      ];
    });
    const params: unknown[] = [];
    const where = plan.pk.map((name, i) => sqliteKeyPredicate(sqliteIdent(name), row.key[i], params)).join(" AND ");
    const rows = await read(`SELECT ${cols.join(", ")} FROM ${table} WHERE ${where}`, params);
    if (rows.length === 0) return null;
    if (rows.length !== 1) throw new Error("rollback verify found more than one row for a primary key");
    return columns.map((_, i) => sqliteLiveCell(rows[0][`t_${i}`], rows[0][`c_${i}`]));
  }
  const table = `${sqlServerIdent(plan.schema)}.${sqlServerIdent(plan.table)}`;
  const cols = columns.map((name, i) =>
    `CONVERT(varchar(max), CONVERT(varbinary(max), ${sqlServerIdent(name)}), 1) AS c_${i}`
  );
  const where = plan.pk.map((name, i) => {
    const key = row.key[i];
    if (key === null) return `${sqlServerIdent(name)} IS NULL`;
    if (!/^(?:[0-9a-f]{2})*$/i.test(key)) throw new Error("rollback verify primary key is not a captured SQL Server image");
    // varbinary equality ignores trailing zero bytes (0x01 = 0x0100); the length makes it exact.
    return `CONVERT(varbinary(max), ${sqlServerIdent(name)}) = CONVERT(varbinary(max), 0x${key}) AND DATALENGTH(CONVERT(varbinary(max), ${sqlServerIdent(name)})) = ${key.length / 2}`;
  }).join(" AND ");
  const rows = await read(`SELECT ${cols.join(", ")} FROM ${table} WHERE ${where}`, []);
  if (rows.length === 0) return null;
  if (rows.length !== 1) throw new Error("rollback verify found more than one row for a primary key");
  return columns.map((_, i) => sqlServerLiveCell(rows[0][`c_${i}`]));
}

function sqliteKeyPredicate(column: string, key: string | null | undefined, params: unknown[]): string {
  if (key == null) return `${column} IS NULL`;
  if (key.startsWith("i:")) {
    params.push(key.slice(2));
    return `(typeof(${column}) = 'integer' AND CAST(${column} AS TEXT) = ?)`;
  }
  if (key.startsWith("t:") || key.startsWith("b:")) {
    const hex = key.slice(2);
    if (!/^(?:[0-9A-F]{2})*$/i.test(hex)) throw new Error("rollback verify primary key is not a captured SQLite image");
    params.push(hex);
    return `(typeof(${column}) = '${key.startsWith("t:") ? "text" : "blob"}' AND hex(CAST(${column} AS BLOB)) = ?)`;
  }
  if (key.startsWith("r:")) {
    params.push(Number(key.slice(2)));
    return `(typeof(${column}) = 'real' AND ${column} = ?)`;
  }
  throw new Error("rollback verify primary key is not a captured SQLite image");
}

function sqliteLiveCell(kind: unknown, value: unknown): string | null {
  const type = String(kind ?? "");
  if (type === "null") return null;
  if (type === "real") {
    const n = typeof value === "number" ? value : Number(value);
    return sqliteCell({ kind: "real", value: n });
  }
  if (type === "integer") return sqliteCell({ kind: "integer", value: asText(value) ?? "" });
  if (type === "text" || type === "blob") {
    return sqliteCell({ kind: type, value: (asText(value) ?? "").toUpperCase() });
  }
  return asText(value);
}

function publicDriftKey(plan: RollbackVerifyPlan, row: RollbackProbeRow): (string | null)[] {
  if (row.displayKey?.length === row.key.length) return row.displayKey;
  if (plan.dialect === "sqlite") return row.key.map((part) => sqliteDisplayKey(part));
  if (plan.dialect !== "sqlserver" || !plan.pkTypes || plan.pkTypes.length !== row.key.length) return row.key;
  return row.key.map((part, i) => part == null ? null : sqlServerDisplayKeyFromRaw(plan.pkTypes![i], part));
}

function sqlServerLiveCell(value: unknown): string | null {
  if (value == null) return null;
  const text = asText(value) ?? "";
  const hex = text.startsWith("0x") || text.startsWith("0X") ? text.slice(2) : text;
  return hex.toLowerCase();
}

export async function verifyRollbackPlan(session: Session, plan: RollbackVerifyPlan): Promise<RollbackVerifyResult> {
  if (plan.dialect === "postgres" && session.rollbackRead) {
    return await withPgRollbackFormat(session.rollbackRead.bind(session), () => compare(session, plan));
  }
  return await compare(session, plan);
}

async function compare(session: Session, plan: RollbackVerifyPlan): Promise<RollbackVerifyResult> {
  const drifted: (string | null)[][] = [];
  let allAfter = true;
  let allBefore = true;
  for (const row of plan.rows) {
    const current = await readCurrent(session, plan, row);
    const pick = (image: (string | null)[] | null) => {
      if (!image || !plan.casColumns?.length) return image;
      const cols = verifyColumns(plan);
      return cols.map((name) => {
        const index = plan.columns.findIndex((col) => col === name || col.toLowerCase() === name.toLowerCase());
        return index < 0 ? null : image[index] ?? null;
      });
    };
    const live = current;
    const matchesAfter = imagesEqual(live, pick(row.after));
    const matchesBefore = imagesEqual(live, pick(row.before));
    if (!matchesAfter) allAfter = false;
    if (!matchesBefore) allBefore = false;
    if (!matchesAfter && !matchesBefore) drifted.push(publicDriftKey(plan, row));
  }
  const status: RollbackVerifyStatus = allAfter ? "ready_to_revert" : allBefore ? "write_not_applied" : "drifted";
  return { status, drifted: status === "drifted" ? drifted : [], rows: plan.rows.length };
}
