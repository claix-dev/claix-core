import { type Cell, failRollback, MAX_SQL_BYTES, type RollbackArtifact, type RollbackCapture } from "./types.ts";
import { pgPlainTable, pgSafeTable, pgTableSignature } from "./pg-catalog.ts";
import { currentRequestScope } from "../../request-scope.ts";

export const ident = (name: string) => `"${name.replaceAll('"', '""')}"`;
const val = (cell: Cell) => cell === null
  ? "NULL"
  : `pg_catalog.convert_from(pg_catalog.decode('${cell}', 'hex'), 'UTF8')`;
const comment = (value: string) => value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ");
const encoder = new TextEncoder();
const hex = (text: string) => Array.from(encoder.encode(text), (b) => b.toString(16).padStart(2, "0")).join("");

// Keep native type input/output stable between capture and execution.
export const pgFormat = [
  "SET LOCAL TimeZone = 'UTC'",
  "SET LOCAL DateStyle = 'ISO, YMD'",
  "SET LOCAL IntervalStyle = 'iso_8601'",
  "SET LOCAL bytea_output = 'hex'",
  "SET LOCAL extra_float_digits = 3",
] as const;

const pgFormatSettings = ["TimeZone", "DateStyle", "IntervalStyle", "bytea_output", "extra_float_digits"] as const;

type PgRead = (sql: string, params: unknown[]) => Promise<Record<string, unknown>[]>;

/**
 * Captured and verified text must be produced under the same output settings
 * as the script's SET LOCAL list. Uses set_config(..., true) so it works inside
 * the READ ONLY session, and restores the previous values for later reads.
 * The DateStyle field order only affects input, and the agent's own literals
 * are parsed in the capture query, so it keeps the server's order; ISO output
 * reads back identically under the script's 'ISO, YMD'.
 */
export async function withPgRollbackFormat<T>(
  read: PgRead,
  work: () => Promise<T>,
  options: { parsesInput?: boolean } = {},
): Promise<T> {
  const [previous] = await read(
    `SELECT ${pgFormatSettings.map((name, i) => `pg_catalog.current_setting('${name}') AS s_${i}`).join(", ")}`,
    [],
  );
  if (!previous) failRollback("rollback_capture_failed", "Guard could not read the PostgreSQL output settings.");
  const order = /^\s*\w+\s*,\s*(MDY|DMY|YMD)\s*$/i.exec(String(previous.s_1))?.[1]?.toUpperCase() ?? "MDY";
  // sql_standard changes how mixed-sign interval input is read; iso_8601 would not.
  if (options.parsesInput && String(previous.s_2).toLowerCase() === "sql_standard") {
    failRollback("rollback_ambiguous_dml", "IntervalStyle sql_standard changes how interval input is read; rollback capture is disabled.");
  }
  const wanted = ["UTC", `ISO, ${order}`, "iso_8601", "hex", "3"];
  // Guard / write / apply sessions already SET these GUCs. Skip the extra
  // set_config round trips when the live values already match.
  if (
    String(previous.s_0).toUpperCase() === "UTC"
    && /^ISO,\s*YMD$/i.test(String(previous.s_1))
    && String(previous.s_2).toLowerCase() === "iso_8601"
    && String(previous.s_3) === "hex"
    && String(previous.s_4) === "3"
  ) {
    return await work();
  }
  await read(
    `SELECT ${pgFormatSettings.map((name, i) => `pg_catalog.set_config('${name}', $${i + 1}, true) AS s_${i}`).join(", ")}`,
    wanted,
  );
  try {
    return await work();
  } finally {
    if (previous) {
      await read(
        `SELECT ${pgFormatSettings.map((name, i) => `pg_catalog.set_config('${name}', $${i + 1}, true) AS s_${i}`).join(", ")}`,
        pgFormatSettings.map((_, i) => String(previous[`s_${i}`])),
      ).catch(() => {});
    }
  }
}

export function emitRollbackSql(c: RollbackCapture, decisionId: string, capturedAt: string, sql: string, truncate = false): RollbackArtifact {
  const table = `${ident(c.schema)}.${ident(c.table)}`;
  const col = (i: number) => ident(c.columns[i].name);
  const typed = (i: number, x: Cell) => `${val(x)}::${c.columns[i].pgType}`;
  const pk = (i: number, x: Cell) => `${col(i)} = ${typed(i, x)}`;
  // Compare binary representations, even for types without equality (json),
  // and avoid collation-dependent equality on text pre/post images.
  const equal = (i: number, x: Cell) =>
    `pg_catalog.convert_to(${col(i)}::pg_catalog.text, 'UTF8') IS NOT DISTINCT FROM pg_catalog.decode(${x === null ? "NULL" : `'${x}'`}, 'hex')`;
  const header = [
    "-- CLAIX SURGICAL ROLLBACK SCRIPT",
    `-- Decision ID: ${comment(decisionId)}`,
    `-- Captured At: ${comment(capturedAt)}`,
    "-- Dialect: postgres",
    `-- Operation: ${truncate ? "TRUNCATE" : c.operation.toUpperCase()} on ${comment(table)}`,
    `-- Scope: rows (${c.rows.length} rows)`,
    `-- Original SQL: ${comment(sql.slice(0, 200))}`,
    "-- Review carefully. Use only after the original statement committed.",
    "-- This is a preflight snapshot, not proof the statement executed.",
  ].join("\n");
  const every = c.columns.map((_, i) => i);
  const lines: string[] = [];
  if (c.rows.length) {
    lines.push(
      `LOCK TABLE ONLY ${table} IN ${truncate ? "SHARE ROW EXCLUSIVE" : "ROW EXCLUSIVE"} MODE;`,
      `IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = ${val(hex(c.schema))} AND c.relname = ${val(hex(c.table))}
    AND ${c.rowsOnly ? pgPlainTable(Boolean(currentRequestScope()?.rlsBridge)) : pgSafeTable(Boolean(currentRequestScope()?.rlsBridge))} AND ${pgTableSignature} = '${c.pgTableSignature}'
) THEN RAISE EXCEPTION 'Claix rollback: target table or schema changed'; END IF;`,
    );
    if (truncate) lines.push(
      `IF EXISTS (SELECT 1 FROM ONLY ${table}) THEN RAISE EXCEPTION 'Claix rollback: truncated table is no longer empty'; END IF;`,
    );
  }
  for (const row of c.rows) {
    if (c.operation === "delete") {
      const override = c.columns.some((column) => column.identityAlways) ? " OVERRIDING SYSTEM VALUE" : "";
      lines.push(`INSERT INTO ${table} (${every.map(col).join(", ")})${override} VALUES (${every.map((i) => typed(i, row.before[i])).join(", ")});`);
    } else {
      const casIdx = (c as RollbackCapture & { casColumns?: string[] }).casColumns;
      const casEvery = casIdx?.length ? every.filter((i) => casIdx.includes(c.columns[i].name)) : every;
      const match = [...c.pk.map((i) => pk(i, row.after[i])), ...casEvery.map((i) => equal(i, row.after[i]))].join(" AND ");
      lines.push(c.operation === "insert" || (c.operation === "upsert" && row.before.length === 0)
        ? `DELETE FROM ${table} WHERE ${match};`
        : `UPDATE ${table} SET ${c.written.map((i) => `${col(i)} = ${typed(i, row.before[i])}`).join(", ")} WHERE ${match};`);
    }
    // No silent partial rollback if any row no longer matches.
    lines.push("GET DIAGNOSTICS claix_affected = ROW_COUNT;",
      "IF claix_affected <> 1 THEN RAISE EXCEPTION 'Claix rollback: expected exactly one matching row'; END IF;");
  }
  const block = `DECLARE claix_affected bigint;\nBEGIN\n${lines.join("\n")}\nEND;\n`;
  let tag = "$claix_rollback$";
  while (block.includes(tag)) tag = tag.replace(/\$$/, "_$");
  const result = `${header}\nBEGIN;\nSET LOCAL search_path = pg_catalog, pg_temp;\n${pgFormat.join(";\n")};\n${lines.length ? `DO ${tag}\n${block}${tag};\n` : "-- No rows captured.\n"}COMMIT;\n`;
  if (encoder.encode(result).length > MAX_SQL_BYTES) {
    failRollback("rollback_payload_too_large", "The rollback script exceeds max_capture_bytes.");
  }
  return { sql: result, scope: "rows", rowCount: c.rows.length };
}
