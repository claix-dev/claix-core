import { buildPgRows, parsePg, type PgPlan } from "../pg.ts";
import type { Session } from "../session.ts";
import type { Analysis, LiveTable } from "../types.ts";
import { ident, withPgRollbackFormat } from "./emit-sql.ts";
import { pgPlainTable, pgSafeTable, pgTableSignature } from "./pg-catalog.ts";
import { currentRequestScope } from "../../request-scope.ts";
import { addCaptureBytes, captureByteLimit, type Cell, failRollback, payloadTooLarge, type RollbackCapture } from "./types.ts";

type Dml = Extract<Analysis, { kind: "dml" }>;
const NATIVE = new Set([
  "int2", "int4", "int8", "float4", "float8", "numeric", "bool", "text", "varchar", "bpchar",
  "bytea", "uuid", "json", "jsonb", "date", "time", "timetz", "timestamp", "timestamptz", "interval",
  "inet", "cidr", "macaddr", "macaddr8", "bit", "varbit",
]);
const OPS = new Set(["=", "<>", "!=", "<", ">", "<=", ">=", "+", "-", "*", "/", "%", "||"]);
const EXPRS = new Set(["A_Const", "ParamRef", "ColumnRef", "BoolExpr", "NullTest", "BooleanTest", "A_Expr", "String"]);
type Obj = Record<string, unknown>;
const object = (x: unknown): x is Obj => !!x && typeof x === "object" && !Array.isArray(x);

// Keep capture narrower than policy evaluation. No CTE, FROM/USING, custom
// operators, volatile calls or values inferred from a sequence/default.
function simple(x: unknown, literalOnly = false, depth = 0): boolean {
  if (x == null) return true;
  if (depth > 64 || !object(x)) return false;
  const [tag] = Object.keys(x);
  if (Object.keys(x).length !== 1 || !EXPRS.has(tag)) return false;
  if (literalOnly) return tag === "A_Const" || tag === "ParamRef";
  if (tag === "ColumnRef" || tag === "A_Const" || tag === "ParamRef" || tag === "String") return true;
  const v = x[tag];
  if (!object(v)) return false;
  if (tag === "A_Expr") {
    const name = v.name;
    if (v.kind !== "AEXPR_OP" || !Array.isArray(name) || name.length !== 1 ||
      !object(name[0]?.String) || !OPS.has(String(name[0].String.sval))) return false;
    return simple(v.lexpr, false, depth + 1) && simple(v.rexpr, false, depth + 1);
  }
  if (tag === "BoolExpr") return Array.isArray(v.args) && v.args.every((arg) => simple(arg, false, depth + 1));
  return simple(v.arg, false, depth + 1);
}

function ambiguous(): never {
  failRollback("rollback_ambiguous_dml", "Guard cannot uniquely identify the rows or values of this write.");
}

const limitError = () => failRollback("rollback_row_limit", "The write exceeds the configured rollback row limit.");

// Only the primary-key arbiter and assignments `col = excluded.col` are
// predictable without executing the UPSERT. Partial indexes, alternate
// arbiters, WHERE, and expressions stay fail-closed.
function conflictSpec(conflict: unknown, columns: LiveTable["columns"]): { action: "nothing" | "update"; written: number[] } | null {
  if (!conflict) return null;
  if (!object(conflict) || !object(conflict.infer) || conflict.infer.whereClause || conflict.infer.conname ||
    !Array.isArray(conflict.infer.indexElems)) return ambiguous();
  const expected = columns.filter((c) => c.isPrimaryKey).map((c) => c.name).sort();
  const actual = conflict.infer.indexElems.map((el) => {
    const item = el?.IndexElem;
    if (!object(item) || typeof item.name !== "string" || item.expr ||
      item.collation || item.opclass || item.opclassopts) return ambiguous();
    return item.name;
  }).sort();
  if (actual.length !== expected.length || actual.some((name, i) => name !== expected[i])) return ambiguous();
  if (conflict.action === "ONCONFLICT_NOTHING") return { action: "nothing", written: [] };
  if (conflict.action !== "ONCONFLICT_UPDATE" || conflict.whereClause ||
    !Array.isArray(conflict.targetList) || !conflict.targetList.length) return ambiguous();
  const written = conflict.targetList.map((item) => {
    const target = item?.ResTarget;
    if (!object(target) || target.indirection || !object(target.val) || !object(target.val.ColumnRef) ||
      !Array.isArray(target.val.ColumnRef.fields)) return ambiguous();
    const [alias, name, extra] = target.val.ColumnRef.fields;
    const i = columns.findIndex((column) => column.name === target.name && !column.isPrimaryKey && !column.generated);
    if (i < 0 || extra !== undefined || alias?.String?.sval !== "excluded" || name?.String?.sval !== target.name) return ambiguous();
    return i;
  });
  if (new Set(written).size !== written.length) return ambiguous();
  return { action: "update", written };
}

async function livePgSignatures(session: Session, table: LiveTable): Promise<{ safe?: string; plain?: string }> {
  // Catalog already loaded these signatures. Re-query only when the cached
  // table has none, so a warm Guard check does not pay the catalog SQL again.
  if (table.pgRollbackSignature || table.pgRollbackPlainSignature) {
    return { safe: table.pgRollbackSignature, plain: table.pgRollbackPlainSignature };
  }
  if (!session.rollbackRead) return {};
  const allowRls = Boolean(currentRequestScope()?.rlsBridge);
  const rows = await session.rollbackRead(
    `select case when ${pgSafeTable(allowRls)} then ${pgTableSignature} end as rollback_signature,
            case when ${pgPlainTable(allowRls)} then ${pgTableSignature} end as rollback_plain_signature
     from pg_catalog.pg_class c
     join pg_catalog.pg_namespace n on n.oid = c.relnamespace
     where n.nspname = $1 and c.relname = $2
     limit 1`,
    [table.schema, table.name],
  );
  const row = rows[0];
  return {
    safe: typeof row?.rollback_signature === "string" ? row.rollback_signature : undefined,
    plain: typeof row?.rollback_plain_signature === "string" ? row.rollback_plain_signature : undefined,
  };
}

export async function capturePg(session: Session, dml: Dml, sql: string, params: unknown[], table: LiveTable, maxRows: number, rowsOnly = false, casColumns: string[] = [], maxCaptureBytes?: number): Promise<RollbackCapture> {
  const cap = captureByteLimit(maxCaptureBytes);
  if (!session.rollbackRead) ambiguous();
  const live = await livePgSignatures(session, table);
  const signature = rowsOnly ? (live.plain ?? live.safe) : live.safe;
  if (!signature || !/^[0-9a-f]{32}$/.test(signature)) ambiguous();
  let stored = table.columns.filter((c) => !c.generated);
  if (!stored.some((c) => c.isPrimaryKey) || table.columns.some((c) => c.generated && c.isPrimaryKey)) {
    failRollback("rollback_requires_pk", "Rollback needs a primary key that can be identified before the statement runs.");
  }
  for (const column of table.columns) {
    if (!column.pgRollbackType || !NATIVE.has(column.pgRollbackType.replace(/^_/, ""))) ambiguous();
  }
  const plan = dml.plan as PgPlan;
  if (plan.withClause) ambiguous();
  let written: number[] = [];
  let conflict: ReturnType<typeof conflictSpec> = null;
  if (plan.kind === "insert") {
    const [ast] = await parsePg(sql);
    if (!plan.rows || !plan.cols || dml.replace || !object(ast.InsertStmt) ||
      ast.InsertStmt.override === "OVERRIDING_USER_VALUE") ambiguous();
    if (plan.rows.length > maxRows) limitError();
    if (stored.some((column) => column.isPrimaryKey && !plan.cols!.includes(column.name))) {
      failRollback("rollback_requires_pk", "The INSERT must declare the primary key on every row; inferring it from a sequence is not safe.");
    }
    if (plan.cols.length !== stored.length || stored.some((c) => !plan.cols!.includes(c.name)) ||
      plan.rows.some((row) => row.length !== plan.cols!.length || row.some((value) => !simple(value, true)))) ambiguous();
    conflict = conflictSpec(ast.InsertStmt.onConflictClause, stored);
    if (conflict) written = conflict.written;
  } else {
    if (!simple(plan.where) || (plan.kind === "update" ? plan.from : plan.using).length) ambiguous();
    if (plan.kind === "update") {
      stored = stored.filter((c) => c.isPrimaryKey || plan.sets.has(c.name) || casColumns.some((name) => name === c.name || name.toLowerCase() === c.name.toLowerCase()));
      written = stored.flatMap((c, i) => plan.sets.has(c.name) ? [i] : []);
      if (written.length === 0 || written.length !== plan.sets.size || written.some((i) => stored[i].isPrimaryKey) ||
        [...plan.sets.values()].some((value) => !simple(value))) ambiguous();
    }
  }
  const pk = stored.flatMap((c, i) => c.isPrimaryKey ? [i] : []);
  const columns = stored.map((c) => ({
    name: c.name,
    pgType: `pg_catalog.${ident(c.pgRollbackType!.replace(/^_/, ""))}${c.pgRollbackType!.startsWith("_") ? "[]" : ""}`,
    identityAlways: c.identityAlways === true,
  }));
  const rows = await buildPgRows(plan, table, stored.map((c) => c.name), params);
  if (rows.repeats || rows.cap !== null || rows.unknown.size > 0) ambiguous();
  const before = plan.kind !== "insert" || conflict?.action === "update" ? stored.map((_, i) => `o_${i}`) : [];
  const after = plan.kind !== "delete" ? stored.map((_, i) => `n_${i}`) : [];
  const fields = [...before, ...after];
  const target = `${ident(table.schema)}.${ident(table.name)}`;
  const inserting = plan.kind === "insert";
  const existing = (i: number) => `t.${ident(stored[i].name)}`;
  const occupied = inserting ? `${existing(pk[0])} IS NOT NULL` : "false";
  const join = inserting ? ` LEFT JOIN ${target} AS t ON ${pk.map((i) => `${existing(i)} = r.n_${i}`).join(" AND ")}` : "";
  const aliases = [
    ...before.map((f, i) => `${inserting ? existing(i) : `r.${f}`}::pg_catalog.text AS ${f}`),
    ...after.map((f, i) => `${conflict?.action === "update" && !written.includes(i)
      ? `CASE WHEN ${occupied} THEN ${existing(i)} ELSE r.${f} END` : `r.${f}`}::pg_catalog.text AS ${f}`),
  ];
  const duplicates = inserting ? `count(*) OVER (PARTITION BY ${pk.map((i) => `r.n_${i}`).join(", ")}) > 1` : "false";
  const lengths = fields.map((f) => `COALESCE(pg_catalog.octet_length(pg_catalog.convert_to(${f}, 'UTF8')), 0)::bigint`).join(" + ");
  const query = session.rollbackRead.bind(session);
  const result = await withPgRollbackFormat(query, () => query(
    `WITH captured AS MATERIALIZED (SELECT ${aliases.join(", ")}, (${occupied}) AS occupied, (${duplicates}) AS duplicate
       FROM (${rows.sql}) AS r${join} LIMIT ${maxRows + 1})
     SELECT occupied, duplicate, too_large, row_total, ${
      fields.map((f) => `CASE WHEN NOT too_large AND row_total <= ${maxRows} THEN pg_catalog.encode(pg_catalog.convert_to(${f}, 'UTF8'), 'hex') END AS ${f}`).join(", ")
    } FROM (SELECT *, sum(${lengths}) OVER () > ${cap} AS too_large, count(*) OVER () AS row_total FROM captured) AS bounded`,
    rows.params,
  ), { parsesInput: true });
  if (result.length > maxRows) limitError();
  if (result.some((row) => row.too_large === true)) payloadTooLarge();
  const seen = new Set<string>();
  let used = 0;
  const read = (row: Record<string, unknown>, f: string): Cell => {
    const cell = row[f];
    if (cell === null || (typeof cell === "string" && /^(?:[0-9a-f]{2})*$/u.test(cell))) {
      if (typeof cell === "string") used = addCaptureBytes(used, cell.length / 2, cap);
      return cell;
    }
    return failRollback("rollback_capture_failed", "A column value could not be verified.");
  };
  const ordered = result.flatMap((row) => {
    if (row.duplicate === true || (row.occupied === true && !conflict)) ambiguous();
    if (row.occupied === true && conflict?.action === "nothing") return [];
    const b = inserting && row.occupied !== true ? [] : before.map((f) => read(row, f));
    const a = after.map((f) => read(row, f));
    const cells = pk.map((i) => (plan.kind === "insert" ? a : b)[i]);
    if (cells.includes(null)) failRollback("rollback_requires_pk", "Capture found a null primary key.");
    const key = JSON.stringify(cells);
    if (seen.has(key)) ambiguous();
    seen.add(key);
    return [{ key, before: b, after: a }];
  }).sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
  // Delete newly-created keys before restoring existing rows; an inserted row
  // may have taken a unique value that the UPSERT moved off an existing row.
  if (conflict?.action === "update") ordered.sort((a, b) => Number(a.before.length > 0) - Number(b.before.length > 0));
  return { operation: conflict?.action === "update" ? "upsert" : plan.kind, schema: table.schema, table: table.name, pgTableSignature: signature, columns, pk, written, rows: ordered, rowsOnly };
}
