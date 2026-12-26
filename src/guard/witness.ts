// Scoped State Witness: hash of the PKs and the columns a write actually depends on.
// Noise columns (updated_at, telemetry) stay out unless the operator asks for full_row.
import { createHash } from "node:crypto";
import type { MysqlPlan, Tok } from "./mysql.ts";
import type { PgPlan } from "./pg.ts";
import type { Expr } from "./policy.ts";
import type { Session } from "./session.ts";
import type { StoredRule } from "./check.ts";
import type { Analysis, Dialect, LiveTable, RowSet } from "./types.ts";

export type WitnessMode = "scoped" | "full_row";

export type WitnessCell = string | null;

export type WitnessRow = {
  pk: WitnessCell[];
  cols: Record<string, WitnessCell>;
  /** Native driver values for the CAS predicate. Omitted from the hash. */
  raw?: Record<string, unknown>;
  pkRaw?: unknown[];
};

export type StateWitness = {
  hash: string;
  mode: WitnessMode;
  columns: string[];
  rows: WitnessRow[];
};

export type WitnessDrift = {
  pk: string;
  column: string;
};

const visit = (expr: unknown, fn: (node: Record<string, unknown>) => void) => {
  if (Array.isArray(expr)) expr.forEach((item) => visit(item, fn));
  else if (expr && typeof expr === "object") {
    fn(expr as Record<string, unknown>);
    Object.values(expr).forEach((item) => visit(item, fn));
  }
};

function ruleColumns(rule: StoredRule, out: Set<string>) {
  const take = (expr: Expr | null | undefined) => {
    if (!expr) return;
    visit(expr, (node) => {
      if ((node.op === "col" || node.op === "changed" || node.op === "written") && typeof node.column === "string") {
        out.add(node.column);
      }
    });
  };
  take(rule.rule.deny_when);
  take(rule.rule.needs_approval_when);
}

function liveName(live: LiveTable, name: string): string | null {
  const found = live.columns.find((col) => col.name === name || col.name.toLowerCase() === name.toLowerCase());
  return found && !found.generated ? found.name : null;
}

function addLive(live: LiveTable, names: Iterable<string>, out: Set<string>) {
  for (const name of names) {
    const liveCol = liveName(live, name);
    if (liveCol) out.add(liveCol);
  }
}

function pgWhereColumns(node: unknown, alias: string | null, out: Set<string>) {
  visit(node, (item) => {
    const ref = item.ColumnRef as { fields?: unknown[] } | undefined;
    if (!ref || !Array.isArray(ref.fields)) return;
    const parts = ref.fields.flatMap((field) => {
      const str = field && typeof field === "object" ? (field as { String?: { sval?: string } }).String?.sval : null;
      return typeof str === "string" ? [str] : [];
    });
    if (parts.length === 1) out.add(parts[0]);
    else if (parts.length === 2 && (!alias || parts[0] === alias || parts[0].toLowerCase() === alias.toLowerCase())) out.add(parts[1]);
    else if (parts.length >= 2) out.add(parts[parts.length - 1]);
  });
}

function mysqlWhereColumns(plan: MysqlPlan, live: LiveTable, out: Set<string>) {
  if (!plan.where) return;
  const tokens: Tok[] = plan.tokens.slice(plan.where.s, plan.where.e);
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok.t !== "word" && tok.t !== "qident") continue;
    if (tokens[i + 1]?.t === "(") continue;
    const name = tok.t === "qident" ? tok.v : tok.v;
    if (liveName(live, name)) out.add(liveName(live, name)!);
  }
}

export function whereColumnsOf(dialect: Dialect, analysis: Extract<Analysis, { kind: "dml" }>, live: LiveTable): string[] {
  const out = new Set<string>();
  if (dialect === "postgres") {
    const plan = analysis.plan as PgPlan;
    if (plan.kind !== "insert") pgWhereColumns(plan.where, plan.alias, out);
  } else {
    const plan = analysis.plan as MysqlPlan;
    if (plan.kind !== "insert") mysqlWhereColumns(plan, live, out);
  }
  return [...out].flatMap((name) => {
    const liveCol = liveName(live, name);
    return liveCol ? [liveCol] : [];
  });
}

export function setColumnsOf(dialect: Dialect, analysis: Extract<Analysis, { kind: "dml" }>): string[] {
  if (dialect === "postgres") {
    const plan = analysis.plan as PgPlan;
    if (plan.kind === "update") return [...plan.sets.keys()];
    if (plan.kind === "insert") return plan.cols ?? [];
    return [];
  }
  const plan = analysis.plan as MysqlPlan;
  if (plan.kind === "update") return plan.sets.map((item) => item.column);
  if (plan.kind === "insert") return plan.cols ?? [];
  return [];
}

/** PK ∪ WHERE ∪ policy ∪ SET ∪ tenant. full_row keeps every stored column. */
export function scopedWitnessColumns(
  rules: StoredRule[],
  live: LiveTable,
  analysis: Extract<Analysis, { kind: "dml" }>,
  dialect: Dialect,
  tenantColumns: string[] = [],
  mode: WitnessMode = "scoped",
): string[] {
  if (mode === "full_row") {
    return live.columns.filter((col) => !col.generated).map((col) => col.name);
  }
  const needed = new Set<string>();
  live.columns.filter((col) => col.isPrimaryKey).forEach((col) => needed.add(col.name));
  rules.forEach((rule) => ruleColumns(rule, needed));
  addLive(live, whereColumnsOf(dialect, analysis, live), needed);
  addLive(live, setColumnsOf(dialect, analysis), needed);
  addLive(live, tenantColumns, needed);
  return live.columns.filter((col) => needed.has(col.name) || [...needed].some((name) => name.toLowerCase() === col.name.toLowerCase()))
    .filter((col) => !col.generated)
    .map((col) => col.name);
}

export function casColumnsFor(
  operation: "insert" | "update" | "delete",
  live: LiveTable,
  witness: string[],
  setColumns: string[],
): string[] {
  const names = new Set<string>();
  live.columns.filter((col) => col.isPrimaryKey).forEach((col) => names.add(col.name));
  if (operation === "update") addLive(live, setColumns, names);
  if (operation !== "insert") addLive(live, witness, names);
  return live.columns.filter((col) => names.has(col.name)).map((col) => col.name);
}

export function canonicalCell(value: unknown): WitnessCell {
  if (value == null) return null;
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(value)) return `hex:${value.toString("hex")}`;
  if (value instanceof Uint8Array) return `hex:${Buffer.from(value).toString("hex")}`;
  if (value instanceof Date) return `time:${value.toISOString()}`;
  if (typeof value === "bigint") return `int:${value.toString()}`;
  if (typeof value === "number") return Number.isFinite(value) ? `num:${value}` : null;
  if (typeof value === "boolean") return value ? "bool:1" : "bool:0";
  return `txt:${String(value)}`;
}

function pkKey(pk: WitnessCell[]): string {
  return pk.map((part) => part ?? "NULL").join("\u001f");
}

export function hashWitness(mode: WitnessMode, table: string, operation: string, columns: string[], rows: WitnessRow[]): string {
  const ordered = [...rows].sort((a, b) => pkKey(a.pk).localeCompare(pkKey(b.pk)));
  const body = JSON.stringify({
    mode,
    table,
    operation,
    columns,
    rows: ordered.map((row) => ({ pk: row.pk, cols: columns.map((name) => row.cols[name] ?? null) })),
  });
  return `sha256:${createHash("sha256").update(body).digest("hex")}`;
}

export function diffWitness(before: StateWitness, after: StateWitness): WitnessDrift[] {
  const drifts: WitnessDrift[] = [];
  const prev = new Map(before.rows.map((row) => [pkKey(row.pk), row]));
  const next = new Map(after.rows.map((row) => [pkKey(row.pk), row]));
  for (const [key, row] of prev) {
    const live = next.get(key);
    if (!live) {
      drifts.push({ pk: key.replaceAll("\u001f", ","), column: "*" });
      continue;
    }
    for (const column of before.columns) {
      if ((row.cols[column] ?? null) !== (live.cols[column] ?? null)) {
        drifts.push({ pk: key.replaceAll("\u001f", ","), column });
      }
    }
  }
  for (const [key] of next) {
    if (!prev.has(key)) drifts.push({ pk: key.replaceAll("\u001f", ","), column: "*" });
  }
  return drifts;
}

export function formatWitnessDrift(drifts: WitnessDrift[]): string {
  if (!drifts.length) return "the scoped state witness no longer matches";
  return drifts.slice(0, 8).map((item) => `pk ${item.pk} column ${item.column}`).join("; ");
}

export async function readStateWitness(input: {
  session: Session;
  dialect: Dialect;
  live: LiveTable;
  analysis: Extract<Analysis, { kind: "dml" }>;
  rows: RowSet;
  rules: StoredRule[];
  tenantColumns?: string[];
  mode?: WitnessMode;
}): Promise<StateWitness | null> {
  const read = input.session.rollbackRead?.bind(input.session);
  if (!read) return null;
  const mode = input.mode ?? "scoped";
  const columns = scopedWitnessColumns(input.rules, input.live, input.analysis, input.dialect, input.tenantColumns ?? [], mode);
  const pk = input.live.columns.filter((col) => col.isPrimaryKey).map((col) => col.name);
  if (pk.length === 0 && input.analysis.operation !== "insert") return null;
  const prefix = input.analysis.operation === "insert" ? "n" : "o";
  const fetched = await read(`SELECT * FROM (${input.rows.sql}) AS __claix_w`, input.rows.params);
  const rows: WitnessRow[] = fetched.map((raw) => {
    const cols: Record<string, WitnessCell> = {};
    for (const name of columns) {
      const index = input.rows.index.get(name);
      const key = index === undefined ? null : `${prefix}_${index}`;
      cols[name] = canonicalCell(key ? raw[key] ?? raw[key.toUpperCase()] : null);
    }
    const rawCols: Record<string, unknown> = {};
    for (const name of columns) {
      const index = input.rows.index.get(name);
      const key = index === undefined ? null : `${prefix}_${index}`;
      rawCols[name] = key ? (raw[key] ?? raw[key.toUpperCase()] ?? null) : null;
    }
    const pkCells = pk.map((name) => {
      const index = input.rows.index.get(name);
      const key = index === undefined ? null : `${prefix}_${index}`;
      return canonicalCell(key ? raw[key] ?? raw[key.toUpperCase()] : cols[name] ?? null);
    });
    const pkRaw = pk.map((name) => {
      const index = input.rows.index.get(name);
      const key = index === undefined ? null : `${prefix}_${index}`;
      return key ? (raw[key] ?? raw[key.toUpperCase()] ?? null) : rawCols[name] ?? null;
    });
    return { pk: pkCells, cols, raw: rawCols, pkRaw };
  });
  const table = `${input.live.schema}.${input.live.name}`;
  return { hash: hashWitness(mode, table, input.analysis.operation, columns, rows), mode, columns, rows };
}

export function witnessModeOf(rules: StoredRule[]): WitnessMode {
  return rules.some((rule) => rule.stateWitness === "full_row") ? "full_row" : "scoped";
}
