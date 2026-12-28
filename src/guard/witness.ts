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

function canonicalNumber(value: number): WitnessCell {
  if (Number.isNaN(value)) return JSON.stringify(["num", "NaN"]);
  if (!Number.isFinite(value)) return JSON.stringify(["num", value > 0 ? "Inf" : "-Inf"]);
  if (Object.is(value, -0)) return JSON.stringify(["num", "-0"]);
  return JSON.stringify(["num", String(value)]);
}

function canonicalDecimal(text: string): string {
  if (!/^-?\d+(\.\d+)?$/.test(text)) return text;
  const neg = text.startsWith("-");
  const raw = neg ? text.slice(1) : text;
  const [whole, frac = ""] = raw.split(".");
  const trimmed = frac.replace(/0+$/, "");
  const body = trimmed ? `${whole.replace(/^0+(?=\d)/, "")}.${trimmed}` : whole.replace(/^0+(?=\d)/, "");
  return `${neg && body !== "0" ? "-" : ""}${body}`;
}

function sortJson(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortJson);
  if (value && typeof value === "object" && !(value instanceof Date) && !ArrayBuffer.isView(value)) {
    return Object.fromEntries(Object.keys(value as Record<string, unknown>).sort().map((key) => [key, sortJson((value as Record<string, unknown>)[key])]));
  }
  return value;
}

export function canonicalCell(value: unknown, type?: string): WitnessCell {
  if (value === null || value === undefined) return null;
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(value)) return JSON.stringify(["bytes", value.toString("hex")]);
  if (value instanceof Uint8Array) return JSON.stringify(["bytes", Buffer.from(value).toString("hex")]);
  if (value instanceof Date) return JSON.stringify(["time", value.toISOString()]);
  if (typeof value === "bigint") return JSON.stringify(["int", value.toString()]);
  if (typeof value === "number") return canonicalNumber(value);
  if (typeof value === "boolean") return JSON.stringify(["bool", value]);
  if (type === "json" || (value && typeof value === "object")) {
    try {
      const parsed = typeof value === "string" ? JSON.parse(value) : value;
      return JSON.stringify(["json", JSON.stringify(sortJson(parsed))]);
    } catch {
      return JSON.stringify(["txt", String(value)]);
    }
  }
  const text = String(value);
  if ((type === "numeric" || type === "int") && /^-?\d+(\.\d+)?$/.test(text)) {
    return JSON.stringify(["num", canonicalDecimal(text)]);
  }
  if (type === "boolean" && (text === "0" || text === "1" || text === "true" || text === "false")) {
    return JSON.stringify(["bool", text === "1" || text === "true"]);
  }
  return JSON.stringify(["txt", text]);
}

function pkKey(pk: WitnessCell[]): string {
  return pk.map((part) => part ?? "NULL").join("\u001f");
}

export function hashWitness(
  mode: WitnessMode,
  table: string,
  operation: string,
  columns: string[],
  rows: WitnessRow[],
  bind: { statement?: string | null; tenant?: string | null; principal?: string | null } = {},
): string {
  const ordered = [...rows].sort((a, b) => pkKey(a.pk).localeCompare(pkKey(b.pk)));
  const body = JSON.stringify({
    mode,
    table,
    operation,
    statement: bind.statement ?? null,
    tenant: bind.tenant ?? null,
    principal: bind.principal ?? null,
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

export async function readProjectedRows(session: Session, rows: RowSet): Promise<Record<string, unknown>[] | null> {
  const read = session.rollbackRead?.bind(session);
  if (!read) return null;
  return await read(`SELECT * FROM (${rows.sql}) AS __claix_w`, rows.params);
}

export function witnessFromRows(input: {
  dialect: Dialect;
  live: LiveTable;
  analysis: Extract<Analysis, { kind: "dml" }>;
  rows: RowSet;
  rules: StoredRule[];
  fetched: Record<string, unknown>[];
  tenantColumns?: string[];
  mode?: WitnessMode;
  statement?: string | null;
  tenant?: string | null;
  principal?: string | null;
}): StateWitness | null {
  const mode = input.mode ?? "scoped";
  const columns = scopedWitnessColumns(input.rules, input.live, input.analysis, input.dialect, input.tenantColumns ?? [], mode);
  const pk = input.live.columns.filter((col) => col.isPrimaryKey).map((col) => col.name);
  if (pk.length === 0 && input.analysis.operation !== "insert") return null;
  const prefix = input.analysis.operation === "insert" ? "n" : "o";
  const fetched = input.fetched;
  const rows: WitnessRow[] = fetched.map((raw) => {
    const cols: Record<string, WitnessCell> = {};
    for (const name of columns) {
      const index = input.rows.index.get(name);
      const key = index === undefined ? null : `${prefix}_${index}`;
      const liveCol = input.live.columns.find((col) => col.name === name);
      cols[name] = canonicalCell(key ? raw[key] ?? raw[key.toUpperCase()] : null, liveCol?.type);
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
      const liveCol = input.live.columns.find((col) => col.name === name);
      return canonicalCell(key ? raw[key] ?? raw[key.toUpperCase()] : cols[name] ?? null, liveCol?.type);
    });
    const pkRaw = pk.map((name) => {
      const index = input.rows.index.get(name);
      const key = index === undefined ? null : `${prefix}_${index}`;
      return key ? (raw[key] ?? raw[key.toUpperCase()] ?? null) : rawCols[name] ?? null;
    });
    return { pk: pkCells, cols, raw: rawCols, pkRaw };
  });
  const table = `${input.live.schema}.${input.live.name}`;
  return {
    hash: hashWitness(mode, table, input.analysis.operation, columns, rows, { statement: input.statement, tenant: input.tenant, principal: input.principal }),
    mode,
    columns,
    rows,
  };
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
  statement?: string | null;
  tenant?: string | null;
}): Promise<StateWitness | null> {
  const fetched = await readProjectedRows(input.session, input.rows);
  if (!fetched) return null;
  return witnessFromRows({ ...input, fetched });
}

export function witnessModeOf(rules: StoredRule[]): WitnessMode {
  return rules.some((rule) => rule.stateWitness === "full_row") ? "full_row" : "scoped";
}
