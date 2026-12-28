// Pre-write diff for Guard. Built in the same READ ONLY preflight that already
// reconstructed the affected rows. Values are masked, truncated and never traced.
import { isMaskPreset, type MaskPreset } from "../retrieve/mask.ts";
import { buildMysqlRows, type MysqlPlan } from "./mysql.ts";
import { buildPgRows, type PgPlan } from "./pg.ts";
import type { Session } from "./session.ts";
import type { Dialect, LiveTable, RowSet } from "./types.ts";
import { ROWS } from "./types.ts";

export const PREVIEW_MAX_ROWS_CAP = 50;
export const PREVIEW_DEFAULT_MAX_ROWS = 10;
export const PREVIEW_MAX_COLUMNS = 32;
export const PREVIEW_MAX_CHARS = 256;

export type PreviewConfig = {
  enabled: boolean;
  maxRows: number;
  redactColumns: string[];
  masks: Record<string, MaskPreset>;
};

export const DEFAULT_PREVIEW: PreviewConfig = {
  enabled: true,
  maxRows: PREVIEW_DEFAULT_MAX_ROWS,
  redactColumns: [],
  masks: {},
};

export type DmlChangesPreview = {
  operation: "insert" | "update" | "delete";
  table: string;
  total_rows: number;
  truncated: boolean;
  redacted_columns: string[];
  rows: PreviewRow[];
};

export type StructuralChangesPreview = {
  kind: "schema";
  operation: string;
  object_kind: string;
  name: string;
  sub_operations: string[];
  inbound_fks: string[];
  affected_policies?: string[];
  non_transactional?: boolean;
  warnings?: string[];
};

export type ChangesPreview = DmlChangesPreview | StructuralChangesPreview;

export type PreviewRow =
  | { pk: unknown; changed_columns: string[]; before: Record<string, unknown>; after: Record<string, unknown> }
  | { pk: unknown; before: Record<string, unknown>; after: null }
  | { pk: unknown; before: null; after: Record<string, unknown> };

const SECRET_COLUMN = /(^|_)(password|passwd|password_hash|secret|api_key|private_key|access_token|refresh_token|client_secret|cvv|cvc|pin|ssn)(_|$)/i;

export function parsePreviewConfig(raw: unknown): { ok: true; value: PreviewConfig } | { ok: false; message: string } {
  if (raw === undefined) return { ok: true, value: { ...DEFAULT_PREVIEW, masks: {}, redactColumns: [] } };
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { ok: false, message: "preview must be an object." };
  const item = raw as Record<string, unknown>;
  for (const key of Object.keys(item)) {
    if (!["enabled", "max_rows", "redact_columns", "masks"].includes(key)) {
      return { ok: false, message: `preview.${key} is not a known field.` };
    }
  }
  const enabled = item.enabled === undefined ? true : item.enabled;
  if (typeof enabled !== "boolean") return { ok: false, message: "preview.enabled must be a boolean." };
  const maxRows = item.max_rows === undefined ? PREVIEW_DEFAULT_MAX_ROWS : item.max_rows;
  if (typeof maxRows !== "number" || !Number.isInteger(maxRows) || maxRows < 0 || maxRows > PREVIEW_MAX_ROWS_CAP) {
    return { ok: false, message: `preview.max_rows must be an integer from 0 to ${PREVIEW_MAX_ROWS_CAP}.` };
  }
  const redactColumns: string[] = [];
  if (item.redact_columns !== undefined) {
    if (!Array.isArray(item.redact_columns) || item.redact_columns.some((name) => typeof name !== "string" || !name.trim())) {
      return { ok: false, message: "preview.redact_columns must be an array of column names." };
    }
    for (const name of item.redact_columns as string[]) redactColumns.push(name.trim());
  }
  const masks: Record<string, MaskPreset> = {};
  if (item.masks !== undefined) {
    if (!item.masks || typeof item.masks !== "object" || Array.isArray(item.masks)) {
      return { ok: false, message: "preview.masks must be a map of column name to mask preset." };
    }
    for (const [column, preset] of Object.entries(item.masks as Record<string, unknown>)) {
      if (typeof preset !== "string" || !isMaskPreset(preset)) {
        return { ok: false, message: `preview.masks.${column} must be one of redact, email, last4, phone, prefix.` };
      }
      masks[column] = preset;
    }
  }
  return { ok: true, value: { enabled: enabled && maxRows > 0, maxRows, redactColumns, masks } };
}

export function mergePreview(configs: (PreviewConfig | undefined)[]): PreviewConfig {
  const present = configs.filter((item): item is PreviewConfig => item !== undefined);
  if (present.length === 0) return { ...DEFAULT_PREVIEW, masks: {}, redactColumns: [] };
  if (present.some((item) => !item.enabled || item.maxRows === 0)) {
    return { enabled: false, maxRows: 0, redactColumns: [], masks: {} };
  }
  const masks: Record<string, MaskPreset> = {};
  const redact = new Set<string>();
  let maxRows = PREVIEW_MAX_ROWS_CAP;
  for (const item of present) {
    maxRows = Math.min(maxRows, item.maxRows);
    for (const name of item.redactColumns) redact.add(name);
    Object.assign(masks, item.masks);
  }
  return { enabled: true, maxRows, redactColumns: [...redact], masks };
}

export function retrieveMasksFor(
  routes: { tables: { name: string; columns: { name: string; mask: MaskPreset | null }[] }[] }[],
  table: string,
): Record<string, MaskPreset> {
  const want = table.toLowerCase();
  const bare = want.split(".").pop() ?? want;
  const masks: Record<string, MaskPreset> = {};
  for (const route of routes) {
    for (const item of route.tables) {
      const name = item.name.toLowerCase();
      if (name !== want && name !== bare && name.split(".").pop() !== bare) continue;
      for (const column of item.columns) {
        if (column.mask) masks[column.name] = column.mask;
      }
    }
  }
  return masks;
}

function previewColumns(live: LiveTable, operation: "insert" | "update" | "delete", written: string[]): string[] {
  const names: string[] = [];
  const seen = new Set<string>();
  const take = (name: string) => {
    const liveCol = live.columns.find((col) => col.name === name || col.name.toLowerCase() === name.toLowerCase());
    if (!liveCol || seen.has(liveCol.name.toLowerCase())) return;
    seen.add(liveCol.name.toLowerCase());
    names.push(liveCol.name);
  };
  live.columns.filter((col) => col.isPrimaryKey).forEach((col) => take(col.name));
  if (operation === "update") {
    written.forEach(take);
    return names;
  }
  written.forEach(take);
  for (const col of live.columns) {
    if (names.length >= PREVIEW_MAX_COLUMNS) break;
    take(col.name);
  }
  return names.slice(0, PREVIEW_MAX_COLUMNS);
}

function sameValue(left: unknown, right: unknown): boolean {
  if (left == null && right == null) return true;
  if (left == null || right == null) return false;
  if (left instanceof Date && right instanceof Date) return left.getTime() === right.getTime();
  if (typeof left === "boolean" || typeof right === "boolean") {
    const asBool = (value: unknown) => value === true || value === 1 || value === "1" || value === "t" || value === "true";
    const asFalse = (value: unknown) => value === false || value === 0 || value === "0" || value === "f" || value === "false";
    if ((asBool(left) || asFalse(left)) && (asBool(right) || asFalse(right))) return asBool(left) === asBool(right);
  }
  if (typeof left === "number" || typeof right === "number" || (typeof left === "string" && typeof right === "string" && left !== "" && right !== "" && !Number.isNaN(Number(left)) && !Number.isNaN(Number(right)))) {
    if (!Number.isNaN(Number(left)) && !Number.isNaN(Number(right))) return Number(left) === Number(right);
  }
  if (typeof Buffer !== "undefined" && (Buffer.isBuffer(left) || Buffer.isBuffer(right) || left instanceof Uint8Array || right instanceof Uint8Array)) {
    try {
      return Buffer.from(left as Uint8Array).equals(Buffer.from(right as Uint8Array));
    } catch {
      return false;
    }
  }
  return String(left) === String(right);
}

function maskValue(preset: MaskPreset, value: unknown): unknown {
  if (value == null) return null;
  const text = String(value).replace(/ +$/g, "");
  if (preset === "redact") return "[REDACTED]";
  if (preset === "email") {
    const at = text.indexOf("@");
    const wellFormed = at > 0 && at === text.lastIndexOf("@") && at < text.length - 1 && !/[\s]/.test(text);
    return wellFormed ? `${text[0]}***@${text.slice(at + 1)}` : "[REDACTED]";
  }
  if (preset === "last4") return text.length >= 6 ? `****${text.slice(-4)}` : "****";
  if (preset === "phone") return text.length >= 7 ? `${text.slice(0, 2)}***${text.slice(-2)}` : "***";
  return text.length >= 8 ? `${text.slice(0, 4)}***` : "***";
}

function boundValue(value: unknown): unknown {
  if (value == null) return null;
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(value)) return `[BINARY ${value.length} bytes]`;
  if (value instanceof Uint8Array) return `[BINARY ${value.byteLength} bytes]`;
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "string" && value.length > PREVIEW_MAX_CHARS) return `${value.slice(0, PREVIEW_MAX_CHARS)}…[truncated]`;
  return value;
}

function redactCell(
  column: string,
  value: unknown,
  config: PreviewConfig,
  retrieveMasks: Record<string, MaskPreset>,
  redacted: Set<string>,
): unknown {
  const folded = column.toLowerCase();
  const explicitRedact = config.redactColumns.some((name) => name.toLowerCase() === folded);
  const mask = config.masks[column] ?? config.masks[folded]
    ?? Object.entries(config.masks).find(([name]) => name.toLowerCase() === folded)?.[1]
    ?? retrieveMasks[column] ?? retrieveMasks[folded]
    ?? Object.entries(retrieveMasks).find(([name]) => name.toLowerCase() === folded)?.[1];
  if (explicitRedact || (!mask && SECRET_COLUMN.test(column))) {
    redacted.add(column);
    return value == null ? null : "[REDACTED]";
  }
  if (mask) {
    redacted.add(column);
    return boundValue(maskValue(mask, value));
  }
  return boundValue(value);
}

function pkOf(live: LiveTable, rows: RowSet, record: Record<string, unknown>, prefix: "o" | "n"): unknown {
  const pks = live.columns.filter((col) => col.isPrimaryKey);
  if (pks.length === 0) return null;
  const parts: Record<string, unknown> = {};
  for (const col of pks) {
    const index = indexOf(rows, col.name);
    if (index === undefined) return null;
    parts[col.name] = record[`${prefix}_${index}`] ?? null;
  }
  if (pks.length === 1) return parts[pks[0].name];
  return parts;
}

function indexOf(rows: RowSet, column: string): number | undefined {
  const direct = rows.index.get(column);
  if (direct !== undefined) return direct;
  const folded = column.toLowerCase();
  for (const [name, index] of rows.index) {
    if (name.toLowerCase() === folded) return index;
  }
  return undefined;
}

function coversPreview(rows: RowSet, needed: string[]): boolean {
  return needed.every((name) => indexOf(rows, name) !== undefined);
}

function previewQuery(dialect: Dialect, rows: RowSet, live: LiveTable, operation: "insert" | "update" | "delete", limit: number): string {
  const cte = dialect === "postgres" ? `${ROWS} AS MATERIALIZED` : `${ROWS} AS`;
  const cols: string[] = [];
  for (const [name, index] of rows.index) {
    if (rows.hasOld) cols.push(`o_${index}`);
    if (rows.hasNew) cols.push(`n_${index}`);
    void name;
  }
  if (cols.length === 0) cols.push("1 AS __claix_x");
  const pks = live.columns.filter((col) => col.isPrimaryKey).flatMap((col) => {
    const index = indexOf(rows, col.name);
    if (index === undefined) return [];
    const prefix = operation === "insert" ? "n" : "o";
    return [`${prefix}_${index}`];
  });
  const order = pks.length ? ` ORDER BY ${pks.join(", ")}` : "";
  if (dialect === "sqlserver") {
    return `WITH ${cte} (${rows.sql}) SELECT TOP (${limit}) ${cols.join(", ")} FROM ${ROWS}${order}`;
  }
  return `WITH ${cte} (${rows.sql}) SELECT ${cols.join(", ")} FROM ${ROWS}${order} LIMIT ${limit}`;
}

export async function buildChangesPreview(input: {
  session: Session;
  dialect: Dialect;
  live: LiveTable;
  table: string;
  operation: "insert" | "update" | "delete";
  plan: unknown;
  params: unknown[];
  written: string[];
  totalRows: number;
  config: PreviewConfig;
  retrieveMasks: Record<string, MaskPreset>;
  /** Row set already built for the rule check, reused when it carries every preview column. */
  rows?: RowSet;
  /** Projected rows already fetched for the state witness. */
  records?: Record<string, unknown>[];
}): Promise<ChangesPreview | null> {
  if (!input.config.enabled || input.config.maxRows <= 0) return null;
  const read = input.session.planRead?.bind(input.session) ?? input.session.rollbackRead?.bind(input.session);
  if (!read) return null;
  const needed = previewColumns(input.live, input.operation, input.written);
  if (needed.length === 0) return null;
  let rows: RowSet;
  const reused = !!(input.rows && coversPreview(input.rows, needed));
  try {
    rows = reused
      ? input.rows!
      : input.dialect === "postgres"
        ? await buildPgRows(input.plan as PgPlan, input.live, needed, input.params)
        : buildMysqlRows(input.plan as MysqlPlan, input.live, needed, input.params, input.dialect === "sqlserver" || input.dialect === "sqlite" ? input.dialect : "mysql");
  } catch {
    return null;
  }
  let records: Record<string, unknown>[] = [];
  try {
    // Witness rows share the check projection. A rebuilt preview SELECT has
    // different o_N / n_N indexes, so those records cannot be reused.
    records = reused && input.records && input.records.length <= input.config.maxRows
      ? input.records
      : await read(previewQuery(input.dialect, rows, input.live, input.operation, input.config.maxRows), rows.params);
  } catch {
    return null;
  }
  const redacted = new Set<string>();
  const out: PreviewRow[] = [];
  for (const record of records) {
    if (input.operation === "update") {
      const before: Record<string, unknown> = {};
      const after: Record<string, unknown> = {};
      const changed: string[] = [];
      for (const column of input.written) {
        const liveCol = input.live.columns.find((col) => col.name === column || col.name.toLowerCase() === column.toLowerCase());
        if (!liveCol) continue;
        const index = indexOf(rows, liveCol.name);
        if (index === undefined) continue;
        const oldValue = record[`o_${index}`];
        const newValue = record[`n_${index}`];
        if (sameValue(oldValue, newValue) && !rows.unknown.has(liveCol.name)) continue;
        changed.push(liveCol.name);
        before[liveCol.name] = redactCell(liveCol.name, oldValue, input.config, input.retrieveMasks, redacted);
        after[liveCol.name] = redactCell(liveCol.name, newValue, input.config, input.retrieveMasks, redacted);
      }
      out.push({ pk: pkOf(input.live, rows, record, "o"), changed_columns: changed, before, after });
      continue;
    }
    if (input.operation === "delete") {
      const before: Record<string, unknown> = {};
      for (const column of needed) {
        const index = indexOf(rows, column);
        if (index === undefined) continue;
        before[column] = redactCell(column, record[`o_${index}`], input.config, input.retrieveMasks, redacted);
      }
      out.push({ pk: pkOf(input.live, rows, record, "o"), before, after: null });
      continue;
    }
    const after: Record<string, unknown> = {};
    for (const column of needed) {
      const index = indexOf(rows, column);
      if (index === undefined) continue;
      if (rows.unknown.has(column) && rows.written.get(column) !== "always") continue;
      after[column] = redactCell(column, record[`n_${index}`], input.config, input.retrieveMasks, redacted);
    }
    const pk = pkOf(input.live, rows, record, "n");
    out.push({ pk: pk === undefined ? null : pk, before: null, after });
  }
  return {
    operation: input.operation,
    table: input.table,
    total_rows: input.totalRows,
    truncated: input.totalRows > out.length,
    redacted_columns: [...redacted].sort(),
    rows: out,
  };
}

export function previewTraceMeta(preview: ChangesPreview | null | undefined): { preview_rows?: number; preview_columns?: string[] } {
  if (!preview || !("rows" in preview)) return {};
  const columns = new Set<string>();
  for (const row of preview.rows) {
    if ("changed_columns" in row) row.changed_columns.forEach((name) => columns.add(name));
    else if (row.before) Object.keys(row.before).forEach((name) => columns.add(name));
    else if (row.after) Object.keys(row.after).forEach((name) => columns.add(name));
  }
  return { preview_rows: preview.total_rows, preview_columns: [...columns].sort() };
}