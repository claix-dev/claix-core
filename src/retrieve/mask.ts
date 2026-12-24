// Deterministic PII masks compiled into the derived-table projection.
// Outer SELECT / WHERE / GROUP BY / HAVING / ORDER BY only see the masked value.
import type { ScopeEngine } from "./scope-rewrite.ts";

export const MASK_PRESETS = ["redact", "email", "last4", "phone", "prefix"] as const;
export type MaskPreset = (typeof MASK_PRESETS)[number];

const PRESET_SET = new Set<string>(MASK_PRESETS);

export function isMaskPreset(value: string): value is MaskPreset {
  return PRESET_SET.has(value);
}

export function maskPresetList(): string {
  return MASK_PRESETS.join(", ");
}

function quoteIdent(name: string, engine: ScopeEngine): string {
  const ident = engine === "postgresql" ? name.toLowerCase() : name;
  if (engine === "postgresql" || engine === "sqlite") return `"${ident.replace(/"/g, '""')}"`;
  if (engine === "sqlserver") return `[${ident.replace(/]/g, "]]")}]`;
  return `\`${ident.replace(/`/g, "``")}\``;
}

function textCast(expr: string, engine: ScopeEngine): string {
  if (engine === "postgresql") return `CAST(${expr} AS TEXT)`;
  if (engine === "sqlite") return `CAST(${expr} AS TEXT)`;
  if (engine === "sqlserver") return `CAST(${expr} AS NVARCHAR(MAX))`;
  return `CAST(${expr} AS CHAR)`;
}

/** Cast to text and drop CHAR(n) right-padding before length checks and cuts. */
function textValue(columnSql: string, engine: ScopeEngine): string {
  return `RTRIM(${textCast(columnSql, engine)})`;
}

function charLen(expr: string, engine: ScopeEngine): string {
  if (engine === "sqlserver") return `(LEN(${expr} + N'x') - 1)`;
  if (engine === "mysql" || engine === "mariadb") return `CHAR_LENGTH(${expr})`;
  if (engine === "sqlite") return `LENGTH(${expr})`;
  return `CHAR_LENGTH(${expr})`;
}

function substr(expr: string, start: string, length: string, engine: ScopeEngine): string {
  if (engine === "sqlserver") return `SUBSTRING(${expr}, ${start}, ${length})`;
  if (engine === "sqlite") return `SUBSTR(${expr}, ${start}, ${length})`;
  return `SUBSTRING(${expr}, ${start}, ${length})`;
}

function concat(parts: string[], engine: ScopeEngine): string {
  if (engine === "mysql" || engine === "mariadb" || engine === "sqlserver") return `CONCAT(${parts.join(", ")})`;
  return parts.join(" || ");
}

function lit(value: string, engine: ScopeEngine): string {
  const escaped = value.replace(/'/g, "''");
  return engine === "sqlserver" ? `N'${escaped}'` : `'${escaped}'`;
}

function atPos(expr: string, engine: ScopeEngine): string {
  if (engine === "postgresql") return `STRPOS(${expr}, '@')`;
  if (engine === "sqlite") return `INSTR(${expr}, '@')`;
  if (engine === "sqlserver") return `CHARINDEX(N'@', ${expr})`;
  return `LOCATE('@', ${expr})`;
}

function replaceAll(expr: string, needle: string, engine: ScopeEngine): string {
  return `REPLACE(${expr}, ${lit(needle, engine)}, ${lit("", engine)})`;
}

function instr(expr: string, needleSql: string, engine: ScopeEngine): string {
  if (engine === "postgresql") return `STRPOS(${expr}, ${needleSql})`;
  if (engine === "sqlite") return `INSTR(${expr}, ${needleSql})`;
  if (engine === "sqlserver") return `CHARINDEX(${needleSql}, ${expr})`;
  return `LOCATE(${needleSql}, ${expr})`;
}

function blankSql(kind: "space" | "tab" | "lf" | "cr", engine: ScopeEngine): string {
  if (kind === "space") return lit(" ", engine);
  const code = kind === "tab" ? 9 : kind === "lf" ? 10 : 13;
  if (engine === "postgresql") return `CHR(${code})`;
  if (engine === "sqlserver") return `NCHAR(${code})`;
  return `CHAR(${code})`;
}

function atCount(expr: string, engine: ScopeEngine): string {
  return `(${charLen(expr, engine)} - ${charLen(replaceAll(expr, "@", engine), engine)})`;
}

function hasBlank(expr: string, engine: ScopeEngine): string {
  const marks = (["space", "tab", "lf", "cr"] as const).map((kind) => `${instr(expr, blankSql(kind, engine), engine)} > 0`);
  return `(${marks.join(" OR ")})`;
}

function unitAt(expr: string, pos: string): string {
  return `SUBSTRING(${expr}, ${pos}, 1)`;
}

function isHighSurrogate(expr: string, pos: string): string {
  return `UNICODE(${unitAt(expr, pos)}) BETWEEN 55296 AND 56319`;
}

function isLowSurrogate(expr: string, pos: string): string {
  return `UNICODE(${unitAt(expr, pos)}) BETWEEN 56320 AND 57343`;
}

/** UTF-16 width of the code point that starts at `pos`. SQL Server only. */
function codePointWidth(expr: string, pos: string, len: string): string {
  return `CASE WHEN ${pos} > ${len} THEN 0 WHEN ${isHighSurrogate(expr, pos)} AND ${pos} < ${len} THEN 2 ELSE 1 END`;
}

function sqlServerLeft(expr: string, points: number, len: string): string {
  let pos = "1";
  let width = "0";
  for (let i = 0; i < points; i++) {
    const step = codePointWidth(expr, pos, len);
    width = `(${width} + ${step})`;
    pos = `(${pos} + ${step})`;
  }
  return `CASE WHEN ${len} < 1 THEN N'' ELSE SUBSTRING(${expr}, 1, CASE WHEN ${width} < 1 THEN 1 ELSE ${width} END) END`;
}

function sqlServerRight(expr: string, points: number, len: string): string {
  let end = len;
  let width = "0";
  for (let i = 0; i < points; i++) {
    const start = `CASE WHEN ${end} >= 2 AND ${isLowSurrogate(expr, end)} THEN ${end} - 1 ELSE ${end} END`;
    const step = `CASE WHEN ${end} < 1 THEN 0 WHEN ${end} >= 2 AND ${isLowSurrogate(expr, end)} THEN 2 ELSE 1 END`;
    width = `(${width} + ${step})`;
    end = `(${start} - 1)`;
  }
  const from = `(${len} - ${width} + 1)`;
  return `CASE WHEN ${len} < 1 OR ${width} < 1 THEN N'' ELSE SUBSTRING(${expr}, CASE WHEN ${from} < 1 THEN 1 ELSE ${from} END, ${width}) END`;
}

function firstChars(expr: string, count: number, engine: ScopeEngine, len: string): string {
  if (engine === "sqlserver") return sqlServerLeft(expr, count, len);
  return substr(expr, "1", String(count), engine);
}

function lastChars(expr: string, count: number, engine: ScopeEngine, len: string): string {
  if (engine === "sqlserver") return sqlServerRight(expr, count, len);
  const start = `${len} - ${count - 1}`;
  return substr(expr, start, String(count), engine);
}

/** SQL expression that masks one already-quoted column. NULL stays NULL. */
export function maskSql(preset: MaskPreset, columnSql: string, engine: ScopeEngine): string {
  const text = textValue(columnSql, engine);
  const len = charLen(text, engine);
  const redacted = lit("[REDACTED]", engine);
  if (preset === "redact") {
    return `CASE WHEN ${columnSql} IS NULL THEN NULL ELSE ${redacted} END`;
  }
  if (preset === "email") {
    const at = atPos(text, engine);
    const first = firstChars(text, 1, engine, len);
    const domainStart = `(${at} + 1)`;
    const domainLen = engine === "sqlserver"
      ? `CASE WHEN ${at} > 0 AND ${len} > ${at} THEN ${len} - ${at} ELSE 1 END`
      : `${len} - ${at}`;
    const domain = substr(text, domainStart, domainLen, engine);
    const masked = concat([first, lit("***@", engine), domain], engine);
    const wellFormed = `${atCount(text, engine)} = 1 AND ${at} > 1 AND ${at} < ${len} AND NOT ${hasBlank(text, engine)}`;
    return `CASE WHEN ${columnSql} IS NULL THEN NULL WHEN ${wellFormed} THEN ${masked} ELSE ${redacted} END`;
  }
  if (preset === "last4") {
    const tail = lastChars(text, 4, engine, len);
    const shown = concat([lit("****", engine), tail], engine);
    const ready = engine === "sqlserver" ? `CASE WHEN ${len} >= 6 THEN ${shown} ELSE ${lit("****", engine)} END` : shown;
    return `CASE WHEN ${columnSql} IS NULL THEN NULL WHEN ${len} >= 6 THEN ${ready} ELSE ${lit("****", engine)} END`;
  }
  if (preset === "phone") {
    const head = firstChars(text, 2, engine, len);
    const tail = lastChars(text, 2, engine, len);
    const shown = concat([head, lit("***", engine), tail], engine);
    return `CASE WHEN ${columnSql} IS NULL THEN NULL WHEN ${len} >= 7 THEN ${shown} ELSE ${lit("***", engine)} END`;
  }
  const head = firstChars(text, 4, engine, len);
  return `CASE WHEN ${columnSql} IS NULL THEN NULL WHEN ${len} >= 8 THEN ${concat([head, lit("***", engine)], engine)} ELSE ${lit("***", engine)} END`;
}

export function projectMaskedColumn(
  column: string,
  preset: MaskPreset | undefined,
  engine: ScopeEngine,
): string {
  const ident = quoteIdent(column, engine);
  if (!preset) return ident;
  return `${maskSql(preset, ident, engine)} AS ${ident}`;
}
