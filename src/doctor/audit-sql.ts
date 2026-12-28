// Dialect quoting for audit SQL. Identifiers are never interpolated raw.
import type { DoctorDialect } from "./types.ts";
import { quoteIdent } from "./remediation.ts";

export function auditQuote(dialect: DoctorDialect, name: string): string {
  return quoteIdent(dialect, name);
}

export function auditQualify(dialect: DoctorDialect, schema: string, table: string, defaultSchema: string): string {
  if (!schema || schema === defaultSchema || dialect === "sqlite") return auditQuote(dialect, table);
  return `${auditQuote(dialect, schema)}.${auditQuote(dialect, table)}`;
}

export function sqlLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}
