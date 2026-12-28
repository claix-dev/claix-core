// Extra secret/PII patterns for the forensic audit. Reuses introspect heuristics first.
import { classifyColumn, isCredentialTable, isSystemTable } from "../introspect/classify.ts";
import type { ColumnSensitivity, RawColumn } from "../introspect/types.ts";

const SECRET_EXTRA = /(secret|api_?key|access_token|refresh_token|private_key)/i;
const PII_EXTRA = /^(last4|card)/i;

export function auditClassifyColumn(column: RawColumn): { sensitivity: ColumnSensitivity; reason?: string } {
  const base = classifyColumn(column);
  if (base.sensitivity === "secret") return base;
  const name = column.name;
  if (SECRET_EXTRA.test(name) || /^totp/i.test(name) || /^recovery_code/i.test(name)) {
    return { sensitivity: "secret", reason: `${name} looks like a credential or secret` };
  }
  if (base.sensitivity === "pii") return base;
  if (PII_EXTRA.test(name) || /^(ssn|tax_id|nif|iban|dob|birth_date|ip_address)$/i.test(name)) {
    return { sensitivity: "pii", reason: `${name} looks like personal or financial data` };
  }
  return base;
}

export function auditSkipTable(name: string): "system_or_migration_table" | "sensitive_credential_table" | null {
  if (isSystemTable(name)) return "system_or_migration_table";
  if (isCredentialTable(name)) return "sensitive_credential_table";
  return null;
}

export const TENANT_AUDIT = ["tenant_id", "org_id", "organization_id", "workspace_id", "account_id"] as const;

export function tableHasTenantCandidate(columns: { name: string }[]): string | undefined {
  const names = new Set(columns.map((column) => column.name.toLowerCase()));
  for (const candidate of TENANT_AUDIT) {
    if (names.has(candidate)) return columns.find((column) => column.name.toLowerCase() === candidate)?.name;
  }
  return undefined;
}
