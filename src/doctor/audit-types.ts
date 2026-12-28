// Pure contract of `claix doctor --audit`. No filesystem, driver or environment.
import type { DoctorDialect, DoctorQuery } from "./types.ts";
import type { IntrospectedTable } from "../introspect/types.ts";

export type AuditSeverity = "critical" | "high" | "medium" | "info";

export type AuditFinding = {
  code: string;
  severity: AuditSeverity;
  target?: { schema?: string; table?: string; column?: string; function?: string };
  message: string;
};

export type AuditConnection = {
  dialect: DoctorDialect;
  server_version: string;
  database: string;
  current_user: string;
};

export type AuditRlsBridge = {
  supabase: boolean;
  preset: "supabase" | null;
  set_local: Record<string, string>;
  local_role: string | null;
  protected_tables: string[];
  unprotected_public: string[];
};

export type AuditReport = {
  ok: boolean;
  connection: AuditConnection;
  summary: { critical: number; high: number; medium: number; info: number; tables: number };
  findings: AuditFinding[];
  tables: IntrospectedTable[];
  default_schema: string;
  rls_bridge?: AuditRlsBridge | null;
};

export type AuditInput = {
  dialect: DoctorDialect;
  query: DoctorQuery;
  defaultSchema: string;
};

export const AUDIT_SEVERITY_RANK: Record<AuditSeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  info: 1,
};

export function auditFailOn(report: AuditReport, level: AuditSeverity | null): boolean {
  if (!level) return false;
  const min = AUDIT_SEVERITY_RANK[level];
  return report.findings.some((finding) => AUDIT_SEVERITY_RANK[finding.severity] >= min);
}
