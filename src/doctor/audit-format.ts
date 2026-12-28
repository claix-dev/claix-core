import type { AuditFinding, AuditReport, AuditSeverity } from "./audit-types.ts";

const ORDER: AuditSeverity[] = ["critical", "high", "medium", "info"];

export function formatAuditReport(report: AuditReport, nextDsn = "$CLAIX_AUDIT_DSN"): string {
  const lines = [
    `claix doctor --audit  ${report.connection.dialect}  ${report.connection.database}  role=${report.connection.current_user}`,
    `tables=${report.summary.tables}  critical=${report.summary.critical}  high=${report.summary.high}  medium=${report.summary.medium}  info=${report.summary.info}`,
    "",
  ];
  for (const severity of ORDER) {
    const group = report.findings.filter((finding) => finding.severity === severity);
    if (!group.length) continue;
    lines.push(severity.toUpperCase());
    for (const finding of group) lines.push(`  ${finding.code}  ${finding.message}`);
    lines.push("");
  }
  lines.push(`Next: claix doctor --audit --dsn ${nextDsn} --out-sql ./claix_agent.sql --out-config ./claix`);
  lines.push("Then: claix validate && claix test --red-team");
  return `${lines.join("\n")}\n`;
}

export function formatAuditJson(report: AuditReport): string {
  const { tables: _tables, ...rest } = report;
  return `${JSON.stringify(rest, null, 2)}\n`;
}

export function publicAuditReport(report: AuditReport): Omit<AuditReport, "tables"> {
  const { tables: _tables, ...rest } = report;
  return rest;
}

export type { AuditFinding };
