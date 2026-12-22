// Terminal rendering of a DoctorReport. Pure string formatting.
import type { DoctorFinding, DoctorReport } from "./types.ts";

const LABEL = { error: "[ERROR]", warn: "[WARN] ", info: "[INFO] " } as const;
const ORDER = ["connection", "hygiene", "retrieve", "guard", "rollback"] as const;

function targetText(finding: DoctorFinding): string {
  const target = finding.target;
  if (!target) return "";
  const name = [target.schema, target.table].filter(Boolean).join(".");
  return name ? ` ${name}${target.column ? `.${target.column}` : ""}` : "";
}

export function formatDoctorReport(report: DoctorReport): string {
  const c = report.connection;
  const lines = [
    `claix doctor: ${c.dialect} ${c.server_version}`,
    `  database ${c.database}, role ${c.current_user}${c.grantee && c.grantee !== c.current_user ? ` (login ${c.grantee})` : ""}, server ${c.read_only_mode ? "READ ONLY" : "READ WRITE"}`,
    "",
  ];
  for (const category of ORDER) {
    const group = report.findings.filter((finding) => finding.category === category);
    if (!group.length) continue;
    lines.push(`${category}:`);
    for (const severity of ["error", "warn", "info"] as const) {
      for (const finding of group.filter((item) => item.severity === severity)) {
        lines.push(`  ${LABEL[severity]} ${finding.code}${targetText(finding)}: ${finding.message}`);
      }
    }
    lines.push("");
  }
  const s = report.summary;
  if (s.errors === 0 && s.warnings === 0) lines.push("[OK] no errors, no warnings.");
  lines.push(`${s.errors} error(s), ${s.warnings} warning(s), ${s.infos} info(s); checked ${s.checked_routes} route(s) and ${s.checked_guards} guard(s).`);
  const fixes = report.remediation_sql.filter((line) => !line.startsWith("--"));
  const hardening = report.remediation_sql.filter((line) => line.startsWith("--"));
  if (fixes.length) lines.push("", "Remediation SQL (fixes the errors):", ...fixes.map((line) => `  ${line}`));
  if (hardening.length) lines.push("", "Optional hardening (review before running):", ...hardening.map((line) => `  ${line}`));
  return lines.join("\n") + "\n";
}
