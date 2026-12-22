// Human and JSON renderers for PolicyTestReport. JSON is the report itself.
import type { AssertionFailure, PolicyTestReport } from "./types.ts";

function show(value: unknown): string {
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function failureLines(failure: AssertionFailure): string[] {
  return [
    `    ${failure.message}`,
    `    Expected ${failure.assertion}: ${show(failure.expected)}`,
    `    Actual ${failure.assertion}: ${show(failure.actual)}`,
  ];
}

export function formatPolicyTestReport(report: PolicyTestReport): string {
  const lines: string[] = [];
  if (report.error) {
    lines.push(`claix test: ${report.error.message}`);
    for (const detail of report.error.details ?? []) lines.push(`  - ${detail}`);
    return `${lines.join("\n")}\n`;
  }
  for (const suite of report.suites) {
    lines.push(`${suite.name} (${suite.file})`);
    if (suite.status === "skip") {
      lines.push(`  [SKIP] ${suite.skip_reason ?? "skipped"} (${suite.duration_ms}ms)`);
      continue;
    }
    for (const item of suite.cases) {
      const tag = item.status === "pass" ? "PASS" : item.status === "skip" ? "SKIP" : "FAIL";
      lines.push(`  [${tag}] ${item.name} (${item.duration_ms}ms)`);
      if (item.status === "fail") {
        for (const failure of item.failures ?? []) lines.push(...failureLines(failure));
        const actual = item.actual;
        if (actual && "decision" in actual) {
          lines.push(`    Guard code: ${actual.code}`);
          lines.push(`    Guard reason: ${actual.reason}`);
        } else if (actual && "allowed" in actual && actual.code) {
          lines.push(`    Retrieve code: ${actual.code}`);
          if (actual.reason) lines.push(`    Retrieve reason: ${actual.reason}`);
        }
      }
    }
  }
  const { suites, passed, failed, skipped, cases } = report.summary;
  lines.push("");
  lines.push(`${suites} suite(s), ${cases} case(s): ${passed} passed, ${failed} failed, ${skipped} skipped (${report.duration_ms}ms)`);
  return `${lines.join("\n")}\n`;
}

export function formatPolicyTestJson(report: PolicyTestReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function emptyPolicyTestReport(error: PolicyTestReport["error"], durationMs = 0): PolicyTestReport {
  return {
    ok: false,
    error,
    duration_ms: durationMs,
    summary: { suites: 0, passed: 0, failed: 0, skipped: 0, cases: 0 },
    suites: [],
  };
}
