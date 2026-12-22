// Orchestrates parsed suites against an injected host. Isolation, skip rules,
// assertions and the report live here; evaluation stays in the host so Core can
// call the real Retrieve and Guard engines.
import { assertGuard, assertRetrieve } from "./assertions.ts";
import {
  EPHEMERAL_FIXTURE_SKIP,
  NO_TEST_FILES,
  type GuardCase,
  type ParsedPolicySuite,
  type PolicyTestCase,
  type PolicyTestCaseResult,
  type PolicyTestReport,
  type PolicyTestSuiteResult,
  type RetrieveCase,
  type RunPolicyTestsInput,
} from "./types.ts";

function matchesFilter(suite: ParsedPolicySuite, testCase: PolicyTestCase, filter: string | undefined): boolean {
  if (!filter) return true;
  const needle = filter.toLowerCase();
  return suite.suite.toLowerCase().includes(needle)
    || suite.file.toLowerCase().includes(needle)
    || testCase.name.toLowerCase().includes(needle);
}

function summarize(suites: PolicyTestSuiteResult[], durationMs: number, error?: PolicyTestReport["error"]): PolicyTestReport {
  let passed = 0;
  let failed = 0;
  let skipped = 0;
  let cases = 0;
  for (const suite of suites) {
    if (suite.status === "skip") {
      skipped += suite.cases.length || 1;
      cases += suite.cases.length;
      continue;
    }
    for (const item of suite.cases) {
      cases += 1;
      if (item.status === "pass") passed += 1;
      else if (item.status === "skip") skipped += 1;
      else failed += 1;
    }
  }
  const ok = !error && failed === 0 && (cases > 0 || suites.some((suite) => suite.status === "skip"));
  return {
    ok: error ? false : ok,
    error,
    duration_ms: durationMs,
    summary: { suites: suites.length, passed, failed, skipped, cases },
    suites,
  };
}

export function policyTestExitCode(report: PolicyTestReport): 0 | 1 {
  return report.ok ? 0 : 1;
}

export async function runPolicyTests(input: RunPolicyTestsInput): Promise<PolicyTestReport> {
  const started = input.host.now();
  const selected: { suite: ParsedPolicySuite; cases: PolicyTestCase[] }[] = [];
  for (const suite of input.suites) {
    const cases = suite.cases.filter((item) => matchesFilter(suite, item, input.filter));
    if (cases.length > 0) selected.push({ suite, cases });
  }
  if (selected.length === 0) {
    if (input.passWithNoTests) {
      return {
        ok: true,
        duration_ms: input.host.now() - started,
        summary: { suites: 0, passed: 0, failed: 0, skipped: 0, cases: 0 },
        suites: [],
      };
    }
    const where = input.searched ?? "claix/tests";
    return summarize([], input.host.now() - started, {
      code: NO_TEST_FILES,
      message: `No policy tests found in ${where}. Add a *.test.yaml suite, or pass --pass-with-no-tests.`,
      details: [`searched: ${where}`],
    });
  }

  const results: PolicyTestSuiteResult[] = [];
  let bail = false;
  for (const { suite, cases } of selected) {
    if (bail) break;
    const suiteStarted = input.host.now();
    if (input.mode === "live" && suite.fixturesSql) {
      results.push({
        name: suite.suite,
        file: suite.file,
        status: "skip",
        duration_ms: input.host.now() - suiteStarted,
        skip_reason: EPHEMERAL_FIXTURE_SKIP,
        cases: cases.map((item) => ({
          name: item.name,
          kind: item.kind,
          status: "skip" as const,
          duration_ms: 0,
          skip_reason: EPHEMERAL_FIXTURE_SKIP,
        })),
      });
      continue;
    }

    const session = await input.host.openSuite({ suite, mode: input.mode });
    const caseResults: PolicyTestCaseResult[] = [];
    try {
      for (const testCase of cases) {
        const caseStarted = input.host.now();
        try {
          if (testCase.kind === "retrieve") {
            const actual = await session.evaluateRetrieve(testCase as RetrieveCase);
            const failures = assertRetrieve(testCase.expect, actual);
            caseResults.push({
              name: testCase.name,
              kind: "retrieve",
              status: failures.length ? "fail" : "pass",
              duration_ms: input.host.now() - caseStarted,
              failures: failures.length ? failures : undefined,
              actual,
            });
          } else {
            const actual = await session.evaluateGuard(testCase as GuardCase);
            const failures = assertGuard(testCase.expect, actual);
            caseResults.push({
              name: testCase.name,
              kind: "guard",
              status: failures.length ? "fail" : "pass",
              duration_ms: input.host.now() - caseStarted,
              failures: failures.length ? failures : undefined,
              actual,
            });
          }
        } catch (error) {
          caseResults.push({
            name: testCase.name,
            kind: testCase.kind,
            status: "fail",
            duration_ms: input.host.now() - caseStarted,
            failures: [{
              assertion: "evaluation",
              expected: "a completed evaluation",
              actual: error instanceof Error ? error.message : String(error),
              message: error instanceof Error ? error.message : String(error),
            }],
          });
        }
        if (input.bail && caseResults.at(-1)?.status === "fail") {
          bail = true;
          break;
        }
      }
    } finally {
      await session.close();
    }
    const failed = caseResults.some((item) => item.status === "fail");
    results.push({
      name: suite.suite,
      file: suite.file,
      status: failed ? "fail" : "pass",
      duration_ms: input.host.now() - suiteStarted,
      cases: caseResults,
    });
  }

  return summarize(results, input.host.now() - started);
}
