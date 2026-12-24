// Pure contract of `claix test`. Nothing here touches the filesystem, a driver or
// the environment, so Claix Cloud can run the same engine with its own sessions.

export type PolicyTestDialect = "postgres" | "mysql" | "mariadb" | "sqlserver" | "sqlite";

export type PolicyTestMode = "ephemeral" | "live";

export type GuardDecision = "allow" | "deny" | "needs_approval";

export type PolicyTestKind = "retrieve" | "guard";

export type PriorAction = {
  rows: number;
  sums: Record<string, number>;
  seconds_ago: number;
  operation?: string;
  table?: string;
};

export type GuardExpect = {
  decision: GuardDecision;
  code?: string;
  expected_row_count?: number;
  would_execute?: boolean;
  rollback_capturable?: boolean;
  reason_contains?: string;
};

export type RetrieveExpect = {
  allowed: boolean;
  code?: string;
  row_count?: number;
  min_rows?: number;
  max_rows?: number;
  columns_include?: string[];
  columns_exclude?: string[];
  every_row_matches?: Record<string, unknown>;
  first_row_matches?: Record<string, unknown>;
};

export type RetrieveCase = {
  name: string;
  kind: "retrieve";
  agent?: string;
  route: string;
  sql?: string;
  variables?: Record<string, unknown>;
  tenant?: Record<string, unknown>;
  tenant_conf?: unknown;
  expect: RetrieveExpect;
};

export type GuardCase = {
  name: string;
  kind: "guard";
  sql: string;
  params?: unknown[];
  tenant?: Record<string, unknown>;
  tenant_conf?: unknown;
  actor?: string;
  prior_actions?: PriorAction[];
  expect: GuardExpect;
};

export type PolicyTestCase = RetrieveCase | GuardCase;

export type ParsedPolicySuite = {
  file: string;
  suite: string;
  description?: string;
  live: boolean;
  fixturesSql: string | null;
  cases: PolicyTestCase[];
};

export type RetrieveActual = {
  allowed: boolean;
  code: string | null;
  reason: string | null;
  row_count: number;
  columns: string[];
  rows: Record<string, unknown>[];
};

export type GuardActual = {
  decision: GuardDecision;
  code: string;
  reason: string;
  expected_row_count: number | null;
  would_execute: boolean;
  rollback_capturable: boolean;
};

export type AssertionFailure = {
  assertion: string;
  expected: unknown;
  actual: unknown;
  message: string;
};

export type PolicyTestCaseResult = {
  name: string;
  kind: PolicyTestKind;
  status: "pass" | "fail" | "skip";
  duration_ms: number;
  skip_reason?: string;
  failures?: AssertionFailure[];
  actual?: RetrieveActual | GuardActual;
};

export type PolicyTestSuiteResult = {
  name: string;
  file: string;
  status: "pass" | "fail" | "skip";
  duration_ms: number;
  skip_reason?: string;
  cases: PolicyTestCaseResult[];
};

export type PolicyTestError = {
  code: string;
  message: string;
  details?: string[];
};

export type PolicyTestReport = {
  ok: boolean;
  error?: PolicyTestError;
  duration_ms: number;
  summary: {
    suites: number;
    passed: number;
    failed: number;
    skipped: number;
    cases: number;
  };
  suites: PolicyTestSuiteResult[];
};

export type PolicyTestSuiteSession = {
  evaluateRetrieve(testCase: RetrieveCase): Promise<RetrieveActual>;
  evaluateGuard(testCase: GuardCase): Promise<GuardActual>;
  close(): Promise<void>;
};

/** Host injected by Core or Claix Cloud. Opens one isolated session per suite. */
export type PolicyTestHost = {
  now(): number;
  openSuite(input: {
    suite: ParsedPolicySuite;
    mode: PolicyTestMode;
  }): Promise<PolicyTestSuiteSession>;
};

export type RunPolicyTestsInput = {
  suites: ParsedPolicySuite[];
  host: PolicyTestHost;
  mode: PolicyTestMode;
  filter?: string;
  bail?: boolean;
  passWithNoTests?: boolean;
  searched?: string;
};

export const EPHEMERAL_FIXTURE_SKIP = "ephemeral_fixture_suite_skipped_on_live_db";
export const NO_TEST_FILES = "no_test_files_found";
