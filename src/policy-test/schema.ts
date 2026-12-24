// Strict YAML schema for claix/tests/*.test.yaml. Unknown keys are rejected so a
// typo such as `expcet:` fails CI instead of silently skipping an assertion.
import YAML, { LineCounter } from "yaml";
import { z } from "zod";
import type { GuardCase, ParsedPolicySuite, PolicyTestCase, RetrieveCase } from "./types.ts";

export class PolicyTestSchemaError extends Error {
  constructor(readonly issues: { file: string; line?: number; field: string; message: string }[]) {
    super(issues.map((issue) => formatIssue(issue)).join("\n"));
    this.name = "PolicyTestSchemaError";
  }
}

export function formatIssue(issue: { file: string; line?: number; field: string; message: string }): string {
  const where = issue.line ? `${issue.file}:${issue.line}` : issue.file;
  return `${where}: ${issue.field}: ${issue.message}`;
}

const scalar = z.union([z.string(), z.number(), z.boolean(), z.null()]);

const priorActionSchema = z.object({
  rows: z.number().int().min(0).max(1_000_000).optional(),
  sums: z.record(z.string(), z.number().finite()).optional(),
  seconds_ago: z.number().finite().min(0).max(30 * 24 * 3600),
  operation: z.string().trim().min(1).max(40).optional(),
  table: z.string().trim().min(1).max(129).optional(),
}).strict();

const guardExpectSchema = z.object({
  decision: z.enum(["allow", "deny", "needs_approval"]),
  code: z.string().trim().min(1).max(80).optional(),
  expected_row_count: z.number().int().min(0).max(1_000_000).optional(),
  would_execute: z.boolean().optional(),
  rollback_capturable: z.boolean().optional(),
  reason_contains: z.string().min(1).max(400).optional(),
}).strict();

const retrieveExpectSchema = z.object({
  allowed: z.boolean(),
  code: z.string().trim().min(1).max(80).optional(),
  row_count: z.number().int().min(0).max(1_000_000).optional(),
  min_rows: z.number().int().min(0).max(1_000_000).optional(),
  max_rows: z.number().int().min(0).max(1_000_000).optional(),
  columns_include: z.array(z.string().trim().min(1).max(80)).max(200).optional(),
  columns_exclude: z.array(z.string().trim().min(1).max(80)).max(200).optional(),
  every_row_matches: z.record(z.string(), scalar).optional(),
  first_row_matches: z.record(z.string(), scalar).optional(),
}).strict();

const retrieveCaseSchema = z.object({
  name: z.string().trim().min(1).max(200),
  kind: z.literal("retrieve"),
  agent: z.string().trim().min(1).max(80).optional(),
  route: z.string().trim().min(1).max(80),
  sql: z.string().trim().min(1).max(8000).optional(),
  variables: z.record(z.string(), z.unknown()).optional(),
  tenant: z.record(z.string(), z.unknown()).optional(),
  tenant_conf: z.unknown().optional(),
  expect: retrieveExpectSchema,
}).strict();

const guardCaseSchema = z.object({
  name: z.string().trim().min(1).max(200),
  kind: z.literal("guard"),
  sql: z.string().trim().min(1).max(200_000),
  params: z.array(z.unknown()).max(5_000).optional(),
  tenant: z.record(z.string(), z.unknown()).optional(),
  tenant_conf: z.unknown().optional(),
  actor: z.string().trim().min(1).max(200).optional(),
  prior_actions: z.array(priorActionSchema).max(1_000).optional(),
  expect: guardExpectSchema,
}).strict();

const caseSchema = z.discriminatedUnion("kind", [retrieveCaseSchema, guardCaseSchema]);

const suiteSchema = z.object({
  suite: z.string().trim().min(1).max(200),
  description: z.string().trim().max(2_000).optional(),
  live: z.boolean().optional(),
  fixtures: z.object({
    sql: z.string().trim().min(1).max(1_000_000),
  }).strict().optional(),
  cases: z.array(caseSchema).min(1).max(500),
}).strict();

function zodIssues(error: z.ZodError, file: string, lineOf: (path: PropertyKey[]) => number | undefined) {
  return error.issues.map((item) => {
    const field = item.path.length ? item.path.map(String).join(".") : "document";
    let message = item.message;
    if (item.code === "unrecognized_keys") {
      const keys = "keys" in item && Array.isArray(item.keys) ? item.keys.join(", ") : "unknown";
      message = `unknown key ${keys}. Check the spelling; unknown fields are rejected.`;
    }
    if (field.endsWith("decision") && (item.code === "invalid_union" || item.code === "invalid_value" || item.code === "invalid_type" || /allow/.test(item.message))) {
      message = `decision must be allow, deny or needs_approval.`;
    }
    return { file, line: lineOf(item.path), field, message };
  });
}

function lineFinder(doc: YAML.Document.Parsed, lineCounter: LineCounter) {
  return (path: PropertyKey[]): number | undefined => {
    let node: unknown = doc.contents;
    for (const key of path) {
      if (!node || typeof node !== "object") break;
      if (YAML.isMap(node)) {
        const pair = node.items.find((item) => YAML.isScalar(item.key) && String(item.key.value) === String(key));
        node = pair?.value ?? pair?.key;
        continue;
      }
      if (YAML.isSeq(node) && typeof key === "number") {
        node = node.items[key];
        continue;
      }
      break;
    }
    const range = node && typeof node === "object" && "range" in node ? (node as { range?: [number, number, number] }).range : undefined;
    if (!range) return undefined;
    return lineCounter.linePos(range[0]).line;
  };
}

function asRetrieve(raw: z.infer<typeof retrieveCaseSchema>): RetrieveCase {
  return {
    name: raw.name,
    kind: "retrieve",
    agent: raw.agent,
    route: raw.route,
    sql: raw.sql,
    variables: raw.variables,
    tenant: raw.tenant,
    tenant_conf: raw.tenant_conf,
    expect: raw.expect,
  };
}

function asGuard(raw: z.infer<typeof guardCaseSchema>): GuardCase {
  return {
    name: raw.name,
    kind: "guard",
    sql: raw.sql,
    params: raw.params,
    tenant: raw.tenant,
    tenant_conf: raw.tenant_conf,
    actor: raw.actor,
    prior_actions: raw.prior_actions?.map((item) => ({
      rows: item.rows ?? 1,
      sums: item.sums ?? {},
      seconds_ago: item.seconds_ago,
      operation: item.operation,
      table: item.table,
    })),
    expect: raw.expect,
  };
}

/** Parses and validates one suite document. `file` is only used in error messages. */
export function parsePolicyTestYaml(text: string, file: string): ParsedPolicySuite {
  const lineCounter = new LineCounter();
  const doc = YAML.parseDocument(text, { lineCounter, prettyErrors: false });
  if (doc.errors.length > 0) {
    throw new PolicyTestSchemaError(doc.errors.map((error) => ({
      file,
      line: error.linePos?.[0]?.line,
      field: "document",
      message: error.message,
    })));
  }
  const data = doc.toJS();
  if (data == null || typeof data !== "object" || Array.isArray(data)) {
    throw new PolicyTestSchemaError([{ file, field: "document", message: "a test suite must be a YAML mapping." }]);
  }
  const parsed = suiteSchema.safeParse(data);
  if (!parsed.success) {
    throw new PolicyTestSchemaError(zodIssues(parsed.error, file, lineFinder(doc, lineCounter)));
  }
  const extra: { file: string; line?: number; field: string; message: string }[] = [];
  if (parsed.data.live === true && parsed.data.fixtures) {
    extra.push({
      file,
      line: lineFinder(doc, lineCounter)(["fixtures"]),
      field: "fixtures",
      message: "live: true cannot be combined with fixtures. Live suites read the existing database; fixtures belong to ephemeral SQLite runs.",
    });
  }
  parsed.data.cases.forEach((item, index) => {
    if (item.kind === "retrieve" && item.expect.row_count === 0 && (item.expect.every_row_matches || item.expect.first_row_matches)) {
      extra.push({
        file,
        line: lineFinder(doc, lineCounter)(["cases", index, "expect", item.expect.first_row_matches ? "first_row_matches" : "every_row_matches"]),
        field: `cases.${index}.expect.${item.expect.first_row_matches ? "first_row_matches" : "every_row_matches"}`,
        message: "first_row_matches and every_row_matches cannot be combined with row_count: 0. Zero rows cannot prove a per-row match.",
      });
    }
  });
  if (extra.length) throw new PolicyTestSchemaError(extra);
  const cases: PolicyTestCase[] = parsed.data.cases.map((item) => item.kind === "retrieve" ? asRetrieve(item) : asGuard(item));
  return {
    file,
    suite: parsed.data.suite,
    description: parsed.data.description,
    live: parsed.data.live === true,
    fixturesSql: parsed.data.fixtures?.sql ?? null,
    cases,
  };
}
