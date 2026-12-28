import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { ConfigError, loadConfig } from "../src/config/index.ts";
import { QUICKSTART } from "./helpers.ts";

function configWith(files: Record<string, string>): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-config-"));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), text);
  }
  return dir;
}

function issuesOf(dir: string): string[] {
  try {
    loadConfig(dir);
    return [];
  } catch (error) {
    assert.ok(error instanceof ConfigError);
    return error.issues.map((issue) => `${issue.file}: ${issue.message}`);
  }
}

const RULE = `
  - title: No big orders
    applies_to: orders
    deny_when: { op: gt, left: { op: col, row: new, column: amount }, right: { op: lit, type: number, value: "10" } }
    deny_message: Too big.`;

test("quickstart guards load and unqualified tables resolve to the default schema", () => {
  const config = loadConfig(QUICKSTART);
  assert.deepEqual(config.guards.map((guard) => guard.name), ["orders-delete", "orders-insert", "orders-update"]);
  const insert = config.guards.find((guard) => guard.name === "orders-insert")!;
  assert.deepEqual(insert.rules.map((rule) => rule.id), ["orders-insert#routine-order"]);
  assert.deepEqual(insert.rules[0].rule.applies_to, ["public.orders"]);
  assert.equal((insert.rules[0].rule.deny_when as any).args[1].arg.from.table, "public.customers");
  assert.equal(insert.rules[0].rule.explanation, insert.rules[0].rule.title);
  assert.equal(insert.rules[0].rule.effect, "allow");

  const mysql = loadConfig(QUICKSTART, "shop");
  assert.deepEqual(mysql.guards[0].rules[0].rule.applies_to, ["shop.orders"]);
});

test("a missing config folder is not an error", () => {
  const config = loadConfig(path.join(tmpdir(), "claix-does-not-exist"));
  assert.equal(config.exists, false);
  assert.deepEqual(config.guards, []);
});

test("every problem is reported at once", () => {
  const dir = configWith({
    "guards/Bad Name.yaml": `operation: insert\nrules: [${""}]`,
    "guards/empty.yaml": "operation: insert\nrules: []",
    "guards/typo.yaml": `operation: insert\nrulez: []`,
    "guards/broken.yaml": "operation: [insert",
    "guards/approval.yaml": `operation: insert\nrules:${RULE}\n    needs_approval_when: { op: lit, type: boolean, value: true }`,
  });
  const issues = issuesOf(dir).join("\n");
  assert.match(issues, /Bad Name\.yaml: File name/);
  assert.match(issues, /empty\.yaml: .*guard_needs_rules/);
  assert.match(issues, /typo\.yaml: /);
  assert.match(issues, /broken\.yaml: Cannot parse/);
  assert.match(issues, /approval\.yaml: .*go together/);
});

test("disabled guards may be empty, disabled rules are skipped", () => {
  const dir = configWith({
    "guards/off.yaml": "operation: delete\nenabled: false\nrules: []",
    "guards/partial.yaml": `operation: insert\nrules:${RULE}\n${RULE.replace("No big orders", "Second").replace("Too big.", "Nope.")}\n    enabled: false`,
  });
  const config = loadConfig(dir);
  assert.equal(config.guards.find((guard) => guard.name === "off")?.enabled, false);
  assert.deepEqual(config.guards.find((guard) => guard.name === "partial")?.rules.map((rule) => rule.id), ["partial#1"]);
});

test("execute_on_allow is rejected on merge_replace guards", () => {
  const denied = configWith({
    "guards/orders-merge.yaml": `
operation: merge_replace
execute_on_allow: true
rules:
  - title: Upsert orders
    applies_to: orders
    actions: [upsert_update]
`,
  });
  assert.match(issuesOf(denied).join("\n"), /execute_on_allow_unsupported_operation/);
});

test("grant_revoke guards may set execute_on_allow", () => {
  const dir = configWith({
    "guards/orders-grant.yaml": `
operation: grant_revoke
execute_on_allow: true
rules:
  - title: Grant orders
    applies_to: orders
    actions: [grant]
`,
  });
  assert.equal(loadConfig(dir).guards.find((guard) => guard.name === "orders-grant")?.executeOnAllow, true);
});

test("rollback plus cascade or triggers is rejected unless rollback_scope is rows_only", () => {
  const denied = configWith({
    "guards/orders-delete.yaml": `
operation: delete
rollback: true
rules:
  - title: Delete with cascade
    applies_to: orders
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
    allow_cascade: true
`,
  });
  assert.match(issuesOf(denied).join("\n"), /rollback_incompatible_with_side_effects/);

  const allowed = configWith({
    "guards/orders-delete.yaml": `
operation: delete
rollback: true
rollback_scope: rows_only
rules:
  - title: Delete with cascade
    applies_to: orders
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
    allow_cascade: true
`,
  });
  assert.deepEqual(issuesOf(allowed), []);
});

test("rollback object form keeps boolean rollback and rejects a bad max_age or invariant", () => {
  const ok = configWith({
    "guards/orders-update.yaml": `
operation: update
rollback:
  enabled: true
  max_age: 15m
  invariants:
    - name: no_refund_issued
      sql: SELECT 1 FROM refunds WHERE order_id = :pk
      expect: empty
rules:
  - title: Update status
    applies_to: orders
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`,
  });
  assert.deepEqual(issuesOf(ok), []);
  const loaded = loadConfig(ok);
  assert.equal(loaded.guards[0].rollbackEnabled, true);
  assert.equal(loaded.guards[0].rollbackMaxAgeMs, 15 * 60_000);
  assert.equal(loaded.guards[0].rollbackInvariants[0]?.name, "no_refund_issued");

  const sibling = configWith({
    "guards/orders-update.yaml": `
operation: update
rollback: true
rollback_max_age: 1800
rules:
  - title: Update status
    applies_to: orders
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`,
  });
  assert.deepEqual(issuesOf(sibling), []);
  assert.equal(loadConfig(sibling).guards[0].rollbackMaxAgeMs, 1_800_000);

  const badAge = configWith({
    "guards/orders-update.yaml": `
operation: update
rollback: { enabled: true, max_age: 0 }
rules:
  - title: Update status
    applies_to: orders
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`,
  });
  assert.match(issuesOf(badAge).join("\n"), /max_age/);

  const badUnit = configWith({
    "guards/orders-update.yaml": `
operation: update
rollback: { enabled: true, max_age: "2w" }
rules:
  - title: Update status
    applies_to: orders
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`,
  });
  assert.match(issuesOf(badUnit).join("\n"), /max_age/);

  const badSql = configWith({
    "guards/orders-update.yaml": `
operation: update
rollback:
  enabled: true
  invariants:
    - name: bad
      sql: SELECT 1 FROM refunds; DELETE FROM refunds
rules:
  - title: Update status
    applies_to: orders
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`,
  });
  assert.match(issuesOf(badSql).join("\n"), /single SELECT/);
});

test("allow_when and when are YAML aliases for permissions", () => {
  const permitDir = configWith({
    "guards/permit.yaml": `operation: insert\nrules:
  - title: Small orders
    applies_to: orders
    allow_when: { op: lte, left: { op: col, row: new, column: amount }, right: { op: lit, type: number, value: "10" } }
    deny_message: Too big.`,
    "guards/short.yaml": `operation: insert\nrules:
  - title: Tiny
    applies_to: orders
    when: { op: lte, left: { op: col, row: new, column: amount }, right: { op: lit, type: number, value: "5" } }
    deny_message: Nope.`,
  });
  const good = loadConfig(permitDir);
  assert.equal(good.guards.find((g) => g.name === "permit")?.rules[0].rule.effect, "allow");
  assert.equal(good.guards.find((g) => g.name === "short")?.rules[0].rule.effect, "allow");
  const badDir = configWith({
    "guards/both.yaml": `operation: insert\nrules:
  - title: Bad
    applies_to: orders
    allow_when: { op: lit, type: boolean, value: true }
    deny_when: { op: lit, type: boolean, value: false }
    deny_message: Nope.`,
  });
  assert.match(issuesOf(badDir).join("\n"), /both\.yaml:.*only one/i);
});

test("structural guards are written by hand as applies_to plus actions", () => {
  const dir = configWith({
    "guards/schema-changes.yaml": `operation: alter
rules:
  - title: Agents may add columns to orders
    applies_to: orders
    actions: [add_column, add_constraint]
  - title: Renames need a person
    applies_to: orders
    actions: [rename]
    needs_approval_message: A person must approve renames.`,
    "guards/no-drops.yaml": `operation: drop
rules:
  - title: Never drop orders
    applies_to: orders
    effect: deny
    deny_message: Orders is never dropped.`,
  });
  const config = loadConfig(dir);
  const alter = config.guards.find((guard) => guard.name === "schema-changes")!;
  assert.equal(alter.operation, "alter");
  assert.deepEqual(alter.rules[0].rule.actions, ["add_column", "add_constraint"]);
  assert.equal(alter.rules[0].rule.effect, "allow");
  assert.deepEqual(alter.rules[0].rule.deny_when, { op: "lit", type: "boolean", value: true });
  assert.deepEqual(alter.rules[1].rule.needs_approval_when, { op: "lit", type: "boolean", value: true });
  assert.equal(config.guards.find((guard) => guard.name === "no-drops")!.rules[0].rule.effect, "deny");
});

test("structural guard mistakes are reported clearly", () => {
  const dir = configWith({
    "guards/typo-action.yaml": "operation: drop\nrules:\n  - title: x\n    applies_to: orders\n    actions: [tabel]",
    "guards/row-condition.yaml": `operation: alter\nrules:\n  - title: x\n    applies_to: orders\n    allow_when: { op: gt, left: { op: col, row: new, column: amount }, right: { op: lit, type: number, value: "1" } }`,
    "guards/actions-on-dml.yaml": `operation: insert\nrules:${RULE}\n    actions: [table]`,
  });
  const issues = issuesOf(dir).join("\n");
  assert.match(issues, /typo-action\.yaml: .*unknown drop action "tabel"/);
  assert.match(issues, /row-condition\.yaml: .*no row values/);
  assert.match(issues, /actions-on-dml\.yaml: .*actions only apply to structural/);
});

test("plan_guard loads as opt-in and rejects invalid ranges", () => {
  const ok = configWith({
    "guards/orders-update.yaml": `
operation: update
plan_guard:
  block_full_table_scan: true
  full_scan_min_rows: 1000
  max_estimated_rows: 5000
  max_plan_cost: 100.5
  require_fk_indexes: true
rules:${RULE}
`,
  });
  const loaded = loadConfig(ok);
  assert.equal(loaded.guards[0].planGuard?.block_full_table_scan, true);
  assert.equal(loaded.guards[0].planGuard?.full_scan_min_rows, 1000);
  assert.equal(loaded.guards[0].rules[0].planGuard?.require_fk_indexes, true);

  const defaults = configWith({
    "guards/orders-update.yaml": `
operation: update
plan_guard:
  block_full_table_scan: true
rules:${RULE}
`,
  });
  assert.equal(loadConfig(defaults).guards[0].planGuard?.full_scan_min_rows, 1000);

  const negative = configWith({
    "guards/orders-update.yaml": `
operation: update
plan_guard:
  full_scan_min_rows: -1
rules:${RULE}
`,
  });
  assert.match(issuesOf(negative).join("\n"), /full_scan_min_rows/);

  const zeroCost = configWith({
    "guards/orders-update.yaml": `
operation: update
plan_guard:
  max_plan_cost: 0
rules:${RULE}
`,
  });
  assert.match(issuesOf(zeroCost).join("\n"), /max_plan_cost/);

  const structural = configWith({
    "guards/orders-drop.yaml": `
operation: drop
plan_guard:
  block_full_table_scan: true
rules:
  - title: Drop orders
    applies_to: orders
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`,
  });
  assert.match(issuesOf(structural).join("\n"), /plan_guard is only valid/);
});

test("duplicate rule ids and names across extensions are rejected", () => {
  const dir = configWith({
    "guards/dupe.yaml": `operation: insert\nrules:${RULE}\n    id: same${RULE}\n    id: same`,
    "guards/twice.yaml": `operation: insert\nrules:${RULE}`,
    "guards/twice.json": JSON.stringify({ operation: "insert", rules: [] }),
  });
  const issues = issuesOf(dir).join("\n");
  assert.match(issues, /duplicate rule id "same"/);
  assert.match(issues, /Duplicate name/);
});
