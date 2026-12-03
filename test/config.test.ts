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
  assert.deepEqual(insert.rules.map((rule) => rule.id), ["orders-insert#max-amount", "orders-insert#blocked-customer"]);
  assert.deepEqual(insert.rules[0].rule.applies_to, ["public.orders"]);
  assert.equal((insert.rules[1].rule.deny_when as any).from.table, "public.customers");
  assert.equal(insert.rules[0].rule.explanation, insert.rules[0].rule.title);
  assert.equal(insert.rules[0].rule.effect, "deny");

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
