import assert from "node:assert/strict";
import test from "node:test";
import { resolveRuleConditionFields } from "../../src/guard/rule-fields.ts";

test("allow_when and when map to internal deny_when with effect allow", () => {
  const expr = { op: "lit", type: "boolean", value: true };
  assert.deepEqual(resolveRuleConditionFields({ allow_when: expr }), { ok: true, deny_when: expr, effect: "allow" });
  assert.deepEqual(resolveRuleConditionFields({ when: expr }), { ok: true, deny_when: expr, effect: "allow" });
});

test("deny_when defaults to prohibition mode", () => {
  const expr = { op: "lit", type: "boolean", value: true };
  assert.deepEqual(resolveRuleConditionFields({ deny_when: expr }), { ok: true, deny_when: expr, effect: "deny" });
});

test("conflicting condition fields are rejected", () => {
  const expr = { op: "lit", type: "boolean", value: true };
  assert.equal(resolveRuleConditionFields({ allow_when: expr, when: expr }).ok, false);
  assert.equal(resolveRuleConditionFields({ deny_when: expr, allow_when: expr }).ok, false);
  assert.equal(resolveRuleConditionFields({ allow_when: expr, effect: "deny" }).ok, false);
});