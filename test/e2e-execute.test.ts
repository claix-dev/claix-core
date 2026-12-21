// Real-engine checks for execute_on_allow and rollback apply.
// Runs only with CLAIX_E2E=1. Write cases also need CLAIX_E2E_WRITE=1 after
// GRANT INSERT/UPDATE/DELETE (the default claix_agent role is read-only).
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { executeApprovedWrite } from "../src/guard/execute.ts";
import { findRollback, resolveRollbackRoot } from "../src/guard/rollback/store.ts";
import { dialectOf } from "../src/guard/session.ts";
import { testApp } from "./helpers.ts";

const enabled = process.env.CLAIX_E2E === "1";
const writeEnabled = process.env.CLAIX_E2E_WRITE === "1";
const db = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith("CLAIX_DB_")));
const mysql = process.env.CLAIX_DB_ENGINE !== "postgres";
const p = (n: number) => (mysql ? "?" : `$${n}`);

function configDir(execute: boolean, allowApply: boolean): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-e2e-exec-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", "orders-update.yaml"), `
operation: update
rollback: true
execute_on_allow: ${execute}
rules:
  - id: order-updates
    title: Open order amounts may change
    applies_to: orders
    effect: allow
    allow_when:
      op: not
      arg:
        op: and
        args:
          - { op: eq, left: { op: col, row: old, column: status }, right: { op: lit, type: text, value: paid } }
          - { op: changed, column: amount }
    deny_message: Only updates that keep paid order amounts unchanged are permitted.
    needs_approval_when:
      op: and
      args:
        - { op: changed, column: status }
        - { op: eq, left: { op: col, row: new, column: status }, right: { op: lit, type: text, value: cancelled } }
    needs_approval_message: A person must approve cancelling an order.
`);
  writeFileSync(path.join(dir, "rollback.yaml"), `allow_apply: ${allowApply}\n`);
  return dir;
}

test("e2e execute: read-only role returns db_permission_denied", { skip: !enabled || writeEnabled }, async () => {
  const { call } = testApp(db, configDir(true, false));
  const res = await call("POST", "/check-sql", { sql: `update orders set amount = 2 where id = 2` });
  assert.equal(res.status, 200, JSON.stringify(res.body));
  assert.equal(res.body.allowed, false, res.body.reason);
  assert.equal(res.body.executed, false);
  assert.equal(res.body.code, "db_permission_denied", JSON.stringify(res.body));
});

test("e2e execute: allow writes, redeem, drift, apply and double apply", { skip: !enabled || !writeEnabled }, async () => {
  const { call, callAdmin, approve, dataDir, ctx } = testApp(db, configDir(true, true));
  const allowed = await call("POST", "/check-sql", { sql: "update orders set amount = 3 where id = 2" });
  assert.equal(allowed.body.allowed, true, allowed.body.reason);
  assert.equal(allowed.body.executed, true);
  assert.equal(allowed.body.affected_row_count, 1);

  const pending = await call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 2" });
  assert.equal(pending.body.code, "needs_approval", pending.body.reason);
  assert.equal(pending.body.executed, false);

  const selfApproved = await call("POST", "/check-sql", {
    sql: "update orders set status = 'cancelled' where id = 2",
    decision_id: pending.body.decision_id,
  });
  assert.equal(selfApproved.body.code, "approval_pending", "C1: the agent cannot approve its own write");
  assert.equal(selfApproved.body.executed, false);
  await approve(pending.body.decision_id);
  const redeemed = await call("POST", "/check-sql", {
    sql: "update orders set status = 'cancelled' where id = 2",
    decision_id: pending.body.decision_id,
  });
  assert.equal(redeemed.body.allowed, true, redeemed.body.reason);
  assert.equal(redeemed.body.executed, true);

  const pending2 = await call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 4" });
  assert.equal(pending2.body.code, "needs_approval", pending2.body.reason);
  await approve(pending2.body.decision_id);
  assert.ok(ctx.target);
  const dialect = dialectOf(ctx.target.settings.engine);
  const removed = await executeApprovedWrite(ctx.target, {
    sql: "delete from orders where id = 4",
    params: [],
    expected: 1,
    dialect,
  });
  assert.equal(removed.ok, true, removed.ok ? "" : removed.reason);
  const drifted = await call("POST", "/check-sql", {
    sql: "update orders set status = 'cancelled' where id = 4",
    decision_id: pending2.body.decision_id,
  });
  assert.equal(drifted.body.code, "approval_state_drift", drifted.body.reason);
  assert.equal(drifted.body.executed, false);

  const agentApply = await call("POST", `/rollback/${redeemed.body.decision_id}/apply`);
  assert.equal(agentApply.status, 403, "H1: the agent key cannot apply rollbacks");
  const applied = await callAdmin("POST", `/rollback/${redeemed.body.decision_id}/apply`);
  assert.equal(applied.status, 200, JSON.stringify(applied.body));
  assert.equal(applied.body.status, "applied");
  const again = await callAdmin("POST", `/rollback/${redeemed.body.decision_id}/apply`);
  assert.equal(again.status, 409);
  assert.equal(again.body.error, "rollback_already_applied");

  const captured = await call("POST", "/check-sql", { sql: "update orders set amount = 4 where id = 2" });
  assert.equal(captured.body.executed, true, captured.body.reason);
  const root = resolveRollbackRoot(dataDir, ".claix/rollbacks");
  const record = findRollback(root, captured.body.decision_id);
  assert.ok(record);
});

test("e2e execute: mismatch rolls back on the live engine", { skip: !enabled || !writeEnabled }, async () => {
  const { ctx } = testApp(db, configDir(true, false));
  assert.ok(ctx.target);
  const dialect = dialectOf(ctx.target.settings.engine);
  const sql = dialect === "postgres"
    ? "update orders set amount = 5 where id = 2"
    : "update orders set amount = 5 where id = 2";
  const outcome = await executeApprovedWrite(ctx.target, { sql, params: [], expected: 99, dialect });
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.equal(outcome.code, "execution_row_count_mismatch");
});

test("e2e apply: write_not_applied when the original write never ran", { skip: !enabled }, async () => {
  const { call, callAdmin } = testApp(db, configDir(false, true));
  const checked = await call("POST", "/check-sql", { sql: `update orders set amount = ${p(1)} where id = 2`, params: [6] });
  assert.equal(checked.body.allowed, true, checked.body.reason);
  assert.equal(checked.body.executed, false);
  const applied = await callAdmin("POST", `/rollback/${checked.body.decision_id}/apply`);
  assert.equal(applied.status, 409, JSON.stringify(applied.body));
  assert.equal(applied.body.error, "rollback_write_not_applied");
});
