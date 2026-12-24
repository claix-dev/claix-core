// recent_actions reservations must be released unless the decision stays allow.
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { adversarialApp, orderRow, tenantHeaders } from "./fixture.ts";

const WINDOW = { windowSeconds: 60, sameTable: true, operation: "update", table: "main.orders", scope: "global" as const };

function windowCount(app: ReturnType<typeof adversarialApp>) {
  return app.ctx.tracer.actions.count(WINDOW);
}

test("recent_actions: deny and needs_approval release the reserved slot", async () => {
  const app = adversarialApp({ executeOnAllow: true, rollback: false, window: "count" });
  const allowed = await app.call("POST", "/check-sql", { sql: "update orders set amount = 81 where id = 7" }, undefined, tenantHeaders(10));
  assert.equal(allowed.body.executed, true, allowed.body.reason);
  assert.equal(windowCount(app), 1);

  const denied = await app.call("POST", "/check-sql", { sql: "update orders set amount = 1 where id = 3" }, undefined, tenantHeaders(10));
  assert.equal(denied.body.allowed, false, JSON.stringify(denied.body));
  assert.equal(windowCount(app), 1, "a deny must not consume recent_actions budget");

  const second = await app.call("POST", "/check-sql", { sql: "update orders set amount = 82 where id = 8" }, undefined, tenantHeaders(10));
  const third = await app.call("POST", "/check-sql", { sql: "update orders set amount = 83 where id = 9" }, undefined, tenantHeaders(10));
  assert.equal(second.body.executed, true, second.body.reason);
  assert.equal(third.body.executed, true, third.body.reason);
  assert.equal(windowCount(app), 3);

  const pending = await app.call("POST", "/check-sql", { sql: "update orders set amount = 84 where id = 10" }, undefined, tenantHeaders(10));
  assert.equal(pending.body.code, "needs_approval", pending.body.reason);
  assert.equal(windowCount(app), 3, "needs_approval must not consume recent_actions budget");
});

test("recent_actions: a cancel needs_approval releases the reserved slot", async () => {
  const app = adversarialApp({ executeOnAllow: true, rollback: false });
  const pending = await app.call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 2" }, undefined, tenantHeaders(10));
  assert.equal(pending.body.code, "needs_approval", pending.body.reason);
  assert.equal(windowCount(app), 0, "needs_approval must not consume recent_actions budget");
});

test("recent_actions: a failed execute_on_allow write releases its reservation", async () => {
  const app = adversarialApp({ executeOnAllow: true, rollback: false, window: "count" });
  const db = new DatabaseSync(app.file);
  db.exec(`
    create table orders_new (
      id integer primary key,
      tenant_id integer not null,
      status text,
      notes text,
      amount numeric not null check (amount != 99),
      secret_token text
    );
    insert into orders_new select id, tenant_id, status, notes, amount, secret_token from orders;
    drop table orders;
    alter table orders_new rename to orders;
  `);
  db.close();

  const first = await app.call("POST", "/check-sql", { sql: "update orders set amount = 81 where id = 7" }, undefined, tenantHeaders(10));
  assert.equal(first.body.executed, true, first.body.reason);
  assert.equal(windowCount(app), 1);

  const failed = await app.call("POST", "/check-sql", { sql: "update orders set amount = 99 where id = 8" }, undefined, tenantHeaders(10));
  assert.equal(failed.body.executed, false, JSON.stringify(failed.body));
  assert.equal(failed.body.allowed, false, JSON.stringify(failed.body));
  assert.equal(orderRow(app.file, 8)?.amount, 12);
  assert.equal(windowCount(app), 1, "an aborted write must not keep a recent_actions slot");

  const second = await app.call("POST", "/check-sql", { sql: "update orders set amount = 82 where id = 9" }, undefined, tenantHeaders(10));
  const third = await app.call("POST", "/check-sql", { sql: "update orders set amount = 83 where id = 10" }, undefined, tenantHeaders(10));
  assert.equal(second.body.executed, true, second.body.reason);
  assert.equal(third.body.executed, true, third.body.reason);
  assert.equal(windowCount(app), 3);
});

test("recent_actions: an exception before tracer.write releases an unused reservation", async () => {
  const app = adversarialApp({ executeOnAllow: false, rollback: false, window: "count" });
  const first = await app.call("POST", "/check-sql", { sql: "update orders set amount = 81 where id = 7" }, undefined, tenantHeaders(10));
  assert.equal(first.body.allowed, true, first.body.reason);
  assert.equal(windowCount(app), 1);

  const original = app.ctx.tracer.write.bind(app.ctx.tracer);
  app.ctx.tracer.write = () => {
    throw new Error("forced trace failure");
  };
  const denied = await app.call("POST", "/check-sql", { sql: "update orders set amount = 1 where id = 3" }, undefined, tenantHeaders(10));
  app.ctx.tracer.write = original;
  assert.equal(denied.status, 500, JSON.stringify(denied.body));
  assert.equal(windowCount(app), 1, "a deny whose trace never landed must not keep a slot");
  const second = await app.call("POST", "/check-sql", { sql: "update orders set amount = 82 where id = 8" }, undefined, tenantHeaders(10));
  const third = await app.call("POST", "/check-sql", { sql: "update orders set amount = 83 where id = 9" }, undefined, tenantHeaders(10));
  assert.equal(second.body.allowed, true, second.body.reason);
  assert.equal(third.body.allowed, true, third.body.reason);
  assert.equal(windowCount(app), 3);

  app.ctx.tracer.write = () => {
    throw new Error("forced trace failure");
  };
  const crashedPending = await app.call("POST", "/check-sql", { sql: "update orders set amount = 85 where id = 11" }, undefined, tenantHeaders(10));
  app.ctx.tracer.write = original;
  assert.equal(crashedPending.status, 500, JSON.stringify(crashedPending.body));
  assert.equal(windowCount(app), 3, "needs_approval whose trace never landed must not keep a slot");
});

test("recent_actions: redeeming a budget approval executes without a false state_changed", async () => {
  const app = adversarialApp({ executeOnAllow: true, rollback: true, window: "count" });
  for (const id of [7, 8, 9]) {
    const written = await app.call("POST", "/check-sql", { sql: `update orders set amount = ${70 + id} where id = ${id}` }, undefined, tenantHeaders(10));
    assert.equal(written.body.executed, true, written.body.reason);
  }
  assert.equal(windowCount(app), 3);

  const pending = await app.call("POST", "/check-sql", { sql: "update orders set amount = 11 where id = 10" }, undefined, tenantHeaders(10));
  assert.equal(pending.body.code, "needs_approval", pending.body.reason);
  assert.equal(windowCount(app), 3, "the approval request must not consume a fourth slot");
  await app.approve(pending.body.decision_id);

  const redeemed = await app.call("POST", "/check-sql", {
    sql: "update orders set amount = 11 where id = 10",
    decision_id: pending.body.decision_id,
  }, undefined, tenantHeaders(10));
  assert.notEqual(redeemed.body.code, "state_changed", JSON.stringify(redeemed.body));
  assert.notEqual(redeemed.body.code, "approval_state_drift", JSON.stringify(redeemed.body));
  assert.equal(redeemed.body.executed, true, JSON.stringify(redeemed.body));
  assert.equal(orderRow(app.file, 10)?.amount, 11);
});
