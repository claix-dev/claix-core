// Concurrent approval redeem, rollback apply and recent_actions budget.
import assert from "node:assert/strict";
import { serve } from "@hono/node-server";
import test from "node:test";
import { findRollback, resolveRollbackRoot } from "../../src/guard/rollback/store.ts";
import { API_KEY } from "../helpers.ts";
import { adversarialApp, orderRow, tenantHeaders } from "./fixture.ts";

test("adversarial race: 50 concurrent redeems of one approved decision_id execute exactly once", async () => {
  const app = adversarialApp({ executeOnAllow: true, rollback: true });
  const pending = await app.call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 2" }, undefined, tenantHeaders(10));
  assert.equal(pending.body.code, "needs_approval", pending.body.reason);
  await app.approve(pending.body.decision_id);

  const results = await Promise.all(Array.from({ length: 50 }, () =>
    app.call("POST", "/check-sql", {
      sql: "update orders set status = 'cancelled' where id = 2",
      decision_id: pending.body.decision_id,
    }, undefined, tenantHeaders(10))));

  const executed = results.filter((item) => item.body.executed === true);
  const rejected = results.filter((item) => item.body.executed !== true);
  assert.equal(executed.length, 1, JSON.stringify(results.map((item) => ({ status: item.status, code: item.body.code, executed: item.body.executed }))));
  assert.equal(rejected.length, 49);
  for (const item of rejected) {
    assert.notEqual(item.status, 500, JSON.stringify(item.body));
    assert.equal(item.body.allowed, false, JSON.stringify(item.body));
    assert.match(String(item.body.code), /approval_unknown|approval_pending|already/);
  }
  assert.equal(orderRow(app.file, 2)?.status, "cancelled");
});

test("adversarial race: 50 concurrent HTTP redeems on a listening server.ts app execute exactly once", async () => {
  const app = adversarialApp({ executeOnAllow: true, rollback: true });
  const pending = await app.call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 2" }, undefined, tenantHeaders(10));
  assert.equal(pending.body.code, "needs_approval", pending.body.reason);
  await app.approve(pending.body.decision_id);

  const server = serve({ fetch: app.app.fetch, hostname: "127.0.0.1", port: 0 });
  await new Promise<void>((resolve) => server.once("listening", () => resolve()));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  try {
    const results = await Promise.all(Array.from({ length: 50 }, async () => {
      const res = await fetch(`http://127.0.0.1:${port}/check-sql`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-api-key": API_KEY, ...tenantHeaders(10) },
        body: JSON.stringify({ sql: "update orders set status = 'cancelled' where id = 2", decision_id: pending.body.decision_id }),
      });
      return { status: res.status, body: await res.json() as Record<string, unknown> };
    }));
    const executed = results.filter((item) => item.body.executed === true);
    assert.equal(executed.length, 1, JSON.stringify(results.map((item) => ({ status: item.status, code: item.body.code, executed: item.body.executed }))));
    assert.equal(results.filter((item) => item.body.executed !== true).length, 49);
    for (const item of results) assert.notEqual(item.status, 500, JSON.stringify(item.body));
    assert.equal(orderRow(app.file, 2)?.status, "cancelled");
  } finally {
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});

test("adversarial race: 50 concurrent rollback applies revert the row exactly once", async () => {
  const app = adversarialApp({ executeOnAllow: true, rollback: true, allowApply: true });
  const written = await app.call("POST", "/check-sql", { sql: "update orders set amount = 7 where id = 2" }, undefined, tenantHeaders(10));
  assert.equal(written.body.executed, true, written.body.reason);
  assert.equal(orderRow(app.file, 2)?.amount, 7);

  const results = await Promise.all(Array.from({ length: 50 }, () =>
    app.callAdmin("POST", `/rollback/${written.body.decision_id}/apply`)));

  const applied = results.filter((item) => item.status === 200 && item.body.status === "applied");
  const refused = results.filter((item) => item.status !== 200);
  assert.equal(applied.length, 1, JSON.stringify(results.map((item) => ({ status: item.status, error: item.body.error, code: item.body.code }))));
  assert.equal(refused.length, 49);
  for (const item of refused) {
    assert.equal(item.status, 409, JSON.stringify(item.body));
    assert.match(String(item.body.error ?? item.body.code), /rollback_already_applied|rollback_apply_in_progress|rollback_apply_busy|rollback_drifted|rollback_write_not_applied/);
  }
  assert.equal(orderRow(app.file, 2)?.amount, 60);
  const record = findRollback(resolveRollbackRoot(app.dataDir, ".claix/rollbacks"), written.body.decision_id);
  assert.ok(record?.appliedAt);
  assert.equal(record?.executionStatus, "applied");
});

test("adversarial race: 20 concurrent writes cannot overrun a 3-action sliding window", async () => {
  const app = adversarialApp({ executeOnAllow: true, rollback: false, window: "count" });
  const results = await Promise.all(Array.from({ length: 20 }, (_, index) =>
    app.call("POST", "/check-sql", { sql: `update orders set amount = ${80 + index} where id = ${index + 7}` }, undefined, tenantHeaders(10))));

  for (const item of results) assert.notEqual(item.status, 500, JSON.stringify(item.body));
  const allowed = results.filter((item) => item.body.allowed === true);
  const held = results.filter((item) => item.body.allowed !== true);
  assert.equal(allowed.length, 3, `TOCTOU leak: ${allowed.length} writes allowed`);
  assert.equal(held.length, 17);
  for (const item of held) {
    assert.match(String(item.body.code), /needs_approval|not_permitted|recent_|state_changed/);
  }
  assert.equal(allowed.filter((item) => item.body.executed === true).length, 3);
});

test("adversarial race: 20 concurrent writes cannot overrun a 3-row sliding budget", async () => {
  const app = adversarialApp({ executeOnAllow: true, rollback: false, window: "rows" });
  const results = await Promise.all(Array.from({ length: 20 }, (_, index) =>
    app.call("POST", "/check-sql", { sql: `update orders set amount = ${90 + index} where id = ${index + 7}` }, undefined, tenantHeaders(10))));

  for (const item of results) assert.notEqual(item.status, 500, JSON.stringify(item.body));
  const allowed = results.filter((item) => item.body.allowed === true && item.body.executed === true);
  const held = results.filter((item) => item.body.executed !== true);
  assert.equal(allowed.length, 3, `row-budget TOCTOU leak: ${allowed.length} writes executed`);
  assert.equal(held.length, 17);
  for (const item of held) {
    assert.match(String(item.body.code), /needs_approval|not_permitted|recent_rows_exceeded|state_changed/);
  }
});
