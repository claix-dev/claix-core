// Multi-tenant isolation under concurrent reuse of SQLite handles.
import assert from "node:assert/strict";
import test from "node:test";
import { validateSqliteRetrieveSql } from "../../src/retrieve/sql-guard-sqlite.ts";
import { adversarialApp, mulberry32, orderRow, tenantHeaders } from "./fixture.ts";

function rowsOf(body: Record<string, unknown>): Record<string, unknown>[] {
  if (Array.isArray(body.rows)) return body.rows as Record<string, unknown>[];
  if (Array.isArray(body.results)) {
    return (body.results as { rows?: Record<string, unknown>[] }[]).flatMap((item) => item.rows ?? []);
  }
  return [];
}

test("adversarial tenant: 100 concurrent mixed ops never leak tenant rows or poison the next session", async () => {
  const app = adversarialApp({ executeOnAllow: true, rollback: true });
  const rand = mulberry32(20261223);
  const jobs = Array.from({ length: 100 }, (_, index) => {
    const tenant = rand() < 0.5 ? 10 : 20;
    const kind = index % 5;
    return { tenant, kind, index };
  });

  const results = await Promise.all(jobs.map(async (job) => {
    const headers = tenantHeaders(job.tenant);
    if (job.kind === 0) {
      const orderId = job.tenant === 10 ? 1 : 4;
      return { job, res: await app.call("POST", "/retrieve/portal", { route: "order-status", variables: { order_id: orderId }, tenant_vars: { tenant_id: job.tenant } }, undefined, headers) };
    }
    if (job.kind === 1) {
      return { job, res: await app.call("POST", "/retrieve/portal", { route: "order-status", variables: { order_id: job.tenant === 10 ? 4 : 1 }, tenant_vars: { tenant_id: job.tenant } }, undefined, headers) };
    }
    if (job.kind === 2) {
      return { job, res: await app.call("POST", "/check-sql", { sql: `update orders set amount = amount where tenant_id = ${job.tenant} or 1=1` }, undefined, headers) };
    }
    if (job.kind === 3) {
      const id = job.tenant === 10 ? 2 : 5;
      return { job, res: await app.call("POST", "/check-sql", { sql: `update orders set amount = ${70 + (job.index % 3)} where id = ${id}` }, undefined, headers) };
    }
    if (job.index % 10 === 4) {
      return { job, res: await app.call("POST", "/check-sql", { sql: `update orders set amount = 1 where id = ${job.tenant === 10 ? 3 : 6}` }, undefined, headers) };
    }
    return { job, res: await app.call("POST", "/check-sql", { sql: "update orders set amount = 1 where id =" }, undefined, headers) };
  }));

  for (const { job, res } of results) {
    assert.notEqual(res.status, 500, JSON.stringify(res.body));
    for (const row of rowsOf(res.body)) {
      if (row.tenant_id !== undefined) assert.equal(Number(row.tenant_id), job.tenant, JSON.stringify({ job, row }));
      if (typeof row.secret_token === "string") assert.fail(`hidden column leaked: ${row.secret_token}`);
    }
    if (job.kind === 1) {
      assert.equal(rowsOf(res.body).length, 0, JSON.stringify(res.body));
    }
    if (job.kind === 2 || job.kind === 4) {
      assert.equal(res.body.allowed, false, JSON.stringify(res.body));
      assert.equal(res.body.executed, false);
    }
  }

  const hidden = validateSqliteRetrieveSql("select secret_token from orders", {
    label: "orders",
    tables: [{ name: "orders", columns: ["id", "tenant_id", "status", "notes", "amount"] }],
  });
  assert.equal(hidden.ok, false);
  const hiddenHttp = await app.call("POST", "/check-sql", { sql: "select secret_token from orders" }, undefined, tenantHeaders(10));
  assert.notEqual(hiddenHttp.status, 500, JSON.stringify(hiddenHttp.body));
  assert.equal(hiddenHttp.body.executed, false);

  const raced = await Promise.all(Array.from({ length: 8 }, (_, index) =>
    app.call("POST", "/check-sql", { sql: `update orders set amount = ${50 + index} where id = 1` }, undefined, tenantHeaders(10))));
  for (const item of raced) assert.notEqual(item.status, 500, JSON.stringify(item.body));
  assert.ok(raced.some((item) => item.body.executed === true));
  assert.equal(orderRow(app.file, 1)?.tenant_id, 10);

  const after = await app.call("POST", "/retrieve/portal", { route: "order-status", variables: { order_id: 1 }, tenant_vars: { tenant_id: 10 } });
  assert.equal(after.status, 200, JSON.stringify(after.body));
  assert.equal(rowsOf(after.body).length, 1);
  assert.equal(Number(rowsOf(after.body)[0]?.tenant_id), 10);

  const write = await app.call("POST", "/check-sql", { sql: "update orders set amount = 41 where id = 1" }, undefined, tenantHeaders(10));
  assert.equal(write.status, 200, JSON.stringify(write.body));
  assert.notEqual(write.body.code, "check_failed");
  assert.equal(orderRow(app.file, 4)?.tenant_id, 20);
});
