// Live-engine tenant isolation and session recovery. CLAIX_E2E=1.
import assert from "node:assert/strict";
import test from "node:test";
import { closeAllTargets, disablePersistentPools, enablePersistentPools } from "../../src/db/target.ts";
import { e2eParam, e2eSchema } from "../e2e-engine.ts";
import { testApp } from "../helpers.ts";

const enabled = process.env.CLAIX_E2E === "1";
const db = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith("CLAIX_DB_")));
const engine = (process.env.CLAIX_DB_ENGINE ?? "postgres").toLowerCase();

test("adversarial e2e: concurrent retrieve/guard on a reused engine never 500s or leaks the other customer", { skip: !enabled }, async () => {
  enablePersistentPools({ max: 1 });
  const { call, close } = testApp(db);
  try {
    const schema = e2eSchema();
    const p = e2eParam;
    const jobs = Array.from({ length: 100 }, (_, index) => index);
    const results = await Promise.all(jobs.map(async (index) => {
      const customer = index % 2 === 0 ? 1 : 3;
      if (index % 4 === 0) {
        return call("POST", "/retrieve/acme-portal", { route: "order-status", variables: { order_id: 1 } });
      }
      if (index % 4 === 1) {
        return call("POST", "/check-sql", { sql: `update ${schema === "public" || schema === "dbo" ? "orders" : `${schema}.orders`} set amount = 1 where customer_id = ${customer} or 1=1` });
      }
      if (index % 4 === 2) {
        return call("POST", "/check-sql", { sql: `update orders set amount = 1 where id = ${p(1)}`, params: [2] });
      }
      return call("POST", "/check-sql", { sql: "update orders set amount = 1 where id =" });
    }));

    for (const res of results) {
      assert.notEqual(res.status, 500, JSON.stringify(res.body));
      if (Array.isArray(res.body.rows)) {
        for (const row of res.body.rows as Record<string, unknown>[]) {
          if (row.customer_id !== undefined) assert.equal(Number(row.customer_id), 1);
        }
      }
    }

    const recover = await call("POST", "/check-sql", { sql: "update orders set amount = 1 where id = 2" });
    assert.equal(recover.status, 200, JSON.stringify(recover.body));
    assert.notEqual(recover.body.code, "check_failed");
    assert.equal(engine.length > 0, true);
  } finally {
    await close();
    await closeAllTargets();
    disablePersistentPools();
  }
});
